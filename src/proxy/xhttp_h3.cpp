#include "proxy/xhttp_h3.hpp"
#include "proxy/xhttp_io.hpp"

#include <nghttp2/nghttp2.h>

#include <cstring>
#include <mutex>

#include "proxy/encoding.hpp"
#include "proxy/quic.hpp"

namespace ms::proxy::xhttp::h3 {

using net::NetError;

namespace {

constexpr std::uint64_t kFrameData = 0x0, kFrameHeaders = 0x1;
constexpr std::uint64_t kRequestCancelled = 0x10c;
constexpr std::size_t kHeaderLimit = 64 * 1024;

void put_prefix(std::string& out, unsigned tag, unsigned bits, std::size_t n) {
    const unsigned mask = (1u << bits) - 1;
    if (n < mask) {
        out += static_cast<char>(tag | n);
        return;
    }
    out += static_cast<char>(tag | mask);
    n -= mask;
    while (n >= 128) {
        out += static_cast<char>(0x80 | (n & 127));
        n >>= 7;
    }
    out += static_cast<char>(n);
}

std::size_t read_prefix(std::string_view& in, unsigned bits) {
    if (in.empty()) fail("xhttp: truncated QPACK integer");
    const unsigned mask = (1u << bits) - 1;
    std::size_t value = static_cast<unsigned char>(in.front()) & mask;
    in.remove_prefix(1);
    if (value < mask) return value;
    for (unsigned shift = 0; shift <= 21 && !in.empty(); shift += 7) {
        const auto byte = static_cast<unsigned char>(in.front());
        in.remove_prefix(1);
        value += static_cast<std::size_t>(byte & 127u) << shift;
        if (byte < 128) return value;
    }
    fail("xhttp: invalid QPACK integer");
}

std::string read_literal(std::string_view& in, unsigned bits) {
    const bool huffman = !in.empty() && (static_cast<unsigned char>(in.front()) & (1u << bits));
    const auto len = read_prefix(in, bits);
    if (len > in.size()) fail("xhttp: truncated QPACK string");
    const auto data = in.substr(0, len);
    in.remove_prefix(len);
    if (!huffman) return std::string(data);
    // HPACK and QPACK share the Huffman code: decode it as one HPACK literal.
    std::string field(1, '\x08');
    put_prefix(field, 0x80, 7, len);
    field += data;
    nghttp2_hd_inflater* raw = nullptr;
    if (nghttp2_hd_inflate_new(&raw) != 0) fail("xhttp: cannot create Huffman decoder");
    std::unique_ptr<nghttp2_hd_inflater, decltype(&nghttp2_hd_inflate_del)> decoder(raw, nghttp2_hd_inflate_del);
    int flags = 0;
    nghttp2_nv nv{};
    const auto n = nghttp2_hd_inflate_hd2(raw, &nv, &flags, reinterpret_cast<const uint8_t*>(field.data()),
                                          field.size(), 1);
    if (n < 0 || static_cast<std::size_t>(n) != field.size() || !(flags & NGHTTP2_HD_INFLATE_EMIT))
        fail("xhttp: bad QPACK Huffman string");
    return {reinterpret_cast<const char*>(nv.value), nv.valuelen};
}

// RFC 9204 Appendix A :status entries.
int static_status(std::size_t idx) {
    switch (idx) {
    case 24: return 103;
    case 25: return 200;
    case 26: return 304;
    case 27: return 404;
    case 28: return 503;
    case 63: return 100;
    case 64: return 204;
    case 65: return 206;
    case 66: return 302;
    case 67: return 400;
    case 68: return 403;
    case 69: return 421;
    case 70: return 425;
    case 71: return 500;
    default: return 0;
    }
}
bool status_name(std::size_t idx) { return (idx >= 24 && idx <= 28) || (idx >= 63 && idx <= 71); }

class H3Request;

class H3Connection final : public Connection, public std::enable_shared_from_this<H3Connection> {
public:
    explicit H3Connection(QuicPtr q) : q_(std::move(q)) {}
    ~H3Connection() override {
        timer_.stop();
        if (q_) q_->close();
    }
    bool usable() const override { return !broken_; }
    std::unique_ptr<Request> request(const Head& head, const std::optional<std::string>& body,
                                     Deadline dl) override;
    void mark_broken() { broken_ = true; }
    auto lock_io(Deadline dl) { return io_.acquire(dl); }

    std::size_t read(net::Stream& s, void* p, std::size_t size, Deadline dl) {
        for (;;) {
            const auto lk = lock_io(dl);
            try {
                return s.read_some(p, size, std::min(dl, net::after_ms(20)));
            } catch (const NetError& e) {
                if (!e.timeout() || net::Clock::now() >= dl) throw;
            }
        }
    }

    void finish(net::Stream& s, Deadline dl) {
        const auto lk = lock_io(dl);
        q_->finish_stream(s, dl);
    }

    void release(StreamPtr& s, bool abort) {
        const auto lk = io_.acquire();
        if (abort) q_->abort_stream(*s, kRequestCancelled);
        s->close();
        s.reset();
    }

    void start(Deadline dl, std::chrono::milliseconds keep_alive) {
        // Control stream: type 0x00 and an empty SETTINGS frame, so the
        // server uses no QPACK dynamic table for our responses.
        q_->write_uni(q_->open_uni(dl), std::string_view("\x00\x04\x00", 3), false, dl);
        if (keep_alive.count() > 0) {
            // ngtcp2 schedules and emits the configured QUIC PING. Keep
            // driving its timers even when no XHTTP exchange is active.
            const auto interval = ConnectionTimer::sample_interval(keep_alive);
            timer_.start(net::after(interval), [this, interval]() -> std::optional<Deadline> {
                try {
                    const auto lk = lock_io(net::after_ms(20));
                    if (broken_) return std::nullopt;
                    try {
                        q_->poll(net::after_ms(5));
                    } catch (const NetError& e) {
                        if (!e.timeout()) {
                            broken_ = true;
                            return std::nullopt;
                        }
                    }
                } catch (const NetError&) {
                    // Application I/O is already driving the same timers.
                }
                return net::after(interval);
            });
        }
    }

private:
    QuicPtr q_;
    std::atomic<bool> broken_{false};
    IoGate io_{"xhttp: h3 I/O deadline"};
    ConnectionTimer timer_;
};

class H3Request final : public Request {
public:
    H3Request(std::shared_ptr<H3Connection> c, StreamPtr s, bool body_done)
        : c_(std::move(c)), s_(std::move(s)), remote_(s_->remote_address()), body_done_(body_done) {}
    ~H3Request() override { H3Request::close(); }

    void write(std::string_view data, Deadline dl) override {
        if (!s_ || body_done_) throw NetError(NetError::Kind::Closed, "xhttp: request body closed");
        if (data.empty()) return;
        std::string frame;
        put_quic_varint(frame, kFrameData);
        put_quic_varint(frame, data.size());
        frame += data;
        guard([&] {
            const auto lk = c_->lock_io(dl);
            s_->write_all(frame, dl);
        });
    }
    void finish(Deadline dl) override {
        if (!s_ || body_done_) return;
        body_done_ = true;
        guard([&] { c_->finish(*s_, dl); });
    }
    int status(Deadline dl) override {
        while (!status_) {
            if (!next_frame(dl)) fail("xhttp: h3 stream closed before the response");
        }
        return status_;
    }
    int status_now() const override { return status_; }
    std::size_t read(void* buf, std::size_t n, Deadline dl) override {
        status(dl);
        while (data_left_ == 0) {
            if (!next_frame(dl)) return 0;
        }
        const auto k = guard([&] { return c_->read(*s_, buf, std::min<std::uint64_t>(n, data_left_), dl); });
        if (k == 0) fail("xhttp: h3 DATA frame truncated");
        data_left_ -= k;
        return k;
    }
    void close() override {
        if (!s_) return;
        c_->release(s_, !eof_ || !body_done_);
        c_.reset();
    }
    std::string remote_address() const override { return remote_; }

private:
    template <class F>
    auto guard(F&& f) -> decltype(f()) {
        if (!s_) throw NetError(NetError::Kind::Closed, "xhttp: h3 request closed");
        try {
            return f();
        } catch (const NetError& e) {
            if (!e.timeout()) c_->mark_broken();
            throw;
        }
    }
    // Reads one varint; false on a clean end of stream before its first byte.
    bool varint(std::uint64_t& v, Deadline dl, bool eof_ok) {
        unsigned char first;
        const auto k = guard([&] { return c_->read(*s_, &first, 1, dl); });
        if (k == 0) {
            if (eof_ok) return false;
            fail("xhttp: h3 frame truncated");
        }
        const std::size_t len = std::size_t{1} << (first >> 6);
        v = first & 0x3f;
        for (std::size_t i = 1; i < len; ++i) {
            unsigned char b;
            if (guard([&] { return c_->read(*s_, &b, 1, dl); }) == 0) fail("xhttp: h3 frame truncated");
            v = (v << 8) | b;
        }
        return true;
    }
    void read_exact(std::string& out, std::size_t n, Deadline dl) {
        out.resize(n);
        std::size_t got = 0;
        while (got < n) {
            const auto k = guard([&] { return c_->read(*s_, out.data() + got, n - got, dl); });
            if (k == 0) fail("xhttp: h3 frame truncated");
            got += k;
        }
    }
    // Consumes frames up to the next DATA payload or response head.
    bool next_frame(Deadline dl) {
        if (eof_) return false;
        std::uint64_t type = 0, len = 0;
        if (!varint(type, dl, true)) {
            eof_ = true;
            return false;
        }
        varint(len, dl, false);
        if (type == kFrameData) {
            if (!status_) fail("xhttp: h3 DATA before HEADERS");
            data_left_ = len;
            return true;
        }
        if (type == kFrameHeaders) {
            if (len > kHeaderLimit) fail("xhttp: h3 header section too large");
            std::string section;
            read_exact(section, static_cast<std::size_t>(len), dl);
            if (!status_) {
                const int code = decode_status(section);
                if (code == 0) fail("xhttp: h3 response without :status");
                if (code >= 200) status_ = code;  // 1xx: another HEADERS follows
            }
            // else trailers
            return true;
        }
        // Unknown and reserved frame types are skipped (RFC 9114 9).
        std::string skip;
        while (len) {
            const auto chunk = std::min<std::uint64_t>(len, 16384);
            read_exact(skip, static_cast<std::size_t>(chunk), dl);
            len -= chunk;
        }
        return true;
    }

    std::shared_ptr<H3Connection> c_;
    StreamPtr s_;
    const std::string remote_;
    bool body_done_;
    bool eof_ = false;
    std::atomic<int> status_{0};
    std::uint64_t data_left_ = 0;
};

std::unique_ptr<Request> H3Connection::request(const Head& head, const std::optional<std::string>& body,
                                               Deadline dl) {
    const auto lk = lock_io(dl);
    const std::string section = encode_headers(head);
    std::string first;
    put_quic_varint(first, kFrameHeaders);
    put_quic_varint(first, section.size());
    first += section;
    StreamPtr s;
    try {
        if (body) {
            if (!body->empty()) {
                put_quic_varint(first, kFrameData);
                put_quic_varint(first, body->size());
                first += *body;
            }
            s = q_->open_bidi(dl, first);
        } else {
            s = q_->open_bidi(dl);
            s->write_all(first, dl);
        }
    } catch (const NetError& e) {
        if (!e.timeout()) broken_ = true;
        throw;
    }
    return std::make_unique<H3Request>(shared_from_this(), std::move(s), body.has_value());
}

}  // namespace

std::string encode_headers(const Head& head) {
    std::string out("\x00\x00", 2);  // Required Insert Count 0, Base 0
    const auto literal = [&](std::string_view name, std::string_view value) {
        put_prefix(out, 0x20, 3, name.size());  // literal field line with literal name
        out += name;
        put_prefix(out, 0x00, 7, value.size());
        out += value;
    };
    const bool plain_connect = head.method == "CONNECT" && head.path.empty();
    literal(":method", head.method);
    if (!plain_connect) literal(":scheme", "https");
    literal(":authority", head.authority);
    if (!plain_connect) literal(":path", head.path);
    for (const auto& [k, v] : head.headers) literal(k, v);
    return out;
}

int decode_status(std::string_view in) {
    read_prefix(in, 8);  // Required Insert Count
    const bool post_base = !in.empty() && (in.front() & 0x80);
    (void)post_base;
    read_prefix(in, 7);  // Delta Base
    while (!in.empty()) {
        const auto tag = static_cast<unsigned char>(in.front());
        if (tag & 0x80) {  // indexed field line
            if (!(tag & 0x40)) fail("xhttp: unexpected QPACK dynamic reference");
            const auto idx = read_prefix(in, 6);
            if (const int s = static_status(idx)) return s;
        } else if ((tag & 0xc0) == 0x40) {  // literal with name reference
            if (!(tag & 0x10)) fail("xhttp: unexpected QPACK dynamic reference");
            const auto idx = read_prefix(in, 4);
            const auto value = read_literal(in, 7);
            if (status_name(idx)) return std::atoi(value.c_str());
        } else if ((tag & 0xe0) == 0x20) {  // literal with literal name
            const auto name = read_literal(in, 3);
            const auto value = read_literal(in, 7);
            if (name == ":status") return std::atoi(value.c_str());
        } else {
            fail("xhttp: unexpected QPACK dynamic reference");
        }
    }
    return 0;
}

std::shared_ptr<Connection> connect(const Opts& opts, const std::string& server, std::uint16_t port,
                                    const TlsConfig& tls, std::chrono::seconds keep_alive, Deadline dl) {
    YAML::Node n = YAML::Clone(opts.node());
    n["server"] = server;
    n["port"] = port;
    n["sni"] = tls.sni;
    n["skip-cert-verify"] = tls.skip_verify;
    n.remove("alpn");
    n.remove("servername");
    const Opts o(n);
    QuicOptions options(o);
    options.alpn = {"h3"};
    // mihomo's XHTTP quic.Config under http3.Transport: no server-opened
    // bidi streams, a 300 s idle timeout and QUIC DATAGRAMs left off.
    options.incoming_bidi_streams = 0;
    options.idle_timeout_ms = 300000;
    options.max_datagram_frame = 0;
    options.keep_alive_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(keep_alive).count());
    return connect(o, options, dl);
}

std::shared_ptr<Connection> connect(const Opts& o, const QuicOptions& options, Deadline dl) {
    auto c = std::make_shared<H3Connection>(quic_connect(o, options, dl));
    c->start(dl, std::chrono::milliseconds(options.keep_alive_ms));
    return c;
}

}  // namespace ms::proxy::xhttp::h3
