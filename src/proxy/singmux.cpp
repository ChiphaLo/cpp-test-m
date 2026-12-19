#include "proxy/singmux.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <cstring>
#include <list>
#include <limits>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <thread>

#include "proxy/crypto.hpp"

namespace ms::proxy::singmux {

namespace {

constexpr std::size_t kReadChunk = 65536;

std::uint32_t le32(const char* p) {
    auto* u = reinterpret_cast<const unsigned char*>(p);
    return std::uint32_t(u[0]) | (std::uint32_t(u[1]) << 8) | (std::uint32_t(u[2]) << 16) | (std::uint32_t(u[3]) << 24);
}
void put_le16(std::string& s, std::uint16_t v) {
    s.push_back(static_cast<char>(v));
    s.push_back(static_cast<char>(v >> 8));
}
void put_le32(std::string& s, std::uint32_t v) {
    put_le16(s, static_cast<std::uint16_t>(v));
    put_le16(s, static_cast<std::uint16_t>(v >> 16));
}

[[noreturn]] void closed(const std::string& what) { throw NetError(NetError::Kind::Closed, what); }

// Reads a uvarint-prefixed string (sing rw.ReadVString).
std::string read_vstring(net::Stream& s, Deadline dl) {
    std::uint64_t length = 0;
    for (int shift = 0;; shift += 7) {
        unsigned char byte = 0;
        s.read_exact(&byte, 1, dl);
        if (shift > 63) fail("sing-mux: invalid string length");
        length |= std::uint64_t(byte & 0x7f) << shift;
        if (!(byte & 0x80)) break;
    }
    if (length > 65536) fail("sing-mux: string too long");
    std::string out(static_cast<std::size_t>(length), '\0');
    if (!out.empty()) s.read_exact(out.data(), out.size(), dl);
    return out;
}

std::size_t default_padding_len() { return 256 + crypto::random_u64() % 512; }

// ------------------------------------------------------------- byte layers

class ProtocolStream final : public net::Stream {
public:
    ProtocolStream(StreamPtr inner, std::string request) : inner_(std::move(inner)), request_(std::move(request)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return inner_->read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (request_.empty()) return inner_->write_all(buf, n, dl);
        std::string out;
        out.swap(request_);
        out.append(static_cast<const char*>(buf), n);
        inner_->write_all(out, dl);
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    StreamPtr inner_;
    std::string request_;
};

class PaddingStream final : public net::Stream {
public:
    PaddingStream(StreamPtr inner, std::function<std::size_t()> padding_len)
        : inner_(std::move(inner)), padding_len_(padding_len ? std::move(padding_len) : default_padding_len) {}

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            if (read_remaining_ > 0) {
                const std::size_t k = inner_->read_some(buf, std::min(n, read_remaining_), dl);
                if (k == 0) fail("sing-mux: truncated padded frame");
                read_remaining_ -= k;
                return k;
            }
            if (padding_remaining_ > 0) {
                char scratch[4096];
                const std::size_t k =
                    inner_->read_some(scratch, std::min(sizeof scratch, padding_remaining_), dl);
                if (k == 0) fail("sing-mux: truncated padding");
                padding_remaining_ -= k;
                continue;
            }
            if (read_padding_ >= kFirstPaddings) return inner_->read_some(buf, n, dl);
            const std::size_t k = inner_->read_some(header_ + header_got_, 4 - header_got_, dl);
            if (k == 0) {
                if (header_got_ == 0) return 0;
                fail("sing-mux: truncated padding header");
            }
            header_got_ += k;
            if (header_got_ < 4) continue;
            header_got_ = 0;
            ++read_padding_;
            read_remaining_ = be16(header_);
            padding_remaining_ = be16(header_ + 2);
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            const std::size_t k = std::min<std::size_t>(n, 65535);
            if (write_padding_ < kFirstPaddings) {
                const std::size_t pad = std::min<std::size_t>(padding_len_(), 65535);
                std::string out;
                out.reserve(4 + k + pad);
                put_be16(out, static_cast<std::uint16_t>(k));
                put_be16(out, static_cast<std::uint16_t>(pad));
                out.append(p, k);
                out.append(pad, '\0');
                inner_->write_all(out, dl);
                ++write_padding_;
            } else {
                inner_->write_all(p, k, dl);
            }
            p += k;
            n -= k;
        }
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    StreamPtr inner_;
    std::function<std::size_t()> padding_len_;
    int read_padding_ = 0, write_padding_ = 0;
    std::size_t read_remaining_ = 0, padding_remaining_ = 0;
    char header_[4]{};
    std::size_t header_got_ = 0;
};

// ---------------------------------------------------------------- sessions

// Frame-based sessions keep partial frames in rx_ so a read that times out
// can be resumed.
class FramedSession : public Session {
public:
    using Session::Session;
    bool alive() const override { return !eof_; }
    // Reads once from the carrier and handles every complete frame.
    void pump(Deadline dl) override {
        if (eof_) return;
        const std::size_t old = rx_.size();
        rx_.resize(old + kReadChunk);
        std::size_t k = 0;
        try {
            k = carrier_->read_some(rx_.data() + old, kReadChunk, dl);
        } catch (...) {
            rx_.resize(old);
            throw;
        }
        rx_.resize(old + k);
        if (k == 0) {
            eof_ = true;
            return;
        }
        std::size_t off = 0;
        const auto reply_deadline = std::min(dl, net::after_ms(2000));
        while (std::size_t used = parse(rx_.data() + off, rx_.size() - off, reply_deadline)) off += used;
        rx_.erase(0, off);
    }
protected:
    // Handles one frame at `p`; returns its size, or 0 when incomplete.
    virtual std::size_t parse(const char* p, std::size_t n, Deadline dl) = 0;

    std::string rx_;
    bool eof_ = false;
};

struct Buffered {
    std::string in;
    std::size_t pos = 0;
    bool fin = false;   // peer ended its side
    bool reset = false;
    std::size_t available() const { return in.size() - pos; }
    std::size_t take(void* buf, std::size_t n) {
        const std::size_t k = std::min(n, available());
        std::memcpy(buf, in.data() + pos, k);
        pos += k;
        if (pos == in.size()) {
            in.clear();
            pos = 0;
        }
        return k;
    }
    void append(const char* buf, std::size_t n) {
        if (pos && pos >= in.size() / 2) {
            in.erase(0, pos);
            pos = 0;
        }
        in.append(buf, n);
    }
};

// xtaci/smux protocol version 1 with keepalive disabled (sing-mux's
// smuxConfig): 8-byte little-endian header [ver cmd len sid].
class SmuxSession final : public FramedSession {
public:
    using FramedSession::FramedSession;

    std::uint32_t open(Deadline dl) override {
        if (!can_open()) closed("smux: session closed");
        next_ += 2;
        const std::uint32_t id = next_;
        streams_[id];
        carrier_->write_all(frame(kSyn, id, nullptr, 0), dl);
        return id;
    }
    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            if (auto k = try_read(id, buf, n, dl)) return *k;
            pump(dl);
        }
    }
    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            const auto k = try_write(id, p, n, dl);
            p += k;
            n -= k;
        }
    }
    void close_stream(std::uint32_t id, Deadline dl) override {
        auto it = streams_.find(id);
        if (it != streams_.end()) {
            buffered_ -= it->second.available();
            streams_.erase(it);
            if (!eof_) carrier_->write_all(frame(kFin, id, nullptr, 0), dl);
        }
    }
    bool can_open() const override {
        return !eof_ && next_ <= std::numeric_limits<std::uint32_t>::max() - 2;
    }
    bool can_pump() const override { return buffered_ < (4u << 20); }
    std::optional<std::size_t> try_read(std::uint32_t id, void* buf, std::size_t n, Deadline) override {
        auto& st = stream(id);
        if (st.available()) {
            const auto k = st.take(buf, n);
            buffered_ -= k;
            return k;
        }
        if (st.fin || eof_) return 0;
        return std::nullopt;
    }
    std::size_t try_write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        if (stream(id).fin || eof_) closed("smux: stream closed by peer");
        const auto k = std::min<std::size_t>(n, kMaxFrame);
        carrier_->write_all(frame(kPsh, id, static_cast<const char*>(buf), k), dl);
        return k;
    }

private:
    static constexpr char kSyn = 0, kFin = 1, kPsh = 2, kNop = 3;
    static constexpr std::size_t kMaxFrame = 32768;

    Buffered& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("smux: stream closed");
        return it->second;
    }
    static std::string frame(char cmd, std::uint32_t id, const char* data, std::size_t n) {
        std::string f;
        f.reserve(8 + n);
        f.push_back(1);
        f.push_back(cmd);
        put_le16(f, static_cast<std::uint16_t>(n));
        put_le32(f, id);
        if (n) f.append(data, n);
        return f;
    }
    std::size_t parse(const char* p, std::size_t n, Deadline) override {
        if (n < 8) return 0;
        if (p[0] != 1) fail("smux: invalid protocol");
        const std::size_t len = static_cast<unsigned char>(p[2]) | (static_cast<unsigned char>(p[3]) << 8);
        if (n < 8 + len) return 0;
        const std::uint32_t id = le32(p + 4);
        auto it = streams_.find(id);
        switch (p[1]) {
        case kPsh:
            if (it != streams_.end() && len) {
                it->second.append(p + 8, len);
                buffered_ += len;
            }
            break;
        case kFin:
            if (it != streams_.end()) it->second.fin = true;
            break;
        case kSyn:
        case kNop:
            break;
        default:
            fail("smux: invalid protocol");
        }
        return 8 + len;
    }

    std::uint32_t next_ = 1;
    std::size_t buffered_ = 0;
    std::map<std::uint32_t, Buffered> streams_;
};

// hashicorp/yamux framing (metacubex/yamux DefaultConfig): 12-byte
// big-endian header [ver type flags sid length], 256 KiB stream windows.
class YamuxSession final : public FramedSession {
public:
    using FramedSession::FramedSession;

    std::uint32_t open(Deadline dl) override {
        if (!can_open()) closed("yamux: remote end is not accepting connections");
        const std::uint32_t id = next_;
        next_ += 2;
        streams_[id];
        carrier_->write_all(header(kWindowUpdate, kSyn, id, 0), dl);
        return id;
    }
    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            if (auto k = try_read(id, buf, n, dl)) return *k;
            pump(dl);
        }
    }
    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            const auto k = try_write(id, p, n, dl);
            if (!k) {
                pump(dl);
                continue;
            }
            p += k;
            n -= k;
        }
    }
    void close_stream(std::uint32_t id, Deadline dl) override {
        if (streams_.erase(id) && !eof_) carrier_->write_all(header(kWindowUpdate, kFin, id, 0), dl);
    }
    bool can_open() const override {
        return !eof_ && !go_away_ && next_ <= std::numeric_limits<std::uint32_t>::max() - 2;
    }
    std::optional<std::size_t> try_read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        auto& st = stream(id);
        if (st.available()) {
            const auto k = st.take(buf, n);
            // sendWindowUpdate: top the window up once half of it is used.
            const std::uint32_t delta = kWindow - static_cast<std::uint32_t>(st.available()) - st.recv_window;
            if (delta >= kWindow / 2 && !eof_) {
                st.recv_window += delta;
                carrier_->write_all(header(kWindowUpdate, 0, id, delta), dl);
            }
            return k;
        }
        if (st.reset) closed("yamux: stream reset");
        if (st.fin || eof_) return 0;
        return std::nullopt;
    }
    std::size_t try_write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        auto& st = stream(id);
        if (st.reset) closed("yamux: stream reset");
        if (eof_) closed("yamux: session shutdown");
        const auto k = std::min<std::size_t>(n, st.send_window);
        if (k) {
            auto f = header(kData, 0, id, static_cast<std::uint32_t>(k));
            f.append(static_cast<const char*>(buf), k);
            carrier_->write_all(f, dl);
            st.send_window -= static_cast<std::uint32_t>(k);
        }
        return k;
    }

private:
    static constexpr std::uint8_t kData = 0, kWindowUpdate = 1, kPing = 2, kGoAway = 3;
    static constexpr std::uint16_t kSyn = 1, kAck = 2, kFin = 4, kRst = 8;
    static constexpr std::uint32_t kWindow = 256 * 1024;

    struct Stream : Buffered {
        std::uint32_t send_window = kWindow;
        std::uint32_t recv_window = kWindow;
    };
    Stream& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("yamux: stream closed");
        return it->second;
    }
    static std::string header(std::uint8_t type, std::uint16_t flags, std::uint32_t id, std::uint32_t length) {
        std::string h;
        h.reserve(12);
        h.push_back(0);
        h.push_back(static_cast<char>(type));
        put_be16(h, flags);
        put_be32(h, id);
        put_be32(h, length);
        return h;
    }
    std::size_t parse(const char* p, std::size_t n, Deadline dl) override {
        if (n < 12) return 0;
        if (p[0] != 0) fail("yamux: invalid protocol version");
        const auto type = static_cast<std::uint8_t>(p[1]);
        const std::uint16_t flags = be16(p + 2);
        const std::uint32_t id = be32(p + 4);
        const std::uint32_t length = be32(p + 8);
        switch (type) {
        case kData: {
            if (length > kWindow) fail("yamux: data frame exceeds receive window");
            if (n - 12 < length) return 0;
            auto it = streams_.find(id);
            if (it != streams_.end()) {
                auto& st = it->second;
                if (length > st.recv_window) fail("yamux: receive window exceeded");
                st.recv_window -= length;
                st.append(p + 12, length);
                stream_flags(st, flags);
            }
            return 12 + length;
        }
        case kWindowUpdate: {
            auto it = streams_.find(id);
            if (it != streams_.end()) {
                if (length > std::numeric_limits<std::uint32_t>::max() - it->second.send_window)
                    fail("yamux: send window overflow");
                it->second.send_window += length;
                stream_flags(it->second, flags);
            }
            return 12;
        }
        case kPing:
            if (flags & kSyn) carrier_->write_all(header(kPing, kAck, 0, length), dl);
            return 12;
        case kGoAway:
            go_away_ = true;
            return 12;
        default:
            fail("yamux: invalid message type");
        }
    }
    static void stream_flags(Stream& st, std::uint16_t flags) {
        if (flags & kFin) st.fin = true;
        if (flags & kRst) st.reset = true;
    }

    std::uint32_t next_ = 1;
    bool go_away_ = false;
    std::map<std::uint32_t, Stream> streams_;
};

// h2mux: an HTTP/2 client over the session connection (no TLS); every
// stream is a CONNECT request to "localhost" whose bodies carry the bytes.
class H2Session final : public Session {
public:
    H2Session(StreamPtr carrier, Deadline dl) : Session(std::move(carrier)) {
        nghttp2_session_callbacks* cbs = nullptr;
        check(nghttp2_session_callbacks_new(&cbs));
        const auto cbs_guard = std::unique_ptr<nghttp2_session_callbacks, decltype(&nghttp2_session_callbacks_del)>(
            cbs, nghttp2_session_callbacks_del);
        nghttp2_session_callbacks_set_send_callback(cbs, &H2Session::on_send);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, &H2Session::on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cbs, &H2Session::on_close);
        nghttp2_session_callbacks_set_on_header_callback(cbs, &H2Session::on_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, &H2Session::on_frame);
        nghttp2_option* opt = nullptr;
        check(nghttp2_option_new(&opt));
        const auto opt_guard = std::unique_ptr<nghttp2_option, decltype(&nghttp2_option_del)>(opt, nghttp2_option_del);
        nghttp2_option_set_no_auto_window_update(opt, 1);
        check(nghttp2_session_client_new2(&session_, cbs, this, opt));
        auto guard = std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)>(session_, nghttp2_session_del);
        // x/net/http2 Transport with MaxReadFrameSize = buf.BufferSize.
        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                       {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 << 20},
                                       {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 32768}};
        check(nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 3));
        check(nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 16 << 20));
        flush(dl);
        guard.release();
    }
    ~H2Session() override { nghttp2_session_del(session_); }

    std::uint32_t open(Deadline dl) override {
        if (eof_ || draining_ || nghttp2_session_get_next_stream_id(session_) > static_cast<std::uint32_t>(INT32_MAX))
            closed("h2mux: session no longer accepts requests");
        static const std::pair<std::string, std::string> kHeaders[] = {
            {":method", "CONNECT"}, {":authority", "localhost"}, {"user-agent", "Go-http-client/2.0"}};
        nghttp2_nv nva[3];
        for (int i = 0; i < 3; ++i) {
            nva[i].name = reinterpret_cast<uint8_t*>(const_cast<char*>(kHeaders[i].first.data()));
            nva[i].namelen = kHeaders[i].first.size();
            nva[i].value = reinterpret_cast<uint8_t*>(const_cast<char*>(kHeaders[i].second.data()));
            nva[i].valuelen = kHeaders[i].second.size();
            nva[i].flags = NGHTTP2_NV_FLAG_NONE;
        }
        nghttp2_data_provider body{};
        body.read_callback = &H2Session::on_read_body;
        const int32_t id = nghttp2_submit_request(session_, nullptr, nva, 3, &body, nullptr);
        check(id);
        streams_[static_cast<std::uint32_t>(id)];
        flush(dl);
        return static_cast<std::uint32_t>(id);
    }

    std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        for (;;) {
            if (auto k = try_read(id, buf, n, dl)) return *k;
            pump(dl);
        }
    }

    void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        while (n) {
            const auto k = try_write(id, p, n, dl);
            if (!k) {
                pump(dl);
                continue;
            }
            p += k;
            n -= k;
        }
    }

    bool alive() const override { return !eof_; }
    bool can_open() const override {
        return !eof_ && !draining_ &&
               nghttp2_session_get_next_stream_id(session_) <= static_cast<std::uint32_t>(INT32_MAX) &&
               streams_.size() < nghttp2_session_get_remote_settings(session_, NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
    }
    std::optional<std::size_t> try_read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) override {
        auto& st = stream(id);
        if (st.status != 0 && st.status != 200) fail("unexpected status: " + std::to_string(st.status));
        if (st.status == 200 && st.available()) {
            const auto got = st.take(buf, n);
            if (!eof_) {
                consume(id, st, got);
                flush(dl);
            }
            return got;
        }
        if (st.fin || eof_) {
            if (st.status == 0) closed("h2mux: stream closed before the response");
            if (st.reset) closed("h2mux: stream reset");
            return 0;
        }
        return std::nullopt;
    }
    std::size_t try_write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) override {
        auto& st = stream(id);
        if (st.fin || eof_) closed("h2mux: stream closed");
        const auto sid = static_cast<int32_t>(id);
        const auto window = std::min(nghttp2_session_get_remote_window_size(session_),
                                     nghttp2_session_get_stream_remote_window_size(session_, sid));
        if (window <= 0) return 0;
        const auto queued = std::min(n, static_cast<std::size_t>(window));
        st.out.assign(static_cast<const char*>(buf), queued);
        nghttp2_session_resume_data(session_, sid);
        flush(dl);
        const auto sent = queued - st.out.size();
        st.out.clear();
        return sent;
    }

    void close_stream(std::uint32_t id, Deadline dl) override {
        auto it = streams_.find(id);
        if (it == streams_.end()) return;
        const bool open = !it->second.finished;
        if (!eof_) consume(id, it->second, it->second.available());
        streams_.erase(it);
        if (open && !eof_) {
            nghttp2_submit_rst_stream(session_, NGHTTP2_FLAG_NONE, static_cast<int32_t>(id), NGHTTP2_CANCEL);
            flush(dl);
        }
    }

private:
    struct Stream : Buffered {
        std::string out;
        int status = 0, header_status = 0;
        bool finished = false;
    };
    static void check(int rc) {
        if (rc < 0) fail(std::string("h2mux: ") + nghttp2_strerror(rc));
    }
    void consume(std::uint32_t id, const Stream& st, std::size_t n) {
        if (!n) return;
        check(st.finished ? nghttp2_session_consume_connection(session_, n)
                          : nghttp2_session_consume(session_, static_cast<int32_t>(id), n));
    }
    Stream& stream(std::uint32_t id) {
        auto it = streams_.find(id);
        if (it == streams_.end()) closed("h2mux: stream closed");
        return it->second;
    }
    Stream* find(int32_t id) {
        auto it = streams_.find(static_cast<std::uint32_t>(id));
        return it == streams_.end() ? nullptr : &it->second;
    }
    void flush(Deadline dl) {
        const int rv = nghttp2_session_send(session_);
        check(rv);
        if (!wbuf_.empty()) {
            std::string w;
            w.swap(wbuf_);
            carrier_->write_all(w, dl);
        }
    }
public:
    void pump(Deadline dl) override {
        char tmp[kReadChunk];
        const std::size_t k = carrier_->read_some(tmp, sizeof tmp, dl);
        if (k == 0) {
            eof_ = true;
            return;
        }
        const auto rv = nghttp2_session_mem_recv(session_, reinterpret_cast<const uint8_t*>(tmp), k);
        if (rv < 0) fail(std::string("h2mux: ") + nghttp2_strerror(static_cast<int>(rv)));
        flush(std::min(dl, net::after_ms(2000)));
    }

private:
    static ssize_t on_send(nghttp2_session*, const uint8_t* data, size_t len, int, void* user) {
        try {
            static_cast<H2Session*>(user)->wbuf_.append(reinterpret_cast<const char*>(data), len);
            return static_cast<ssize_t>(len);
        } catch (...) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }
    static int on_data(nghttp2_session* h2, uint8_t, int32_t id, const uint8_t* data, size_t len, void* user) {
        auto* self = static_cast<H2Session*>(user);
        try {
            if (auto* st = self->find(id)) st->append(reinterpret_cast<const char*>(data), len);
            else if (nghttp2_session_consume(h2, id, len) < 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
        } catch (...) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        return 0;
    }
    static int on_frame(nghttp2_session*, const nghttp2_frame* frame, void* user) {
        auto* self = static_cast<H2Session*>(user);
        if (frame->hd.type == NGHTTP2_GOAWAY) self->draining_ = true;
        if (frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) {
            if (auto* st = self->find(frame->hd.stream_id)) {
                if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) st->fin = true;
                if (frame->hd.type == NGHTTP2_HEADERS && st->header_status >= 200 && !st->status)
                    st->status = st->header_status;
                st->header_status = 0;
            }
        }
        return 0;
    }
    static int on_close(nghttp2_session*, int32_t id, uint32_t error, void* user) {
        if (auto* st = static_cast<H2Session*>(user)->find(id)) {
            st->fin = true;
            st->finished = true;
            if (error != NGHTTP2_NO_ERROR) st->reset = true;
        }
        return 0;
    }
    static int on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
                         const uint8_t* value, size_t valuelen, uint8_t, void* user) {
        auto* st = static_cast<H2Session*>(user)->find(frame->hd.stream_id);
        if (st && namelen == 7 && std::memcmp(name, ":status", 7) == 0) {
            int status = 0;
            std::from_chars(reinterpret_cast<const char*>(value), reinterpret_cast<const char*>(value) + valuelen,
                            status);
            // 1xx responses precede the final one.
            st->header_status = status;
        }
        return 0;
    }
    static ssize_t on_read_body(nghttp2_session*, int32_t id, uint8_t* buf, size_t length, uint32_t*,
                                nghttp2_data_source*, void* user) {
        auto* st = static_cast<H2Session*>(user)->find(id);
        if (!st || st->out.empty()) return NGHTTP2_ERR_DEFERRED;
        const std::size_t k = std::min(length, st->out.size());
        std::memcpy(buf, st->out.data(), k);
        st->out.erase(0, k);
        return static_cast<ssize_t>(k);
    }

    nghttp2_session* session_ = nullptr;
    std::string wbuf_;
    bool eof_ = false, draining_ = false;
    std::map<std::uint32_t, Stream> streams_;
};


struct StopSession {};
struct StopCarrierRead {};
struct CarrierFailure { std::exception_ptr error; };

// A failed carrier write can be partial. Distinguish that from a single
// CONNECT rejection, FIN, or RST, which must not poison the other streams.
class WatchedCarrier final : public net::Stream {
public:
    explicit WatchedCarrier(StreamPtr inner) : inner_(std::move(inner)) {}
    std::size_t read_some(void* p, std::size_t n, Deadline dl) override {
        try { return inner_->read_some(p, n, dl); }
        catch (const StopSession&) { throw; }
        catch (const StopCarrierRead&) { throw; }
        catch (...) { throw CarrierFailure{std::current_exception()}; }
    }
    void write_all(const void* p, std::size_t n, Deadline dl) override {
        try { inner_->write_all(p, n, dl); }
        catch (...) { throw CarrierFailure{std::current_exception()}; }
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
private:
    StreamPtr inner_;
};

class PooledSession final : public Session {
    enum Kind { Open, Read, Write, Close };
    struct Job {
        Job(Kind k, std::uint32_t id, Deadline dl) : kind(k), id(id), deadline(dl) {}
        Kind kind;
        std::uint32_t id;
        Deadline deadline;
        std::string buffer;
        std::size_t offset = 0;
        std::exception_ptr error;
        bool done = false, cancelled = false;
    };
    using JobPtr = std::shared_ptr<Job>;

public:
    explicit PooledSession(SessionPtr core)
        : Session(nullptr), core_(std::move(core)), address_(core_->remote_address()), can_open_(core_->can_open()),
          worker_([this] { run(); }) {}
    ~PooledSession() override {
        close();
    }

    std::uint32_t open(Deadline dl) override {
        auto j = std::make_shared<Job>(Open, 0, dl);
        await(j);
        return j->id;
    }
    std::size_t read(std::uint32_t id, void* p, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        auto j = std::make_shared<Job>(Read, id, dl);
        j->buffer.resize(std::min(n, kReadChunk));
        await(j);
        std::memcpy(p, j->buffer.data(), j->offset);
        return j->offset;
    }
    void write(std::uint32_t id, const void* p, std::size_t n, Deadline dl) override {
        if (!n) return;
        auto j = std::make_shared<Job>(Write, id, dl);
        j->buffer.assign(static_cast<const char*>(p), n);
        await(j);
    }
    void close_stream(std::uint32_t id, Deadline dl) override {
        std::lock_guard lock(mu_);
        if (stop_) return;
        jobs_.push_front(std::make_shared<Job>(Close, id, dl));
        cv_.notify_all();
    }
    void close() override {
        {
            std::lock_guard lock(mu_);
            stop_ = true;
            cv_.notify_all();
        }
        std::lock_guard join_lock(join_mu_);
        if (worker_.joinable()) worker_.join();
    }
    void interrupt(std::uint32_t id) override {
        std::lock_guard lock(mu_);
        interrupts_.insert(id);
        cv_.notify_all();
    }
    std::string remote_address() const override { return address_; }

    bool can_open() const override { return can_open_.load(); }
    bool alive() const override { return alive_.load(); }

private:
    // The public operations above use the owner; this adapter is not an
    // engine and must not be driven by a second owner.
    void pump(Deadline) override { throw std::logic_error("sing-mux: cannot pump an owned session"); }
    std::optional<std::size_t> try_read(std::uint32_t, void*, std::size_t, Deadline) override {
        throw std::logic_error("sing-mux: cannot bypass session owner");
    }
    std::size_t try_write(std::uint32_t, const void*, std::size_t, Deadline) override {
        throw std::logic_error("sing-mux: cannot bypass session owner");
    }

    void await(const JobPtr& j) {
        std::unique_lock lock(mu_);
        if (stop_) closed("sing-mux: session closed");
        if (net::Clock::now() >= j->deadline) timeout();
        jobs_.push_back(j);
        cv_.notify_all();
        if (!cv_.wait_until(lock, j->deadline, [&] { return stop_ || j->done; })) {
            j->cancelled = true;
            cv_.notify_all();
            timeout();
        }
        if (j->error) std::rethrow_exception(j->error);
        if (!j->done) closed("sing-mux: session closed");
    }

    [[noreturn]] static void timeout() {
        throw NetError(NetError::Kind::Timeout, "sing-mux: deadline exceeded");
    }

    void drop_wire(std::exception_ptr error = {}) {
        can_open_ = false;
        if (!alive_.exchange(false)) return;
        wire_error_ = std::move(error);
        try { core_->close(); } catch (...) {}
    }

    void reset(std::uint32_t id) {
        if (alive_) core_->close_stream(id, net::after_ms(500));
    }

    bool step() {
        std::list<JobPtr> batch;
        {
            std::lock_guard lock(mu_);
            if (stop_) throw StopSession{};
            jobs_.swap(batch);
        }
        bool progressed = false;
        // Ensure carrier writes which themselves need transport negotiation
        // cannot recursively enter the owner while this batch is detached.
        net::ReadCooperation no_reentry({});
        for (auto it = batch.begin(); it != batch.end();) {
            auto j = *it;
            bool done = false, timed_out = false;
            auto current = it++;
            {
                std::lock_guard lock(mu_);
                if (stop_) throw StopSession{};
            }
            try {
                bool interrupted = false;
                {
                    std::lock_guard lock(mu_);
                    timed_out = j->cancelled || net::Clock::now() >= j->deadline;
                    if (j->kind == Read && !timed_out) interrupted = interrupts_.erase(j->id) != 0;
                    if (j->kind == Close) interrupts_.erase(j->id);
                }
                if (j->kind == Close) {
                    reset(j->id);
                    done = true;
                } else if (timed_out) {
                    if (j->kind == Write && j->offset) reset(j->id);
                    timeout();
                } else if (interrupted) {
                    throw NetError(NetError::Kind::Timeout, "sing-mux: interrupted");
                } else {
                    auto dl = std::min(j->deadline, net::after_ms(2000));
                    switch (j->kind) {
                    case Open:
                        if (!alive_) closed("sing-mux: session closed");
                        j->id = core_->open(dl);
                        started_ = true;
                        done = true;
                        break;
                    case Read:
                        if (auto pending = replay_.find(j->id); pending != replay_.end()) {
                            j->offset = std::min(j->buffer.size(), pending->second.size());
                            std::memcpy(j->buffer.data(), pending->second.data(), j->offset);
                            pending->second.erase(0, j->offset);
                            if (pending->second.empty()) replay_.erase(pending);
                            done = true;
                        } else if (auto k = core_->try_read(j->id, j->buffer.data(), j->buffer.size(), dl)) {
                            j->offset = *k;
                            done = true;
                        } else if (!alive_) {
                            if (wire_error_) std::rethrow_exception(wire_error_);
                            closed("sing-mux: carrier closed");
                        }
                        break;
                    case Write: {
                        if (!alive_) closed("sing-mux: carrier closed");
                        const auto k = core_->try_write(j->id, j->buffer.data() + j->offset,
                                                        std::min<std::size_t>(j->buffer.size() - j->offset, kReadChunk), dl);
                        j->offset += k;
                        done = j->offset == j->buffer.size();
                        progressed |= k != 0;
                        break;
                    }
                    case Close: break;
                    }
                }
            } catch (const CarrierFailure& e) {
                drop_wire(e.error);
                j->error = e.error;
                done = true;
            } catch (...) {
                j->error = std::current_exception();
                done = true;
            }
            if (done) {
                bool abandon;
                {
                    std::lock_guard lock(mu_);
                    abandon = j->cancelled && !j->error;
                    j->done = true;
                    cv_.notify_all();
                }
                if (abandon) {
                    if (j->kind == Read && j->offset) replay_[j->id].insert(0, j->buffer.data(), j->offset);
                    if (j->kind == Open || j->kind == Write) {
                        try { reset(j->id); } catch (const CarrierFailure& e) { drop_wire(e.error); }
                    }
                }
                if (j->kind == Close) replay_.erase(j->id);
                batch.erase(current);
                progressed = true;
            }
        }
        can_open_ = alive_ && core_->can_open();
        {
            std::lock_guard lock(mu_);
            if (stop_) throw StopSession{};
            // Keep unfinished writes ahead of newer requests for the same
            // stream; a flow-control wait on one stream is not a queue stop.
            jobs_.splice(jobs_.begin(), batch);
        }
        return progressed;
    }

    void run() noexcept {
        try {
            // Keep the wire read suspended (not timed out) while driving
            // other streams. A partial encrypted carrier record stays on
            // the same stack until it is authenticated by its codec.
            net::ReadCooperation interleave([&] {
                step();
                if (!alive_) throw StopCarrierRead{};
            });
            for (;;) {
                const bool progressed = step();
                if (alive_ && started_ && core_->can_pump()) {
                    try {
                        core_->pump(net::Deadline::max());
                        if (!core_->alive()) drop_wire();
                    } catch (const CarrierFailure& e) {
                        drop_wire(e.error);
                    } catch (const StopSession&) {
                        throw;
                    } catch (const StopCarrierRead&) {
                        // step() already closed the failed carrier.
                    } catch (...) {
                        drop_wire(std::current_exception());
                    }
                } else if (!progressed) {
                    std::unique_lock lock(mu_);
                    if (stop_) break;
                    if (jobs_.empty()) cv_.wait(lock, [&] { return stop_ || !jobs_.empty(); });
                    else cv_.wait_for(lock, std::chrono::milliseconds(10));
                }
            }
        } catch (...) {
        }
        drop_wire();
        {
            std::lock_guard lock(mu_);
            stop_ = true;
            cv_.notify_all();
        }
    }

    SessionPtr core_;
    const std::string address_;
    std::atomic<bool> can_open_, alive_{true};
    std::mutex mu_, join_mu_;
    std::condition_variable cv_;
    std::list<JobPtr> jobs_;
    std::set<std::uint32_t> interrupts_;
    std::map<std::uint32_t, std::string> replay_;
    std::exception_ptr wire_error_;
    bool stop_ = false, started_ = false;
    std::thread worker_;
};

// ----------------------------------------------------------------- streams

class SessionStream final : public net::Stream {
public:
    SessionStream(SessionPtr session, std::uint32_t id, bool owner, std::shared_ptr<std::atomic<std::size_t>> slots = {})
        : session_(std::move(session)), id_(id), owner_(owner), slots_(std::move(slots)) {}
    ~SessionStream() override {
        try { close(); } catch (...) {}
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (closed_) closed("sing-mux: stream closed");
        return session_->read(id_, buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::lock_guard lock(write_mu_);
        if (closed_) closed("sing-mux: stream closed");
        session_->write(id_, buf, n, dl);
    }
    void close() override {
        if (closed_.exchange(true)) return;
        try {
            session_->close_stream(id_, net::after_ms(500));
        } catch (...) {
        }
        if (slots_) --*slots_;
        if (owner_) session_->close();
    }
    void interrupt() override { if (!closed_) session_->interrupt(id_); }
    std::string remote_address() const override { return session_->remote_address(); }

private:
    SessionPtr session_;
    std::uint32_t id_;
    bool owner_;
    std::shared_ptr<std::atomic<std::size_t>> slots_;
    std::atomic<bool> closed_{false};
    std::mutex write_mu_;
};

void read_status(net::Stream& s, Deadline dl) {
    unsigned char status = 0;
    if (s.read_some(&status, 1, dl) == 0) closed("sing-mux: stream closed before the response");
    if (status == 1) fail("remote error: " + read_vstring(s, dl));
    if (status != 0) fail("sing-mux: invalid response status");
}

class TcpRequestStream final : public net::Stream {
public:
    TcpRequestStream(StreamPtr inner, std::string destination)
        : inner_(std::move(inner)), destination_(std::move(destination)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        // A server-speaks-first protocol reads before writing: the request
        // has to go out for the server to answer.
        if (!request_written_.load()) {
            std::lock_guard lock(write_mu_);
            if (!request_written_) write_request(nullptr, 0, dl);
        }
        if (!response_read_) {
            read_status(*inner_, dl);
            response_read_ = true;
        }
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::lock_guard lock(write_mu_);
        if (request_written_) return inner_->write_all(buf, n, dl);
        write_request(buf, n, dl);
    }
    void close() override { inner_->close(); }
    void interrupt() override { inner_->interrupt(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    void write_request(const void* buf, std::size_t n, Deadline dl) {
        std::string request("\0\0", 2);  // flags: TCP
        request += destination_;
        if (n) request.append(static_cast<const char*>(buf), n);
        inner_->write_all(request, dl);
        request_written_ = true;
    }

    StreamPtr inner_;
    std::string destination_;
    std::mutex write_mu_;
    std::atomic<bool> request_written_{false};
    bool response_read_ = false;
};

class PacketAddrConn final : public net::PacketConn {
public:
    explicit PacketAddrConn(StreamPtr stream) : stream_(std::move(stream)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::lock_guard lock(write_mu_);
        if (n > 65535) fail("sing-mux: packet too large");
        const std::string addr = socks_addr(to.host, to.port);
        std::string out;
        if (!request_written_) {
            put_be16(out, 3);  // flags: UDP | Addr
            out += addr;       // the association's destination
        }
        out += addr;
        put_be16(out, static_cast<std::uint16_t>(n));
        out.append(static_cast<const char*>(buf), n);
        stream_->write_all(out, dl);
        request_written_ = true;
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::lock_guard lock(read_mu_);
        if (!request_written_) fail("sing-mux: packet connection read before the first send");
        if (!response_read_) {
            read_status(*stream_, dl);
            response_read_ = true;
        }
        for (;;) {
            const std::size_t need = packet_size();
            if (need && rx_.size() >= need) {
                std::size_t off = 0;
                parse_socks_addr(rx_, off, from.host, from.port);
                const std::size_t len = be16(rx_.data() + off);
                off += 2;
                const std::size_t k = std::min(n, len);
                std::memcpy(buf, rx_.data() + off, k);
                rx_.erase(0, off + len);
                return k;
            }
            char tmp[kReadChunk];
            const std::size_t k = stream_->read_some(tmp, sizeof tmp, dl);
            if (k == 0) closed("sing-mux: packet connection closed");
            rx_.append(tmp, k);
        }
    }
    void close() override { stream_->close(); }
    void interrupt() override { stream_->interrupt(); }

private:
    // Size of the first buffered packet, or 0 while its header is incomplete.
    std::size_t packet_size() const {
        if (rx_.empty()) return 0;
        std::size_t addr = 0;
        switch (static_cast<unsigned char>(rx_[0])) {
        case 1:
            addr = 7;
            break;
        case 4:
            addr = 19;
            break;
        case 3:
            if (rx_.size() < 2) return 0;
            addr = 4 + static_cast<unsigned char>(rx_[1]);
            break;
        default:
            fail("sing-mux: bad packet address type");
        }
        if (rx_.size() < addr + 2) return 0;
        return addr + 2 + be16(rx_.data() + addr);
    }

    StreamPtr stream_;
    std::string rx_;
    std::mutex write_mu_, read_mu_;
    std::atomic<bool> request_written_{false};
    bool response_read_ = false;
};

class SingMuxOutbound final : public Outbound {
public:
    SingMuxOutbound(OutboundPtr inner, Options options) : inner_(std::move(inner)), opt_(options) {
        name = inner_->name;
        server = inner_->server;
        port = inner_->port;
    }
    ~SingMuxOutbound() override {
        for (const auto& s : pool_) s->session->close();
    }
    std::string type_name() const override { return inner_->type_name(); }
    bool supports_udp() const override { return opt_.only_tcp ? inner_->supports_udp() : true; }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto destination = socks_addr(host, p);
        return tcp_request_stream(open_stream(dl), std::move(destination));
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (opt_.only_tcp) return inner_->listen_packet(dl);
        return packet_addr_conn(open_stream(dl));
    }

private:
    struct Slot {
        SessionPtr session;
        std::shared_ptr<std::atomic<std::size_t>> load;
    };
    using SlotPtr = std::shared_ptr<Slot>;

    SlotPtr new_session(Deadline dl) {
        dl = std::min(dl, net::after_ms(5000));  // mihomo DefaultTCPTimeout
        StreamPtr carrier = inner_->dial(kDestinationHost, kDestinationPort, dl);
        const bool pooled = carrier->cooperative_reads();
        carrier = protocol_stream(std::move(carrier),
                                  session_request(opt_.protocol, opt_.padding, default_padding_len()));
        if (opt_.padding) carrier = padding_stream(std::move(carrier));
        if (pooled) carrier = std::make_unique<WatchedCarrier>(std::move(carrier));
        SessionPtr session;
        try {
            session = client_session(opt_.protocol, std::move(carrier), dl);
        } catch (const CarrierFailure& e) {
            std::rethrow_exception(e.error);
        }
        if (pooled) session = std::make_shared<PooledSession>(std::move(session));
        if (opt_.brutal) {
            try {
                brutal_exchange(session, opt_.brutal_down, dl);
            } catch (...) {
                session->close();
                throw;
            }
            // Setting the TCP Brutal congestion control on the local socket
            // is skipped: sing-mux only logs that failure at debug level.
        }
        return std::make_shared<Slot>(Slot{std::move(session),
            pooled ? std::make_shared<std::atomic<std::size_t>>(1) : nullptr});
    }

    SlotPtr reserve(Deadline dl) {
        for (;;) {
            if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "sing-mux: dial deadline exceeded");
            if (unpooled_) return new_session(dl);
            std::vector<SlotPtr> retired;
            std::unique_lock lock(mu_);
            SlotPtr best;
            auto least = std::numeric_limits<std::size_t>::max();
            for (auto it = pool_.begin(); it != pool_.end();) {
                auto& slot = *it;
                if (!slot->session->alive()) {
                    retired.push_back(std::move(slot));
                    it = pool_.erase(it);
                    continue;
                }
                const auto n = slot->load->load();
                if ((slot->session->can_open() || opt_.brutal) && n < least && (!opt_.brutal || !best)) {
                    best = slot;
                    least = n;
                }
                ++it;
            }
            const bool reuse = opt_.brutal || least == 0 ||
                (opt_.max_connections > 0
                    ? (pool_.size() >= static_cast<std::uint64_t>(opt_.max_connections) ||
                       (opt_.min_streams > 0 && least < static_cast<std::uint64_t>(opt_.min_streams)))
                    : (opt_.max_streams > 0 && least < static_cast<std::uint64_t>(opt_.max_streams)));
            if (best && reuse) {
                ++*best->load;  // reserve before releasing the lock
                return best;
            }
            if (opening_) {
                cv_.wait_until(lock, dl, [&] { return !opening_; });
                continue;
            }
            opening_ = true;
            lock.unlock();
            try {
                auto slot = new_session(dl);
                lock.lock();
                if (slot->load) pool_.push_back(slot);
                else unpooled_ = true;
                opening_ = false;
                lock.unlock();
                cv_.notify_all();
                return slot;
            } catch (...) {
                if (!lock.owns_lock()) lock.lock();
                opening_ = false;
                lock.unlock();
                cv_.notify_all();
                throw;
            }
        }
    }

    StreamPtr open_stream(Deadline dl) {
        for (int attempt = 0;; ++attempt) {
            SlotPtr slot;
            std::uint32_t id = 0;
            try {
                slot = reserve(dl);
                id = slot->session->open(dl);
                return std::make_unique<SessionStream>(slot->session, id, !slot->load, slot->load);
            } catch (...) {
                if (slot) {
                    if (id) {
                        try { slot->session->close_stream(id, net::after_ms(500)); } catch (...) {}
                    }
                    if (slot->load) --*slot->load;
                    else slot->session->close();
                }
                // Like sing-mux, retry opening a bare mux stream once. The
                // destination request hasn't been sent at this point.
                if (attempt || net::Clock::now() >= dl) throw;
            }
        }
    }

    OutboundPtr inner_;
    Options opt_;
    std::atomic<bool> unpooled_{false};
    std::mutex mu_;
    std::condition_variable cv_;
    bool opening_ = false;
    std::vector<SlotPtr> pool_;
};

}  // namespace

std::uint64_t string_to_bps(const std::string& text) {
    if (text.empty()) return 0;
    constexpr std::uint64_t kMbps = 125000;
    std::uint64_t value = 0;
    const auto end = text.data() + text.size();
    const auto r = std::from_chars(text.data(), end, value);
    if (r.ec == std::errc() && r.ptr == end) {
        if (value > std::numeric_limits<std::uint64_t>::max() / kMbps) return 0;
        return value * kMbps;
    }
    static const std::regex rate(R"(^(\d+)\s*([KMGT]?)([Bb])ps$)");
    std::smatch m;
    if (!std::regex_match(text, m, rate)) return 0;
    std::uint64_t n = 1;
    if (m[2].length()) {
        const auto prefix = std::string_view("KMGT").find(m[2].str()[0]);
        for (std::size_t i = 0; i <= prefix; ++i) n *= 1000;
    }
    const auto digits = m[1].str();
    std::from_chars(digits.data(), digits.data() + digits.size(), value);  // overflow leaves 0, as ParseUint does
    n *= value;
    return m[3].str() == "b" ? n / 8 : n;
}

Options parse_options(const Opts& smux) {
    Options o;
    const std::string protocol = smux.str("protocol");
    if (protocol.empty() || protocol == "h2mux") o.protocol = kH2mux;
    else if (protocol == "smux") o.protocol = kSmux;
    else if (protocol == "yamux") o.protocol = kYamux;
    else fail("unknown protocol: " + protocol);
    o.padding = smux.boolean("padding");
    o.only_tcp = smux.boolean("only-tcp");
    o.max_connections = smux.integer("max-connections");
    o.min_streams = smux.integer("min-streams");
    o.max_streams = smux.integer("max-streams");
    const Opts brutal = smux.sub("brutal-opts");
    o.brutal = brutal.boolean("enabled");
    o.brutal_up = string_to_bps(brutal.str("up"));
    o.brutal_down = string_to_bps(brutal.str("down"));
    return o;
}

std::string session_request(Protocol protocol, bool padding, std::size_t padding_len) {
    std::string out;
    out.push_back(padding ? 1 : 0);
    out.push_back(static_cast<char>(protocol));
    if (padding) {
        out.push_back(1);
        put_be16(out, static_cast<std::uint16_t>(padding_len));
        out.append(padding_len, '\0');
    }
    return out;
}

StreamPtr protocol_stream(StreamPtr inner, std::string request) {
    return std::make_unique<ProtocolStream>(std::move(inner), std::move(request));
}

StreamPtr padding_stream(StreamPtr inner, std::function<std::size_t()> padding_len) {
    return std::make_unique<PaddingStream>(std::move(inner), std::move(padding_len));
}

SessionPtr client_session(Protocol protocol, StreamPtr carrier, Deadline dl) {
    switch (protocol) {
    case kSmux:
        return std::make_shared<SmuxSession>(std::move(carrier));
    case kYamux:
        return std::make_shared<YamuxSession>(std::move(carrier));
    case kH2mux:
        return std::make_shared<H2Session>(std::move(carrier), dl);
    }
    fail("unexpected protocol " + std::to_string(protocol));
}

StreamPtr session_stream(SessionPtr session, std::uint32_t id, bool owner) {
    return std::make_unique<SessionStream>(std::move(session), id, owner);
}

StreamPtr tcp_request_stream(StreamPtr stream, std::string destination) {
    return std::make_unique<TcpRequestStream>(std::move(stream), std::move(destination));
}

PacketConnPtr packet_addr_conn(StreamPtr stream) { return std::make_unique<PacketAddrConn>(std::move(stream)); }

std::uint64_t brutal_exchange(const SessionPtr& session, std::uint64_t receive_bps, Deadline dl) {
    const std::string prefix = "brutal exchange: ";
    try {
        const auto id = session->open(dl);
        auto conn = tcp_request_stream(session_stream(session, id, false), socks_addr(kBrutalExchangeDomain, 0));
        std::string request;
        put_be64(request, receive_bps);
        conn->write_all(request, dl);
        unsigned char ok = 0;
        conn->read_exact(&ok, 1, dl);
        if (!ok) fail("remote error: " + read_vstring(*conn, dl));
        char rate[8];
        conn->read_exact(rate, 8, dl);
        conn->close();
        return be64(rate);
    } catch (const NetError& e) {
        throw NetError(e.kind(), prefix + e.what());
    } catch (const std::exception& e) {
        fail(prefix + e.what());
    }
}

OutboundPtr wrap(OutboundPtr inner, const Options& options) {
    return std::make_unique<SingMuxOutbound>(std::move(inner), options);
}

}  // namespace ms::proxy::singmux
