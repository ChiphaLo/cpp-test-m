// Miu outbound (mihomo adapter/outbound/miu.go, transport/miu).
//
// A lane is a TCP connection with TLS 1.3 on it, authenticated by
// sha256(psk). It carries one stream at a time: OPEN with the destination,
// DATA both ways and END for each direction, in frames inside the outer TLS.
// The first packets of the uplink are cut into TLS records of the lengths the
// padding scheme gives, the last one filled with a PAD frame.
//
// mihomo pools lanes and reuses them for later streams; a speed test opens
// one stream per connection, so each dial gets a lane of its own and closes
// it with the stream. Raw segments (inner TLS 1.3 bytes sent outside the
// outer TLS) need access to Go's TLS buffers: this client declares raw=0, as
// mihomo does when they are unusable, and the server then never sends any.
// UDP is UoT v2 on a stream of its own.
#include "proxy/miu.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "proxy/tls.hpp"
#include "proxy/uot.hpp"

namespace ms::proxy {
namespace miu {

const char kDefaultPaddingScheme[] =
    "stop=8\n"
    "0=30-30\n"
    "1=100-400\n"
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n"
    "4=500-1000\n"
    "5=500-1000\n"
    "6=500-1000\n"
    "7=500-1000";

namespace {

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }

std::string_view trim(std::string_view s) {
    while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
    return s;
}

std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    for (;;) {
        const auto pos = s.find(sep);
        out.push_back(s.substr(0, pos));
        if (pos == std::string_view::npos) return out;
        s.remove_prefix(pos + 1);
    }
}

// strconv.Atoi: optional sign, decimal digits, within int64.
std::optional<std::int64_t> atoi(std::string_view s) {
    if (s.empty()) return std::nullopt;
    const bool neg = s[0] == '-';
    if (s[0] == '+' || s[0] == '-') s.remove_prefix(1);
    if (s.empty()) return std::nullopt;
    std::int64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        if (v > (INT64_MAX - (c - '0')) / 10) return std::nullopt;
        v = v * 10 + (c - '0');
    }
    return neg ? -v : v;
}

// strconv.ParseUint(s, 10, 32): digits only.
std::optional<std::uint32_t> parse_u32(std::string_view s) {
    if (s.empty()) return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
        if (v > UINT32_MAX) return std::nullopt;
    }
    return static_cast<std::uint32_t>(v);
}

}  // namespace

std::map<std::string, std::string> parse_kv(std::string_view text) {
    std::map<std::string, std::string> m;
    for (auto line : split(text, '\n')) {
        line = trim(line);
        const auto eq = line.find('=');
        if (eq != std::string_view::npos) m[std::string(line.substr(0, eq))] = std::string(line.substr(eq + 1));
    }
    return m;
}

SchemePtr parse_padding_scheme(const std::string& text) {
    auto m = parse_kv(text);
    if (m.empty()) return nullptr;
    const auto it = m.find("stop");
    const auto stop = parse_u32(trim(it == m.end() ? std::string_view() : std::string_view(it->second)));
    if (!stop) return nullptr;
    auto p = std::make_shared<PaddingScheme>();
    p->raw = text;
    p->md5 = crypto::hex(crypto::md5(text));
    p->stop = *stop;
    p->scheme = std::move(m);
    return p;
}

SchemePtr default_scheme() {
    static const SchemePtr p = parse_padding_scheme(kDefaultPaddingScheme);
    return p;
}

std::vector<int> PaddingScheme::sizes(std::uint32_t pkt) const {
    std::vector<int> out;
    const auto it = scheme.find(std::to_string(pkt));
    if (it == scheme.end()) return out;
    for (auto r : split(it->second, ',')) {
        r = trim(r);
        if (r == "c") {
            out.push_back(kCheckMark);
            continue;
        }
        const auto dash = r.find('-');
        if (dash == std::string_view::npos) continue;
        auto lo = atoi(r.substr(0, dash)), hi = atoi(r.substr(dash + 1));
        if (!lo || !hi) continue;
        if (*lo > *hi) std::swap(lo, hi);
        if (*lo <= 0 || *hi > INT32_MAX) continue;
        if (*lo == *hi) {
            out.push_back(static_cast<int>(*lo));
            continue;
        }
        out.push_back(static_cast<int>(*lo + static_cast<std::int64_t>(crypto::random_u64() %
                                                                         static_cast<std::uint64_t>(*hi - *lo))));
    }
    return out;
}

std::uint16_t PaddingScheme::padding0() const {
    const auto s = sizes(0);
    if (!s.empty() && s[0] != kCheckMark && s[0] <= 0xffff) return static_cast<std::uint16_t>(s[0]);
    return 30;
}

std::string psk_token(std::string_view psk) {
    psk = trim(psk);
    if (psk.size() < 16) fail("miu: psk too short (need at least 16 characters)");
    return crypto::sha256(psk);
}

std::string frame(unsigned char type, std::string_view payload) {
    std::string f;
    f.reserve(kFrameHead + payload.size());
    f.push_back(static_cast<char>(type));
    put_be16(f, static_cast<std::uint16_t>(payload.size()));
    f.append(payload);
    return f;
}

void append_data(std::string& dst, std::string_view p) {
    while (!p.empty()) {
        const auto k = std::min(p.size(), kMaxData);
        dst += frame(kData, p.substr(0, k));
        p.remove_prefix(k);
    }
}

std::string hello(const std::string& token, const PaddingScheme& scheme) {
    const std::uint16_t padlen = scheme.padding0();
    std::string h = token;
    put_be16(h, padlen);
    h.append(padlen, '\0');
    h += frame(kSettings, "v=2\nraw=0\npadding-md5=" + scheme.md5);
    return h;
}

std::vector<std::string> shape_packet(const PaddingScheme* scheme, std::uint32_t pkt, std::string p) {
    std::vector<std::string> out;
    std::vector<int> sizes;
    if (scheme && pkt < scheme->stop) sizes = scheme->sizes(pkt);
    std::string_view rest(p);
    for (const int size : sizes) {
        if (size == kCheckMark) {
            if (rest.empty()) break;
            continue;
        }
        if (size <= static_cast<int>(kFrameHead) || size >= 8192) break;  // broken scheme
        const auto sz = static_cast<std::size_t>(size);
        if (rest.size() > sz) {
            out.emplace_back(rest.substr(0, sz));
            rest.remove_prefix(sz);
        } else if (!rest.empty()) {
            std::string last(rest);
            if (const long pad = static_cast<long>(sz) - static_cast<long>(rest.size()) - long(kFrameHead); pad > 0)
                last += frame(kPad, std::string(static_cast<std::size_t>(pad), '\0'));
            out.push_back(std::move(last));
            rest = {};
        } else {
            out.push_back(frame(kPad, std::string(sz, '\0')));
        }
    }
    if (!rest.empty()) out.emplace_back(rest);
    return out;
}

}  // namespace miu

namespace {

using namespace miu;

// The client side of one stream on its own lane.
class MiuStream final : public net::Stream {
public:
    MiuStream(StreamPtr conn, std::string open) : conn_(std::move(conn)), open_(std::move(open)) {}
    ~MiuStream() override { close(); }

    using net::Stream::write_all;

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::lock_guard<std::timed_mutex> lk(wmu_);
        check_writable();
        const auto* p = static_cast<const char*>(buf);
        while (n > 0) {
            const std::size_t k = std::min(n, kMaxBatch);
            send_packet(std::string_view(p, k), dl);
            p += k;
            n -= k;
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        std::lock_guard<std::mutex> lk(rmu_);
        if (!conn_) fail("miu: closed stream");
        if (n == 0) return 0;
        {
            // A protocol in which the server speaks first must not wait for
            // the client: OPEN goes out alone (mihomo does so after 10 ms).
            std::lock_guard<std::timed_mutex> wl(wmu_);
            if (!opened_ && !broken_) send_packet({}, dl);
        }
        for (;;) {
            if (down_ended_) return 0;
            if (broken_) fail("miu: broken lane");
            if (data_left_ > 0) {
                std::size_t got;
                try {
                    got = conn_->read_some(buf, std::min(n, data_left_), dl);
                } catch (const NetError& e) {
                    if (e.kind() != NetError::Kind::Timeout) broken_ = true;
                    throw;
                }
                if (got == 0) {
                    broken_ = true;
                    throw NetError(NetError::Kind::Closed, "miu: lane closed inside a DATA frame");
                }
                data_left_ -= got;
                return got;
            }
            next_frame(dl);
        }
    }

    void close() override {
        if (!conn_ || closing_) return;
        closing_ = true;
        // Closing before both directions have ended aborts the stream:
        // RESET while the downlink runs, END when only the uplink is open.
        std::unique_lock<std::timed_mutex> wl(wmu_, std::chrono::milliseconds(500));
        if (wl.owns_lock() && opened_ && !broken_ && !up_ended_) {
            try {
                conn_->write_all(frame(down_ended_ ? kEnd : kReset), net::after(std::chrono::milliseconds(500)));
                up_ended_ = true;
            } catch (...) {
            }
        }
        conn_->close();
    }

    std::string remote_address() const override { return conn_ ? conn_->remote_address() : std::string(); }

private:
    void check_writable() {
        if (!conn_ || closing_) fail("miu: closed stream");
        if (broken_) fail("miu: broken lane");
        if (up_ended_) fail("miu: stream closed for writing");
    }

    SchemePtr scheme() {
        std::lock_guard<std::mutex> lk(smu_);
        return scheme_;
    }

    // One batch as the next "packet", preceded by OPEN if that is still to go.
    // Caller holds wmu_.
    void send_packet(std::string_view b, Deadline dl) {
        std::string frames;
        frames.reserve((opened_ ? 0 : open_.size()) + b.size() + (b.size() / kMaxData + 1) * kFrameHead);
        if (!opened_) frames = open_;
        append_data(frames, b);
        const auto sc = scheme();
        try {
            for (const auto& rec : shape_packet(sc.get(), pkt_, std::move(frames))) conn_->write_all(rec, dl);
        } catch (const NetError&) {
            // A TLS record may be half written: the lane is unusable.
            broken_ = true;
            throw;
        }
        opened_ = true;
        ++pkt_;
    }

    // Reads until `got` reaches `size`; progress survives a timeout.
    void fill(char* p, std::size_t size, std::size_t& got, Deadline dl) {
        while (got < size) {
            std::size_t k;
            try {
                k = conn_->read_some(p + got, size - got, dl);
            } catch (const NetError& e) {
                if (e.kind() != NetError::Kind::Timeout) broken_ = true;
                throw;
            }
            if (k == 0) {
                broken_ = true;
                throw NetError(NetError::Kind::Closed, "miu: lane closed by server");
            }
            got += k;
        }
    }

    // Reads up to the next DATA payload or END; handles control frames.
    void next_frame(Deadline dl) {
        for (;;) {
            fill(head_, kFrameHead, head_n_, dl);
            const unsigned char typ = static_cast<unsigned char>(head_[0]);
            const std::size_t len = be16(head_ + 1);
            if (typ == kData) {
                head_n_ = 0;
                if (len == 0) continue;
                data_left_ = len;
                return;
            }
            if (typ == kRaw) {
                broken_ = true;
                fail("miu: unexpected RAW frame");
            }
            body_.resize(len);
            fill(body_.data(), len, body_n_, dl);
            head_n_ = body_n_ = 0;
            switch (typ) {
                case kPad:
                    continue;
                case kEnd:
                    if (len != 0) {
                        broken_ = true;
                        fail("miu: bad END frame");
                    }
                    down_ended_ = true;
                    return;
                case kServerSettings:
                    continue;  // raw= and idle= concern raw segments and pooling only
                case kUpdatePadding:
                    if (auto s = parse_padding_scheme(body_)) {
                        std::lock_guard<std::mutex> lk(smu_);
                        scheme_ = std::move(s);
                    }
                    continue;
                default:
                    broken_ = true;
                    fail("miu: unexpected frame type " + std::to_string(typ));
            }
        }
    }

    StreamPtr conn_;
    const std::string open_;
    std::timed_mutex wmu_;
    std::mutex rmu_, smu_;
    SchemePtr scheme_ = default_scheme();
    std::uint32_t pkt_ = 1;
    bool opened_ = false, up_ended_ = false, down_ended_ = false;
    std::atomic<bool> broken_{false}, closing_{false};
    char head_[kFrameHead] = {};
    std::size_t head_n_ = 0, body_n_ = 0, data_left_ = 0;
    std::string body_;
};

std::string open_frame(const std::string& host, std::uint16_t port) {
    if (host.empty() || host.size() > 255) fail("miu: bad domain length");
    return frame(kOpen, socks_addr(host, port));
}

class MiuOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Miu"; }
    bool supports_udp() const override { return udp; }

    // Client.dial: the outer handshake, then the token, its padding and
    // SETTINGS in one write. Nothing is waited for.
    std::unique_ptr<MiuStream> open(std::string open_frame, Deadline dl) {
        StreamPtr s = dial_server(server, port, dl, opts);
        s = tls_handshake(std::move(s), tls, dl);
        s->write_all(hello(token, *default_scheme()), dl);
        return std::make_unique<MiuStream>(std::move(s), std::move(open_frame));
    }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        // The server does not acknowledge OPEN: an unreachable target shows
        // up as an immediate END on the first read.
        return open(open_frame(host, p), dl);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) fail("miu: UDP is disabled");
        // UoT v2, not connected: the request (isConnect 0 and the first
        // destination) leaves with the first packet, right after OPEN.
        return std::make_unique<UotPacketConn>(open(open_frame(uot_destination(true), 0), dl), true);
    }

    Opts opts;
    TlsConfig tls;
    std::string token;
    bool udp = false;
};

}  // namespace

OutboundPtr make_miu(const Opts& o, std::string& err) {
    auto ob = std::make_unique<MiuOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->udp = o.boolean("udp");
    ob->tls = parse_tls(o, ob->server, "sni");
    ob->tls.enabled = true;  // `tls` is accepted for compatibility: Miu always runs over TLS
    ob->tls.tls13_only = true;
    if (ob->tls.reality.enabled && o.str("client-fingerprint").empty()) {
        err = "miu: reality-opts needs client-fingerprint";
        return nullptr;
    }
    try {
        ob->token = psk_token(o.str("psk"));
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }
    return ob;
}

}  // namespace ms::proxy
