// AnyTLS outbound (mihomo adapter/outbound/anytls.go, transport/anytls).
//
// AnyTLS multiplexes streams over one TLS connection and shapes the first
// records with a padding scheme. A speed test opens one stream per
// connection, so each dial gets its own session (mihomo's disable-reuse
// behaviour); the frame protocol, the padding of early records and the
// version-2 handshake follow mihomo byte for byte. UDP is sing's UoT v2.
#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/plugins.hpp"
#include "proxy/protocols.hpp"
#include "proxy/tls.hpp"
#include "proxy/uot.hpp"

namespace ms::proxy {
namespace {

enum Cmd : unsigned char {
    kWaste = 0,
    kSyn = 1,
    kPsh = 2,
    kFin = 3,
    kSettings = 4,
    kAlert = 5,
    kUpdatePaddingScheme = 6,
    kSynAck = 7,
    kHeartRequest = 8,
    kHeartResponse = 9,
    kServerSettings = 10,
};

constexpr std::size_t kHeaderSize = 7;
constexpr std::size_t kMaxFrameData = 0xFFFF;
constexpr int kCheckMark = -1;

constexpr const char kDefaultScheme[] =
    "stop=8\n"
    "0=30-30\n"
    "1=100-400\n"
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n"
    "4=500-1000\n"
    "5=500-1000\n"
    "6=500-1000\n"
    "7=500-1000";

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        const auto pos = s.find(sep, start);
        out.push_back(s.substr(start, pos == std::string::npos ? std::string::npos : pos - start));
        if (pos == std::string::npos) return out;
        start = pos + 1;
    }
}

// util.StringMap: "key=value" lines.
std::map<std::string, std::string> parse_string_map(const std::string& raw) {
    std::map<std::string, std::string> m;
    for (const auto& line : split(raw, '\n')) {
        const auto eq = line.find('=');
        if (eq != std::string::npos) m[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return m;
}

// Go strconv.Atoi / ParseInt: optional sign and decimal digits only.
std::optional<std::int64_t> parse_int(const std::string& s) {
    if (s.empty()) return std::nullopt;
    std::size_t i = s[0] == '+' || s[0] == '-' ? 1 : 0;
    if (i == s.size()) return std::nullopt;
    std::int64_t v = 0;
    for (; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') return std::nullopt;
        if (v > (INT64_MAX - (s[i] - '0')) / 10) return std::nullopt;
        v = v * 10 + (s[i] - '0');
    }
    return s[0] == '-' ? -v : v;
}

class PaddingScheme {
public:
    static std::shared_ptr<const PaddingScheme> parse(const std::string& raw) {
        auto m = parse_string_map(raw);
        if (m.empty()) return nullptr;
        const auto stop = parse_int(m["stop"]);
        if (!stop) return nullptr;
        auto p = std::make_shared<PaddingScheme>();
        p->raw = raw;
        p->md5 = crypto::hex(crypto::md5(raw));
        p->stop = static_cast<std::uint32_t>(*stop);
        p->scheme = std::move(m);
        return p;
    }

    // GenerateRecordPayloadSizes: the record sizes for packet `pkt`;
    // kCheckMark stops the padding once the payload is used up.
    std::vector<int> sizes(std::uint32_t pkt) const {
        std::vector<int> out;
        const auto it = scheme.find(std::to_string(pkt));
        if (it == scheme.end()) return out;
        for (const auto& range : split(it->second, ',')) {
            const auto mm = split(range, '-');
            if (mm.size() == 2) {
                auto lo = parse_int(mm[0]), hi = parse_int(mm[1]);
                if (!lo || !hi) continue;
                if (*lo > *hi) std::swap(lo, hi);
                if (*lo <= 0 || *hi <= 0) continue;
                if (*lo == *hi) out.push_back(static_cast<int>(*lo));
                else
                    out.push_back(static_cast<int>(*lo + static_cast<std::int64_t>(
                                                             crypto::random_u64() % static_cast<std::uint64_t>(*hi - *lo))));
            } else if (range == "c") {
                out.push_back(kCheckMark);
            }
        }
        return out;
    }

    std::string raw, md5;
    std::uint32_t stop = 0;
    std::map<std::string, std::string> scheme;
};

// The scheme the server last sent, shared by later sessions of an outbound.
struct SharedScheme {
    std::shared_ptr<const PaddingScheme> get() const {
        std::lock_guard<std::mutex> lk(mu);
        return p;
    }
    void set(std::shared_ptr<const PaddingScheme> np) {
        std::lock_guard<std::mutex> lk(mu);
        p = std::move(np);
    }
    mutable std::mutex mu;
    std::shared_ptr<const PaddingScheme> p = PaddingScheme::parse(kDefaultScheme);
};

std::string frame(unsigned char cmd, std::uint32_t sid, std::string_view data = {}) {
    std::string f;
    f.reserve(kHeaderSize + data.size());
    f.push_back(static_cast<char>(cmd));
    put_be32(f, sid);
    put_be16(f, static_cast<std::uint16_t>(data.size()));
    f.append(data);
    return f;
}

// One client session carrying stream 1.
class AnyTlsStream final : public net::Stream {
public:
    AnyTlsStream(StreamPtr conn, std::shared_ptr<SharedScheme> shared, const std::string& client_metadata)
        : conn_(std::move(conn)), shared_(std::move(shared)), padding_(shared_->get()) {
        // Session.Run: the settings frame waits in the buffer.
        std::string settings = "v=2\nclient=" + client_metadata + "\npadding-md5=" + padding_->md5;
        buffer_ = frame(kSettings, 0, settings);
        // Session.OpenStream: SYN is buffered too, then buffering stops and
        // the next write (the destination) carries all three.
        buffer_ += frame(kSyn, kSid);
    }

    ~AnyTlsStream() override { close(); }

    using net::Stream::write_all;

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!conn_) fail("anytls: closed stream");
        if (n == 0) return 0;
        for (;;) {
            if (eof_) return 0;
            if (remaining_ > 0) {
                const std::size_t want = std::min<std::size_t>(n, remaining_);
                if (discard_) {
                    skip(remaining_, dl);
                    remaining_ = 0;
                    continue;
                }
                const std::size_t got = conn_->read_some(buf, want, dl);
                if (got == 0) fail("anytls: connection closed in a frame");
                remaining_ -= got;
                return got;
            }
            read_frame(dl);
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!conn_) fail("anytls: closed stream");
        if (eof_ && fin_) fail("anytls: stream closed by peer");
        const auto* p = static_cast<const char*>(buf);
        if (n == 0) {
            if (!buffer_.empty()) write_conn({}, dl);
            return;
        }
        std::string out;
        out.reserve(n + (n / kMaxFrameData + 1) * kHeaderSize);
        for (std::size_t off = 0; off < n; off += kMaxFrameData) {
            const std::size_t chunk = std::min(kMaxFrameData, n - off);
            out += frame(kPsh, kSid, std::string_view(p + off, chunk));
        }
        write_conn(std::move(out), dl);
    }

    void close() override {
        if (!conn_) return;
        if (!broken_ && !fin_) {
            // Stream.Close sends FIN; without reuse the session ends with it.
            try {
                write_conn(frame(kFin, kSid), net::after(std::chrono::milliseconds(500)));
            } catch (...) {
            }
        }
        auto c = std::move(conn_);
        c->close();
    }

    std::string remote_address() const override { return conn_ ? conn_->remote_address() : std::string(); }

private:
    static constexpr std::uint32_t kSid = 1;

    void skip(std::size_t len, Deadline dl) {
        char tmp[4096];
        while (len > 0) {
            const std::size_t k = std::min(len, sizeof tmp);
            conn_->read_exact(tmp, k, dl);
            len -= k;
        }
    }

    std::string read_body(std::size_t len, Deadline dl) {
        std::string data(len, '\0');
        if (len) conn_->read_exact(data.data(), len, dl);
        return data;
    }

    void read_frame(Deadline dl) {
        unsigned char h[kHeaderSize];
        try {
            conn_->read_exact(h, sizeof h, dl);
        } catch (const NetError& e) {
            // Without a FIN the session died under the stream (net.ErrClosed).
            broken_ = true;
            if (e.kind() == NetError::Kind::Closed) fail("anytls: session closed by server");
            throw;
        }
        const std::uint32_t sid = (std::uint32_t(h[1]) << 24) | (std::uint32_t(h[2]) << 16) |
                                  (std::uint32_t(h[3]) << 8) | std::uint32_t(h[4]);
        const std::size_t len = (std::size_t(h[5]) << 8) | h[6];
        try {
            switch (h[0]) {
                case kPsh:
                    remaining_ = len;
                    discard_ = sid != kSid;
                    break;
                case kSynAck:
                    if (len > 0) {
                        const std::string msg = read_body(len, dl);
                        if (sid == kSid) {
                            broken_ = true;
                            fail("anytls: remote: " + msg);
                        }
                    }
                    break;
                case kFin:
                    if (sid == kSid) {
                        eof_ = true;
                        fin_ = true;
                    }
                    break;
                case kWaste:
                    skip(len, dl);
                    break;
                case kSettings:
                    skip(len, dl);
                    break;
                case kAlert:
                    if (len > 0) {
                        const std::string msg = read_body(len, dl);
                        broken_ = true;
                        fail("anytls: alert from server: " + msg);
                    }
                    break;
                case kUpdatePaddingScheme:
                    if (len > 0) {
                        if (auto p = PaddingScheme::parse(read_body(len, dl))) shared_->set(std::move(p));
                    }
                    break;
                case kHeartRequest:
                    write_conn(frame(kHeartResponse, sid), dl);
                    break;
                case kServerSettings:
                    if (len > 0) {
                        auto m = parse_string_map(read_body(len, dl));
                        if (auto v = parse_int(m["v"])) peer_version_ = static_cast<int>(*v);
                    }
                    break;
                default:  // kHeartResponse and unknown commands carry nothing to read
                    break;
            }
        } catch (const NetError&) {
            broken_ = true;
            throw;
        }
    }

    // Session.writeConn: prepends the buffered control frames, then splits
    // and pads the first `stop` packets as the padding scheme says.
    void write_conn(std::string b, Deadline dl) {
        if (!buffer_.empty()) {
            b.insert(0, buffer_);
            buffer_.clear();
        }
        try {
            if (send_padding_) {
                const std::uint32_t pkt = ++pkt_counter_;
                if (pkt < padding_->stop) {
                    std::string_view rest(b);
                    for (const int l : padding_->sizes(pkt)) {
                        if (l == kCheckMark) {
                            if (rest.empty()) break;
                            continue;
                        }
                        const auto size = static_cast<std::size_t>(l);
                        if (rest.size() > size) {
                            conn_->write_all(rest.data(), size, dl);
                            rest.remove_prefix(size);
                        } else if (!rest.empty()) {
                            std::string last(rest);
                            const auto pad = static_cast<long>(size) - static_cast<long>(rest.size()) -
                                             static_cast<long>(kHeaderSize);
                            if (pad > 0) last += frame(kWaste, 0, std::string(static_cast<std::size_t>(pad), '\0'));
                            conn_->write_all(last, dl);
                            rest = {};
                        } else {
                            conn_->write_all(frame(kWaste, 0, std::string(size, '\0')), dl);
                        }
                    }
                    if (!rest.empty()) conn_->write_all(rest.data(), rest.size(), dl);
                    return;
                }
                send_padding_ = false;
            }
            if (!b.empty()) conn_->write_all(b, dl);
        } catch (const NetError&) {
            broken_ = true;
            throw;
        }
    }

    StreamPtr conn_;
    std::shared_ptr<SharedScheme> shared_;
    std::shared_ptr<const PaddingScheme> padding_;  // fixed for the session's lifetime
    std::string buffer_;
    std::uint32_t pkt_counter_ = 0;
    bool send_padding_ = true;
    std::size_t remaining_ = 0;
    bool discard_ = false;
    bool eof_ = false, fin_ = false, broken_ = false;
    int peer_version_ = 0;
};

class AnyTlsOutbound final : public Outbound {
public:
    std::string type_name() const override { return "AnyTLS"; }
    bool supports_udp() const override { return udp; }

    // Client.createOutboundTLSConnection plus Session.OpenStream.
    std::unique_ptr<AnyTlsStream> open(Deadline dl) {
        StreamPtr s = dial_server(server, port, dl, opts);
        if (security == "shadow-tls") s = shadow_tls_client(std::move(s), shadow_tls, dl);
        else if (security == "restls") s = restls_client(std::move(s), restls, dl);
        else if (security == "jls") s = jls_client(std::move(s), jls, dl);
        else s = tls_handshake(std::move(s), tls, dl);

        const auto padding = scheme->get();
        std::string auth = crypto::sha256(password);
        int pad = 0;
        if (auto sizes = padding->sizes(0); !sizes.empty()) pad = std::max(sizes[0], 0);
        put_be16(auth, static_cast<std::uint16_t>(pad));
        auth.append(static_cast<std::size_t>(pad), '\0');
        s->write_all(auth, dl);
        return std::make_unique<AnyTlsStream>(std::move(s), scheme, client_metadata);
    }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto st = open(dl);
        // Client.CreateProxy writes the destination at once; it flushes the
        // buffered settings and SYN frames with it.
        st->write_all(socks_addr(host, p), dl);
        return st;
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        StreamPtr st = dial(uot_destination(true), 0, dl);
        return std::make_unique<UotPacketConn>(std::move(st), true);
    }

    Opts opts;
    std::string password, client_metadata, security;
    TlsConfig tls;
    ShadowTlsOptions shadow_tls;
    RestlsOptions restls;
    JlsOptions jls;
    bool udp = false;
    std::shared_ptr<SharedScheme> scheme = std::make_shared<SharedScheme>();
};

}  // namespace

OutboundPtr make_anytls(const Opts& o, std::string& err) {
    auto ob = std::make_unique<AnyTlsOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->password = o.str("password");
    ob->client_metadata = o.str("client-metadata");
    ob->udp = o.boolean("udp");
    ob->tls = parse_tls(o, ob->server, "sni");
    ob->tls.enabled = true;
    ob->tls.reality = {};  // AnyTLS has no reality-opts

    const std::string cf = o.str("client-fingerprint");
    std::vector<std::string> modes;
    const Opts st = o.sub("shadow-tls-opts");
    if (st.valid() && (!st.str("password").empty() || st.integer("version") != 0)) {
        int v = static_cast<int>(st.integer("version"));
        if (v == 0) v = 2;
        if (v < 1 || v > 3) {
            err = "shadow-tls version " + std::to_string(v) + " is not supported";
            return nullptr;
        }
        auto& s = ob->shadow_tls;
        s.password = st.str("password");
        s.version = v;
        s.host = ob->tls.sni;
        s.fingerprint = ob->tls.fingerprint;
        s.certificate = ob->tls.certificate;
        s.private_key = ob->tls.private_key;
        s.client_fingerprint = cf;
        s.skip_verify = ob->tls.skip_verify;
        if (!ob->tls.alpn.empty()) s.alpn = ob->tls.alpn;
        modes.push_back("ShadowTLS");
        ob->security = "shadow-tls";
    }
    const Opts rs = o.sub("restls-opts");
    if (rs.valid() && (!rs.str("password").empty() || !rs.str("version-hint").empty() ||
                       !rs.str("restls-script").empty())) {
        ob->restls = parse_restls(rs, cf);
        // vmess.StreamTLSConn: the outer TLS options apply to Restls.
        ob->restls.host = ob->tls.sni;
        ob->restls.skip_verify = ob->tls.skip_verify;
        ob->restls.fingerprint = ob->tls.fingerprint;
        ob->restls.name_cert_verify = o.str("name-cert-verify");
        ob->restls.alpn = ob->tls.alpn;
        if (const auto e = restls_check(ob->restls); !e.empty()) {
            err = e;
            return nullptr;
        }
        modes.push_back("Restls");
        ob->security = "restls";
    }
    const Opts js = o.sub("jls-opts");
    if (js.valid() && (!js.str("password").empty() || !js.str("username").empty())) {
        ob->jls = parse_jls(js);
        ob->jls.host = ob->tls.sni;
        ob->jls.alpn = ob->tls.alpn;
        modes.push_back("JLS");
        ob->security = "jls";
    }
    if (modes.size() > 1) {
        err = "security modes are mutually exclusive: ";
        for (std::size_t i = 0; i < modes.size(); ++i) err += (i ? ", " : "") + modes[i];
        return nullptr;
    }
    return ob;
}

}  // namespace ms::proxy
