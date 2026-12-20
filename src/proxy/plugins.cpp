#include "proxy/plugins.hpp"

#include <cstring>
#include <ctime>

#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/minitls.hpp"
#include "proxy/tls.hpp"
#include "proxy/tlsmirror.hpp"

namespace ms::proxy {

namespace {

// ------------------------------------------------------------ simple-obfs

class ObfsHttp final : public net::Stream {
public:
    ObfsHttp(StreamPtr s, std::string host, std::string port)
        : s_(std::move(s)), host_(std::move(host)), port_(std::move(port)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!got_response_) {
            got_response_ = true;
            read_http_head(*s_, dl, rest_);
        }
        if (pos_ < rest_.size()) {
            std::size_t k = std::min(n, rest_.size() - pos_);
            std::memcpy(buf, rest_.data() + pos_, k);
            pos_ += k;
            return k;
        }
        return s_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (sent_) {
            s_->write_all(buf, n, dl);
            return;
        }
        sent_ = true;
        std::string host = port_ == "80" ? host_ : host_ + ":" + port_;
        std::string req = "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: curl/7." +
                          std::to_string(crypto::random_u64() % 54) + "." + std::to_string(crypto::random_u64() % 2) +
                          "\r\nContent-Length: " + std::to_string(n) +
                          "\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
                          base64_encode(crypto::random_bytes(16), true, true) + "\r\nUpgrade: websocket\r\n\r\n";
        req.append(static_cast<const char*>(buf), n);
        s_->write_all(req, dl);
    }
    void close() override { s_->close(); }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    StreamPtr s_;
    std::string host_, port_;
    bool sent_ = false, got_response_ = false;
    std::string rest_;
    std::size_t pos_ = 0;
};

std::string obfs_client_hello(const std::string& data, const std::string& server) {
    std::string b;
    b.push_back(22);
    b += std::string("\x03\x01", 2);
    put_be16(b, static_cast<std::uint16_t>(212 + data.size() + server.size()));
    b.push_back(1);
    b.push_back(0);
    put_be16(b, static_cast<std::uint16_t>(208 + data.size() + server.size()));
    b += std::string("\x03\x03", 2);
    put_be32(b, static_cast<std::uint32_t>(std::time(nullptr)));
    b += crypto::random_bytes(28);
    b.push_back(32);
    b += crypto::random_bytes(32);
    static const unsigned char suites[] = {
        0x00, 0x38, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
        0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00,
        0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff, 0x01, 0x00};
    b.append(reinterpret_cast<const char*>(suites), sizeof suites);
    put_be16(b, static_cast<std::uint16_t>(79 + data.size() + server.size()));
    b += std::string("\x00\x23", 2);
    put_be16(b, static_cast<std::uint16_t>(data.size()));
    b += data;
    b += std::string("\x00\x00", 2);
    put_be16(b, static_cast<std::uint16_t>(server.size() + 5));
    put_be16(b, static_cast<std::uint16_t>(server.size() + 3));
    b.push_back(0);
    put_be16(b, static_cast<std::uint16_t>(server.size()));
    b += server;
    static const unsigned char tail[] = {
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02,                                      // ec_point
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,  // groups
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02,
        0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01,
        0x02, 0x02, 0x02, 0x03,                                                              // sigalgs
        0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00};
    b.append(reinterpret_cast<const char*>(tail), sizeof tail);
    return b;
}

class ObfsTls final : public net::Stream {
public:
    ObfsTls(StreamPtr s, std::string host) : s_(std::move(s)), host_(std::move(host)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (remain_ == 0) {
            std::string skip(first_ ? 105 : 3, '\0');
            first_ = false;
            std::size_t got = 0;
            while (got < skip.size()) {
                std::size_t k = s_->read_some(skip.data() + got, skip.size() - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("obfs-tls: truncated record");
                }
                got += k;
            }
            char lb[2];
            s_->read_exact(lb, 2, dl);
            remain_ = be16(lb);
        }
        std::size_t k = s_->read_some(buf, std::min(n, remain_), dl);
        if (k == 0) fail("obfs-tls: truncated record");
        remain_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        std::string out;
        do {
            std::size_t k = std::min<std::size_t>(n, 1 << 14);
            if (!sent_) {
                sent_ = true;
                out += obfs_client_hello(std::string(p, k), host_);
            } else {
                out += std::string("\x17\x03\x03", 3);
                put_be16(out, static_cast<std::uint16_t>(k));
                out.append(p, k);
            }
            p += k;
            n -= k;
        } while (n > 0);
        s_->write_all(out, dl);
    }
    void close() override { s_->close(); }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    StreamPtr s_;
    std::string host_;
    bool sent_ = false, first_ = true;
    std::size_t remain_ = 0;
};

// -------------------------------------------------------------- ShadowTLS

constexpr std::size_t kMaxPlain = 16384;

// Reads one TLS record (header + body).
bool read_frame(net::Stream& s, std::string& frame, Deadline dl) {
    char h[5];
    std::size_t got = 0;
    while (got < 5) {
        std::size_t k = s.read_some(h + got, 5 - got, dl);
        if (k == 0) {
            if (got == 0) return false;
            fail("shadow-tls: truncated record");
        }
        got += k;
    }
    const std::size_t len = be16(h + 3);
    frame.assign(h, 5);
    frame.resize(5 + len);
    if (len) s.read_exact(frame.data() + 5, len, dl);
    return true;
}

// HMAC-SHA1 accumulated over a byte sequence (Go's hash.Hash semantics:
// Sum does not reset).
class RunningHmac {
public:
    explicit RunningHmac(std::string key) : key_(std::move(key)) {}
    void write(std::string_view d) { data_.append(d.data(), d.size()); }
    std::string sum() const { return crypto::hmac("SHA1", key_, data_); }

private:
    std::string key_, data_;
};

// v2: everything read during the handshake feeds an HMAC.
class HashRead final : public net::Stream {
public:
    HashRead(net::Stream& s, const std::string& password) : s_(s), h_(password) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        std::size_t k = s_.read_some(buf, n, dl);
        if (k) h_.write(std::string_view(static_cast<char*>(buf), k));
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { s_.write_all(buf, n, dl); }
    void close() override {}
    std::string sum8() const { return h_.sum().substr(0, 8); }

private:
    net::Stream& s_;
    RunningHmac h_;
};

// Borrowed stream reference as a StreamPtr (the owner outlives it).
class Borrowed final : public net::Stream {
public:
    explicit Borrowed(net::Stream& s) : s_(s) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return s_.read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { s_.write_all(buf, n, dl); }
    void close() override {}

private:
    net::Stream& s_;
};

// Raw application data records (v1 after the handshake is plain; v2 wraps
// data in application data records, the first one prefixed by the hash).
class ShadowTlsData final : public net::Stream {
public:
    ShadowTlsData(StreamPtr raw, StreamPtr keepalive, bool records, std::string first_prefix)
        : raw_(std::move(raw)), keep_(std::move(keepalive)), records_(records), prefix_(std::move(first_prefix)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!records_) return raw_->read_some(buf, n, dl);
        while (remain_ == 0) {
            char h[5];
            std::size_t got = 0;
            while (got < 5) {
                std::size_t k = raw_->read_some(h + got, 5 - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("shadow-tls: truncated record");
                }
                got += k;
            }
            if (h[0] != 23) fail("shadow-tls: unexpected TLS record type: " + std::to_string(h[0]));
            remain_ = be16(h + 3);
        }
        std::size_t k = raw_->read_some(buf, std::min(n, remain_), dl);
        if (k == 0) fail("shadow-tls: truncated record");
        remain_ -= k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!records_) {
            raw_->write_all(buf, n, dl);
            return;
        }
        std::string data;
        data.swap(prefix_);
        data.append(static_cast<const char*>(buf), n);
        std::string out;
        std::size_t off = 0;
        do {
            std::size_t k = std::min(data.size() - off, kMaxPlain);
            out += std::string("\x17\x03\x03", 3);
            put_be16(out, static_cast<std::uint16_t>(k));
            out.append(data, off, k);
            off += k;
        } while (off < data.size());
        raw_->write_all(out, dl);
    }
    void close() override {
        raw_->close();
        if (keep_) keep_->close();
    }

private:
    StreamPtr raw_;
    StreamPtr keep_;
    bool records_;
    std::string prefix_;
    std::size_t remain_ = 0;
};

// v3: rewrites the server's records during the handshake (strips the
// HMAC and the XOR the server applied) and tracks authorization.
class V3Wrapper final : public net::Stream {
public:
    V3Wrapper(net::Stream& s, std::string password) : s_(s), password_(std::move(password)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (pos_ >= pending_.size()) {
            pending_.clear();
            pos_ = 0;
            std::string frame;
            if (!read_frame(s_, frame, dl)) return 0;
            if (frame[0] == 22) {
                if (frame.size() >= 11 + 32 && frame[5] == 2 && !hmac_) {
                    server_random_ = frame.substr(11, 32);
                    hmac_ = std::make_unique<RunningHmac>(password_);
                    hmac_->write(server_random_);
                    xor_key_ = crypto::sha256(password_ + server_random_);
                    tls13_ = supports_tls13(frame);
                    authorized_ = !tls13_;
                }
            } else if (frame[0] == 23) {
                authorized_ = false;
                if (frame.size() > 9 && hmac_) {
                    std::string body = frame.substr(9);
                    hmac_->write(body);
                    if (hmac_->sum().substr(0, 4) != frame.substr(5, 4))
                        fail("shadow-tls v3: HMAC mismatch, possible data corruption");
                    for (std::size_t i = 0; i < body.size(); ++i) body[i] ^= xor_key_[i % xor_key_.size()];
                    std::string nf = frame.substr(0, 5) + body;
                    nf[3] = static_cast<char>(body.size() >> 8);
                    nf[4] = static_cast<char>(body.size());
                    frame = std::move(nf);
                    authorized_ = true;
                }
            }
            pending_ = std::move(frame);
        }
        std::size_t k = std::min(n, pending_.size() - pos_);
        std::memcpy(buf, pending_.data() + pos_, k);
        pos_ += k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { s_.write_all(buf, n, dl); }
    void close() override {}

    bool authorized() const { return authorized_; }
    const std::string& server_random() const { return server_random_; }
    const RunningHmac* read_hmac() const { return hmac_.get(); }

private:
    static bool supports_tls13(const std::string& f) {
        std::size_t off = 43;  // session id length
        if (f.size() <= off) return false;
        off += 1 + static_cast<unsigned char>(f[off]) + 3;
        if (off + 2 > f.size()) return false;
        std::size_t ext_len = be16(f.data() + off);
        off += 2;
        std::size_t end = std::min(f.size(), off + ext_len);
        while (off + 4 <= end) {
            std::uint16_t t = be16(f.data() + off), l = be16(f.data() + off + 2);
            off += 4;
            if (t == 43) return l == 2 && off + 2 <= end && be16(f.data() + off) == 0x0304;
            off += l;
        }
        return false;
    }
    net::Stream& s_;
    std::string password_;
    std::string pending_;
    std::size_t pos_ = 0;
    std::string server_random_, xor_key_;
    std::unique_ptr<RunningHmac> hmac_;
    bool tls13_ = false, authorized_ = false;
};

class V3Verified final : public net::Stream {
public:
    V3Verified(StreamPtr raw, const std::string& password, const std::string& server_random, RunningHmac ignore)
        : raw_(std::move(raw)), add_(password), verify_(password), ignore_(std::move(ignore)) {
        add_.write(server_random);
        add_.write("C");
        verify_.write(server_random);
        verify_.write("S");
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ >= pending_.size()) {
            std::string frame;
            if (!read_frame(*raw_, frame, dl)) return 0;
            if (frame[0] == 21) throw NetError(NetError::Kind::Closed, "shadow-tls: remote alert");
            if (frame[0] != 23) fail("shadow-tls: unexpected TLS record type");
            if (frame.size() < 9) fail("shadow-tls: short record");
            const std::string body = frame.substr(9);
            if (use_ignore_) {
                RunningHmac probe = ignore_;
                probe.write(body);
                if (probe.sum().substr(0, 4) == frame.substr(5, 4)) {
                    ignore_ = std::move(probe);
                    continue;
                }
                use_ignore_ = false;
            }
            verify_.write(body);
            std::string tag = verify_.sum().substr(0, 4);
            verify_.write(tag);
            if (tag != frame.substr(5, 4)) fail("shadow-tls: application data verification failed");
            pending_ = body;
            pos_ = 0;
        }
        std::size_t k = std::min(n, pending_.size() - pos_);
        std::memcpy(buf, pending_.data() + pos_, k);
        pos_ += k;
        return k;
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        std::string out;
        do {
            std::size_t k = std::min(n, kMaxPlain);
            add_.write(std::string_view(p, k));
            std::string tag = add_.sum().substr(0, 4);
            add_.write(tag);
            out += std::string("\x17\x03\x03", 3);
            put_be16(out, static_cast<std::uint16_t>(4 + k));
            out += tag;
            out.append(p, k);
            p += k;
            n -= k;
        } while (n > 0);
        raw_->write_all(out, dl);
    }
    void close() override { raw_->close(); }

private:
    StreamPtr raw_;
    RunningHmac add_, verify_, ignore_;
    bool use_ignore_ = true;
    std::string pending_;
    std::size_t pos_ = 0;
};

// Owns the TCP stream and hands out references, so that the TLS engine
// and the data layer can share it.
class Holder final : public net::Stream {
public:
    explicit Holder(StreamPtr s) : s_(std::move(s)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return s_->read_some(buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { s_->write_all(buf, n, dl); }
    void close() override { s_->close(); }
    std::string remote_address() const override { return s_->remote_address(); }

private:
    StreamPtr s_;
};

}  // namespace

StreamPtr simple_obfs_tls(StreamPtr s, const std::string& host) {
    return std::make_unique<ObfsTls>(std::move(s), host);
}
StreamPtr simple_obfs_http(StreamPtr s, const std::string& host, const std::string& port) {
    return std::make_unique<ObfsHttp>(std::move(s), host, port);
}

ShadowTlsOptions parse_shadow_tls(const Opts& po, const std::string& client_fingerprint) {
    ShadowTlsOptions o;
    o.password = po.str("password");
    o.host = po.str("host");
    o.fingerprint = po.str("fingerprint");
    o.certificate = load_pem_option(po.str("certificate"));
    o.private_key = load_pem_option(po.str("private-key"));
    o.skip_verify = po.boolean("skip-cert-verify");
    o.version = static_cast<int>(po.integer("version", 2));
    if (o.version == 0) o.version = 2;
    if (po.has("alpn")) o.alpn = po.list("alpn");
    o.client_fingerprint = client_fingerprint;
    return o;
}

StreamPtr shadow_tls_client(StreamPtr s, const ShadowTlsOptions& o, Deadline dl) {
    if (o.version < 1 || o.version > 3) fail("shadow-tls: unknown version " + std::to_string(o.version));
    auto holder = std::make_unique<Holder>(std::move(s));
    net::Stream& raw = *holder;
    if (o.version == 3) {
        auto wrapper = std::make_unique<V3Wrapper>(raw, o.password);
        V3Wrapper* w = wrapper.get();
        MiniTlsOptions m;
        m.sni = o.host;
        m.alpn = o.alpn;
        m.verify = !o.skip_verify;
        m.pin_sha256 = o.fingerprint;
        const std::string password = o.password;
        m.session_id = [password](const std::string& hello, const std::string&, const std::string&,
                                  const std::string&) {
            std::string sid = crypto::random_bytes(28) + std::string(4, '\0');
            std::string h = hello;
            h.replace(39, 32, sid);
            std::string tag = crypto::hmac("SHA1", password, h).substr(0, 4);
            sid.replace(28, 4, tag);
            return sid;
        };
        StreamPtr tls = minitls_client(std::move(wrapper), m, dl);
        if (!w->authorized() || !w->read_hmac()) fail("shadow-tls: traffic hijacked");
        RunningHmac ignore = *w->read_hmac();
        std::string sr = w->server_random();
        auto data = std::make_unique<V3Verified>(std::move(holder), o.password, sr, std::move(ignore));
        tls.reset();  // the TLS session only served the handshake
        return data;
    }
    net::TlsOptions t;
    t.sni = o.host;
    t.verify = !o.skip_verify;
    t.alpn_list = o.alpn;
    t.pin_sha256 = o.fingerprint;
    t.cert_pem = o.certificate;
    t.key_pem = o.private_key;
    t.record_at_a_time = true;
    if (o.version == 1) {
        t.tls12_max = true;
        StreamPtr tls = net::tls_client(std::make_unique<Borrowed>(raw), t, dl);
        tls.reset();
        return std::make_unique<ShadowTlsData>(std::move(holder), nullptr, false, std::string());
    }
    auto hr = std::make_unique<HashRead>(raw, o.password);
    HashRead* h = hr.get();
    StreamPtr tls = net::tls_client(std::move(hr), t, dl);
    std::string prefix = h->sum8();
    tls.reset();
    return std::make_unique<ShadowTlsData>(std::move(holder), nullptr, true, std::move(prefix));
}

RestlsOptions parse_restls(const Opts& po, const std::string& client_fingerprint) {
    RestlsOptions o;
    o.password = po.str("password");
    o.host = po.str("host");
    o.version_hint = po.str("version-hint");
    o.script = po.str("restls-script");
    o.fingerprint = po.str("fingerprint");
    o.skip_verify = po.boolean("skip-cert-verify");
    o.name_cert_verify = po.str("name-cert-verify");
    o.force_tls12 = po.boolean("force-tls12");
    o.client_fingerprint = client_fingerprint;
    return o;
}

JlsOptions parse_jls(const Opts& po) {
    JlsOptions o;
    o.host = po.str("host");
    o.username = po.str("username");
    o.password = po.str("password");
    o.alpn = po.list("alpn");
    return o;
}

KcptunOptions parse_kcptun(const Opts& po) {
    KcptunOptions o;
    o.key = po.str("key", o.key);
    o.crypt = po.str("crypt", o.crypt);
    o.mode = po.str("mode", o.mode);
    o.mtu = static_cast<int>(po.integer("mtu", o.mtu));
    o.sndwnd = static_cast<int>(po.integer("sndwnd", o.sndwnd));
    o.rcvwnd = static_cast<int>(po.integer("rcvwnd", o.rcvwnd));
    o.datashard = static_cast<int>(po.integer("datashard", o.datashard));
    o.parityshard = static_cast<int>(po.integer("parityshard", o.parityshard));
    o.nocomp = po.boolean("nocomp", o.nocomp);
    o.acknodelay = po.boolean("acknodelay", o.acknodelay);
    o.nodelay = static_cast<int>(po.integer("nodelay", o.nodelay));
    o.interval = static_cast<int>(po.integer("interval", o.interval));
    o.resend = static_cast<int>(po.integer("resend", o.resend));
    o.nc = static_cast<int>(po.integer("nc", o.nc));
    o.smuxver = static_cast<int>(po.integer("smuxver", o.smuxver));
    o.keepalive = static_cast<int>(po.integer("keepalive", o.keepalive));
    o.smuxbuf = static_cast<int>(po.integer("smuxbuf", o.smuxbuf));
    o.framesize = static_cast<int>(po.integer("framesize", o.framesize));
    o.streambuf = static_cast<int>(po.integer("streambuf", o.streambuf));
    o.conn = static_cast<int>(po.integer("conn", o.conn));
    o.autoexpire = static_cast<int>(po.integer("autoexpire", o.autoexpire));
    o.scavengettl = static_cast<int>(po.integer("scavengettl", o.scavengettl));
    o.ratelimit = static_cast<int>(po.integer("ratelimit", o.ratelimit));
    o.dscp = static_cast<int>(po.integer("dscp", o.dscp));
    o.sockbuf = static_cast<int>(po.integer("sockbuf", o.sockbuf));
    return o;
}

std::string parse_tls_security(const Opts& o, TlsConfig& tls, bool with_reality, std::string* mode_name) {
    auto sec = std::make_shared<TlsSecurity>();
    const std::string cf = o.str("client-fingerprint");
    std::vector<std::string> modes;
    const Opts st = o.sub("shadow-tls-opts");
    if (st.valid() && (!st.str("password").empty() || st.integer("version") != 0)) {
        int v = static_cast<int>(st.integer("version"));
        if (v == 0) v = 2;
        if (v < 1 || v > 3) return "shadow-tls version " + std::to_string(v) + " is not supported";
        sec->shadow_tls.password = st.str("password");
        sec->shadow_tls.version = v;
        sec->shadow_tls.client_fingerprint = cf;
        modes.push_back("ShadowTLS");
        sec->mode = "shadow-tls";
    }
    const Opts rs = o.sub("restls-opts");
    if (rs.valid() &&
        (!rs.str("password").empty() || !rs.str("version-hint").empty() || !rs.str("restls-script").empty())) {
        sec->restls = parse_restls(rs, cf);
        sec->restls.host = tls.sni;
        sec->restls.fingerprint = tls.fingerprint;
        sec->restls.name_cert_verify = o.str("name-cert-verify");
        if (const auto e = restls_check(sec->restls); !e.empty()) return e;
        modes.push_back("Restls");
        sec->mode = "restls";
    }
    const Opts js = o.sub("jls-opts");
    if (js.valid() && (!js.str("password").empty() || !js.str("username").empty())) {
        sec->jls = parse_jls(js);
        sec->jls.host = tls.sni;
        if (sec->jls.username.empty()) return "jls: username is required";
        if (sec->jls.password.empty()) return "jls: password is required";
        modes.push_back("JLS");
        sec->mode = "jls";
    }
    if (with_reality && tls.reality.enabled) modes.push_back("REALITY");
    if (modes.size() > 1) {
        std::string err = "security modes are mutually exclusive: ";
        for (std::size_t i = 0; i < modes.size(); ++i) err += (i ? ", " : "") + modes[i];
        return err;
    }
    if (mode_name) *mode_name = modes.empty() ? std::string() : modes.front();
    if (!sec->mode.empty()) tls.security = std::move(sec);
    return {};
}

StreamPtr tls_security_handshake(StreamPtr s, const TlsConfig& tls, Deadline dl) {
    const TlsSecurity& sec = *tls.security;
    if (sec.mode == "shadow-tls") {
        ShadowTlsOptions o = sec.shadow_tls;
        o.host = tls.sni;
        o.fingerprint = tls.fingerprint;
        o.certificate = tls.certificate;
        o.private_key = tls.private_key;
        o.skip_verify = tls.skip_verify;
        if (!tls.alpn.empty()) o.alpn = tls.alpn;
        return shadow_tls_client(std::move(s), o, dl);
    }
    if (sec.mode == "restls") {
        RestlsOptions o = sec.restls;
        o.host = tls.sni;
        o.alpn = tls.alpn;
        o.skip_verify = tls.skip_verify;
        o.fingerprint = tls.fingerprint;
        return restls_client(std::move(s), o, dl);
    }
    if (sec.mode == "tlsmirror") return tlsmirror::dial(std::move(s), *sec.tlsmirror, tls, sec.enrol, dl);
    JlsOptions o = sec.jls;
    o.host = tls.sni;
    o.alpn = tls.alpn;
    return jls_client(std::move(s), o, dl);
}

std::string jls_check(const JlsOptions& o) {
    if (o.host.empty()) return "jls: server name is required";
    if (o.username.empty()) return "jls: username is required";
    if (o.password.empty()) return "jls: password is required";
    return {};
}

StreamPtr jls_client(StreamPtr s, const JlsOptions& o, Deadline dl) {
    MiniTlsOptions t;
    t.sni = o.host;
    t.alpn = o.alpn.empty() ? std::vector<std::string>{"h2", "http/1.1"} : o.alpn;
    t.jls = true;
    t.jls_username = o.username;
    t.jls_password = o.password;
    return minitls_client(std::move(s), t, dl);
}

}  // namespace ms::proxy
