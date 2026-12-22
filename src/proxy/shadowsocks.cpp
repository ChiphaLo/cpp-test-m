// Shadowsocks (mihomo adapter/outbound/shadowsocks.go over
// sing-shadowsocks2): AEAD methods, Shadowsocks 2022 (SIP022 with
// extensible identity headers), legacy stream ciphers and "none", TCP and
// UDP, UDP over TCP, and the plugins (obfs, v2ray-plugin, gost-plugin,
// shadow-tls, restls, jls, kcptun).
#include <cstring>
#include <ctime>

#include "core/raw_buffer.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/minitls.hpp"
#include "proxy/mux.hpp"
#include "proxy/plugins.hpp"
#include "proxy/protocols.hpp"
#include "proxy/tls.hpp"
#include "proxy/transport.hpp"
#include "proxy/uot.hpp"
#include "net/tls.hpp"

namespace ms::proxy {

namespace {

enum class Kind { None, Aead, Aead2022, Stream };

struct Method {
    Kind kind = Kind::None;
    std::string aead;    // crypto::make_aead name
    std::string stream;  // crypto::make_stream_cipher name
    std::size_t key_len = 0;
    std::size_t salt_len = 0;
    std::vector<std::string> psk;  // 2022: identity keys..., user key last
    std::string key;               // master key (legacy methods)
};

bool lookup_method(const std::string& name_in, const std::string& password, Method& m, std::string& err) {
    const std::string name = lower(name_in);
    static const std::pair<const char*, const char*> aeads[] = {
        {"aes-128-gcm", "aes-128-gcm"},
        {"aes-192-gcm", "aes-192-gcm"},
        {"aes-256-gcm", "aes-256-gcm"},
        {"chacha20-ietf-poly1305", "chacha20-poly1305"},
        {"chacha20-poly1305", "chacha20-poly1305"},
        {"xchacha20-ietf-poly1305", "xchacha20-poly1305"},
        {"chacha8-ietf-poly1305", "chacha8-poly1305"},
        {"xchacha8-ietf-poly1305", "xchacha8-poly1305"},
        {"aes-128-ccm", "aes-128-ccm"},
        {"aes-192-ccm", "aes-192-ccm"},
        {"aes-256-ccm", "aes-256-ccm"},
        {"aes-128-gcm-siv", "aes-128-gcm-siv"},
        {"aes-256-gcm-siv", "aes-256-gcm-siv"},
    };
    for (const auto& [n, a] : aeads) {
        if (name == n) {
            m.kind = Kind::Aead;
            m.aead = a;
            m.key_len = m.salt_len = crypto::aead_key_size(a);
            m.key = crypto::evp_bytes_to_key(password, m.key_len);
            return true;
        }
    }
    static const std::pair<const char*, const char*> v2022[] = {
        {"2022-blake3-aes-128-gcm", "aes-128-gcm"},
        {"2022-blake3-aes-256-gcm", "aes-256-gcm"},
        {"2022-blake3-chacha20-poly1305", "chacha20-poly1305"},
        {"2022-blake3-chacha8-poly1305", "chacha8-poly1305"},
        {"2022-blake3-aes-128-ccm", "aes-128-ccm"},
        {"2022-blake3-aes-256-ccm", "aes-256-ccm"},
    };
    for (const auto& [n, a] : v2022) {
        if (name == n) {
            m.kind = Kind::Aead2022;
            m.aead = a;
            m.key_len = m.salt_len = crypto::aead_key_size(a);
            std::size_t start = 0;
            while (start <= password.size()) {
                std::size_t c = password.find(':', start);
                std::string part = password.substr(start, c == std::string::npos ? std::string::npos : c - start);
                std::string k = base64_decode_any(part);
                if (k.size() != m.key_len) {
                    err = "shadowsocks: bad key length, required " + std::to_string(m.key_len) + ", got " +
                          std::to_string(k.size());
                    return false;
                }
                m.psk.push_back(k);
                if (c == std::string::npos) break;
                start = c + 1;
            }
            if (m.psk.size() > 1 && m.aead.find("aes") == std::string::npos) {
                err = "shadowsocks: Shadowsocks 2022 EIH support only available in AES ciphers";
                return false;
            }
            return true;
        }
    }
    static const char* streams[] = {"aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb",
                                    "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20", "chacha20"};
    for (const char* n : streams) {
        if (name == n) {
            m.kind = Kind::Stream;
            m.stream = n;
            crypto::stream_cipher_sizes(n, m.key_len, m.salt_len);
            m.key = crypto::evp_bytes_to_key(password, m.key_len);
            return true;
        }
    }
    if (name == "none" || name == "plain" || name == "dummy") {
        m.kind = Kind::None;
        return true;
    }
    err = "shadowsocks: unsupported cipher " + name_in;
    return false;
}

void increment_le(std::string& nonce) {
    for (auto& c : nonce)
        if (++reinterpret_cast<unsigned char&>(c) != 0) break;
}

std::string session_key_2022(const std::string& psk, const std::string& salt, std::size_t len) {
    return crypto::blake3_derive_key("shadowsocks 2022 session subkey", psk + salt, len);
}

std::string legacy_subkey(const std::string& key, const std::string& salt) {
    return crypto::hkdf("SHA1", key, salt, "ss-subkey", key.size());
}

// Extensible identity headers (SIP022): one AES block per identity key.
std::string identity_headers(const Method& m, const std::string& salt) {
    std::string out;
    for (std::size_t i = 0; i + 1 < m.psk.size(); ++i) {
        std::string sub = crypto::blake3_derive_key("shadowsocks 2022 identity subkey", m.psk[i] + salt, m.key_len);
        std::string hash = crypto::blake3_hash(m.psk[i + 1], 64).substr(0, 16);
        out += crypto::aes_ecb_encrypt(sub, hash);
    }
    return out;
}

std::uint64_t now_unix() { return static_cast<std::uint64_t>(std::time(nullptr)); }

// ------------------------------------------------------ AEAD stream conn

class AeadStream final : public net::Stream {
public:
    AeadStream(StreamPtr inner, const Method& m, std::string header)
        : inner_(std::move(inner)), m_(m), header_(std::move(header)) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        auto& out = wire_;
        out.clear();
        if (!enc_) {
            if (m_.kind == Kind::Aead2022) {
                std::string request;
                std::size_t used = request_2022(request, p, n);
                out.append(request.data(), request.size());
                p += used;
                n -= used;
            } else {
                std::string salt = crypto::random_bytes(m_.salt_len);
                enc_ = crypto::make_record_aead(m_.aead, legacy_subkey(m_.key, salt));
                enc_nonce_.assign(enc_->nonce_size(), '\0');
                out.append(salt.data(), salt.size());
                std::string first = header_;
                first.append(p, n);
                chunks(out, first.data(), first.size(), dl);
                n = 0;
            }
        }
        if (n > 0) chunks(out, p, n, dl);
        if (!out.empty()) inner_->write_all(out.data(), out.size(), dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!enc_) write_all("", 0, dl);  // the request goes first
        while (pos_ >= plain_.size()) {
            plain_.clear();
            pos_ = 0;
            if (!dec_) {
                if (!read_response(dl)) return 0;
                if (pos_ < plain_.size()) break;
            }
            const auto lenc = record(18, dl);
            if (lenc.empty()) return 0;
            std::string lp;
            if (!open(lenc, lp)) fail("shadowsocks: decrypt failed");
            std::size_t clen = be16(lp.data());
            if (m_.kind != Kind::Aead2022) clen &= 0x3FFF;
            const auto payload = record(clen + 16, dl);
            if (payload.empty()) fail("shadowsocks: unexpected EOF");
            if (clen > 0 && clen <= n) {  // fits: decrypt in place for the caller
                const bool ok = dec_->open_to(static_cast<char*>(buf), dec_nonce_, payload);
                increment_le(dec_nonce_);
                if (!ok) fail("shadowsocks: decrypt failed");
                return clen;
            }
            if (!open(payload, plain_)) fail("shadowsocks: decrypt failed");
        }
        std::size_t k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ += k;
        return k;
    }

    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    std::size_t max_chunk() const { return m_.kind == Kind::Aead2022 ? 0xFFFF : 0x3FFF; }

    std::string seal(std::string_view plain) {
        std::string c = enc_->seal(enc_nonce_, plain);
        increment_le(enc_nonce_);
        return c;
    }
    bool open(std::string_view c, std::string& out) {
        bool ok = dec_->open(dec_nonce_, c, out);
        if (!ok) out.clear();
        increment_le(dec_nonce_);
        return ok;
    }

    void chunks(core::RawBuffer& out, const char* p, std::size_t n, Deadline dl) {
        while (n > 0) {
            std::size_t k = std::min(n, max_chunk());
            if (out.size() >= 64 * 1024) {
                inner_->write_all(out.data(), out.size(), dl);
                out.clear();
            }
            const std::size_t tag = enc_->overhead();
            char* record = out.extend(2 + tag + k + tag);
            const char lb[2] = {static_cast<char>(k >> 8), static_cast<char>(k)};
            enc_->seal_to(record, enc_nonce_, std::string_view(lb, 2));
            increment_le(enc_nonce_);
            enc_->seal_to(record + 2 + tag, enc_nonce_, std::string_view(p, k));
            increment_le(enc_nonce_);
            p += k;
            n -= k;
        }
    }

    std::size_t request_2022(std::string& out, const char* p, std::size_t n) {
        request_salt_ = crypto::random_bytes(m_.salt_len);
        enc_ = crypto::make_record_aead(m_.aead, session_key_2022(m_.psk.back(), request_salt_, m_.key_len));
        enc_nonce_.assign(enc_->nonce_size(), '\0');
        out = request_salt_;
        out += identity_headers(m_, request_salt_);
        std::size_t padding = 0;
        if (n < 900) padding = crypto::random_u64() % 900 + 1;
        std::size_t var_len = header_.size() + 2 + padding;
        std::size_t payload = std::min(n, 0xFFFF - var_len);
        var_len += payload;
        std::string fixed;
        fixed.push_back(0);  // HeaderTypeClient
        put_be64(fixed, now_unix());
        put_be16(fixed, static_cast<std::uint16_t>(var_len));
        out += seal(fixed);
        std::string var = header_;
        put_be16(var, static_cast<std::uint16_t>(padding));
        var += crypto::random_bytes(padding);
        var.append(p, payload);
        out += seal(var);
        return payload;
    }

    bool read_response(Deadline dl) {
        std::string salt(m_.salt_len, '\0');
        if (!read_full(salt.data(), salt.size(), dl)) return false;
        if (m_.kind == Kind::Aead2022) {
            dec_ = crypto::make_record_aead(m_.aead, session_key_2022(m_.psk.back(), salt, m_.key_len));
            dec_nonce_.assign(dec_->nonce_size(), '\0');
            std::string fixed(1 + 8 + m_.salt_len + 2 + 16, '\0');
            if (!read_full(fixed.data(), fixed.size(), dl)) fail("shadowsocks: unexpected EOF");
            std::string fp;
            if (!open(fixed, fp)) fail("shadowsocks: decrypt failed");
            if (fp[0] != 1) fail("shadowsocks: bad header type");
            const auto epoch = static_cast<std::int64_t>(be64(fp.data() + 1));
            if (std::llabs(static_cast<long long>(now_unix()) - epoch) > 30) fail("shadowsocks: bad timestamp");
            if (fp.substr(9, m_.salt_len) != request_salt_) fail("shadowsocks: bad request salt");
            const std::size_t len = be16(fp.data() + 9 + m_.salt_len);
            std::string first(len + 16, '\0');
            if (!read_full(first.data(), first.size(), dl)) fail("shadowsocks: unexpected EOF");
            if (!open(first, plain_)) fail("shadowsocks: decrypt failed");
        } else {
            dec_ = crypto::make_record_aead(m_.aead, legacy_subkey(m_.key, salt));
            dec_nonce_.assign(dec_->nonce_size(), '\0');
        }
        return true;
    }

    // Views are consumed synchronously, before the next refill. Compact
    // only when a record actually straddles the end of the buffer.
    std::string_view record(std::size_t n, Deadline dl) {
        constexpr std::size_t capacity = 128 * 1024;
        if (n > capacity) fail("shadowsocks: oversized record");
        if (!input_) input_ = std::make_unique_for_overwrite<char[]>(capacity);
        if (begin_ == end_) begin_ = end_ = 0;
        if (capacity - begin_ < n) {
            std::memmove(input_.get(), input_.get() + begin_, end_ - begin_);
            end_ -= begin_;
            begin_ = 0;
        }
        while (end_ - begin_ < n) {
            const auto got = inner_->read_some(input_.get() + end_, capacity - end_, dl);
            if (!got) {
                if (end_ == begin_) return {};
                fail("shadowsocks: unexpected EOF");
            }
            end_ += got;
        }
        const char* first = input_.get() + begin_;
        begin_ += n;
        return {first, n};
    }
    bool read_full(char* p, std::size_t n, Deadline dl) {
        auto data = record(n, dl);
        if (data.size() != n) return false;
        if (n) std::memcpy(p, data.data(), n);
        return true;
    }

    StreamPtr inner_;
    Method m_;
    std::string header_;
    crypto::AeadPtr enc_, dec_;
    std::string enc_nonce_, dec_nonce_, request_salt_;
    std::string plain_;
    core::RawBuffer wire_;
    std::unique_ptr<char[]> input_;
    std::size_t begin_ = 0, end_ = 0;
    std::size_t pos_ = 0;
};

// ------------------------------------------------- legacy stream ciphers

class CipherStream final : public net::Stream {
public:
    CipherStream(StreamPtr inner, const Method& m, std::string header)
        : inner_(std::move(inner)), m_(m), header_(std::move(header)) {}
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        std::string data;
        if (!enc_) {
            std::string iv = crypto::random_bytes(m_.salt_len);
            enc_ = crypto::make_stream_cipher(m_.stream, m_.key, iv, true);
            out = iv;
            data = header_;
        }
        data.append(static_cast<const char*>(buf), n);
        enc_->process(data.data(), data.size());
        out += data;
        inner_->write_all(out, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!enc_) write_all("", 0, dl);
        if (!dec_) {
            std::string iv(m_.salt_len, '\0');
            std::size_t got = 0;
            while (got < iv.size()) {
                std::size_t k = inner_->read_some(iv.data() + got, iv.size() - got, dl);
                if (k == 0) {
                    if (got == 0) return 0;
                    fail("shadowsocks: unexpected EOF");
                }
                got += k;
            }
            dec_ = crypto::make_stream_cipher(m_.stream, m_.key, iv, false);
        }
        std::size_t k = inner_->read_some(buf, n, dl);
        dec_->process(static_cast<char*>(buf), k);
        return k;
    }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    StreamPtr inner_;
    Method m_;
    std::string header_;
    crypto::StreamCipherPtr enc_, dec_;
};

// "none": the address goes in front of the first write.
class PlainStream final : public EarlyStream {
public:
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }
    PlainStream(StreamPtr inner, std::string header) : EarlyStream(std::move(inner)), header_(std::move(header)) {}
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) {
            std::string h;
            h.swap(header_);
            h.append(static_cast<const char*>(buf), n);
            inner_->write_all(h, dl);
            return;
        }
        inner_->write_all(buf, n, dl);
    }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) write_all("", 0, dl);
        return inner_->read_some(buf, n, dl);
    }

private:
    std::string header_;
};

StreamPtr wrap_method(StreamPtr inner, const Method& m, const std::string& addr_header) {
    switch (m.kind) {
    case Kind::Aead:
    case Kind::Aead2022:
        return std::make_unique<AeadStream>(std::move(inner), m, addr_header);
    case Kind::Stream:
        return std::make_unique<CipherStream>(std::move(inner), m, addr_header);
    case Kind::None:
        break;
    }
    return std::make_unique<PlainStream>(std::move(inner), addr_header);
}

// --------------------------------------------------------------- UDP

class SsUdp final : public net::PacketConn {
public:
    SsUdp(UdpTarget t, const Method& m) : t_(std::move(t)), m_(m) {
        if (m_.kind == Kind::Aead2022) {
            session_id_ = crypto::random_u64();
            if (m_.aead.find("aes") != std::string::npos) {
                std::string sid;
                put_be64(sid, session_id_);
                session_aead_ = crypto::make_aead(m_.aead, session_key_2022(m_.psk.back(), sid, m_.key_len));
            } else {
                packet_aead_ = crypto::make_aead(m_.aead == "chacha8-poly1305" ? "xchacha8-poly1305" : "xchacha20-poly1305",
                                                 m_.psk.front());
            }
        }
    }
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string pkt = seal(std::string(static_cast<const char*>(buf), n), to);
        t_.conn->send_to(pkt.data(), pkt.size(), t_.server, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::string tmp;
        for (;;) {
            tmp.assign(65536, '\0');
            net::Endpoint src;
            std::size_t got = t_.conn->recv_from(tmp.data(), tmp.size(), src, dl);
            tmp.resize(got);
            std::string payload;
            if (!open(tmp, payload, from)) continue;
            std::size_t k = std::min(n, payload.size());
            std::memcpy(buf, payload.data(), k);
            return k;
        }
    }
    void close() override { t_.conn->close(); }

private:
    std::string seal(const std::string& data, const net::Endpoint& to) {
        const std::string addr = socks_addr(to.host, to.port);
        switch (m_.kind) {
        case Kind::None:
            return addr + data;
        case Kind::Stream: {
            std::string iv = crypto::random_bytes(m_.salt_len);
            auto c = crypto::make_stream_cipher(m_.stream, m_.key, iv, true);
            std::string body = addr + data;
            c->process(body.data(), body.size());
            return iv + body;
        }
        case Kind::Aead: {
            std::string salt = crypto::random_bytes(m_.salt_len);
            auto a = crypto::make_aead(m_.aead, legacy_subkey(m_.key, salt));
            return salt + a->seal(std::string(a->nonce_size(), '\0'), addr + data);
        }
        case Kind::Aead2022:
            break;
        }
        std::size_t padding = 0;
        if (to.port == 53 && data.size() < 900) padding = crypto::random_u64() % (900 - data.size()) + 1;
        std::string body;
        body.push_back(0);
        put_be64(body, now_unix());
        put_be16(body, static_cast<std::uint16_t>(padding));
        body += std::string(padding, '\0');
        body += addr;
        body += data;
        std::string header;
        put_be64(header, session_id_);
        put_be64(header, packet_id_++);
        if (packet_aead_) {
            std::string nonce = crypto::random_bytes(24);
            return nonce + packet_aead_->seal(nonce, header + body);
        }
        std::string eih;
        for (std::size_t i = 0; i + 1 < m_.psk.size(); ++i) {
            std::string hash = crypto::blake3_hash(m_.psk[i + 1], 64).substr(0, 16);
            for (int j = 0; j < 16; ++j) hash[j] ^= header[j];
            eih += crypto::aes_ecb_encrypt(m_.psk[i], hash);
        }
        std::string sealed = session_aead_->seal(header.substr(4, 12), body);
        return crypto::aes_ecb_encrypt(m_.psk.front(), header) + eih + sealed;
    }

    bool open(const std::string& pkt, std::string& payload, net::Endpoint& from) {
        std::string plain;
        switch (m_.kind) {
        case Kind::None:
            plain = pkt;
            break;
        case Kind::Stream: {
            if (pkt.size() < m_.salt_len) return false;
            auto c = crypto::make_stream_cipher(m_.stream, m_.key, pkt.substr(0, m_.salt_len), false);
            plain = pkt.substr(m_.salt_len);
            c->process(plain.data(), plain.size());
            break;
        }
        case Kind::Aead: {
            if (pkt.size() < m_.salt_len + 16) return false;
            auto a = crypto::make_aead(m_.aead, legacy_subkey(m_.key, pkt.substr(0, m_.salt_len)));
            if (!a->open(std::string(a->nonce_size(), '\0'), pkt.substr(m_.salt_len), plain)) return false;
            break;
        }
        case Kind::Aead2022: {
            std::string header, body;
            if (packet_aead_) {
                if (pkt.size() < 24 + 16 + 16) return false;
                std::string all;
                if (!packet_aead_->open(pkt.substr(0, 24), pkt.substr(24), all)) return false;
                header = all.substr(0, 16);
                body = all.substr(16);
            } else {
                if (pkt.size() < 16 + 16) return false;
                header = crypto::aes_ecb_decrypt(m_.psk.back(), pkt.substr(0, 16));
                const std::uint64_t sid = be64(header.data());
                if (!remote_aead_ || sid != remote_sid_) {
                    remote_aead_ = crypto::make_aead(m_.aead, session_key_2022(m_.psk.back(), header.substr(0, 8), m_.key_len));
                    remote_sid_ = sid;
                }
                if (!remote_aead_->open(header.substr(4, 12), pkt.substr(16), body)) return false;
            }
            // type, timestamp, client session id, padding length, padding
            if (body.size() < 1 + 8 + 8 + 2 || body[0] != 1) return false;
            if (be64(body.data() + 9) != session_id_) return false;
            const std::size_t pad = be16(body.data() + 17);
            if (body.size() < 19 + pad) return false;
            plain = body.substr(19 + pad);
            break;
        }
        }
        std::size_t off = 0;
        if (!parse_socks_addr(plain, off, from.host, from.port)) return false;
        payload = plain.substr(off);
        return true;
    }

    UdpTarget t_;
    Method m_;
    std::uint64_t session_id_ = 0, packet_id_ = 0, remote_sid_ = 0;
    crypto::AeadPtr session_aead_, packet_aead_, remote_aead_;
};

// -------------------------------------------------------------- outbound

struct PluginConfig {
    std::string mode;  // obfs-tls, obfs-http, v2ray, gost, shadow-tls, restls, jls, kcptun
    std::string host;
    std::string path;
    bool tls = false;
    bool mux = false;
    TlsConfig tlscfg;
    Headers headers;
    bool v2ray_http_upgrade = false, v2ray_http_upgrade_fast_open = false;
    ShadowTlsOptions shadow_tls;
    RestlsOptions restls;
    JlsOptions jls;
    KcptunOptions kcptun;
};

class SsOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Shadowsocks"; }
    bool supports_udp() const override { return udp; }

    StreamPtr open(Deadline dl) {
        if (plugin.mode == "kcptun") return kcptun_dial(plugin.kcptun, server, port, opts, dl);
        StreamPtr s = dial_server(server, port, dl, opts);
        if (plugin.mode == "obfs-tls") return simple_obfs_tls(std::move(s), plugin.host);
        if (plugin.mode == "obfs-http") return simple_obfs_http(std::move(s), plugin.host, std::to_string(port));
        if (plugin.mode == "v2ray" || plugin.mode == "gost") {
            WsOptions w;
            w.host = plugin.host;
            w.port = std::to_string(port);
            w.path = plugin.path;
            w.headers = plugin.headers;
            w.v2ray_http_upgrade = plugin.v2ray_http_upgrade;
            w.v2ray_http_upgrade_fast_open = plugin.v2ray_http_upgrade_fast_open;
            if (plugin.tls) s = tls_handshake(std::move(s), plugin.tlscfg, dl);
            s = ws_client(std::move(s), std::move(w), dl);
            if (plugin.mux) s = plugin.mode == "v2ray" ? mux_cool_client(std::move(s)) : smux_client(std::move(s), 1, dl);
            return s;
        }
        if (plugin.mode == "shadow-tls") return shadow_tls_client(std::move(s), plugin.shadow_tls, dl);
        if (plugin.mode == "restls") return restls_client(std::move(s), plugin.restls, dl);
        if (plugin.mode == "jls") return jls_client(std::move(s), plugin.jls, dl);
        return s;
    }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        return wrap_method(open(dl), method, socks_addr(host, p));
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        if (uot) {
            const bool v2 = uot_version == 2;
            StreamPtr s = wrap_method(open(dl), method, socks_addr(uot_destination(v2), 0));
            return std::make_unique<UotPacketConn>(std::move(s), v2);
        }
        return std::make_unique<SsUdp>(open_udp_to(server, port, dl, opts), method);
    }

    Opts opts;
    Method method;
    PluginConfig plugin;
    bool udp = false, uot = false;
    int uot_version = 1;
};

bool parse_plugin(const Opts& o, SsOutbound& ob, std::string& err) {
    const std::string plugin = o.str("plugin");
    const Opts po = o.sub("plugin-opts");
    PluginConfig& pc = ob.plugin;
    if (plugin.empty()) return true;
    if (plugin == "obfs") {
        const std::string mode = po.str("mode");
        if (mode != "tls" && mode != "http") {
            err = "ss obfs mode error: " + mode;
            return false;
        }
        pc.mode = "obfs-" + mode;
        pc.host = po.str("host", "bing.com");
        return true;
    }
    if (plugin == "v2ray-plugin" || plugin == "gost-plugin") {
        if (po.str("mode") != "websocket") {
            err = "ss obfs mode error: " + po.str("mode");
            return false;
        }
        pc.mode = plugin == "v2ray-plugin" ? "v2ray" : "gost";
        pc.host = po.str("host", "bing.com");
        pc.path = po.str("path", "/");
        pc.mux = po.boolean("mux", true);
        pc.tls = po.boolean("tls");
        for (const auto& [k, v] : po.map("headers")) pc.headers.emplace_back(k, v);
        pc.v2ray_http_upgrade = po.boolean("v2ray-http-upgrade");
        pc.v2ray_http_upgrade_fast_open = po.boolean("v2ray-http-upgrade-fast-open");
        if (pc.tls) {
            pc.tlscfg = parse_tls(po, pc.host, "host");
            pc.tlscfg.enabled = true;
            pc.tlscfg.sni = pc.host;
            for (const auto& [k, v] : pc.headers)
                if (lower(k) == "host") pc.tlscfg.sni = v;
            pc.tlscfg.alpn = {"http/1.1"};
        }
        return true;
    }
    if (plugin == "shadow-tls") {
        pc.mode = "shadow-tls";
        pc.shadow_tls = parse_shadow_tls(po, o.str("client-fingerprint"));
        return true;
    }
    if (plugin == "restls") {
        pc.mode = "restls";
        pc.restls = parse_restls(po, o.str("client-fingerprint"));
        if (const auto e = restls_check(pc.restls); !e.empty()) {
            err = "ss " + ob.addr() + " initialize restls-plugin error: " + e;
            return false;
        }
        return true;
    }
    if (plugin == "jls") {
        pc.mode = "jls";
        pc.jls = parse_jls(po);
        if (const auto e = jls_check(pc.jls); !e.empty()) {
            err = "ss " + ob.addr() + " initialize jls-plugin error: " + e;
            return false;
        }
        return true;
    }
    if (plugin == "kcptun") {
        pc.mode = "kcptun";
        pc.kcptun = parse_kcptun(po);
        ob.uot = true;  // mihomo: kcptun must use UDP over TCP
        return true;
    }
    err = "ss: unsupported plugin " + plugin;
    return false;
}

}  // namespace

StreamPtr ss_aead_stream(StreamPtr inner, const std::string& method, const std::string& key) {
    Method m;
    m.kind = Kind::Aead;
    m.aead = method == "chacha20-ietf-poly1305" ? "chacha20-poly1305" : method;
    m.key_len = m.salt_len = crypto::aead_key_size(m.aead);
    m.key = key;
    if (m.key_len == 0) fail("shadowsocks: unsupported cipher " + method);
    return std::make_unique<AeadStream>(std::move(inner), m, std::string());
}

OutboundPtr make_shadowsocks(const Opts& o, std::string& err) {
    auto ob = std::make_unique<SsOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    if (!lookup_method(o.str("cipher"), o.str("password"), ob->method, err)) return nullptr;
    ob->udp = o.boolean("udp");
    ob->uot = o.boolean("udp-over-tcp");
    if (!parse_plugin(o, *ob, err)) return nullptr;
    const auto v = o.integer("udp-over-tcp-version");
    if (v != 0 && v != 1 && v != 2) {
        err = "ss: unknown udp over tcp protocol version: " + std::to_string(v);
        return nullptr;
    }
    ob->uot_version = v == 2 ? 2 : 1;
    return ob;
}

}  // namespace ms::proxy
