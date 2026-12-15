#include "vendors/outbound.hpp"

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cctype>
#include <cstring>

#include <arpa/inet.h>

#include "core/challenge.hpp"
#include "net/tls.hpp"
#include "net/url.hpp"
#include "vendors/mihomo_sidecar.hpp"

namespace ms::vendors {

using net::Deadline;
using net::NetError;
using net::StreamPtr;

namespace {

[[noreturn]] void proto_fail(const std::string& what) { throw NetError(NetError::Kind::Protocol, what); }

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string yaml_str(const YAML::Node& n, const char* key, const std::string& def = {}) {
    if (!n[key] || n[key].IsNull() || !n[key].IsScalar()) return def;
    return n[key].as<std::string>();
}
bool yaml_bool(const YAML::Node& n, const char* key, bool def = false) {
    if (!n[key] || !n[key].IsScalar()) return def;
    try {
        return n[key].as<bool>();
    } catch (...) {
        return def;
    }
}

class PrefixedStream final : public net::Stream {
public:
    PrefixedStream(StreamPtr inner, std::string prefix) : inner_(std::move(inner)), prefix_(std::move(prefix)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (pos_ < prefix_.size()) {
            std::size_t k = std::min(n, prefix_.size() - pos_);
            std::memcpy(buf, prefix_.data() + pos_, k);
            pos_ += k;
            return k;
        }
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { inner_->write_all(buf, n, dl); }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    StreamPtr inner_;
    std::string prefix_;
    std::size_t pos_ = 0;
};

StreamPtr connect_server(const std::string& server, std::uint16_t port, Deadline dl) {
    return net::tcp_connect(server, port, dl);
}

// --------------------------------------------------------------- SOCKS5 --

std::string read_socks_reply_addr(net::Stream& s, Deadline dl, std::string& host, std::uint16_t& port) {
    unsigned char atyp = 0;
    s.read_exact(&atyp, 1, dl);
    std::string raw(1, static_cast<char>(atyp));
    std::size_t len = 0;
    if (atyp == 1) len = 4;
    else if (atyp == 4) len = 16;
    else if (atyp == 3) {
        unsigned char l = 0;
        s.read_exact(&l, 1, dl);
        raw.push_back(static_cast<char>(l));
        len = l;
    } else proto_fail("socks5: bad address type in reply");
    std::string rest(len + 2, '\0');
    s.read_exact(rest.data(), rest.size(), dl);
    raw += rest;
    std::size_t off = 0;
    parse_socks_addr(raw, off, host, port);
    return raw;
}

void socks5_command(net::Stream& s, const std::string& user, const std::string& pass, unsigned char cmd,
                    const std::string& host, std::uint16_t port, Deadline dl, std::string* bnd_host,
                    std::uint16_t* bnd_port) {
    const bool auth = !user.empty() || !pass.empty();
    std::string hello = auth ? std::string("\x05\x02\x00\x02", 4) : std::string("\x05\x01\x00", 3);
    s.write_all(hello, dl);
    unsigned char sel[2];
    s.read_exact(sel, 2, dl);
    if (sel[0] != 5) proto_fail("socks5: bad version");
    if (sel[1] == 2) {
        std::string a;
        a.push_back(1);
        a.push_back(static_cast<char>(user.size()));
        a += user;
        a.push_back(static_cast<char>(pass.size()));
        a += pass;
        s.write_all(a, dl);
        unsigned char ar[2];
        s.read_exact(ar, 2, dl);
        if (ar[1] != 0) proto_fail("socks5: authentication failed");
    } else if (sel[1] != 0) {
        proto_fail("socks5: no acceptable authentication method");
    }
    std::string req;
    req.push_back(5);
    req.push_back(static_cast<char>(cmd));
    req.push_back(0);
    req += socks_addr(host, port);
    s.write_all(req, dl);
    unsigned char rep[3];
    s.read_exact(rep, 3, dl);
    if (rep[1] != 0) proto_fail("socks5: request rejected, code " + std::to_string(rep[1]));
    std::string bh;
    std::uint16_t bp = 0;
    read_socks_reply_addr(s, dl, bh, bp);
    if (bnd_host) *bnd_host = bh;
    if (bnd_port) *bnd_port = bp;
}

class Socks5Udp final : public net::PacketConn {
public:
    Socks5Udp(StreamPtr ctrl, net::PacketConnPtr udp, net::Endpoint relay)
        : ctrl_(std::move(ctrl)), udp_(std::move(udp)), relay_(std::move(relay)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string pkt("\x00\x00\x00", 3);
        pkt += socks_addr(to.host, to.port);
        pkt.append(static_cast<const char*>(buf), n);
        udp_->send_to(pkt.data(), pkt.size(), relay_, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::string tmp(65536, '\0');
        for (;;) {
            net::Endpoint src;
            std::size_t got = udp_->recv_from(tmp.data(), tmp.size(), src, dl);
            tmp.resize(got);
            std::size_t off = 3;
            if (got < 4 || tmp[2] != 0 || !parse_socks_addr(tmp, off, from.host, from.port)) {
                tmp.assign(65536, '\0');
                continue;
            }
            std::size_t k = std::min(n, got - off);
            std::memcpy(buf, tmp.data() + off, k);
            return k;
        }
    }
    void close() override {
        udp_->close();
        ctrl_->close();
    }

private:
    StreamPtr ctrl_;
    net::PacketConnPtr udp_;
    net::Endpoint relay_;
};

class Socks5Outbound final : public Outbound {
public:
    std::string type_name() const override { return "Socks5"; }
    bool supports_udp() const override { return udp; }
    StreamPtr open(Deadline dl) {
        StreamPtr s = connect_server(server, port, dl);
        if (tls) {
            net::TlsOptions o;
            o.sni = sni.empty() ? server : sni;
            o.verify = !skip_verify;
            s = net::tls_client(std::move(s), o, dl);
        }
        return s;
    }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        StreamPtr s = open(dl);
        socks5_command(*s, user, pass, 1, host, p, dl, nullptr, nullptr);
        return s;
    }
    net::PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        StreamPtr ctrl = open(dl);
        std::string bh;
        std::uint16_t bp = 0;
        socks5_command(*ctrl, user, pass, 3, "0.0.0.0", 0, dl, &bh, &bp);
        if (bh.empty() || bh == "0.0.0.0" || bh == "::") bh = server;
        const bool v6 = bh.find(':') != std::string::npos;
        return std::make_unique<Socks5Udp>(std::move(ctrl), net::udp_open(v6), net::Endpoint{bh, bp});
    }
    std::string user, pass, sni;
    bool tls = false, skip_verify = false, udp = false;
};

// ----------------------------------------------------------------- HTTP --

class HttpOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Http"; }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        StreamPtr s = connect_server(server, port, dl);
        if (tls) {
            net::TlsOptions o;
            o.sni = sni.empty() ? server : sni;
            o.verify = !skip_verify;
            s = net::tls_client(std::move(s), o, dl);
        }
        const std::string target = net::join_host_port(host, p);
        std::string req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";
        if (!user.empty() || !pass.empty())
            req += "Proxy-Authorization: Basic " + core::base64_std(user + ":" + pass) + "\r\n";
        for (const auto& [k, v] : headers) req += k + ": " + v + "\r\n";
        req += "\r\n";
        s->write_all(req, dl);
        std::string head;
        char buf[4096];
        std::size_t end = std::string::npos;
        while ((end = head.find("\r\n\r\n")) == std::string::npos) {
            std::size_t got = s->read_some(buf, sizeof buf, dl);
            if (got == 0) proto_fail("http proxy: connection closed");
            head.append(buf, got);
            if (head.size() > 65536) proto_fail("http proxy: response header too large");
        }
        if (head.size() < 12 || head.compare(0, 5, "HTTP/") != 0 || head.substr(9, 3) != "200")
            proto_fail("http proxy: CONNECT failed: " + head.substr(0, head.find("\r\n")));
        std::string rest = head.substr(end + 4);
        if (rest.empty()) return s;
        return prefixed_stream(std::move(s), std::move(rest));
    }
    std::string user, pass, sni;
    bool tls = false, skip_verify = false;
    std::vector<std::pair<std::string, std::string>> headers;
};

// ---------------------------------------------------------- Shadowsocks --

const EVP_CIPHER* evp_cipher(const std::string& method) {
    if (method == "aes-128-gcm") return EVP_aes_128_gcm();
    if (method == "aes-192-gcm") return EVP_aes_192_gcm();
    if (method == "aes-256-gcm") return EVP_aes_256_gcm();
    if (method == "chacha20-ietf-poly1305" || method == "chacha20-poly1305") return EVP_chacha20_poly1305();
    return nullptr;
}

constexpr std::size_t kTag = 16;
constexpr std::size_t kNonce = 12;

bool aead(bool enc, const std::string& method, const std::string& key, const unsigned char* nonce,
          const std::string& in, std::string& out) {
    const EVP_CIPHER* c = evp_cipher(method);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    bool ok = false;
    int len = 0;
    do {
        if (EVP_CipherInit_ex(ctx, c, nullptr, nullptr, nullptr, enc ? 1 : 0) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, kNonce, nullptr) != 1) break;
        if (EVP_CipherInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.data()), nonce,
                              enc ? 1 : 0) != 1)
            break;
        if (enc) {
            out.assign(in.size() + kTag, '\0');
            auto* o = reinterpret_cast<unsigned char*>(out.data());
            if (EVP_CipherUpdate(ctx, o, &len, reinterpret_cast<const unsigned char*>(in.data()),
                                 static_cast<int>(in.size())) != 1)
                break;
            int fl = 0;
            if (EVP_CipherFinal_ex(ctx, o + len, &fl) != 1) break;
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, kTag, o + in.size()) != 1) break;
            ok = true;
        } else {
            if (in.size() < kTag) break;
            const std::size_t clen = in.size() - kTag;
            out.assign(clen, '\0');
            auto* o = reinterpret_cast<unsigned char*>(out.data());
            if (EVP_CipherUpdate(ctx, o, &len, reinterpret_cast<const unsigned char*>(in.data()),
                                 static_cast<int>(clen)) != 1)
                break;
            std::string tag = in.substr(clen);
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, kTag, tag.data()) != 1) break;
            int fl = 0;
            if (EVP_CipherFinal_ex(ctx, o + len, &fl) != 1) break;
            ok = true;
        }
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

void increment_nonce(unsigned char* n) {
    for (std::size_t i = 0; i < kNonce; ++i)
        if (++n[i] != 0) break;
}

std::string random_bytes(std::size_t n) {
    std::string s(n, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(s.data()), static_cast<int>(n));
    return s;
}

class SsStream final : public net::Stream {
public:
    SsStream(StreamPtr inner, std::string method, std::string key, std::size_t salt_len)
        : inner_(std::move(inner)), method_(std::move(method)), key_(std::move(key)), salt_len_(salt_len) {}

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out;
        if (!enc_ready_) {
            std::string salt = random_bytes(salt_len_);
            enc_key_ = ss::hkdf_sha1(key_, salt, "ss-subkey", key_.size());
            out = salt;
            enc_ready_ = true;
        }
        const char* p = static_cast<const char*>(buf);
        while (n > 0) {
            std::size_t chunk = std::min<std::size_t>(n, 0x3FFF);
            std::string lenb{static_cast<char>(chunk >> 8), static_cast<char>(chunk & 0xFF)};
            std::string c1, c2;
            aead(true, method_, enc_key_, enc_nonce_, lenb, c1);
            increment_nonce(enc_nonce_);
            aead(true, method_, enc_key_, enc_nonce_, std::string(p, chunk), c2);
            increment_nonce(enc_nonce_);
            out += c1;
            out += c2;
            p += chunk;
            n -= chunk;
        }
        inner_->write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (pos_ >= plain_.size()) {
            plain_.clear();
            pos_ = 0;
            if (!dec_ready_) {
                std::string salt(salt_len_, '\0');
                std::size_t got = read_full_or_eof(salt.data(), salt.size(), dl);
                if (got == 0) return 0;
                dec_key_ = ss::hkdf_sha1(key_, salt, "ss-subkey", key_.size());
                dec_ready_ = true;
            }
            std::string lenc(2 + kTag, '\0');
            if (read_full_or_eof(lenc.data(), lenc.size(), dl) == 0) return 0;
            std::string lenp;
            if (!aead(false, method_, dec_key_, dec_nonce_, lenc, lenp)) proto_fail("shadowsocks: decrypt failed");
            increment_nonce(dec_nonce_);
            const std::size_t clen = ((static_cast<unsigned char>(lenp[0]) << 8) | static_cast<unsigned char>(lenp[1])) & 0x3FFF;
            std::string payload(clen + kTag, '\0');
            inner_->read_exact(payload.data(), payload.size(), dl);
            if (!aead(false, method_, dec_key_, dec_nonce_, payload, plain_)) proto_fail("shadowsocks: decrypt failed");
            increment_nonce(dec_nonce_);
        }
        std::size_t k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ += k;
        return k;
    }

    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

private:
    std::size_t read_full_or_eof(char* p, std::size_t n, Deadline dl) {
        std::size_t total = 0;
        while (total < n) {
            std::size_t got = inner_->read_some(p + total, n - total, dl);
            if (got == 0) {
                if (total == 0) return 0;
                proto_fail("shadowsocks: unexpected EOF");
            }
            total += got;
        }
        return total;
    }

    StreamPtr inner_;
    std::string method_, key_;
    std::size_t salt_len_;
    bool enc_ready_ = false, dec_ready_ = false;
    std::string enc_key_, dec_key_;
    unsigned char enc_nonce_[kNonce] = {};
    unsigned char dec_nonce_[kNonce] = {};
    std::string plain_;
    std::size_t pos_ = 0;
};

class SsUdp final : public net::PacketConn {
public:
    SsUdp(net::PacketConnPtr udp, net::Endpoint server, std::string method, std::string key)
        : udp_(std::move(udp)), server_(std::move(server)), method_(std::move(method)), key_(std::move(key)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string plain = socks_addr(to.host, to.port);
        plain.append(static_cast<const char*>(buf), n);
        std::string pkt = ss::seal_packet(method_, key_, plain);
        udp_->send_to(pkt.data(), pkt.size(), server_, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        for (;;) {
            std::string tmp(65536, '\0');
            net::Endpoint src;
            std::size_t got = udp_->recv_from(tmp.data(), tmp.size(), src, dl);
            tmp.resize(got);
            std::string plain;
            if (!ss::open_packet(method_, key_, tmp, plain)) continue;
            std::size_t off = 0;
            if (!parse_socks_addr(plain, off, from.host, from.port)) continue;
            std::size_t k = std::min(n, plain.size() - off);
            std::memcpy(buf, plain.data() + off, k);
            return k;
        }
    }
    void close() override { udp_->close(); }

private:
    net::PacketConnPtr udp_;
    net::Endpoint server_;
    std::string method_, key_;
};

class ShadowsocksOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Shadowsocks"; }
    bool supports_udp() const override { return udp; }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        auto s = ss::wrap_stream(connect_server(server, port, dl), method, key);
        // The target address is sent as the first payload (merged with the
        // first write by the server; sending it alone is equally valid).
        s->write_all(socks_addr(host, p), dl);
        return s;
    }
    net::PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        auto ips = net::resolve_system(server, net::Network::Tcp, dl);
        if (ips.empty()) proto_fail("shadowsocks: cannot resolve server");
        const bool v6 = ips.front().find(':') != std::string::npos;
        return std::make_unique<SsUdp>(net::udp_open(v6), net::Endpoint{ips.front(), port}, method, key);
    }
    std::string method, key;
    bool udp = false;
};

// ---------------------------------------------------------------- Trojan --

std::string sha224_hex(const std::string& s) {
    unsigned char d[SHA224_DIGEST_LENGTH];
    SHA224(reinterpret_cast<const unsigned char*>(s.data()), s.size(), d);
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (unsigned char c : d) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 15]);
    }
    return out;
}

class TrojanUdp final : public net::PacketConn {
public:
    explicit TrojanUdp(StreamPtr s) : s_(std::move(s)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string pkt = socks_addr(to.host, to.port);
        pkt.push_back(static_cast<char>((n >> 8) & 0xFF));
        pkt.push_back(static_cast<char>(n & 0xFF));
        pkt += "\r\n";
        pkt.append(static_cast<const char*>(buf), n);
        s_->write_all(pkt, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        // ATYP
        unsigned char atyp = 0;
        s_->read_exact(&atyp, 1, dl);
        std::string raw(1, static_cast<char>(atyp));
        std::size_t alen = atyp == 1 ? 4 : atyp == 4 ? 16 : 0;
        if (atyp == 3) {
            unsigned char l = 0;
            s_->read_exact(&l, 1, dl);
            raw.push_back(static_cast<char>(l));
            alen = l;
        } else if (alen == 0) {
            proto_fail("trojan: bad udp address");
        }
        std::string rest(alen + 2 + 2 + 2, '\0');
        s_->read_exact(rest.data(), rest.size(), dl);
        raw += rest.substr(0, alen + 2);
        std::size_t off = 0;
        parse_socks_addr(raw, off, from.host, from.port);
        const std::size_t len = (static_cast<unsigned char>(rest[alen + 2]) << 8) | static_cast<unsigned char>(rest[alen + 3]);
        std::string payload(len, '\0');
        s_->read_exact(payload.data(), len, dl);
        std::size_t k = std::min(n, len);
        std::memcpy(buf, payload.data(), k);
        return k;
    }
    void close() override { s_->close(); }

private:
    StreamPtr s_;
};

class TrojanOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Trojan"; }
    bool supports_udp() const override { return udp; }
    StreamPtr open(unsigned char cmd, const std::string& host, std::uint16_t p, Deadline dl) {
        net::TlsOptions o;
        o.sni = sni.empty() ? server : sni;
        o.verify = !skip_verify;
        StreamPtr s = net::tls_client(connect_server(server, port, dl), o, dl);
        std::string head = sha224_hex(password) + "\r\n";
        head.push_back(static_cast<char>(cmd));
        head += socks_addr(host, p);
        head += "\r\n";
        s->write_all(head, dl);
        return s;
    }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override { return open(1, host, p, dl); }
    net::PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        return std::make_unique<TrojanUdp>(open(3, "0.0.0.0", 0, dl));
    }
    std::string password, sni;
    bool skip_verify = false, udp = false;
};

// --------------------------------------------------------- mihomo bridge --

class SidecarOutbound final : public Outbound {
public:
    SidecarOutbound(std::shared_ptr<SidecarProcess> proc, std::string type)
        : proc_(std::move(proc)), type_(std::move(type)) {
        local_.server = "127.0.0.1";
        local_.port = proc_->port();
        local_.udp = true;
    }
    std::string type_name() const override { return type_; }
    bool supports_udp() const override { return true; }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override { return local_.dial(host, p, dl); }
    net::PacketConnPtr listen_packet(Deadline dl) override { return local_.listen_packet(dl); }

private:
    std::shared_ptr<SidecarProcess> proc_;
    std::string type_;
    Socks5Outbound local_;
};

OutboundPtr make_sidecar_outbound(const YAML::Node& node, std::string& err) {
    const std::string type = mihomo_type_name(yaml_str(node, "type"));
    if (type.empty()) {
        err = "unsupported proxy type \"" + yaml_str(node, "type") + "\"";
        return nullptr;
    }
    auto proc = start_mihomo_sidecar(node, err);
    if (!proc) return nullptr;
    return std::make_unique<SidecarOutbound>(std::move(proc), type);
}

}  // namespace

// ------------------------------------------------------------- public API --

net::PacketConnPtr Outbound::listen_packet(Deadline) {
    throw NetError(NetError::Kind::Other, type_name() + " does not support UDP");
}

std::string Outbound::addr() const { return net::join_host_port(server, port); }

net::StreamPtr prefixed_stream(net::StreamPtr inner, std::string prefix) {
    return std::make_unique<PrefixedStream>(std::move(inner), std::move(prefix));
}

void socks5_connect(net::Stream& s, const std::string& user, const std::string& pass, const std::string& host,
                    std::uint16_t port, Deadline dl) {
    socks5_command(s, user, pass, 1, host, port, dl, nullptr, nullptr);
}

std::string socks_addr(const std::string& host, std::uint16_t port) {
    std::string out;
    unsigned char b[16];
    if (inet_pton(AF_INET, host.c_str(), b) == 1) {
        out.push_back(1);
        out.append(reinterpret_cast<char*>(b), 4);
    } else if (inet_pton(AF_INET6, host.c_str(), b) == 1) {
        out.push_back(4);
        out.append(reinterpret_cast<char*>(b), 16);
    } else {
        out.push_back(3);
        out.push_back(static_cast<char>(std::min<std::size_t>(host.size(), 255)));
        out += host.substr(0, 255);
    }
    out.push_back(static_cast<char>(port >> 8));
    out.push_back(static_cast<char>(port & 0xFF));
    return out;
}

bool parse_socks_addr(const std::string& data, std::size_t& off, std::string& host, std::uint16_t& port) {
    if (off >= data.size()) return false;
    const unsigned char atyp = static_cast<unsigned char>(data[off++]);
    char text[INET6_ADDRSTRLEN];
    if (atyp == 1) {
        if (off + 6 > data.size()) return false;
        inet_ntop(AF_INET, data.data() + off, text, sizeof text);
        host = text;
        off += 4;
    } else if (atyp == 4) {
        if (off + 18 > data.size()) return false;
        inet_ntop(AF_INET6, data.data() + off, text, sizeof text);
        host = text;
        off += 16;
    } else if (atyp == 3) {
        if (off + 1 > data.size()) return false;
        const std::size_t l = static_cast<unsigned char>(data[off++]);
        if (off + l + 2 > data.size()) return false;
        host = data.substr(off, l);
        off += l;
    } else {
        return false;
    }
    port = static_cast<std::uint16_t>((static_cast<unsigned char>(data[off]) << 8) | static_cast<unsigned char>(data[off + 1]));
    off += 2;
    return true;
}

namespace ss {

bool cipher_info(const std::string& method, CipherInfo& out) {
    const std::string m = lower(method);
    std::size_t k = 0;
    if (m == "aes-128-gcm") k = 16;
    else if (m == "aes-192-gcm") k = 24;
    else if (m == "aes-256-gcm" || m == "chacha20-ietf-poly1305" || m == "chacha20-poly1305") k = 32;
    else return false;
    out = {m, k, k};
    return true;
}

std::string evp_bytes_to_key(const std::string& password, std::size_t key_len) {
    std::string out, prev;
    while (out.size() < key_len) {
        std::string in = prev + password;
        unsigned char d[16];
        unsigned int dl = 0;
        EVP_Digest(in.data(), in.size(), d, &dl, EVP_md5(), nullptr);
        prev.assign(reinterpret_cast<char*>(d), 16);
        out += prev;
    }
    out.resize(key_len);
    return out;
}

std::string hkdf_sha1(const std::string& key, const std::string& salt, const std::string& info, std::size_t len) {
    std::string out(len, '\0');
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    std::size_t outlen = len;
    if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 || EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha1()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size())) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx, reinterpret_cast<const unsigned char*>(key.data()), static_cast<int>(key.size())) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx, reinterpret_cast<const unsigned char*>(info.data()), static_cast<int>(info.size())) <= 0 ||
        EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char*>(out.data()), &outlen) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        throw std::runtime_error("hkdf failed");
    }
    EVP_PKEY_CTX_free(ctx);
    return out;
}

std::string seal_packet(const std::string& method, const std::string& key, const std::string& plaintext) {
    CipherInfo ci;
    if (!cipher_info(method, ci)) throw std::invalid_argument("unsupported cipher");
    std::string salt = random_bytes(ci.salt_len);
    std::string sub = hkdf_sha1(key, salt, "ss-subkey", key.size());
    unsigned char nonce[kNonce] = {};
    std::string ct;
    aead(true, ci.name, sub, nonce, plaintext, ct);
    return salt + ct;
}

bool open_packet(const std::string& method, const std::string& key, const std::string& packet, std::string& plaintext) {
    CipherInfo ci;
    if (!cipher_info(method, ci) || packet.size() < ci.salt_len + kTag) return false;
    std::string sub = hkdf_sha1(key, packet.substr(0, ci.salt_len), "ss-subkey", key.size());
    unsigned char nonce[kNonce] = {};
    return aead(false, ci.name, sub, nonce, packet.substr(ci.salt_len), plaintext);
}

net::StreamPtr wrap_stream(net::StreamPtr inner, const std::string& method, const std::string& key) {
    CipherInfo ci;
    if (!cipher_info(method, ci)) throw std::invalid_argument("unsupported cipher");
    return std::make_unique<SsStream>(std::move(inner), ci.name, key, ci.salt_len);
}

}  // namespace ss

OutboundPtr make_outbound(const YAML::Node& node, std::string& err) {
    if (!node || !node.IsMap()) {
        err = "proxy payload is not a mapping";
        return nullptr;
    }
    const std::string type = lower(yaml_str(node, "type"));
    const std::string name = yaml_str(node, "name");
    const std::string server = yaml_str(node, "server");
    int port = 0;
    try {
        port = node["port"] ? node["port"].as<int>() : 0;
    } catch (...) {
        port = 0;
    }
    if (name.empty()) {
        err = "missing name";
        return nullptr;
    }
    if (type.empty()) {
        err = "missing type";
        return nullptr;
    }
    auto finish = [&](OutboundPtr o) {
        o->name = name;
        o->server = server;
        o->port = static_cast<std::uint16_t>(port);
        return o;
    };
    auto need_server = [&]() {
        if (server.empty() || port <= 0 || port > 65535) {
            err = "missing server or port";
            return false;
        }
        return true;
    };

    if (type == "socks5" && need_server()) {
        auto o = std::make_unique<Socks5Outbound>();
        o->user = yaml_str(node, "username");
        o->pass = yaml_str(node, "password");
        o->tls = yaml_bool(node, "tls");
        o->sni = yaml_str(node, "sni");
        o->skip_verify = yaml_bool(node, "skip-cert-verify");
        o->udp = yaml_bool(node, "udp");
        return finish(std::move(o));
    }
    if (type == "http" && need_server()) {
        auto o = std::make_unique<HttpOutbound>();
        o->user = yaml_str(node, "username");
        o->pass = yaml_str(node, "password");
        o->tls = yaml_bool(node, "tls");
        o->sni = yaml_str(node, "sni");
        o->skip_verify = yaml_bool(node, "skip-cert-verify");
        if (node["headers"] && node["headers"].IsMap())
            for (const auto& kv : node["headers"])
                o->headers.emplace_back(kv.first.as<std::string>(), kv.second.as<std::string>());
        return finish(std::move(o));
    }
    if (type == "ss" && need_server()) {
        ss::CipherInfo ci;
        const bool plugin = node["plugin"] && !yaml_str(node, "plugin").empty();
        if (!plugin && ss::cipher_info(yaml_str(node, "cipher"), ci)) {
            auto o = std::make_unique<ShadowsocksOutbound>();
            o->method = ci.name;
            o->key = ss::evp_bytes_to_key(yaml_str(node, "password"), ci.key_len);
            o->udp = yaml_bool(node, "udp");
            return finish(std::move(o));
        }
    }
    if (type == "trojan" && need_server()) {
        const std::string network = lower(yaml_str(node, "network", "tcp"));
        if (network == "tcp" || network.empty()) {
            auto o = std::make_unique<TrojanOutbound>();
            o->password = yaml_str(node, "password");
            o->sni = yaml_str(node, "sni");
            o->skip_verify = yaml_bool(node, "skip-cert-verify");
            o->udp = yaml_bool(node, "udp");
            return finish(std::move(o));
        }
    }
    if (!err.empty()) return nullptr;
    // Not implemented natively: try the mihomo sidecar.
    if (auto side = make_sidecar_outbound(node, err)) return finish(std::move(side));
    if (err.empty()) err = "unsupported proxy type \"" + type + "\" (configure -mihomo to enable it)";
    return nullptr;
}

}  // namespace ms::vendors
