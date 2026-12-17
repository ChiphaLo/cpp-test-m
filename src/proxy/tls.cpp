#include "proxy/tls.hpp"

#include <fstream>
#include <sstream>

#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/minitls.hpp"

namespace ms::proxy {

std::string load_pem_option(const std::string& v) {
    if (v.empty() || v.find("-----BEGIN") != std::string::npos) return v;
    std::ifstream f(v, std::ios::binary);
    if (!f) return {};
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

TlsConfig parse_tls(const Opts& o, const std::string& server, const char* sni_key) {
    TlsConfig c;
    c.enabled = o.boolean("tls");
    c.sni = o.str(sni_key);
    if (c.sni.empty()) c.sni = o.str("servername", o.str("sni"));
    if (c.sni.empty()) c.sni = server;
    c.alpn = o.list("alpn");
    c.skip_verify = o.boolean("skip-cert-verify");
    c.fingerprint = o.str("fingerprint");
    c.client_fingerprint = o.str("client-fingerprint");
    c.certificate = load_pem_option(o.str("certificate"));
    c.private_key = load_pem_option(o.str("private-key"));
    const Opts r = o.sub("reality-opts");
    if (r.valid()) {
        c.reality.enabled = true;
        c.reality.public_key = base64_decode_any(r.str("public-key"));
        std::string sid;
        crypto::unhex(r.str("short-id"), sid);
        c.reality.short_id = sid.substr(0, 8);
        c.reality.support_x25519mlkem768 = r.boolean("support-x25519mlkem768");
        if (c.reality.public_key.size() != 32) c.reality.enabled = false;
    }
    const Opts e = o.sub("ech-opts");
    if (e.valid() && e.boolean("enable")) {
        c.ech.enabled = true;
        c.ech.config_list = base64_decode_any(e.str("config"));
    }
    return c;
}

namespace {

StreamPtr reality_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    auto auth_key = std::make_shared<std::string>();
    MiniTlsOptions m;
    m.sni = cfg.sni;
    m.alpn = cfg.alpn;
    m.verify = !cfg.skip_verify;
    const RealityConfig rc = cfg.reality;
    m.session_id = [rc, auth_key](const std::string& hello, const std::string& random, const std::string& priv,
                                  const std::string&) {
        std::string sid(32, '\0');
        const std::uint64_t now = static_cast<std::uint64_t>(std::time(nullptr));
        for (int i = 0; i < 8; ++i) sid[7 - i] = static_cast<char>(now >> (8 * i));
        sid[0] = 1;
        sid[1] = 8;
        sid[2] = 2;
        for (std::size_t i = 0; i < rc.short_id.size(); ++i) sid[8 + i] = rc.short_id[i];
        const std::string shared = crypto::x25519_shared(priv, rc.public_key);
        if (shared.empty()) fail("reality: bad public key");
        *auth_key = crypto::hkdf("SHA256", shared, random.substr(0, 20), "REALITY", 32);
        auto aead = crypto::make_aead("aes-256-gcm", *auth_key);
        std::string ct = aead->seal(random.substr(20, 12), sid.substr(0, 16), hello);
        return ct;  // 16 bytes ciphertext + 16 bytes tag
    };
    m.certificate = [auth_key](const std::vector<std::string>& chain) {
        std::string pub, sig;
        if (cert_ed25519_parts(chain.front(), pub, sig) && crypto::hmac("SHA512", *auth_key, pub) == sig) return 1;
        return -1;  // not the REALITY server's temporary certificate
    };
    try {
        return minitls_client(std::move(s), m, dl);
    } catch (const NetError& e) {
        if (std::string(e.what()).find("certificate rejected") != std::string::npos)
            fail("REALITY authentication failed");
        throw;
    }
}

}  // namespace

StreamPtr tls_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    if (cfg.reality.enabled) return reality_handshake(std::move(s), cfg, dl);
    if (cfg.ech.enabled) {
        // TODO(ech): Encrypted ClientHello needs HPKE in the handshake; the
        // connection proceeds with the public SNI.
    }
    if (cfg.record_at_a_time) {
        // Vision needs record-exact reads: prefer the TLS 1.3 engine, fall
        // back to OpenSSL feeding one record at a time.
        net::TlsOptions o;
        o.sni = cfg.sni;
        o.verify = !cfg.skip_verify;
        o.alpn_list = cfg.alpn;
        o.pin_sha256 = cfg.fingerprint;
        o.cert_pem = cfg.certificate;
        o.key_pem = cfg.private_key;
        o.record_at_a_time = true;
        return net::tls_client(std::move(s), o, dl);
    }
    net::TlsOptions o;
    o.sni = cfg.sni;
    o.verify = !cfg.skip_verify;
    o.alpn_list = cfg.alpn;
    o.pin_sha256 = cfg.fingerprint;
    o.cert_pem = cfg.certificate;
    o.key_pem = cfg.private_key;
    return net::tls_client(std::move(s), o, dl);
}

}  // namespace ms::proxy
