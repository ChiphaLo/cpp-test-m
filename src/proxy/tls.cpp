#include "proxy/tls.hpp"

#include <openssl/crypto.h>

#include <ctime>
#include <fstream>
#include <sstream>
#include <string_view>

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

namespace {

bool valid_server_name(std::string_view name) {
    if (name.empty() || name.size() > 253 || name.find_first_not_of("0123456789.") == std::string_view::npos)
        return false;
    constexpr auto allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-";
    for (;;) {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            label.find_first_not_of(allowed) != std::string_view::npos)
            return false;
        if (dot == std::string_view::npos) return true;
        name.remove_prefix(dot + 1);
    }
}

RealityConfig parse_reality(const Opts& r) {
    if (!r.valid()) fail("REALITY: reality-opts must be a mapping");
    RealityConfig rc;
    const std::string key = r.str("public-key");
    if (key.size() == 43) rc.public_key = base64_decode_any(key);
    if (rc.public_key.size() != 32 || base64_encode(rc.public_key, true, false) != key ||
        rc.public_key == std::string(32, '\0'))
        fail("REALITY: public-key must be a nonzero 32-byte X25519 key in unpadded base64url");
    const std::string sid = r.str("short-id");
    if ((r.has("short-id") && !r.node()["short-id"].IsScalar()) || sid.size() > 16 ||
        !crypto::unhex(sid, rc.short_id))
        fail("REALITY: short-id must be 0 to 8 bytes encoded as pairs of hex digits");
    if (r.has("support-x25519mlkem768") && r.boolean("support-x25519mlkem768", true))
        fail("REALITY: support-x25519mlkem768 is unsupported, only X25519 is available");
    rc.enabled = true;
    return rc;
}

}  // namespace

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
    const Opts e = o.sub("ech-opts");
    if (e.valid() && e.boolean("enable")) {
        c.ech.enabled = true;
        c.ech.config_list = base64_decode_any(e.str("config"));
        // ECH is not implemented by this TLS client. Reject it during
        // configuration rather than silently sending the public SNI.
        fail("ECH is not supported in this build");
    }
    if (o.valid() && o.node()["reality-opts"].IsDefined()) {
        c.reality = parse_reality(o.sub("reality-opts"));
        if (!valid_server_name(c.sni)) fail("REALITY: servername must be a DNS name");
        if (c.ech.enabled) fail("REALITY: ECH is unsupported");
        if (!c.fingerprint.empty()) fail("REALITY: certificate fingerprint pinning is unsupported");
        if (!o.str("certificate").empty() || !o.str("private-key").empty())
            fail("REALITY: client certificates are unsupported");
    } else {
        c.certificate = load_pem_option(o.str("certificate"));
        c.private_key = load_pem_option(o.str("private-key"));
    }
    return c;
}

namespace {

StreamPtr reality_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    auto auth_key = std::make_shared<std::string>();
    MiniTlsOptions m;
    m.sni = cfg.sni;
    m.alpn = cfg.alpn;
    const RealityConfig rc = cfg.reality;
    m.session_id = [rc, auth_key](const std::string& hello, const std::string& random, const std::string& priv,
                                  const std::string&) {
        // mihomo's version and timestamp followed by an eight-byte zero-padded short ID.
        std::string sid;
        put_be64(sid, static_cast<std::uint64_t>(std::time(nullptr)));
        sid[0] = 1;
        sid[1] = 8;
        sid[2] = 2;
        if (rc.short_id.size() > 8) fail("REALITY: short-id too long");
        sid += rc.short_id;
        sid.resize(16, '\0');
        const std::string shared = crypto::x25519_shared(priv, rc.public_key);
        if (shared.size() != 32) fail("REALITY: bad X25519 public-key");
        *auth_key = crypto::hkdf("SHA256", shared, random.substr(0, 20), "REALITY", 32);
        auto aead = crypto::make_aead("aes-256-gcm", *auth_key);
        return aead->seal(random.substr(20, 12), sid, hello);  // ciphertext + 16-byte tag
    };
    // A regular certificate, even if publicly trusted, cannot authenticate
    // a REALITY endpoint. skip-cert-verify never bypasses this check.
    m.verify_chain = [auth_key](const std::vector<std::string>& chain) {
        std::string pub, sig;
        if (!cert_ed25519_parts(chain.front(), pub, sig)) fail("REALITY authentication failed");
        const std::string mac = crypto::hmac("SHA512", *auth_key, pub);
        if (mac.size() != 64 || sig.size() != mac.size() || CRYPTO_memcmp(mac.data(), sig.data(), mac.size()) != 0)
            fail("REALITY authentication failed");
    };
    return minitls_client(std::move(s), m, dl);
}

}  // namespace

StreamPtr tls_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    if (cfg.reality.enabled) return reality_handshake(std::move(s), cfg, dl);
    if (cfg.ech.enabled) fail("ECH is not supported in this build");
    net::TlsOptions o;
    o.sni = cfg.sni;
    o.verify = !cfg.skip_verify;
    o.alpn_list = cfg.alpn;
    o.pin_sha256 = cfg.fingerprint;
    o.cert_pem = cfg.certificate;
    o.key_pem = cfg.private_key;
    o.record_at_a_time = cfg.record_at_a_time;
    o.tls13_only = cfg.tls13_only || cfg.record_at_a_time;
    return net::tls_client(std::move(s), o, dl);
}

}  // namespace ms::proxy
