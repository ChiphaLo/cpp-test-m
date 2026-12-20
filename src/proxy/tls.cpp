#include "proxy/tls.hpp"

#include <openssl/crypto.h>

#include <chrono>
#include <ctime>
#include <map>
#include <mutex>
#include <fstream>
#include <sstream>
#include <string_view>

#include "net/dns.hpp"
#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/minitls.hpp"
#include "proxy/plugins.hpp"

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

EchConfig parse_ech_config(const Opts& o) {
    const Opts e = o.sub("ech-opts");
    EchConfig result;
    if (!e.boolean("enable")) return result;
    result.enabled = true;
    const std::string cfg = e.str("config");
    if (!cfg.empty()) {
        result.config_list = base64_decode_any(cfg);
        if (result.config_list.empty()) fail("ECH: config is not valid base64");
        // Rejects a malformed list now rather than at every dial.
        if (!pick_ech_config(result.config_list)) fail("ECH: the ECHConfigList contains no supported config");
    }
    result.query_server_name = e.str("query-server-name");
    return result;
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
    c.verify_name = o.str("name-cert-verify");
    if (c.verify_name.find('\0') != std::string::npos) fail("tls: invalid name-cert-verify");
    c.client_fingerprint = o.str("client-fingerprint");
    c.ech = parse_ech_config(o);
    if (o.valid() && o.node()["reality-opts"].IsDefined()) {
        c.reality = parse_reality(o.sub("reality-opts"));
        if (!valid_server_name(c.sni)) fail("REALITY: servername must be a DNS name");
        if (c.ech.enabled) fail("REALITY: ECH is unsupported");
        if (!c.fingerprint.empty()) fail("REALITY: certificate fingerprint pinning is unsupported");
        if (!c.verify_name.empty()) fail("REALITY: name-cert-verify is unsupported");
        if (!o.str("certificate").empty() || !o.str("private-key").empty())
            fail("REALITY: client certificates are unsupported");
    } else {
        const auto cert = o.str("certificate"), key = o.str("private-key");
        if (c.ech.enabled && (!cert.empty() || !key.empty()))
            fail("ECH: client certificates are unsupported");
        c.certificate = load_pem_option(cert);
        c.private_key = load_pem_option(key);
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

// The ECHConfigList from the HTTPS DNS record, cached for a minute.
std::string resolve_ech(const std::string& name) {
    struct Entry {
        std::string list;
        std::chrono::steady_clock::time_point at;
    };
    static std::mutex mu;
    static std::map<std::string, Entry> cache;
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard lk(mu);
        auto it = cache.find(name);
        if (it != cache.end() && now - it->second.at < std::chrono::minutes(1)) return it->second.list;
    }
    std::string list = net::dns_lookup_ech(name);
    if (list.empty()) fail("ECH: no ECH config in the HTTPS record of " + name);
    std::lock_guard lk(mu);
    std::erase_if(cache, [&](const auto& kv) { return now - kv.second.at >= std::chrono::minutes(1); });
    cache[name] = Entry{list, now};
    return list;
}

// Fallback for older OpenSSL builds and explicitly selected browser profiles.
StreamPtr ech_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    MiniTlsOptions m;
    m.sni = cfg.sni;
    m.alpn = cfg.alpn;
    m.verify = !cfg.skip_verify;
    m.pin_sha256 = cfg.fingerprint;
    if (!cfg.verify_name.empty() && m.pin_sha256.empty())
        m.verify_chain = [name = cfg.verify_name](const auto& chain) { tls_verify_chain(chain, name); };
    m.ech_config_list = ech_config_list(cfg.ech, cfg.sni);
    return minitls_client(std::move(s), m, dl);
}

}  // namespace

std::string ech_config_list(const EchConfig& ech, const std::string& sni) {
    if (!ech.config_list.empty()) return ech.config_list;
    return resolve_ech(ech.query_server_name.empty() ? sni : ech.query_server_name);
}

StreamPtr tls_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl) {
    if (cfg.security) {
        if (!cfg.verify_name.empty()) fail("tls: name-cert-verify is unsupported with this TLS replacement");
        return tls_security_handshake(std::move(s), cfg, dl);
    }
    if (cfg.reality.enabled) return reality_handshake(std::move(s), cfg, dl);
    if (cfg.ech.enabled && (!net::tls_ech_available() || !cfg.client_fingerprint.empty()))
        return ech_handshake(std::move(s), cfg, dl);
    net::TlsOptions o;
    o.sni = cfg.sni;
    o.verify_name = cfg.verify_name;
    o.verify = !cfg.skip_verify;
    o.alpn_list = cfg.alpn;
    o.pin_sha256 = cfg.fingerprint;
    o.cert_pem = cfg.certificate;
    o.key_pem = cfg.private_key;
    o.record_at_a_time = cfg.record_at_a_time;
    o.tls13_only = cfg.tls13_only || cfg.record_at_a_time;
    if (cfg.ech.enabled) o.ech_config_list = ech_config_list(cfg.ech, cfg.sni);
    return net::tls_client(std::move(s), o, dl);
}

}  // namespace ms::proxy
