// TLS options shared by the proxy protocols (mihomo's tlsC options): SNI,
// ALPN, skip-cert-verify, certificate pinning, client certificates,
// REALITY and ECH.
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "proxy/base.hpp"

namespace ms::proxy {

struct RealityConfig {
    bool enabled = false;
    std::string public_key;  // 32 bytes (decoded from base64url)
    std::string short_id;    // up to 8 bytes (decoded from hex)
};

struct EchConfig {
    bool enabled = false;
    std::string config_list;        // raw ECHConfigList (decoded from base64)
    std::string query_server_name;  // HTTPS record to read when config_list is empty
};

EchConfig parse_ech_config(const Opts& o);
// Returns the configured list or fetches it from the HTTPS DNS record.
std::string ech_config_list(const EchConfig& ech, const std::string& sni);

// mihomo's TLS replacements (shadow-tls-opts, restls-opts, jls-opts),
// defined in plugins.hpp.
struct TlsSecurity;

struct TlsConfig {
    bool enabled = false;
    std::string sni;
    std::string verify_name;
    std::vector<std::string> alpn;
    bool skip_verify = false;
    std::string fingerprint;         // SHA-256 pin of the server certificate (hex)
    std::string client_fingerprint;  // uTLS profile name (chrome, firefox, ...)
    std::string certificate, private_key;
    RealityConfig reality;
    EchConfig ech;
    bool record_at_a_time = false;   // set by Vision
    bool tls13_only = false;         // MinVersion: TLS 1.3
    // When set, tls_handshake runs that protocol instead of plain TLS,
    // with this config's SNI, ALPN and certificate options.
    std::shared_ptr<const TlsSecurity> security;
};

// Reads the common TLS fields of a proxy map. `sni_key` is the option that
// names the server name ("servername" for vmess/vless, "sni" for trojan
// and others).
TlsConfig parse_tls(const Opts& o, const std::string& server, const char* sni_key = "servername");

// Reads a ws-opts/plugin style certificate option: a PEM string or a path.
std::string load_pem_option(const std::string& v);

// Performs the TLS (or REALITY) handshake over `s`.
StreamPtr tls_handshake(StreamPtr s, const TlsConfig& cfg, Deadline dl);

}  // namespace ms::proxy
