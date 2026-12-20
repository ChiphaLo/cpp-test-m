// Stream obfuscation layers used by Shadowsocks plugins and by the
// protocols that share them (simple-obfs, ShadowTLS, Restls, JLS, kcptun).
#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy {

// simple-obfs (obfs-local) TLS and HTTP modes.
StreamPtr simple_obfs_tls(StreamPtr s, const std::string& host);
StreamPtr simple_obfs_http(StreamPtr s, const std::string& host, const std::string& port);

struct ShadowTlsOptions {
    std::string password;
    std::string host;
    std::string fingerprint;
    std::string certificate, private_key;
    std::string client_fingerprint;
    bool skip_verify = false;
    int version = 2;
    std::vector<std::string> alpn{"h2", "http/1.1"};
};
ShadowTlsOptions parse_shadow_tls(const Opts& po, const std::string& client_fingerprint);
StreamPtr shadow_tls_client(StreamPtr s, const ShadowTlsOptions& o, Deadline dl);

struct RestlsOptions {
    std::string password, host, version_hint, script, fingerprint, client_fingerprint, name_cert_verify;
    bool skip_verify = false;
    bool force_tls12 = false;  // offer TLS 1.2 only (mihomo's test option)
    std::vector<std::string> alpn;
};
RestlsOptions parse_restls(const Opts& po, const std::string& client_fingerprint);
// mihomo's NewRestlsConfig / SetFingerprint errors; empty when valid.
std::string restls_check(const RestlsOptions& o);
StreamPtr restls_client(StreamPtr s, const RestlsOptions& o, Deadline dl);

struct JlsOptions {
    std::string host, username, password;
    std::vector<std::string> alpn;
};
JlsOptions parse_jls(const Opts& po);
// mihomo's construction-time check; empty when the options are usable.
std::string jls_check(const JlsOptions& o);
StreamPtr jls_client(StreamPtr s, const JlsOptions& o, Deadline dl);

namespace tlsmirror {
struct Config;
}

// vmess.TLSConfig's ShadowTLS / Restls / JLS / TLSMirror: one of them
// replaces the TLS handshake of Trojan, VMess, VLESS and AnyTLS.
struct TlsSecurity {
    std::string mode;  // shadow-tls, restls, jls, tlsmirror
    ShadowTlsOptions shadow_tls;
    RestlsOptions restls;
    JlsOptions jls;
    std::shared_ptr<const tlsmirror::Config> tlsmirror;
    // TLSMirror connection enrolment dials through the outbound itself.
    std::function<StreamPtr(const std::string& host, std::uint16_t port, Deadline dl)> enrol;
};
// Reads shadow-tls-opts, restls-opts and jls-opts into tls.security (left
// empty when none is set). `with_reality` adds reality-opts to mihomo's
// mutual-exclusion check. Returns mihomo's error text, or empty.
std::string parse_tls_security(const Opts& o, TlsConfig& tls, bool with_reality, std::string* mode_name = nullptr);
// Runs tls.security's handshake with the dial-time SNI and ALPN.
StreamPtr tls_security_handshake(StreamPtr s, const TlsConfig& tls, Deadline dl);

struct KcptunOptions {
    std::string key = "it's a secrect";
    std::string crypt = "aes";
    std::string mode = "fast";
    int mtu = 1350, sndwnd = 128, rcvwnd = 512, datashard = 10, parityshard = 3;
    bool nocomp = false, acknodelay = false;
    int nodelay = 0, interval = 50, resend = 0, nc = 0;
    int smuxver = 1, smuxbuf = 4194304, framesize = 8192, streambuf = 2097152, keepalive = 10;
    int conn = 1, autoexpire = 0, scavengettl = 600, ratelimit = 0, dscp = 0, sockbuf = 4194304;
};
KcptunOptions parse_kcptun(const Opts& po);
StreamPtr kcptun_dial(const KcptunOptions& o, const std::string& server, std::uint16_t port, const Opts& dial,
                      Deadline dl);

namespace detail {  // for tests: kcptun's Reed-Solomon code
std::vector<std::string> kcptun_rs_encode(int data, int parity, std::vector<std::string> shards);
bool kcptun_rs_reconstruct(int data, int parity, std::vector<std::string>& shards, const std::vector<bool>& present);
}  // namespace detail

}  // namespace ms::proxy
