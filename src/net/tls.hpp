// TLS client over any Stream (OpenSSL with memory BIOs), so TLS can run
// through proxy tunnels exactly like Go's tls.Client(conn, cfg).
#pragma once

#include <string>
#include <vector>

#include "net/stream.hpp"

namespace ms::net {

// Which upstream Go TLS stack this connection imitates (see tls_internal.hpp).
enum class TlsProfile { Proxy, Probe };

struct TlsOptions {
    std::string sni;            // ServerName; also the name that is verified
    bool verify = true;         // InsecureSkipVerify = !verify
    bool tls13_only = false;    // MinVersion: TLS 1.3
    std::string alpn;           // e.g. "http/1.1"; empty = none
    bool embedded_roots_only = false;  // only the bundled CA list (preconfigs)
    std::vector<std::string> alpn_list;  // used when non-empty (instead of `alpn`)
    std::string pin_sha256;     // hex SHA-256 of the leaf certificate (mihomo "fingerprint")
    std::string cert_pem, key_pem;  // client certificate for mutual TLS
    bool tls12_max = false;     // MaxVersion: TLS 1.2
    // Feed the TLS engine one record at a time, so that bytes following a
    // record stay unread in the inner stream (needed by XTLS Vision).
    bool record_at_a_time = false;
    std::string verify_name;  // optional certificate name independent of SNI
    std::string ech_config_list;  // wire ECHConfigList; nonempty requires accepted ECH
    TlsProfile profile = TlsProfile::Proxy;
};

// Whether this build's OpenSSL can negotiate native encrypted ClientHello.
bool tls_ech_available();

// Extra access to an established TLS stream created by tls_client.
class TlsConn : public Stream {
public:
    virtual std::string negotiated_alpn() const = 0;
    // At Vision's Direct boundary, return unread plaintext from this record
    // followed by any raw read-ahead. Only valid in record_at_a_time mode.
    virtual std::string take_unconsumed() = 0;
    // The stream below TLS (still owned by this object).
    virtual Stream& inner() = 0;
    // The server's certificate chain as sent, leaf first (DER).
    virtual std::vector<std::string> peer_certificates() const { return {}; }
};

// Performs the handshake (bounded by `dl`) and returns the TLS stream that
// owns `inner`.
StreamPtr tls_client(StreamPtr inner, const TlsOptions& opt, Deadline dl);

}  // namespace ms::net
