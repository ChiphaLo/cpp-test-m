// TLS client over any Stream (OpenSSL with memory BIOs), so TLS can run
// through proxy tunnels exactly like Go's tls.Client(conn, cfg).
#pragma once

#include <string>

#include "net/stream.hpp"

namespace ms::net {

struct TlsOptions {
    std::string sni;            // ServerName; also the name that is verified
    bool verify = true;         // InsecureSkipVerify = !verify
    bool tls13_only = false;    // MinVersion: TLS 1.3
    std::string alpn;           // e.g. "http/1.1"; empty = none
    bool embedded_roots_only = false;  // only the bundled CA list (preconfigs)
};

// Performs the handshake (bounded by `dl`) and returns the TLS stream that
// owns `inner`.
StreamPtr tls_client(StreamPtr inner, const TlsOptions& opt, Deadline dl);

}  // namespace ms::net
