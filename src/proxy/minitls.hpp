// A small TLS 1.3 client written for the protocols that need control over
// the handshake that OpenSSL does not give: REALITY (the session ID carries
// an authenticator computed from the ClientHello and the X25519 key share),
// and ShadowTLS v3 (HMAC-tagged session ID and records). Ordinary TLS
// goes through OpenSSL (net/tls.hpp). Both support Vision's direct mode.
//
// Supported: TLS 1.3 only; X25519 key exchange; AES-128-GCM, AES-256-GCM
// and ChaCha20-Poly1305; certificate chain and CertificateVerify checks
// through OpenSSL; KeyUpdate. Not supported: HelloRetryRequest, PSK, 0-RTT,
// client certificates.
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "net/tls.hpp"

namespace ms::proxy {

struct MiniTlsOptions {
    std::string sni;
    std::vector<std::string> alpn;
    bool verify = true;
    std::string pin_sha256;  // hex
    // Called with the encoded ClientHello (handshake message, session ID
    // zeroed), its random and the X25519 private key; returns the 32-byte
    // session ID to put in the hello. Default: random bytes.
    std::function<std::string(const std::string& hello, const std::string& random, const std::string& x25519_priv,
                              const std::string& x25519_pub)>
        session_id;
    // Replaces PKI chain verification and throws on rejection. TLS 1.3
    // CertificateVerify is mandatory even with a custom trust anchor.
    std::function<void(const std::vector<std::string>& chain)> verify_chain;
    // Mimic a browser's ClientHello layout (GREASE, extension order).
    bool browser_like = true;
};

class MiniTlsConn : public net::TlsConn {
public:
    // ShadowTLS-style access to the record layer: the shared secrets.
    virtual std::string server_random() const = 0;
};

net::StreamPtr minitls_client(net::StreamPtr inner, const MiniTlsOptions& opt, net::Deadline dl);

// Parses a DER certificate's Ed25519 public key and signature (for REALITY).
bool cert_ed25519_parts(const std::string& der, std::string& pub, std::string& sig);

}  // namespace ms::proxy
