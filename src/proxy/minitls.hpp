// A small TLS 1.3 client written for the protocols that need control over
// the handshake that OpenSSL does not give: REALITY (the session ID carries
// an authenticator computed from the ClientHello and the X25519 key share),
// ShadowTLS v3 (HMAC-tagged session ID and records) and XTLS Vision
// (record-exact reads). Ordinary TLS goes through OpenSSL (net/tls.hpp).
//
// Supported: TLS 1.3 only; X25519 key exchange; AES-128-GCM, AES-256-GCM
// and ChaCha20-Poly1305; certificate chain and CertificateVerify checks
// through OpenSSL; KeyUpdate. Not supported: HelloRetryRequest, PSK, 0-RTT,
// client certificates.
#pragma once

#include <functional>
#include <string>
#include <vector>

#include "net/stream.hpp"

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
    // Called with the DER certificate chain. Return 1 to accept (chain and
    // CertificateVerify checks are skipped), -1 to reject, 0 for the normal
    // checks.
    std::function<int(const std::vector<std::string>& chain)> certificate;
    // Mimic a browser's ClientHello layout (GREASE, extension order).
    bool browser_like = true;
};

class MiniTlsConn : public net::Stream {
public:
    virtual std::string negotiated_alpn() const = 0;
    virtual net::Stream& inner() = 0;
    // Undecrypted bytes read past the last record (Vision "direct" mode).
    virtual std::string take_unconsumed() = 0;
    // ShadowTLS-style access to the record layer: the shared secrets.
    virtual std::string server_random() const = 0;
};

net::StreamPtr minitls_client(net::StreamPtr inner, const MiniTlsOptions& opt, net::Deadline dl);

// Parses a DER certificate's Ed25519 public key and signature (for REALITY).
bool cert_ed25519_parts(const std::string& der, std::string& pub, std::string& sig);

}  // namespace ms::proxy
