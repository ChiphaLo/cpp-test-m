#pragma once

#include <openssl/ssl.h>

#include <string>

namespace ms::net {

// The ClientHello shapes of upstream miaospeed's two TLS stacks:
// Proxy - mihomo's outbound TLS (metacubex/tls, Go 1.25 crypto/tls fork);
// Probe - miaospeed's own HTTP/DNS/ping requests (Go 1.25 crypto/tls);
// Quic  - quic-go's TLS 1.3 handshake (metacubex/tls QUIC API).
enum class TlsContextKind { Proxy = 0, Probe = 1, Quic = 2 };

// The key exchange groups a context of this kind offers: upstream's list,
// less the groups the linked OpenSSL lacks (the ML-KEM hybrids before 3.5).
std::string tls_groups(TlsContextKind kind);
// Borrowed process-wide context. It holds no trust roots: see use_root_store.
SSL_CTX* client_tls_context(bool embedded_only, TlsContextKind kind = TlsContextKind::Proxy);
// The process-wide trust roots (bundled, plus the system's unless
// embedded_only), built on first use; attach them to an SSL that verifies.
X509_STORE* shared_root_store(bool embedded_only);
void use_root_store(SSL* ssl, bool embedded_only);
// Go's TLS 1.3-only signature_algorithms (no PKCS#1 v1.5).
const char* tls13_sigalgs();
void check_tls_pin(SSL* ssl, const std::string& pin);

}  // namespace ms::net
