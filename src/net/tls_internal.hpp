#pragma once

#include <openssl/ssl.h>

#include <string>

namespace ms::net {

// Borrowed process-wide context, with the same trust roots for TCP and QUIC.
SSL_CTX* client_tls_context(bool embedded_only);
void check_tls_pin(SSL* ssl, const std::string& pin);

}  // namespace ms::net
