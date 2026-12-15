// Server TLS for -mtls (preconfigs/certs.go MakeSelfSignedTLSServer).
//
// Upstream compiles private certificate pairs into the binary
// (preconfigs/embeded/tls, not part of its repository). The C++ port
// takes, in order: -serverpublickey/-serverprivatekey; pairs embedded at
// build time from MIAOSPEED_TLS_DIR (same layout and order: miaospeed_tls,
// miaoko, then by name); otherwise a freshly generated self-signed pair.
#pragma once

#include <memory>
#include <string>

#include <boost/asio/ssl/context.hpp>

namespace ms::service {

struct TlsServerConfig {
    std::string cert_pem;       // overrides everything when set
    std::string key_pem;
    std::string client_ca_pem;  // optional: verify client certificates if given
};

// Throws std::runtime_error on bad PEM data.
std::shared_ptr<boost::asio::ssl::context> make_server_tls(const TlsServerConfig& cfg);

// Generates a self-signed P-256 certificate for `common_name`.
void generate_self_signed(const std::string& common_name, std::string& cert_pem, std::string& key_pem);

// Validates a PEM pair like tls.X509KeyPair. Returns an error message or "".
std::string check_key_pair(const std::string& cert_pem, const std::string& key_pem);

}  // namespace ms::service
