// The client TLS profiles keep upstream's key exchange groups where the
// linked OpenSSL has them and drop the rest, so TLS nodes still connect on
// OpenSSL 3.0-3.4 (no ML-KEM hybrids, no key share markers).
#include <gtest/gtest.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <memory>
#include <string>

#include "net/tls_internal.hpp"
#include "service/tls_server.hpp"

using namespace ms;

namespace {

bool library_has_group(const char* name) {
    SSL_CTX* c = SSL_CTX_new(TLS_client_method());
    const bool ok = SSL_CTX_set1_groups_list(c, name) == 1;
    SSL_CTX_free(c);
    ERR_clear_error();
    return ok;
}

std::string negotiated_group(SSL* ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    const char* n = SSL_get0_group_name(ssl);
    return n ? n : "";
#else
    return SSL_get_negotiated_group(ssl) == NID_X25519 ? "X25519" : "other";
#endif
}

// Runs a full handshake between a client of `kind` and an OpenSSL server
// with its default groups, over a BIO pair. Returns the server's view of the
// negotiated group, or "" if the handshake failed.
std::string handshake_group(net::TlsContextKind kind) {
    service::TlsServerConfig cfg;
    service::generate_self_signed("localhost", cfg.cert_pem, cfg.key_pem);
    auto server_ctx = service::make_server_tls(cfg);
    std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(net::client_tls_context(false, kind)), SSL_free);
    std::unique_ptr<SSL, decltype(&SSL_free)> server(SSL_new(server_ctx->native_handle()), SSL_free);
    BIO *cb = nullptr, *sb = nullptr;
    if (!client || !server || BIO_new_bio_pair(&cb, 0, &sb, 0) != 1) return "";
    SSL_set_bio(client.get(), cb, cb);
    SSL_set_bio(server.get(), sb, sb);
    SSL_set_connect_state(client.get());
    SSL_set_accept_state(server.get());
    SSL_set_tlsext_host_name(client.get(), "localhost");
    bool c_done = false, s_done = false;
    for (int i = 0; i < 64 && !(c_done && s_done); ++i) {
        if (!c_done) {
            const int r = SSL_do_handshake(client.get());
            if (r == 1) c_done = true;
            else if (SSL_get_error(client.get(), r) != SSL_ERROR_WANT_READ) return "";
        }
        if (!s_done) {
            const int r = SSL_do_handshake(server.get());
            if (r == 1) s_done = true;
            else if (SSL_get_error(server.get(), r) != SSL_ERROR_WANT_READ) return "";
        }
    }
    ERR_clear_error();
    return c_done && s_done ? negotiated_group(server.get()) : "";
}

}  // namespace

TEST(TlsGroups, UpstreamListWhereSupported) {
    if (library_has_group("X25519MLKEM768")) {
        EXPECT_EQ(net::tls_groups(net::TlsContextKind::Proxy),
                  "*X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:*X25519:secp256r1:secp384r1:secp521r1");
        EXPECT_EQ(net::tls_groups(net::TlsContextKind::Probe), "*X25519MLKEM768:*X25519:secp256r1:secp384r1:secp521r1");
    } else {
        // OpenSSL 3.0-3.4: the hybrids and the '*' key share markers go.
        EXPECT_EQ(net::tls_groups(net::TlsContextKind::Proxy), "X25519:secp256r1:secp384r1:secp521r1");
        EXPECT_EQ(net::tls_groups(net::TlsContextKind::Probe), "X25519:secp256r1:secp384r1:secp521r1");
    }
}

TEST(TlsGroups, ContextsBuildOnTheLinkedLibrary) {
    EXPECT_NE(net::client_tls_context(false, net::TlsContextKind::Proxy), nullptr);
    EXPECT_NE(net::client_tls_context(false, net::TlsContextKind::Probe), nullptr);
    EXPECT_NE(net::client_tls_context(true, net::TlsContextKind::Proxy), nullptr);
}

TEST(TlsGroups, HandshakeUsesMlKemWhenAvailable) {
    const std::string want = library_has_group("X25519MLKEM768") ? "X25519MLKEM768" : "X25519";
    EXPECT_EQ(handshake_group(net::TlsContextKind::Proxy), want);
    EXPECT_EQ(handshake_group(net::TlsContextKind::Probe), want);
}
