// Encrypted Client Hello against mihomo listeners configured with ech-key
// (Go's crypto/tls server side). The server only proves it decrypted the
// inner hello through the acceptance signal in its random, which the client
// checks, so a passing echo means ECH was accepted.
#include <future>
#include <pthread.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
#include <openssl/ech.h>
#endif

#include "mihomo_harness.hpp"
#include "net/tls.hpp"
#ifdef MIAOSPEED_HAVE_QUIC
#include "proxy/quic.hpp"
#endif

using interop::run_case;

namespace {

// `mihomo generate ech-keypair public.example`.
const std::string kEchConfig =
    "AEn+DQBFAAAgACAkxHpfYo3X3WA4ge1kb2nHNxcT+u/pJBFhuvcuOOZ5fAAMAAEAAQABAAIAAQADAA5wdWJsaWMuZXhhbXBsZQAA";
const std::string kEchKey =
    "\"-----BEGIN ECH KEYS-----\\n"
    "ACCKSJq6KBUs1r41odBnWtLvK17pIWUrB5PwnUgubW4ZFQBJ/g0ARQAAIAAgJMR6\\n"
    "X2KN191gOIHtZG9pxzcXE/rv6SQRYbr3LjjmeXwADAABAAEAAQACAAEAAwAOcHVi\\n"
    "bGljLmV4YW1wbGUAAA==\\n"
    "-----END ECH KEYS-----\"";
// A second key pair with the same public name, which the server does not hold.
const std::string kOtherConfig =
    "AEn+DQBFAAAgACD6AhdXfq52HB4q7juKSHbO4o9gGyboMKVGx1Pm/Ec+LgAMAAEAAQABAAIAAQADAA5wdWJsaWMuZXhhbXBsZQAA";

const std::string kTlsIn = ", certificate: {CERT}, private-key: {KEY}, ech-key: " + kEchKey;
const std::string kEchOut = ", ech-opts: {enable: true, config: " + kEchConfig + "}";

std::string fixture_pin(X509* cert) {
    unsigned char hash[32];
    unsigned len = 0;
    if (cert && X509_digest(cert, EVP_sha256(), hash, &len) == 1 && len == sizeof hash)
        return ms::proxy::crypto::hex(std::string_view(reinterpret_cast<const char*>(hash), sizeof hash));
    return {};
}

auto fixture_certificate() {
    const auto data = std::string_view(interop::kCert);
    const std::unique_ptr<BIO, decltype(&BIO_free)> pem(BIO_new_mem_buf(data.data(), data.size()), BIO_free);
    return std::unique_ptr<X509, decltype(&X509_free)>(
        PEM_read_bio_X509(pem.get(), nullptr, nullptr, nullptr), X509_free);
}

std::string trojan_in() {
    return "{name: in, type: trojan, listen: 127.0.0.1, port: {PORT}, users: [{username: u, password: pw}]" + kTlsIn +
           "}";
}

}  // namespace

TEST(MihomoEch, Trojan) {
    run_case({"ech-trojan", trojan_in(),
              "{name: n, type: trojan, server: 127.0.0.1, port: {PORT}, password: pw, sni: example.com, "
              "skip-cert-verify: true, udp: true" + kEchOut + "}",
              true});
}

TEST(MihomoEch, TrojanWithBrowserFingerprintAndAlpn) {
    run_case({"ech-trojan-fp", trojan_in(),
              "{name: n, type: trojan, server: 127.0.0.1, port: {PORT}, password: pw, sni: secret.example, "
              "skip-cert-verify: true, client-fingerprint: chrome, alpn: [h2, http/1.1]" + kEchOut + "}"});
}

TEST(MihomoEch, VlessWebSocket) {
    const std::string uuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
    run_case({"ech-vless-ws",
              "{name: in, type: vless, listen: 127.0.0.1, port: {PORT}, users: [{username: u, uuid: " + uuid +
                  "}], ws-path: /w" + kTlsIn + "}",
              "{name: n, type: vless, server: 127.0.0.1, port: {PORT}, uuid: " + uuid +
                  ", tls: true, servername: example.com, skip-cert-verify: true, network: ws, ws-opts: {path: /w}" +
                  kEchOut + "}"});
}

TEST(MihomoEch, AnyTls) {
    run_case({"ech-anytls",
              "{name: in, type: anytls, listen: 127.0.0.1, port: {PORT}, users: {u: pw}" + kTlsIn + "}",
              "{name: n, type: anytls, server: 127.0.0.1, port: {PORT}, password: pw, sni: example.com, "
              "skip-cert-verify: true" + kEchOut + "}"});
}

TEST(MihomoEch, RejectedConfigFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv{{interop::replace_all(trojan_in(), "{PORT}", port)}};
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: trojan, server: 127.0.0.1, port: " + port +
                   ", password: pw, sni: example.com, skip-cert-verify: true, ech-opts: {enable: true, config: " +
                   kOtherConfig + "}}"),
        err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), 1000);
        ADD_FAILURE() << "the handshake succeeded with a config the server does not hold";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("ECH: the server rejected"), std::string::npos) << e.what();
    }
}

TEST(MihomoEch, PinnedCertificateAndRequiredChainVerification) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(trojan_in(), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    const auto cert = fixture_certificate();
    const auto pin = fixture_pin(cert.get());
    ASSERT_EQ(pin.size(), 64u);
    const std::string base = "{name: n, type: trojan, server: 127.0.0.1, port: " + port +
                             ", password: pw, sni: example.com" + kEchOut;
    auto echo = interop::echo_server();
    std::string err;
    auto pinned = ms::proxy::make_outbound(YAML::Load(base + ", fingerprint: " + pin + "}"), err);
    ASSERT_TRUE(pinned) << err;
    interop::check_tcp_echo(*pinned, echo->port(), 4096);

    auto wrong = ms::proxy::make_outbound(YAML::Load(base + ", skip-cert-verify: true, fingerprint: '" +
                                                     std::string(64, '0') + "'}"), err);
    ASSERT_TRUE(wrong) << err;
    try {
        wrong->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
        FAIL() << "wrong certificate pin accepted";
    } catch (const ms::net::NetError& e) {
        EXPECT_NE(std::string(e.what()).find("fingerprint"), std::string::npos) << e.what();
    }
    auto untrusted = ms::proxy::make_outbound(YAML::Load(base + "}"), err);
    ASSERT_TRUE(untrusted) << err;
    EXPECT_THROW(untrusted->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000)), ms::net::NetError);
}

TEST(MihomoEch, ExplicitClientCertificateIsRejected) {
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: trojan, server: example.com, port: 443, password: pw, "
                   "certificate: missing-test-certificate.pem" + kEchOut + "}"), err);
    EXPECT_FALSE(ob);
    EXPECT_NE(err.find("ECH: client certificates are unsupported"), std::string::npos) << err;
}

#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
TEST(MihomoEch, NativeTcpHelloRetryRequest) {
    ASSERT_TRUE(ms::net::tls_ech_available());
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    ASSERT_TRUE(ctx);
    ASSERT_EQ(SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION), 1);
    // The stock OpenSSL client advertises P-384 but does not send its key
    // share in ClientHello1. A P-384-only server must request it with HRR.
    unsigned server_hellos = 0;
    SSL_CTX_set_msg_callback_arg(ctx.get(), &server_hellos);
    SSL_CTX_set_msg_callback(ctx.get(), [](int write, int, int type, const void* byte, std::size_t n,
                                          SSL*, void* counter) {
        if (write && type == SSL3_RT_HANDSHAKE && n && *static_cast<const unsigned char*>(byte) == SSL3_MT_SERVER_HELLO)
            ++*static_cast<unsigned*>(counter);
    });
    const auto cert = fixture_certificate();
    ASSERT_TRUE(cert);
    const auto key_pem = std::string_view(interop::kKey);
    const std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(BIO_new_mem_buf(key_pem.data(), key_pem.size()), BIO_free);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    ASSERT_TRUE(key);
    ASSERT_EQ(SSL_CTX_use_certificate(ctx.get(), cert.get()), 1);
    ASSERT_EQ(SSL_CTX_use_PrivateKey(ctx.get(), key.get()), 1);

    const std::unique_ptr<OSSL_ECHSTORE, decltype(&OSSL_ECHSTORE_free)> ech(
        OSSL_ECHSTORE_new(nullptr, nullptr), OSSL_ECHSTORE_free);
    const OSSL_HPKE_SUITE suite = OSSL_HPKE_SUITE_DEFAULT;
    ASSERT_TRUE(ech);
    ASSERT_EQ(OSSL_ECHSTORE_new_config(ech.get(), OSSL_ECH_CURRENT_VERSION, 0, "public.example", suite), 1);
    const std::unique_ptr<BIO, decltype(&BIO_free)> pem(BIO_new(BIO_s_mem()), BIO_free);
    ASSERT_TRUE(pem);
    // A single-entry export contains the key followed by the wire list.
    // The ALL export in OpenSSL 4.0 additionally prefixes a list length.
    ASSERT_EQ(OSSL_ECHSTORE_write_pem(ech.get(), OSSL_ECHSTORE_LAST, pem.get()), 1);
    char* encoded_pem = nullptr;
    const long pem_size = BIO_get_mem_data(pem.get(), &encoded_pem);
    ASSERT_GT(pem_size, 0);
    const std::unique_ptr<BIO, decltype(&BIO_free)> server_pem(
        BIO_new_mem_buf(encoded_pem, static_cast<int>(pem_size)), BIO_free);
    const std::unique_ptr<OSSL_ECHSTORE, decltype(&OSSL_ECHSTORE_free)> server_ech(
        OSSL_ECHSTORE_new(nullptr, nullptr), OSSL_ECHSTORE_free);
    ASSERT_TRUE(server_pem && server_ech);
    ASSERT_EQ(OSSL_ECHSTORE_read_pem(server_ech.get(), server_pem.get(), OSSL_ECH_FOR_RETRY), 1);
    ASSERT_EQ(SSL_CTX_set1_echstore(ctx.get(), server_ech.get()), 1);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> exported_key(
        PEM_read_bio_PrivateKey(pem.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    ASSERT_TRUE(exported_key);
    char* name = nullptr;
    char* header = nullptr;
    unsigned char* data = nullptr;
    long size = 0;
    ASSERT_EQ(PEM_read_bio(pem.get(), &name, &header, &data, &size), 1);
    ms::net::TlsOptions opt;
    opt.ech_config_list.assign(reinterpret_cast<const char*>(data), size);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    opt.sni = "example.com";
    opt.pin_sha256 = fixture_pin(cert.get());
    opt.record_at_a_time = true;
    ASSERT_EQ(opt.pin_sha256.size(), 64u);

    const std::unique_ptr<SSL, decltype(&SSL_free)> server(SSL_new(ctx.get()), SSL_free);
    ASSERT_TRUE(server);
    ASSERT_EQ(SSL_set1_groups_list(server.get(), "P-384"), 1);
    int fd[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fd), 0);
    testsupport::FdStream server_fd(fd[0]);
    auto client = std::make_unique<testsupport::FdStream>(fd[1]);
    const timeval bound{5, 0};
    ASSERT_EQ(::setsockopt(fd[0], SOL_SOCKET, SO_RCVTIMEO, &bound, sizeof bound), 0);
    ASSERT_EQ(::setsockopt(fd[0], SOL_SOCKET, SO_SNDTIMEO, &bound, sizeof bound), 0);
    ASSERT_EQ(SSL_set_fd(server.get(), fd[0]), 1);
    auto accept = std::async(std::launch::async, [&] {
        // OpenSSL's socket BIO may write an alert after the test client
        // exits. Keep SIGPIPE local to this worker rather than the process.
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGPIPE);
        pthread_sigmask(SIG_BLOCK, &mask, nullptr);
        if (SSL_accept(server.get()) != 1) {
            ERR_print_errors_fp(stderr);
            return false;
        }
        char* inner = nullptr;
        char* outer = nullptr;
        const bool accepted = SSL_ech_get1_status(server.get(), &inner, &outer) == SSL_ECH_STATUS_SUCCESS &&
                              inner && std::string_view(inner) == "example.com";
        OPENSSL_free(inner);
        OPENSSL_free(outer);
        return accepted && SSL_write(server.get(), "ok", 2) == 2;
    });
    auto s = ms::net::tls_client(std::move(client), opt, ms::net::after_ms(5000));
    char data_back[2];
    s->read_exact(data_back, sizeof data_back, ms::net::after_ms(5000));
    EXPECT_EQ(std::string_view(data_back, sizeof data_back), "ok");
    EXPECT_TRUE(accept.get());
    EXPECT_EQ(server_hellos, 2u);
}
#endif

#ifdef MIAOSPEED_HAVE_QUIC
namespace {
void check_quic_ech(interop::QuicMode mode) {
    if (!ms::proxy::quic_ech_available()) GTEST_SKIP() << "QUIC ECH requires OpenSSL 4 with ECH enabled";
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(mode);
    test.listener.pop_back();
    test.listener += ", ech-key: " + kEchKey + "}";
    interop::MihomoServer server({test.listener});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto node = YAML::Load(test.proxy);
    node["sni"] = "secret.example";
    node["ech-opts"]["enable"] = true;
    node["ech-opts"]["config"] = kEchConfig;
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    interop::UdpEcho udp;
    try {
        ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 32768));
        ASSERT_NO_FATAL_FAILURE(interop::check_udp_echo(*ob, udp.port()));
    } catch (const std::exception& e) {
        FAIL() << e.what() << '\n' << server.log_text();
    }

    node["ech-opts"]["config"] = kOtherConfig;
    auto wrong = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(wrong) << err;
    EXPECT_THROW(wrong->dial("127.0.0.1", echo->port(), ms::net::after_ms(3000)), ms::net::NetError);
}
}  // namespace

TEST(MihomoEch, Hysteria2Quic) { check_quic_ech(interop::QuicMode::Hysteria2); }
TEST(MihomoEch, TuicV5Quic) { check_quic_ech(interop::QuicMode::TuicV5Native); }
#endif
