// Encrypted Client Hello against mihomo listeners configured with ech-key
// (Go's crypto/tls server side). The server only proves it decrypted the
// inner hello through the acceptance signal in its random, which the client
// checks, so a passing echo means ECH was accepted.
#include "mihomo_harness.hpp"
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
