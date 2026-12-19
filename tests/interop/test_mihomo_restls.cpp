// Restls (mihomo's transport/restls): Shadowsocks, Snell and AnyTLS over a
// TLS 1.3 or TLS 1.2 handshake relayed to `dest` by mihomo inbounds with
// res-tls, here a mihomo trojan listener with the test certificate. After
// the handshake the data travels in Restls records shaped by the script.
#include <gtest/gtest.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"
#include "proxy/crypto.hpp"

namespace {

struct RestlsServer {
    std::string port = std::to_string(interop::free_port());
    std::string dest = std::to_string(interop::free_port());
    std::unique_ptr<interop::MihomoServer> srv;

    // `inbound` is a listener map without its closing brace.
    explicit RestlsServer(const std::string& inbound, const std::string& extra = "") {
        const std::string res = ", res-tls: {enable: true, dest: '127.0.0.1:" + dest + "', password: rpw" + extra + "}}";
        srv = std::make_unique<interop::MihomoServer>(std::vector<std::string>{
            "{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
                ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
            interop::replace_all(inbound, "{PORT}", port) + res});
    }
};

ms::proxy::OutboundPtr make(const std::string& yaml, const std::string& port) {
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(yaml, "{PORT}", port)), err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

void echo(ms::proxy::Outbound& ob, interop::MihomoServer& srv, bool udp = false, std::size_t bytes = 500000) {
    auto e = interop::echo_server();
    try {
        interop::check_tcp_echo(ob, e->port(), bytes);
        if (udp) {
            interop::UdpEcho u;
            interop::check_udp_echo(ob, u.port());
        }
    } catch (const std::exception& ex) {
        ADD_FAILURE() << ex.what() << "\n" << srv.log_text();
    }
}

std::string cert_sha256() {
    BIO* bio = BIO_new_mem_buf(interop::kCert, -1);
    X509* x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    unsigned char* der = nullptr;
    const int n = i2d_X509(x, &der);
    const std::string d(reinterpret_cast<char*>(der), static_cast<std::size_t>(n));
    OPENSSL_free(der);
    X509_free(x);
    return ms::proxy::crypto::hex(ms::proxy::crypto::sha256(d));
}

const std::string kSsIn = "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, "
                          "password: pw";
const std::string kSsOut = "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw, "
                           "plugin: restls, plugin-opts: {host: example.com, skip-cert-verify: true, ";

}  // namespace

TEST(MihomoRestls, ShadowsocksTls13) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(kSsOut + "password: rpw, version-hint: tls13}, udp: true, udp-over-tcp: true}", s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv, true, 3000000);
}

TEST(MihomoRestls, ShadowsocksTls12) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(kSsOut + "password: rpw, version-hint: tls12, force-tls12: true}, udp: true, udp-over-tcp: true}",
                   s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv, true, 3000000);
}

TEST(MihomoRestls, ScriptsWithResponses) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    // Both sides demand replies from the other; the client holds data
    // while one is owed and sends empty reply records on request.
    RestlsServer s(kSsIn, ", restls-script: '120<2,300~50<1,0<1,700~40,80?20<3', min-record-len: 40");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    for (const char* hint : {"tls13", "tls12, force-tls12: true"}) {
        auto ob = make(kSsOut + "password: rpw, version-hint: " + hint +
                           ", restls-script: '50<1,200~100<3,0<2,40?10<1,500'}}",
                       s.port);
        ASSERT_TRUE(ob);
        for (int i = 0; i < 3; ++i) echo(*ob, *s.srv, false, 200000);
    }
}

TEST(MihomoRestls, Snell) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s("{name: in, type: snell, listen: 127.0.0.1, port: {PORT}, psk: spsk, version: 5");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make("{name: n, type: snell, server: 127.0.0.1, port: {PORT}, psk: spsk, version: 5, "
                   "obfs-opts: {mode: restls, host: example.com, password: rpw, version-hint: tls13, "
                   "fingerprint: " + cert_sha256() + "}}",
                   s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv);
}

TEST(MihomoRestls, AnyTls) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s("{name: in, type: anytls, listen: 127.0.0.1, port: {PORT}, users: {u: apw}");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make("{name: n, type: anytls, server: 127.0.0.1, port: {PORT}, password: apw, sni: example.com, "
                   "skip-cert-verify: true, alpn: [h2, http/1.1], udp: true, "
                   "restls-opts: {password: rpw, version-hint: tls13}}",
                   s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv, true);
}

TEST(MihomoRestls, WrongPasswordIsNotAuthenticated) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    // The server relays the whole handshake to `dest`, which marks nothing.
    for (const char* hint : {"tls13", "tls12, force-tls12: true"}) {
        auto ob = make(kSsOut + "password: wrong, version-hint: " + hint + "}}", s.port);
        ASSERT_TRUE(ob);
        try {
            ob->dial("127.0.0.1", 9, ms::net::after_ms(10000));
            ADD_FAILURE() << hint << ": dial succeeded with a wrong Restls password";
        } catch (const std::exception& e) {
            EXPECT_NE(std::string(e.what()).find("restls: server authentication failed"), std::string::npos)
                << hint << ": " << e.what();
        }
    }
}

TEST(MihomoRestls, WrongPinFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    RestlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make("{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw, "
                   "plugin: restls, plugin-opts: {host: example.com, password: rpw, version-hint: tls12, "
                   "force-tls12: true, fingerprint: '" + std::string(64, 'a') + "'}}",
                   s.port);
    ASSERT_TRUE(ob);
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(10000));
        FAIL() << "dial succeeded with a wrong certificate pin";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("fingerprint mismatch"), std::string::npos) << e.what();
    }
}

TEST(MihomoRestls, ConfigErrorsMatchMihomo) {
    std::string err;
    const std::string ss = "{name: n, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw, "
                           "plugin: restls, plugin-opts: {host: example.com, password: p, ";
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls11}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid version hint: should be either tls12 or tls13");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls13, restls-script: '100<255'}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid script \"100<255\": too many response in "
                   "restls script, expect < 255, actual 255");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls13, restls-script: '100x'}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid script \"100x\": unexpected content \"x\"");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls13, restls-script: '40000'}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid script \"40000\": target len > 32768");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls13, restls-script: '30000~5000'}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: invalid script \"30000~5000\": random target len "
                   "> 32768");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: tls13, fingerprint: chrome}}"), err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize restls-plugin error: `fingerprint` is used for TLS certificate pinning. "
                   "If you need to specify the browser fingerprint, use `client-fingerprint`");
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: snell, server: 1.2.3.4, port: 8388, psk: x, obfs-opts: {mode: restls, "
                   "host: example.com, password: p, version-hint: tls13, fingerprint: 'abcd'}}"),
        err));
    EXPECT_EQ(err, "snell 1.2.3.4:8388 initialize restls-plugin error: fingerprint string length error,need sha256 "
                   "fingerprint");
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: anytls, server: 1.2.3.4, port: 443, password: p, "
                   "restls-opts: {password: p, version-hint: x}}"),
        err));
    EXPECT_EQ(err, "invalid version hint: should be either tls12 or tls13");
    EXPECT_TRUE(ms::proxy::make_outbound(YAML::Load(ss + "version-hint: TLS13, restls-script: ' 100 ~ 5 < 2 ,, 7'}}"),
                                         err))
        << err;
}
