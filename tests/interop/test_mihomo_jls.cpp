// JLS (mihomo's transport/jls): Shadowsocks, Snell and AnyTLS over a TLS
// 1.3 handshake whose randoms authenticate both sides, against mihomo
// inbounds with jls-config. Unauthenticated clients are relayed to `dest`,
// here a mihomo trojan listener with the test certificate.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"

namespace {

struct JlsServer {
    std::string port = std::to_string(interop::free_port());
    std::string dest = std::to_string(interop::free_port());
    std::unique_ptr<interop::MihomoServer> srv;

    // `inbound` is a listener map without its closing brace.
    explicit JlsServer(const std::string& inbound) {
        const std::string jls = ", jls-config: {enable: true, users: [{username: ju, password: jpw}], sni: example.com, "
                                "dest: '127.0.0.1:" + dest + "'}}";
        srv = std::make_unique<interop::MihomoServer>(std::vector<std::string>{
            "{name: dest, type: trojan, listen: 127.0.0.1, port: " + dest +
                ", users: [{password: x}], certificate: {CERT}, private-key: {KEY}}",
            interop::replace_all(inbound, "{PORT}", port) + jls});
    }
};

ms::proxy::OutboundPtr make(const std::string& yaml, const std::string& port) {
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(yaml, "{PORT}", port)), err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

void echo(ms::proxy::Outbound& ob, interop::MihomoServer& srv, bool udp = false) {
    auto e = interop::echo_server();
    try {
        interop::check_tcp_echo(ob, e->port(), 500000);
        if (udp) {
            interop::UdpEcho u;
            interop::check_udp_echo(ob, u.port());
        }
    } catch (const std::exception& ex) {
        ADD_FAILURE() << ex.what() << "\n" << srv.log_text();
    }
}

const std::string kSsIn = "{name: in, type: shadowsocks, listen: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, "
                          "password: pw";
const std::string kSsOut = "{name: n, type: ss, server: 127.0.0.1, port: {PORT}, cipher: aes-128-gcm, password: pw, "
                           "plugin: jls, plugin-opts: {host: example.com, username: ju, password: ";

}  // namespace

TEST(MihomoJls, Shadowsocks) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    JlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(kSsOut + "jpw}, udp: true, udp-over-tcp: true}", s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv, true);
}

TEST(MihomoJls, WrongPasswordIsNotAuthenticated) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    JlsServer s(kSsIn);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    // The server relays the handshake to `dest`, whose random proves nothing.
    auto ob = make(kSsOut + "wrong}}", s.port);
    ASSERT_TRUE(ob);
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(10000));
        FAIL() << "dial succeeded with a wrong JLS password";
    } catch (const std::exception& e) {
        EXPECT_NE(std::string(e.what()).find("jls authentication failed"), std::string::npos) << e.what();
    }
}

TEST(MihomoJls, Snell) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    JlsServer s("{name: in, type: snell, listen: 127.0.0.1, port: {PORT}, psk: spsk, version: 5");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make("{name: n, type: snell, server: 127.0.0.1, port: {PORT}, psk: spsk, version: 5, "
                   "obfs-opts: {mode: jls, host: example.com, username: ju, password: jpw}}",
                   s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv);
}

TEST(MihomoJls, AnyTls) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    JlsServer s("{name: in, type: anytls, listen: 127.0.0.1, port: {PORT}, users: {u: apw}");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make("{name: n, type: anytls, server: 127.0.0.1, port: {PORT}, password: apw, sni: example.com, "
                   "udp: true, jls-opts: {username: ju, password: jpw}}",
                   s.port);
    ASSERT_TRUE(ob);
    echo(*ob, *s.srv, true);
}

TEST(MihomoJls, ConfigErrorsMatchMihomo) {
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw, plugin: jls, "
                   "plugin-opts: {host: example.com, username: ju}}"),
        err));
    EXPECT_EQ(err, "ss 1.2.3.4:8388 initialize jls-plugin error: jls: password is required");
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: snell, server: 1.2.3.4, port: 8388, psk: x, obfs-opts: {mode: jls, "
                   "username: ju, password: p}}"),
        err));
    EXPECT_EQ(err, "snell 1.2.3.4:8388 initialize jls-plugin error: jls: server name is required");
}
