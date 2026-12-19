// ShadowQuic against mihomo's shadowquic listener: QUIC v1 and v2, TCP,
// UDP by datagram and by unidirectional stream, and the Brutal extension.
// Unauthenticated clients are relayed to jls-upstream, here nothing at all.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"

#ifdef MIAOSPEED_HAVE_QUIC
namespace {

struct Server {
    std::string port = std::to_string(interop::free_port());
    std::unique_ptr<interop::MihomoServer> srv;
    explicit Server(const std::string& extra = {}) {
        srv = std::make_unique<interop::MihomoServer>(std::vector<std::string>{
            "{name: in, type: shadowquic, listen: 127.0.0.1, port: " + port +
            ", users: [{username: su, password: spw}], jls-upstream: {addr: '127.0.0.1:1'}" + extra + "}"});
    }
};

ms::proxy::OutboundPtr make(const std::string& port, const std::string& extra) {
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 127.0.0.1, port: " + port +
                   ", username: su, password: spw, sni: example.com, udp: true" + extra + "}"),
        err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

void run(const std::string& server_extra, const std::string& client_extra) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s(server_extra);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, client_extra);
    ASSERT_TRUE(ob);
    auto e = interop::echo_server();
    const char* stage = "TCP";
    try {
        interop::check_tcp_echo(*ob, e->port(), 2000000);
        stage = "UDP";
        interop::UdpEcho u;
        interop::check_udp_echo(*ob, u.port());
    } catch (const std::exception& ex) {
        ADD_FAILURE() << stage << ": " << ex.what() << "\n" << s.srv->log_text();
    }
}

}  // namespace

TEST(MihomoShadowQuic, V1Datagram) { run("", ""); }
TEST(MihomoShadowQuic, V1UdpOverStream) { run("", ", udp-over-stream: true"); }
TEST(MihomoShadowQuic, FixedSmallReceiveWindows) {
    run("", ", udp-over-stream: true, recv-window-conn: 8192, recv-window: 32768, max-open-streams: 1, "
            "disable-mtu-discovery: true");
}
TEST(MihomoShadowQuic, V2Datagram) { run(", quic-versions: [v2]", ", quic-versions: [v2]"); }
TEST(MihomoShadowQuic, V2UdpOverStream) {
    run(", quic-versions: [v2]", ", quic-versions: [v2], udp-over-stream: true");
}
TEST(MihomoShadowQuic, CustomAlpnAndBbr) {
    run(", alpn: [hq-29]", ", alpn: [hq-29], congestion-controller: bbr, keep-alive-interval: 1000");
}
TEST(MihomoShadowQuic, BrutalNegotiation) { run(", up: 200, down: 200", ", up: '100 Mbps', down: 50"); }

TEST(MihomoShadowQuic, WrongPasswordFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s;
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 127.0.0.1, port: " + s.port +
                   ", username: su, password: wrong, sni: example.com}"),
        err);
    ASSERT_TRUE(ob) << err;
    EXPECT_ANY_THROW(ob->dial("127.0.0.1", 9, ms::net::after_ms(3000)));
}

TEST(MihomoShadowQuic, ConfigErrorsMatchMihomo) {
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 1.2.3.4, port: 443, quic-versions: [v1, draft-29]}"), err));
    EXPECT_EQ(err, "unsupported QUIC version \"draft-29\" (supported: v1, v2)");
}

// With up: 1 (Mbps) the negotiated Brutal rate caps the upload at 125 kB/s,
// so a 400 kB echo cannot finish in much under 3 seconds.
TEST(MihomoShadowQuic, BrutalLimitsSendRate) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s(", down: 100");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, ", up: 1, down: 100");
    ASSERT_TRUE(ob);
    auto e = interop::echo_server();
    const auto start = std::chrono::steady_clock::now();
    interop::check_tcp_echo(*ob, e->port(), 400000);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_GT(elapsed, std::chrono::milliseconds(2500));
}

#endif  // MIAOSPEED_HAVE_QUIC
