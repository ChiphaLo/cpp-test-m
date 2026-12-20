// VMess and multi-destination UDP over Mekya's mKCP-over-HTTP carrier.
#include "mihomo_harness.hpp"

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-733333333333";

void check_mekya(bool tls, const std::string& alpn) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = std::to_string(interop::free_port());
    const auto tls_in = tls ? ", certificate: {CERT}, private-key: {KEY}" : "";
    interop::MihomoServer srv({"{name: in, type: vmess, listen: 127.0.0.1, port: " + port +
        ", users: [{username: u, uuid: " + kUuid + ", alterId: 0}], "
        "mekya-config: {enable: true, max-write-size: 8192, max-write-duration-ms: 180, "
        "max-simultaneous-write-connection: 4, packet-writing-buffer: 64, kcp: {mtu: 1200, tti: 20, seed: local}}"
        + tls_in + "}"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    const auto tls_out = tls ? ", tls: true, servername: example.com, skip-cert-verify: true" : "";
    auto node = YAML::Load("{name: n, type: vmess, server: 127.0.0.1, port: " + port + ", uuid: " + kUuid +
        ", cipher: aes-128-gcm, alterId: 0, udp: true, packet-encoding: xudp, network: mekya, "
        "mekya-opts: {url: 'https://localhost.invalid/mekya/poll?version=1', h2-pool-size: 2, max-write-delay: 4, "
        "max-request-size: 4096, polling-interval-initial: 20, kcp: {mtu: 1200, tti: 20, seed: local}}"
        + tls_out + (alpn.empty() ? "" : ", alpn: [" + alpn + "]") + "}");
    std::string err;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        ASSERT_NO_FATAL_FAILURE(interop::check_tcp_echo(*ob, echo->port(), 131072));
        interop::UdpEcho first, second;
        const auto deadline = ms::net::after_ms(8000);
        auto packets = ob->listen_packet(deadline);
        for (const auto target : {first.port(), second.port()}) {
            const std::string message = "mekya-" + std::to_string(target);
            packets->send_to(message.data(), message.size(), {"127.0.0.1", target}, deadline);
            char buf[128];
            ms::net::Endpoint from;
            const auto n = packets->recv_from(buf, sizeof buf, from, deadline);
            EXPECT_EQ(std::string(buf, n), message);
            EXPECT_EQ(from.port, target);
        }
        packets->close();
    } catch (const std::exception& ex) {
        FAIL() << ex.what() << "\n" << srv.log_text();
    }
}

TEST(MihomoMekya, H2Cleartext) { check_mekya(false, ""); }
TEST(MihomoMekya, H2TlsWithDefaultAlpn) { check_mekya(true, ""); }
TEST(MihomoMekya, Http11Tls) { check_mekya(true, "http/1.1"); }

TEST(Mekya, ValidatesUrlAndBounds) {
    const std::string base = "{name: n, type: vmess, network: mekya, server: 127.0.0.1, port: 443, uuid: " + kUuid;
    std::string err;
    EXPECT_TRUE(ms::proxy::make_outbound(YAML::Load(base + "}"), err)) << err;
    for (const auto& bad : {", mekya-opts: {url: 'http://example.com'}", ", mekya-opts: {max-request-size: 10}",
                            ", mekya-opts: {kcp: {tti: 1001}}", ", mekya-opts: {h2-pool-size: 9999}"}) {
        SCOPED_TRACE(bad);
        EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + bad + "}"), err));
        EXPECT_NE(err.find("mekya:"), std::string::npos) << err;
    }
}
}  // namespace
