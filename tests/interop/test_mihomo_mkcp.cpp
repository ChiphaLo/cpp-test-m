// VMess over mKCP (network: mkcp / kcp) against mihomo's VMess listener
// with mkcp-config: the simple authenticator and the seeded AES-GCM
// packets, each fake header, TLS on top, congestion control and loss.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "mihomo_harness.hpp"

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-333333333333";

void run(const std::string& kcp_in, const std::string& kcp_out, const std::string& extra_in = "",
         const std::string& extra_out = "", std::size_t bytes = 1000000, bool udp = true) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({"{name: in, type: vmess, listen: 127.0.0.1, port: " + port +
                               ", users: [{username: u, uuid: " + kUuid + ", alterId: 0}], mkcp-config: {enable: true" +
                               kcp_in + "}" + extra_in + "}"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: vmess, server: 127.0.0.1, port: " + port + ", uuid: " + kUuid +
                   ", alterId: 0, cipher: auto, udp: true, network: mkcp, mkcp-opts: {" + kcp_out + "}" + extra_out +
                   "}"),
        err);
    ASSERT_TRUE(ob) << err;
    auto e = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, e->port(), bytes);
        if (udp) {
            interop::UdpEcho u;
            interop::check_udp_echo(*ob, u.port());
        }
    } catch (const std::exception& ex) {
        ADD_FAILURE() << ex.what() << "\n" << srv.log_text();
    }
}

}  // namespace

TEST(MihomoMkcp, Defaults) { run("", "", "", "", 3000000); }

TEST(MihomoMkcp, SeedAndHeaders) {
    for (const char* h : {"none", "srtp", "utp", "wechat-video", "dtls", "wireguard"})
        run(std::string(", seed: s33d, header: ") + h, std::string("seed: s33d, header: ") + h, "", "", 300000, false);
}

TEST(MihomoMkcp, TuningAndCongestion) {
    run(", mtu: 1200, tti: 20, uplink-capacity: 10, downlink-capacity: 50, congestion: true",
        "mtu: 1200, tti: 20, uplink-capacity: 10, downlink-capacity: 50, congestion: true, write-buffer: 1048576, "
        "read-buffer: 1048576",
        "", "", 2000000);
}

TEST(MihomoMkcp, Tls) {
    run(", seed: tls", "seed: tls", ", certificate: {CERT}, private-key: {KEY}",
        ", tls: true, servername: example.com, skip-cert-verify: true", 1000000);
}

TEST(MihomoMkcp, KcpAlias) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    std::string err;
    EXPECT_TRUE(ms::proxy::make_outbound(YAML::Load("{name: n, type: vmess, server: 1.2.3.4, port: 1, uuid: " + kUuid +
                                                    ", cipher: auto, network: kcp}"),
                                         err))
        << err;
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load("{name: n, type: vless, server: 1.2.3.4, port: 1, uuid: " + kUuid +
                                                     ", network: mkcp}"),
                                          err));
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: vmess, server: 1.2.3.4, port: 1, uuid: " + kUuid +
                   ", cipher: auto, network: mkcp, tls: true, restls-opts: {password: p, version-hint: tls13}}"),
        err));
    EXPECT_EQ(err, "Restls only supports TCP transports");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load("{name: n, type: vmess, server: 1.2.3.4, port: 1, uuid: " + kUuid +
                                                     ", cipher: auto, jls-opts: {username: a, password: b}}"),
                                          err));
    EXPECT_EQ(err, "JLS requires TLS");
}
