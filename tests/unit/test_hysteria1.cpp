// Hysteria v1 option parsing; the protocol itself is covered by the
// interop tests against the upstream server.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "proxy/base.hpp"

#ifdef MIAOSPEED_HAVE_QUIC

namespace {

std::string build(const std::string& extra) {
    std::string err;
    auto node = YAML::Load("{name: h, type: hysteria, server: 127.0.0.1, port: 443, auth-str: a, " + extra + "}");
    auto ob = ms::proxy::make_outbound(node, err);
    return ob ? std::string("ok") : err;
}

}  // namespace

TEST(Hysteria1Options, Bandwidth) {
    EXPECT_EQ(build("up: 100, down: 100"), "ok");
    EXPECT_EQ(build("up: '10 MBps', down: '1 Gbps'"), "ok");
    EXPECT_EQ(build("up: '500 Kbps', down: '8 bps'"), "ok");
    EXPECT_NE(build("up: '', down: 100").find("invalid upload speed"), std::string::npos);
    EXPECT_NE(build("up: 100, down: '5 Mibps'").find("invalid download speed"), std::string::npos);
    EXPECT_NE(build("up: 0, down: 100").find("invalid upload speed"), std::string::npos);
    EXPECT_NE(build("up: '500 kbps', down: 100").find("invalid upload speed"), std::string::npos);
    EXPECT_NE(build("up: '10 xbps', down: 100").find("invalid upload speed"), std::string::npos);
}

TEST(Hysteria1Options, Protocols) {
    EXPECT_EQ(build("up: 1, down: 1, protocol: udp, obfs: x"), "ok");
    EXPECT_EQ(build("up: 1, down: 1, obfs-protocol: wechat-video"), "ok");
    EXPECT_NE(build("up: 1, down: 1, protocol: faketcp").find("faketcp"), std::string::npos);
    EXPECT_NE(build("up: 1, down: 1, protocol: quic").find("unsupported protocol"), std::string::npos);
    EXPECT_NE(build("up: 1, down: 1, protocol: wechat-video, ports: '1000-1010'").find("port hopping"),
              std::string::npos);
}

TEST(Hysteria1Options, AuthAndPorts) {
    EXPECT_NE(build("up: 1, down: 1, auth: '***'").find("base64"), std::string::npos);
    std::string err;
    auto node = YAML::Load("{name: h, type: hysteria, server: 127.0.0.1, ports: '2000-2010,3000', up: 1, down: 1}");
    EXPECT_TRUE(ms::proxy::make_outbound(node, err)) << err;
}

#endif  // MIAOSPEED_HAVE_QUIC
