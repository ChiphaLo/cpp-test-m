#include <gtest/gtest.h>

#include "proxy/protocols.hpp"

namespace {

TEST(TrustTunnel, AcceptsTlsHttp2TcpSubset) {
    const auto node = YAML::Load(R"(
name: relay
type: trusttunnel
server: tunnel.example
port: 443
username: user
password: secret
)");
    std::string err;
    auto outbound = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(outbound) << err;
    EXPECT_EQ(outbound->type_name(), "TrustTunnel");
    EXPECT_FALSE(outbound->supports_udp());
}

TEST(TrustTunnel, RejectsUnsupportedModesAndAlpn) {
    auto node = YAML::Load("{name: t, type: trusttunnel, server: relay.example, port: 443}");
    std::string err;
    node["quic"] = true;
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_NE(err.find("QUIC"), std::string::npos);

    node.remove("quic");
    node["udp"] = true;
    err.clear();
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_NE(err.find("UDP"), std::string::npos);

    node.remove("udp");
    node["alpn"] = YAML::Load("[http/1.1]");
    err.clear();
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_NE(err.find("ALPN h2"), std::string::npos);
}

}  // namespace
