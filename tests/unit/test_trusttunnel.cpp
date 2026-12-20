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

TEST(TrustTunnel, OptionsMatchMihomo) {
    auto node = YAML::Load("{name: t, type: trusttunnel, server: relay.example, port: 443}");
    std::string err;
    node["udp"] = true;
    node["max-connections"] = 4;
    node["health-check"] = true;
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    EXPECT_TRUE(ob->supports_udp());

    node["alpn"] = YAML::Load("[http/1.1]");
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
    EXPECT_EQ(err, "require alpn h2");

    node["alpn"] = YAML::Load("[h2]");
    node["quic"] = true;
    EXPECT_FALSE(ms::proxy::make_outbound(node, err));
#ifdef MIAOSPEED_HAVE_QUIC
    EXPECT_EQ(err, "require alpn h3");
    node.remove("alpn");
    EXPECT_TRUE(ms::proxy::make_outbound(node, err)) << err;
#endif
}

}  // namespace
