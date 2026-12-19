// WireGuard option parsing; the protocol itself is covered by the interop
// tests against wireguard-go.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "proxy/base.hpp"

namespace {

const std::string kPriv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const std::string kPub = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

std::string build(const std::string& extra, bool with_server = true) {
    std::string err;
    std::string yaml = "{name: w, type: wireguard, private-key: '" + kPriv + "'";
    if (with_server) yaml += ", server: 127.0.0.1, port: 51820, public-key: '" + kPub + "'";
    if (!extra.empty()) yaml += ", " + extra;
    auto ob = ms::proxy::make_outbound(YAML::Load(yaml + "}"), err);
    return ob ? std::string("ok") : err;
}

bool has(const std::string& s, const char* what) { return s.find(what) != std::string::npos; }

}  // namespace

TEST(WireGuardOptions, Basics) {
    EXPECT_EQ(build("ip: 172.16.0.2/32"), "ok");
    EXPECT_EQ(build("ipv6: 'fd01::2/128'"), "ok");
    EXPECT_EQ(build("ip: 172.16.0.2, ipv6: 'fd01::2', mtu: 1280, persistent-keepalive: 25, udp: true"), "ok");
    EXPECT_TRUE(has(build(""), "missing ip"));
    EXPECT_TRUE(has(build("ip: 10.0.0.2, mtu: 100"), "invalid mtu"));
    EXPECT_EQ(build("ip: 10.0.0.2, amnezia-wg-option: {jc: 4, jmin: 8, jmax: 80}"), "ok");
    EXPECT_TRUE(has(build("ip: 10.0.0.2, amnezia-wg-option: {jc: 4, jmin: 90, jmax: 80}"), "amnezia-wg-option"));
}

TEST(WireGuardOptions, Keys) {
    EXPECT_TRUE(has(build("ip: 10.0.0.2, pre-shared-key: 'short'"), "pre-shared-key"));
    std::string err;
    auto bad = ms::proxy::make_outbound(
        YAML::Load("{name: w, type: wireguard, server: a, port: 1, ip: 10.0.0.2, private-key: x, public-key: '" +
                   kPub + "'}"),
        err);
    EXPECT_FALSE(bad);
    EXPECT_TRUE(has(err, "private-key"));
    // Hex keys are accepted too.
    auto hex = ms::proxy::make_outbound(
        YAML::Load("{name: w, type: wireguard, server: a, port: 1, ip: 10.0.0.2, private-key: '" + kPriv +
                   "', public-key: c53201039adba14be71f886da1d8dbe9eebded08cb111b75340078999aa9f038}"),
        err);
    EXPECT_TRUE(hex) << err;
}

TEST(WireGuardOptions, Reserved) {
    EXPECT_EQ(build("ip: 10.0.0.2, reserved: [0, 128, 255]"), "ok");
    EXPECT_EQ(build("ip: 10.0.0.2, reserved: AQID"), "ok");
    EXPECT_TRUE(has(build("ip: 10.0.0.2, reserved: [1, 2]"), "reserved"));
    EXPECT_TRUE(has(build("ip: 10.0.0.2, reserved: [1, 2, 256]"), "reserved"));
}

TEST(WireGuardOptions, Peers) {
    const std::string peer = "{server: 192.0.2.1, port: 51820, public-key: '" + kPub + "', allowed-ips: ['0.0.0.0/0']}";
    EXPECT_EQ(build("ip: 10.0.0.2, peers: [" + peer + "]", false), "ok");
    EXPECT_TRUE(has(build("ip: 10.0.0.2, peers: [{server: 192.0.2.1, port: 51820, public-key: '" + kPub + "'}]", false),
                    "allowed-ips"));
    EXPECT_TRUE(has(build("ip: 10.0.0.2, peers: [{server: 192.0.2.1, port: 51820, public-key: '" + kPub +
                              "', allowed-ips: ['10.0.0.0/40']}]",
                          false),
                    "allowed-ips"));
    EXPECT_TRUE(has(build("ip: 10.0.0.2", false), "missing server"));
}
