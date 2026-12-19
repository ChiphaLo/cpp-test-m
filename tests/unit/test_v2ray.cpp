#include <gtest/gtest.h>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "test_util.hpp"

namespace {
using namespace ms;
using namespace std::string_literals;

proxy::OutboundPtr node(std::uint16_t port, const std::string& options, std::string& err) {
    return proxy::make_outbound(YAML::Load("{name: test, server: 127.0.0.1, port: " + std::to_string(port) +
                                           ", type: " + options + "}"), err);
}

TEST(V2Ray, ParsesNodeOptionsWithoutNetworkAccess) {
    std::string err;
    auto vm = node(443, "vmess, uuid: user, alterId: '0', cipher: auto, udp: true", err);
    ASSERT_TRUE(vm) << err;
    EXPECT_EQ(vm->type_name(), "Vmess");
    EXPECT_TRUE(vm->supports_udp());
    auto padded = node(443, "vmess, uuid: user, global-padding: true", err);
    ASSERT_TRUE(padded) << err;
    auto vl = node(443, "vless, uuid: user, encryption: none, tls: true", err);
    ASSERT_TRUE(vl) << err;
    EXPECT_EQ(vl->type_name(), "Vless");
    EXPECT_EQ(vl->addr(), "127.0.0.1:443");
    EXPECT_FALSE(vl->supports_udp());
    EXPECT_THROW(vl->listen_packet(net::after_ms(100)), net::NetError);
    auto upgrade = node(443, "vless, uuid: user, network: httpupgrade, httpupgrade-opts: {path: /raw}", err);
    ASSERT_TRUE(upgrade) << err;
    auto xhttp = node(443, "vless, uuid: user, tls: true, network: xhttp, xhttp-opts: {mode: stream-one}", err);
    ASSERT_TRUE(xhttp) << err;
    auto xhttp_split = node(443, "vless, uuid: user, tls: true, network: xhttp, xhttp-opts: {mode: stream-up}", err);
    ASSERT_TRUE(xhttp_split) << err;
    auto xhttp_packet = node(443, "vless, uuid: user, tls: true, network: xhttp, xhttp-opts: {mode: packet-up}", err);
    ASSERT_TRUE(xhttp_packet) << err;
    err.clear();
    auto plain_xhttp = node(443, "vless, uuid: user, network: xhttp, xhttp-opts: {mode: stream-one}", err);
    ASSERT_TRUE(plain_xhttp) << err;  // h2c, as mihomo allows
    EXPECT_FALSE(node(443,
                      "vless, uuid: user, network: xhttp, "
                      "xhttp-opts: {mode: stream-one, download-settings: {path: /d}}",
                      err));
    EXPECT_NE(err.find("cannot be used with download-settings"), std::string::npos);
    err.clear();
    EXPECT_FALSE(node(443, "vless, uuid: user, network: xhttp, alpn: [h3]", err));
    EXPECT_NE(err.find("HTTP/3 requires TLS"), std::string::npos);
    auto mux = node(443, "vless, uuid: user, smux: {enabled: true, protocol: smux}", err);
    ASSERT_TRUE(mux) << err;
    EXPECT_TRUE(mux->supports_udp());  // sing-mux carries UDP itself
    auto only_tcp = node(443, "vless, uuid: user, smux: {enabled: true, only-tcp: true}", err);
    ASSERT_TRUE(only_tcp) << err;
    EXPECT_FALSE(only_tcp->supports_udp());
    err.clear();
    EXPECT_FALSE(node(443, "vless, uuid: user, smux: {enabled: true, protocol: mplex}", err));
    EXPECT_EQ(err, "unknown protocol: mplex");

    for (auto options : {"vmess", "vless", "vmess, uuid: user, alterId: 1", "vmess, uuid: user, cipher: aes-128-cfb",
                         "vmess, uuid: user, authenticated-length: true",
                         "vless, uuid: user, flow: xtls-rprx-vision", "vless, uuid: user, encryption: invalid",
                         "vless, uuid: user, network: invalid",
                         "vless, uuid: user, tls: true, ech-opts: {enable: true, config: '!!!'}",
                         "vless, uuid: user, tls: true, reality-opts: {public-key: abc}"}) {
        SCOPED_TRACE(options);
        err.clear();
        EXPECT_FALSE(node(443, options, err));
        EXPECT_FALSE(err.empty());
    }
}

TEST(Vless, TcpHeaderAddressesAndResponseAddons) {
    // Independent UUIDv5(nil, "test-id") vector. Both this custom ID and
    // the canonical UUID must produce the same bytes on the wire.
    const std::string id = "0a3ed06e5daf5efc8552ed40c62d6111";
    for (const auto& [host, encoded] : std::vector<std::pair<std::string, std::string>>{
             {"127.0.0.1", "017f000001"}, {"example.com", "020b6578616d706c652e636f6d"},
             {"2001:db8::1", "0320010db8000000000000000000000001"}}) {
        SCOPED_TRACE(host);
        const auto expected = "00" + id + "000101bb" + encoded;
        testsupport::TestServer server([expected](net::Stream& s) {
            const auto dl = net::after_ms(3000);
            std::string request(expected.size() / 2, '\0');
            s.read_exact(request.data(), request.size(), dl);
            EXPECT_EQ(proxy::crypto::hex(request), expected);
            s.write_all("\x00\x03xyzpayload"s, dl);
        });
        std::string err;
        auto ob = node(server.port(), host == "example.com" ? "vless, uuid: test-id"
                                                           : "vless, uuid: 0a3ed06e-5daf-5efc-8552-ed40c62d6111", err);
        ASSERT_TRUE(ob) << err;
        const auto dl = net::after_ms(3000);
        auto s = ob->dial(host, 443, dl);
        EXPECT_EQ(s->read_all(dl), "payload");
        EXPECT_THROW(ob->dial(std::string(256, 'x'), 443, dl), net::NetError);
    }
}

TEST(Vless, RejectsInvalidVersionOrTruncatedAddons) {
    for (auto reply : {"\x01\x00payload"s, "\x00\x04xy"s}) {
        testsupport::TestServer server([reply](net::Stream& s) {
            const auto dl = net::after_ms(3000);
            char request[26];
            s.read_exact(request, sizeof request, dl);
            s.write_all(reply, dl);
        });
        std::string err;
        auto ob = node(server.port(), "vless, uuid: user", err);
        ASSERT_TRUE(ob) << err;
        const auto dl = net::after_ms(3000);
        auto s = ob->dial("127.0.0.1", 80, dl);
        char c = 0;
        EXPECT_THROW(s->read_some(&c, 1, dl), net::NetError);
        EXPECT_THROW(s->read_some(&c, 1, dl), net::NetError);
        EXPECT_EQ(c, 0);
    }
}

TEST(Vless, XudpConsumesTruncatedDatagramsAndRejectsBadMetadata) {
    testsupport::TestServer server([](net::Stream& s) {
        const auto dl = net::after_ms(3000);
        char request[19];
        s.read_exact(request, sizeof request, dl);
        EXPECT_EQ(request[18], 3);  // Mux, no destination in the request header
        std::string frame(17, '\0');
        s.read_exact(frame.data(), frame.size(), dl);
        EXPECT_EQ(proxy::crypto::hex(frame), "000c00000101020035017f000001000178");
        // Withhold the response until a second datagram follows the timeout.
        s.read_exact(frame.data(), frame.size(), dl);
        EXPECT_EQ(proxy::crypto::hex(frame), "000c00000201020035017f000001000178");
        std::string response;
        ASSERT_TRUE(proxy::crypto::unhex("0000"                              // VLESS response
                                        "000400000400"                      // keepalive
                                        "000400000201000568656c6c6f"        // implicit source, hello
                                        "000c00000201020036017f00000200026f6b"  // 127.0.0.2:54, ok
                                        "0003", response));                 // malformed header length
        s.write_all(response, dl);
    });
    std::string err;
    auto ob = node(server.port(), "vless, uuid: user, udp: true", err);
    ASSERT_TRUE(ob) << err;
    const auto dl = net::after_ms(3000);
    auto pc = ob->listen_packet(dl);
    pc->send_to("x", 1, {"127.0.0.1", 53}, dl);
    char buf[2];
    net::Endpoint from;
    try {
        pc->recv_from(buf, sizeof buf, from, net::after_ms(20));
        FAIL() << "unexpected response";
    } catch (const net::NetError& e) {
        ASSERT_TRUE(e.timeout());
    }
    pc->send_to("x", 1, {"127.0.0.1", 53}, dl);
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 2u);
    EXPECT_EQ(std::string(buf, 2), "he");
    EXPECT_EQ(from.port, 53);
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 2u);
    EXPECT_EQ(std::string(buf, 2), "ok");
    EXPECT_EQ(from.host, "127.0.0.2");
    EXPECT_EQ(from.port, 54);
    EXPECT_THROW(pc->recv_from(buf, sizeof buf, from, dl), net::NetError);
}

TEST(Vless, PacketAddrWireFramingAcrossAddressFamilies) {
    testsupport::TestServer server([](net::Stream& s) {
        const auto dl = net::after_ms(3000);
        constexpr std::string_view destination = "sp.packet-addr.v2fly.arpa";
        std::string request(23 + destination.size(), '\0');
        s.read_exact(request.data(), request.size(), dl);
        EXPECT_EQ(proxy::crypto::hex(std::string_view(request).substr(17, 6)), "000201bb0219");
        EXPECT_EQ(request.substr(23), destination);
        char first[10], second[22];
        s.read_exact(first, sizeof first, dl);
        s.read_exact(second, sizeof second, dl);
        EXPECT_EQ(proxy::crypto::hex({first, sizeof first}), "0008017f000001003578");
        EXPECT_EQ(proxy::crypto::hex({second, sizeof second}), "00140220010db8000000000000000000000001003679");
        std::string response;
        ASSERT_TRUE(proxy::crypto::unhex("0000"                  // VLESS response
                                        "000c017f000001003568656c6c6f"
                                        "00140220010db8000000000000000000000001003679"
                                        "0003010000", response));
        s.write_all(response, dl);
    });
    std::string err;
    auto ob = node(server.port(), "vless, uuid: user, udp: true, packet-addr: true", err);
    ASSERT_TRUE(ob) << err;
    const auto dl = net::after_ms(3000);
    auto pc = ob->listen_packet(dl);
    EXPECT_THROW(pc->send_to("x", 1, {"example.com", 53}, dl), net::NetError);
    EXPECT_THROW(pc->send_to("x", 65535, {"127.0.0.1", 53}, dl), net::NetError);
    pc->send_to("x", 1, {"127.0.0.1", 53}, dl);
    pc->send_to("y", 1, {"[2001:db8::1]", 54}, dl);
    char buf[2];
    net::Endpoint from;
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 2u);
    EXPECT_EQ(std::string(buf, 2), "he");
    EXPECT_EQ(from.host, "127.0.0.1");
    EXPECT_EQ(from.port, 53);
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 1u);
    EXPECT_EQ(buf[0], 'y');
    EXPECT_EQ(from.host, "2001:db8::1");
    EXPECT_EQ(from.port, 54);
    EXPECT_THROW(pc->recv_from(buf, sizeof buf, from, dl), net::NetError);
}

}  // namespace
