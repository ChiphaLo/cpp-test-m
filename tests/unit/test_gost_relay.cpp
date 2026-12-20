#include <gtest/gtest.h>

#include "proxy/base.hpp"
#include "test_util.hpp"

namespace {

TEST(GostRelay, TcpHandshakeAndTargetFeature) {
    using namespace std::string_literals;
    testsupport::TestServer server([](ms::net::Stream& stream) {
        const auto dl = ms::net::after_ms(3000);
        std::string request(27, '\0');
        stream.read_exact(request.data(), request.size(), dl);
        std::string expected("\x01\x01\x00\x17\x02\x00\x0f\x03\x0b", 9);
        expected += "example.com";
        expected += "\x01\xbb\x04\x00\x02\x00\x00"s;
        EXPECT_EQ(request, expected);
        stream.write_all("\x01\x00\x00\x00hello"s, dl);
    });
    auto node = YAML::Load("{name: g, type: gost-relay, server: 127.0.0.1, port: " +
                           std::to_string(server.port()) + "}");
    std::string err;
    auto outbound = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(outbound) << err;
    EXPECT_EQ(outbound->type_name(), "GostRelay");
    auto stream = outbound->dial("example.com", 443, ms::net::after_ms(3000));
    EXPECT_EQ(stream->read_all(ms::net::after_ms(3000)), "hello");
}

TEST(GostRelay, UdpAssociationLengthFramesPackets) {
    using namespace std::string_literals;
    testsupport::TestServer server([](ms::net::Stream& stream) {
        const auto dl = ms::net::after_ms(3000);
        std::string request(19, '\0');
        stream.read_exact(request.data(), request.size(), dl);
        std::string expected("\x01\x81\x00\x0f\x02\x00\x07\x01\x7f\x00\x00\x01\x27\x0f\x04\x00\x02\x00\x01", 19);
        EXPECT_EQ(request, expected);
        stream.write_all("\x01\x00\x00\x00"s, dl);
        char packet[6];
        stream.read_exact(packet, sizeof packet, dl);
        EXPECT_EQ(std::string(packet, sizeof packet), "\x00\x04ping"s);
        stream.write_all("\x00\x03"s + "ack", dl);
    });
    auto node = YAML::Load("{name: g, type: gost-relay, server: 127.0.0.1, port: " +
                           std::to_string(server.port()) + ", udp: true, ip-version: ipv4}");
    std::string err;
    auto outbound = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(outbound) << err;
    ASSERT_TRUE(outbound->supports_udp());
    auto packets = outbound->listen_packet(ms::net::after_ms(3000));
    packets->send_to("ping", 4, {"localhost", 9999}, ms::net::after_ms(3000));
    char reply[16];
    ms::net::Endpoint from;
    const auto n = packets->recv_from(reply, sizeof reply, from, ms::net::after_ms(3000));
    EXPECT_EQ(std::string(reply, n), "ack");
    EXPECT_EQ(from.host, "127.0.0.1");
    EXPECT_EQ(from.port, 9999);
}

TEST(GostRelay, CanCloseUnusedUdpAssociation) {
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: g, type: gost-relay, server: 127.0.0.1, port: 1, udp: true}"), err);
    ASSERT_TRUE(ob) << err;
    auto packets = ob->listen_packet(ms::net::after_ms(1000));
    ASSERT_TRUE(packets);
    EXPECT_NO_THROW(packets->close());
    EXPECT_NO_THROW(packets->close());
    EXPECT_THROW(packets->send_to("ping", 4, {"127.0.0.1", 9999}, ms::net::after_ms(1000)), ms::net::NetError);
}

}  // namespace
