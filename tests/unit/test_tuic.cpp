#include <gtest/gtest.h>

#include <deque>
#include <utility>

#include "proxy/tuic.hpp"
#include "proxy/uot.hpp"

namespace {
using namespace ms;
using namespace std::string_literals;
using proxy::TuicRelay;
using proxy::TuicVersion;

TEST(Tuic, ValidatesNodeOptionsBeforeDial) {
    std::string err;
    auto node = [](const std::string& options) {
        return YAML::Load("{name: test, type: tuic, server: example.com, port: 443, " + options + "}");
    };
    auto v4 = proxy::make_outbound(node("token: secret, fast-open: true, request-timeout: '1500'"), err);
    ASSERT_TRUE(v4) << err;
    EXPECT_EQ(v4->type_name(), "Tuic");
    EXPECT_TRUE(v4->supports_udp());
    auto opts = node("uuid: 2b0c2e3a-8c4e-4c1d-9d3e-001111111111, password: secret, alpn: [h3], "
                     "congestion-controller: new_reno, udp-relay-mode: quic, ip: 127.0.0.1");
    auto v5 = proxy::make_outbound(opts, err);
    ASSERT_TRUE(v5) << err;
    EXPECT_EQ(opts["server"].Scalar(), "example.com");
    EXPECT_TRUE(v5->supports_udp());
    EXPECT_THROW(v5->dial("", 443, net::after_ms(50)), net::NetError);
    EXPECT_THROW(v5->dial("example.com", 0, net::after_ms(50)), net::NetError);
    for (const auto* option : {"token: t, udp-over-stream: true",
                               "token: t, udp-over-stream: 1, udp-over-stream-version: 0",
                               "token: t, udp-over-stream: true, udp-over-stream-version: 1",
                               "token: t, udp-over-stream: true, udp-over-stream-version: '2', udp-relay-mode: quic"}) {
        EXPECT_TRUE(proxy::make_outbound(node(option), err)) << option << " " << err;
    }

    for (const auto* bad : {"password: secret", "uuid: 2b0c2e3a8c4e4c1d9d3e001111111111",
                            "uuid: not-a-uuid, password: secret", "token: t, password: p", "token: t, uuid: x",
                            "token: t, udp-relay-mode: other", "token: t, udp-relay-mode: []",
                            "token: t, congestion-controller: other", "token: t, ip: not-an-ip", "token: t, alpn: []",
                            "token: t, udp-over-stream: []", "token: t, ech-opts: {enable: true, config: '!!!'}",
                            "token: t, udp-over-stream-version: 3", "token: t, udp-over-stream-version: -1",
                            "token: t, udp-over-stream-version: 2x", "token: t, udp-over-stream-version: []",
                            "token: t, max-udp-relay-packet-size: 65536", "token: t, max-datagram-frame-size: 5",
                            "token: t, request-timeout: 5x", "token: t, max-udp-relay-packet-size: -1",
                            "token: t, fingerprint: []", "token: t, fingerprint: abc, skip-cert-verify: true"}) {
        SCOPED_TRACE(bad);
        err.clear();
        EXPECT_FALSE(proxy::make_outbound(node(bad), err));
        EXPECT_FALSE(err.empty());
    }

    auto ech = proxy::make_outbound(node("token: t, ech-opts: {enable: true}"), err);
    EXPECT_EQ(static_cast<bool>(ech), proxy::quic_ech_available()) << err;
}

struct PacketSession final : proxy::QuicSession {
    std::deque<std::string> packets, streams;
    std::size_t mtu = 1200;
    bool closed = false;

    net::StreamPtr open_bidi(net::Deadline, std::string_view) override { return {}; }
    std::int64_t open_uni(net::Deadline) override { return 2; }
    void write_uni(std::int64_t, std::string_view data, bool fin, net::Deadline) override {
        EXPECT_TRUE(fin);
        streams.emplace_back(data);
    }
    static std::string pop(std::deque<std::string>& input) {
        if (input.empty()) throw net::NetError(net::NetError::Kind::Timeout, "empty test queue");
        auto data = std::move(input.front());
        input.pop_front();
        return data;
    }
    std::string recv_uni(net::Deadline) override { return pop(streams); }
    std::string recv_datagram(net::Deadline) override { return pop(packets); }
    void send_datagram(std::string_view data, net::Deadline) override {
        EXPECT_LE(data.size(), mtu);
        packets.emplace_back(data);
    }
    std::size_t max_datagram_size() const override { return mtu; }
    void activate_hysteria2(std::uint64_t) override { FAIL() << "unexpected Hysteria2 negotiation"; }
    std::string export_key(std::string_view, std::string_view, std::size_t) override { return {}; }
    void close() override { closed = true; }
};

TEST(Tuic, V5ReassemblesInterleavedDatagramsWithDuplicates) {
    auto wire = std::make_shared<PacketSession>();
    auto pc = proxy::tuic_packet(wire, TuicVersion::V5, TuicRelay::Native, 4);
    const auto dl = net::after_ms(1000);
    pc->send_to("123456789", 9, {"example.org", 443}, dl);
    pc->send_to("abcdefg", 7, {"127.0.0.1", 53}, dl);
    ASSERT_EQ(wire->packets.size(), 5u);
    const auto frames = wire->packets;
    EXPECT_EQ(frames[0].substr(0, 2), "\x05\x02"s);
    EXPECT_EQ(frames[0].substr(6), "\x03\x00\x00\x04\x00\x0b"s + "example.org" + "\x01\xbb"s + "1234");
    EXPECT_EQ(frames[1].substr(6), "\x03\x01\x00\x04\xff"s + "5678");
    EXPECT_EQ(frames[2].substr(6), "\x03\x02\x00\x01\xff"s + "9");
    EXPECT_EQ(frames[2].substr(2, 4), frames[0].substr(2, 4));
    EXPECT_NE(frames[3].substr(4, 2), frames[0].substr(4, 2));
    wire->packets = {"\x05\x04", frames[1], frames[3], frames[1], frames[2], frames[4], frames[0]};
    char buf[16];
    net::Endpoint from;
    ASSERT_EQ(pc->recv_from(buf, 5, from, dl), 5u);
    EXPECT_EQ(std::string(buf, 5), "abcde");
    EXPECT_EQ(from.host, "127.0.0.1");
    EXPECT_EQ(from.port, 53);
    ASSERT_EQ(pc->recv_from(buf, sizeof buf, from, dl), 9u);
    EXPECT_EQ(std::string(buf, 9), "123456789");
    EXPECT_EQ(from.host, "example.org");
    EXPECT_EQ(from.port, 443);
    pc->close();
    pc->close();
    ASSERT_EQ(wire->streams.size(), 1u);
    EXPECT_EQ(wire->streams.front(), "\x05\x03"s + frames[0].substr(2, 2));
    EXPECT_TRUE(wire->closed);
    EXPECT_THROW(pc->recv_from(buf, sizeof buf, from, dl), net::NetError);
}

TEST(Tuic, V5RejectsMalformedPacketsAndTooManyFragments) {
    auto wire = std::make_shared<PacketSession>();
    auto pc = proxy::tuic_packet(wire, TuicVersion::V5, TuicRelay::Native, 1);
    const auto dl = net::after_ms(1000);
    const net::Endpoint peer{"127.0.0.1", 53};
    std::string large(256, 'x');
    EXPECT_THROW(pc->send_to(large.data(), large.size(), peer, dl), net::NetError);
    EXPECT_TRUE(wire->packets.empty());
    pc->send_to("xy", 2, peer, dl);
    ASSERT_EQ(wire->packets.size(), 2u);
    const auto frames = std::move(wire->packets);
    for (int pos : {0, 1, 2, 6, 7, 9, 10}) {
        SCOPED_TRACE(pos);
        auto bad = frames[0];
        bad[pos] ^= pos == 6 ? 2 : 0x80;
        wire->packets = {bad};
        net::Endpoint from;
        char ch = 0;
        try {
            pc->recv_from(&ch, 1, from, dl);
            FAIL() << "accepted invalid packet";
        } catch (const net::NetError& e) {
            EXPECT_EQ(e.kind(), net::NetError::Kind::Protocol);
        }
        EXPECT_EQ(ch, 0);
    }
}

TEST(Tuic, NativeMtuAndV4SizeLimits) {
    auto wire = std::make_shared<PacketSession>();
    wire->mtu = 35;
    const auto dl = net::after_ms(1000);
    const net::Endpoint peer{"::1", 5353};
    std::string payload(9, 'x');
    auto v4 = proxy::tuic_packet(wire, TuicVersion::V4, TuicRelay::Native, 1252);
    EXPECT_THROW(v4->send_to(payload.data(), payload.size(), peer, dl), net::NetError);
    EXPECT_TRUE(wire->packets.empty());
    auto v5 = proxy::tuic_packet(wire, TuicVersion::V5, TuicRelay::Native, 1252);
    v5->send_to(payload.data(), payload.size(), peer, dl);
    ASSERT_EQ(wire->packets.size(), 2u);
    EXPECT_EQ(wire->packets.front().size(), wire->mtu);
}

TEST(Tuic, StreamRelayUsesOneUniStreamPerPacket) {
    for (auto version : {TuicVersion::V4, TuicVersion::V5}) {
        auto wire = std::make_shared<PacketSession>();
        auto pc = proxy::tuic_packet(wire, version, TuicRelay::Quic, 1200);
        const auto dl = net::after_ms(1000);
        const net::Endpoint peer{"2001:db8::1", 65535};
        std::string payload(65536, 'a');
        EXPECT_THROW(pc->send_to(payload.data(), payload.size(), peer, dl), net::NetError);
        payload.pop_back();
        pc->send_to(payload.data(), payload.size(), peer, dl);
        EXPECT_TRUE(wire->packets.empty());
        ASSERT_EQ(wire->streams.size(), 1u);
        EXPECT_EQ(wire->streams.front().size(), payload.size() + (version == TuicVersion::V4 ? 27 : 29));
        net::Endpoint from;
        std::string got(payload.size(), '\0');
        ASSERT_EQ(pc->recv_from(got.data(), got.size(), from, dl), got.size());
        EXPECT_TRUE(got == payload);
        EXPECT_EQ(from.host, peer.host);
        EXPECT_EQ(from.port, peer.port);
    }
}

struct UotStream final : net::Stream {
    std::string input, output;
    std::size_t read_some(void* buf, std::size_t n, net::Deadline) override {
        if (input.empty()) throw net::NetError(net::NetError::Kind::Timeout, "empty test stream");
        const auto got = input.copy(static_cast<char*>(buf), n);
        input.erase(0, got);
        return got;
    }
    void write_all(const void* buf, std::size_t n, net::Deadline) override {
        output.append(static_cast<const char*>(buf), n);
    }
    void close() override {}
};

TEST(Tuic, UdpOverStreamFramesAndLazyV2Request) {
    const auto dl = net::after_ms(1000);
    const auto request = "\x00\x01\x7f\x00\x00\x01\x00\x35"s;
    const auto ipv4 = "\x00\x7f\x00\x00\x01\x00\x35\x00\x03"s + "a\0b"s;
    const auto ipv6 = "\x01"s + std::string(15, '\0') + "\x01\x14\xe9\x00\x00"s;
    const auto domain = "\x02\x03"s + "abc" + "\x01\xbb\x00\x01z"s;
    for (bool v2 : {false, true}) {
        SCOPED_TRACE(v2);
        auto stream = std::make_unique<UotStream>();
        auto* wire = stream.get();
        proxy::UotPacketConn pc(std::move(stream), v2);
        EXPECT_THROW(pc.send_to(nullptr, 65536, {"127.0.0.1", 53}, dl), net::NetError);
        EXPECT_THROW(pc.send_to("x", 1, {std::string(256, 'a'), 53}, dl), net::NetError);
        ASSERT_TRUE(wire->output.empty());
        pc.send_to("a\0b", 3, {"127.0.0.1", 53}, dl);
        pc.send_to(nullptr, 0, {"::1", 5353}, dl);
        pc.send_to("z", 1, {"abc", 443}, dl);
        EXPECT_EQ(wire->output, (v2 ? request : ""s) + ipv4 + ipv6 + domain);

        // Short destination buffers truncate a packet, never the next frame.
        wire->input = ipv4 + ipv6 + domain;
        net::Endpoint from;
        char buf[2];
        ASSERT_EQ(pc.recv_from(buf, sizeof buf, from, dl), 2u);
        EXPECT_EQ(std::string(buf, 2), "a\0"s);
        EXPECT_EQ(from.host, "127.0.0.1");
        EXPECT_EQ(from.port, 53);
        EXPECT_EQ(pc.recv_from(buf, sizeof buf, from, dl), 0u);
        EXPECT_EQ(from.host, "::1");
        EXPECT_EQ(from.port, 5353);
        ASSERT_EQ(pc.recv_from(buf, sizeof buf, from, dl), 1u);
        EXPECT_EQ(buf[0], 'z');
        EXPECT_EQ(from.host, "abc");
        EXPECT_EQ(from.port, 443);
        pc.close();
        pc.close();
        EXPECT_THROW(pc.send_to("x", 1, {"127.0.0.1", 53}, dl), net::NetError);
        EXPECT_THROW(pc.recv_from(buf, sizeof buf, from, dl), net::NetError);
    }
}

TEST(Tuic, UdpOverStreamResumesPartialFrameAfterTimeout) {
    const auto dl = net::after_ms(1000);
    auto stream = std::make_unique<UotStream>();
    auto* wire = stream.get();
    proxy::UotPacketConn pc(std::move(stream), false);
    const auto frame = "\x02\x03"s + "abc" + "\x01\xbb\x00\x03xyz"s;
    char buf[3]{};
    net::Endpoint from;
    for (char c : frame) {
        try {
            pc.recv_from(buf, sizeof buf, from, dl);
            FAIL() << "accepted incomplete UoT frame";
        } catch (const net::NetError& e) {
            ASSERT_TRUE(e.timeout()) << e.what();
        }
        EXPECT_TRUE(from.host.empty());
        wire->input.push_back(c);
    }
    ASSERT_EQ(pc.recv_from(buf, sizeof buf, from, dl), 3u);
    EXPECT_EQ(std::string(buf, 3), "xyz");
    EXPECT_EQ(from.host, "abc");
    EXPECT_EQ(from.port, 443);
}

TEST(Tuic, UdpOverStreamRejectsMalformedAddresses) {
    for (const auto& frame : {"\x03"s, "\x02\x00\x01\xbb\x00\x00"s, "\x00\x7f\x00\x00\x01\0\0\0\0"s}) {
        auto stream = std::make_unique<UotStream>();
        stream->input = frame;
        proxy::UotPacketConn pc(std::move(stream), false);
        net::Endpoint from;
        char ch = 0;
        try {
            pc.recv_from(&ch, 1, from, net::after_ms(1000));
            FAIL() << "invalid UoT packet accepted";
        } catch (const net::NetError& e) {
            EXPECT_EQ(e.kind(), net::NetError::Kind::Protocol);
        }
    }
}

}  // namespace
