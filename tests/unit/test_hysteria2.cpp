#include <gtest/gtest.h>

#include <algorithm>
#include <deque>
#include <utility>

#include "proxy/encoding.hpp"
#include "proxy/hysteria2.hpp"

namespace {
using namespace ms;
using namespace std::string_literals;

// Static :status name index 24, Huffman-coded "233", and a Huffman literal
// "hysteria-udp: true" as produced by the Go QPACK encoder.
const auto kStatus = "\x00\x00\x5f\x09\x83\x13\x2c\xff"s;
const auto kUdp = "\x2f\x02\x9f\xd2\x12\x5b\x0c\x35\xad\x92\xbf\x83\x4d\x96\x97"s;

std::string headers(const std::string& block) {
    std::string out(1, '\x01');
    proxy::put_quic_varint(out, block.size());
    return out + block;
}

struct SplitStream final : net::Stream {
    SplitStream(std::string in, std::string& out) : input(std::move(in)), output(out) {}
    std::string input;
    std::string& output;
    std::size_t read_some(void* dst, std::size_t n, net::Deadline) override {
        const auto got = input.copy(static_cast<char*>(dst), std::min<std::size_t>(n, 1));
        input.erase(0, got);
        return got;
    }
    void write_all(const void* src, std::size_t n, net::Deadline) override {
        output.append(static_cast<const char*>(src), n);
    }
    void close() override {}
};

struct Session final : proxy::QuicSession {
    std::string reply = headers(kStatus + kUdp), control, written;
    bool request_fin = false;
    std::deque<std::string> datagrams;
    net::StreamPtr open_bidi(net::Deadline, std::string_view request) override {
        written = request;
        request_fin = !request.empty();
        return std::make_unique<SplitStream>(reply, written);
    }
    std::int64_t open_uni(net::Deadline) override { return 2; }
    void write_uni(std::int64_t id, std::string_view data, bool fin, net::Deadline) override {
        EXPECT_EQ(id, 2);
        EXPECT_FALSE(fin);
        control += data;
    }
    std::string recv_uni(net::Deadline) override { proxy::fail("unexpected server stream"); }
    void send_datagram(std::string_view data, net::Deadline) override { datagrams.emplace_back(data); }
    std::string recv_datagram(net::Deadline) override {
        if (datagrams.empty()) throw net::NetError(net::NetError::Kind::Timeout, "empty queue");
        auto d = std::move(datagrams.front());
        datagrams.pop_front();
        return d;
    }
    std::size_t max_datagram_size() const override { return 1000; }
    std::optional<std::uint64_t> brutal;
    void activate_hysteria2(std::uint64_t rate) override {
        EXPECT_FALSE(brutal.has_value());
        brutal = rate;
    }
    std::string export_key(std::string_view, std::string_view, std::size_t) override { proxy::fail("unexpected export"); }
    void close() override {}
};

TEST(Hysteria2, StaticQpackAndTcpResponse) {
    auto s = std::make_shared<Session>();
    const auto dl = net::after_ms(500);
    proxy::hy2::Connection conn(s, "pa55", 12500000, dl);
    EXPECT_TRUE(s->request_fin);
    EXPECT_EQ(s->control, "\x00\x04\x00"s);
    ASSERT_FALSE(s->written.empty());
    EXPECT_EQ(s->written.front(), 1);
    std::size_t off = 1;
    std::uint64_t size = 0;
    ASSERT_TRUE(proxy::get_quic_varint(s->written, off, size));
    EXPECT_EQ(size, s->written.size() - off);
    EXPECT_NE(s->written.find("hysteria-auth\x04pa55"), std::string::npos);
    EXPECT_NE(s->written.find("hysteria-cc-rx\x08" "12500000"), std::string::npos);
    s->reply = "\0\x02ok\x03padpayload"s;
    auto stream = conn.dial("::1", 443, dl);
    EXPECT_TRUE(s->written.starts_with("\x44\x01\x09[::1]:443"));
    EXPECT_EQ(stream->read_all(dl), "payload");

    for (const auto& reply : {"\x01\x02no\x00"s, "\0\x48\x01"s, "\0\0\x50\x01"s, "\0\0\x03x"s}) {
        s->reply = reply;
        auto rejected = conn.dial("example.org", 443, dl);
        char c = 0;
        EXPECT_THROW(rejected->read_some(&c, 1, dl), net::NetError);
        EXPECT_THROW(rejected->read_some(&c, 1, dl), net::NetError);
        EXPECT_EQ(c, 0);
    }
}

TEST(Hysteria2, RejectsWrongStatusAndBrokenQpack) {
    const auto dl = net::after_ms(500);
    auto s = std::make_shared<Session>();
    for (const auto& block : {"\0\0\xd9"s, "\0\0\x5f\x09\x03" "200"s, "\0\0\x80"s,
                              "\0\0\x5f\x09\x81\xff"s, kStatus + kUdp + kUdp, kStatus + kStatus,
                              kStatus + "\x2f\x80"s, kStatus + kUdp.substr(0, kUdp.size() - 1)}) {
        s->reply = headers(block);
        EXPECT_THROW(proxy::hy2::Connection(s, "password", 0, dl), net::NetError);
        EXPECT_FALSE(s->brutal.has_value());
    }
    s->reply = headers("\0\0\x5f\x09\x03" "233"s);
    proxy::hy2::Connection tcp_only(s, "password", 0, dl);
    EXPECT_THROW(tcp_only.packets(1197), net::NetError);
}

TEST(Hysteria2, BrutalNegotiationRespectsAutoAndServerLimit) {
    const auto dl = net::after_ms(500);
    for (auto [rx, limit] : {std::pair{"auto"s, 0u}, {"0", 8000u}, {"9000", 8000u}, {"600", 600u}}) {
        auto s = std::make_shared<Session>();
        s->reply = headers(kStatus + "\x27\x07hysteria-cc-rx"s + static_cast<char>(rx.size()) + rx);
        proxy::hy2::Connection conn(s, "pass", 0, dl, 8000);
        EXPECT_EQ(s->brutal, limit);
        auto automatic = std::make_shared<Session>();
        automatic->reply = s->reply;
        proxy::hy2::Connection no_upload(automatic, "pass", 0, dl, 0);
        EXPECT_EQ(automatic->brutal, 0u);
    }
}

TEST(Hysteria2, FragmentReorderingDuplicatesAndBoundaries) {
    auto s = std::make_shared<Session>();
    const auto dl = net::after_ms(500);
    proxy::hy2::Connection conn(s, "pass", 0, dl);
    auto p = conn.packets(1197);
    std::string data;
    for (int i = 0; i < 4096; ++i) data += static_cast<char>(i);
    const net::Endpoint a{"::1", 456}, b{"example.org", 789};
    EXPECT_THROW(p->send_to(data.data(), 4097, a, dl), net::NetError);
    EXPECT_TRUE(s->datagrams.empty());
    p->send_to(data.data(), data.size(), a, dl);
    ASSERT_EQ(s->datagrams.size(), 5u);
    for (const auto& part : s->datagrams) EXPECT_LE(part.size(), s->max_datagram_size());
    std::reverse(s->datagrams.begin(), s->datagrams.end());
    s->datagrams.push_front(s->datagrams.front());
    s->datagrams.push_front("truncated");
    p->send_to("next", 4, b, dl);
    net::Endpoint peer;
    std::string out(4096, '\0');
    EXPECT_EQ(p->recv_from(out.data(), out.size(), peer, dl), out.size());
    EXPECT_EQ(out, data);
    EXPECT_EQ(peer.host, a.host);
    EXPECT_EQ(peer.port, a.port);
    EXPECT_EQ(p->recv_from(out.data(), 2, peer, dl), 2u);
    EXPECT_EQ(out.substr(0, 2), "ne");
    EXPECT_EQ(peer.host, b.host);
    EXPECT_EQ(peer.port, b.port);
    p->close();
    EXPECT_THROW(p->send_to("x", 1, b, dl), net::NetError);
}

TEST(Hysteria2, PortHoppingRangesAndTimers) {
    using namespace std::chrono_literals;
    const auto ports = proxy::hy2::parse_ports(" 65535, 443 / 5002-5000,5001-5003/443", "10-7");
    EXPECT_EQ(ports.ports, (std::vector<std::uint16_t>{443, 5000, 5001, 5002, 5003, 65535}));
    for (auto p : ports.ports) {
        const auto other = ports.pick(p);
        EXPECT_NE(other, p);
        EXPECT_TRUE(std::binary_search(ports.ports.begin(), ports.ports.end(), other));
        const auto delay = ports.interval();
        EXPECT_GE(delay, 7s);
        EXPECT_LE(delay, 10s);
    }
    const auto pair = proxy::hy2::parse_ports("65535,1", "1");
    EXPECT_EQ(pair.pick(1), 65535);
    EXPECT_EQ(pair.pick(65535), 1);
    EXPECT_EQ(pair.interval(), 5s);
    const auto single = proxy::hy2::parse_ports("80-80", "");
    EXPECT_EQ(single.pick(), 80);
    EXPECT_EQ(single.pick(80), 80);
    EXPECT_EQ(single.interval(), 30s);
    EXPECT_EQ(proxy::hy2::parse_ports("1-65535,1-65535", "0").ports.size(), 65535u);
}

TEST(Hysteria2, PortsCanReplacePortOnlyForHysteria2) {
    std::string err;
    auto node = YAML::Load("{name: hy, type: hysteria2, server: localhost, password: pass, ports: '1234,2345'}");
    auto ob = proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->addr(), "localhost:1234");
    node["port"] = 443;
    ob = proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->addr(), "localhost:1234");
    node.remove("port");
    node["type"] = "http";
    EXPECT_FALSE(proxy::make_outbound(node, err));
    node["type"] = "hysteria2";
    node.remove("ports");
    EXPECT_FALSE(proxy::make_outbound(node, err));
}

TEST(Hysteria2, InvalidPortRangesAndTimers) {
    for (auto p : {"", "0", "1-65536", "70000", "-1", "22-33-44", "443,", "1//2", "1,2x",
                   "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29"}) {
        SCOPED_TRACE(p);
        EXPECT_THROW(proxy::hy2::parse_ports(p, "5"), net::NetError);
    }
    for (auto t : {"-3", "15-", "5s", "1,2", "10-20-30", "18446744073709551615"}) {
        SCOPED_TRACE(t);
        EXPECT_THROW(proxy::hy2::parse_ports("443-444", t), net::NetError);
    }
}

TEST(Hysteria2, ValidatesNodeOptions) {
    const std::string base = "{name: hy, type: hysteria2, server: 127.0.0.1, port: 443";
    std::string err;
    auto node = proxy::make_outbound(YAML::Load(base + ", password: pass, down: 10 Mbps, up: 2, "
                                               "obfs: salamander, obfs-password: secret}"), err);
    ASSERT_TRUE(node) << err;
    EXPECT_EQ(node->type_name(), "Hysteria2");
    EXPECT_TRUE(node->supports_udp());
    for (auto opts : {"", ", password: pass, ports: 4000-65536", ", password: pass, realm-opts: {enable: true}",
                      ", password: pass, ports: 443, hop-interval: []", ", password: pass, ports: [444]",
                      ", password: pass, obfs: salamander", ", password: pass, obfs: bad",
                      ", password: pass, udp-mtu: -3", ", password: pass, down: bad", ", password: pass, alpn: []",
                      ", password: pass, handshake-timeout: 1s", ", password: pass, udp-mtu: 1200oops",
                      ", password: pass, obfs: []", ", password: pass, certificate: /tmp/fake.pem"}) {
        SCOPED_TRACE(opts);
        err.clear();
        EXPECT_FALSE(proxy::make_outbound(YAML::Load(base + opts + "}"), err));
        EXPECT_FALSE(err.empty());
    }
}

}  // namespace
