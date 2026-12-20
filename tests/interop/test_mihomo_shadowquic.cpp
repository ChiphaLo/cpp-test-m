// ShadowQuic against mihomo's shadowquic listener: QUIC v1 and v2, TCP,
// UDP by datagram and by unidirectional stream, and the Brutal extension.
// Unauthenticated clients are relayed to jls-upstream, here nothing at all.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include <future>

#include "mihomo_harness.hpp"

#ifdef MIAOSPEED_HAVE_QUIC
#include <ngtcp2/ngtcp2.h>

namespace {

struct Server {
    std::string port = std::to_string(interop::free_port());
    std::unique_ptr<interop::MihomoServer> srv;
    explicit Server(const std::string& extra = {}, std::uint16_t upstream = 1) {
        srv = std::make_unique<interop::MihomoServer>(std::vector<std::string>{
            "{name: in, type: shadowquic, listen: 127.0.0.1, port: " + port +
            ", users: [{username: su, password: spw}], jls-upstream: {addr: '127.0.0.1:" +
            std::to_string(upstream) + "'}" + extra + "}"});
    }
};

// JLS forwards Initials in unsupported versions to its configured upstream.
// This fixture is that legitimate loopback upstream for VN tests: ngtcp2
// emits the standard server VN response; only Mihomo can do the JLS handshake.
class VersionPeer {
public:
    explicit VersionPeer(std::uint32_t supported) : fd_(::socket(AF_INET, SOCK_DGRAM, 0)) {
        if (fd_ < 0) return;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* raw = reinterpret_cast<sockaddr*>(&addr);
        socklen_t len = sizeof addr;
        if (::bind(fd_, raw, len) != 0 || ::getsockname(fd_, raw, &len) != 0) return;
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this, supported] {
            while (!stop_) {
                pollfd watcher{fd_, POLLIN, 0};
                if (::poll(&watcher, 1, 25) <= 0) continue;
                std::uint8_t bytes[2048], reply[128];
                sockaddr_in source{};
                socklen_t size = sizeof source;
                auto* from = reinterpret_cast<sockaddr*>(&source);
                const auto n = ::recvfrom(fd_, bytes, sizeof bytes, 0, from, &size);
                if (n < 1200 || !(bytes[0] & 0x80)) continue;
                ngtcp2_version_cid ids{};
                if (ngtcp2_pkt_decode_version_cid(&ids, bytes, n, 0) != 0 ||
                    !ids.version || ids.version == supported)
                    continue;
                const auto result = ngtcp2_pkt_write_version_negotiation(
                    reply, sizeof reply, static_cast<std::uint8_t>(ms::proxy::crypto::random_u64()),
                    ids.scid, ids.scidlen, ids.dcid, ids.dcidlen, &supported, 1);
                if (result <= 0) continue;
                // Count before sending: the client can act on the reply
                // before this thread runs again.
                ++sent_;
                if (::sendto(fd_, reply, result, 0, from, size) != result) --sent_;
            }
        });
    }
    ~VersionPeer() {
        stop_ = true;
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) ::close(fd_);
    }
    std::uint16_t port() const { return port_; }
    int sent() const { return sent_.load(); }

private:
    int fd_;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> sent_{0};
    std::thread thread_;
};

ms::proxy::OutboundPtr make(const std::string& port, const std::string& extra) {
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 127.0.0.1, port: " + port +
                   ", username: su, password: spw, sni: example.com, udp: true" + extra + "}"),
        err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

void run(const std::string& server_extra, const std::string& client_extra, std::uint16_t upstream = 1) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s(server_extra, upstream);
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, client_extra);
    ASSERT_TRUE(ob);
    auto e = interop::echo_server();
    const char* stage = "TCP";
    try {
        interop::check_tcp_echo(*ob, e->port(), 2000000);
        stage = "UDP";
        interop::UdpEcho u;
        interop::check_udp_echo(*ob, u.port());
    } catch (const std::exception& ex) {
        ADD_FAILURE() << stage << ": " << ex.what() << "\n" << s.srv->log_text();
    }
}

std::vector<std::string> source_ports(const std::string& log, std::string_view prefix, std::uint16_t target) {
    const auto endpoint = " --> 127.0.0.1:" + std::to_string(target) + " ";
    std::vector<std::string> peers;
    std::istringstream lines(log);
    for (std::string line; std::getline(lines, line);) {
        auto pos = line.find(prefix);
        if (pos != std::string::npos && line.find(endpoint, pos) != std::string::npos) {
            pos += prefix.size();
            peers.push_back(line.substr(pos, line.find_first_not_of("0123456789", pos) - pos));
        }
    }
    return peers;
}

void ping(ms::net::Stream& s, const std::string& message, ms::net::Deadline dl) {
    s.write_all(message, dl);
    std::string result(message.size(), '\0');
    s.read_exact(result.data(), result.size(), dl);
    EXPECT_EQ(result, message);
}

void mixed_reuse(bool over_stream) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s;
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, over_stream ? ", udp-over-stream: true" : "");
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::UdpEcho udp;
    try {
        auto first = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(4000));
        ping(*first, "first", ms::net::after_ms(2000));
        std::promise<void> started;
        auto waiting = std::async(std::launch::async, [&] {
            started.set_value();
            char byte;
            try {
                first->read_some(&byte, 1, ms::net::after_ms(3000));
            } catch (const ms::net::NetError& e) {
                return std::string(e.what());
            }
            return std::string{};
        });
        started.get_future().wait();
        EXPECT_EQ(waiting.wait_for(std::chrono::milliseconds(10)), std::future_status::timeout);
        const auto fast = ms::net::after_ms(1000);
        auto second = ob->dial("127.0.0.1", echo->port(), fast);
        ping(*second, "second progressed", fast);
        first->interrupt();
        EXPECT_NE(waiting.get().find("interrupted"), std::string::npos);
        first->close();

        // Two associations to the same target need distinct connection-wide
        // context IDs; receiving one packet must not steal the other's.
        auto a = ob->listen_packet(ms::net::after_ms(3000));
        auto b = ob->listen_packet(ms::net::after_ms(3000));
        const ms::net::Endpoint dest{"127.0.0.1", udp.port()};
        const auto dl = ms::net::after_ms(3000);
        const std::string pa = "association a" + std::string(over_stream ? 3000 : 30, 'a');
        const std::string pb = "association b" + std::string(over_stream ? 3600 : 30, 'b');
        a->send_to(pa.data(), pa.size(), dest, dl);
        b->send_to(pb.data(), pb.size(), dest, dl);
        const auto check_packet = [&](ms::net::PacketConn& p, const std::string& want) {
            char bytes[4096];
            ms::net::Endpoint from;
            const auto got = p.recv_from(bytes, sizeof bytes, from, ms::net::after_ms(3000));
            EXPECT_EQ(std::string(bytes, got), want);
            EXPECT_EQ(from.port, dest.port);
        };
        check_packet(*b, pb);
        check_packet(*a, pa);
        a->close();
        b->send_to("after", 5, dest, ms::net::after_ms(3000));
        check_packet(*b, "after");

        try {
            auto refused = ob->dial("127.0.0.1", interop::free_port(), ms::net::after_ms(2000));
            char byte;
            EXPECT_EQ(refused->read_some(&byte, 1, ms::net::after_ms(250)), 0u);
        } catch (const ms::net::NetError& e) {
            EXPECT_TRUE(e.timeout() || e.kind() == ms::net::NetError::Kind::Closed) << e.what();
        }
        ping(*second, "unrelated destination failure was isolated", ms::net::after_ms(2000));

        const auto log = s.srv->log_text();
        const auto peers = source_ports(log, "[TCP] 127.0.0.1:", echo->port());
        const auto udp_peers = source_ports(log, "[UDP] 127.0.0.1:", udp.port());
        ASSERT_EQ(peers.size(), 2u) << log;
        ASSERT_GE(udp_peers.size(), 2u) << log;
        EXPECT_EQ(peers[0], peers[1]) << log;
        for (const auto& peer : udp_peers) EXPECT_EQ(peer, peers[0]) << log;
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << s.srv->log_text();
    }
}

}  // namespace

TEST(MihomoShadowQuic, V1Datagram) { run("", ""); }
TEST(MihomoShadowQuic, V1UdpOverStream) { run("", ", udp-over-stream: true"); }
TEST(MihomoShadowQuic, SharedCarrierDatagram) { mixed_reuse(false); }
TEST(MihomoShadowQuic, SharedCarrierUdpOverStream) { mixed_reuse(true); }
TEST(MihomoShadowQuic, ReplacesConnectionAfterPeerIdleTimeout) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s(", max-idle-time: 350");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, "");
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), 128);
        std::this_thread::sleep_for(std::chrono::milliseconds(850));
        interop::check_tcp_echo(*ob, echo->port(), 128);
        const auto log = s.srv->log_text();
        const auto peers = source_ports(log, "[TCP] 127.0.0.1:", echo->port());
        ASSERT_EQ(peers.size(), 2u) << log;
        EXPECT_NE(peers[0], peers[1]) << log;
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << s.srv->log_text();
    }
}
TEST(MihomoShadowQuic, FixedSmallReceiveWindows) {
    run("", ", udp-over-stream: true, recv-window-conn: 8192, recv-window: 32768, max-open-streams: 1, "
            "disable-mtu-discovery: true");
}
TEST(MihomoShadowQuic, V2Datagram) { run(", quic-versions: [v2]", ", quic-versions: [v2]"); }
TEST(MihomoShadowQuic, V2UdpOverStream) {
    run(", quic-versions: [v2]", ", quic-versions: [v2], udp-over-stream: true");
}
TEST(MihomoShadowQuic, VersionNegotiatesFromV2ToV1) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    VersionPeer upstream(NGTCP2_PROTO_VER_V1);
    ASSERT_GT(upstream.port(), 0);
    run(", quic-versions: [v1]", ", quic-versions: [v2, v1]", upstream.port());
    EXPECT_GT(upstream.sent(), 0);
}
TEST(MihomoShadowQuic, DisjointVersionsFailWithoutProbingOutsideAllowlist) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    VersionPeer upstream(NGTCP2_PROTO_VER_V2);
    ASSERT_GT(upstream.port(), 0);
    Server s(", quic-versions: [v2]", upstream.port());
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, ", quic-versions: [v1]");
    ASSERT_TRUE(ob);
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(3000));
        ADD_FAILURE() << "dial succeeded with disjoint version sets";
    } catch (const ms::net::NetError& e) {
        EXPECT_EQ(e.kind(), ms::net::NetError::Kind::Protocol);
        EXPECT_STREQ(e.what(), "quic: no mutually supported version");
    }
    EXPECT_GT(upstream.sent(), 0);
}
TEST(MihomoShadowQuic, RejectsV2RestartWithoutAuthenticatedVersionInformation) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    // The pinned server can accept v2 directly but doesn't send the RFC
    // 9368 transport parameter required on a restarted v2 handshake.
    VersionPeer upstream(NGTCP2_PROTO_VER_V2);
    ASSERT_GT(upstream.port(), 0);
    Server s(", quic-versions: [v2]", upstream.port());
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, ", quic-versions: [v1, v2]");
    ASSERT_TRUE(ob);
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(3000));
        ADD_FAILURE() << "v2 restart accepted without authenticated version information";
    } catch (const ms::net::NetError& e) {
        EXPECT_EQ(e.kind(), ms::net::NetError::Kind::Protocol);
        EXPECT_NE(std::string(e.what()).find("version information did not validate"), std::string::npos) << e.what();
    }
    EXPECT_GT(upstream.sent(), 0);
}
TEST(MihomoShadowQuic, SilenceDoesNotTriggerVersionFallback) {
    // A bound but silent UDP socket receives the client Initial packets
    // without providing VN or generating an ICMP port-unreachable error.
    struct Socket {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        ~Socket() { if (fd >= 0) ::close(fd); }
    } peer;
    ASSERT_GE(peer.fd, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto raw = reinterpret_cast<sockaddr*>(&address);
    ASSERT_EQ(::bind(peer.fd, raw, sizeof address), 0);
    socklen_t size = sizeof address;
    ASSERT_EQ(::getsockname(peer.fd, raw, &size), 0);
    auto ob = make(std::to_string(ntohs(address.sin_port)), ", quic-versions: [v2, v1]");
    ASSERT_TRUE(ob);
    try {
        ob->dial("127.0.0.1", 9, ms::net::after_ms(400));
        ADD_FAILURE() << "dial succeeded without a server";
    } catch (const ms::net::NetError& e) {
        EXPECT_TRUE(e.timeout()) << e.what();
    }
    int packets = 0;
    char bytes[2048];
    for (ssize_t got; (got = ::recv(peer.fd, bytes, sizeof bytes, MSG_DONTWAIT)) > 0;) {
        ASSERT_GE(got, 5);
        EXPECT_NE(static_cast<unsigned char>(bytes[0]) & 0x80u, 0u);
        EXPECT_EQ(ms::proxy::be32(bytes + 1), NGTCP2_PROTO_VER_V2);
        ++packets;
    }
    EXPECT_GT(packets, 0);
}
TEST(MihomoShadowQuic, CustomAlpnAndBbr) {
    run(", alpn: [hq-29]", ", alpn: [hq-29], congestion-controller: bbr, keep-alive-interval: 1000");
}
TEST(MihomoShadowQuic, BrutalNegotiation) { run(", up: 200, down: 200", ", up: '100 Mbps', down: 50"); }

TEST(MihomoShadowQuic, WrongPasswordFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s;
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 127.0.0.1, port: " + s.port +
                   ", username: su, password: wrong, sni: example.com}"),
        err);
    ASSERT_TRUE(ob) << err;
    EXPECT_ANY_THROW(ob->dial("127.0.0.1", 9, ms::net::after_ms(3000)));
}

TEST(MihomoShadowQuic, ConfigErrorsMatchMihomo) {
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(
        YAML::Load("{name: n, type: shadowquic, server: 1.2.3.4, port: 443, quic-versions: [v1, draft-29]}"), err));
    EXPECT_EQ(err, "unsupported QUIC version \"draft-29\" (supported: v1, v2)");
}

// With up: 1 (Mbps) the negotiated Brutal rate caps the upload at 125 kB/s,
// so a 400 kB echo cannot finish in much under 3 seconds.
TEST(MihomoShadowQuic, BrutalLimitsSendRate) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    Server s(", down: 100");
    ASSERT_TRUE(s.srv->ready()) << s.srv->log_text();
    auto ob = make(s.port, ", up: 1, down: 100");
    ASSERT_TRUE(ob);
    auto e = interop::echo_server();
    const auto start = std::chrono::steady_clock::now();
    interop::check_tcp_echo(*ob, e->port(), 400000);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    EXPECT_GT(elapsed, std::chrono::milliseconds(2500));
}

#endif  // MIAOSPEED_HAVE_QUIC
