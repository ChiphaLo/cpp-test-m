// Native Mieru against mihomo's mieru listener: both underlays (TCP and the
// UDP transport with its own retransmission), UDP associate, the NO_WAIT
// handshake, port ranges and traffic patterns with low-entropy payloads.
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <future>
#include <random>
#include <thread>

#include "mihomo_harness.hpp"

using interop::run_case;

namespace {

std::string mieru_in(const std::string& transport, const std::string& extra = {}) {
    return "{name: in, type: mieru, listen: 127.0.0.1, port: {PORT}, transport: " + transport +
           ", users: {alice: s3cret, bob: other}" + extra + "}";
}

std::string mieru_out(const std::string& transport, const std::string& extra = {},
                      const std::string& password = "s3cret") {
    return "{name: m, type: mieru, server: 127.0.0.1, port: {PORT}, transport: " + transport +
           ", username: alice, password: " + password + ", udp: true" + extra + "}";
}

// A UDP relay on 127.0.0.1 that drops a share of the datagrams both ways,
// to exercise retransmission in the UDP underlay.
class LossyRelay {
public:
    LossyRelay(std::uint16_t target, double loss) : loss_(loss) {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t len = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        target_.sin_family = AF_INET;
        target_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        target_.sin_port = htons(target);
        thread_ = std::thread([this] { run(); });
    }
    ~LossyRelay() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    std::uint16_t port() const { return port_; }
    int dropped() const { return dropped_; }
    std::size_t underlays() const { return underlays_; }
    void loss(double value) { loss_ = value; }

private:
    struct Lane {
        sockaddr_in client;
        int upstream;
    };

    void run() {
        std::mt19937 rng(12345);
        std::uniform_real_distribution<double> u(0, 1);
        std::vector<Lane> lanes;
        char buf[65536];
        while (!stop_) {
            std::vector<pollfd> fds{{fd_, POLLIN, 0}};
            for (const auto& lane : lanes) fds.push_back({lane.upstream, POLLIN, 0});
            if (::poll(fds.data(), fds.size(), 50) <= 0) continue;
            if (fds[0].revents & POLLIN) {
                sockaddr_in client{};
                socklen_t clen = sizeof client;
                const auto n = ::recvfrom(fd_, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&client), &clen);
                if (n > 0) {
                    auto it = std::find_if(lanes.begin(), lanes.end(), [&](const Lane& lane) {
                        return lane.client.sin_port == client.sin_port &&
                               lane.client.sin_addr.s_addr == client.sin_addr.s_addr;
                    });
                    if (it == lanes.end()) {
                        const int up = ::socket(AF_INET, SOCK_DGRAM, 0);
                        if (up < 0) continue;
                        if (::connect(up, reinterpret_cast<sockaddr*>(&target_), sizeof target_) != 0) {
                            ::close(up);
                            continue;
                        }
                        lanes.push_back({client, up});
                        underlays_ = lanes.size();
                        it = std::prev(lanes.end());
                    }
                    if (u(rng) >= loss_.load()) ::send(it->upstream, buf, static_cast<std::size_t>(n), 0);
                    else ++dropped_;
                }
            }
            for (std::size_t i = 1; i < fds.size(); ++i) {
                if (!(fds[i].revents & POLLIN)) continue;
                auto& lane = lanes[i - 1];
                const auto n = ::recv(lane.upstream, buf, sizeof buf, 0);
                if (n > 0 && u(rng) >= loss_.load())
                    ::sendto(fd_, buf, static_cast<std::size_t>(n), 0,
                             reinterpret_cast<sockaddr*>(&lane.client), sizeof lane.client);
                else if (n > 0) ++dropped_;
            }
        }
        for (const auto& lane : lanes) ::close(lane.upstream);
    }

    std::atomic<double> loss_;
    int fd_ = -1;
    sockaddr_in target_{};
    std::uint16_t port_ = 0;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<int> dropped_{0};
    std::atomic<std::size_t> underlays_{0};
};

}  // namespace

TEST(MihomoMieru, UdpUnderlayWithLoss) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(mieru_in("UDP"), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    LossyRelay relay(static_cast<std::uint16_t>(std::stoi(port)), 0.02);
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(mieru_out("UDP"), "{PORT}", std::to_string(relay.port()))), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), 512 * 1024);
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
    EXPECT_GT(relay.dropped(), 0);
}

TEST(MihomoMieru, TcpUnderlay) {
    run_case({"mieru-tcp", mieru_in("TCP"), mieru_out("TCP"), true, 4 * 1024 * 1024});
}

TEST(MihomoMieru, TcpFragmentedSessionFrames) {
    const std::string pattern = ", traffic-pattern: GgQIARAL";  // enabled, max sleep 11 ms
    run_case({"mieru-tcp-fragment", mieru_in("TCP", pattern), mieru_out("TCP", pattern), true, 128 * 1024});
}

TEST(MihomoMieru, TcpMultiplexingSharesAuthenticatedCarrier) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    const std::string pattern = ", traffic-pattern: MgQIAhAD";
    interop::MihomoServer server({interop::replace_all(mieru_in("TCP", pattern), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    std::atomic<std::size_t> underlays = 0;
    testsupport::TestServer relay([&](ms::net::Stream& client) {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return;
        testsupport::FdStream target(fd);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) return;
        ++underlays;
        auto copy = [](ms::net::Stream& from, ms::net::Stream& to) {
            try {
                char buf[1024];  // deliberately fragment TCP writes
                while (auto n = from.read_some(buf, sizeof buf, ms::net::after_ms(5000)))
                    to.write_all(buf, n, ms::net::after_ms(5000));
            } catch (const ms::net::NetError&) {
            }
        };
        auto uplink = std::thread([&] {
            copy(client, target);
            ::shutdown(fd, SHUT_WR);
        });
        copy(target, client);
        uplink.join();
    });
    auto echo = interop::echo_server();
    for (const auto& [level, count] : {std::pair{"MULTIPLEXING_HIGH", 12}, std::pair{"MULTIPLEXING_OFF", 3}}) {
        SCOPED_TRACE(level);
        const auto before = underlays.load();
        std::string err;
        const auto opts = mieru_out("TCP", pattern + ", multiplexing: " + level);
        auto outbound = ms::proxy::make_outbound(
            YAML::Load(interop::replace_all(opts, "{PORT}", std::to_string(relay.port()))), err);
        ASSERT_TRUE(outbound) << err;
        const auto dl = ms::net::after_ms(8000);
        std::vector<ms::net::StreamPtr> streams;
        for (int i = 0; i < count; ++i) streams.push_back(outbound->dial("127.0.0.1", echo->port(), dl));
        const auto used = underlays.load() - before;
        if (count == 3) EXPECT_EQ(used, 3u);
        else {
            EXPECT_GE(used, 1u);
            EXPECT_LT(used, streams.size());
        }
        std::vector<std::future<bool>> echoes;
        for (std::size_t i = 0; i < streams.size(); ++i) {
            echoes.push_back(std::async(std::launch::async, [&, i] {
                auto& s = *streams[i];
                const std::string payload(32769 + i, static_cast<char>('a' + i));
                s.write_all(payload, dl);
                std::string got(payload.size(), '\0');
                s.read_exact(got.data(), got.size(), dl);
                s.close();
                return got == payload;
            }));
        }
        for (auto& done : echoes) EXPECT_TRUE(done.get());
    }
}

TEST(MihomoMieru, UdpUnderlay) {
    run_case({"mieru-udp", mieru_in("UDP"), mieru_out("UDP"), true, 4 * 1024 * 1024});
}

TEST(MihomoMieru, UdpMultiplexingSharesSocketAndIsolatesStreamsUnderLoss) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    const std::string traffic = ", traffic-pattern: MgQIBBAwIggIARABGAQgCioECBQQKA==";
    interop::MihomoServer server({interop::replace_all(mieru_in("UDP", traffic), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    LossyRelay relay(port, 0);
    std::string err;
    const auto opts = mieru_out("UDP", traffic + ", multiplexing: MULTIPLEXING_HIGH");
    auto outbound = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(opts, "{PORT}", std::to_string(relay.port()))), err);
    ASSERT_TRUE(outbound) << err;
    auto echo = interop::echo_server();
    const auto dl = ms::net::after_ms(42000);
    std::vector<ms::net::StreamPtr> streams;
    for (int i = 0; i < 12; ++i) {
        try {
            streams.push_back(outbound->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000)));
        } catch (const std::exception& e) {
            FAIL() << "opening stream " << i << " after " << relay.underlays() << " carriers: "
                   << e.what() << "\n" << server.log_text();
        }
    }
    ASSERT_GE(relay.underlays(), 1u);
    ASSERT_LT(relay.underlays(), streams.size());
    relay.loss(0.04);
    // At least two live sessions share a source port. Close each session in
    // turn and check every survivor so a shared sibling is necessarily tested.
    for (std::size_t first = 0; first < streams.size(); ++first) {
        std::vector<std::future<bool>> echoes;
        for (std::size_t i = first; i < streams.size(); ++i) {
            echoes.push_back(std::async(std::launch::async, [&, i, first] {
                auto& c = *streams[i];
                const auto payload = std::to_string(first) + ":" + std::to_string(i) +
                                     std::string(1700, static_cast<char>('a' + i));
                c.write_all(payload, dl);
                std::string got(payload.size(), '\0');
                c.read_exact(got.data(), got.size(), dl);
                return got == payload;
            }));
        }
        for (auto& done : echoes) EXPECT_TRUE(done.get());
        streams[first]->close();
    }
    EXPECT_GT(relay.dropped(), 0);

    // UDP ASSOCIATE is deliberately exclusive: the pinned listener does
    // not distinguish sessions when building its UDP NAT entry.
    relay.loss(0);
    interop::UdpEcho datagrams;
    const auto before = relay.underlays();
    std::vector<ms::net::PacketConnPtr> associations;
    std::vector<std::future<bool>> replies;
    for (int i = 0; i < 3; ++i) associations.push_back(outbound->listen_packet(ms::net::after_ms(5000)));
    EXPECT_EQ(relay.underlays() - before, associations.size());
    for (std::size_t i = 0; i < associations.size(); ++i) {
        replies.push_back(std::async(std::launch::async, [&, i] {
            auto& c = *associations[i];
            const auto limit = ms::net::after_ms(5000);
            const std::string data(1700, static_cast<char>('A' + i));
            c.send_to(data.data(), data.size(), {"127.0.0.1", datagrams.port()}, limit);
            ms::net::Endpoint from;
            std::string got(data.size(), '\0');
            return c.recv_from(got.data(), got.size(), from, limit) == data.size() &&
                   got == data && from.port == datagrams.port();
        }));
    }
    for (auto& reply : replies) EXPECT_TRUE(reply.get());
}

TEST(MihomoMieru, NoWaitHandshake) {
    const std::string o = ", handshake-mode: HANDSHAKE_NO_WAIT";
    run_case({"mieru-nowait-tcp", mieru_in("TCP"), mieru_out("TCP", o), true});
    run_case({"mieru-nowait-udp", mieru_in("UDP"), mieru_out("UDP", o), true});
}

TEST(MihomoMieru, PortRange) {
    // A range of one port, so the random pick lands on the listener.
    run_case({"mieru-port-range", mieru_in("TCP"),
              "{name: m, type: mieru, server: 127.0.0.1, port-range: {PORT}-{PORT}, transport: TCP, username: alice, "
              "password: s3cret}"});
}

TEST(MihomoMieru, LowEntropyTcp) {
    const std::string tp = ", traffic-pattern: MgQIAhAD";
    run_case({"mieru-le-tcp", mieru_in("TCP", tp), mieru_out("TCP", tp), true, 2 * 1024 * 1024});
}

TEST(MihomoMieru, LowEntropyUdp) {
    const std::string tp = ", traffic-pattern: MgQIAhAD";
    run_case({"mieru-le-udp", mieru_in("UDP", tp), mieru_out("UDP", tp), true, 2 * 1024 * 1024});
}

TEST(MihomoMieru, PatternNoncePadding) {
    // Low entropy mode 4 with left rotation, printable nonces on every UDP
    // packet, and smaller paddings.
    const std::string tp = ", traffic-pattern: MgQIBBAwIggIARABGAQgCioECBQQKA==";
    run_case({"mieru-pattern-tcp", mieru_in("TCP", tp), mieru_out("TCP", tp), true});
    run_case({"mieru-pattern-udp", mieru_in("UDP", tp), mieru_out("UDP", tp), true});
}

TEST(MihomoMieru, UnlockAll) {
    const std::string tp = ", traffic-pattern: EAE=";
    run_case({"mieru-unlock-tcp", mieru_in("TCP", tp), mieru_out("TCP", tp), true, 1024 * 1024});
    run_case({"mieru-unlock-udp", mieru_in("UDP", tp), mieru_out("UDP", tp), true, 1024 * 1024});
}

TEST(MihomoMieru, WrongPasswordFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    for (const char* transport : {"TCP", "UDP"}) {
        const std::string port = std::to_string(interop::free_port());
        interop::MihomoServer srv({interop::replace_all(mieru_in(transport), "{PORT}", port)});
        ASSERT_TRUE(srv.ready()) << srv.log_text();
        std::string err;
        auto ob = ms::proxy::make_outbound(
            YAML::Load(interop::replace_all(
                mieru_out(transport, ", handshake-mode: HANDSHAKE_STANDARD", "wrong"), "{PORT}", port)),
            err);
        ASSERT_TRUE(ob) << err;
        auto echo = interop::echo_server();
        EXPECT_ANY_THROW(interop::check_tcp_echo(*ob, echo->port())) << transport;
    }
}
