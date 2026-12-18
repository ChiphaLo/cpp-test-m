// Native Mieru against mihomo's mieru listener: both underlays (TCP and the
// UDP transport with its own retransmission), UDP associate, the NO_WAIT
// handshake, port ranges and traffic patterns with low-entropy payloads.
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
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
        up_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t len = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        sockaddr_in t{};
        t.sin_family = AF_INET;
        t.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        t.sin_port = htons(target);
        ::connect(up_, reinterpret_cast<sockaddr*>(&t), sizeof t);
        thread_ = std::thread([this] { run(); });
    }
    ~LossyRelay() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
        ::close(up_);
    }
    std::uint16_t port() const { return port_; }
    int dropped() const { return dropped_; }

private:
    void run() {
        std::mt19937 rng(12345);
        std::uniform_real_distribution<double> u(0, 1);
        sockaddr_in client{};
        socklen_t clen = 0;
        char buf[65536];
        while (!stop_) {
            pollfd fds[2] = {{fd_, POLLIN, 0}, {up_, POLLIN, 0}};
            if (::poll(fds, 2, 50) <= 0) continue;
            if (fds[0].revents & POLLIN) {
                clen = sizeof client;
                const auto n = ::recvfrom(fd_, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&client), &clen);
                if (n > 0 && u(rng) >= loss_)
                    ::send(up_, buf, static_cast<std::size_t>(n), 0);
                else if (n > 0)
                    ++dropped_;
            }
            if (fds[1].revents & POLLIN) {
                const auto n = ::recv(up_, buf, sizeof buf, 0);
                if (n > 0 && clen && u(rng) >= loss_)
                    ::sendto(fd_, buf, static_cast<std::size_t>(n), 0, reinterpret_cast<sockaddr*>(&client), clen);
                else if (n > 0)
                    ++dropped_;
            }
        }
    }

    double loss_;
    int fd_ = -1, up_ = -1;
    std::uint16_t port_ = 0;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<int> dropped_{0};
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

TEST(MihomoMieru, UdpUnderlay) {
    run_case({"mieru-udp", mieru_in("UDP"), mieru_out("UDP"), true, 4 * 1024 * 1024});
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
