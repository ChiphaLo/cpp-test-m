// Interop harness: a real mihomo process plays the proxy server, our native
// outbound is the client. Skipped unless MIAOSPEED_TEST_MIHOMO points at a
// mihomo binary (upstream miaospeed's fork, AirportR/mihomo, or MetaCubeX).
#pragma once

#include <gtest/gtest.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <fcntl.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>

#include "../unit/test_util.hpp"
#include "net/stream.hpp"
#include "proxy/base.hpp"

extern char** environ;

namespace interop {

inline const char* kCert = R"(-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUEVbj0yJCBRYCsNXdnIrwY3x7G3gwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYxMjE3MTExNTMyWhgPMjEyNjEx
MjMxMTE1MzJaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEVnGI40WSWQDbu/RayQZCnI6VKXhOQW/9VNLzPYjlEWi8bDOA
4zJ6TkTv5/SuGSI5SGMhkePwjPP4AaYaLFtz8aNrMGkwHQYDVR0OBBYEFEbWAjEX
5NXnlo2d9E42uLcllWweMB8GA1UdIwQYMBaAFEbWAjEX5NXnlo2d9E42uLcllWwe
MA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBsZS5jb20wCgYIKoZI
zj0EAwIDRwAwRAIgBvn5lYU1N9uCQoYzbBShCm77dw02xeVlAppKOg6yOfMCIC60
RtfR2C4YZi+ktV1wrv/CcxbSTV3w4t6Af2f+7gmC
-----END CERTIFICATE-----
)";
inline const char* kKey = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgEp4Wh+9UUXL9UTn4
W63cpJ+ibkqL3JtVsuDwjbS0GVChRANCAARWcYjjRZJZANu79FrJBkKcjpUpeE5B
b/1U0vM9iOURaLxsM4DjMnpORO/n9K4ZIjlIYyGR4/CM8/gBphosW3Px
-----END PRIVATE KEY-----
)";

inline const char* mihomo_binary() {
    const char* m = std::getenv("MIAOSPEED_TEST_MIHOMO");
    return (m && *m) ? m : nullptr;
}

// A free local port (TCP and UDP both happen to be free in practice).
inline std::uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
    socklen_t l = sizeof a;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l);
    ::close(fd);
    return ntohs(a.sin_port);
}

inline std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    for (std::size_t p = 0; (p = s.find(from, p)) != std::string::npos; p += to.size()) s.replace(p, from.size(), to);
    return s;
}

// Runs mihomo with the given `listeners:` entries (YAML flow mappings).
// Placeholders: {CERT} and {KEY} become file paths.
class MihomoServer {
public:
    explicit MihomoServer(const std::vector<std::string>& listeners, const std::string& extra = {}) {
        static int seq = 0;
        dir_ = std::filesystem::temp_directory_path() /
               ("ms-interop-" + std::to_string(::getpid()) + "-" + std::to_string(++seq));
        std::filesystem::create_directories(dir_);
        std::ofstream(dir_ / "cert.pem") << kCert;
        std::ofstream(dir_ / "key.pem") << kKey;
        std::ostringstream cfg;
        cfg << "log-level: " << (std::getenv("MIAOSPEED_TEST_DEBUG") ? "debug" : "info")
            << "\nipv6: false\nallow-lan: false\n" << extra << "\nlisteners:\n";
        for (const auto& l : listeners) {
            std::string e = replace_all(l, "{CERT}", (dir_ / "cert.pem").string());
            e = replace_all(e, "{KEY}", (dir_ / "key.pem").string());
            cfg << "  - " << e << "\n";
        }
        std::ofstream(dir_ / "config.yaml") << cfg.str();
        const std::string d = dir_.string(), log = (dir_ / "mihomo.log").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_adddup2(&fa, 1, 2);
        const char* bin = mihomo_binary();
        char* argv[] = {const_cast<char*>(bin), const_cast<char*>("-d"), const_cast<char*>(d.c_str()), nullptr};
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv, environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 100 && pid_; ++i) {
            if (log_text().find("Start initial compatible provider") != std::string::npos) {
                ready_ = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~MihomoServer() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
        if (!std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
    }
    bool ready() const { return ready_; }
    std::string log_text() const {
        std::ifstream in(dir_ / "mihomo.log");
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

private:
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    bool ready_ = false;
};

// TCP echo target.
inline std::unique_ptr<testsupport::TestServer> echo_server() {
    return std::make_unique<testsupport::TestServer>([](ms::net::Stream& s) {
        std::string buf(32768, '\0');
        for (;;) {
            std::size_t n = s.read_some(buf.data(), buf.size(), ms::net::after_ms(10000));
            if (n == 0) return;
            s.write_all(buf.data(), n, ms::net::after_ms(10000));
        }
    });
}

// UDP echo target.
class UdpEcho {
public:
    UdpEcho() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t l = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l);
        port_ = ntohs(a.sin_port);
        thread_ = std::thread([this] {
            char buf[65536];
            while (!stop_) {
                pollfd p{fd_, POLLIN, 0};
                if (::poll(&p, 1, 50) <= 0) continue;
                sockaddr_in from{};
                socklen_t fl = sizeof from;
                ssize_t n = ::recvfrom(fd_, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
                if (n > 0) ::sendto(fd_, buf, static_cast<std::size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), fl);
            }
        });
    }
    ~UdpEcho() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    std::uint16_t port() const { return port_; }

private:
    int fd_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

// Pushes `size` bytes through a TCP connection to an echo server and checks
// they come back unchanged (writes and reads interleave, so flow control
// in the protocol is exercised).
inline void check_tcp_echo(ms::proxy::Outbound& ob, std::uint16_t echo_port, std::size_t size = 200000) {
    auto dl = ms::net::after_ms(15000);
    auto s = ob.dial("127.0.0.1", echo_port, dl);
    std::string data(size, '\0');
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7) & 0xff);
    std::string back;
    back.reserve(size);
    std::string buf(65536, '\0');
    std::size_t sent = 0;
    while (back.size() < size) {
        if (sent < size) {
            std::size_t k = std::min<std::size_t>(size - sent, 9000);
            s->write_all(data.data() + sent, k, dl);
            sent += k;
            if (sent < size && back.size() + 60000 > sent) continue;
        }
        std::size_t n = s->read_some(buf.data(), buf.size(), dl);
        ASSERT_GT(n, 0u) << "connection closed after " << back.size() << " bytes";
        back.append(buf, 0, n);
    }
    EXPECT_TRUE(back == data) << "echoed data differs";
    s->close();
}

inline void check_udp_echo(ms::proxy::Outbound& ob, std::uint16_t echo_port) {
    auto dl = ms::net::after_ms(10000);
    auto pc = ob.listen_packet(dl);
    ASSERT_TRUE(pc);
    for (int round = 0; round < 3; ++round) {
        std::string msg = "udp-ping-" + std::to_string(round) + std::string(500 + round * 300, 'u');
        bool ok = false;
        for (int attempt = 0; attempt < 5 && !ok; ++attempt) {
            pc->send_to(msg.data(), msg.size(), {"127.0.0.1", echo_port}, dl);
            char buf[4096];
            ms::net::Endpoint from;
            try {
                std::size_t n = pc->recv_from(buf, sizeof buf, from, ms::net::after_ms(1500));
                ok = std::string(buf, n) == msg;
                EXPECT_EQ(from.port, echo_port);
            } catch (const ms::net::NetError&) {
            }
        }
        EXPECT_TRUE(ok) << "no UDP echo in round " << round;
    }
    pc->close();
}

struct Case {
    std::string name;
    std::string listener;  // mihomo listener, {PORT} placeholder
    std::string proxy;     // our proxy map, {PORT} placeholder
    bool udp = false;
    std::size_t bytes = 200000;
};

inline void run_case(const Case& c) {
    if (!mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(free_port());
    MihomoServer srv({replace_all(c.listener, "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    YAML::Node node = YAML::Load(replace_all(c.proxy, "{PORT}", port));
    auto ob = ms::proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto echo = echo_server();
    try {
        check_tcp_echo(*ob, echo->port(), c.bytes);
        if (c.udp) {
            UdpEcho uecho;
            check_udp_echo(*ob, uecho.port());
        }
    } catch (const std::exception& e) {
        ADD_FAILURE() << "exception: " << e.what() << "\n--- mihomo log ---\n" << srv.log_text();
    }
    if (::testing::Test::HasFailure()) std::printf("--- mihomo log ---\n%s\n", srv.log_text().c_str());
}

}  // namespace interop
