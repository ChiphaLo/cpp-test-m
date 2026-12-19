// Interop harness: a real mihomo process plays the proxy server, our native
// outbound is the client. Skipped unless MIAOSPEED_TEST_MIHOMO points at a
// mihomo binary (upstream miaospeed's fork, AirportR/mihomo, or MetaCubeX).
#pragma once

#include <memory>
#include <gtest/gtest.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <fcntl.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

#include "../unit/test_util.hpp"
#include "net/stream.hpp"
#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"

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

// The proxy listeners may bind both protocols. A free UDP port alone
// can still collide with a TCP connection left in TIME_WAIT by another test.
inline std::uint16_t free_port() {
    for (int i = 0; i < 32; ++i) {
        int tcp = ::socket(AF_INET, SOCK_STREAM, 0);
        int udp = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* addr = reinterpret_cast<sockaddr*>(&a);
        socklen_t len = sizeof a;
        bool ok = tcp >= 0 && udp >= 0 && ::bind(tcp, addr, len) == 0 &&
                  ::getsockname(tcp, addr, &len) == 0 && ::bind(udp, addr, len) == 0;
        if (tcp >= 0) ::close(tcp);
        if (udp >= 0) ::close(udp);
        if (ok) return ntohs(a.sin_port);
    }
    throw std::runtime_error("no available TCP/UDP loopback port");
}

inline std::string replace_all(std::string s, const std::string& from, const std::string& to) {
    for (std::size_t p = 0; (p = s.find(from, p)) != std::string::npos; p += to.size()) s.replace(p, from.size(), to);
    return s;
}

// Runs mihomo with the given `listeners:` entries (YAML flow mappings).
// Placeholders: {CERT} and {KEY} become file paths.
class MihomoServer {
public:
    explicit MihomoServer(const std::vector<std::string>& listeners, const std::string& extra = {}, bool debug = false) {
        auto path = (std::filesystem::temp_directory_path() / "ms-interop-XXXXXX").string();
        if (!::mkdtemp(path.data())) throw std::runtime_error("cannot create mihomo test directory");
        dir_ = path;
        std::ofstream(dir_ / "cert.pem") << kCert;
        std::ofstream(dir_ / "key.pem") << kKey;
        std::ostringstream cfg;
        cfg << "log-level: " << ((debug || std::getenv("MIAOSPEED_TEST_DEBUG")) ? "debug" : "info")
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
        // The provider log line precedes tunnel.OnRunning(). A connection
        // at that point can be accepted and immediately reset. The post-up
        // hook runs after the tunnel is ready. Quote the temp path for sh.
        const auto ready = dir_ / "ready";
        std::string hook = ": > '" + replace_all(ready.string(), "'", "'\\''") + "'";
        char* argv[] = {const_cast<char*>(bin), const_cast<char*>("-d"), const_cast<char*>(d.c_str()),
                        const_cast<char*>("-post-up"), hook.data(), nullptr};
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv, environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 100 && pid_; ++i) {
            if (std::filesystem::exists(ready)) {
                ready_ = log_text().find("listen err:") == std::string::npos;
                break;
            }
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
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

enum class VlessMode { VisionTls, Reality, RealityGrpc, VisionReality };

// The HTTPS destination must run separately from the VLESS hop. An HTTP
// CONNECT back into the same core trips mihomo's loopback detector.
struct VlessTlsCase {
    const std::uint16_t https_port = free_port();
    const std::string cert = ", certificate: {CERT}, private-key: {KEY}";
    MihomoServer target{{"{name: dest, type: http, listen: 127.0.0.1, port: " +
                          std::to_string(https_port) + cert + "}"}};
    const std::string port = std::to_string(free_port());
    const bool vision, reality;
    std::string listener, proxy;

    explicit VlessTlsCase(VlessMode mode)
        : vision(mode == VlessMode::VisionTls || mode == VlessMode::VisionReality),
          reality(mode != VlessMode::VisionTls) {
        const std::string uuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
        const std::string flow = vision ? ", flow: xtls-rprx-vision" : "";
        listener = "{name: in, type: vless, listen: 127.0.0.1, port: " + port +
                   ", users: [{username: u, uuid: " + uuid + flow + "}]";
        proxy = "{name: vm1, type: vless, server: 127.0.0.1, port: " + port + ", uuid: " + uuid +
                ", udp: true, packet-encoding: xudp, tls: true, servername: example.com" + flow;
        if (reality) {
            const auto key = ms::proxy::crypto::x25519_generate();
            listener += ", reality-config: {dest: '127.0.0.1:" + std::to_string(https_port) + "', private-key: '" +
                        ms::proxy::base64_encode(key.priv, true, false) +
                        "', short-id: ['0123456789abcdef'], server-names: [example.com]}";
            proxy += ", client-fingerprint: chrome, reality-opts: {public-key: '" +
                     ms::proxy::base64_encode(key.pub, true, false) + "', short-id: '0123456789abcdef'}";
        } else {
            listener += cert;
            proxy += ", skip-cert-verify: true";
        }
        if (mode == VlessMode::RealityGrpc) {
            listener += ", grpc-service-name: echo";
            proxy += ", network: grpc, grpc-opts: {grpc-service-name: echo}";
        }
        listener += "}";
        proxy += "}";
    }
};

#ifdef MIAOSPEED_HAVE_QUIC
enum class QuicMode { Hysteria2, Hysteria2Salamander, Hysteria2Gecko, TuicV4Native, TuicV4Quic, TuicV5Native,
                      TuicV5Quic };

// Both the direct interoperability tests and the signed request tests
// use the same single-user server configuration on loopback.
struct QuicCase {
    const std::string port = std::to_string(free_port());
    std::string listener, proxy;

    explicit QuicCase(QuicMode mode) {
        const bool hy2 = mode == QuicMode::Hysteria2 || mode == QuicMode::Hysteria2Salamander ||
                         mode == QuicMode::Hysteria2Gecko;
        const std::string type = hy2 ? "hysteria2" : "tuic";
        listener = "{name: in, type: " + type + ", listen: 127.0.0.1, port: " + port +
                   ", certificate: {CERT}, private-key: {KEY}, alpn: [h3]";
        proxy = "{name: vm1, type: " + type + ", server: 127.0.0.1, port: " + port +
                ", sni: example.com, skip-cert-verify: true, alpn: [h3], udp: true";
        if (hy2) {
            listener += ", users: {test: hy2-pass}";
            proxy += ", password: hy2-pass";
            if (mode == QuicMode::Hysteria2) proxy += ", up: 64 Mbps, down: 100";
            if (mode == QuicMode::Hysteria2Salamander) {
                const std::string obfs = ", obfs: salamander, obfs-password: local-salamander-key";
                listener += obfs;
                proxy += obfs;
            }
            if (mode == QuicMode::Hysteria2Gecko) {
                const std::string obfs = ", obfs: gecko, obfs-password: local-gecko-key, "
                                         "obfs-min-packet-size: 600, obfs-max-packet-size: 1000";
                listener += obfs;
                proxy += obfs;
            }
        } else {
            if (mode == QuicMode::TuicV4Native || mode == QuicMode::TuicV4Quic) {
                listener += ", token: [tuic-token]";
                proxy += ", token: tuic-token";
                if (mode == QuicMode::TuicV4Quic) proxy += ", fast-open: true";
            } else {
                // A zero byte in the TLS exporter label catches C-string truncation.
                const std::string uuid = "2b0c2e3a-8c4e-4c1d-9d3e-001111111111";
                listener += ", users: {'" + uuid + "': tuic-pass}";
                proxy += ", uuid: " + uuid + ", password: tuic-pass";
            }
            const bool quic = mode == QuicMode::TuicV4Quic || mode == QuicMode::TuicV5Quic;
            proxy += quic ? ", udp-relay-mode: quic" : ", udp-relay-mode: native";
        }
        listener += "}";
        proxy += "}";
    }
};
#endif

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
// With `ping_first`, the first 64 bytes make a full round trip before the
// bulk transfer starts (for clients that are not safe to write into while
// their handshake is still in flight).
inline void check_tcp_echo(ms::proxy::Outbound& ob, std::uint16_t echo_port, std::size_t size = 200000,
                           bool ping_first = false) {
    auto dl = ms::net::after_ms(15000);
    auto s = ob.dial("127.0.0.1", echo_port, dl);
    std::string data(size, '\0');
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7) & 0xff);
    std::string back;
    back.reserve(size);
    std::string buf(65536, '\0');
    std::size_t sent = 0;
    if (ping_first && size > 64) {
        s->write_all(data.data(), 64, dl);
        sent = 64;
        while (back.size() < 64) {
            std::size_t n = s->read_some(buf.data(), buf.size(), dl);
            ASSERT_GT(n, 0u) << "connection closed during ping";
            back.append(buf, 0, n);
        }
    }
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
    // free_port() can race with other test processes: retry on "listen err".
    std::string port;
    std::unique_ptr<MihomoServer> server;
    for (int attempt = 0; attempt < 3; ++attempt) {
        port = std::to_string(free_port());
        server = std::make_unique<MihomoServer>(std::vector<std::string>{replace_all(c.listener, "{PORT}", port)});
        if (server->ready()) break;
    }
    MihomoServer& srv = *server;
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
