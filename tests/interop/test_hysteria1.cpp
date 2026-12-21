// Native Hysteria (v1) outbound against the upstream Hysteria v1 server
// (apernet/hysteria app/v1.3.5; MIAOSPEED_TEST_HYSTERIA1=/path/to/hysteria,
// built by scripts/build_hysteria1.sh). mihomo has no Hysteria v1 listener,
// and its client follows this server.
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <gtest/gtest.h>

#include "mihomo_harness.hpp"

#ifdef MIAOSPEED_HAVE_QUIC

extern char** environ;

namespace {

const char* hy1_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_HYSTERIA1");
    return (b && *b) ? b : nullptr;
}

// `server_json` holds the server config without listen/cert/key.
class Hy1Server {
public:
    explicit Hy1Server(const std::string& server_json) {
        for (int attempt = 0; attempt < 3 && !ready_; ++attempt) start(server_json);
    }
    ~Hy1Server() { stop(); }
    bool ready() const { return ready_; }
    std::uint16_t port() const { return port_; }
    std::string log_text() const {
        std::ifstream in(dir_ / "hy1.log");
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

private:
    void start(const std::string& extra) {
        stop();
        auto path = (std::filesystem::temp_directory_path() / "ms-hy1-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        std::ofstream(dir_ / "cert.pem") << interop::kCert;
        std::ofstream(dir_ / "key.pem") << interop::kKey;
        port_ = interop::free_port();
        std::ofstream(dir_ / "config.json")
            << "{\"listen\": \"127.0.0.1:" << port_ << "\", \"cert\": \"" << (dir_ / "cert.pem").string()
            << "\", \"key\": \"" << (dir_ / "key.pem").string() << "\"" << (extra.empty() ? "" : ", ") << extra
            << "}";
        const std::string cfg = (dir_ / "config.json").string(), log = (dir_ / "hy1.log").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_adddup2(&fa, 1, 2);
        const char* bin = hy1_binary();
        char* argv[] = {const_cast<char*>(bin), const_cast<char*>("--no-check"), const_cast<char*>("--log-level"),
                        const_cast<char*>("debug"), const_cast<char*>("-c"), const_cast<char*>(cfg.c_str()),
                        const_cast<char*>("server"), nullptr};
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv, environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 100 && pid_; ++i) {
            if (log_text().find("Server up and running") != std::string::npos) {
                ready_ = true;
                return;
            }
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    void stop() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
            pid_ = 0;
        }
        if (!dir_.empty() && !std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
        ready_ = false;
    }
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    std::uint16_t port_ = 0;
    bool ready_ = false;
};

const char* kAuth = R"("auth": {"mode": "password", "config": {"password": "hy1-secret"}})";

ms::proxy::OutboundPtr make_client(const std::string& yaml, std::uint16_t port, std::string& err) {
    YAML::Node node = YAML::Load(interop::replace_all(yaml, "{PORT}", std::to_string(port)));
    return ms::proxy::make_outbound(node, err);
}

struct Hy1Case {
    std::string server;  // extra server JSON
    std::string client;  // client YAML, {PORT} placeholder
    bool udp = true;
};

void run_hy1(const Hy1Case& c) {
    if (!hy1_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_HYSTERIA1 not set";
    Hy1Server srv(c.server);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = make_client(c.client, srv.port(), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), 2000000);
        if (c.udp) {
            interop::UdpEcho uecho;
            interop::check_udp_echo(*ob, uecho.port());
        }
    } catch (const std::exception& e) {
        ADD_FAILURE() << "exception: " << e.what();
    }
    if (::testing::Test::HasFailure()) std::printf("--- hysteria log ---\n%s\n", srv.log_text().c_str());
}

const char* kClient =
    "{name: h, type: hysteria, server: 127.0.0.1, port: {PORT}, auth-str: hy1-secret, up: '50 Mbps', "
    "down: 100, skip-cert-verify: true";

}  // namespace

TEST(Hysteria1Interop, PasswordTcpUdp) {
    run_hy1({std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100)", std::string(kClient) + "}"});
}

TEST(Hysteria1Interop, NoAuthCustomAlpnFastOpen) {
    run_hy1({R"("up_mbps": 100, "down_mbps": 100, "alpn": "h3-test", "obfs": "x")",
             "{name: h, type: hysteria, server: 127.0.0.1, port: {PORT}, up: 30, down: 60, obfs: x, alpn: [h3-test], "
             "fast-open: true, skip-cert-verify: true}"});
}

TEST(Hysteria1Interop, XPlusObfs) {
    run_hy1({std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100, "obfs": "obfs-pass")",
             std::string(kClient) + ", obfs: obfs-pass}"});
}

TEST(Hysteria1Interop, WechatVideo) {
    run_hy1({std::string(kAuth) + R"(, "protocol": "wechat-video", "up_mbps": 100, "down_mbps": 100)",
             std::string(kClient) + ", protocol: wechat-video}"});
}

TEST(Hysteria1Interop, WechatVideoObfs) {
    run_hy1({std::string(kAuth) + R"(, "protocol": "wechat-video", "obfs": "o2", "up_mbps": 100, "down_mbps": 100)",
             std::string(kClient) + ", obfs-protocol: wechat-video, obfs: o2}"});
}

TEST(Hysteria1Interop, Base64Auth) {
    // base64("hy1-secret")
    run_hy1({std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100)",
             "{name: h, type: hysteria, server: 127.0.0.1, port: {PORT}, auth: aHkxLXNlY3JldA==, up: 20, down: 20, "
             "skip-cert-verify: true}",
             false});
}

TEST(Hysteria1Interop, ServerLimitsSendRate) {
    // The server caps what the client may receive: the hello carries the
    // lower rate and the transfer still completes.
    run_hy1({std::string(kAuth) + R"(, "up_mbps": 5, "down_mbps": 5)",
             std::string(kClient) + "}", false});
}

// mihomo's Hysteria client advertises quic-go's default max_datagram_frame_size
// (16383), so the server sends a reply larger than one packet as a single
// DATAGRAM, which is dropped; checked with upstream's own client against
// this server (a 1000-byte echo passes, a 4000-byte echo does not). The
// client matches that, so only a reply that fits one packet is checked.
TEST(Hysteria1Interop, UdpReplyWithinOnePacket) {
    if (!hy1_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_HYSTERIA1 not set";
    Hy1Server srv(std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100)");
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = make_client(std::string(kClient) + "}", srv.port(), err);
    ASSERT_TRUE(ob) << err;
    interop::UdpEcho uecho;
    auto dl = ms::net::after_ms(10000);
    auto pc = ob->listen_packet(dl);
    ASSERT_TRUE(pc);
    std::string msg(1000, '\0');
    for (std::size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<char>(i * 7);
    bool ok = false;
    for (int attempt = 0; attempt < 5 && !ok; ++attempt) {
        pc->send_to(msg.data(), msg.size(), {"127.0.0.1", uecho.port()}, dl);
        char buf[8192];
        ms::net::Endpoint from;
        try {
            std::size_t n = pc->recv_from(buf, sizeof buf, from, ms::net::after_ms(1500));
            ok = std::string(buf, n) == msg;
        } catch (const ms::net::NetError&) {
        }
    }
    EXPECT_TRUE(ok) << srv.log_text();
    pc->close();
}

TEST(Hysteria1Interop, WrongPasswordFails) {
    if (!hy1_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_HYSTERIA1 not set";
    Hy1Server srv(std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100)");
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = make_client(
        "{name: h, type: hysteria, server: 127.0.0.1, port: {PORT}, auth-str: wrong, up: 10, down: 10, "
        "skip-cert-verify: true}",
        srv.port(), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_THROW(ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000)), std::exception);
}

TEST(Hysteria1Interop, WrongObfsFails) {
    if (!hy1_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_HYSTERIA1 not set";
    Hy1Server srv(std::string(kAuth) + R"(, "up_mbps": 100, "down_mbps": 100, "obfs": "right")");
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = make_client(std::string(kClient) + ", obfs: wrong}", srv.port(), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_THROW(ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(3000)), std::exception);
}

#endif  // MIAOSPEED_HAVE_QUIC
