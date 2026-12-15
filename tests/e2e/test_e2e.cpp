// End-to-end: a real websocket server (and a reverse connector) running
// signed requests against the Local vendor and a local HTTP target.
#include <gtest/gtest.h>

#include <spawn.h>
#include <sys/wait.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <thread>

#include "../unit/test_util.hpp"
#include "core/challenge.hpp"
#include "core/config.hpp"
#include "core/json.hpp"
#include "core/log.hpp"
#include "net/http.hpp"
#include "protocol/request.hpp"
#include "protocol/response.hpp"
#include "service/reverse.hpp"
#include "service/server.hpp"
#include "service/session.hpp"
#include "vendors/mihomo_sidecar.hpp"

using namespace ms;
using namespace std::chrono_literals;
using testsupport::TestServer;

namespace {

const char* kToken = "e2e-token";

// An HTTP target that answers 204 to every request on a keep-alive connection.
std::unique_ptr<TestServer> make_target() {
    return std::make_unique<TestServer>([](net::Stream& s) {
        while (true) {
            if (testsupport::read_http_head(s).empty()) return;
            s.write_all(std::string("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"), net::after_ms(2000));
        }
    });
}

protocol::SlaveRequest make_request(std::uint16_t target_port, const std::string& invoker = "bot-1") {
    protocol::SlaveRequest r;
    r.Basics.ID = "task-e2e";
    r.Basics.Slave = "slave";
    r.Basics.SlaveName = "slave";
    r.Basics.Invoker = invoker;
    r.Basics.Version = "1.0";
    r.Options.Filter = "";
    r.Options.Matrices = std::vector<protocol::MatrixEntry>{{"TEST_PING_RTT", ""}, {"TEST_HTTP_CODE", ""}};
    r.Configs.has_v1 = r.Configs.has_v2 = true;  // as a decoded client request
    r.Configs.PingAddress = "http://127.0.0.1:" + std::to_string(target_port) + "/generate_204";
    r.Configs.PingAverageOver = 2;
    r.Configs.TaskTimeout = 3000;
    r.Configs.TaskRetry = 1;
    r.Configs.ApiVersion = 2;
    r.Vendor = "Local";
    r.Nodes = std::vector<protocol::RequestNode>{{"node-a", ""}, {"node-b", ""}};
    r.RandomSequence = "e2e-random";
    r.Challenge = *core::sign_request(kToken, r);
    return r;
}

struct Collected {
    std::vector<protocol::SlaveResponse> progress;
    std::optional<protocol::SlaveResponse> result;
    std::string error;
    std::vector<std::string> raw;  // every message as received
};

Collected run_session(service::WsConn& conn, const protocol::SlaveRequest& req) {
    Collected c;
    EXPECT_TRUE(conn.write_text(protocol::request_to_json(req)));
    while (true) {
        auto msg = conn.read(20s);
        if (!msg) break;
        c.raw.push_back(*msg);
        auto r = protocol::parse_response(*msg);
        if (!r.Error.empty()) {
            c.error = r.Error;
            break;
        }
        if (r.Result) {
            c.result = r;
            break;
        }
        c.progress.push_back(r);
    }
    return c;
}

void check_result(const Collected& c) {
    ASSERT_TRUE(c.error.empty()) << c.error;
    ASSERT_TRUE(c.result.has_value());
    const auto& res = c.result->Result->Results;
    ASSERT_EQ(res.size(), 2u);
    for (const auto& slot : res) {
        ASSERT_TRUE(slot.Matrices.has_value());
        ASSERT_EQ(slot.Matrices->size(), 2u);
        EXPECT_EQ((*slot.Matrices)[0].Type, "TEST_PING_RTT");
        EXPECT_EQ((*slot.Matrices)[1].Type, "TEST_HTTP_CODE");
        EXPECT_EQ((*slot.Matrices)[1].Payload, R"({"Values":[204,204]})");
        auto rtt = json::parse((*slot.Matrices)[0].Payload);
        EXPECT_GT(rtt.field("Value")->as_int64(), 0);
        EXPECT_GE(slot.InvokeDuration, 0);
    }
    std::set<std::string> names{res[0].Proxy.Name, res[1].Proxy.Name};
    EXPECT_EQ(names, (std::set<std::string>{"node-a", "node-b"}));
    // The echoed request has its challenge cleared.
    EXPECT_EQ(c.result->Result->Request.Challenge, "");
    EXPECT_EQ(c.result->Result->Request.Basics.ID, "task-e2e");
    EXPECT_EQ(c.result->MiaoSpeedVersion, MIAOSPEED_VERSION_STRING);
}

class E2E : public ::testing::Test {
protected:
    void SetUp() override {
        auto& cfg = core::gcfg();
        cfg = core::GlobalConfig{};
        cfg.Token = kToken;
        cfg.Binder = "127.0.0.1:0";
        cfg.Path = "/miaospeed";
        cfg.AllowIPs = {"127.0.0.1", "::1"};
        cfg.ConnTaskTreading = 4;
        service::start_task_server();
    }
    void TearDown() override { service::stop_task_server(); }
};

}  // namespace

TEST_F(E2E, InboundServerRunsSignedRequest) {
    auto target = make_target();
    service::Server server;
    server.start();
    const std::string base = "ws://127.0.0.1:" + std::to_string(server.port());

    auto dial = service::ws_dial(base + "/miaospeed", 5s);
    ASSERT_TRUE(dial.conn) << dial.error;
    auto c = run_session(*dial.conn, make_request(target->port()));
    // ApiVersion 2: an initial queue notice, then one progress record per node.
    ASSERT_GE(c.progress.size(), 3u);
    EXPECT_TRUE(c.progress.front().Progress.has_value());
    check_result(c);
    server.stop();
}

TEST_F(E2E, RejectsWrongPathSignatureWhitelistAndIp) {
    auto target = make_target();
    service::Server server;
    server.start();
    const std::string base = "ws://127.0.0.1:" + std::to_string(server.port());

    {  // wrong path
        auto d = service::ws_dial(base + "/other", 5s);
        ASSERT_TRUE(d.conn) << d.error;
        auto msg = d.conn->read(5s);
        ASSERT_TRUE(msg);
        EXPECT_EQ(protocol::parse_response(*msg).Error, "invalid websocket path");
    }
    {  // bad signature
        auto d = service::ws_dial(base + "/miaospeed", 5s);
        ASSERT_TRUE(d.conn);
        auto req = make_request(target->port());
        req.Configs.PingAverageOver = 3;  // invalidates the challenge
        auto c = run_session(*d.conn, req);
        EXPECT_EQ(c.error, "cannot verify the request, please check your token");
    }
    {  // whitelist
        core::gcfg().WhiteList = {"someone-else"};
        auto d = service::ws_dial(base + "/miaospeed", 5s);
        ASSERT_TRUE(d.conn);
        auto c = run_session(*d.conn, make_request(target->port()));
        EXPECT_EQ(c.error, "the bot id is not in the whitelist");
        core::gcfg().WhiteList.clear();
    }
    {  // speed disabled
        core::gcfg().NoSpeedFlag = true;
        auto d = service::ws_dial(base + "/miaospeed", 5s);
        ASSERT_TRUE(d.conn);
        auto req = make_request(target->port());
        req.Options.Matrices = std::vector<protocol::MatrixEntry>{{"SPEED_AVERAGE", ""}};
        req.Challenge = *core::sign_request(kToken, req);
        auto c = run_session(*d.conn, req);
        EXPECT_EQ(c.error, "speedtest is disabled on backend");
        core::gcfg().NoSpeedFlag = false;
    }
    server.stop();

    // IP filter: 127.0.0.1 is not in the allowed range.
    core::gcfg().AllowIPs = {"10.0.0.0/8"};
    service::Server blocked;
    blocked.start();
    auto d = service::ws_dial("ws://127.0.0.1:" + std::to_string(blocked.port()) + "/miaospeed", 5s);
    EXPECT_FALSE(d.conn);
    EXPECT_EQ(d.http_status, 403);
    blocked.stop();
}

TEST_F(E2E, TlsServer) {
    std::string cert, key;
    service::generate_self_signed("127.0.0.1", cert, key);
    service::ws_add_trusted_pem(cert);
    core::gcfg().MiaoKoSignedTLS = true;
    auto target = make_target();
    service::Server server(service::make_server_tls({cert, key, ""}));
    server.start();
    auto d = service::ws_dial("wss://127.0.0.1:" + std::to_string(server.port()) + "/miaospeed", 5s);
    ASSERT_TRUE(d.conn) << d.error;
    check_result(run_session(*d.conn, make_request(target->port())));
    server.stop();
}

// The backend dials out to a client-hosted endpoint (msr-v1), the client
// acknowledges the hello and then drives a normal session over that link.
TEST_F(E2E, ReverseConnector) {
    auto target = make_target();
    std::mutex mu;
    std::condition_variable cv;
    std::optional<Collected> got;
    std::string hello_seen;

    service::ListenerOptions opt;
    opt.binder = "127.0.0.1:0";
    opt.allow = [](const std::string&) { return true; };
    opt.on_upgrade = [&](service::WsConnPtr conn, const std::string& path) {
        auto hello_text = conn->read(5s);
        if (!hello_text) return;
        auto hello = json::parse(*hello_text);
        const std::string sign = hello.field("Sign")->as_string();
        const bool ok = path == "/reverse" && hello.field("Type")->as_string() == "hello" &&
                        sign == service::reverse_handshake_sign(kToken, hello.field("Nonce")->as_string(),
                                                                hello.field("Timestamp")->as_int64());
        json::Writer w;
        w.begin_object();
        w.key("Type").string(ok ? "ack" : "reject");
        w.key("Protocol").string("msr-v1");
        w.key("Sign").string(core::sign_challenge(kToken, sign));
        w.key("SessionID").string("s1");
        w.key("Pool").int64(1);
        w.end_object();
        conn->write_text(w.take());
        {
            std::lock_guard lk(mu);
            hello_seen = *hello_text;
        }
        if (!ok) return;
        auto c = run_session(*conn, make_request(target->port()));
        std::lock_guard lk(mu);
        if (!got) got = std::move(c);
        cv.notify_all();
    };
    service::WsListener client(opt);
    client.start();

    service::run_reverse_connector({"ws://127.0.0.1:" + std::to_string(client.port()) + "/reverse"});
    {
        std::unique_lock lk(mu);
        ASSERT_TRUE(cv.wait_for(lk, 30s, [&] { return got.has_value(); })) << "hello: " << hello_seen;
    }
    service::stop_reverse_connector();
    client.stop();
    EXPECT_NE(hello_seen.find(R"("Protocol":"msr-v1")"), std::string::npos);
    check_result(*got);
}

// Interop: the same signed request against another miaospeed server, for
// example the upstream Go build (see scripts/interop_go.sh). Skipped unless
// MIAOSPEED_INTEROP_URL is set; the token must be kToken.
TEST(Interop, ExternalServer) {
    const char* url = std::getenv("MIAOSPEED_INTEROP_URL");
    if (!url || !*url) GTEST_SKIP() << "MIAOSPEED_INTEROP_URL not set";
    auto target = make_target();
    auto d = service::ws_dial(url, 5s);
    ASSERT_TRUE(d.conn) << d.error;
    auto c = run_session(*d.conn, make_request(target->port()));
    ASSERT_TRUE(c.error.empty()) << c.error;
    ASSERT_TRUE(c.result.has_value());
    const auto& res = c.result->Result->Results;
    ASSERT_EQ(res.size(), 2u);
    for (const auto& slot : res) {
        ASSERT_TRUE(slot.Matrices.has_value());
        ASSERT_EQ(slot.Matrices->size(), 2u);
        EXPECT_EQ((*slot.Matrices)[1].Payload, R"({"Values":[204,204]})");
    }
    std::printf("INTEROP server version: %s, progress messages: %zu\n", c.result->MiaoSpeedVersion.c_str(),
                c.progress.size());
    if (std::getenv("MIAOSPEED_INTEROP_DUMP"))
        for (const auto& m : c.raw) std::printf("RAW %s", m.c_str());

    // A tampered request must be refused the same way.
    auto d2 = service::ws_dial(url, 5s);
    ASSERT_TRUE(d2.conn) << d2.error;
    auto bad = make_request(target->port());
    bad.Basics.Invoker = "tampered";
    EXPECT_EQ(run_session(*d2.conn, bad).error, "cannot verify the request, please check your token");
}

// A vmess node (no native outbound in the C++ port) through the optional
// mihomo sidecar. Needs a mihomo binary: MIAOSPEED_TEST_MIHOMO=/path/to/mihomo.
// A second mihomo process plays the vmess server.
TEST_F(E2E, VmessThroughMihomoSidecar) {
    const char* mihomo = std::getenv("MIAOSPEED_TEST_MIHOMO");
    if (!mihomo || !*mihomo) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string uuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
    // Pick a free port for the vmess inbound.
    std::uint16_t vport = 0;
    {
        TestServer probe([](net::Stream&) {});
        vport = probe.port();
    }
    auto dir = std::filesystem::temp_directory_path() / ("ms-vmess-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "config.yaml") << "log-level: warning\nipv6: false\nlisteners:\n"
                                          "  - {name: vm-in, type: vmess, listen: 127.0.0.1, port: "
                                       << vport << ", users: [{username: u1, uuid: " << uuid << ", alterId: 0}]}\n";
    const std::string d = dir.string();
    char* argv[] = {const_cast<char*>(mihomo), const_cast<char*>("-d"), const_cast<char*>(d.c_str()), nullptr};
    pid_t pid = 0;
    ASSERT_EQ(posix_spawn(&pid, mihomo, nullptr, nullptr, argv, environ), 0);
    // Wait for the inbound to accept connections.
    bool up = false;
    for (int i = 0; i < 100 && !up; ++i) {
        try {
            net::system_dialer()("127.0.0.1", vport, net::Network::Tcp, net::after_ms(200));
            up = true;
        } catch (...) {
            std::this_thread::sleep_for(100ms);
        }
    }
    ASSERT_TRUE(up) << "vmess server did not start";

    vendors::mihomo_path() = mihomo;
    if (std::getenv("MIAOSPEED_TEST_DEBUG")) log::set_level(log::Level::Debug);
    auto target = make_target();
    service::Server server;
    server.start();
    auto req = make_request(target->port());
    req.Vendor = "Clash";
    req.Nodes = std::vector<protocol::RequestNode>{
        {"vm1", "{name: vm1, type: vmess, server: 127.0.0.1, port: " + std::to_string(vport) + ", uuid: " + uuid +
                    ", alterId: 0, cipher: auto, udp: true}"}};
    req.Challenge = *core::sign_request(kToken, req);
    auto conn = service::ws_dial("ws://127.0.0.1:" + std::to_string(server.port()) + "/miaospeed", 5s);
    ASSERT_TRUE(conn.conn) << conn.error;
    auto c = run_session(*conn.conn, req);
    server.stop();
    vendors::mihomo_path().clear();
    ::kill(pid, SIGTERM);
    ::waitpid(pid, nullptr, 0);
    std::filesystem::remove_all(dir);

    ASSERT_TRUE(c.error.empty()) << c.error;
    ASSERT_TRUE(c.result.has_value());
    const auto& res = c.result->Result->Results;
    ASSERT_EQ(res.size(), 1u);
    EXPECT_EQ(res[0].Proxy.Name, "vm1");
    EXPECT_EQ(res[0].Proxy.Address, "127.0.0.1:" + std::to_string(vport));
    EXPECT_EQ(res[0].Proxy.Type, "Vmess");  // interfaces.Vmess
    ASSERT_TRUE(res[0].Matrices.has_value());
    EXPECT_EQ((*res[0].Matrices)[1].Payload, R"({"Values":[204,204]})");
}
