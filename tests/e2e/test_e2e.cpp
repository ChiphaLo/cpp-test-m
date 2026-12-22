// End-to-end: a real websocket server (and a reverse connector) running
// signed requests against the Local vendor and a local HTTP target.
#include <gtest/gtest.h>

#include <atomic>
#include <charconv>
#include <cstdlib>
#include <future>
#include <thread>

#include "../interop/mihomo_harness.hpp"
#include "../unit/test_util.hpp"
#include "../unit/udp_server.hpp"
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

using namespace ms;
using namespace std::chrono_literals;
using testsupport::TestServer;

namespace {

const char* kToken = "e2e-token";
constexpr std::size_t kDownloadBytes = 1024 * 1024;

// A keep-alive ping target and a bounded, paced download on the same host.
std::unique_ptr<TestServer> make_target() {
    return std::make_unique<TestServer>([](net::Stream& s) {
        while (true) {
            const auto head = testsupport::read_http_head(s);
            if (head.empty()) return;
            if (head.starts_with("GET /download ")) {
                const auto dl = net::after_ms(2000);
                s.write_all("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(kDownloadBytes) +
                                "\r\nConnection: close\r\n\r\n", dl);
                // The speed macro discards bytes received before all workers
                // are ready. Keep sending throughout its one-second sample.
                const std::string chunk(16384, 'd');
                for (std::size_t sent = 0; sent < kDownloadBytes; sent += chunk.size()) {
                    std::this_thread::sleep_for(25ms);
                    s.write_all(chunk, dl);
                }
                return;
            }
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

TEST(WebSocket, BackpressureResumesInOrder) {
    service::ListenerOptions opt;
    opt.binder = "127.0.0.1:0";
    opt.allow = [](const std::string& ip) { return ip == "127.0.0.1"; };
    auto ready = std::make_shared<std::promise<service::WsConnPtr>>();
    opt.on_upgrade = [ready](service::WsConnPtr conn, const std::string&) { ready->set_value(conn); };
    service::WsListener listener(std::move(opt));
    listener.start();
    auto client = service::ws_dial("ws://127.0.0.1:" + std::to_string(listener.port()) + "/test", 3s);
    ASSERT_TRUE(client.conn) << client.error;
    auto future = ready->get_future();
    ASSERT_EQ(future.wait_for(3s), std::future_status::ready);
    auto peer = future.get();
    peer->start_keepalive(30ms, 200ms);
    for (int i = 0; i < 80; ++i) ASSERT_TRUE(client.conn->write_text(std::to_string(i), 2s));
    std::this_thread::sleep_for(450ms);
    EXPECT_FALSE(peer->end().ended);
    for (int i = 0; i < 80; ++i) ASSERT_EQ(peer->read(2s), std::to_string(i));
    peer->close();
    client.conn->close();
}

TEST_F(E2E, AdmissionWaitsForFreeSlotAndResumes) {
    service::Server server(nullptr, 1);
    server.start();
    const auto url = "ws://127.0.0.1:" + std::to_string(server.port()) + "/miaospeed";
    auto first = service::ws_dial(url, 3s);
    ASSERT_TRUE(first.conn) << first.error;
    auto next = std::async(std::launch::async, [url] { return service::ws_dial(url, 3s); });
    EXPECT_EQ(next.wait_for(150ms), std::future_status::timeout);
    first.conn->close();
    auto second = next.get();
    ASSERT_TRUE(second.conn) << second.error;
    server.stop();  // close callbacks must be safe after listener shutdown
    second.conn->close();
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

// Exercise the entire path from a signed request to the returned matrices.
static void check_mihomo_session(const std::string& listener, const std::string& proxy, const std::string& vport,
                                 const std::string& expected_type, bool check_speed, std::uint16_t stun_port = 0) {
    interop::MihomoServer mihomo({listener});
    ASSERT_TRUE(mihomo.ready()) << mihomo.log_text();

    if (std::getenv("MIAOSPEED_TEST_DEBUG")) log::set_level(log::Level::Debug);
    auto target = make_target();
    // Reuse the same signed requests to verify the actual packaged executable.
    std::optional<service::Server> server;
    std::uint16_t port = 0;
    if (const char* external = std::getenv("MIAOSPEED_TEST_CPP_PORT")) {
        const auto end = external + std::string_view(external).size();
        const auto r = std::from_chars(external, end, port);
        ASSERT_TRUE(r.ec == std::errc() && r.ptr == end && port) << "invalid MIAOSPEED_TEST_CPP_PORT";
    } else {
        server.emplace().start();
        port = server->port();
    }
    auto req = make_request(target->port());
    req.Vendor = "Clash";
    req.Nodes = std::vector<protocol::RequestNode>{{"vm1", proxy}};
    if (check_speed) {
        req.Configs.DownloadURL = "http://127.0.0.1:" + std::to_string(target->port()) + "/download";
        req.Configs.DownloadDuration = 1;
        req.Configs.DownloadThreading = 1;
        req.Options.Matrices->push_back({"SPEED_AVERAGE", ""});
    }
    if (stun_port) {
        req.Configs.STUNURL = "udp://127.0.0.1:" + std::to_string(stun_port);
        req.Options.Matrices->push_back({"UDP_TYPE", ""});
    }
    req.Challenge = *core::sign_request(kToken, req);
    auto conn = service::ws_dial("ws://127.0.0.1:" + std::to_string(port) + "/miaospeed", 5s);
    ASSERT_TRUE(conn.conn) << conn.error;
    auto c = run_session(*conn.conn, req);
    server.reset();

    ASSERT_TRUE(c.error.empty()) << c.error << "\n" << mihomo.log_text();
    ASSERT_TRUE(c.result.has_value()) << mihomo.log_text();
    const auto& res = c.result->Result->Results;
    ASSERT_EQ(res.size(), 1u);
    EXPECT_EQ(res[0].Proxy.Name, "vm1");
    EXPECT_EQ(res[0].Proxy.Address, "127.0.0.1:" + vport);
    EXPECT_EQ(res[0].Proxy.Type, expected_type);
    ASSERT_TRUE(res[0].Matrices.has_value()) << mihomo.log_text();
    ASSERT_EQ(res[0].Matrices->size(), req.Options.Matrices->size()) << mihomo.log_text();
    ASSERT_EQ((*res[0].Matrices)[0].Type, "TEST_PING_RTT");
    const auto rtt = json::parse((*res[0].Matrices)[0].Payload);
    ASSERT_TRUE(rtt.field("Value")) << mihomo.log_text();
    EXPECT_GT(rtt.field("Value")->as_int64(), 0) << mihomo.log_text();
    EXPECT_EQ((*res[0].Matrices)[1].Payload, R"({"Values":[204,204]})") << mihomo.log_text();
    if (check_speed) {
        const auto& speed = (*res[0].Matrices)[2];
        ASSERT_EQ(speed.Type, "SPEED_AVERAGE");
        const auto payload = json::parse(speed.Payload);
        ASSERT_TRUE(payload.field("Value"));
        const auto bytes = payload.field("Value")->as_uint64();
        EXPECT_GT(bytes, 0u) << mihomo.log_text();
        EXPECT_LE(bytes, kDownloadBytes);
    }
    if (stun_port) {
        const auto& udp = res[0].Matrices->back();
        ASSERT_EQ(udp.Type, "UDP_TYPE");
        EXPECT_EQ(udp.Payload, R"({"Value":"FullCone"})") << mihomo.log_text();
    }
}

static void check_v2ray_session(const std::string& type, const std::string& expected_type) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string uuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
    const bool vmess = type == "vmess";
    const auto vport = std::to_string(interop::free_port());
    const auto listener = "{name: in, type: " + type + ", listen: 127.0.0.1, port: " + vport +
        ", users: [{username: u1, uuid: " + uuid + (vmess ? ", alterId: 0}]}" : "}], allow-insecure: true}");
    const auto proxy = "{name: vm1, type: " + type + ", server: 127.0.0.1, port: " + vport +
        ", uuid: " + uuid + (vmess ? ", alterId: 0, cipher: auto" : "") + ", udp: true}";
    check_mihomo_session(listener, proxy, vport, expected_type, false);
}

TEST_F(E2E, VmessAgainstMihomoServer) { check_v2ray_session("vmess", "Vmess"); }
TEST_F(E2E, VlessAgainstMihomoServer) { check_v2ray_session("vless", "Vless"); }
TEST_F(E2E, VlessVisionRealityAgainstMihomoServer) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::VlessTlsCase tls(interop::VlessMode::VisionReality);
    ASSERT_TRUE(tls.target.ready()) << tls.target.log_text();
    check_mihomo_session(tls.listener, tls.proxy, tls.port, "Vless", true);
}

#ifdef MIAOSPEED_HAVE_QUIC
TEST_F(E2E, Hysteria2AgainstMihomoServer) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    testsupport::StunServer stun;
    interop::QuicCase test(interop::QuicMode::Hysteria2);
    // A ports-only profile must also report the endpoint in signed results.
    auto node = YAML::Load(test.proxy);
    node.remove("port");
    node["ports"] = test.port;
    check_mihomo_session(test.listener, YAML::Dump(node), test.port, "Hysteria2", true, stun.port());
}

TEST_F(E2E, TuicAgainstMihomoServer) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    interop::QuicCase test(interop::QuicMode::TuicV5Native);
    check_mihomo_session(test.listener, test.proxy, test.port, "Tuic", true);
}

TEST_F(E2E, TuicUdpOverStreamAgainstMihomoServer) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    testsupport::StunServer stun;
    interop::QuicCase test(interop::QuicMode::TuicV4Native);
    auto node = YAML::Load(test.proxy);
    node["udp-over-stream"] = true;
    node["udp-over-stream-version"] = 2;
    // Even a STUN request is too large for this v4 native relay limit.
    node["max-udp-relay-packet-size"] = 1;
    check_mihomo_session(test.listener, YAML::Dump(node), test.port, "Tuic", false, stun.port());
}
#endif
