#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cmath>
#include <thread>

#include "macros/macro.hpp"
#include "matrices/matrix.hpp"
#include "test_util.hpp"

using namespace ms;
using testsupport::TestServer;

namespace {
protocol::SlaveRequest request_with(std::vector<std::string> matrices) {
    protocol::SlaveRequest r;
    r.Options.Matrices = std::vector<protocol::MatrixEntry>{};
    for (auto& m : matrices) r.Options.Matrices->push_back({m, ""});
    return r;
}
}  // namespace

TEST(Ping, AverageAndStdDev) {
    using macros::ping::calc_avg;
    EXPECT_EQ(calc_avg({}), 0);
    EXPECT_EQ(calc_avg({0, 0}), 0);
    EXPECT_EQ(calc_avg({0, 42}), 42);
    EXPECT_EQ(calc_avg({10, 20}), 15);
    EXPECT_EQ(calc_avg({10, 20, 30}), 20);
    EXPECT_EQ(calc_avg({100, 10, 20, 31, 0}), 25);  // zeros dropped, min/max trimmed, truncated
    EXPECT_EQ(calc_avg({65535, 65535}), 32767);     // uint16 wrap like Go
    EXPECT_DOUBLE_EQ(macros::ping::calc_stddev({10, 20}), 5.0);
    EXPECT_DOUBLE_EQ(macros::ping::calc_stddev({1, 2, 4}), 1.2);
    EXPECT_EQ(macros::ping::duration_to_millis_u16(std::chrono::microseconds(10)), 1);
    EXPECT_EQ(macros::ping::duration_to_millis_u16(std::chrono::hours(1)), 65535);
}

TEST(Ping, NetcatPath) {
    EXPECT_EQ(macros::ping::netcat_path("http://www.gstatic.com/generate_204"), "/generate_204");
    EXPECT_EQ(macros::ping::netcat_path("http://h/p?b=2&a=1&a=0"), "/p?a=1&a=0&b=2");
    EXPECT_EQ(macros::ping::netcat_path("http://h"), "");
}

// Mirrors ping_test.go: the server answers once and closes; the probe
// falls back to the first RTT.
TEST(Ping, NetcatFallsBackToFirstRtt) {
    std::atomic<int> requests{0};
    TestServer srv([&](net::Stream& s) {
        std::string head = testsupport::read_http_head(s);
        ++requests;
        EXPECT_NE(head.find("User-Agent: HTTPie/3.0.2 MiaoSpeed/"), std::string::npos);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        s.write_all(std::string("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
                    net::after_ms(1000));
    });
    auto v = vendors::build("Local", "local", "");
    // Dial the test server whatever the URL host is.
    struct Redirect final : vendors::Vendor {
        std::uint16_t port;
        explicit Redirect(std::uint16_t p) : port(p) {}
        std::string type() const override { return "Local"; }
        bool operational() const override { return true; }
        net::StreamPtr dial_tcp(const std::string&, net::Network, net::Deadline dl) override {
            return net::tcp_connect("127.0.0.1", port, dl);
        }
        net::PacketConnPtr dial_udp(const std::string&, net::Deadline) override { return nullptr; }
        protocol::ProxyInfo proxy_info() const override { return {}; }
    };
    auto p = std::make_shared<Redirect>(srv.port());
    auto s = macros::ping::perform(p, "http://www.gstatic.com/generate_204", 3000);
    EXPECT_EQ(s.status, 204);
    EXPECT_GT(s.rtt, 0);
    EXPECT_GT(s.request, 0);

    macros::PingMacro m;
    macros::ping::run(m, p, "http://www.gstatic.com/generate_204", 3, 3000);
    EXPECT_EQ(m.PacketLoss, 0);
    ASSERT_TRUE(m.StatusCodes);
    EXPECT_EQ(m.StatusCodes->size(), 3u);
    ASSERT_TRUE(m.RTTList);
    EXPECT_GT(m.RTT, 0);
}

TEST(Ping, KeepAliveMeasuresSecondRequest) {
    TestServer srv([&](net::Stream& s) {
        for (int i = 0; i < 2; ++i) {
            testsupport::read_http_head(s);
            s.write_all(std::string("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"), net::after_ms(1000));
        }
    });
    auto p = vendors::build("Local", "local", "");
    auto s = macros::ping::perform(p, "http://127.0.0.1:" + std::to_string(srv.port()) + "/x", 3000);
    EXPECT_EQ(s.status, 204);
}

TEST(Ping, AllFailedGivesNaNLossAndEmptyPayload) {
    macros::PingMacro m;
    auto p = vendors::build("Local", "local", "");
    macros::ping::run(m, p, "http://127.0.0.1:1/", 0, 100);  // PingAverageOver = 0
    EXPECT_TRUE(std::isnan(m.PacketLoss));
    auto loss = matrices::find("TEST_PING_PACKET_LOSS");
    loss->extract({}, m);
    EXPECT_EQ(loss->to_json(), "");  // jsoniter refuses NaN
    macros::ping::run(m, p, "http://127.0.0.1:1/", 2, 300);
    loss->extract({}, m);
    EXPECT_EQ(loss->to_json(), R"({"Value":100})");
    auto codes = matrices::find("TEST_HTTP_CODE");
    codes->extract({}, m);
    EXPECT_EQ(codes->to_json(), R"({"Values":null})");
}

TEST(Matrices, PayloadsAndMacroJobs) {
    macros::PingMacro ping;
    ping.RTT = 12;
    ping.Request = 34;
    ping.RTTSD = 1.5;
    ping.RTTList = std::vector<std::uint16_t>{11, 12, 13};
    auto rtt = matrices::find("TEST_PING_RTT");
    rtt->extract({}, ping);
    EXPECT_EQ(rtt->to_json(), R"({"Value":12})");
    auto sd = matrices::find("TEST_PING_SD_RTT");
    sd->extract({}, ping);
    EXPECT_EQ(sd->to_json(), R"({"Value":1.5})");
    auto total = matrices::find("TEST_PING_TOTAL_RTT");
    total->extract({}, ping);
    EXPECT_EQ(total->to_json(), R"({"Values":[11,12,13]})");
    // A matrix whose macro did not run keeps its zero value.
    auto conn = matrices::find("TEST_PING_CONN");
    conn->extract({}, macros::InvalidMacro{});
    EXPECT_EQ(conn->to_json(), R"({"Value":0})");
    auto ps = matrices::find("SPEED_PER_SECOND");
    EXPECT_EQ(ps->to_json(), R"({"Max":0,"Average":0,"Speeds":null})");
    auto geo = matrices::find("GEOIP_OUTBOUND");
    EXPECT_EQ(geo->to_json(), R"({"Domain":"","MainStack":null,"IPv4Stack":null,"IPv6Stack":null})");
    EXPECT_EQ(matrices::find("NOPE")->type(), "INVALID");
    EXPECT_EQ(matrices::find("NOPE")->to_json(), "{}");

    std::vector<matrices::MatrixPtr> ms = {matrices::find("TEST_PING_RTT"), matrices::find("TEST_PING_CONN"),
                                           matrices::find("UDP_TYPE"), matrices::find("NOPE"),
                                           matrices::find("DEBUG_SLEEP")};
    EXPECT_EQ(matrices::extract_macros(ms), (std::vector<std::string>{"PING", "UDP", "SLEEP"}));
}

TEST(Matrices, GeoInfoJson) {
    macros::MultiStacks st;
    st.Domain = "example.com";
    auto g = std::make_shared<macros::GeoInfo>();
    g->IP = "1.1.1.1";
    g->ASN = 13335;
    g->Lat = -33.494f;
    st.MainStack = g;
    st.IPv4Stack = std::vector<macros::GeoInfoPtr>{g};
    st.IPv6Stack = std::vector<macros::GeoInfoPtr>{};
    json::Writer w;
    matrices::write_multi_stacks(w, st, false);
    EXPECT_EQ(w.str(),
              R"({"Domain":"example.com","MainStack":{"organization":"","longitude":0,"latitude":-33.494,"timezone":"","isp":"","asn":13335,"asn_organization":"","country":"","ip":"1.1.1.1","continent_code":"","country_code":"","stackType":""},"IPv4Stack":[{"organization":"","longitude":0,"latitude":-33.494,"timezone":"","isp":"","asn":13335,"asn_organization":"","country":"","ip":"1.1.1.1","continent_code":"","country_code":"","stackType":""}],"IPv6Stack":[]})");

    auto parsed = macros::geo::parse_geo_info(R"({"IP":"8.8.8.8","asn":15169,"Country":"US","latitude":1.5,"extra":[1]})");
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->IP, "8.8.8.8");
    EXPECT_EQ(parsed->ASN, 15169);
    EXPECT_EQ(parsed->Country, "US");
    EXPECT_FLOAT_EQ(parsed->Lat, 1.5f);
    EXPECT_FALSE(macros::geo::parse_geo_info(R"({"asn":"AS15169"})"));
    EXPECT_FALSE(macros::geo::parse_geo_info(R"([1])"));
}

TEST(Matrices, ScriptEntryAndFormatter) {
    const std::string script =
        "const MS_MATRIX_ENTRY = {name: 'TEST_PING_RTT', params: 'x'};\n"
        "function matrice_formatter(m) { return {text: 'rtt ' + m.Value + 'ms', color: m.Value > 100 ? 'red' : 'green'}; }";
    std::vector<protocol::Script> scripts = {{"s1", "media", script, 0}};
    std::map<std::string, protocol::MatrixEntry> extras;
    auto ms = matrices::find_batch_from_entry(
        {{"TEST_SCRIPT", "s1"}, {"TEST_SCRIPT", "missing"}, {"TEST_PING_RTT", ""}}, scripts, extras);
    ASSERT_EQ(ms.size(), 3u);
    EXPECT_EQ(ms[0]->type(), "TEST_PING_RTT");
    EXPECT_EQ(ms[1]->type(), "INVALID");
    ASSERT_EQ(extras.count("s1"), 1u);
    EXPECT_EQ(extras["s1"].Params, "x");

    macros::PingMacro ping;
    ping.RTT = 42;
    ms[0]->extract(extras["s1"], ping);
    auto res = macros::script::format_extra_matrix(script, ms[0]->script_view());
    EXPECT_EQ(res.Text, "rtt 42ms");
    EXPECT_EQ(res.Color, "green");
}

TEST(Macros, ScriptMacroStoresResults) {
    auto r = request_with({"TEST_SCRIPT"});
    r.Configs.Scripts = std::vector<protocol::Script>{
        {"a", "media", "function handler() { return 'hello ' + proxy.Name; }", 0},
        {"b", "media", "function handler() { return {text: 'T', color: 'C', background: 'B'}; }", 0},
        {"c", "ip", "function handler() { return 'skipped'; }", 0},
    };
    macros::ScriptMacro m;
    m.run(vendors::build("Local", "node-1", ""), r);
    ASSERT_EQ(m.Store.size(), 2u);
    EXPECT_EQ(m.Store["a"].Text, "hello node-1");
    EXPECT_EQ(m.Store["b"].Background, "B");
    auto mt = matrices::find("TEST_SCRIPT");
    mt->extract({"TEST_SCRIPT", "b"}, m);
    auto j = mt->to_json();
    EXPECT_EQ(j.substr(0, 59), R"({"Key":"b","Text":"T","Color":"C","Background":"B","TimeEla)");
}

TEST(Macros, SleepAndHijackHelpers) {
    macros::set_sleep_duration_for_tests(std::chrono::milliseconds(10));
    macros::SleepMacro s;
    s.run(nullptr, {});
    EXPECT_EQ(s.Value, "slept for 10ms seconds");
    macros::set_sleep_duration_for_tests(std::chrono::seconds(10));
    EXPECT_EQ(macros::hijack::extract_ip_address("<b>IP address: 203.0.113.7<br>Time"), "203.0.113.7");
    EXPECT_EQ(macros::hijack::extract_ip_address("nothing"), "");
}

TEST(Speed, DownloadFromLocalServer) {
    TestServer srv([](net::Stream& s) {
        testsupport::read_http_head(s);
        auto dl = net::after_ms(4000);
        try {
            s.write_all(std::string("HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n"), dl);
            std::string chunk(64 * 1024, 'x');
            while (net::Clock::now() < dl) s.write_all(chunk, dl);
        } catch (...) {
        }
    });
    macros::SpeedResult out;
    auto p = vendors::build("Local", "local", "");
    std::string url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/big";
    EXPECT_EQ(macros::speed::refetch_download_files(p, url), std::vector<std::string>{url});
    EXPECT_EQ(macros::speed::refetch_download_files(nullptr, url),
              std::vector<std::string>{macros::speed::kGoogleFile});
    macros::speed::download(out, p, {url}, 2, 2, 0);
    ASSERT_EQ(out.Speeds.size(), 2u);
    EXPECT_GT(out.AvgSpeed, 0u);
    EXPECT_EQ(out.TotalSize, out.Speeds[0] + out.Speeds[1]);
    EXPECT_EQ(out.MaxSpeed, std::max(out.Speeds[0], out.Speeds[1]));

    macros::SpeedResult none;
    macros::speed::download(none, p, {url}, 0, 2, 0);  // upstream would panic
    EXPECT_TRUE(none.Speeds.empty());
}

TEST(Stun, EncodeDecode) {
    std::string txid(12, 'a');
    auto req = macros::stun::build_binding_request(txid, 0x06);
    auto m = macros::stun::decode(req);
    ASSERT_TRUE(m);
    EXPECT_EQ(m->type, 1);
    EXPECT_EQ(m->txid, txid);
    ASSERT_EQ(m->attrs.size(), 1u);
    EXPECT_FALSE(macros::stun::decode("short"));
    EXPECT_EQ(macros::stun::trim_left_cutset("udp://stun.example:3478", "udp://"), "stun.example:3478");
    EXPECT_EQ(macros::stun::trim_left_cutset("udp://dns.example:3478", "udp://"), "ns.example:3478");
    using macros::stun::FilterType;
    using macros::stun::MapType;
    EXPECT_EQ(macros::stun::nat_type_to_string(MapType::Independent, FilterType::Independent), "FullCone");
    EXPECT_EQ(macros::stun::nat_type_to_string(MapType::Independent, FilterType::AddrIndependent), "RestrictedCone");
    EXPECT_EQ(macros::stun::nat_type_to_string(MapType::AddrPortIndependent, FilterType::AddrPortIndependent),
              "Symmetric");
    EXPECT_EQ(macros::stun::nat_type_to_string(MapType::NoNat, FilterType::Independent), "SymmetricFirewall");
    EXPECT_EQ(macros::stun::nat_type_to_string(MapType::Failed, FilterType::Independent), "Unknown");
}

// A tiny STUN server that answers every binding request with the sender's
// address and an OTHER-ADDRESS pointing at itself.
TEST(Stun, FullConeAgainstLocalServer) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_EQ(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a), 0);
    socklen_t al = sizeof a;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &al);
    const std::uint16_t port = ntohs(a.sin_port);
    std::atomic<bool> stop{false};
    std::thread srv([&] {
        timeval tv{0, 100000};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        while (!stop) {
            char buf[512];
            sockaddr_in from{};
            socklen_t fl = sizeof from;
            ssize_t n = ::recvfrom(fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n < 20) continue;
            std::string resp;
            auto put16 = [&](std::uint16_t v) {
                resp.push_back(static_cast<char>(v >> 8));
                resp.push_back(static_cast<char>(v));
            };
            put16(0x0101);
            put16(24);
            resp.append(buf + 4, 16);  // cookie + txid
            // XOR-MAPPED-ADDRESS
            put16(0x0020);
            put16(8);
            put16(0x0001);
            put16(static_cast<std::uint16_t>(ntohs(from.sin_port) ^ 0x2112));
            std::uint32_t ip = ntohl(from.sin_addr.s_addr) ^ 0x2112A442;
            put16(static_cast<std::uint16_t>(ip >> 16));
            put16(static_cast<std::uint16_t>(ip));
            // OTHER-ADDRESS
            put16(0x802C);
            put16(8);
            put16(0x0001);
            put16(port);
            put16(0x7F00);
            put16(0x0001);
            ::sendto(fd, resp.data(), resp.size(), 0, reinterpret_cast<sockaddr*>(&from), fl);
        }
    });
    protocol::SlaveRequest r;
    r.Configs.STUNURL = " udp://127.0.0.1:" + std::to_string(port) + " ";
    macros::UdpMacro m;
    m.run(vendors::build("Local", "local", ""), r);
    stop = true;
    srv.join();
    ::close(fd);
    EXPECT_EQ(m.NATType, "FullCone");
}
