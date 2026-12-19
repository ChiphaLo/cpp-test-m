// Native WireGuard outbound against wireguard-go with a gVisor netstack
// (tests/interop/wgserver, built by scripts/build_wgserver.sh;
// MIAOSPEED_TEST_WGSERVER=/path/to/wgserver). mihomo has no WireGuard
// listener. Inside the tunnel the server answers TCP and UDP echo on port 7
// of 10.77.0.1 and fd77::1, and DNS for echo.test on 10.77.0.1:53.
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <atomic>
#include <map>

#include <gtest/gtest.h>

#include "mihomo_harness.hpp"

extern char** environ;

namespace {

const char* wg_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_WGSERVER");
    return (b && *b) ? b : nullptr;
}

class WgServer {
public:
    explicit WgServer(std::vector<std::string> args) {
        auto path = (std::filesystem::temp_directory_path() / "ms-wg-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        const std::string out = (dir_ / "out.txt").string(), err = (dir_ / "err.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        const char* bin = wg_binary();
        std::vector<char*> argv{const_cast<char*>(bin)};
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv.data(), environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 200 && pid_; ++i) {
            std::ifstream in(out);
            std::string key, value;
            while (in >> key >> value) values_[key] = value;
            if (values_.count("LISTEN")) return;
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~WgServer() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
        if (!dir_.empty() && !std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
    }
    bool ready() const { return values_.count("LISTEN") > 0; }
    std::string get(const std::string& k) const {
        auto it = values_.find(k);
        return it == values_.end() ? "" : it->second;
    }
    std::string log_text() const {
        std::ifstream in(dir_ / "err.txt");
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }
    // Client YAML for this server; `extra` is appended inside the mapping.
    std::string client(const std::string& extra = "") const {
        return "{name: w, type: wireguard, server: 127.0.0.1, port: " + get("LISTEN") + ", ip: 10.77.0.2, " +
               "private-key: '" + get("CLIENTPRIV") + "', public-key: '" + get("SERVERPUB") + "', udp: true" +
               (extra.empty() ? "" : ", " + extra) + "}";
    }

private:
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    std::map<std::string, std::string> values_;
};

ms::proxy::OutboundPtr make(const std::string& yaml) {
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(yaml), err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

void tcp_echo(ms::proxy::Outbound& ob, const std::string& host, std::size_t size) {
    auto dl = ms::net::after_ms(20000);
    auto s = ob.dial(host, 7, dl);
    std::string data(size, '\0');
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7) & 0xff);
    std::string back, buf(65536, '\0');
    std::size_t sent = 0;
    while (back.size() < size) {
        if (sent < size) {
            const std::size_t k = std::min<std::size_t>(size - sent, 16000);
            s->write_all(data.data() + sent, k, dl);
            sent += k;
            if (sent < size && back.size() + 200000 > sent) continue;
        }
        const std::size_t n = s->read_some(buf.data(), buf.size(), dl);
        ASSERT_GT(n, 0u) << "connection closed after " << back.size() << " bytes";
        back.append(buf, 0, n);
    }
    EXPECT_TRUE(back == data) << "echoed data differs";
    s->close();
}

void udp_echo(ms::proxy::Outbound& ob, const std::string& host, std::size_t size = 800) {
    auto dl = ms::net::after_ms(10000);
    auto pc = ob.listen_packet(dl);
    ASSERT_TRUE(pc);
    for (int round = 0; round < 3; ++round) {
        const std::string msg = "wg-udp-" + std::to_string(round) + std::string(size, 'u');
        bool ok = false;
        for (int attempt = 0; attempt < 5 && !ok; ++attempt) {
            pc->send_to(msg.data(), msg.size(), {host, 7}, dl);
            std::string buf(65536, '\0');
            ms::net::Endpoint from;
            try {
                const std::size_t n = pc->recv_from(buf.data(), buf.size(), from, ms::net::after_ms(1500));
                ok = buf.substr(0, n) == msg;
                EXPECT_EQ(from.port, 7);
            } catch (const ms::net::NetError&) {
            }
        }
        EXPECT_TRUE(ok) << "no UDP echo in round " << round;
    }
    pc->close();
}

#define REQUIRE_WG()                                                              \
    if (!wg_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_WGSERVER not set"

}  // namespace

TEST(WireGuardInterop, TcpAndUdp) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    EXPECT_EQ(ob->type_name(), "WireGuard");
    EXPECT_TRUE(ob->supports_udp());
    tcp_echo(*ob, "10.77.0.1", 4000000);
    udp_echo(*ob, "10.77.0.1");
    // A second connection reuses the session.
    tcp_echo(*ob, "10.77.0.1", 100000);
    if (::testing::Test::HasFailure()) std::printf("--- wgserver log ---\n%s\n", srv.log_text().c_str());
}

TEST(WireGuardInterop, Ipv6InsideTheTunnel) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("ipv6: 'fd77::2/128'"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "fd77::1", 1000000);
    udp_echo(*ob, "fd77::1");
    tcp_echo(*ob, "10.77.0.1", 100000);
}

TEST(WireGuardInterop, PreSharedKey) {
    REQUIRE_WG();
    WgServer srv({"-psk"});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("pre-shared-key: '" + srv.get("PSK") + "'"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 500000);
}

TEST(WireGuardInterop, ReservedBytes) {
    REQUIRE_WG();
    WgServer srv({"-reserved", "1,2,3"});
    ASSERT_TRUE(srv.ready());
    {
        auto ob = make(srv.client("reserved: [1, 2, 3]"));
        ASSERT_TRUE(ob);
        tcp_echo(*ob, "10.77.0.1", 300000);
        udp_echo(*ob, "10.77.0.1");
    }
    {
        // The same bytes written as base64, as WARP configs do.
        auto ob = make(srv.client("reserved: AQID"));
        ASSERT_TRUE(ob);
        tcp_echo(*ob, "10.77.0.1", 100000);
    }
}

TEST(WireGuardInterop, SmallMtuAndLargeDatagrams) {
    REQUIRE_WG();
    WgServer srv({"-mtu", "1280"});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("mtu: 1280"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 1000000);
    // Larger than the MTU: carried as IP fragments inside the tunnel.
    udp_echo(*ob, "10.77.0.1", 3000);
}

TEST(WireGuardInterop, RemoteDnsResolve) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("ipv6: 'fd77::2', remote-dns-resolve: true, dns: [10.77.0.1]"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "echo.test", 200000);
    udp_echo(*ob, "echo.test");
}

TEST(WireGuardInterop, PeersList) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    auto ob = make("{name: w, type: wireguard, ip: 10.77.0.2, private-key: '" + srv.get("CLIENTPRIV") +
                   "', udp: true, peers: [{server: 127.0.0.1, port: " + srv.get("LISTEN") + ", public-key: '" +
                   srv.get("SERVERPUB") + "', allowed-ips: ['10.77.0.0/24']}]}");
    ASSERT_TRUE(ob);
    EXPECT_EQ(ob->server, "127.0.0.1");
    tcp_echo(*ob, "10.77.0.1", 300000);
    // No peer allows this address.
    EXPECT_THROW(ob->dial("192.0.2.1", 7, ms::net::after_ms(2000)), ms::net::NetError);
}

TEST(WireGuardInterop, ParallelStreams) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i)
        threads.emplace_back([&] {
            try {
                tcp_echo(*ob, "10.77.0.1", 500000);
            } catch (const std::exception& e) {
                ++failures;
                std::printf("stream failed: %s\n", e.what());
            }
        });
    for (auto& t : threads) t.join();
    EXPECT_EQ(failures.load(), 0);
}

TEST(WireGuardInterop, WrongKeyFails) {
    REQUIRE_WG();
    WgServer srv({});
    ASSERT_TRUE(srv.ready());
    // A key the server does not know: the initiation goes unanswered.
    const std::string stranger = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    auto ob = make("{name: w, type: wireguard, server: 127.0.0.1, port: " + srv.get("LISTEN") +
                   ", ip: 10.77.0.2, private-key: '" + stranger + "', public-key: '" + srv.get("SERVERPUB") + "'}");
    ASSERT_TRUE(ob);
    EXPECT_THROW(ob->dial("10.77.0.1", 7, ms::net::after_ms(3000)), ms::net::NetError);
}

// ------------------------------------------------------------ AmneziaWG
// The same server run on amneziawg-go's device_v1 (as mihomo uses it for
// AmneziaWG v1, v1.5 and v2) with -awg options.

namespace {
std::vector<std::string> awg_args(std::initializer_list<const char*> kv) {
    std::vector<std::string> a;
    for (const char* x : kv) {
        a.push_back("-awg");
        a.push_back(x);
    }
    return a;
}
}  // namespace

TEST(AmneziaWGInterop, V1JunkPaddingAndMagicHeaders) {
    REQUIRE_WG();
    WgServer srv(awg_args({"jc=4", "jmin=40", "jmax=70", "s1=15", "s2=18", "h1=1012345", "h2=2012345",
                           "h3=3012345", "h4=4012345"}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("amnezia-wg-option: {jc: 4, jmin: 40, jmax: 70, s1: 15, s2: 18, h1: 1012345, "
                              "h2: 2012345, h3: 3012345, h4: 4012345}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 1000000);
    udp_echo(*ob, "10.77.0.1");
    if (::testing::Test::HasFailure()) std::printf("--- server log ---\n%s\n", srv.log_text().c_str());
}

TEST(AmneziaWGInterop, V15SignaturePacketsAndTransportPadding) {
    REQUIRE_WG();
    WgServer srv(awg_args({"jc=2", "jmin=10", "jmax=10", "s1=20", "s2=30", "s3=40", "s4=16", "h1=11111",
                           "h2=22222", "h3=33333", "h4=44444"}));
    ASSERT_TRUE(srv.ready());
    // i1..i5 and j1..j3 are only sent by the client; the server ignores them.
    auto ob = make(srv.client(
        "amnezia-wg-option: {jc: 2, jmin: 10, jmax: 10, s1: 20, s2: 30, s3: 40, s4: 16, h1: '11111', "
        "h2: '22222', h3: '33333', h4: '44444', i1: '<b 0xc0ffee><r 16><t>', i2: '<rc 8><rd 4><c>', "
        "j1: '<b 0x01><r 4>', itime: 60}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 2000000);
    udp_echo(*ob, "10.77.0.1", 1200);
    if (::testing::Test::HasFailure()) std::printf("--- server log ---\n%s\n", srv.log_text().c_str());
}

TEST(AmneziaWGInterop, V2MagicHeaderRanges) {
    REQUIRE_WG();
    WgServer srv(awg_args({"jc=3", "jmin=50", "jmax=100", "s1=24", "s2=32", "s3=12", "s4=8",
                           "h1=100000-100999", "h2=200000-209999", "h3=300000-300009", "h4=400000-499999"}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client(
        "ipv6: 'fd77::2/128', amnezia-wg-option: {version: 2, jc: 3, jmin: 50, jmax: 100, s1: 24, s2: 32, s3: 12, "
        "s4: 8, h1: '100000-100999', h2: '200000-209999', h3: '300000-300009', h4: '400000-499999', "
        "i1: '<b 0x0102><wt 200><r 32>'}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 2000000);
    tcp_echo(*ob, "fd77::1", 300000);
    udp_echo(*ob, "fd77::1");
    if (::testing::Test::HasFailure()) std::printf("--- server log ---\n%s\n", srv.log_text().c_str());
}

TEST(AmneziaWGInterop, EmptyOptionsIgnoreReserved) {
    REQUIRE_WG();
    // An AmneziaWG device with no obfuscation is plain WireGuard; mihomo
    // then neither sets nor strips `reserved`.
    WgServer srv({"-awg-version", "1"});
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("reserved: [1, 2, 3], amnezia-wg-option: {}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 300000);
}

TEST(AmneziaWGInterop, MismatchedHeadersFail) {
    REQUIRE_WG();
    WgServer srv(awg_args({"s1=15", "s2=18", "h1=1012345", "h2=2012345", "h3=3012345", "h4=4012345"}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("amnezia-wg-option: {s1: 15, s2: 18, h1: 1012346, h2: 2012345, h3: 3012345, "
                              "h4: 4012345}"));
    ASSERT_TRUE(ob);
    EXPECT_THROW(ob->dial("10.77.0.1", 7, ms::net::after_ms(3000)), ms::net::NetError);
}

// Version 3: amneziawg-go's v3 device on the server.
namespace {
const char* kHpKeyB64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const char* kHpKeyHex = "header_protection_key=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

std::vector<std::string> v3_args(std::initializer_list<const char*> kv) {
    auto a = awg_args(kv);
    a.push_back("-awg-version");
    a.push_back("3");
    return a;
}
}  // namespace

TEST(AmneziaWGInterop, V3HeaderProtection) {
    REQUIRE_WG();
    WgServer srv(v3_args({"jc=3", "jmin=20", "jmax=60", "s1=16", "s2=20", "s3=24", "s4=12", "h1=1000-1999",
                          "h2=2000-2999", "h3=3000", "h4=4000-49999", kHpKeyHex}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client(std::string("ipv6: 'fd77::2/128', amnezia-wg-option: {version: 3, jc: 3, jmin: 20, "
                                          "jmax: 60, s1: 16, s2: 20, s3: 24, s4: 12, h1: '1000-1999', "
                                          "h2: '2000-2999', h3: '3000', h4: '4000-49999', header-protection-key: '") +
                              kHpKeyB64 + "', i1: '<b 0x1122><t><r 8><rc 6><rd 4><dz 2>', i3: '<b 0xff>'}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 2000000);
    tcp_echo(*ob, "fd77::1", 200000);
    udp_echo(*ob, "10.77.0.1", 1200);
    if (::testing::Test::HasFailure()) std::printf("--- server log ---\n%s\n", srv.log_text().c_str());
}

TEST(AmneziaWGInterop, V3TrailersPaddingAndTimings) {
    REQUIRE_WG();
    WgServer srv(v3_args({"s1=12", "s2=12", "s3=12", "s4=12", "h1=7", "h2=8", "h3=9", "h4=10", "random_trailers=true",
                          kHpKeyHex}));
    ASSERT_TRUE(srv.ready());
    {
        auto ob = make(srv.client(std::string("amnezia-wg-option: {version: 3, s1: 12, s2: 12, s3: 12, s4: 12, h1: 7, "
                                              "h2: 8, h3: 9, h4: 10, random-trailers: true, "
                                              "rekey-timeout: '1-2', keepalive-timeout: '5-8', "
                                              "max-handshake-attempts: 4, header-protection-key: '") +
                                  kHpKeyB64 + "'}"));
        ASSERT_TRUE(ob);
        tcp_echo(*ob, "10.77.0.1", 1500000);
        udp_echo(*ob, "10.77.0.1", 300);
    }
    {
        // Content padding instead of trailers in the data packets.
        auto ob = make(srv.client(std::string("amnezia-wg-option: {version: 3, s1: 12, s2: 12, s3: 12, s4: 12, h1: 7, "
                                              "h2: 8, h3: 9, h4: 10, random-trailers: true, "
                                              "content-padding-addition: '16-200', header-protection-key: '") +
                                  kHpKeyB64 + "'}"));
        ASSERT_TRUE(ob);
        tcp_echo(*ob, "10.77.0.1", 1000000);
    }
    if (::testing::Test::HasFailure()) std::printf("--- server log ---\n%s\n", srv.log_text().c_str());
}

TEST(AmneziaWGInterop, V3WithoutHeaderProtection) {
    REQUIRE_WG();
    WgServer srv(v3_args({"jc=2", "jmin=30", "jmax=30", "s1=5", "s4=3", "h1=11", "h2=12", "h3=13", "h4=14"}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("amnezia-wg-option: {version: 3, jc: 2, jmin: 30, jmax: 30, s1: 5, s4: 3, h1: 11, "
                              "h2: 12, h3: 13, h4: 14}"));
    ASSERT_TRUE(ob);
    tcp_echo(*ob, "10.77.0.1", 500000);
}

TEST(AmneziaWGInterop, V3WrongHeaderKeyFails) {
    REQUIRE_WG();
    WgServer srv(v3_args({"s1=12", "s2=12", "s3=12", "s4=12", kHpKeyHex}));
    ASSERT_TRUE(srv.ready());
    auto ob = make(srv.client("amnezia-wg-option: {version: 3, s1: 12, s2: 12, s3: 12, s4: 12, "
                              "header-protection-key: 'HwECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', "
                              "max-handshake-attempts: 1, rekey-timeout: 1}"));
    ASSERT_TRUE(ob);
    EXPECT_THROW(ob->dial("10.77.0.1", 7, ms::net::after_ms(3000)), ms::net::NetError);
}

TEST(AmneziaWG, ConfigErrors) {
    const std::string base =
        "{name: w, type: wireguard, server: 127.0.0.1, port: 51820, ip: 10.77.0.2, "
        "private-key: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', "
        "public-key: 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', amnezia-wg-option: ";
    auto err_of = [&](const std::string& opt) {
        std::string err;
        auto ob = ms::proxy::make_outbound(YAML::Load(base + opt + "}"), err);
        return ob ? std::string("<ok>") : err;
    };
    auto has = [](const std::string& s, const char* what) { return s.find(what) != std::string::npos; };
    EXPECT_EQ(err_of("{jc: 4, jmin: 10, jmax: 20, h1: 5, h2: 6, h3: 7, h4: 8}"), "<ok>");
    EXPECT_TRUE(has(err_of("{jc: -1}"), "JunkPacketCount should be non negative"));
    EXPECT_TRUE(has(err_of("{jc: 1, jmin: 30, jmax: 20}"), "should be greater than minSize"));
    EXPECT_TRUE(has(err_of("{jmax: 70000}"), "should be smaller than maxSegmentSize"));
    EXPECT_TRUE(has(err_of("{h1: 100-200, h2: 150-300}"), "magic headers shouldn't overlap"));
    EXPECT_TRUE(has(err_of("{h1: 300-200}"), "cannot be greater than max"));
    EXPECT_TRUE(has(err_of("{h1: abc}"), "invalid h1"));
    // 148 + 0 == 92 + 56: two messages would have the same size.
    EXPECT_TRUE(has(err_of("{s2: 56}"), "new sizes should differ"));
    EXPECT_TRUE(has(err_of("{i2: '<b 0x01>'}"), "junk packet index should be consecutive"));
    EXPECT_TRUE(has(err_of("{i1: '<x 1>'}"), "invalid tag: x"));
    EXPECT_TRUE(has(err_of("{i1: '<c><c>'}"), "tag c needs to be unique"));
    EXPECT_TRUE(has(err_of("{i1: '<r 1001>'}"), "size must be less than 1000"));
    EXPECT_TRUE(has(err_of("{i1: '<b 12>'}"), "not correct hex"));
    EXPECT_TRUE(has(err_of("{i1: '<wt 6000>'}"), "timeout must be less than 5000ms"));
    EXPECT_TRUE(has(err_of("{i1: 'no tags'}"), "empty input"));
    EXPECT_TRUE(has(err_of("{header-protection-key: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='}"),
                    "requires version 3"));
    // Version 3.
    EXPECT_EQ(err_of("{version: 3, jc: 2, jmin: 5, jmax: 9, h1: 0-1, h2: 2-3, h3: 4, h4: 5-900, i2: '<r 4><d>'}"),
              "<ok>");
    EXPECT_TRUE(has(err_of("{version: 3, j1: '<b 0x01>'}"), "not used by version 3"));
    EXPECT_TRUE(has(err_of("{version: 3, h1: 1-10, h2: 5}"), "headers must not overlap"));
    EXPECT_TRUE(has(err_of("{version: 3, header-protection-key: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=', "
                           "s1: 12, s2: 12, s3: 12, s4: 4}"),
                    "S4 must be at least 12"));
    EXPECT_TRUE(has(err_of("{version: 3, header-protection-key: 'AAEC'}"), "does not fit"));
    EXPECT_TRUE(has(err_of("{version: 3, i1: '<c>'}"), "unknown tag <c>"));
    EXPECT_TRUE(has(err_of("{version: 3, i1: '<b 0x123>'}"), "odd amount of symbols"));
    EXPECT_TRUE(has(err_of("{version: 3, i1: '<r 4'}"), "missing enclosing >"));
    EXPECT_TRUE(has(err_of("{version: 3, h1: 1-2-3}"), "wrong format"));
}
