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
