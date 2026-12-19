// Native Miu outbound against the server of mihomo's transport/miu package
// (tests/interop/miuserver, built by scripts/build_miuserver.sh;
// MIAOSPEED_TEST_MIUSERVER=/path/to/miuserver). mihomo has no Miu listener.
// The server declares raw=1 by default; this client declares raw=0, so the
// lane stays inside the outer TLS.
#include <future>

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <gtest/gtest.h>

#include "mihomo_harness.hpp"

extern char** environ;

namespace {

const char* miu_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_MIUSERVER");
    return (b && *b) ? b : nullptr;
}

const std::string kPsk = "miu-interop-psk-0123";

class MiuServer {
public:
    explicit MiuServer(std::vector<std::string> args) {
        auto path = (std::filesystem::temp_directory_path() / "ms-miu-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        const std::string out = (dir_ / "out.txt").string(), err = (dir_ / "err.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        const char* bin = miu_binary();
        std::vector<char*> argv{const_cast<char*>(bin)};
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv.data(), environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 200 && pid_; ++i) {
            std::ifstream in(out);
            std::string key, value;
            if (in >> key >> value && key == "LISTEN") {
                port_ = value;
                return;
            }
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~MiuServer() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
        if (!dir_.empty() && !std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
    }
    bool ready() const { return !port_.empty(); }
    std::string log_text() const {
        std::ifstream in(dir_ / "err.txt");
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }
    // Waits until the server log contains `text`.
    bool wait_log(const std::string& text, int ms = 5000) const {
        for (int i = 0; i < ms / 50; ++i) {
            if (log_text().find(text) != std::string::npos) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    std::size_t accepts() const {
        const auto log = log_text();
        std::size_t count = 0;
        for (std::size_t pos = 0; (pos = log.find(" ACCEPT", pos)) != std::string::npos; ++pos) ++count;
        return count;
    }
    bool wait_accepts(std::size_t count) const {
        for (int i = 0; i < 100; ++i) {
            if (accepts() >= count) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    std::vector<std::string> access_lanes() const {
        std::vector<std::string> lanes;
        std::istringstream log(log_text());
        for (std::string line; std::getline(log, line);) {
            const auto pos = line.find(" ACCESS ");
            if (pos == std::string::npos) continue;
            std::istringstream fields(line.substr(pos + 8));
            std::string user, network, target, peer;
            if (fields >> user >> network >> target >> peer) lanes.push_back(peer);
        }
        return lanes;
    }
    std::string client(const std::string& extra = "", const std::string& psk = kPsk) const {
        return "{name: m, type: miu, server: 127.0.0.1, port: " + port_ + ", psk: '" + psk +
               "', sni: example.com, skip-cert-verify: true, udp: true" + (extra.empty() ? "" : ", " + extra) + "}";
    }

private:
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    std::string port_;
};

ms::proxy::OutboundPtr make(const std::string& yaml) {
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(yaml), err);
    EXPECT_TRUE(ob) << err;
    return ob;
}

#define REQUIRE_MIU()                                                              \
    if (!miu_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIUSERVER not set"

void echo_case(const std::vector<std::string>& args, std::size_t bytes, bool udp,
               const std::string& extra = "") {
    MiuServer srv(args);
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client(extra));
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), bytes);
        if (udp) {
            interop::UdpEcho uecho;
            interop::check_udp_echo(*ob, uecho.port());
        }
    } catch (const std::exception& e) {
        ADD_FAILURE() << "exception: " << e.what();
    }
    if (::testing::Test::HasFailure()) std::printf("--- miuserver log ---\n%s\n", srv.log_text().c_str());
}

}  // namespace

TEST(MiuInterop, TcpEcho) {
    REQUIRE_MIU();
    echo_case({"-psk", kPsk}, 4 * 1024 * 1024, false);
}

TEST(MiuInterop, UdpOverTcp) {
    REQUIRE_MIU();
    echo_case({"-psk", kPsk}, 64 * 1024, true);
}

TEST(MiuInterop, ServerWithoutRaw) {
    REQUIRE_MIU();
    echo_case({"-psk", kPsk, "-no-raw"}, 512 * 1024, true);
}

TEST(MiuInterop, ServerPaddingScheme) {
    // A scheme other than the default makes the server send UPDATE_PADDING
    // with SERVER_SETTINGS; the packets after it are shaped with the new one.
    REQUIRE_MIU();
    echo_case({"-psk", kPsk, "-padding", "stop=12;0=60-80;1=200-300;2=300-500,c,400-600;3=20-20,c,700-900;"
                                         "4=500-1000;5=500-1000;6=10-10,c,4000-8000;7=500-1000;"
                                         "8=500-1000;9=500-1000;10=500-1000;11=500-1000"},
              1024 * 1024, true);
}

TEST(MiuInterop, PaddedPsk) {
    // The token is the sha256 of the PSK with surrounding spaces removed.
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client("", "  " + kPsk + " "));
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 4096);
}

TEST(MiuInterop, ServerSpeaksFirst) {
    // Nothing is written: the first read sends OPEN on its own.
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    testsupport::TestServer banner([](ms::net::Stream& s) {
        s.write_all(std::string("220 hello\r\n"), ms::net::after_ms(5000));
        char c;
        s.read_some(&c, 1, ms::net::after_ms(5000));
    });
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    auto dl = ms::net::after_ms(5000);
    auto s = ob->dial("127.0.0.1", banner.port(), dl);
    std::string got;
    while (got.size() < 11) {
        char buf[64];
        const auto n = s->read_some(buf, sizeof buf, dl);
        ASSERT_GT(n, 0u);
        got.append(buf, n);
    }
    EXPECT_EQ(got, "220 hello\r\n");
    s->close();
}

TEST(MiuInterop, UnreachableTarget) {
    // The server does not answer OPEN; a target it cannot reach ends the
    // downlink at once.
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    const auto port = interop::free_port();
    auto dl = ms::net::after_ms(15000);
    auto s = ob->dial("127.0.0.1", port, dl);
    s->write_all(std::string("ping"), dl);
    char buf[16];
    EXPECT_EQ(s->read_some(buf, sizeof buf, dl), 0u);
    s->close();
}

TEST(MiuInterop, AbortSendsReset) {
    // Closing mid-download sends RESET; the server ends the stream cleanly.
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    testsupport::TestServer source([](ms::net::Stream& s) {
        const std::string chunk(65536, 'd');
        try {
            for (int i = 0; i < 4096; ++i) s.write_all(chunk, ms::net::after_ms(5000));
        } catch (...) {
        }
    });
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    auto dl = ms::net::after_ms(10000);
    auto s = ob->dial("127.0.0.1", source.port(), dl);
    s->write_all(std::string("GET"), dl);
    std::size_t total = 0;
    std::string buf(65536, '\0');
    while (total < 1024 * 1024) {
        const auto n = s->read_some(buf.data(), buf.size(), dl);
        ASSERT_GT(n, 0u);
        total += n;
    }
    s->close();
    EXPECT_TRUE(srv.wait_log("CLOSE tcp 127.0.0.1:" + std::to_string(source.port()))) << srv.log_text();
    // RESET, including a partially consumed DATA frame, must be drained
    // before opening another target over this exact same TLS connection.
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    const auto lanes = srv.access_lanes();
    ASSERT_EQ(lanes.size(), 2u) << srv.log_text();
    EXPECT_EQ(lanes[0], lanes[1]) << srv.log_text();
    EXPECT_EQ(srv.log_text().find("LANE"), std::string::npos) << srv.log_text();
}

TEST(MiuInterop, ReusesLaneAfterEnd) {
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk, "-padding", "stop=3;0=30-30;1=73-73;2=117-117"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    testsupport::TestServer banner([](ms::net::Stream& s) { s.write_all(std::string("first"), ms::net::after_ms(5000)); });
    auto s = ob->dial("127.0.0.1", banner.port(), ms::net::after_ms(5000));
    EXPECT_EQ(s->read_all(ms::net::after_ms(5000)), "first");
    s->close();  // Send uplink END and return the synchronized lane.
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    const auto lanes = srv.access_lanes();
    ASSERT_EQ(lanes.size(), 2u) << srv.log_text();
    EXPECT_EQ(lanes[0], lanes[1]) << srv.log_text();
}

TEST(MiuInterop, ReplacesClosedIdleLaneBeforeOpen) {
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk, "-lane-lifetime", "2s"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    ASSERT_TRUE(srv.wait_log("DISCONNECT")) << srv.log_text();
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    const auto lanes = srv.access_lanes();
    ASSERT_EQ(lanes.size(), 2u) << srv.log_text();
    EXPECT_NE(lanes[0], lanes[1]) << srv.log_text();
}

TEST(MiuInterop, TcpAndUotReuseSameLane) {
    REQUIRE_MIU();
    for (const bool udp_first : {false, true}) {
        MiuServer srv({"-psk", kPsk});
        ASSERT_TRUE(srv.ready()) << srv.log_text();
        auto ob = make(srv.client());
        ASSERT_TRUE(ob);
        auto tcp = interop::echo_server();
        interop::UdpEcho udp;
        if (udp_first) interop::check_udp_echo(*ob, udp.port());
        interop::check_tcp_echo(*ob, tcp->port(), 4096);
        if (!udp_first) interop::check_udp_echo(*ob, udp.port());
        const auto lanes = srv.access_lanes();
        ASSERT_EQ(lanes.size(), 2u) << srv.log_text();
        EXPECT_EQ(lanes[0], lanes[1]) << srv.log_text();
    }
}

TEST(MiuInterop, WarmsAfterSecondOpenAndClosesIdleLanes) {
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client("min-idle-session: 3"));
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 64);
    // A lone dial causes no speculative authentication traffic.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_EQ(srv.accepts(), 1u) << srv.log_text();
    auto s = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
    s->write_all("a", 1, ms::net::after_ms(5000));
    char c;
    s->read_exact(&c, 1, ms::net::after_ms(5000));
    EXPECT_EQ(c, 'a');
    ASSERT_TRUE(srv.wait_accepts(4)) << srv.log_text();
    EXPECT_EQ(srv.accepts(), 4u) << srv.log_text();
    ASSERT_EQ(srv.access_lanes().size(), 2u) << srv.log_text();

    // Third dial must use an already accepted spare lane while the first
    // is in use; the pool may then replenish the consumed spare.
    const auto accept_log = srv.log_text();
    interop::check_tcp_echo(*ob, echo->port(), 64);
    const auto opens = srv.access_lanes();
    ASSERT_EQ(opens.size(), 3u) << srv.log_text();
    EXPECT_NE(opens[0], opens[2]) << srv.log_text();
    EXPECT_NE(accept_log.find(" ACCEPT " + opens[2]), std::string::npos) << srv.log_text();
    ASSERT_TRUE(srv.wait_accepts(5)) << srv.log_text();
    s->close();
    ob.reset();
    const auto dl = ms::net::after_ms(3000);
    const auto disconnects = [&] {
        const auto log = srv.log_text();
        std::size_t count = 0;
        for (std::size_t pos = 0; (pos = log.find(" DISCONNECT ", pos)) != std::string::npos; ++pos) ++count;
        return count;
    };
    while (disconnects() < 5 && ms::net::Clock::now() < dl)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(disconnects(), 5u) << srv.log_text();
}

TEST(MiuInterop, ReapsIdleLaneWithoutNextDial) {
    REQUIRE_MIU();
    // Peer idle=11s clamps the client's newest-lane TTL to 6s. The
    // unmodified Go server keeps this ended TCP stream's lane open.
    MiuServer srv({"-psk", kPsk, "-idle", "11s"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 64);
    const auto lanes = srv.access_lanes();
    ASSERT_EQ(lanes.size(), 1u) << srv.log_text();
    const auto since = ms::net::Clock::now();
    EXPECT_TRUE(srv.wait_log("DISCONNECT " + lanes[0], 9000)) << srv.log_text();
    EXPECT_GE(ms::net::Clock::now() - since, std::chrono::seconds(5));
}

TEST(MiuInterop, WaitingReadAllowsWrite) {
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client());
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    auto s = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
    auto read = std::async(std::launch::async, [&] {
        char c;
        s->read_exact(&c, 1, ms::net::after_ms(5000));
        return c;
    });
    ASSERT_TRUE(srv.wait_log("ACCESS", 1000)) << srv.log_text();
    s->write_all("!", 1, ms::net::after_ms(2000));
    EXPECT_EQ(read.get(), '!');
    s->close();
}

TEST(MiuInterop, WrongPskFails) {
    REQUIRE_MIU();
    MiuServer srv({"-psk", kPsk});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    auto ob = make(srv.client("", "a-different-psk-0000"));
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    bool failed = false;
    try {
        auto dl = ms::net::after_ms(10000);
        auto s = ob->dial("127.0.0.1", echo->port(), dl);
        s->write_all(std::string("ping"), dl);
        char buf[16];
        failed = s->read_some(buf, sizeof buf, dl) == 0;
    } catch (const std::exception&) {
        failed = true;
    }
    EXPECT_TRUE(failed);
    EXPECT_TRUE(srv.wait_log("unknown token")) << srv.log_text();
}
