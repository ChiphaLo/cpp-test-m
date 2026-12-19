// Masque against tests/interop/masqueserver (scripts/build_masqueserver.sh;
// MIAOSPEED_TEST_MASQUE=/path/to/masqueserver), a MASQUE endpoint on the
// connect-ip-go and quic-go versions that mihomo's own client uses. mihomo
// has no MASQUE listener. Inside each IP tunnel the server's stack answers
// TCP and UDP echo on port 7 of 10.88.0.1 and fd88::1; the h3-l4proxy mode
// connects to host addresses instead.
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include <map>

#include <gtest/gtest.h>

#include "mihomo_harness.hpp"

extern char** environ;

#ifdef MIAOSPEED_HAVE_QUIC
namespace {

const char* masque_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_MASQUE");
    return (b && *b) ? b : nullptr;
}

class MasqueServer {
public:
    MasqueServer() {
        auto path = (std::filesystem::temp_directory_path() / "ms-masque-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        const std::string out = (dir_ / "out.txt").string(), err = (dir_ / "err.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        const char* bin = masque_binary();
        char* argv[] = {const_cast<char*>(bin), nullptr};
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv, environ) != 0) pid_ = 0;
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
    ~MasqueServer() {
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
    std::string client(const std::string& extra = "") const {
        return "{name: m, type: masque, server: 127.0.0.1, port: " + get("LISTEN") +
               ", ip: 172.16.0.2, ipv6: 'fd01::2', private-key: '" + get("CLIENTPRIV") + "', public-key: '" +
               get("SERVERPUB") + "', udp: true" + (extra.empty() ? "" : ", " + extra) + "}";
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

void tcp_echo(ms::proxy::Outbound& ob, const std::string& host, std::uint16_t port, std::size_t size) {
    const auto dl = ms::net::after_ms(20000);
    auto s = ob.dial(host, port, dl);
    std::string data(size, '\0');
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<char>((i * 131 + 7) & 0xff);
    std::string back;
    std::size_t sent = 0;
    std::string buf(65536, '\0');
    while (back.size() < size) {
        if (sent < size) {
            const auto k = std::min<std::size_t>(size - sent, 16384);
            s->write_all(data.data() + sent, k, dl);
            sent += k;
            if (sent < size && back.size() + 65536 > sent) continue;
        }
        const auto n = s->read_some(buf.data(), buf.size(), dl);
        ASSERT_GT(n, 0u) << "closed after " << back.size() << " bytes";
        back.append(buf, 0, n);
    }
    EXPECT_TRUE(back == data) << "echoed data differs";
    s->close();
}

void udp_echo(ms::proxy::Outbound& ob, const std::string& host) {
    const auto dl = ms::net::after_ms(15000);
    auto pc = ob.listen_packet(dl);
    for (int round = 0; round < 3; ++round) {
        const std::string msg = "masque-udp-" + std::to_string(round) + std::string(300 * round, 'x');
        bool ok = false;
        for (int attempt = 0; attempt < 5 && !ok; ++attempt) {
            pc->send_to(msg.data(), msg.size(), {host, 7}, dl);
            char buf[4096];
            ms::net::Endpoint from;
            try {
                const auto n = pc->recv_from(buf, sizeof buf, from, ms::net::after_ms(1500));
                ok = std::string(buf, n) == msg && from.port == 7;
            } catch (const ms::net::NetError&) {
            }
        }
        EXPECT_TRUE(ok) << "no UDP echo from " << host << " in round " << round;
    }
    pc->close();
}

#define NEED_SERVER()                                                                     \
    if (!masque_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MASQUE not set";               \
    MasqueServer srv;                                                                     \
    ASSERT_TRUE(srv.ready()) << srv.log_text()

void run_ip(MasqueServer& srv, const std::string& extra) {
    auto ob = make(srv.client(extra));
    ASSERT_TRUE(ob);
    try {
        // Packet loss in the tunnel would leave TCP waiting seconds for
        // retransmission timeouts; a clean megabyte takes well under 100 ms.
        const auto start = std::chrono::steady_clock::now();
        tcp_echo(*ob, "10.88.0.1", 7, 1000000);
        EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(2));
        tcp_echo(*ob, "fd88::1", 7, 200000);
        udp_echo(*ob, "10.88.0.1");
        udp_echo(*ob, "fd88::1");
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
}

}  // namespace

TEST(MasqueInterop, Http3ConnectIp) {
    NEED_SERVER();
    run_ip(srv, "");
}

TEST(MasqueInterop, Http2ConnectIp) {
    NEED_SERVER();
    run_ip(srv, "network: h2");
}

TEST(MasqueInterop, Http3L4Proxy) {
    NEED_SERVER();
    auto ob = make(srv.client("network: h3-l4proxy"));
    ASSERT_TRUE(ob);
    EXPECT_FALSE(ob->supports_udp());
    auto e = interop::echo_server();
    try {
        tcp_echo(*ob, "127.0.0.1", e->port(), 500000);
    } catch (const std::exception& ex) {
        ADD_FAILURE() << ex.what() << "\n" << srv.log_text();
    }
}

TEST(MasqueInterop, Http3L4ProxyReusesQuicAcrossStreams) {
    NEED_SERVER();
    auto ob = make(srv.client("network: h3-l4proxy"));
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    const auto dl = ms::net::after_ms(8000);
    auto first = ob->dial("127.0.0.1", echo->port(), dl);
    auto second = ob->dial("127.0.0.1", echo->port(), dl);
    auto roundtrip = [&](ms::net::Stream& stream, const std::string& msg) {
        stream.write_all(msg, dl);
        std::string back(msg.size(), '\0');
        stream.read_exact(back.data(), back.size(), dl);
        EXPECT_EQ(back, msg);
    };
    roundtrip(*first, "first");
    roundtrip(*second, "second");
    try {
        ob->dial("127.0.0.1", 0, dl);
        ADD_FAILURE() << "CONNECT to port zero unexpectedly succeeded";
    } catch (const ms::net::NetError& e) {
        EXPECT_NE(std::string(e.what()).find("502"), std::string::npos) << e.what();
    }
    first->close();
    roundtrip(*second, "surviving stream");
    tcp_echo(*ob, "127.0.0.1", echo->port(), 1024);
    const auto log = srv.log_text();
    const std::string accept = "QUIC ACCEPT ";
    const auto at = log.find(accept);
    ASSERT_NE(at, std::string::npos) << log;
    EXPECT_EQ(log.find(accept, at + accept.size()), std::string::npos) << log;
}

TEST(MasqueInterop, WrongServerKeyIsRejected) {
    NEED_SERVER();
    // A different server key than the one the server has.
    const std::string other =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5ymUD3Rw9Cjp4m3CldFE3NHFLOrqiO/cerYc+8hPRnr8pVBaru0YdElTMFknf1bjwiWy3EKBgfsSPAmIo1Rzlg==";
    for (const std::string net : {"h3", "h2"}) {
        std::string err;
        auto ob = ms::proxy::make_outbound(
            YAML::Load("{name: m, type: masque, server: 127.0.0.1, port: " + srv.get("LISTEN") +
                       ", ip: 172.16.0.2, private-key: '" + srv.get("CLIENTPRIV") + "', public-key: '" + other +
                       "', network: " + net + "}"),
            err);
        ASSERT_TRUE(ob) << err;
        try {
            ob->dial("10.88.0.1", 7, ms::net::after_ms(5000));
            ADD_FAILURE() << net << ": dial succeeded with the wrong pinned key";
        } catch (const std::exception& e) {
            EXPECT_NE(std::string(e.what()).find("different public key"), std::string::npos) << net << ": " << e.what();
        }
    }
}

TEST(MasqueInterop, SkipCertVerifyIgnoresPin) {
    NEED_SERVER();
    const std::string other =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5ymUD3Rw9Cjp4m3CldFE3NHFLOrqiO/cerYc+8hPRnr8pVBaru0YdElTMFknf1bjwiWy3EKBgfsSPAmIo1Rzlg==";
    std::string yaml = srv.client("skip-cert-verify: true");
    yaml = interop::replace_all(yaml, srv.get("SERVERPUB"), other);
    auto ob = make(yaml);
    ASSERT_TRUE(ob);
    try {
        tcp_echo(*ob, "10.88.0.1", 7, 10000);
    } catch (const std::exception& e) {
        ADD_FAILURE() << e.what() << "\n" << srv.log_text();
    }
}

TEST(MasqueInterop, UnknownClientKeyIsRefused) {
    NEED_SERVER();
    // A client key the server does not know (generated for this test).
    const std::string other_priv =
        "MHcCAQEEIEVRh7GZ8jhPb/MKKaCGZag4KxVkb0XyTzCYqwkWuyqGoAoGCCqGSM49AwEHoUQDQgAE8jQ/iTjZ94wH3yXsTneswb9emTaTJboLDuWHYqYoFSFS4T+8QcsZvvlrO9+dq/wObqV1nU0COdUER/fV/cdogg==";
    auto ob = make(interop::replace_all(srv.client(), srv.get("CLIENTPRIV"), other_priv));
    ASSERT_TRUE(ob);
    EXPECT_ANY_THROW(ob->dial("10.88.0.1", 7, ms::net::after_ms(5000)));
}
#endif  // MIAOSPEED_HAVE_QUIC

TEST(Masque, ConfigErrorsMatchMihomo) {
    std::string err;
    const std::string base = "{name: m, type: masque, server: 1.2.3.4, port: 443, ";
    const std::string keys =
        "private-key: 'MHcCAQEEIEVRh7GZ8jhPb/MKKaCGZag4KxVkb0XyTzCYqwkWuyqGoAoGCCqGSM49AwEHoUQDQgAE8jQ/iTjZ94wH3yXsTneswb9emTaTJboLDuWHYqYoFSFS4T+8QcsZvvlrO9+dq/wObqV1nU0COdUER/fV/cdogg==', "
        "public-key: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5ymUD3Rw9Cjp4m3CldFE3NHFLOrqiO/cerYc+8hPRnr8pVBaru0YdElTMFknf1bjwiWy3EKBgfsSPAmIo1Rzlg=='";
#ifdef MIAOSPEED_HAVE_QUIC
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + keys + "}"), err));
    EXPECT_EQ(err, "missing local address");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + keys + ", ip: 1.2.3.4, handshake-timeout: -1}"), err));
    EXPECT_EQ(err, "masque handshake timeout must be non-negative");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + keys + ", ip: 1.2.3.4, ip-stack: {mode: lwip}}"), err));
    EXPECT_EQ(err, "invalid IP stack mode \"lwip\"; expected auto, gvisor, or mips");
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + "ip: 1.2.3.4, private-key: '!!', public-key: x}"), err));
    EXPECT_EQ(err.rfind("failed to decode private key", 0), 0u) << err;
    EXPECT_TRUE(ms::proxy::make_outbound(YAML::Load(base + keys + ", network: h3-l4proxy}"), err)) << err;
#else
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load(base + keys + "}"), err));
#endif
}
