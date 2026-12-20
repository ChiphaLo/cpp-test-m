// XHTTP against mihomo's VLESS listener (transport/xhttp server): every mode
// over h2 (TLS and h2c) and HTTP/1.1, the request camouflage placements,
// obfuscated padding and download-settings.
#include <future>

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

#include "mihomo_harness.hpp"

extern char** environ;

using interop::run_case;

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-111111111111";
const std::string kTlsIn = ", certificate: {CERT}, private-key: {KEY}";
const std::string kTlsOut = ", tls: true, servername: example.com, skip-cert-verify: true";
const std::string kPlainIn = ", allow-insecure: true";
const std::string kIn = "{name: in, type: vless, listen: 127.0.0.1, port: {PORT}, "
                        "users: [{username: u, uuid: " + kUuid + "}]";
const std::string kOut = "{name: n, type: vless, server: 127.0.0.1, port: {PORT}, uuid: " + kUuid +
                         ", udp: true, network: xhttp";

std::string in(const std::string& tls, const std::string& cfg) { return kIn + tls + ", xhttp-config: {" + cfg + "}}"; }
std::string out(const std::string& extra, const std::string& cfg) {
    return kOut + extra + ", xhttp-opts: {" + cfg + "}}";
}

TEST(MihomoXhttp, H2cStreamOne) {
    run_case({"xhttp-h2c-stream-one", in(kPlainIn, "path: /x, mode: stream-one"), out("", "path: /x, mode: stream-one"),
              true});
}

TEST(MihomoXhttp, H2cPacketUp) {
    run_case({"xhttp-h2c-packet-up", in(kPlainIn, "path: /x"), out("", "path: /x, mode: packet-up"), true});
}

TEST(MihomoXhttp, AutoModeDefaults) {
    // auto without REALITY is packet-up; default padding and session ids.
    run_case({"xhttp-auto", in(kTlsIn, "path: /x"), out(kTlsOut, "path: /x"), true});
}

TEST(MihomoXhttp, Http11StreamUpOverTls) {
    run_case({"xhttp-h1-stream-up", in(kTlsIn, "path: /x, mode: stream-up"),
              out(kTlsOut + ", alpn: [http/1.1]", "path: /x, mode: stream-up"), false});
}

TEST(MihomoXhttp, Http11PacketUpPlain) {
    run_case({"xhttp-h1-packet-up", in(kPlainIn, "path: /x, mode: packet-up"),
              out(", alpn: [http/1.1]", "path: /x, mode: packet-up, sc-max-each-post-bytes: '16384'"), true});
}

TEST(MihomoXhttp, Http11StreamOnePlain) {
    run_case({"xhttp-h1-stream-one", in(kPlainIn, "path: /x"), out(", alpn: [http/1.1]", "path: /x, mode: stream-one"),
              false, 65536});
}

TEST(MihomoXhttp, QueryAndHeaderPlacements) {
    const std::string cfg =
        "path: /x, session-placement: query, seq-placement: header, uplink-data-placement: header, "
        "uplink-data-key: X-Data, uplink-http-method: PUT";
    run_case({"xhttp-query-header", in(kTlsIn, cfg + ", mode: packet-up"),
              out(kTlsOut, cfg + ", mode: packet-up, uplink-chunk-size: '1000-3000'"), true, 60000});
}

TEST(MihomoXhttp, CookiePlacementsOverHttp11) {
    const std::string cfg =
        "path: /x, session-placement: cookie, session-key: sid, seq-placement: cookie, seq-key: n, "
        "uplink-data-placement: cookie, uplink-data-key: d";
    run_case({"xhttp-cookie", in(kPlainIn, cfg), out(", alpn: [http/1.1]", cfg + ", mode: packet-up"), true, 60000});
}

TEST(MihomoXhttp, StreamUpSessionInHeader) {
    const std::string cfg = "path: /x, session-placement: header, session-key: X-Sid, mode: stream-up";
    run_case({"xhttp-stream-up-header", in(kTlsIn, cfg),
              out(kTlsOut, cfg + ", session-table: uuid, reuse-settings: {max-concurrency: '16-32'}"), true});
}

TEST(MihomoXhttp, ObfsPaddingInHeaderTokenish) {
    const std::string cfg =
        "path: /x, x-padding-obfs-mode: true, x-padding-placement: header, x-padding-header: X-Pad, "
        "x-padding-key: p, x-padding-method: tokenish, x-padding-bytes: '50-200'";
    run_case({"xhttp-obfs-header", in(kTlsIn, cfg), out(kTlsOut, cfg + ", mode: stream-up"), true});
}

TEST(MihomoXhttp, ObfsPaddingInQueryAndCookie) {
    const std::string query =
        "path: /x, x-padding-obfs-mode: true, x-padding-placement: query, x-padding-key: pad";
    run_case({"xhttp-obfs-query", in(kTlsIn, query), out(kTlsOut, query + ", mode: packet-up"), true});
    const std::string cookie =
        "path: /x, x-padding-obfs-mode: true, x-padding-placement: cookie, x-padding-key: pad";
    run_case({"xhttp-obfs-cookie", in(kPlainIn, cookie), out(", alpn: [http/1.1]", cookie + ", mode: stream-up"), false});
}

TEST(MihomoXhttp, DownloadSettingsOverHttp11) {
    // Upload over h2, download over HTTP/1.1 on its own TLS connection.
    const std::string ds = ", download-settings: {alpn: [http/1.1], server: 127.0.0.1, port: {PORT}}";
    run_case({"xhttp-download-stream-up", in(kTlsIn, "path: /x"),
              out(kTlsOut, "path: /x, mode: stream-up" + ds), true});
    run_case({"xhttp-download-packet-up", in(kTlsIn, "path: /x"),
              out(kTlsOut, "path: /x, mode: packet-up" + ds), true});
}

TEST(MihomoXhttp, DownloadSettingsHeaders) {
    // download-settings headers replace the upload's for the GET only.
    run_case({"xhttp-download-headers", in(kTlsIn, "path: /x"),
              out(kTlsOut, "path: /x, headers: {User-Agent: safari}, "
                           "download-settings: {path: /x, headers: {User-Agent: firefox}}"),
              true});
}

// Transparent loopback tap: count actual TCP carriers at the XHTTP endpoint,
// not VLESS sessions or requests. It can observe each direction separately
// when download-settings points to a different port on the same server.
class TcpTap {
public:
    explicit TcpTap(std::uint16_t target, bool trace_h2c = false)
        : listener_([this, target, trace_h2c](ms::net::Stream& client) {
        ++accepts;
        ++active;
        try {
            const auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) throw std::runtime_error("XHTTP test tap socket");
            testsupport::FdStream remote(fd);
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(target);
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof to) != 0)
                throw std::runtime_error("XHTTP test tap connect");
            std::atomic<bool> done{false};
            auto forward = [&](ms::net::Stream& src, ms::net::Stream& dst, bool trace) {
                char data[16384];
                std::string h2;
                std::size_t preface = 24;
                try {
                    while (!done) {
                        std::size_t n = 0;
                        try {
                            n = src.read_some(data, sizeof data, ms::net::after_ms(50));
                        } catch (const ms::net::NetError& e) {
                            if (e.timeout()) continue;
                            throw;
                        }
                        if (!n) break;
                        if (trace) {
                            const auto skip = std::min(preface, n);
                            preface -= skip;
                            h2.append(data + skip, n - skip);
                            while (h2.size() >= 9) {
                                const auto len = (static_cast<unsigned char>(h2[0]) << 16) |
                                                 (static_cast<unsigned char>(h2[1]) << 8) |
                                                  static_cast<unsigned char>(h2[2]);
                                if (h2.size() < static_cast<std::size_t>(9 + len)) break;
                                if (h2[3] == 6 && !(h2[4] & 1)) ++pings;  // non-ACK PING
                                if (h2[3] == 1) ++headers;
                                h2.erase(0, 9 + len);
                            }
                        }
                        dst.write_all(data, n, ms::net::after_ms(1000));
                    }
                } catch (...) {
                }
                done = true;
            };
            std::thread up([&] { forward(client, remote, trace_h2c); });
            forward(remote, client, false);
            up.join();
        } catch (...) {
        }
        --active;
    }) {}

    std::uint16_t port() const { return listener_.port(); }
    bool wait_closed() const {
        for (int i = 0; active > 0 && i < 100; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return active == 0;
    }

    std::atomic<unsigned> accepts{0}, active{0}, pings{0}, headers{0};

private:
    testsupport::TestServer listener_;
};

ms::proxy::OutboundPtr xhttp_out(const std::string& tls, const std::string& cfg, std::uint16_t port) {
    std::string err;
    auto relay = ms::proxy::make_outbound(
        YAML::Load(interop::replace_all(out(tls, cfg), "{PORT}", std::to_string(port))), err);
    EXPECT_TRUE(relay) << err;
    return relay;
}

void echo_on(ms::net::Stream& s, std::string_view msg) {
    auto dl = ms::net::after_ms(5000);
    s.write_all(msg.data(), msg.size(), dl);
    std::string got(msg.size(), '\0');
    s.read_exact(got.data(), got.size(), dl);
    EXPECT_EQ(got, msg);
}

TEST(MihomoXhttp, XmuxH2ReuseLimitAndClose) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer server({interop::replace_all(in(kPlainIn, "path: /x"), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    TcpTap tcp(port);
    auto ob = xhttp_out("", "path: /x, mode: stream-one, reuse-settings: {c-max-reuse-times: 1}", tcp.port());
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    auto first = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
    echo_on(*first, "first");
    first->close();
    EXPECT_EQ(tcp.accepts.load(), 1u);
    ASSERT_EQ(tcp.active.load(), 1u);
    auto second = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
    echo_on(*second, "second");
    second->close();
    EXPECT_EQ(tcp.accepts.load(), 1u);
    EXPECT_TRUE(tcp.wait_closed()) << "exhausted carrier was not retired";

    interop::check_tcp_echo(*ob, echo->port(), 64);
    EXPECT_EQ(tcp.accepts.load(), 2u);
    ob.reset();
    EXPECT_TRUE(tcp.wait_closed()) << "outbound did not close its idle carrier";
}

TEST(MihomoXhttp, XmuxH2MultiplexesBeforeConcurrencyLimit) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer server({interop::replace_all(in(kTlsIn, "path: /x"), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    TcpTap tcp(port);
    auto ob = xhttp_out(kTlsOut, "path: /x, mode: stream-one, reuse-settings: {max-connections: 1, max-concurrency: 2}",
                        tcp.port());
    ASSERT_TRUE(ob);
    auto target = interop::echo_server();
    auto first = ob->dial("127.0.0.1", target->port(), ms::net::after_ms(5000));
    auto pending = std::async(std::launch::async, [&] {
        char c = 0;
        first->read_exact(&c, 1, ms::net::after_ms(5000));
        return c;
    });
    auto second = ob->dial("127.0.0.1", target->port(), ms::net::after_ms(5000));
    echo_on(*second, "second");
    EXPECT_EQ(tcp.accepts.load(), 1u);
    auto third = ob->dial("127.0.0.1", target->port(), ms::net::after_ms(5000));
    echo_on(*third, "third");
    EXPECT_EQ(tcp.accepts.load(), 2u);
    first->write_all("!", 1, ms::net::after_ms(2000));
    EXPECT_EQ(pending.get(), '!');
    first->close();
    second->close();
    third->close();
    ob.reset();
    ASSERT_TRUE(tcp.wait_closed());

    // max-connections grows a target pool even if its first transport has
    // spare capacity. It then reuses entries instead of opening a third.
    ob = xhttp_out(kTlsOut, "path: /x, mode: stream-one, reuse-settings: {max-connections: 2}", tcp.port());
    ASSERT_TRUE(ob);
    for (int i = 0; i < 3; ++i) interop::check_tcp_echo(*ob, target->port(), 64);
    EXPECT_EQ(tcp.accepts.load(), 4u);
}

TEST(MihomoXhttp, XmuxSplitH1UploadAndH2DownloadBudgets) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer server({interop::replace_all(in(kPlainIn, "path: /x"), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    TcpTap up(port), down(port);
    auto ob = xhttp_out(", alpn: [http/1.1]", "path: /x, mode: packet-up, sc-max-each-post-bytes: '64', "
                        "reuse-settings: {h-max-request-times: 2}, download-settings: {alpn: [h2], port: " +
                        std::to_string(down.port()) + ", reuse-settings: {h-max-request-times: 1}}", up.port());
    ASSERT_TRUE(ob);
    auto target = interop::echo_server();
    for (unsigned i = 1; i <= 3; ++i) {
        interop::check_tcp_echo(*ob, target->port(), 192);
        EXPECT_EQ(up.accepts.load(), i <= 2 ? 1u : 2u);
        EXPECT_EQ(down.accepts.load(), i);
        EXPECT_TRUE(down.wait_closed());
    }
    ob.reset();
    EXPECT_TRUE(up.wait_closed());
}

TEST(MihomoXhttp, XmuxRotatesAfterReusableLifetime) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer server({interop::replace_all(in(kPlainIn, "path: /x"), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    TcpTap tcp(port);
    auto ob = xhttp_out("", "path: /x, mode: stream-one, reuse-settings: {h-max-reusable-secs: 1}", tcp.port());
    ASSERT_TRUE(ob);
    auto echo = interop::echo_server();
    interop::check_tcp_echo(*ob, echo->port(), 64);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    interop::check_tcp_echo(*ob, echo->port(), 64);
    EXPECT_EQ(tcp.accepts.load(), 2u);
    ob.reset();
    EXPECT_TRUE(tcp.wait_closed());
}

TEST(MihomoXhttp, H2KeepaliveSendsPingFramesWithoutRequests) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer server({interop::replace_all(in(kPlainIn, "path: /x"), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(server.ready()) << server.log_text();
    auto echo = interop::echo_server();
    for (const int seconds : {1, -1}) {
        TcpTap tcp(port, true);
        auto ob = xhttp_out("", "path: /x, mode: stream-one, reuse-settings: {h-keep-alive-period: " +
                                    std::to_string(seconds) + "}", tcp.port());
        ASSERT_TRUE(ob);
        interop::check_tcp_echo(*ob, echo->port(), 64);
        ASSERT_EQ(tcp.headers.load(), 1u);
        if (seconds > 0) {
            const auto deadline = ms::net::after_ms(5000);
            while (tcp.pings < 2 && ms::net::Clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            EXPECT_GE(tcp.pings.load(), 2u) << server.log_text();
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(2300));
            EXPECT_EQ(tcp.pings.load(), 0u);
        }
        EXPECT_EQ(tcp.headers.load(), 1u);  // PING is not an HTTP request.
        interop::check_tcp_echo(*ob, echo->port(), 64);
        EXPECT_EQ(tcp.accepts.load(), 1u);
        ob.reset();
        EXPECT_TRUE(tcp.wait_closed());
    }
}

#ifdef MIAOSPEED_HAVE_QUIC
// HTTP/3: tests/interop/xhttph3server (scripts/build_xhttph3server.sh) serves
// mihomo's XHTTP handler over HTTP/3 and relays to a plain VLESS listener.
const char* h3_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_XHTTPH3");
    return (b && *b) ? b : nullptr;
}

class H3Server {
public:
    H3Server(const std::string& forward, const std::string& config, bool trace_pings = false) {
        auto path = (std::filesystem::temp_directory_path() / "ms-xh3-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        const std::string out = (dir_ / "out.txt").string(), err = (dir_ / "err.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        std::vector<std::string> args{h3_binary(), "-forward", forward, "-config", config};
        if (trace_pings) args.push_back("-trace-pings");
        std::vector<char*> argv;
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        if (posix_spawn(&pid_, h3_binary(), &fa, nullptr, argv.data(), environ) != 0) pid_ = 0;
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
    ~H3Server() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
        if (!dir_.empty() && !std::getenv("MIAOSPEED_TEST_KEEP")) std::filesystem::remove_all(dir_);
    }
    bool ready() const { return !port_.empty(); }
    const std::string& port() const { return port_; }
    std::string log_text() const {
        std::ifstream in(dir_ / "err.txt");
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

    unsigned count(std::string_view event) const {
        const auto log = log_text();
        unsigned n = 0;
        for (std::size_t p = 0; (p = log.find(event, p)) != std::string::npos; ++p) ++n;
        return n;
    }

private:
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    std::string port_;
};

// `server_cfg` is xhttp.Config as JSON; `client_cfg` the xhttp-opts body.
void run_h3(const std::string& server_cfg, const std::string& client_cfg, bool udp, bool reuse = false,
            std::optional<bool> keepalive = std::nullopt) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    if (!h3_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_XHTTPH3 not set";
    std::string vless_port;
    std::unique_ptr<interop::MihomoServer> vless;
    for (int attempt = 0; attempt < 3; ++attempt) {
        vless_port = std::to_string(interop::free_port());
        vless = std::make_unique<interop::MihomoServer>(
            std::vector<std::string>{interop::replace_all(kIn + kPlainIn + "}", "{PORT}", vless_port)});
        if (vless->ready()) break;
    }
    ASSERT_TRUE(vless->ready()) << vless->log_text();
    H3Server h3("127.0.0.1:" + vless_port, server_cfg, keepalive.has_value());
    ASSERT_TRUE(h3.ready()) << h3.log_text();
    std::string err;
    const auto proxy = interop::replace_all(kOut + kTlsOut + ", alpn: [h3], xhttp-opts: {" + client_cfg + "}}",
                                            "{PORT}", h3.port());
    auto ob = ms::proxy::make_outbound(YAML::Load(proxy), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        if (keepalive) {
            interop::check_tcp_echo(*ob, echo->port(), 64);
            // Exclude handshake-time probe packets from the idle count.
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            const auto initial = h3.count(" QUIC PING");
            if (*keepalive) {
                const auto deadline = ms::net::after_ms(5000);
                while (h3.count(" QUIC PING") < initial + 2 && ms::net::Clock::now() < deadline)
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                EXPECT_GE(h3.count(" QUIC PING"), initial + 2) << h3.log_text();
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(2300));
                EXPECT_EQ(h3.count(" QUIC PING"), initial) << h3.log_text();
            }
            interop::check_tcp_echo(*ob, echo->port(), 64);
            EXPECT_EQ(h3.count(" QUIC ACCEPT"), 1u) << h3.log_text();
        } else if (reuse) {
            auto wait_closed = [&](unsigned expected) {
                for (int i = 0; h3.count(" QUIC CLOSE") < expected && i < 100; ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                return h3.count(" QUIC CLOSE") == expected;
            };
            auto first = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
            echo_on(*first, "first");
            EXPECT_EQ(h3.count(" QUIC ACCEPT"), 1u) << h3.log_text();
            auto second = ob->dial("127.0.0.1", echo->port(), ms::net::after_ms(5000));
            echo_on(*second, "second");
            EXPECT_EQ(h3.count(" QUIC ACCEPT"), 1u) << h3.log_text();
            interop::check_tcp_echo(*ob, echo->port(), 4096);
            EXPECT_EQ(h3.count(" QUIC ACCEPT"), 2u) << h3.log_text();
            echo_on(*first, "not retired while still leased");
            first->close();
            second->close();
            EXPECT_TRUE(wait_closed(1)) << h3.log_text();
            ob.reset();
            EXPECT_TRUE(wait_closed(2)) << h3.log_text();
        } else {
            interop::check_tcp_echo(*ob, echo->port(), 300000);
        }
        if (udp && ob) {
            interop::UdpEcho uecho;
            interop::check_udp_echo(*ob, uecho.port());
        }
    } catch (const std::exception& e) {
        ADD_FAILURE() << "exception: " << e.what();
    }
    if (::testing::Test::HasFailure())
        std::printf("--- h3 server log ---\n%s\n--- mihomo log ---\n%s\n", h3.log_text().c_str(),
                    vless->log_text().c_str());
}

TEST(MihomoXhttpH3, StreamOne) { run_h3(R"({"Path":"/x"})", "path: /x, mode: stream-one", true); }

TEST(MihomoXhttpH3, StreamUp) { run_h3(R"({"Path":"/x"})", "path: /x, mode: stream-up", true); }

TEST(MihomoXhttpH3, PacketUp) { run_h3(R"({"Path":"/x"})", "path: /x, mode: packet-up", true); }

TEST(MihomoXhttpH3, XmuxReusesActualQuicConnection) {
    run_h3(R"({"Path":"/x"})", "path: /x, mode: packet-up, reuse-settings: {c-max-reuse-times: 1}", false, true);
}

TEST(MihomoXhttpH3, X365SharesCarrierAcrossDials) {
    if (!h3_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_XHTTPH3 not set";
    using namespace std::string_literals;
    std::string uuid;
    ASSERT_TRUE(ms::proxy::crypto::unhex("2b0c2e3a8c4e4c1d9d3e111111111111", uuid));
    const std::string expected = "X365\x01\x01"s + uuid + "\x01\xbb\x01\x7f\x00\x00\x01"s;
    testsupport::TestServer backend([&](ms::net::Stream& stream) {
        const auto dl = ms::net::after_ms(5000);
        std::string header(expected.size(), '\0');
        stream.read_exact(header.data(), header.size(), dl);
        EXPECT_EQ(header, expected);
        stream.write_all("X365\x00"s, dl);
        char buf[256];
        while (const auto n = stream.read_some(buf, sizeof buf, dl)) stream.write_all(buf, n, dl);
    });
    H3Server h3("127.0.0.1:" + std::to_string(backend.port()), R"({"Path":"/x","Mode":"stream-one"})");
    ASSERT_TRUE(h3.ready()) << h3.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(
        "{name: x, type: x365, server: 127.0.0.1, port: " + h3.port() + ", uuid: " + kUuid + kTlsOut +
        ", alpn: [h3], xhttp-opts: {path: /x, reuse-settings: {max-connections: 1}}}"), err);
    ASSERT_TRUE(ob) << err;
    auto first = ob->dial("127.0.0.1", 443, ms::net::after_ms(5000));
    auto second = ob->dial("127.0.0.1", 443, ms::net::after_ms(5000));
    echo_on(*first, "first");
    echo_on(*second, "second");
    first->close();
    echo_on(*second, "second survives");
    EXPECT_EQ(h3.count(" QUIC ACCEPT"), 1u) << h3.log_text();
}

TEST(MihomoXhttpH3, KeepaliveEmitsQuicPingFrames) {
    run_h3(R"({"Path":"/x"})", "path: /x, mode: stream-one, reuse-settings: {h-keep-alive-period: 1}",
           false, false, true);
}

TEST(MihomoXhttpH3, NegativeKeepaliveDisablesQuicPingFrames) {
    run_h3(R"({"Path":"/x"})", "path: /x, mode: stream-one, reuse-settings: {h-keep-alive-period: -1}",
           false, false, false);
}

TEST(MihomoXhttpH3, PlacementsAndObfsPadding) {
    run_h3(R"({"Path":"/x","SessionPlacement":"header","SeqPlacement":"query","UplinkDataPlacement":"header",)"
           R"("UplinkDataKey":"X-D","XPaddingObfsMode":true,"XPaddingPlacement":"header",)"
           R"("XPaddingHeader":"X-Pad","XPaddingMethod":"tokenish"})",
           "path: /x, mode: packet-up, session-placement: header, seq-placement: query, "
           "uplink-data-placement: header, uplink-data-key: X-D, x-padding-obfs-mode: true, "
           "x-padding-placement: header, x-padding-header: X-Pad, x-padding-method: tokenish",
           false);
}
#endif

}  // namespace
