// XHTTP against mihomo's VLESS listener (transport/xhttp server): every mode
// over h2 (TLS and h2c) and HTTP/1.1, the request camouflage placements,
// obfuscated padding and download-settings.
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

#ifdef MIAOSPEED_HAVE_QUIC
// HTTP/3: tests/interop/xhttph3server (scripts/build_xhttph3server.sh) serves
// mihomo's XHTTP handler over HTTP/3 and relays to a plain VLESS listener.
const char* h3_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_XHTTPH3");
    return (b && *b) ? b : nullptr;
}

class H3Server {
public:
    H3Server(const std::string& forward, const std::string& config) {
        auto path = (std::filesystem::temp_directory_path() / "ms-xh3-XXXXXX").string();
        if (!::mkdtemp(path.data())) return;
        dir_ = path;
        const std::string out = (dir_ / "out.txt").string(), err = (dir_ / "err.txt").string();
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 1, out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        posix_spawn_file_actions_addopen(&fa, 2, err.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        std::vector<std::string> args{h3_binary(), "-forward", forward, "-config", config};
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

private:
    std::filesystem::path dir_;
    pid_t pid_ = 0;
    std::string port_;
};

// `server_cfg` is xhttp.Config as JSON; `client_cfg` the xhttp-opts body.
void run_h3(const std::string& server_cfg, const std::string& client_cfg, bool udp) {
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
    H3Server h3("127.0.0.1:" + vless_port, server_cfg);
    ASSERT_TRUE(h3.ready()) << h3.log_text();
    std::string err;
    const auto proxy = interop::replace_all(kOut + kTlsOut + ", alpn: [h3], xhttp-opts: {" + client_cfg + "}}",
                                            "{PORT}", h3.port());
    auto ob = ms::proxy::make_outbound(YAML::Load(proxy), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, echo->port(), 300000);
        if (udp) {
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
