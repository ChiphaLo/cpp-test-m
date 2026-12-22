// miaospeed command line (main.go, cli*.go).
#include <pthread.h>
#include <cstdlib>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#if defined(__SANITIZE_ADDRESS__)
#define MS_WITH_LSAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MS_WITH_LSAN 1
#endif
#endif
#ifdef MS_WITH_LSAN
#include <sanitizer/lsan_interface.h>
#endif
#include <signal.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>

#include "core/challenge.hpp"
#include "core/config.hpp"
#include "core/flags.hpp"
#include "core/json.hpp"
#include "core/log.hpp"
#include "core/tar.hpp"
#include "core/uuid.hpp"
#include "macros/macro.hpp"
#include "net/http.hpp"
#include "net/stream.hpp"
#include "service/reverse.hpp"
#include "service/server.hpp"
#include "service/session.hpp"
#include "service/tls_server.hpp"
#include "vendors/vendor.hpp"

using namespace ms;

namespace {

// utils/constants.go LOGO
const char* kLogo =
    " __  __ _            ____                      _ \n|  \\/  (_) __ _  ___/ ___| _ __   ___  ___  __| |\n| |\\/| | "
    "|/ _` |/ _ \\___ \\| '_ \\ / _ \\/ _ \\/ _` |\n| |  | | | (_| | (_) |__) | |_) |  __/  __/ (_| |\n|_|  |_|_|\\__,_|\\___/"
    "____/| .__/ \\___|\\___|\\__,_|\n                          |_|                    ";

#ifndef MIAOSPEED_COMMIT
#define MIAOSPEED_COMMIT ""
#endif
#ifndef MIAOSPEED_COMPILATION_TIME
#define MIAOSPEED_COMPILATION_TIME __DATE__ " " __TIME__
#endif

std::string g_cmd = "miaospeed";

std::string read_file(const std::string& path) {
    if (path.empty()) return {};
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Flags shared by every subcommand (parseFlag).
void common_flags(core::FlagSet& fs, bool& verbose) {
    fs.bool_var(verbose, "verbose", false, "whether to print out systems log");
    fs.string_var(core::gcfg().NetworkInterface, "interface", "", "specify outbound network interface name");
    fs.func_var("i", "alias of -interface", [](const std::string& v) { core::gcfg().NetworkInterface = v; });
}

void parse_or_exit(core::FlagSet& fs, const std::vector<std::string>& args) {
    switch (fs.parse(args)) {
        case core::FlagSet::Result::Ok:
            break;
        case core::FlagSet::Result::Help:
            std::fputs(fs.usage().c_str(), stderr);
            std::exit(0);
        case core::FlagSet::Result::Error:
            std::fprintf(stderr, "%s\n%s", fs.error().c_str(), fs.usage().c_str());
            std::exit(2);
    }
}

void apply_common(bool verbose) {
    if (verbose) log::set_level(log::Level::Log);
    auto& cfg = core::gcfg();
    std::string err;
    if (!net::validate_network_interface(cfg.NetworkInterface, err)) {
        log::error("MiaoSpeed CLI | {}", err);
        std::exit(1);
    }
    net::default_dial_options().interface_name = cfg.NetworkInterface;
    if (!cfg.NetworkInterface.empty())
        log::warn("MiaoSpeed CLI | Outbound interface set to: {}", cfg.NetworkInterface);
}

sigset_t stop_signals() {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGQUIT);
    return set;
}

std::vector<std::string> split_raw(const std::string& s) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (true) {
        auto pos = s.find(',', start);
        out.push_back(s.substr(start, pos == std::string::npos ? std::string::npos : pos - start));
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    return out;
}

// json.Marshal(utils.GCFG) for the demo link.
std::string config_json(const core::GlobalConfig& c) {
    json::Writer w(json::Dialect::StdlibJson);
    auto strs = [&](const std::vector<std::string>& v) {
        if (v.empty()) {
            w.null();
            return;
        }
        w.begin_array();
        for (const auto& s : v) w.string(s);
        w.end_array();
    };
    w.begin_object();
    w.key("Token").string(c.Token);
    w.key("Binder").string(c.Binder);
    w.key("PprofBinder").string(c.PprofBinder);
    w.key("NetworkInterface").string(c.NetworkInterface);
    w.key("WhiteList");
    strs(c.WhiteList);
    w.key("AllowIPs");
    strs(c.AllowIPs);
    w.key("SpeedLimit").uint64(c.SpeedLimit);
    w.key("TaskLimit").uint64(c.TaskLimit);
    w.key("PauseSecond").uint64(c.PauseSecond);
    w.key("ConnTaskTreading").uint64(c.ConnTaskTreading);
    w.key("MiaoKoSignedTLS").boolean(c.MiaoKoSignedTLS);
    w.key("NoSpeedFlag").boolean(c.NoSpeedFlag);
    w.key("EnableUploadSpeedFlag").boolean(c.EnableUploadSpeedFlag);
    w.key("EnableIPv6").boolean(c.EnableIPv6);
    w.key("MaxmindDB").string(c.MaxmindDB);
    w.key("Path").string(c.Path);
    w.key("ConnectURL").string(c.ConnectURLs.empty() ? "" : c.ConnectURLs.front());
    if (!c.ConnectURLs.empty()) {
        w.key("ConnectURLs");
        strs(c.ConnectURLs);
    }
    w.end_object();
    return w.take();
}

// ----------------------------------------------------------------- server --

int run_server(const std::vector<std::string>& args) {
    auto& cfg = core::gcfg();
    core::FlagSet fs(g_cmd + " server");
    bool verbose = false, demo = false;
    std::string path, allow_ip, white_list, pub_key, priv_key, client_ca;
    std::vector<std::string> connect;
    fs.string_var(cfg.Token, "token", "", "specify the token used to sign request");
    fs.string_var(cfg.Binder, "bind", "", "bind a socket, can be format like 0.0.0.0:8080 or /tmp/unix_socket");
    fs.string_var(cfg.PprofBinder, "pprof", "", "accepted for compatibility; profiling is not available in the C++ build");
    std::uint64_t max_connections = 32;
    fs.uint_var(max_connections, "maxconnections", 32, "maximum concurrent inbound WebSockets including handshakes (0: unlimited)");
    fs.uint_var(cfg.ConnTaskTreading, "connthread", 64, "parallel threads when processing normal connectivity tasks");
    fs.uint_var(cfg.TaskLimit, "tasklimit", 1000, "limit of tasks in queue, default with 1000");
    fs.uint_var(cfg.SpeedLimit, "speedlimit", 0, "speed ratelimit (in Bytes per Second), default with no limits");
    fs.uint_var(cfg.PauseSecond, "pausesecond", 0, "pause such period after each speed job (seconds)");
    fs.bool_var(cfg.MiaoKoSignedTLS, "mtls", false, "enable embedded certs for TLS verification.");
    fs.bool_var(cfg.NoSpeedFlag, "nospeed", false, "decline all download speedtest requests");
    fs.bool_var(cfg.UnpacedUpload, "unpaced-upload", false, "remove per-chunk pacing for upload measurements (requires -upload)");
    fs.bool_var(cfg.EnableUploadSpeedFlag, "upload", false, "enable all upload speedtest requests");
    fs.bool_var(cfg.EnableIPv6, "ipv6", false, "enable ipv6 support");
    fs.string_var(cfg.MaxmindDB, "mmdb", "",
                  "reroute all geoip query to local mmdbs. for example: test.mmdb,testcity.mmdb");
    fs.string_var(path, "path", "", "specific websocket path you want, default '/'");
    fs.string_var(allow_ip, "allowip", "0.0.0.0/0,::/0", "allow ip range, can be format like 192.168.1.0/24,10.12.13.2");
    fs.string_var(white_list, "whitelist", "", "bot id whitelist, can be format like 1111,2222,3333");
    fs.string_var(pub_key, "serverpublickey", "", "server certificate (PEM format), replaces the embedded ones");
    fs.string_var(priv_key, "serverprivatekey", "", "private key (PEM format) for -serverpublickey");
    fs.string_var(client_ca, "clientca", "",
                  "path to client CA certificate (PEM) - enables optional mTLS: verify client cert if presented, "
                  "allow without");
    fs.bool_var(demo, "demo", false, "run server in demo mode with default configs");
    fs.func_var("connect",
                "reverse connection: dial OUT to a websocket endpoint hosted by the client, e.g. "
                "wss://panel.example.com/reverse. Repeat the flag (or separate the urls with a comma) to serve "
                "several endpoints. Useful when this host has no public ip",
                [&](const std::string& v) { connect.push_back(v); });
    common_flags(fs, verbose);
    parse_or_exit(fs, args);
    apply_common(verbose);

    std::cout << kLogo << std::endl;

    std::vector<std::string> connect_raw;
    for (const auto& c : connect)
        for (auto& s : core::split_trim(c, ',')) connect_raw.push_back(s);
    auto eps = core::parse_connect_endpoints(connect_raw);
    for (const auto& p : eps.rejected) log::error("MiaoSpeed Server | Invalid -connect endpoint, {}", p);
    if (!eps.rejected.empty()) return 1;
    for (const auto& d : eps.duplicated) log::warn("MiaoSpeed Server | Duplicated -connect endpoint dropped, url={}", d);
    cfg.ConnectURLs = eps.valid;
    if (!eps.valid.empty()) {
        if (cfg.Token.empty()) {
            log::error("MiaoSpeed Server | -connect requires -token to authenticate with the client");
            return 1;
        }
        if (cfg.Binder.empty())
            log::warn("MiaoSpeed Server | -connect is set without -bind, running in reverse-only mode");
    }

    cfg.WhiteList.clear();
    if (!white_list.empty()) cfg.WhiteList = split_raw(white_list);
    if (!allow_ip.empty()) {
        if (allow_ip == "0.0.0.0/0,::/0")
            log::warn("MiaoSpeed Server | Allow ip range is set to 0.0.0.0/0,::/0, which means any ip can access "
                      "this server.");
        cfg.AllowIPs = split_raw(allow_ip);
    }
    cfg.Path = path.empty() ? "/" : core::normalize_ws_path(path);

    if (demo) {
        if (cfg.Binder.empty()) cfg.Binder = "127.0.0.1:8765";
        if (cfg.Token.empty()) cfg.Token = core::random_uuid();
        cfg.MiaoKoSignedTLS = true;
        cfg.EnableIPv6 = true;
        if (path.empty()) cfg.Path = "/" + core::random_uuid();
        std::cout << "===============================\tCopy it to your client\t================================\n";
        std::cout << "miaospeed://" << core::base64_std(config_json(cfg)) << "\n";
        std::cout << "===============================\tEnd of line\t================================" << std::endl;
    }

    if (cfg.ConnectURLs.empty() && cfg.Binder.empty()) {
        log::error("MiaoSpeed Server | both -bind and -connect are empty, nothing to serve");
        return 1;
    }
    if (cfg.Path == "/")
        log::warn("MiaoSpeed Server | Using an unsafe websocket path: {}", cfg.Path);
    else
        log::warn("MiaoSpeed Server | Using a custom websocket path: {}", cfg.Path);

    service::TlsServerConfig tls_cfg;
    if (!pub_key.empty() || !priv_key.empty()) {
        if (pub_key.empty() || priv_key.empty()) {
            log::error("MiaoSpeed Server | -serverpublickey and -serverprivatekey must be given together");
            return 1;
        }
        tls_cfg.cert_pem = read_file(pub_key);
        tls_cfg.key_pem = read_file(priv_key);
        if (tls_cfg.cert_pem.empty() || tls_cfg.key_pem.empty()) {
            log::error("MiaoSpeed Server | cannot read the certificate pair {} / {}", pub_key, priv_key);
            return 1;
        }
        if (auto err = service::check_key_pair(tls_cfg.cert_pem, tls_cfg.key_pem); !err.empty()) {
            log::error("MiaoSpeed Server | cannot load the TLS certificate {}, error={}", pub_key, err);
            return 1;
        }
    }
    if (!client_ca.empty()) {
        if (!cfg.MiaoKoSignedTLS)
            log::warn("MiaoSpeed Server | clientca is configured but -mtls is disabled; client certificate "
                      "verification will not be used");
        tls_cfg.client_ca_pem = read_file(client_ca);
        if (tls_cfg.client_ca_pem.find("-----BEGIN CERTIFICATE-----") == std::string::npos) {
            log::error("Failed to parse client CA certificate from {}", client_ca);
            return 1;
        }
        log::logf("Loaded client CA for optional mTLS verification");
    }
    if (!cfg.PprofBinder.empty())
        log::warn("MiaoSpeed PProf | profiling is not available in the C++ build, ignoring -pprof");

    try {
        macros::geo::load_maxmind(cfg.MaxmindDB);
    } catch (const std::exception& e) {
        log::error("{}", e.what());
        return 1;
    }

    // Stop signals are taken by sigwait on the main thread only; every
    // thread created from here on inherits the mask.
    sigset_t set = stop_signals();
    pthread_sigmask(SIG_BLOCK, &set, nullptr);
    signal(SIGPIPE, SIG_IGN);

    service::start_task_server();
    if (!cfg.ConnectURLs.empty()) service::run_reverse_connector(cfg.ConnectURLs);

    std::unique_ptr<service::Server> server;
    if (!cfg.Binder.empty()) {
        service::cleanup_server();
        try {
            std::shared_ptr<boost::asio::ssl::context> tls;
            if (cfg.MiaoKoSignedTLS) tls = service::make_server_tls(tls_cfg);
            server = std::make_unique<service::Server>(tls, max_connections);
            server->start();
        } catch (const std::exception& e) {
            log::error("MiaoServer Launch | Cannot listen on socket {}, error={}", cfg.Binder, e.what());
            return 1;
        }
    }

    int sig = 0;
    sigwait(&set, &sig);
    if (server) server->stop();
    service::cleanup_server();
    std::fflush(stdout);
#ifdef MS_WITH_LSAN
    // _Exit skips LeakSanitizer's exit-time check; run it here in ASan builds.
    __lsan_do_leak_check();
#endif
    std::_Exit(0);  // tasks may still be blocked on the network
}

// ----------------------------------------------------------------- script --

int run_script(const std::vector<std::string>& args) {
    core::FlagSet fs(g_cmd + " script");
    bool verbose = false;
    std::string file;
    fs.string_var(file, "file", "", "specify a script file to perform a test.");
    common_flags(fs, verbose);
    parse_or_exit(fs, args);
    apply_common(verbose);
    if (file.empty()) {
        log::error("Script Test | File name cannot be empty.");
        return 1;
    }
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        log::error("Script Test | Cannot read the file, path={}", file);
        return 1;
    }
    std::stringstream ss;
    ss << in.rdbuf();

    log::set_level(log::Level::Info);
    log::warn("MiaoSpeed speedtesting client {}", MIAOSPEED_VERSION_STRING);
    auto vendor = vendors::build(vendors::kVendorLocal, "", "");
    log::info("Script Test | Using vendor {}", vendor->type());
    protocol::Script s;
    s.Content = ss.str();
    auto r = macros::script::exec_script(vendor, s);
    json::Writer w;
    w.begin_object();
    w.key("Text").string(r.Text);
    w.key("Color").string(r.Color);
    w.key("Background").string(r.Background);
    w.key("TimeElapsed").int64(r.TimeElapsed);
    w.end_object();
    std::cout << "\n" << w.take() << std::endl;
    return 0;
}

// ------------------------------------------------------------------- misc --

int run_misc(const std::vector<std::string>& args) {
    core::FlagSet fs(g_cmd + " misc");
    bool verbose = false;
    std::string license;
    fs.string_var(license, "maxmind-update-license", "", "specify a maxmind license to update database.");
    common_flags(fs, verbose);
    parse_or_exit(fs, args);
    apply_common(verbose);
    if (license.empty()) {
        std::printf("You have not specify any options, please call %s misc -help to see all available commands.\n",
                    g_cmd.c_str());
        return 0;
    }
    signal(SIGPIPE, SIG_IGN);
    const std::regex mmdb(R"(\.mmdb$)");
    for (const char* edition : {"GeoLite2-ASN", "GeoLite2-City"}) {
        net::HttpRequest req;
        req.url = std::string("https://download.maxmind.com/app/geoip_download?edition_id=") + edition +
                  "&license_key=" + license + "&suffix=tar.gz";
        req.headers.push_back({"User-Agent", std::string("curl/7.73.0 miaospeed/") + MIAOSPEED_VERSION_STRING});
        std::string bytes;
        try {
            auto resp = net::http_request(net::system_dialer(), req, net::after_ms(10 * 60 * 1000), 1u << 30);
            bytes = std::move(resp.body);
        } catch (const std::exception& e) {
            log::error("Maxmind Updater | Cannot fetch content from server, edition={} err={}", edition, e.what());
            continue;
        }
        std::map<std::string, std::string> files;
        try {
            files = core::tar_extract(net::gunzip(bytes, 1u << 30), mmdb);
        } catch (const std::exception& e) {
            log::error("Maxmind Updater | Cannot extract content from gzip file, edition={} size={} err={}", edition,
                       bytes.size(), e.what());
            continue;
        }
        for (const auto& [file, data] : files) {
            std::ofstream outf(file, std::ios::binary | std::ios::trunc);
            if (!outf.write(data.data(), static_cast<std::streamsize>(data.size()))) {
                log::error("Maxmind Updater | Create local file, edition={} size={} file={} err=write failed",
                           edition, data.size(), file);
                continue;
            }
            std::filesystem::permissions(file, std::filesystem::perms(0644), std::filesystem::perm_options::replace);
            log::warn("Maxmind Updater | File updated, edition={} size={} file={}", edition, data.size(), file);
        }
    }
    return 0;
}

// ---------------------------------------------------------------- default --

int run_default(const std::vector<std::string>& args) {
    core::FlagSet fs(g_cmd);
    bool version = false;
    fs.bool_var(version, "version", false, "display version and exit");
    parse_or_exit(fs, args);
    if (version) {
        std::cout << kLogo << "\n";
        std::cout << "version: " << MIAOSPEED_VERSION_STRING << "\n";
        std::cout << "commit: " << MIAOSPEED_COMMIT << "\n";
        std::cout << "compilation time: " << MIAOSPEED_COMPILATION_TIME << "\n";
        std::cout << "implementation: C++20 port of AirportR/miaospeed (AGPL-3.0)" << std::endl;
        return 0;
    }
    std::fputs(fs.usage().c_str(), stderr);
    std::printf("\nSubcommands of %s:\n", g_cmd.c_str());
    std::printf("  server\n        start the miaospeed backend as a server.\n");
    std::printf("        use -connect to dial OUT to a client when this host has no public ip:\n");
    std::printf("        %s server -connect wss://panel.example.com/reverse -token YOUR_TOKEN\n", g_cmd.c_str());
    std::printf("  script\n        run a temporary script test to test the correctness of your script.\n");
    std::printf("  misc\n        other utility toolkit provided by miaospeed.\n");
    std::printf("Run this command to see the usage of the server option:\n  %s server -help\n", g_cmd.c_str());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
#if defined(__GLIBC__)
    // Every test runs on its own threads, and glibc gives threads their own arenas
    // that keep freed memory: RSS then grows run after run although little is in
    // use. Two arenas keep it flat (MALLOC_ARENA_MAX overrides).
    if (std::getenv("MALLOC_ARENA_MAX") == nullptr) mallopt(M_ARENA_MAX, 2);
#endif
    g_cmd = std::filesystem::path(argv[0]).filename().string();
    std::vector<std::string> args(argv + 1, argv + argc);
    if (!args.empty()) {
        const std::vector<std::string> rest(args.begin() + 1, args.end());
        if (args.front() == "server") return run_server(rest);
        if (args.front() == "script") return run_script(rest);
        if (args.front() == "misc") return run_misc(rest);
    }
    return run_default(args);
}
