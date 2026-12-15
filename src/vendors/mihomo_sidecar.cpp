#include "vendors/mihomo_sidecar.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <thread>

#include "core/log.hpp"

namespace ms::vendors {

std::string& mihomo_path() {
    static std::string p;
    return p;
}

SidecarProcess::~SidecarProcess() {
    if (pid_ > 0) {
        ::kill(pid_, SIGTERM);
        for (int i = 0; i < 20; ++i) {
            if (::waitpid(pid_, nullptr, WNOHANG) == pid_) {
                pid_ = 0;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            ::waitpid(pid_, nullptr, 0);
        }
    }
    std::error_code ec;
    if (!dir_.empty()) std::filesystem::remove_all(dir_, ec);
}

namespace {

std::uint16_t pick_free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    std::uint16_t port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0) {
        socklen_t l = sizeof a;
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l) == 0) port = ntohs(a.sin_port);
    }
    ::close(fd);
    return port;
}

bool port_open(std::uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0;
    ::close(fd);
    return ok;
}

}  // namespace

std::string mihomo_type_name(const std::string& yaml_type) {
    static const std::map<std::string, std::string> names = {
        {"ss", "Shadowsocks"},   {"ssr", "ShadowsocksR"}, {"snell", "Snell"},         {"socks5", "Socks5"},
        {"http", "Http"},        {"vmess", "Vmess"},       {"vless", "Vless"},         {"trojan", "Trojan"},
        {"hysteria", "Hysteria"}, {"hysteria2", "Hysteria2"}, {"wireguard", "WireGuard"}, {"tuic", "Tuic"},
        {"ssh", "Ssh"},          {"mieru", "Mieru"},       {"anytls", "AnyTLS"},       {"sudoku", "Sudoku"},
        {"masque", "Masque"},    {"trusttunnel", "TrustTunnel"}, {"shadowquic", "ShadowQuic"},
        {"openvpn", "OpenVPN"},  {"gost-relay", "GostRelay"}, {"x365", "X365"},       {"miu", "Miu"},
    };
    std::string t = yaml_type;
    std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    auto it = names.find(t);
    return it == names.end() ? std::string() : it->second;
}

std::shared_ptr<SidecarProcess> start_mihomo_sidecar(const YAML::Node& node, std::string& err) {
    const std::string bin = mihomo_path();
    if (bin.empty()) return nullptr;
    const std::uint16_t port = pick_free_port();
    if (port == 0) {
        err = "mihomo bridge: no free local port";
        return nullptr;
    }
    char tmpl[] = "/tmp/miaospeed-mihomo-XXXXXX";
    if (!::mkdtemp(tmpl)) {
        err = "mihomo bridge: cannot create a temporary directory";
        return nullptr;
    }
    const std::string dir = tmpl;

    YAML::Node cfg;
    cfg["log-level"] = "warning";
    cfg["allow-lan"] = false;
    cfg["ipv6"] = true;
    cfg["proxies"].push_back(node);
    YAML::Node listener;
    listener["name"] = "miaospeed-in";
    listener["type"] = "socks";
    listener["listen"] = "127.0.0.1";
    listener["port"] = static_cast<int>(port);
    listener["udp"] = true;
    listener["proxy"] = node["name"].as<std::string>();
    cfg["listeners"].push_back(listener);
    {
        std::ofstream f(dir + "/config.yaml");
        YAML::Emitter e;
        e << cfg;
        f << e.c_str() << "\n";
    }

    const pid_t parent = ::getpid();
    const pid_t pid = ::fork();
    if (pid < 0) {
        err = "mihomo bridge: fork failed";
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        return nullptr;
    }
    if (pid == 0) {
#ifdef __linux__
        ::prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (::getppid() != parent) ::_exit(127);
#endif
        ::setpgid(0, 0);
        const std::string logf = dir + "/mihomo.log";
        FILE* lf = std::fopen(logf.c_str(), "w");
        if (lf) {
            ::dup2(fileno(lf), 1);
            ::dup2(fileno(lf), 2);
        }
        ::execl(bin.c_str(), bin.c_str(), "-d", dir.c_str(), "-f", (dir + "/config.yaml").c_str(),
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    auto proc = std::make_shared<SidecarProcess>(pid, port, dir);
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < until) {
        int status = 0;
        if (::waitpid(pid, &status, WNOHANG) == pid) {
            proc->mark_reaped();
            std::ifstream lf(dir + "/mihomo.log");
            std::string line, last;
            while (std::getline(lf, line))
                if (!line.empty()) last = line;
            err = "mihomo bridge: mihomo exited: " + last;
            return nullptr;
        }
        if (port_open(port)) return proc;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    err = "mihomo bridge: mihomo did not start listening in time";
    return nullptr;
}

}  // namespace ms::vendors
