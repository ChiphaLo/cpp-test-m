// Global runtime configuration (utils/config.go GlobalConfig).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ms::core {

struct GlobalConfig {
    std::string Token;
    std::string Binder;
    std::string PprofBinder;  // accepted for CLI compatibility, unused
    std::string NetworkInterface;
    std::vector<std::string> WhiteList;
    std::vector<std::string> AllowIPs;
    std::uint64_t SpeedLimit = 0;  // bytes per second, 0 = unlimited
    std::uint64_t TaskLimit = 1000;
    std::uint64_t PauseSecond = 0;
    std::uint64_t ConnTaskTreading = 64;
    bool MiaoKoSignedTLS = false;
    bool NoSpeedFlag = false;
    bool EnableUploadSpeedFlag = false;
    bool EnableIPv6 = false;
    std::string MaxmindDB;
    std::string Path = "/";
    std::vector<std::string> ConnectURLs;
    // Extensions of the C++ port
    std::string TLSCertFile;   // -mtls certificate (PEM); generated when empty
    std::string TLSKeyFile;
    std::string MihomoPath;    // optional external mihomo sidecar for unsupported protocols

    bool in_whitelist(const std::string& invoker) const;
    bool validate_ws_path(const std::string& path) const { return path == Path; }
};

// The process wide configuration (GCFG).
GlobalConfig& gcfg();

// "/" + strings.TrimPrefix(path, "/")
std::string normalize_ws_path(const std::string& path);

std::vector<std::string> split_trim(const std::string& raw, char sep);

struct ConnectEndpoints {
    std::vector<std::string> valid, rejected, duplicated;
};
ConnectEndpoints parse_connect_endpoints(const std::vector<std::string>& raw);

}  // namespace ms::core
