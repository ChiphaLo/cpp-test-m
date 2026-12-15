// Optional bridge to an external mihomo binary for protocols that the C++
// port does not implement natively (vmess, vless, hysteria, tuic, ...).
//
// For each such node a private mihomo process is started with a config that
// contains only that node and one SOCKS5 listener bound to 127.0.0.1 on a
// free port, routed to the node. The outbound then talks SOCKS5 (TCP CONNECT
// and UDP ASSOCIATE) to that listener. The process is killed when the
// outbound is destroyed (and, on Linux, when miaospeed itself exits).
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <memory>
#include <string>

#include <yaml-cpp/yaml.h>

namespace ms::vendors {

// Path of the mihomo executable (-mihomo flag). Empty disables the bridge.
std::string& mihomo_path();

class SidecarProcess {
public:
    SidecarProcess(pid_t pid, std::uint16_t port, std::string dir) : pid_(pid), port_(port), dir_(std::move(dir)) {}
    ~SidecarProcess();
    SidecarProcess(const SidecarProcess&) = delete;
    SidecarProcess& operator=(const SidecarProcess&) = delete;
    std::uint16_t port() const { return port_; }
    void mark_reaped() { pid_ = 0; }

private:
    pid_t pid_;
    std::uint16_t port_;
    std::string dir_;
};

// Starts mihomo for `node` and waits until its listener accepts connections.
// Returns nullptr and sets `err` on failure (or when the bridge is disabled,
// leaving `err` empty).
std::shared_ptr<SidecarProcess> start_mihomo_sidecar(const YAML::Node& node, std::string& err);

// mihomo's adapter type name for a YAML `type` value ("vmess" -> "Vmess").
std::string mihomo_type_name(const std::string& yaml_type);

}  // namespace ms::vendors
