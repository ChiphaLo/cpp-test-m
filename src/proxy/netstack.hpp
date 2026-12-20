// A userspace TCP/IP stack (lwIP) for tunnels that carry IP packets, such
// as WireGuard. One stack serves every tunnel: each tunnel gets a virtual
// interface, and its sockets are bound to that interface.
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "net/stream.hpp"

namespace ms::proxy::netstack {

using net::Deadline;
using net::PacketConnPtr;
using net::StreamPtr;

class Nic {
public:
    // `output` receives each IP packet that leaves the interface. It runs
    // under the stack lock, so it must not call back into the stack.
    using Output = std::function<void(const char* packet, std::size_t n)>;

    // ip4/ip6: the tunnel addresses (literal, without a prefix length);
    // either may be empty.
    static std::shared_ptr<Nic> create(Output output, const std::string& ip4, const std::string& ip6, int mtu);
    virtual ~Nic() = default;

    // An IP packet that arrived through the tunnel.
    virtual void input(const char* packet, std::size_t n) = 0;
    // `ip` is a literal address. `keepalive` lives as long as the stream.
    virtual StreamPtr tcp_connect(const std::string& ip, std::uint16_t port, Deadline dl,
                                  std::shared_ptr<void> keepalive = {}) = 0;
    // Packets are sent to literal addresses only.
    virtual PacketConnPtr udp_open(std::shared_ptr<void> keepalive = {}) = 0;
    virtual bool has_ip4() const = 0;
    virtual bool has_ip6() const = 0;
    // Aborts every socket on this interface and detaches it from `output`.
    virtual void shutdown() = 0;
};
using NicPtr = std::shared_ptr<Nic>;

// DNS over UDP through the tunnel (mihomo's remote-dns-resolve with `dns`):
// asks each server ("ip", "ip:port" or "[ip6]:port") in turn for A and AAAA
// records in the families the interface has. `before` runs ahead of each
// server and may throw NetError to skip it.
std::vector<std::string> tunnel_dns_lookup(Nic& nic, const std::vector<std::string>& servers,
                                           const std::string& host, Deadline dl,
                                           const std::function<void(const std::string& ip)>& before = {});

}  // namespace ms::proxy::netstack
