// Clash vendor (vendors/clash): one proxy node described by a Clash/mihomo
// YAML mapping.
#pragma once

#include <mutex>

#include "proxy/base.hpp"
#include "vendors/vendor.hpp"

namespace ms::vendors {

class ClashVendor final : public Vendor {
public:
    ClashVendor(std::string name, std::string payload);
    std::string type() const override { return kVendorClash; }
    bool operational() const override { return static_cast<bool>(outbound_); }
    net::StreamPtr dial_tcp(const std::string& target, net::Network network, net::Deadline dl) override;
    net::PacketConnPtr dial_udp(const std::string& target, net::Deadline dl) override;
    ProxyInfo proxy_info() const override;
    void set_dns_servers(const std::vector<std::string>& servers) override;

    // Why the node could not be built (empty when operational).
    const std::string& build_error() const { return error_; }

private:
    std::string name_;
    std::string payload_;
    std::vector<std::string> dns_servers_;
    proxy::OutboundPtr outbound_;
    std::string error_;

    void rebuild();
};

}  // namespace ms::vendors
