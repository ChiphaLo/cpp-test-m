// Vendors provide connections for the macros (interfaces/vendor.go).
//
//  * Local   - direct connections from this machine.
//  * Clash   - one proxy node given as a Clash/mihomo YAML snippet. Common
//              protocols are implemented natively (see outbound.hpp); the
//              rest can be delegated to an external mihomo process.
//  * Invalid - anything else; never operational.
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "net/http.hpp"
#include "net/stream.hpp"
#include "protocol/response.hpp"

namespace ms::vendors {

using protocol::ProxyInfo;

inline constexpr const char* kVendorLocal = "Local";
inline constexpr const char* kVendorClash = "Clash";
inline constexpr const char* kVendorInvalid = "Invalid";

class Vendor {
public:
    virtual ~Vendor() = default;
    virtual std::string type() const = 0;
    virtual bool operational() const = 0;
    // `target` is a URL ("https://host[:port]/...") or "host:port".
    virtual net::StreamPtr dial_tcp(const std::string& target, net::Network network, net::Deadline dl) = 0;
    // UDP "connection" through the vendor; `target` as above.
    virtual net::PacketConnPtr dial_udp(const std::string& target, net::Deadline dl) = 0;
    virtual ProxyInfo proxy_info() const = 0;
    virtual void set_dns_servers(const std::vector<std::string>& servers) {}

    // Dialer adapter for the HTTP client.
    net::Dialer dialer();
};
using VendorPtr = std::shared_ptr<Vendor>;

// vendors.Find(type).Build(name, payload)
VendorPtr build(const std::string& vendor_type, const std::string& name, const std::string& payload);

// Parses a dial target ("scheme://host[:port]" or "host:port").
bool parse_target(const std::string& target, std::string& host, std::uint16_t& port, std::string& err);

// Validates a proxy type name like interfaces.Parse (case-insensitive list),
// returning the given spelling or "Invalid".
std::string parse_proxy_type(const std::string& t);

}  // namespace ms::vendors
