// IP allow list for the inbound server (utils/ipfliter, block by default).
#pragma once

#include <string>
#include <vector>

#include <boost/asio/ip/address.hpp>

namespace ms::service {

class IpFilter {
public:
    // Entries are single IPs or CIDR ranges; invalid entries are ignored.
    explicit IpFilter(const std::vector<std::string>& allowed);
    // net.ParseIP(ip) == nil -> false.
    bool allowed(const std::string& ip) const;

private:
    struct Net {
        boost::asio::ip::address base;
        unsigned bits = 0;
    };
    std::vector<boost::asio::ip::address> ips_;
    std::vector<Net> nets_;
};

}  // namespace ms::service
