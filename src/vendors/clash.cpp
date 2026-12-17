#include "vendors/clash.hpp"

#include <algorithm>

#include "core/log.hpp"

namespace ms::vendors {

namespace {
bool blank(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c) != 0; });
}
}  // namespace

ClashVendor::ClashVendor(std::string name, std::string payload) : name_(std::move(name)), payload_(std::move(payload)) {
    if (blank(payload_)) return;
    try {
        YAML::Node node = YAML::Load(payload_);
        outbound_ = proxy::make_outbound(node, error_);
        // Like extractFirstProxy: only proxy types known to interfaces.Parse.
        if (outbound_ && parse_proxy_type(outbound_->type_name()) == "Invalid") outbound_.reset();
    } catch (const std::exception& e) {
        error_ = std::string("parse clash profile yaml error: ") + e.what();
        outbound_.reset();
    }
    if (!outbound_) log::debug("Vendor Parser | Parse clash profile error, error={}", error_);
}

net::StreamPtr ClashVendor::dial_tcp(const std::string& target, net::Network, net::Deadline dl) {
    if (!outbound_) throw net::NetError(net::NetError::Kind::Other, "should call Build() before run");
    std::string host, err;
    std::uint16_t port = 0;
    if (!parse_target(target, host, port, err))
        throw net::NetError(net::NetError::Kind::Other, "cannot build tcp context: " + err);
    return outbound_->dial(host, port, dl);
}

net::PacketConnPtr ClashVendor::dial_udp(const std::string& target, net::Deadline dl) {
    if (!outbound_) throw net::NetError(net::NetError::Kind::Other, "should call Build() before run");
    std::string host, err;
    std::uint16_t port = 0;
    if (!parse_target(target, host, port, err))
        throw net::NetError(net::NetError::Kind::Other, "cannot build udp context: " + err);
    const auto cap = net::after_ms(5000);
    return outbound_->listen_packet(std::min(dl, cap));
}

ProxyInfo ClashVendor::proxy_info() const {
    if (!outbound_) return {};
    return {outbound_->name, outbound_->addr(), parse_proxy_type(outbound_->type_name())};
}

void ClashVendor::set_dns_servers(const std::vector<std::string>& servers) {
    // Upstream only rewrites the proxy server address when a server is a
    // mihomo:// DNS token; that form is not supported by the C++ port, so the
    // node's server is resolved by the system resolver as before.
    if (!servers.empty()) log::debug("Clash DNS servers updated | proxyName=\"{}\" | dnsServers={}", name_, servers.size());
}

}  // namespace ms::vendors
