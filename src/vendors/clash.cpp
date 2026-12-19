#include "vendors/clash.hpp"

#include <algorithm>

#include "core/log.hpp"
#include "net/dns.hpp"

namespace ms::vendors {

namespace {
bool blank(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isspace(c) != 0; });
}

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

// vendors/clash.applyMihomoDNSForProxyServer: a `mihomo://<base64 yaml>`
// entry in the client's DNS list resolves the node's server before the
// outbound is constructed. Keep the original domain in SNI fields so TLS
// still verifies/uses the hostname that the user configured.
void apply_mihomo_dns(YAML::Node& node, const std::vector<std::string>& servers) {
    if (servers.empty() || !node.IsMap()) return;
    const YAML::Node raw = node["server"];
    if (!raw || !raw.IsScalar()) return;
    const std::string server = trim(raw.as<std::string>());
    if (server.empty() || net::is_ip_literal(server)) return;

    bool matched = false;
    std::vector<std::string> ips;
    for (const auto& candidate : servers) {
        if (!net::is_mihomo_dns_token(candidate)) continue;
        matched = true;
        bool ok = false;
        auto got = net::dns_lookup_mihomo(server, candidate, ok);
        if (ok && !got.empty()) {
            ips = std::move(got);
            break;
        }
    }
    if (!matched) return;

    // pickResolvedProxyServerIP: prefer IPv4, then IPv6.
    std::string chosen;
    for (const auto& ip : ips) {
        if (!ip.empty() && ip.find(':') == std::string::npos) {
            chosen = ip;
            break;
        }
    }
    if (chosen.empty()) {
        for (const auto& ip : ips) {
            if (!ip.empty()) {
                chosen = ip;
                break;
            }
        }
    }
    if (chosen.empty()) {
        log::debug("Mihomo DNS resolved proxy server failed | server=\"{}\"", server);
        return;
    }

    node["server"] = chosen;
    for (const char* key : {"sni", "servername"}) {
        const YAML::Node value = node[key];
        if (value && value.IsScalar() && !trim(value.as<std::string>()).empty()) continue;
        node[key] = server;
    }
}
}  // namespace

ClashVendor::ClashVendor(std::string name, std::string payload) : name_(std::move(name)), payload_(std::move(payload)) {
    rebuild();
}

void ClashVendor::rebuild() {
    outbound_.reset();
    error_.clear();
    if (blank(payload_)) return;
    try {
        YAML::Node node = YAML::Load(payload_);
        apply_mihomo_dns(node, dns_servers_);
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
    dns_servers_ = servers;
    log::debug("Clash DNS servers updated | proxyName=\"{}\" | dnsServers={}", name_, dns_servers_.size());
    rebuild();
}

}  // namespace ms::vendors
