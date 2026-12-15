#include "service/ipfilter.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <optional>

namespace ms::service {

namespace asio = boost::asio;

namespace {
// net.ParseIP: IPv4, IPv6 and IPv4-mapped IPv6 compare as the same address.
std::optional<asio::ip::address> parse_ip(const std::string& s) {
    boost::system::error_code ec;
    auto a = asio::ip::make_address(s, ec);
    if (ec) return std::nullopt;
    if (a.is_v6() && a.to_v6().scope_id() != 0) return std::nullopt;  // zones are not IPs for ParseIP
    if (a.is_v6() && a.to_v6().is_v4_mapped()) return asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
    return a;
}

std::array<unsigned char, 16> bytes16(const asio::ip::address& a) {
    if (a.is_v4()) return asio::ip::make_address_v6(asio::ip::v4_mapped, a.to_v4()).to_bytes();
    return a.to_v6().to_bytes();
}

bool contains(const asio::ip::address& base, unsigned bits, const asio::ip::address& ip) {
    // Go's IPNet.Contains: an IPv4 net only holds IPv4 (or mapped) addresses,
    // an IPv6 net only IPv6 ones.
    if (base.is_v4() != ip.is_v4()) return false;
    auto b = bytes16(base), x = bytes16(ip);
    const unsigned offset = base.is_v4() ? 96 : 0;
    const unsigned total = offset + bits;
    for (unsigned i = 0; i < total; ++i) {
        const unsigned byte = i / 8, bit = 7 - i % 8;
        if (((b[byte] >> bit) & 1) != ((x[byte] >> bit) & 1)) return false;
    }
    return true;
}
}  // namespace

IpFilter::IpFilter(const std::vector<std::string>& allowed) {
    for (const auto& raw : allowed) {
        auto slash = raw.find('/');
        if (slash != std::string::npos) {
            auto ip = parse_ip(raw.substr(0, slash));
            const std::string len = raw.substr(slash + 1);
            if (!ip || len.empty() || len.size() > 3 || !std::all_of(len.begin(), len.end(), ::isdigit)) continue;
            const unsigned bits = static_cast<unsigned>(std::stoul(len));
            // A dotted IPv4 written inside a CIDR is an IPv4 net.
            const bool v4 = raw.substr(0, slash).find(':') == std::string::npos;
            if (bits > (v4 ? 32u : 128u)) continue;
            asio::ip::address base = v4 ? *ip : asio::ip::address(asio::ip::make_address_v6(bytes16(*ip)));
            if (bits == (v4 ? 32u : 128u)) {
                ips_.push_back(*ip);
            } else {
                nets_.push_back({base, bits});
            }
            continue;
        }
        if (auto ip = parse_ip(raw)) ips_.push_back(*ip);
    }
}

bool IpFilter::allowed(const std::string& s) const {
    auto ip = parse_ip(s);
    if (!ip) return false;
    if (std::find(ips_.begin(), ips_.end(), *ip) != ips_.end()) return true;
    for (const auto& n : nets_)
        if (contains(n.base, n.bits, *ip)) return true;
    return false;
}

}  // namespace ms::service
