#include "vendors/vendor.hpp"

#include <algorithm>
#include <cctype>

#include "net/url.hpp"
#include "vendors/clash.hpp"

namespace ms::vendors {

namespace {

class LocalVendor final : public Vendor {
public:
    explicit LocalVendor(std::string name) : name_(std::move(name)) {}
    std::string type() const override { return kVendorLocal; }
    bool operational() const override { return true; }
    net::StreamPtr dial_tcp(const std::string& target, net::Network network, net::Deadline dl) override {
        std::string host, err;
        std::uint16_t port = 0;
        if (!parse_target(target, host, port, err)) throw net::NetError(net::NetError::Kind::Other, err);
        net::DialOptions o;
        o.network = network;
        return net::tcp_connect(host, port, dl, o);
    }
    net::PacketConnPtr dial_udp(const std::string& target, net::Deadline) override {
        // Upstream's Local vendor has no UDP; the port offers it because the
        // STUN test is useful for checking the host network itself.
        std::string host, err;
        std::uint16_t port = 0;
        if (!parse_target(target, host, port, err)) throw net::NetError(net::NetError::Kind::Other, err);
        return net::udp_open(false);
    }
    ProxyInfo proxy_info() const override { return {name_, "127.0.0.1", "Invalid"}; }

private:
    std::string name_;
};

class InvalidVendor final : public Vendor {
public:
    explicit InvalidVendor(std::string name) : name_(std::move(name)) {}
    std::string type() const override { return kVendorInvalid; }
    bool operational() const override { return false; }
    net::StreamPtr dial_tcp(const std::string&, net::Network, net::Deadline) override {
        throw net::NetError(net::NetError::Kind::Other, "the vendor is invalid");
    }
    net::PacketConnPtr dial_udp(const std::string&, net::Deadline) override {
        throw net::NetError(net::NetError::Kind::Other, "the vendor is invalid");
    }
    ProxyInfo proxy_info() const override { return {name_, "", "Invalid"}; }

private:
    std::string name_;
};

}  // namespace

net::Dialer Vendor::dialer() {
    return [this](const std::string& host, std::uint16_t port, net::Network nw, net::Deadline dl) {
        if (!operational()) throw net::NetError(net::NetError::Kind::Other, "proxy is not ready");
        return dial_tcp("http://" + net::join_host_port(host, port), nw, dl);
    };
}

VendorPtr build(const std::string& vendor_type, const std::string& name, const std::string& payload) {
    if (vendor_type == kVendorLocal) return std::make_shared<LocalVendor>(name);
    if (vendor_type == kVendorClash) return std::make_shared<ClashVendor>(name, payload);
    return std::make_shared<InvalidVendor>(name);
}

bool parse_target(const std::string& target, std::string& host, std::uint16_t& port, std::string& err) {
    if (target.find("://") != std::string::npos) {
        auto u = net::Url::parse(target);
        if (!u) {
            err = "cannot parse the url";
            return false;
        }
        port = u->port_or_default();
        if (port == 0) {
            err = u->port.empty() ? "unknown url scheme" : "cannot parse the port number";
            return false;
        }
        host = u->host;
        return true;
    }
    std::string p;
    if (!net::split_host_port(target, host, p)) {
        err = "cannot parse the address " + target;
        return false;
    }
    try {
        int v = std::stoi(p);
        if (v < 0 || v > 65535) throw std::out_of_range("port");
        port = static_cast<std::uint16_t>(v);
    } catch (...) {
        err = "cannot parse the port number";
        return false;
    }
    return true;
}

std::string parse_proxy_type(const std::string& t) {
    static const char* all[] = {"Shadowsocks", "ShadowsocksR", "Snell", "Socks5", "Http", "Vmess", "Trojan",
                                "Vless", "Hysteria", "Hysteria2", "TUIC", "Wireguard", "SSH", "Mieru", "AnyTLS",
                                "Sudoku", "Masque", "TrustTunnel", "GostRelay", "ShadowQuic", "X365", "Miu", "OpenVPN"};
    auto lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    };
    const std::string lt = lower(t);
    for (const char* a : all)
        if (lower(a) == lt) return t;
    return "Invalid";
}

}  // namespace ms::vendors
