// Maps mihomo proxy `type` strings onto the native constructors
// (adapter/parser.go ParseProxy). An explicit table rather than static
// registrars, which a static library would drop.
#include <utility>

#include "proxy/protocols.hpp"
#include "proxy/singmux.hpp"

namespace ms::proxy {

namespace {

struct Entry {
    const char* type;
    OutboundPtr (*build)(const Opts&, std::string&);
};

constexpr Entry kTable[] = {
    {"ss", make_shadowsocks},       {"ssr", make_shadowsocksr},     {"socks5", make_socks5},
    {"http", make_http},            {"vmess", make_vmess},          {"vless", make_vless},
    {"snell", make_snell},          {"trojan", make_trojan},        {"hysteria", make_hysteria},
    {"hysteria2", make_hysteria2},  {"wireguard", make_wireguard},  {"tuic", make_tuic},
    {"shadowquic", make_shadowquic}, {"gost-relay", make_gost_relay}, {"x365", make_x365},
    {"ssh", make_ssh},              {"mieru", make_mieru},          {"anytls", make_anytls},
    {"miu", make_miu},              {"sudoku", make_sudoku},        {"masque", make_masque},
    {"trusttunnel", make_trusttunnel}, {"openvpn", make_openvpn},
};

}  // namespace

OutboundPtr make_outbound(const YAML::Node& node, std::string& err) {
    if (!node || !node.IsMap()) {
        err = "proxy payload is not a mapping";
        return nullptr;
    }
    Opts o(node);
    const std::string type = lower(o.str("type"));
    if (o.str("name").empty()) {
        err = "missing name";
        return nullptr;
    }
    if (type.empty()) {
        err = "missing type";
        return nullptr;
    }
    for (const auto& e : kTable) {
        if (type != e.type) continue;
        const std::int64_t port = o.integer("port");
        const bool has_ports = (type == "hysteria2" || type == "hysteria") && !o.str("ports").empty();
        // A WireGuard outbound may list its endpoints only under `peers`.
        const auto& peers = node["peers"];
        const bool has_peers = type == "wireguard" && peers && peers.IsSequence() && peers.size() > 0;
        // Mieru checks its own port and port-range, with mihomo's messages.
        const bool own_ports = type == "mieru";
        if (!has_peers && !own_ports &&
            (o.str("server").empty() || port < 0 || port > 65535 || (!port && !has_ports))) {
            err = "missing server or port";
            return nullptr;
        }
        try {
            OutboundPtr ob = e.build(o, err);
            if (!ob) return nullptr;
            fill_common(*ob, o);
            // adapter/parser.go: `smux.enabled` wraps any proxy in sing-mux.
            const Opts smux = o.sub("smux");
            if (smux.valid() && smux.boolean("enabled")) ob = singmux::wrap(std::move(ob), singmux::parse_options(smux));
            return ob;
        } catch (const std::exception& ex) {
            err = ex.what();
            return nullptr;
        }
    }
    err = "unsupported proxy type: " + type;
    return nullptr;
}

}  // namespace ms::proxy
