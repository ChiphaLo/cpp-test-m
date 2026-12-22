// UDP macro: RFC 5780 NAT behaviour discovery (service/macros/udp).
#include "core/task_stop.hpp"
#include <arpa/inet.h>
#include <openssl/rand.h>

#include <thread>

#include "core/log.hpp"
#include "macros/macro.hpp"
#include "net/url.hpp"

namespace ms::macros {
namespace stun {

namespace {
constexpr std::uint32_t kMagicCookie = 0x2112A442;
constexpr std::uint16_t kBindingRequest = 0x0001;
constexpr std::uint16_t kAttrXorMapped = 0x0020;
constexpr std::uint16_t kAttrOther = 0x802C;
constexpr std::uint16_t kAttrChangeRequest = 0x0003;

void put16(std::string& o, std::uint16_t v) {
    o.push_back(static_cast<char>(v >> 8));
    o.push_back(static_cast<char>(v));
}
void put32(std::string& o, std::uint32_t v) {
    put16(o, static_cast<std::uint16_t>(v >> 16));
    put16(o, static_cast<std::uint16_t>(v));
}
std::uint16_t get16(const std::string& s, std::size_t at) {
    return static_cast<std::uint16_t>((static_cast<unsigned char>(s[at]) << 8) | static_cast<unsigned char>(s[at + 1]));
}
std::uint32_t get32(const std::string& s, std::size_t at) {
    return (static_cast<std::uint32_t>(get16(s, at)) << 16) | get16(s, at + 2);
}

std::string new_txid() {
    std::string t(12, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(t.data()), 12);
    return t;
}

// Decodes MAPPED-ADDRESS style values, optionally XOR'ed.
std::optional<std::string> decode_address(const std::string& v, bool xored, const std::string& txid) {
    if (v.size() < 4) return std::nullopt;
    const int family = static_cast<unsigned char>(v[1]);
    std::uint16_t port = get16(v, 2);
    if (xored) port ^= static_cast<std::uint16_t>(kMagicCookie >> 16);
    std::string ipBytes;
    if (family == 0x01) {
        if (v.size() < 8) return std::nullopt;
        ipBytes = v.substr(4, 4);
    } else if (family == 0x02) {
        if (v.size() < 20) return std::nullopt;
        ipBytes = v.substr(4, 16);
    } else {
        return std::nullopt;
    }
    if (xored) {
        std::string key;
        put32(key, kMagicCookie);
        key += txid;
        for (std::size_t i = 0; i < ipBytes.size(); ++i) ipBytes[i] = static_cast<char>(ipBytes[i] ^ key[i]);
    }
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(family == 0x01 ? AF_INET : AF_INET6, ipBytes.data(), buf, sizeof buf);
    return net::join_host_port(buf, port);
}

const std::string* find_attr(const Message& m, std::uint16_t t) {
    for (const auto& [k, v] : m.attrs)
        if (k == t) return &v;
    return nullptr;
}
}  // namespace

std::string build_binding_request(const std::string& txid, std::optional<std::uint32_t> change_request) {
    std::string body;
    if (change_request) {
        put16(body, kAttrChangeRequest);
        put16(body, 4);
        put32(body, *change_request);
    }
    std::string o;
    put16(o, kBindingRequest);
    put16(o, static_cast<std::uint16_t>(body.size()));
    put32(o, kMagicCookie);
    o += txid;
    o += body;
    return o;
}

std::optional<Message> decode(const std::string& raw) {
    if (raw.size() < 20) return std::nullopt;
    Message m;
    m.type = get16(raw, 0);
    std::size_t len = get16(raw, 2);
    if (get32(raw, 4) != kMagicCookie) return std::nullopt;
    if (raw.size() < 20 + len) return std::nullopt;
    m.txid = raw.substr(8, 12);
    std::size_t off = 20, end = 20 + len;
    while (off < end) {
        if (end - off < 4) return std::nullopt;
        std::uint16_t t = get16(raw, off), l = get16(raw, off + 2);
        std::size_t padded = (static_cast<std::size_t>(l) + 3) & ~std::size_t(3);
        if (off + 4 + l > end) return std::nullopt;
        m.attrs.emplace_back(t, raw.substr(off + 4, l));
        off += 4 + std::min(padded, end - off - 4);
    }
    return m;
}

std::optional<std::string> xor_mapped_address(const Message& m) {
    const std::string* v = find_attr(m, kAttrXorMapped);
    return v ? decode_address(*v, true, m.txid) : std::nullopt;
}

std::optional<std::string> other_address(const Message& m) {
    const std::string* v = find_attr(m, kAttrOther);
    return v ? decode_address(*v, false, m.txid) : std::nullopt;
}

std::string trim_left_cutset(const std::string& s, const std::string& cutset) {
    std::size_t i = 0;
    while (i < s.size() && cutset.find(s[i]) != std::string::npos) ++i;
    return s.substr(i);
}

std::string nat_type_to_string(MapType m, FilterType f) {
    if (m == MapType::Failed || f == FilterType::Failed) return "Unknown";
    if (m == MapType::Independent) {
        if (f == FilterType::Independent) return "FullCone";
        if (f == FilterType::AddrIndependent) return "RestrictedCone";
        return "PortRestrictedCone";
    }
    if (m == MapType::AddrPortIndependent && f == FilterType::AddrPortIndependent) return "Symmetric";
    return "SymmetricFirewall";
}

namespace {

enum class RtErr { None, Timeout, Closed, Write };

// stunServerConn: one listener feeding responses in arrival order. A
// malformed message closes the stream (later round trips fail at once).
class ServerConn {
public:
    ServerConn(net::PacketConn& c, std::chrono::milliseconds timeout) : c_(c), timeout_(timeout) {}
    net::Endpoint remote, other;
    bool has_other = false;

    RtErr round_trip(const std::string& msg, const net::Endpoint& to, std::optional<Message>& out) {
        if (core::cancelled()) return RtErr::Closed;
        try {
            c_.send_to(msg.data(), msg.size(), to, net::Clock::now() + timeout_);
        } catch (const std::exception&) {
            return RtErr::Write;
        }
        if (closed_) return RtErr::Closed;
        char buf[1024];
        net::Endpoint from;
        std::size_t n = 0;
        try {
            n = c_.recv_from(buf, sizeof buf, from, net::Clock::now() + timeout_);
        } catch (const net::NetError& e) {
            if (e.timeout()) return RtErr::Timeout;
            closed_ = true;
            return RtErr::Closed;
        }
        auto m = decode(std::string(buf, n));
        if (!m) {
            closed_ = true;
            return RtErr::Closed;
        }
        out = std::move(m);
        return RtErr::None;
    }

private:
    net::PacketConn& c_;
    std::chrono::milliseconds timeout_;
    bool closed_ = false;
};

// net.ResolveUDPAddr("udp4", hostport)
std::optional<net::Endpoint> resolve_udp4(const std::string& hostport) {
    std::string host, port;
    if (!net::split_host_port(hostport, host, port)) return std::nullopt;
    int p = 0;
    try {
        p = std::stoi(port);
    } catch (...) {
        return std::nullopt;
    }
    if (p < 0 || p > 65535) return std::nullopt;
    try {
        auto ips = net::resolve_system(host, net::Network::Tcp4, net::after_ms(5000));
        for (const auto& ip : ips)
            if (ip.find(':') == std::string::npos) return net::Endpoint{ip, static_cast<std::uint16_t>(p)};
    } catch (const std::exception&) {
    }
    return std::nullopt;
}

std::string endpoint_string(const net::Endpoint& e) { return net::join_host_port(e.host, e.port); }

}  // namespace

MapType mapping_tests(net::PacketConn& conn, const std::string& addr, std::chrono::milliseconds timeout) {
    auto remote = resolve_udp4(addr);
    if (!remote) {
        log::logf("NAT MAP TEST | cannot connect to stun server: {}", addr);
        return MapType::Failed;
    }
    ServerConn c(conn, timeout);
    c.remote = *remote;
    std::string local = endpoint_string(conn.local_endpoint());
    std::optional<Message> resp;
    if (c.round_trip(build_binding_request(new_txid()), c.remote, resp) != RtErr::None) {
        log::logf("NAT MAP TEST | TEST I Failed");
        return MapType::Failed;
    }
    auto x1 = xor_mapped_address(*resp);
    auto o1 = other_address(*resp);
    if (!x1 || !o1) {
        log::logf("NAT MAP TEST | TEST I Failed: no other address");
        return MapType::Failed;
    }
    auto other = resolve_udp4(*o1);
    if (!other) return MapType::Failed;
    if (*x1 == local) return MapType::NoNat;

    net::Endpoint oaddr = *other;
    oaddr.port = c.remote.port;
    if (c.round_trip(build_binding_request(new_txid()), oaddr, resp) != RtErr::None) {
        log::logf("NAT MAP TEST | TEST II Failed");
        return MapType::Failed;
    }
    auto x2 = xor_mapped_address(*resp).value_or("<nil>");
    if (x2 == *x1) return MapType::Independent;

    if (c.round_trip(build_binding_request(new_txid()), *other, resp) != RtErr::None) {
        log::logf("NAT MAP TEST | TEST III Failed");
        return MapType::Failed;
    }
    auto x3 = xor_mapped_address(*resp).value_or("<nil>");
    return x3 == x2 ? MapType::AddrIndependent : MapType::AddrPortIndependent;
}

FilterType filtering_tests(net::PacketConn& conn, const std::string& addr, std::chrono::milliseconds timeout) {
    auto remote = resolve_udp4(addr);
    if (!remote) {
        log::logf("NAT FLT TEST | cannot connect to stun server: {}", addr);
        return FilterType::Failed;
    }
    ServerConn c(conn, timeout);
    c.remote = *remote;
    std::optional<Message> resp;
    if (c.round_trip(build_binding_request(new_txid()), c.remote, resp) != RtErr::None) {
        log::logf("NAT FLT TEST | TEST I Failed");
        return FilterType::Failed;
    }
    auto x = xor_mapped_address(*resp);
    auto o = other_address(*resp);
    if (!x || !o) return FilterType::Failed;
    if (!resolve_udp4(*o)) return FilterType::Failed;

    auto e = c.round_trip(build_binding_request(new_txid(), 0x06), c.remote, resp);
    if (e == RtErr::None) return FilterType::Independent;
    if (e != RtErr::Timeout) return FilterType::Failed;

    e = c.round_trip(build_binding_request(new_txid(), 0x02), c.remote, resp);
    if (e == RtErr::None) return FilterType::AddrIndependent;
    if (e == RtErr::Timeout) return FilterType::AddrPortIndependent;
    return FilterType::Failed;
}

}  // namespace stun

void UdpMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    std::string url = r.Configs.STUNURL;
    auto b = url.find_first_not_of(" \t\r\n");
    auto e = url.find_last_not_of(" \t\r\n");
    url = b == std::string::npos ? "" : url.substr(b, e - b + 1);
    if (url.empty()) url = "udp://stunserver2025.stunprotocol.org:3478";
    const std::string addr = stun::trim_left_cutset(url, "udp://");
    const auto timeout = std::chrono::seconds(5);

    stun::MapType m = stun::MapType::Failed;
    stun::FilterType f = stun::FilterType::Failed;
    auto dial = [&]() -> net::PacketConnPtr {
        if (!proxy) return nullptr;
        try {
            return proxy->dial_udp(url, net::after_ms(5000));
        } catch (const std::exception& ex) {
            log::debug("UDP | dial failed: {}", ex.what());
            return nullptr;
        }
    };
    std::jthread mt([&, token = core::task_token] {
        core::TaskScope scope(token);
        if (core::cancelled()) return;
        if (auto c = dial()) {
            m = stun::mapping_tests(*c, addr, timeout);
            c->close();
        }
    });
    std::jthread ft([&, token = core::task_token] {
        core::TaskScope scope(token);
        if (core::cancelled()) return;
        if (auto c = dial()) {
            f = stun::filtering_tests(*c, addr, timeout);
            c->close();
        }
    });
    mt.join();
    ft.join();
    NATType = stun::nat_type_to_string(m, f);
}

}  // namespace ms::macros
