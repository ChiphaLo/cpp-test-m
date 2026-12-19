#include "proxy/base.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include <arpa/inet.h>

#include "net/url.hpp"

namespace ms::proxy {

void fail(const std::string& what) { throw NetError(NetError::Kind::Protocol, what); }

PacketConnPtr Outbound::listen_packet(Deadline) {
    throw NetError(NetError::Kind::Other, type_name() + " does not support UDP");
}

std::string Outbound::addr() const { return net::join_host_port(server, port); }

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::uint16_t be16(const char* p) {
    auto* u = reinterpret_cast<const unsigned char*>(p);
    return static_cast<std::uint16_t>((u[0] << 8) | u[1]);
}
std::uint32_t be32(const char* p) {
    auto* u = reinterpret_cast<const unsigned char*>(p);
    return (std::uint32_t(u[0]) << 24) | (std::uint32_t(u[1]) << 16) | (std::uint32_t(u[2]) << 8) | u[3];
}
std::uint64_t be64(const char* p) { return (std::uint64_t(be32(p)) << 32) | be32(p + 4); }
void put_be16(std::string& s, std::uint16_t v) {
    s.push_back(static_cast<char>(v >> 8));
    s.push_back(static_cast<char>(v));
}
void put_be32(std::string& s, std::uint32_t v) {
    put_be16(s, static_cast<std::uint16_t>(v >> 16));
    put_be16(s, static_cast<std::uint16_t>(v));
}
void put_be64(std::string& s, std::uint64_t v) {
    put_be32(s, static_cast<std::uint32_t>(v >> 32));
    put_be32(s, static_cast<std::uint32_t>(v));
}

// ------------------------------------------------------------------- Opts

bool Opts::has(const char* key) const { return valid() && n_[key] && !n_[key].IsNull(); }

std::string Opts::str(const char* key, const std::string& def) const {
    if (!has(key) || !n_[key].IsScalar()) return def;
    return n_[key].as<std::string>();
}

bool Opts::boolean(const char* key, bool def) const {
    if (!has(key) || !n_[key].IsScalar()) return def;
    std::string v = lower(n_[key].as<std::string>());
    if (v == "true" || v == "1" || v == "yes" || v == "on") return true;
    if (v == "false" || v == "0" || v == "no" || v == "off" || v.empty()) return false;
    return def;
}

std::int64_t Opts::integer(const char* key, std::int64_t def) const {
    if (!has(key) || !n_[key].IsScalar()) return def;
    try {
        return std::stoll(n_[key].as<std::string>(), nullptr, 0);
    } catch (...) {
        return def;
    }
}

double Opts::number(const char* key, double def) const {
    if (!has(key) || !n_[key].IsScalar()) return def;
    try {
        return std::stod(n_[key].as<std::string>());
    } catch (...) {
        return def;
    }
}

std::vector<std::string> Opts::list(const char* key) const {
    std::vector<std::string> out;
    if (!has(key)) return out;
    const YAML::Node& v = n_[key];
    if (v.IsSequence()) {
        for (const auto& it : v)
            if (it.IsScalar()) out.push_back(it.as<std::string>());
    } else if (v.IsScalar()) {
        // mihomo accepts "h2,http/1.1" for some list options.
        std::string s = v.as<std::string>();
        std::size_t start = 0;
        while (start <= s.size()) {
            std::size_t c = s.find(',', start);
            std::string part = s.substr(start, c == std::string::npos ? std::string::npos : c - start);
            part.erase(0, part.find_first_not_of(' '));
            part.erase(part.find_last_not_of(' ') + 1);
            if (!part.empty()) out.push_back(part);
            if (c == std::string::npos) break;
            start = c + 1;
        }
    }
    return out;
}

std::map<std::string, std::string> Opts::map(const char* key) const {
    std::map<std::string, std::string> out;
    if (!has(key) || !n_[key].IsMap()) return out;
    for (const auto& kv : n_[key])
        if (kv.second.IsScalar()) out[kv.first.as<std::string>()] = kv.second.as<std::string>();
    return out;
}

std::vector<std::pair<std::string, std::string>> Opts::headers(const char* key) const {
    std::vector<std::pair<std::string, std::string>> out;
    if (!has(key) || !n_[key].IsMap()) return out;
    for (const auto& kv : n_[key]) {
        const std::string k = kv.first.as<std::string>();
        if (kv.second.IsScalar()) out.emplace_back(k, kv.second.as<std::string>());
        else if (kv.second.IsSequence() && kv.second.size() > 0 && kv.second[0].IsScalar())
            out.emplace_back(k, kv.second[0].as<std::string>());
    }
    return out;
}

Opts Opts::sub(const char* key) const {
    if (!has(key) || !n_[key].IsMap()) return Opts();
    return Opts(n_[key]);
}

// ---------------------------------------------------------------- helpers

std::string socks_addr(const std::string& host, std::uint16_t port) {
    std::string out;
    unsigned char b[16];
    if (inet_pton(AF_INET, host.c_str(), b) == 1) {
        out.push_back(1);
        out.append(reinterpret_cast<char*>(b), 4);
    } else if (inet_pton(AF_INET6, host.c_str(), b) == 1) {
        out.push_back(4);
        out.append(reinterpret_cast<char*>(b), 16);
    } else {
        out.push_back(3);
        out.push_back(static_cast<char>(std::min<std::size_t>(host.size(), 255)));
        out += host.substr(0, 255);
    }
    put_be16(out, port);
    return out;
}

bool parse_socks_addr(const std::string& data, std::size_t& off, std::string& host, std::uint16_t& port) {
    if (off >= data.size()) return false;
    const unsigned char atyp = static_cast<unsigned char>(data[off++]);
    char text[INET6_ADDRSTRLEN];
    if (atyp == 1) {
        if (off + 6 > data.size()) return false;
        inet_ntop(AF_INET, data.data() + off, text, sizeof text);
        host = text;
        off += 4;
    } else if (atyp == 4) {
        if (off + 18 > data.size()) return false;
        inet_ntop(AF_INET6, data.data() + off, text, sizeof text);
        host = text;
        off += 16;
    } else if (atyp == 3) {
        if (off + 1 > data.size()) return false;
        const std::size_t l = static_cast<unsigned char>(data[off++]);
        if (off + l + 2 > data.size()) return false;
        host = data.substr(off, l);
        off += l;
    } else {
        return false;
    }
    port = be16(data.data() + off);
    off += 2;
    return true;
}

void read_socks_addr(net::Stream& s, Deadline dl, std::string& host, std::uint16_t& port) {
    unsigned char atyp = 0;
    s.read_exact(&atyp, 1, dl);
    std::string raw(1, static_cast<char>(atyp));
    std::size_t len = 0;
    if (atyp == 1) len = 4;
    else if (atyp == 4) len = 16;
    else if (atyp == 3) {
        unsigned char l = 0;
        s.read_exact(&l, 1, dl);
        raw.push_back(static_cast<char>(l));
        len = l;
    } else {
        fail("bad socks address type " + std::to_string(atyp));
    }
    std::string rest(len + 2, '\0');
    s.read_exact(rest.data(), rest.size(), dl);
    raw += rest;
    std::size_t off = 0;
    parse_socks_addr(raw, off, host, port);
}

namespace {
class PrefixedStream final : public net::Stream {
public:
    PrefixedStream(StreamPtr inner, std::string prefix) : inner_(std::move(inner)), prefix_(std::move(prefix)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (pos_ < prefix_.size()) {
            std::size_t k = std::min(n, prefix_.size() - pos_);
            std::memcpy(buf, prefix_.data() + pos_, k);
            pos_ += k;
            if (pos_ == prefix_.size()) {
                prefix_.clear();
                pos_ = 0;
            }
            return k;
        }
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override { inner_->write_all(buf, n, dl); }
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    StreamPtr inner_;
    std::string prefix_;
    std::size_t pos_ = 0;
};
}  // namespace

StreamPtr prefixed_stream(StreamPtr inner, std::string prefix) {
    if (prefix.empty()) return inner;
    return std::make_unique<PrefixedStream>(std::move(inner), std::move(prefix));
}

std::string read_http_head(net::Stream& s, Deadline dl, std::string& rest, std::size_t limit) {
    std::string head;
    char buf[4096];
    std::size_t end;
    while ((end = head.find("\r\n\r\n")) == std::string::npos) {
        std::size_t got = s.read_some(buf, sizeof buf, dl);
        if (got == 0) fail("connection closed while reading HTTP response");
        head.append(buf, got);
        if (head.size() > limit) fail("HTTP response header too large");
    }
    rest = head.substr(end + 4);
    head.resize(end + 4);
    return head;
}

int http_status(const std::string& head) {
    if (head.size() < 12 || head.compare(0, 5, "HTTP/") != 0) return 0;
    const std::size_t sp = head.find(' ');
    if (sp == std::string::npos) return 0;
    try {
        return std::stoi(head.substr(sp + 1, 3));
    } catch (...) {
        return 0;
    }
}

net::DialOptions dial_options(const Opts& o) {
    net::DialOptions d = net::default_dial_options();
    const std::string v = lower(o.str("ip-version"));
    if (v == "ipv4" || v == "ipv4-prefer") d.network = net::Network::Tcp4;
    else if (v == "ipv6" || v == "ipv6-prefer") d.network = net::Network::Tcp6;
    if (!o.str("interface-name").empty()) d.interface_name = o.str("interface-name");
    return d;
}

StreamPtr dial_server(const std::string& host, std::uint16_t port, Deadline dl, const Opts& o) {
    net::DialOptions d = dial_options(o);
    try {
        return net::tcp_connect(host, port, dl, d);
    } catch (const NetError&) {
        // *-prefer falls back to the other family.
        const std::string v = lower(o.str("ip-version"));
        if (v != "ipv4-prefer" && v != "ipv6-prefer") throw;
        d.network = net::Network::Tcp;
        return net::tcp_connect(host, port, dl, d);
    }
}

UdpTarget open_udp_to(const std::string& host, std::uint16_t port, Deadline dl, const Opts& o) {
    net::DialOptions d = dial_options(o);
    auto ips = net::resolve_system(host, d.network, dl);
    if (ips.empty()) fail("cannot resolve " + host);
    const bool v6 = ips.front().find(':') != std::string::npos;
    UdpTarget t;
    t.conn = net::udp_open(v6, d);
    t.server = net::Endpoint{ips.front(), port};
    return t;
}

}  // namespace ms::proxy
