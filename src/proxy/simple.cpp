// socks5, http and trojan outbounds (mihomo adapter/outbound/socks5.go,
// http.go, trojan.go).
#include <cstring>

#include "core/challenge.hpp"
#include "net/url.hpp"
#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "proxy/plugins.hpp"
#include "proxy/tls.hpp"
#include "proxy/transport.hpp"

namespace ms::proxy {

void fill_common(Outbound& ob, const Opts& o) {
    ob.name = o.str("name");
    // An outbound whose endpoints live elsewhere (WireGuard `peers`) may
    // have set its own representative server.
    if (const auto server = o.str("server"); !server.empty() || ob.server.empty()) ob.server = server;
    // A hopping outbound can supply a representative port for proxy_info().
    if (!ob.port) ob.port = static_cast<std::uint16_t>(o.integer("port"));
}

namespace {

// ----------------------------------------------------------------- SOCKS5

void socks5_command(net::Stream& s, const std::string& user, const std::string& pass, unsigned char cmd,
                    const std::string& host, std::uint16_t port, Deadline dl, std::string* bnd_host,
                    std::uint16_t* bnd_port) {
    const bool auth = !user.empty() || !pass.empty();
    std::string hello = auth ? std::string("\x05\x02\x00\x02", 4) : std::string("\x05\x01\x00", 3);
    s.write_all(hello, dl);
    unsigned char sel[2];
    s.read_exact(sel, 2, dl);
    if (sel[0] != 5) fail("socks5: bad version");
    if (sel[1] == 2) {
        std::string a;
        a.push_back(1);
        a.push_back(static_cast<char>(user.size()));
        a += user;
        a.push_back(static_cast<char>(pass.size()));
        a += pass;
        s.write_all(a, dl);
        unsigned char ar[2];
        s.read_exact(ar, 2, dl);
        if (ar[1] != 0) fail("socks5: authentication failed");
    } else if (sel[1] != 0) {
        fail("socks5: no acceptable authentication method");
    }
    std::string req("\x05", 1);
    req.push_back(static_cast<char>(cmd));
    req.push_back(0);
    req += socks_addr(host, port);
    s.write_all(req, dl);
    unsigned char rep[3];
    s.read_exact(rep, 3, dl);
    if (rep[1] != 0) fail("socks5: request rejected, code " + std::to_string(rep[1]));
    std::string bh;
    std::uint16_t bp = 0;
    read_socks_addr(s, dl, bh, bp);
    if (bnd_host) *bnd_host = bh;
    if (bnd_port) *bnd_port = bp;
}

class Socks5Udp final : public net::PacketConn {
public:
    Socks5Udp(StreamPtr ctrl, PacketConnPtr udp, net::Endpoint relay)
        : ctrl_(std::move(ctrl)), udp_(std::move(udp)), relay_(std::move(relay)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string pkt("\x00\x00\x00", 3);
        pkt += socks_addr(to.host, to.port);
        pkt.append(static_cast<const char*>(buf), n);
        udp_->send_to(pkt.data(), pkt.size(), relay_, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::string tmp;
        for (;;) {
            tmp.assign(65536, '\0');
            net::Endpoint src;
            std::size_t got = udp_->recv_from(tmp.data(), tmp.size(), src, dl);
            tmp.resize(got);
            std::size_t off = 3;
            if (got < 4 || tmp[2] != 0 || !parse_socks_addr(tmp, off, from.host, from.port)) continue;
            std::size_t k = std::min(n, got - off);
            std::memcpy(buf, tmp.data() + off, k);
            return k;
        }
    }
    void close() override {
        udp_->close();
        ctrl_->close();
    }

private:
    StreamPtr ctrl_;
    PacketConnPtr udp_;
    net::Endpoint relay_;
};

class Socks5Outbound final : public Outbound {
public:
    std::string type_name() const override { return "Socks5"; }
    bool supports_udp() const override { return udp; }
    StreamPtr open(Deadline dl) {
        StreamPtr s = dial_server(server, port, dl, opts);
        if (tls.enabled) s = tls_handshake(std::move(s), tls, dl);
        return s;
    }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        StreamPtr s = open(dl);
        socks5_command(*s, user, pass, 1, host, p, dl, nullptr, nullptr);
        return s;
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        StreamPtr ctrl = open(dl);
        std::string bh;
        std::uint16_t bp = 0;
        socks5_command(*ctrl, user, pass, 3, "0.0.0.0", 0, dl, &bh, &bp);
        if (bh.empty() || bh == "0.0.0.0" || bh == "::") bh = server;
        const bool v6 = bh.find(':') != std::string::npos;
        return std::make_unique<Socks5Udp>(std::move(ctrl), net::udp_open(v6), net::Endpoint{bh, bp});
    }
    Opts opts;
    std::string user, pass;
    TlsConfig tls;
    bool udp = false;
};

// ------------------------------------------------------------------- HTTP

class HttpOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Http"; }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        StreamPtr s = dial_server(server, port, dl, opts);
        if (tls.enabled) s = tls_handshake(std::move(s), tls, dl);
        const std::string target = net::join_host_port(host, p);
        std::string req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";
        bool has_ua = false;
        for (const auto& [k, v] : headers) {
            if (lower(k) == "user-agent") has_ua = true;
            req += k + ": " + v + "\r\n";
        }
        if (!has_ua) req += "User-Agent: Go-http-client/1.1\r\n";
        if (!user.empty() || !pass.empty())
            req += "Proxy-Authorization: Basic " + core::base64_std(user + ":" + pass) + "\r\n";
        req += "\r\n";
        s->write_all(req, dl);
        std::string rest;
        std::string head = read_http_head(*s, dl, rest);
        if (http_status(head) != 200) fail("http proxy: CONNECT failed: " + head.substr(0, head.find("\r\n")));
        return prefixed_stream(std::move(s), std::move(rest));
    }
    Opts opts;
    std::string user, pass;
    TlsConfig tls;
    std::vector<std::pair<std::string, std::string>> headers;
};

// ----------------------------------------------------------------- Trojan

class TrojanUdp final : public net::PacketConn {
public:
    explicit TrojanUdp(StreamPtr s) : s_(std::move(s)) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::string pkt = socks_addr(to.host, to.port);
        put_be16(pkt, static_cast<std::uint16_t>(n));
        pkt += "\r\n";
        pkt.append(static_cast<const char*>(buf), n);
        s_->write_all(pkt, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        read_socks_addr(*s_, dl, from.host, from.port);
        char lb[4];
        s_->read_exact(lb, 4, dl);
        const std::size_t len = be16(lb);
        std::string data(len, '\0');
        s_->read_exact(data.data(), len, dl);
        std::size_t k = std::min(n, len);
        std::memcpy(buf, data.data(), k);
        return k;
    }
    void close() override { s_->close(); }

private:
    StreamPtr s_;
};

// Sends the trojan request header together with the first payload.
class TrojanStream final : public EarlyStream {
public:
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }
    TrojanStream(StreamPtr inner, std::string header) : EarlyStream(std::move(inner)), header_(std::move(header)) {}
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        flush(dl);
        return inner_->read_some(buf, n, dl);
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (!header_.empty()) {
            header_.append(static_cast<const char*>(buf), n);
            std::string h;
            h.swap(header_);
            inner_->write_all(h, dl);
            return;
        }
        inner_->write_all(buf, n, dl);
    }

private:
    void flush(Deadline dl) {
        if (header_.empty()) return;
        std::string h;
        h.swap(header_);
        inner_->write_all(h, dl);
    }
    std::string header_;
};

class TrojanOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Trojan"; }
    bool supports_udp() const override { return udp; }
    StreamPtr open(Deadline dl) {
        StreamPtr s = open_transport(opts, server, port, tls, network, dl, true);
        if (!ss_method.empty()) s = ss_aead_stream(std::move(s), ss_method, ss_key);
        return s;
    }
    std::string header(unsigned char cmd, const std::string& host, std::uint16_t p) const {
        std::string h = crypto::hex(crypto::sha224(password));
        h += "\r\n";
        h.push_back(static_cast<char>(cmd));
        h += socks_addr(host, p);
        h += "\r\n";
        return h;
    }
    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        return std::make_unique<TrojanStream>(open(dl), header(1, host, p));
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) return Outbound::listen_packet(dl);
        StreamPtr s = open(dl);
        s->write_all(header(3, "0.0.0.0", 0), dl);
        return std::make_unique<TrojanUdp>(std::move(s));
    }
    Opts opts;
    std::string password, network, ss_method, ss_key;
    TlsConfig tls;
    bool udp = false;
};

}  // namespace

OutboundPtr make_socks5(const Opts& o, std::string& err) {
    auto ob = std::make_unique<Socks5Outbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->user = o.str("username");
    ob->pass = o.str("password");
    ob->tls = parse_tls(o, ob->server, "sni");
    ob->udp = o.boolean("udp");
    return ob;
}

OutboundPtr make_http(const Opts& o, std::string& err) {
    auto ob = std::make_unique<HttpOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->user = o.str("username");
    ob->pass = o.str("password");
    ob->tls = parse_tls(o, ob->server, "sni");
    for (const auto& [k, v] : o.map("headers")) ob->headers.emplace_back(k, v);
    return ob;
}

OutboundPtr make_trojan(const Opts& o, std::string& err) {
    auto ob = std::make_unique<TrojanOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    ob->password = o.str("password");
    ob->network = o.str("network");
    if (!known_network(ob->network)) {
        err = "trojan: unsupported network " + ob->network;
        return nullptr;
    }
    ob->tls = parse_tls(o, ob->server, "sni");
    ob->tls.enabled = true;
    if (!o.has("alpn")) {
        if (ob->network == "ws") ob->tls.alpn = {"http/1.1"};
        else if (ob->network == "grpc") ob->tls.alpn = {"h2"};
        else ob->tls.alpn = {"h2", "http/1.1"};
    }
    if (auto e = parse_tls_security(o, ob->tls, true); !e.empty()) {
        err = e;
        return nullptr;
    }
    ob->udp = o.boolean("udp");
    const Opts ss = o.sub("ss-opts");
    if (ss.valid() && ss.boolean("enabled")) {
        ob->ss_method = lower(ss.str("method", "aes-128-gcm"));
        if (ob->ss_method == "chacha20-ietf-poly1305") ob->ss_method = "chacha20-ietf-poly1305";
        const std::size_t kl = ob->ss_method == "aes-128-gcm" ? 16 : 32;
        ob->ss_key = crypto::evp_bytes_to_key(ss.str("password"), kl);
    }
    return ob;
}

}  // namespace ms::proxy
