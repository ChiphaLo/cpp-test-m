// TrustTunnel (mihomo adapter/outbound/trusttunnel.go, transport/trusttunnel):
// HTTP CONNECT over HTTP/2 on TLS, or over HTTP/3 with `quic: true`, with
// Basic proxy authorization. A CONNECT to the magic authority "_udp2"
// carries UDP packets framed as
//   client: [u32 length][16 source ip][u16 port][16 destination ip][u16 port]
//           [u8 app name length][app name][payload]
//   server: [u32 length][16 source ip][u16 port][16 destination ip][u16 port]
//           [payload]
// where addresses are IPv6, or IPv4 in the last four bytes of zeros, and
// the length counts everything after itself.
//
// H2 and H3 pool connections (max-connections, min-streams, max-streams)
// and optionally send authenticated _check requests.
#include "proxy/protocols.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstring>

#include "core/challenge.hpp"
#include "net/dns.hpp"
#include "net/url.hpp"
#include "proxy/transport.hpp"
#include "proxy/trusttunnel_h2.hpp"
#ifdef MIAOSPEED_HAVE_QUIC
#include "proxy/trusttunnel_h3.hpp"
#endif

#ifndef MIAOSPEED_VERSION_STRING
#define MIAOSPEED_VERSION_STRING "4.6.X"
#endif

namespace ms::proxy {
namespace {

constexpr const char* kUdpMagic = "_udp2";
constexpr const char* kAppName = "miaospeed";
constexpr std::size_t kAddressHeader = 16 + 2 + 16 + 2;

const char* runtime_platform() {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "darwin";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

// buildPaddingIP / parse16BytesIP.
std::string padded_ip(const std::string& ip) {
    std::string out(16, '\0');
    if (inet_pton(AF_INET6, ip.c_str(), out.data()) == 1) return out;
    if (inet_pton(AF_INET, ip.c_str(), out.data() + 12) == 1) return out;
    fail("trusttunnel: only support IP");
}

std::string unpadded_ip(const char* p) {
    static const char zeros[12] = {};
    char text[INET6_ADDRSTRLEN];
    const bool loopback6 = p[12] == 0 && p[13] == 0 && p[14] == 0 && p[15] == 1;
    if (std::memcmp(p, zeros, 12) == 0 && !loopback6) inet_ntop(AF_INET, p + 12, text, sizeof text);
    else inet_ntop(AF_INET6, p, text, sizeof text);
    return text;
}

class Packets final : public net::PacketConn {
public:
    explicit Packets(StreamPtr s) : s_(std::move(s)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (closed_) throw NetError(NetError::Kind::Closed, "trusttunnel: closed");
        if (n > 65535) fail("trusttunnel: UDP datagram too large");
        std::string ip = to.host;
        if (ip.size() > 2 && ip.front() == '[') ip = ip.substr(1, ip.size() - 2);
        if (!net::is_ip_literal(ip)) {
            const auto ips = net::resolve_system(ip, net::Network::Tcp, dl);
            if (ips.empty()) throw NetError(NetError::Kind::Resolve, "can't resolve ip: " + to.host);
            ip = ips.front();
        }
        const std::string app(kAppName);
        std::string frame;
        put_be32(frame, static_cast<std::uint32_t>(kAddressHeader + 1 + app.size() + n));
        frame.append(18, '\0');  // source address and port: unknown
        frame += padded_ip(ip);
        put_be16(frame, to.port);
        frame += static_cast<char>(app.size());
        frame += app;
        frame.append(static_cast<const char*>(buf), n);
        s_->write_all(frame, dl);
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::lock_guard lock(read_mu_);
        if (closed_) throw NetError(NetError::Kind::Closed, "trusttunnel: closed");
        // The datagram may span several HTTP DATA frames. A timeout does
        // not discard a header or payload prefix already read.
        fill(4, dl);
        const auto length = be32(rx_.data());
        if (length < kAddressHeader || length - kAddressHeader > (1u << 20))
            fail("trusttunnel: invalid udp length: " + std::to_string(length));
        fill(4 + length, dl);
        from.host = unpadded_ip(rx_.data() + 4);
        from.port = be16(rx_.data() + 4 + 16);
        const auto copied = rx_.copy(static_cast<char*>(buf), std::min(n, static_cast<std::size_t>(length - kAddressHeader)),
                                     4 + kAddressHeader);
        rx_.clear();
        return copied;
    }

    void close() override {
        if (!closed_.exchange(true)) s_->close();
    }
    void interrupt() override { s_->interrupt(); }

private:
    void fill(std::size_t end, Deadline dl) {
        while (rx_.size() < end) {
            char buf[8192];
            const auto got = s_->read_some(buf, std::min(sizeof buf, end - rx_.size()), dl);
            if (!got) throw NetError(NetError::Kind::Closed, "trusttunnel: closed UDP stream");
            rx_.append(buf, got);
        }
    }
    StreamPtr s_;
    std::string rx_;
    std::atomic<bool> closed_{false};
    std::mutex read_mu_;
};

class TrustTunnelOutbound final : public Outbound {
public:
    std::string type_name() const override { return "TrustTunnel"; }
    bool supports_udp() const override { return udp; }

    StreamPtr dial(const std::string& host, std::uint16_t target_port, Deadline dl) override {
        return open(net::join_host_port(host, target_port),
                    std::string(runtime_platform()) + " miaospeed/" + MIAOSPEED_VERSION_STRING, dl);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        return std::make_unique<Packets>(open(kUdpMagic, std::string(runtime_platform()) + " " + kUdpMagic, dl));
    }

    Opts opts;
    TlsConfig tls_config;
    std::string username, password;
    bool udp = false, quic = false, health_check = false;
    std::unique_ptr<trusttunnel::H2Pool> h2_pool;
#ifdef MIAOSPEED_HAVE_QUIC
    std::unique_ptr<QuicOptions> quic_options;
    std::unique_ptr<trusttunnel::H3Pool> h3_pool;
#endif

private:
    std::string auth() const { return "Basic " + core::base64_std(username + ":" + password); }

    StreamPtr open(const std::string& authority, const std::string& user_agent, Deadline dl) {
#ifdef MIAOSPEED_HAVE_QUIC
        if (quic) {
            return h3_pool->open(authority, user_agent, dl, [&] {
                auto q = quic_connect(opts, *quic_options, dl);
                return std::make_shared<trusttunnel::H3Session>(std::move(q), runtime_platform(), auth(), health_check, dl);
            });
        }
#endif
        return h2_pool->open(authority, user_agent, dl, [&] {
            auto conn = tls_handshake(dial_server(server, port, dl, opts), tls_config, dl);
            // mihomo's TrustTunnel listener can run HTTP/2 directly over
            // TLS even when no ALPN was negotiated.
            return std::make_shared<trusttunnel::H2Session>(std::move(conn), runtime_platform(), auth(), health_check);
        });
    }
};

}  // namespace

OutboundPtr make_trusttunnel(const Opts& o, std::string& err) {
    auto outbound = std::make_unique<TrustTunnelOutbound>();
    outbound->opts = o;
    outbound->server = o.str("server");
    const auto raw_port = o.integer("port");
    if (outbound->server.empty() || raw_port < 1 || raw_port > 65535) {
        err = "trusttunnel: server and a valid port are required";
        return nullptr;
    }
    outbound->port = static_cast<std::uint16_t>(raw_port);
    outbound->username = o.str("username");
    outbound->password = o.str("password");
    outbound->udp = o.boolean("udp");
    outbound->quic = o.boolean("quic");
    outbound->health_check = o.boolean("health-check");
    try {
        outbound->tls_config = parse_tls(o, outbound->server, "sni");
        outbound->tls_config.enabled = true;  // TrustTunnel is always HTTPS.
        auto& alpn = outbound->tls_config.alpn;
        const char* want = outbound->quic ? "h3" : "h2";
        if (alpn.empty()) alpn = {want};
        else if (std::find(alpn.begin(), alpn.end(), want) == alpn.end())
            fail(std::string("require alpn ") + want);
        if (outbound->quic) {
#ifdef MIAOSPEED_HAVE_QUIC
            outbound->quic_options = std::make_unique<QuicOptions>(o);
            outbound->quic_options->alpn = alpn;
            outbound->quic_options->incremental_uni = true;
            // mihomo's TrustTunnel quic.Config under http3.Transport: Chrome's
            // 128 KiB initial stream window, a 74 s idle timeout, no DATAGRAMs.
            outbound->quic_options->initial_rx_stream_window = 131072;
            outbound->quic_options->idle_timeout_ms = 74000;
            outbound->quic_options->max_datagram_frame = 0;
            outbound->h3_pool = std::make_unique<trusttunnel::H3Pool>(o);
            const auto cc = o.str("congestion-controller");
            outbound->quic_options->congestion =
                cc == "new_reno" ? "reno" : cc == "bbr" || cc == "bbr_meta_v1" || cc == "bbr_meta_v2" ? "bbr" : "cubic";
#else
            fail("TrustTunnel QUIC requires a build with MIAOSPEED_WITH_QUIC=ON");
#endif
        } else {
            outbound->h2_pool = std::make_unique<trusttunnel::H2Pool>(o);
        }
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }
    return outbound;
}

}  // namespace ms::proxy
