#include "proxy/protocols.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <functional>
#include <mutex>

#include "proxy/mux.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy {

namespace {

constexpr unsigned char kRelayVersion = 1;
constexpr unsigned char kRelayConnect = 1;
constexpr unsigned char kRelayUdp = 0x80;
constexpr unsigned char kFeatureAuth = 1;
constexpr unsigned char kFeatureAddr = 2;
constexpr unsigned char kFeatureNetwork = 4;

std::string relay_target(const std::string& host, std::uint16_t port) {
    if (host.empty() || port == 0) fail("gost-relay: invalid target address");
    return socks_addr(host, port);
}

void add_feature(std::string& out, unsigned char type, const std::string& payload) {
    if (payload.size() > 65535) fail("gost-relay: feature payload too large");
    out.push_back(static_cast<char>(type));
    put_be16(out, static_cast<std::uint16_t>(payload.size()));
    out += payload;
}

std::string relay_request(const Opts& opts, const std::string& target, bool udp) {
    std::string payload;
    const std::string username = opts.str("username"), password = opts.str("password");
    if (!username.empty() || !password.empty()) {
        if (username.size() > 255 || password.size() > 255) fail("gost-relay: username or password too long");
        std::string auth;
        auth.push_back(static_cast<char>(username.size()));
        auth += username;
        auth.push_back(static_cast<char>(password.size()));
        auth += password;
        add_feature(payload, kFeatureAuth, auth);
    }
    if (!target.empty()) add_feature(payload, kFeatureAddr, target);
    std::string network;
    put_be16(network, udp ? 1 : 0);
    add_feature(payload, kFeatureNetwork, network);
    if (payload.size() > 65535) fail("gost-relay: request feature list too large");

    std::string request;
    request.push_back(static_cast<char>(kRelayVersion));
    request.push_back(static_cast<char>(kRelayConnect | (udp ? kRelayUdp : 0)));
    put_be16(request, static_cast<std::uint16_t>(payload.size()));
    request += payload;
    return request;
}

void read_response(net::Stream& s, Deadline dl) {
    char header[4];
    s.read_exact(header, sizeof header, dl);
    if (static_cast<unsigned char>(header[0]) != kRelayVersion)
        fail("gost-relay: bad response version " + std::to_string(static_cast<unsigned char>(header[0])));
    const auto status = static_cast<unsigned char>(header[1]);
    const std::size_t n = be16(header + 2);
    if (status != 0) fail("gost-relay: connection failed with status " + std::to_string(status));
    std::string features(n, '\0');
    if (n) s.read_exact(features.data(), n, dl);
}

class GostRelayPacketConn final : public net::PacketConn {
public:
    using Open = std::function<StreamPtr(const net::Endpoint&, Deadline)>;
    GostRelayPacketConn(Open open, net::Network family) : open_(std::move(open)), family_(family) {}
    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        std::lock_guard lock(write_mu_);
        if (closed_) throw NetError(NetError::Kind::Closed, "gost-relay: UDP association closed");
        if (n > 65535) fail("gost-relay: UDP packet too large");
        if (!stream_) {
            if (to.host.empty() || to.port == 0) fail("gost-relay: invalid target address");
            // Mihomo resolves UDP targets before constructing the relay
            // association; TCP CONNECT still passes domain names through.
            auto ips = net::resolve_system(to.host, family_, dl);
            if (ips.empty()) throw NetError(NetError::Kind::Resolve, "gost-relay: UDP target has no IP address");
            target_ = {std::move(ips.front()), to.port};
            stream_ = open_(target_, dl);
            original_host_ = to.host;
        } else if ((to.host != original_host_ && to.host != target_.host) || to.port != target_.port) {
            fail("gost-relay: UDP association is bound to its initial destination");
        }
        std::string header;
        put_be16(header, static_cast<std::uint16_t>(n));
        stream_->write_all(header, dl);
        stream_->write_all(buf, n, dl);
    }
    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        if (closed_) throw NetError(NetError::Kind::Closed, "gost-relay: UDP association closed");
        if (!stream_) fail("gost-relay: UDP packet sent before receive");
        char header[2];
        stream_->read_exact(header, sizeof header, dl);
        const std::size_t length = be16(header);
        std::string packet(length, '\0');
        if (length) stream_->read_exact(packet.data(), length, dl);
        const std::size_t copied = std::min(n, packet.size());
        if (copied) std::memcpy(buf, packet.data(), copied);
        from = target_;
        return copied;
    }
    void close() override {
        std::lock_guard lock(write_mu_);
        if (closed_.exchange(true)) return;
        if (stream_) stream_->close();
    }

private:
    Open open_;
    net::Network family_;
    StreamPtr stream_;
    net::Endpoint target_;
    std::string original_host_;
    std::atomic<bool> closed_{false};
    std::mutex write_mu_;
};

class GostRelayOutbound final : public Outbound {
public:
    explicit GostRelayOutbound(const Opts& opts) : opts_(opts), udp_(opts.boolean("udp")), forward_(opts.boolean("forward")) {
        tls_ = parse_tls(opts_, opts_.str("server"), "sni");
        tls_.enabled = opts_.boolean("tls");
    }
    std::string type_name() const override { return "GostRelay"; }
    bool supports_udp() const override { return udp_; }
    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        auto stream = open_relay(false, forward_ ? std::string{} : relay_target(host, port), dl);
        return stream;
    }
    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp_) return Outbound::listen_packet(dl);
        const Opts opts = opts_;
        const TlsConfig tls = tls_;
        const std::string relay_server = server;
        const std::uint16_t relay_port = port;
        const bool mux = opts_.boolean("mux"), forward = forward_;
        return std::make_unique<GostRelayPacketConn>([opts, tls, relay_server, relay_port, mux, forward](
                                                        const net::Endpoint& target, Deadline packet_dl) {
            return open_relay_connection(opts, tls, relay_server, relay_port, mux, true,
                                         forward ? std::string{} : relay_target(target.host, target.port), packet_dl);
        }, dial_options(opts).network);
    }

private:
    StreamPtr open_relay(bool udp, const std::string& target, Deadline dl) {
        return open_relay_connection(opts_, tls_, server, port, opts_.boolean("mux"), udp, target, dl);
    }
    static StreamPtr open_relay_connection(const Opts& opts, const TlsConfig& tls, const std::string& server,
                                           std::uint16_t port, bool mux, bool udp, const std::string& target,
                                           Deadline dl) {
        auto stream = dial_server(server, port, dl, opts);
        if (tls.enabled) stream = tls_handshake(std::move(stream), tls, dl);
        if (mux) stream = smux_client(std::move(stream), 1, dl);
        stream->write_all(relay_request(opts, target, udp), dl);
        read_response(*stream, dl);
        return stream;
    }
    Opts opts_;
    TlsConfig tls_;
    bool udp_, forward_;
};

}  // namespace

OutboundPtr make_gost_relay(const Opts& o, std::string&) { return std::make_unique<GostRelayOutbound>(o); }

}  // namespace ms::proxy
