#include "proxy/protocols.hpp"

#include "core/challenge.hpp"
#include "net/url.hpp"
#include "proxy/transport.hpp"

#ifndef MIAOSPEED_VERSION_STRING
#define MIAOSPEED_VERSION_STRING "4.6.X"
#endif

namespace ms::proxy {
namespace {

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

class TrustTunnelOutbound final : public Outbound {
public:
    std::string type_name() const override { return "TrustTunnel"; }

    StreamPtr dial(const std::string& host, std::uint16_t target_port, Deadline dl) override {
        auto tls = tls_config;
        StreamPtr conn = dial_server(server, port, dl, opts);
        conn = tls_handshake(std::move(conn), tls, dl);
        const std::string target = net::join_host_port(host, target_port);
        const std::string auth = "Basic " + core::base64_std(username + ":" + password);
        Headers headers = {
            {"user-agent", std::string(runtime_platform()) + " miaospeed/" + MIAOSPEED_VERSION_STRING},
            {"proxy-authorization", auth},
        };
        return h2_connect_client(std::move(conn), target, headers, dl);
    }

    Opts opts;
    TlsConfig tls_config;
    std::string username, password;
};

}  // namespace

OutboundPtr make_trusttunnel(const Opts& o, std::string& err) {
    if (o.boolean("quic")) {
        err = "trusttunnel: QUIC is not supported; use quic: false";
        return nullptr;
    }
    if (o.boolean("udp")) {
        err = "trusttunnel: UDP tunneling is not supported";
        return nullptr;
    }
    if (o.boolean("health-check") || o.integer("max-connections") != 0 ||
        o.integer("min-streams") != 0 || o.integer("max-streams") != 0) {
        err = "trusttunnel: connection pooling options are not supported yet";
        return nullptr;
    }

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
    outbound->tls_config = parse_tls(o, outbound->server, "sni");
    outbound->tls_config.enabled = true;  // TrustTunnel is always HTTPS.
    if (outbound->tls_config.alpn.empty()) outbound->tls_config.alpn = {"h2"};
    if (outbound->tls_config.alpn.size() != 1 || outbound->tls_config.alpn.front() != "h2") {
        err = "trusttunnel: this implementation requires ALPN h2 only";
        return nullptr;
    }
    return outbound;
}

}  // namespace ms::proxy
