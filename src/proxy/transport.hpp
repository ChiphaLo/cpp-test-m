// Stream transports layered under the proxy protocols (mihomo
// transport/vmess, transport/gun, transport/xhttp ...): WebSocket (with
// early data and the v2ray HTTP upgrade variant), HTTP/1.1 header
// obfuscation, HTTP/2 and gRPC ("gun").
#pragma once

#include <string>
#include <utility>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy {

using Headers = std::vector<std::pair<std::string, std::string>>;

struct WsOptions {
    std::string host;  // Host header (defaults to the server address)
    std::string port;
    std::string path = "/";
    Headers headers;
    int max_early_data = 0;
    std::string early_data_header;  // empty: early data appended to the path
    bool v2ray_http_upgrade = false;
    bool v2ray_http_upgrade_fast_open = false;
};
// Reads mihomo's ws-opts (path, headers, max-early-data,
// early-data-header-name, v2ray-http-upgrade, v2ray-http-upgrade-fast-open).
WsOptions parse_ws_opts(const Opts& o, const std::string& server, std::uint16_t port);
// Performs the upgrade lazily when early data is configured, otherwise now.
StreamPtr ws_client(StreamPtr s, WsOptions opt, Deadline dl);

struct HttpObfsOptions {
    std::string method = "GET";
    std::vector<std::string> paths{"/"};
    Headers headers;
    std::string host;
};
HttpObfsOptions parse_http_opts(const Opts& o, const std::string& server);
StreamPtr http_obfs_client(StreamPtr s, HttpObfsOptions opt);

struct H2Options {
    std::vector<std::string> hosts;
    std::string path = "/";
};
// vmess/vless `network: h2`: one HTTP/2 PUT stream carries the bytes.
StreamPtr h2_client(StreamPtr tls, const H2Options& opt, Deadline dl);
// HTTP/2 CONNECT tunnel, used by TrustTunnel.
StreamPtr h2_connect_client(StreamPtr tls, const std::string& target, const Headers& headers, Deadline dl);
// XHTTP split-stream transport: download GET plus upload POST over separate H2 sessions.
StreamPtr xhttp_stream_up(StreamPtr upload_tls, StreamPtr download_tls, const Opts& xhttp_opts,
                          const TlsConfig& tls, const std::string& server, Deadline dl);
StreamPtr xhttp_packet_up(StreamPtr download_tls, const std::function<StreamPtr(Deadline)>& dial_tls,
                          const Opts& xhttp_opts, const TlsConfig& tls,
                          const std::string& server, Deadline dl);

struct GrpcOptions {
    std::string service_name = "GunService";
    std::string host;
    std::string user_agent;
    bool ping = false;
};
GrpcOptions parse_grpc_opts(const Opts& o, const std::string& sni);
// gRPC "gun" tunnel: POST /<service>/Tun with protobuf-framed chunks.
StreamPtr grpc_client(StreamPtr tls, const GrpcOptions& opt, Deadline dl);

// Applies a mihomo `network` transport (ws, http, h2, grpc, xhttp) over a
// stream that already went through TLS when the protocol uses it.
// Returns nullptr and sets err for an unknown network.
StreamPtr apply_network(StreamPtr s, const Opts& o, const std::string& network, const TlsConfig& tls,
                        const std::string& server, std::uint16_t port, Deadline dl, bool ws_host_is_sni = false);
bool known_network(const std::string& network);

// Opens server → TLS (when enabled) → network transport. The common path of
// vmess, vless and trojan.
StreamPtr open_transport(const Opts& o, const std::string& server, std::uint16_t port, TlsConfig tls,
                         const std::string& network, Deadline dl, bool ws_host_is_sni = false);

}  // namespace ms::proxy
