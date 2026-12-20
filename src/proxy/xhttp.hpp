// XHTTP transport (mihomo transport/xhttp, Xray SplitHTTP): stream-one,
// stream-up and packet-up over HTTP/2, HTTP/1.1 or HTTP/3, with the
// request camouflage options (padding placements, session and sequence
// placements, uplink data placements, browser headers) and download-settings.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy::xhttp {

// "a-b" or "a" (mihomo xhttp.ParseRange); an empty string uses `fallback`.
struct Range {
    std::int64_t min = 0, max = 0;
    std::int64_t rand() const;
};
Range parse_range(const std::string& s, const std::string& fallback);

// Go's http.Header: canonical keys for set/get, raw keys kept as written.
class HeaderMap {
public:
    void set(const std::string& key, const std::string& value);
    void raw_set(const std::string& key, const std::string& value);
    void add(const std::string& key, const std::string& value);
    void del(const std::string& key);
    std::string get(const std::string& key) const;
    bool has(const std::string& key) const;
    const std::map<std::string, std::vector<std::string>>& entries() const { return h_; }

private:
    std::map<std::string, std::vector<std::string>> h_;
};
std::string canonical_header_key(std::string_view key);

// Default browser headers for a fetch() request (TryDefaultHeadersWith).
void apply_default_headers(HeaderMap& h);
// The HPACK/QPACK Huffman-coded length of `s`, in bytes.
std::size_t huffman_length(std::string_view s);
// x-padding-method: repeat-x or tokenish.
std::string generate_padding(const std::string& method, std::int64_t length);

struct Config {
    std::string host, path, mode;
    std::vector<std::pair<std::string, std::string>> headers;
    bool no_grpc_header = false;
    std::string x_padding_bytes;
    bool obfs_mode = false;
    std::string padding_key, padding_header, padding_placement, padding_method;
    std::string uplink_method;
    std::string session_placement, session_key, session_table, session_length;
    std::string seq_placement, seq_key;
    std::string uplink_data_placement, uplink_data_key, uplink_chunk_size;
    std::string sc_max_each_post_bytes, sc_min_posts_interval_ms;

    std::string normalized_path() const;
    std::string session_placement_n() const;
    std::string seq_placement_n() const;
    std::string data_placement_n() const;
    std::string session_key_n() const;
    std::string seq_key_n() const;
    std::string uplink_method_n() const;
    Range uplink_chunk_size_n() const;
};

// One HTTP request as the transport sends it.
struct Request {
    std::string method, authority, path;
    std::map<std::string, std::string> query;
    HeaderMap headers;
    enum class Body { None, Fixed, Streaming } body = Body::None;
    std::string fixed;
    std::string request_uri() const;
    std::string url() const;
};
std::string encode_query(const std::map<std::string, std::string>& q);

// Fills a stream-one/stream-up upload or a download GET (FillStreamRequest).
Request stream_request(const Config& c, const std::string& method, const std::string& session, bool has_body);
// Fills one packet-up POST (FillPacketRequest).
Request packet_request(const Config& c, const std::string& session, const std::string& seq, std::string_view data);
// Session id generator for session-table / session-length.
std::function<std::string()> session_generator(const Config& c);

enum class Version { H2, H1, H3 };

// Where requests of one direction go.
struct Endpoint {
    Opts opts;  // dialer options of the proxy (interface, ip-version ...)
    std::string server;
    std::uint16_t port = 0;
    TlsConfig tls;
    Version version = Version::H2;
    std::chrono::seconds keep_alive{0};  // 0 disables active maintenance
};

struct ReuseConfig {
    Range max_concurrency, max_connections, c_max_reuse_times, h_max_request_times, h_max_reusable_secs;
    std::int64_t h_keep_alive_period = 0;  // 0 means HTTP-version default; negative disables
};

struct Plan {
    std::string mode;  // effective mode
    Config upload;
    Endpoint up;
    std::optional<Config> download_cfg;
    std::optional<Endpoint> down;
    Range max_each_post, min_interval;
    std::optional<ReuseConfig> up_reuse, down_reuse;
};

// Parses `xhttp-opts` of a proxy map and checks it as mihomo's NewClient
// does. `tls` is the TLS configuration of the proxy.
// `server` and `port` are the dial target of the upload side.
Plan parse_plan(const Opts& proxy, const std::string& server, std::uint16_t port, const TlsConfig& tls);

// One client per outbound. A configured transport can serve multiple
// independently owned streams, with an independent pool for download-settings.
class Client {
public:
    explicit Client(Plan plan);
    ~Client();
    StreamPtr dial(Deadline dl) const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

// One-shot transport helper for callers that do not own a client.
StreamPtr dial(const Plan& plan, Deadline dl);

// Binary fixed-body POSTs used by Mekya. Select HTTP/2 (including h2c)
// or HTTP/1.1 from the proxy's ALPN and return a readable response body.
class PostClient {
public:
    struct Response {
        int status;
        StreamPtr body;
    };

    PostClient(Endpoint endpoint, std::size_t h2_pool_size);
    ~PostClient();
    Response post(const std::string& authority, const std::string& request_target,
                  const std::vector<std::pair<std::string, std::string>>& headers,
                  std::string body, Deadline dl);

private:
    struct State;
    std::unique_ptr<State> state_;
};
// Plain requests, one at a time, on a connection that is already open
// (HTTP/1.1 keep-alive, or HTTP/2 with prior knowledge). Used by
// TLSMirror's traffic generator and its enrolment request.
class RoundTripper {
public:
    virtual ~RoundTripper() = default;
    // Sends `r` and reads the whole response; returns the status. The
    // body is stored in `body` when it is not null.
    virtual int round_trip(const Request& r, std::string* body, Deadline dl) = 0;
};
std::unique_ptr<RoundTripper> make_round_tripper(StreamPtr conn, Version v, Deadline dl);

}  // namespace ms::proxy::xhttp
