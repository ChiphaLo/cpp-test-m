// HTTP/1.1 client over arbitrary dialers (vendors.RequestUnsafe & co).
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "net/stream.hpp"
#include "net/url.hpp"

namespace ms::net {

// Dials "host:port" for the given network (a proxy vendor or the system).
using Dialer = std::function<StreamPtr(const std::string& host, std::uint16_t port, Network, Deadline)>;

Dialer system_dialer();

using HeaderList = std::vector<std::pair<std::string, std::string>>;

struct HttpRequest {
    std::string method = "GET";
    std::string url;
    HeaderList headers;
    std::vector<std::pair<std::string, std::string>> cookies;
    std::string body;
    bool no_redirect = false;
    Network network = Network::Tcp;
    std::string sni;  // TLS ServerName override
};

struct CookieExpiry {
    static constexpr std::int64_t zero_unix_seconds = -62135596800LL;  // 0001-01-01 00:00:00 UTC
    std::int64_t unix_seconds = zero_unix_seconds;
    int nanosecond = 0;

    bool is_zero() const { return unix_seconds == zero_unix_seconds && nanosecond == 0; }
    std::string rfc3339() const;
    std::string to_string() const;
};

struct Cookie {
    std::string name, value, path, domain, raw_expires, raw;
    CookieExpiry expires;
    std::intptr_t max_age = 0;  // Go's native-sized int
    int same_site = 0;        // 0 = absent; 1 = default; 2 = lax; 3 = strict; 4 = none
    bool quoted = false, secure = false, http_only = false, partitioned = false;
    std::vector<std::string> unparsed;
};

struct HttpResponse {
    int status_code = 0;
    std::string status;  // "200 OK"
    std::string proto;   // "HTTP/1.1"
    HeaderList headers;  // canonicalised keys, in arrival order
    std::string body;
    std::vector<std::string> redirects;
    std::string final_url;

    std::string header(const std::string& name) const;
    std::vector<std::string> header_values(const std::string& name) const;
    std::vector<Cookie> cookies() const;
};

std::string canonical_header_key(const std::string& k);

// Decodes a gzip body (Go's transparent gzip support).
std::string gunzip(const std::string& in, std::size_t limit = 64u << 20);

// A single HTTP exchange on an open connection, with incremental body reads
// (used by the speed test).
class HttpConnection {
public:
    explicit HttpConnection(StreamPtr s, bool capture_trailers = false)
        : s_(std::move(s)), capture_trailers_(capture_trailers) {}

    void write_request(const std::string& method, const Url& u, const HeaderList& headers, const std::string& body,
                       Deadline dl, bool chunked_body = false);
    // Parses the status line and headers. Returns false if the connection
    // closed before any byte arrived.
    bool read_head(HttpResponse& resp, Deadline dl, bool head_request = false);
    // Reads up to n body bytes; 0 = end of body.
    std::size_t read_body(void* buf, std::size_t n, Deadline dl);
    std::string read_body_all(Deadline dl, std::size_t limit = 64u << 20);
    std::string trailer(const std::string& name) const;
    // Writes one chunk of a chunked request body ("" terminates).
    void write_chunk(const void* data, std::size_t n, Deadline dl);

    Stream& stream() { return *s_; }
    // Bytes already received but not consumed (e.g. the first response byte).
    bool has_buffered() const { return pos_ < buf_.size(); }

private:
    bool fill(Deadline dl);
    std::string read_line(Deadline dl);

    StreamPtr s_;
    std::string buf_;
    std::size_t pos_ = 0;
    // body framing
    enum class Framing { Length, Chunked, Close, None } framing_ = Framing::None;
    std::uint64_t remaining_ = 0;
    bool chunk_done_ = false;
    bool reading_trailers_ = false;
    bool capture_trailers_ = false;
    HeaderList trailers_;
};

// Opens a connection to the URL's host (TLS for https), honouring sni.
StreamPtr open_http_stream(const Dialer& dial, const Url& u, Network network, const std::string& sni, Deadline dl);

// Full request with redirect handling (max 64 recorded redirects, Go's
// CheckRedirect in vendors/commons.go). Throws NetError on failure.
HttpResponse http_request(const Dialer& dial, HttpRequest req, Deadline dl, std::size_t max_body = 64u << 20);

// A response whose body has not been read yet (speed tests). Redirects are
// followed like http_request (their bodies are discarded).
struct StreamingResponse {
    std::unique_ptr<HttpConnection> conn;
    HttpResponse head;  // body empty
};
// `body_writer`, when set, streams a chunked request body on the first hop
// and must finish it with write_chunk(nullptr, 0).
StreamingResponse http_open(const Dialer& dial, const HttpRequest& req, Deadline dl,
                            const std::function<void(HttpConnection&)>& body_writer = nullptr);

// Resolves a Location header against the request URL.
std::string resolve_reference(const Url& base, const std::string& loc);

}  // namespace ms::net
