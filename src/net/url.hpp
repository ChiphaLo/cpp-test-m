// A small URL parser covering what Go's net/url is used for in miaospeed.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace ms::net {

struct Url {
    std::string scheme;    // lower case
    std::string userinfo;  // raw "user:pass"
    std::string host;      // hostname without brackets, lower case
    std::string port;      // may be empty
    std::string path;      // raw path (may be empty)
    std::string query;     // raw query without '?'
    std::string fragment;

    static std::optional<Url> parse(const std::string& raw);

    // Port, or the scheme default (http/ws 80, https/wss 443); 0 if unknown.
    std::uint16_t port_or_default() const;
    // "host:port" with IPv6 brackets.
    std::string host_port() const;
    // Host header value: host plus port when explicit.
    std::string host_header() const;
    // Path + query as sent in a request line ("/" when empty).
    std::string request_target() const;
    std::string to_string() const;
};

std::string join_host_port(const std::string& host, std::uint16_t port);
// Splits "host:port" / "[v6]:port". Returns false on error.
bool split_host_port(const std::string& hp, std::string& host, std::string& port);
std::string url_query_escape(const std::string& s);
std::string url_unescape(const std::string& s);

}  // namespace ms::net
