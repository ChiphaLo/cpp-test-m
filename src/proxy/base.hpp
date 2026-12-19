// Proxy outbounds: the C++ counterpart of mihomo's adapter/outbound, which
// upstream miaospeed compiles in as a Go library. Every protocol is
// implemented natively; there is no external process.
//
// Connections are blocking Streams with deadlines (see net/stream.hpp).
// A protocol is a Stream wrapper over a transport, which is a Stream
// wrapper over TCP (or a QUIC stream, or a userspace TCP stack), so the
// layers compose the way net.Conn wrappers do in Go.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "net/stream.hpp"

namespace ms::proxy {

using net::Deadline;
using net::NetError;
using net::PacketConnPtr;
using net::StreamPtr;

[[noreturn]] void fail(const std::string& what);

class Outbound {
public:
    virtual ~Outbound() = default;
    // mihomo's AdapterType string, e.g. "Shadowsocks", "Vmess".
    virtual std::string type_name() const = 0;
    virtual StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) = 0;
    // A packet connection through the proxy; packets are addressed per call.
    virtual PacketConnPtr listen_packet(Deadline dl);
    virtual bool supports_udp() const { return false; }

    std::string name;
    std::string server;
    std::uint16_t port = 0;
    std::string addr() const;  // net.JoinHostPort(server, port)
};
using OutboundPtr = std::unique_ptr<Outbound>;

// Typed access to a mihomo proxy map (the `proxy:"..."` struct tags), with
// mihomo's weakly typed decoding: "true"/1 are booleans, "443" is a number.
class Opts {
public:
    Opts() = default;
    explicit Opts(YAML::Node n) : n_(std::move(n)) {}
    bool valid() const { return n_ && n_.IsMap(); }
    bool has(const char* key) const;
    std::string str(const char* key, const std::string& def = {}) const;
    bool boolean(const char* key, bool def = false) const;
    std::int64_t integer(const char* key, std::int64_t def = 0) const;
    double number(const char* key, double def = 0) const;
    // A YAML sequence of scalars, or a single scalar as a one-element list.
    std::vector<std::string> list(const char* key) const;
    std::map<std::string, std::string> map(const char* key) const;
    // Header maps whose values may be lists (ws-opts.headers, http-opts.headers).
    std::vector<std::pair<std::string, std::string>> headers(const char* key) const;
    Opts sub(const char* key) const;
    const YAML::Node& node() const { return n_; }

private:
    YAML::Node n_;
};

// Builds the outbound described by a mihomo proxy map. Returns nullptr and
// sets `err` when the protocol or its options are unsupported.
OutboundPtr make_outbound(const YAML::Node& node, std::string& err);

// ---------------------------------------------------------------- helpers

// SOCKS address encoding (ATYP | addr | port), shared by several protocols.
std::string socks_addr(const std::string& host, std::uint16_t port);
// Parses a SOCKS address from `data` at `off`; advances `off`.
bool parse_socks_addr(const std::string& data, std::size_t& off, std::string& host, std::uint16_t& port);
// Reads a SOCKS address from a stream.
void read_socks_addr(net::Stream& s, Deadline dl, std::string& host, std::uint16_t& port);

// A stream that first returns already-read bytes, then reads the inner stream.
StreamPtr prefixed_stream(StreamPtr inner, std::string prefix);

// A stream whose first write is delayed and merged with a header produced
// lazily: many protocols send their request header together with the first
// payload (DialEarlyConn in sing).
class EarlyStream : public net::Stream {
public:
    explicit EarlyStream(StreamPtr inner) : inner_(std::move(inner)) {}
    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }

protected:
    StreamPtr inner_;
};

// Reads an HTTP/1.x response header (up to and including CRLFCRLF).
// Returns the header text; any bytes read past it are left in `rest`.
std::string read_http_head(net::Stream& s, Deadline dl, std::string& rest, std::size_t limit = 65536);
int http_status(const std::string& head);

// Opens a TCP connection to the proxy server (mihomo's dialer). The
// `-interface` option and IPv4/IPv6 preference (`ip-version`) apply.
StreamPtr dial_server(const std::string& host, std::uint16_t port, Deadline dl, const Opts& o = {});
// A UDP socket aimed at the proxy server; resolves the address once.
struct UdpTarget {
    PacketConnPtr conn;
    net::Endpoint server;
};
UdpTarget open_udp_to(const std::string& host, std::uint16_t port, Deadline dl, const Opts& o = {});
// The dialer settings of a proxy map (ip-version, interface-name).
net::DialOptions dial_options(const Opts& o);

std::string lower(std::string s);
std::uint16_t be16(const char* p);
std::uint32_t be32(const char* p);
std::uint64_t be64(const char* p);
void put_be16(std::string& s, std::uint16_t v);
void put_be32(std::string& s, std::uint32_t v);
void put_be64(std::string& s, std::uint64_t v);

// Protocol constructors, one per mihomo `type` (see registry.cpp).
using Builder = std::function<OutboundPtr(const Opts&, std::string& err)>;

}  // namespace ms::proxy
