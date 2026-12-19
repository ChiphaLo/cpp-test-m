// A minimal HTTP/3 client for XHTTP: requests on one QUIC connection,
// static-table-only QPACK, no server push. Built only with QUIC support.
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy {
struct QuicOptions;
}

namespace ms::proxy::xhttp::h3 {

struct Head {
    std::string method, authority, path;
    std::vector<std::pair<std::string, std::string>> headers;  // lower-case names
};

class Request {
public:
    virtual ~Request() = default;
    virtual void write(std::string_view data, Deadline dl) = 0;
    virtual void finish(Deadline dl) = 0;
    virtual int status(Deadline dl) = 0;
    virtual int status_now() const = 0;
    virtual std::size_t read(void* buf, std::size_t n, Deadline dl) = 0;
    virtual void close() = 0;
    virtual std::string remote_address() const = 0;
};

class Connection {
public:
    virtual ~Connection() = default;
    virtual bool usable() const = 0;
    // With `body`, the request is sent complete (HEADERS, DATA, FIN);
    // without, the caller streams the body and calls finish().
    virtual std::unique_ptr<Request> request(const Head& head, const std::optional<std::string>& body,
                                             Deadline dl) = 0;
};

// Encodes a request header section (QPACK, literal names, no Huffman).
std::string encode_headers(const Head& head);
// The :status of a response header section, 0 when it has none.
int decode_status(std::string_view section);

std::shared_ptr<Connection> connect(const Opts& opts, const std::string& server, std::uint16_t port,
                                    const TlsConfig& tls, std::chrono::seconds keep_alive, Deadline dl);
std::shared_ptr<Connection> connect(const Opts& opts, const QuicOptions& quic, Deadline dl);

}  // namespace ms::proxy::xhttp::h3
