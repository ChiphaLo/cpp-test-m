// Inbound websocket server (service/server.go InitServer).
#pragma once

#include <memory>

#include "service/tls_server.hpp"
#include "service/ws.hpp"

namespace ms::service {

class Server {
public:
    // Uses the global configuration; `tls` is used when -mtls is on.
    explicit Server(std::shared_ptr<boost::asio::ssl::context> tls = nullptr, std::uint64_t max_connections = 32);
    ~Server();
    void start();  // throws on bind failure
    void stop();
    std::uint16_t port() const;

private:
    std::unique_ptr<WsListener> listener_;
};

// Removes a unix socket file left by an earlier run (CleanUpServer).
void cleanup_server();

}  // namespace ms::service
