// WebSocket connections (gorilla/websocket in upstream), built on
// Boost.Beast.
//
// Every connection owns one I/O thread that performs all socket work, so
// any thread may write while the session thread reads; writes are queued
// and sent in order, and write_text blocks until its frame is on the wire
// (like gorilla's WriteJSON behind a mutex).
#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/ssl/context.hpp>

namespace ms::service {

struct WsEnd {
    bool ended = false;
    bool peer_closed = false;  // a close frame arrived
    int close_code = 0;        // its status code (1005 when absent)
    std::string error;         // human readable reason
};

class WsConn {
public:
    virtual ~WsConn() = default;
    // Next data message (text or binary). std::nullopt once the connection
    // has ended (see end()). With a timeout, an expired wait ends the
    // connection like an expired read deadline in Go.
    virtual std::optional<std::string> read(std::optional<std::chrono::milliseconds> timeout = std::nullopt) = 0;
    virtual WsEnd end() const = 0;
    // Sends a text message; false when the connection is gone.
    virtual bool write_text(const std::string& msg,
                            std::chrono::milliseconds timeout = std::chrono::milliseconds(60000)) = 0;
    // Closes the socket without a close frame (gorilla Conn.Close).
    virtual void close() = 0;
    // Sends a close frame, then closes the socket.
    virtual void close_graceful(int code, const std::string& reason) = 0;
    virtual std::string remote() const = 0;

    // Keepalive of the reverse connector: ping every `interval`; the
    // connection ends when nothing (data or pong) arrived within `window`.
    virtual void start_keepalive(std::chrono::milliseconds interval, std::chrono::milliseconds window) = 0;
    // Called on the I/O thread for each ping received (pongs are automatic).
    virtual void on_ping(std::function<void()> cb) = 0;
};
using WsConnPtr = std::shared_ptr<WsConn>;

// ------------------------------------------------------------------ server --

struct ListenerOptions {
    std::string binder;                              // "host:port" or "/path/to/unix.sock"
    std::shared_ptr<boost::asio::ssl::context> tls;  // TCP only; null = plain
    // Peer ip (as net.SplitHostPort would give it, "" when unknown) -> allowed?
    std::function<bool(const std::string& ip)> allow;
    // Called on its own thread for every completed upgrade.
    std::function<void(WsConnPtr conn, const std::string& path)> on_upgrade;
    std::uint64_t max_connections = 0;  // 0 = unlimited; includes pending handshakes
};

class WsListener {
public:
    explicit WsListener(ListenerOptions opt);
    ~WsListener();
    // Binds and starts accepting. Throws std::runtime_error on failure.
    void start();
    void stop();
    // The bound TCP port (0 for unix sockets).
    std::uint16_t port() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ------------------------------------------------------------------ client --

struct DialResult {
    WsConnPtr conn;
    int http_status = 0;  // set when the server answered without upgrading
    std::string error;
};

// Dials ws:// or wss:// like gorilla's Dialer (no proxy). For wss the
// certificate is verified against the system roots and the bundled CA list.
DialResult ws_dial(const std::string& url, std::chrono::milliseconds timeout);

// Test hook: extra trusted roots for wss dialing (PEM).
void ws_add_trusted_pem(const std::string& pem);

}  // namespace ms::service
