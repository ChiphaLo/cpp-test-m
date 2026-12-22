// Byte streams with deadlines.
//
// Go code in miaospeed is written against net.Conn with deadlines and
// context cancellation. The C++ port keeps that style: every Stream call
// takes an absolute deadline and throws NetError on timeout/failure. TCP
// streams are backed by Boost.Asio (each connection owns a tiny io_context
// which is run only for the duration of a call), so streams can be layered
// freely: TLS over a proxy tunnel over TCP, and so on.
#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace ms::net {

using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

inline Deadline after(std::chrono::milliseconds ms) { return Clock::now() + ms; }
inline Deadline after_ms(std::int64_t ms) { return Clock::now() + std::chrono::milliseconds(ms); }

class NetError : public std::runtime_error {
public:
    enum class Kind { Timeout, Closed, Refused, Resolve, Protocol, Other };
    NetError(Kind k, const std::string& what) : std::runtime_error(what), kind_(k) {}
    Kind kind() const { return kind_; }
    bool timeout() const { return kind_ == Kind::Timeout; }

private:
    Kind kind_;
};

enum class Network { Tcp, Tcp6, Tcp4 };

class Stream {
public:
    virtual ~Stream() = default;
    // Reads at most n bytes; returns 0 on orderly EOF.
    virtual std::size_t read_some(void* buf, std::size_t n, Deadline dl) = 0;
    virtual void write_all(const void* buf, std::size_t n, Deadline dl) = 0;
    virtual void close() = 0;
    // Address of the remote peer as seen by this hop ("ip:port"), if known.
    virtual std::string remote_address() const { return {}; }
    // Safe from any thread: makes a read that is waiting now, or the next
    // read, end early with a Timeout error ("interrupted") instead of data.
    // Streams that cannot do this ignore it.
    virtual void interrupt() {}
    // Opt-in for an I/O owner that services writes on the same thread while
    // a read is waiting at its innermost transport. It is not a promise of
    // thread safety. Only forward this through layers whose write path can
    // run while a read has suspended at the transport boundary.
    virtual bool cooperative_reads() const { return false; }

    void write_all(const std::string& s, Deadline dl) { write_all(s.data(), s.size(), dl); }
    // Reads exactly n bytes or throws.
    void read_exact(void* buf, std::size_t n, Deadline dl);
    // Reads until EOF (or limit / deadline). With `timeout_ok`, a timeout
    // ends the read and returns what was received (NetCat semantics).
    std::string read_all(Deadline dl, std::size_t limit = SIZE_MAX, bool timeout_ok = false);
};
using StreamPtr = std::unique_ptr<Stream>;

// Invokes callback at cooperative transport wait points without unwinding
// a read that may already have consumed part of an authenticated record.
// The callback runs on the reading thread, with recursive dispatch disabled.
class ReadCooperation {
public:
    explicit ReadCooperation(std::function<void()> callback);
    ~ReadCooperation();
    // Whether reads on this thread call back between waits.
    static bool active();
    ReadCooperation(const ReadCooperation&) = delete;
    ReadCooperation& operator=(const ReadCooperation&) = delete;

private:
    std::function<void()> callback_;
    const std::function<void()>* previous_;
};

struct Endpoint {
    std::string host;
    std::uint16_t port = 0;
};

class PacketConn {
public:
    virtual ~PacketConn() = default;
    virtual void send_to(const void* buf, std::size_t n, const Endpoint& to, Deadline dl) = 0;
    // Returns bytes received and fills `from` with the sender ("ip", port).
    virtual std::size_t recv_from(void* buf, std::size_t n, Endpoint& from, Deadline dl) = 0;
    // A datagram that is already queued, without waiting: false if none is
    // (or if this connection cannot tell). Lets a reader drain a burst.
    virtual bool try_recv_from(void*, std::size_t, std::size_t&, Endpoint&) { return false; }
    // Raises the kernel's receive and send buffers to at least `bytes` where
    // it can (quic-go's setReceiveBuffer/setSendBuffer); no-op otherwise.
    virtual void grow_buffers(std::size_t) {}
    virtual void close() = 0;
    // Local address as seen by the peer side of this hop.
    virtual Endpoint local_endpoint() const { return {}; }
    // As Stream::interrupt, for recv_from.
    virtual void interrupt() {}
};
using PacketConnPtr = std::unique_ptr<PacketConn>;

struct DialOptions {
    Network network = Network::Tcp;
    std::string interface_name;  // bind to this interface's address (-interface)
};

// Resolves `host` (literal IPs pass through) with the system resolver.
std::vector<std::string> resolve_system(const std::string& host, Network network, Deadline dl);

// Direct TCP connection (utils.DialContext).
StreamPtr tcp_connect(const std::string& host, std::uint16_t port, Deadline dl, const DialOptions& opt = {});

// Direct UDP socket. `v6` selects the address family.
PacketConnPtr udp_open(bool v6, const DialOptions& opt = {});

// Global dial options configured from the CLI (-interface).
DialOptions& default_dial_options();

// Validates that an interface exists and has an address (utils.ValidateNetworkInterface).
bool validate_network_interface(const std::string& name, std::string& err);

}  // namespace ms::net
