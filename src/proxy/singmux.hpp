// sing-mux (github.com/metacubex/sing-mux v0.3.12), the `smux` option that
// mihomo's adapter/parser.go applies to any proxy type: a session runs over
// one connection to sp.mux.sing-box.arpa:444 through the wrapped proxy and
// carries streams with smux, yamux or HTTP/2 ("h2mux") framing.
//
// An outbound can pool these sessions when its carrier supports cooperative
// reads. Unmarked carrier stacks use independent sessions.
#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "proxy/base.hpp"

namespace ms::proxy::singmux {

enum Protocol : std::uint8_t { kSmux = 0, kYamux = 1, kH2mux = 2 };

constexpr const char* kDestinationHost = "sp.mux.sing-box.arpa";
constexpr std::uint16_t kDestinationPort = 444;
constexpr const char* kBrutalExchangeDomain = "_BrutalBwExchange";
constexpr int kFirstPaddings = 16;

struct Options {
    Protocol protocol = kH2mux;
    bool padding = false;
    bool only_tcp = false;
    bool brutal = false;
    std::uint64_t brutal_up = 0;    // bytes per second (SendBPS)
    std::uint64_t brutal_down = 0;  // bytes per second (ReceiveBPS)
    std::int64_t max_connections = 0, min_streams = 0, max_streams = 0;
};
// Reads mihomo's SingMuxOption. Throws on an unknown protocol.
Options parse_options(const Opts& smux);
// mihomo's utils.StringToBps.
std::uint64_t string_to_bps(const std::string& text);

// The session preface (protocol.go EncodeRequest): version 0 is
// [0, protocol]; with padding, version 1 adds a flag, a big-endian length
// and that many zero bytes.
std::string session_request(Protocol protocol, bool padding, std::size_t padding_len);

// Prepends `request` to the first write (protocolConn).
StreamPtr protocol_stream(StreamPtr inner, std::string request);
// paddingConn: the first 16 writes and reads in each direction carry
// [u16 data length][u16 padding length] data, then that many zero bytes.
// `padding_len` returns the padding for each write (256 + rand(512) when
// not set).
StreamPtr padding_stream(StreamPtr inner, std::function<std::size_t()> padding_len = {});

// A client session over `carrier`. Streams are driven by the calls made on
// them: whichever call needs data reads the carrier and dispatches frames.
class Session {
public:
    explicit Session(StreamPtr carrier) : carrier_(std::move(carrier)) {}
    virtual ~Session() = default;
    virtual std::uint32_t open(Deadline dl) = 0;
    virtual std::size_t read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) = 0;
    virtual void write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) = 0;
    // Ends one stream (smux FIN, yamux FIN, HTTP/2 RST_STREAM).
    virtual void close_stream(std::uint32_t id, Deadline dl) = 0;
    virtual void close() { carrier_->close(); }
    virtual std::string remote_address() const { return carrier_->remote_address(); }
    virtual void interrupt(std::uint32_t) {}

    // Driver API: these calls run exclusively on the session owner; the
    // nonwaiting forms must not call pump, even when a window is exhausted.
    virtual void pump(Deadline dl) = 0;
    virtual std::optional<std::size_t> try_read(std::uint32_t id, void* buf, std::size_t n, Deadline dl) = 0;
    virtual std::size_t try_write(std::uint32_t id, const void* buf, std::size_t n, Deadline dl) = 0;
    virtual bool can_open() const = 0;
    virtual bool alive() const = 0;
    virtual bool can_pump() const { return true; }

protected:
    StreamPtr carrier_;
};
using SessionPtr = std::shared_ptr<Session>;

SessionPtr client_session(Protocol protocol, StreamPtr carrier, Deadline dl);

// A stream of `session`; closing it closes the whole session when `owner`.
StreamPtr session_stream(SessionPtr session, std::uint32_t id, bool owner);
// clientConn: the TCP stream request (u16 flags 0, SOCKS address) goes out
// with the first write, and the first read takes the status response.
StreamPtr tcp_request_stream(StreamPtr stream, std::string destination);
// clientPacketAddrConn: UDP with a SOCKS address on every packet.
PacketConnPtr packet_addr_conn(StreamPtr stream);
// Brutal bandwidth exchange; returns the server's receive rate.
std::uint64_t brutal_exchange(const SessionPtr& session, std::uint64_t receive_bps, Deadline dl);

// Wraps `inner` as mihomo's NewSingMux does.
OutboundPtr wrap(OutboundPtr inner, const Options& options);

}  // namespace ms::proxy::singmux
