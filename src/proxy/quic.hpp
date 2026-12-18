// A client QUIC connection, driven synchronously by the caller's deadline.
#pragma once

#include <string_view>

#include "proxy/base.hpp"

namespace ms::proxy {

// A single logical QUIC path can be reached via several forwarded UDP ports.
// The sorted, unique port list is shared across independent sessions.
struct QuicPorts {
    std::vector<std::uint16_t> ports;
    std::chrono::seconds min_interval{30}, max_interval{30};
    std::uint16_t pick(std::uint16_t previous = 0) const;
    net::Clock::duration interval() const;
};

struct QuicOptions {
    explicit QuicOptions(const Opts& o);
    std::vector<std::string> alpn{"h3"};
    std::string congestion = "cubic";
    std::string pin;
    bool disable_sni = false;
    std::shared_ptr<const QuicPorts> hopping;
    // Advertised max_datagram_frame_size. Hysteria v1 servers (quic-go
    // 0.34) fragment UDP replies only past this, not past the packet size.
    std::uint64_t max_datagram_frame = 65535;
    std::function<std::string(std::string_view)> encode_packet, decode_packet;
};

unsigned quic_uint_option(const Opts& o, const char* key);

class QuicSession {
public:
    virtual ~QuicSession() = default;
    // For a complete request, put FIN on its last STREAM frame. Sending a
    // separate empty FIN can race HTTP/3 STOP_SENDING from the server.
    virtual StreamPtr open_bidi(Deadline dl, std::string_view complete_request = {}) = 0;
    virtual std::int64_t open_uni(Deadline dl) = 0;
    virtual void write_uni(std::int64_t id, std::string_view data, bool fin, Deadline dl) = 0;
    // One complete, FIN-terminated server-initiated unidirectional stream.
    virtual std::string recv_uni(Deadline dl) = 0;
    // FIN on a stream from open_bidi, after everything written so far.
    virtual void finish_stream(net::Stream&, Deadline) { fail("quic: cannot finish this stream"); }
    // Cancels both directions of a stream from open_bidi (best effort).
    virtual void abort_stream(net::Stream&, std::uint64_t) noexcept {}
    virtual void send_datagram(std::string_view data, Deadline dl) = 0;
    virtual std::string recv_datagram(Deadline dl) = 0;
    virtual std::size_t max_datagram_size() const = 0;
    // Start the hopping clock only after HTTP/3 authentication. A zero
    // rate retains the default congestion controller.
    virtual void activate_hysteria2(std::uint64_t brutal_bytes_per_second) = 0;
    virtual std::string export_key(std::string_view label, std::string_view context, std::size_t size) = 0;
    virtual void close() = 0;
};

// Streams retain the session. A fresh session is created for each dial or
// packet association so that independent callers do not share deadlines.
using QuicPtr = std::shared_ptr<QuicSession>;
QuicPtr quic_connect(const Opts& o, const QuicOptions& options, Deadline dl);

}  // namespace ms::proxy
