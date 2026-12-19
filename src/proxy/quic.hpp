// A client QUIC connection, driven synchronously by the caller's deadline.
#pragma once

#include <string_view>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy {

// A single logical QUIC path can be reached via several forwarded UDP ports.
// The sorted, unique port list is shared across independent sessions.
struct QuicPorts {
    std::vector<std::uint16_t> ports;
    std::chrono::seconds min_interval{30}, max_interval{30};
    std::uint16_t pick(std::uint16_t previous = 0) const;
    net::Clock::duration interval() const;
};

// A per-connection UDP codec can split a packet and reassemble fragments.
// decode is called only for datagrams from the configured QUIC peer.
class QuicPacketCodec {
public:
    virtual ~QuicPacketCodec() = default;
    virtual std::vector<std::string> encode(std::string_view packet) = 0;
    virtual std::string decode(std::string_view datagram, const net::Endpoint& from) = 0;
};

struct QuicClientIdentity;

struct QuicOptions {
    explicit QuicOptions(const Opts& o);
    std::vector<std::string> alpn{"h3"};
    std::string congestion = "cubic";
    std::string pin;
    std::string verify_name;
    std::shared_ptr<const QuicClientIdentity> identity;
    EchConfig ech;
    bool disable_sni = false;
    std::shared_ptr<const QuicPorts> hopping;
    // Advertised max_datagram_frame_size. Hysteria v1 servers (quic-go
    // 0.34) fragment UDP replies only past this, not past the packet size.
    std::uint64_t max_datagram_frame = 65535;
    std::function<std::string(std::string_view)> encode_packet, decode_packet;
    std::function<std::unique_ptr<QuicPacketCodec>()> make_packet_codec;
    // ShadowQUIC: authenticate with JLS through the built-in TLS client
    // (quic_jls.hpp) instead of OpenSSL; the server certificate is not
    // checked and the handshake fails unless the server proves the password.
    bool jls = false;
    std::string jls_username, jls_password;
    // The QUIC version to start with: 1 (RFC 9000) or 2 (RFC 9369).
    int version = 1;
    // Optional ordered allowlist for version negotiation; when present its
    // first entry overrides version for the initial handshake.
    std::vector<int> versions;
    // Sends PING frames this often when idle (0: never).
    std::uint64_t keep_alive_ms = 0;
    // Server-initiated unidirectional streams are read as they arrive
    // through accept_uni_stream() instead of whole through recv_uni().
    bool incremental_uni = false;
    // Optional per-protocol receive flow control; zero keeps the base
    // initial window or disables autotuning, respectively.
    std::uint64_t initial_rx_stream_window = 0, max_rx_stream_window = 0;
    std::uint64_t initial_rx_conn_window = 0, max_rx_conn_window = 0;
    std::uint64_t incoming_uni_streams = 32;
    bool path_mtu_discovery = false;
    // Masque: called with the SSL* before the handshake (client
    // certificate, verification mode) and after it (pinned server key;
    // throw to fail the connection).
    std::function<void(void* ssl)> before_handshake, after_handshake;
    // Length of the connection IDs this client chooses.
    std::size_t cid_length = 12;
};

unsigned quic_uint_option(const Opts& o, const char* key);
bool quic_ech_available();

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
    // The next server-initiated unidirectional stream, readable as data
    // arrives (QuicOptions::incremental_uni).
    virtual StreamPtr accept_uni_stream(Deadline) { fail("quic: incremental unidirectional streams are off"); }
    // Non-blocking forms, for callers that wait on several sources at once:
    // poll() runs the connection until a packet arrives, a QUIC timer fires
    // or the deadline passes (then it throws a timeout).
    virtual void poll(Deadline) { fail("quic: polling unsupported"); }
    virtual bool try_recv_datagram(std::string&) { return false; }
    virtual StreamPtr try_accept_uni_stream() { return nullptr; }
    // Bytes a read on this stream returns without waiting; SIZE_MAX once the
    // stream has ended, so that the read returns 0 or throws at once.
    virtual std::size_t buffered(net::Stream&) const { return 0; }
    // Safe from any thread: ends a poll() that is waiting now, or the next
    // one, early with a timeout.
    virtual void wake() {}
    // The QUIC stream ID of a stream from open_bidi or accept_uni_stream.
    virtual std::int64_t stream_id(net::Stream&) const { return -1; }
    // FIN on a stream from open_bidi, after everything written so far.
    virtual void finish_stream(net::Stream&, Deadline) { fail("quic: cannot finish this stream"); }
    // Cancels both directions of a stream from open_bidi (best effort).
    virtual void abort_stream(net::Stream&, std::uint64_t) noexcept {}
    // Multiplexed driver API. A single owner calls these, interleaving
    // requests between calls rather than blocking on one stream's credit.
    struct WriteProgress {
        std::size_t bytes;
        bool wait_for_io;  // retry after I/O without a preceding flush
        bool finished = false;  // an incremental FIN was accepted
    };
    virtual StreamPtr try_open_bidi(Deadline) { fail("quic: incremental open unsupported"); }
    virtual StreamPtr try_open_uni(Deadline) { fail("quic: incremental open unsupported"); }
    virtual StreamPtr try_accept_managed_uni() { fail("quic: managed uni stream unsupported"); }
    virtual WriteProgress write_some_bidi(net::Stream&, std::string_view, bool, Deadline) {
        fail("quic: incremental write unsupported");
    }
    virtual WriteProgress write_some_uni(net::Stream&, std::string_view, bool, Deadline) {
        fail("quic: incremental write unsupported");
    }
    virtual WriteProgress try_send_datagram(std::string_view, Deadline) { fail("quic: datagram polling unsupported"); }
    virtual void wait_io_only(Deadline) { fail("quic: I/O waiting unsupported"); }
    // Release an incremental stream, including unread receive credit.
    // An empty error is only for a peer FIN already consumed to EOF.
    virtual void release_stream(net::Stream&, std::optional<std::uint64_t>) {}
    // Stop reading a managed stream without discarding its committed writes.
    virtual void release_stream_read(net::Stream&, std::uint64_t) {}
    virtual bool alive() const { return true; }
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
// Starts QUIC on the socket already used to discover and punch a Realm peer.
QuicPtr quic_connect(UdpTarget udp, const Opts& o, const QuicOptions& options, Deadline dl);

}  // namespace ms::proxy
