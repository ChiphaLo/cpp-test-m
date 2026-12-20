// An authenticated Hysteria 2 session. The HTTP/3 control stream remains
// open while proxy streams or QUIC datagrams use this connection.
#pragma once

#include "proxy/quic.hpp"

namespace ms::proxy::hy2 {

QuicPorts parse_ports(std::string_view ports, std::string_view interval);

class Connection {
public:
    Connection(QuicPtr session, std::string_view password, std::uint64_t receive_bps, Deadline dl,
               std::uint64_t send_bps = 0);
    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl);
    PacketConnPtr packets(std::size_t mtu);
    // The authenticated session, for sharing across dials (SharedQuic).
    QuicPtr take_session() { return std::move(session_); }

private:
    QuicPtr session_;
    bool udp_enabled_ = false;
};

// Sends a TCP request on a fresh bidirectional stream of an authenticated
// connection; the response is read with the first read.
StreamPtr tcp_request(StreamPtr stream, const std::string& host, std::uint16_t port, Deadline dl);

}  // namespace ms::proxy::hy2
