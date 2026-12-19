// Small HTTP/3 pieces shared by Masque and TrustTunnel: tunnels that open
// one CONNECT request per stream and then speak DATA frames.
#pragma once

#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "proxy/quic.hpp"

namespace ms::proxy::h3 {

constexpr std::uint64_t kFrameData = 0x0, kFrameHeaders = 0x1, kFrameSettings = 0x4;

std::string frame(std::uint64_t type, std::string_view payload);
// A QPACK field section of literal names and values, in order (no dynamic
// table, no Huffman).
std::string literal_headers(const std::vector<std::pair<std::string, std::string>>& fields);
// The client control stream: its type byte and one SETTINGS frame.
void open_control(QuicSession& q, const std::vector<std::pair<std::uint64_t, std::uint64_t>>& settings, Deadline dl);
// Reads frames up to the final response HEADERS and returns its :status.
int read_status(net::Stream& s, Deadline dl);
// A request stream after a successful CONNECT, as a byte stream of DATA
// frame payloads. Closing it closes the QUIC connection.
StreamPtr data_stream(QuicPtr q, StreamPtr s);

}  // namespace ms::proxy::h3
