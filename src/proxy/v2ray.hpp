// VMess and VLESS use the same command numbers and port-first addresses.
#pragma once

#include "proxy/base.hpp"

namespace ms::proxy {

enum class V2Command : unsigned char { Tcp = 1, Udp = 2, Mux = 3 };
inline constexpr std::size_t kVmessWriteChunk = 15000;  // sing-vmess WriteChunkSize

// mihomo's UUIDMap and sing-vmess map custom IDs to UUIDv5(nil, id).
std::string map_user_id(const std::string& id);

inline void check_vmess_packet_size(std::size_t n) {
    if (n == 0 || n > kVmessWriteChunk) fail("vmess: invalid UDP packet size");
}

// uuid is the 16-byte user ID, address is empty for Mux. With Udp each
// write_all/read_some corresponds to exactly one datagram.
StreamPtr vmess_stream(StreamPtr inner, const std::string& uuid, const std::string& cipher,
                       const std::string& address, V2Command command, Deadline dl, bool global_padding = false);

}  // namespace ms::proxy
