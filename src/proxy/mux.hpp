// Single-stream multiplexer framings: v2ray "mux.cool" (v2ray-plugin) and
// smux (gost-plugin, gost relay, kcptun, sing-mux).
#pragma once

#include "proxy/base.hpp"

namespace ms::proxy {

// mux.cool with session ID 0 aimed at 127.0.0.1:0, as v2ray-plugin does.
StreamPtr mux_cool_client(StreamPtr s);
// Opens one smux stream (version 1 or 2) over `s`.
StreamPtr smux_client(StreamPtr s, int version, Deadline dl);
// sing-mux's smux carrier for one TCP destination (protocol v0, no padding).
StreamPtr sing_mux_smux_client(StreamPtr s, const std::string& host, std::uint16_t port, Deadline dl);

}  // namespace ms::proxy
