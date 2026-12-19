// Single-stream multiplexer framings: v2ray "mux.cool" (v2ray-plugin) and
// smux (gost-plugin, gost relay, kcptun).
#pragma once

#include "proxy/base.hpp"

namespace ms::proxy {

// mux.cool with session ID 0 aimed at 127.0.0.1:0, as v2ray-plugin does.
StreamPtr mux_cool_client(StreamPtr s);
// Opens one smux stream (version 1 or 2) over `s`. `max_frame` caps the
// data in one frame; `window` is the receive window announced in v2.
struct SmuxOptions {
    std::size_t max_frame = 32768;
    std::uint32_t window = 65536;
};
StreamPtr smux_client(StreamPtr s, int version, Deadline dl, const SmuxOptions& opt = {});

}  // namespace ms::proxy
