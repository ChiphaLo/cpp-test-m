// mKCP, the VMess `network: mkcp` (or `kcp`) transport of mihomo.
#pragma once

#include <cstdint>
#include <string>

#include "proxy/base.hpp"

namespace ms::proxy::mkcp {

struct Config {
    std::uint32_t mtu = 1350, tti = 50, uplink = 5, downlink = 20;
    bool congestion = false;
    std::uint32_t write_buffer = 2 * 1024 * 1024, read_buffer = 2 * 1024 * 1024;
    std::string seed, header;

    std::uint32_t sending_in_flight() const;
    std::uint32_t receiving_in_flight() const;
    std::uint32_t sending_buffer() const;
};

// Reads mkcp-opts (zero or missing values take mihomo's defaults).
Config parse(const Opts& o);
// A reliable byte stream over a new UDP association with host:port.
StreamPtr dial(const std::string& host, std::uint16_t port, const Config& cfg, Deadline dl, const Opts& o);

}  // namespace ms::proxy::mkcp
