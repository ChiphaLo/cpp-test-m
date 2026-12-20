// mKCP, the VMess `network: mkcp` (or `kcp`) transport of mihomo.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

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
// Same fields, when KCP options are nested under another transport.
Config parse_kcp(const Opts& k);

// mKCP preserves its datagram boundaries even when carried over HTTP.
// Calls to send and receive can run on different threads. A failed send
// or a receive with no datagram is treated as packet loss by mKCP.
class DatagramIo {
public:
    virtual ~DatagramIo() = default;
    virtual bool send(std::string_view data) = 0;
    virtual std::size_t receive(void* buf, std::size_t n, Deadline dl) = 0;
    virtual void stop() noexcept = 0;
    virtual std::string remote_address() const = 0;
};

StreamPtr dial(std::unique_ptr<DatagramIo> io, const Config& cfg);
// A reliable byte stream over a new UDP association with host:port.
StreamPtr dial(const std::string& host, std::uint16_t port, const Config& cfg, Deadline dl, const Opts& o);

}  // namespace ms::proxy::mkcp
