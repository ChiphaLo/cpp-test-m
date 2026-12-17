// XTLS Vision framing above VLESS. Each direction independently stops
// padding (End) or switches from the outer TLS connection to TCP (Direct).
#pragma once

#include <string_view>

#include "net/tls.hpp"
#include "proxy/base.hpp"

namespace ms::proxy {

class VisionStream final : public EarlyStream {
public:
    // vless owns the TLS connection for the lifetime of this stream.
    VisionStream(StreamPtr vless, net::TlsConn& tls, std::string uuid);
    using EarlyStream::write_all;
    void write_all(const void* buf, std::size_t n, Deadline dl) override;
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override;
    bool direct_read() const { return read_mode_ == Command::Direct; }
    bool direct_write() const { return write_mode_ == Command::Direct; }

private:
    enum class Command : unsigned char { Continue, End, Direct };
    void inspect_server(std::string_view data);
    bool read_frame(Deadline dl);

    net::TlsConn& tls_;
    const std::string uuid_;
    Command read_mode_ = Command::Continue, write_mode_ = Command::Continue;
    bool first_read_ = true, first_write_ = true, failed_ = false;
    std::string pending_;
    std::size_t offset_ = 0;

    // mihomo shares the initial packet inspection budget between directions.
    int probes_ = 8;
    std::string client_prefix_, server_hello_;
    bool client_tls_ = false, server_tls_ = false, inspected_ = false, tls13_ = false;
};

}  // namespace ms::proxy
