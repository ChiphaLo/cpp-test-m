// ShadowsocksR (mihomo adapter/outbound/shadowsocksr.go over
// transport/ssr): the obfs layer, a legacy stream cipher and the protocol
// layer. The client is the outbound registered as "ssr". The server role
// is here too, so the tests can check the codecs against mihomo's own SSR
// client; it is not used by the speed-test service.
#pragma once

#include <memory>
#include <string>

#include "proxy/base.hpp"

namespace ms::proxy::ssr {

struct Config {
    std::string cipher;
    std::string password;
    std::string obfs = "plain";
    std::string obfs_param;
    std::string protocol = "origin";
    std::string protocol_param;
    std::string server = "127.0.0.1";  // obfs Host (http_simple, tls1.2_ticket_auth)
    std::uint16_t port = 0;            // obfs Port
};

class Server {
public:
    virtual ~Server() = default;
    // Returns nullptr and sets `err` for an unknown cipher, obfs or protocol.
    static std::unique_ptr<Server> create(const Config& c, std::string& err);
    // Runs the obfs handshake on an accepted connection. The returned
    // stream yields the client's SOCKS address and then its payload.
    virtual StreamPtr accept(StreamPtr tcp, Deadline dl) = 0;
    // A client datagram to its plaintext (SOCKS address + payload); false
    // when it does not authenticate.
    virtual bool open_packet(const std::string& pkt, std::string& plain) = 0;
    // A reply (SOCKS address of the sender + payload) to a datagram.
    virtual std::string seal_packet(const std::string& plain) = 0;
};

}  // namespace ms::proxy::ssr
