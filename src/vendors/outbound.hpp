// Proxy outbounds used by the Clash vendor.
//
// Natively implemented (no external dependency):
//   socks5 (+TLS, +UDP ASSOCIATE), http (CONNECT, +TLS), shadowsocks AEAD
//   (aes-128/192/256-gcm, chacha20-ietf-poly1305; TCP and UDP) and trojan
//   (TCP and UDP over TLS).
// Everything else is delegated to an optional external mihomo binary
// (`-mihomo /path/to/mihomo`), reached through a local SOCKS5 listener.
#pragma once

#include <memory>
#include <string>

#include <yaml-cpp/yaml.h>

#include "net/stream.hpp"

namespace ms::vendors {

class Outbound {
public:
    virtual ~Outbound() = default;
    // mihomo's AdapterType string, e.g. "Shadowsocks", "Trojan".
    virtual std::string type_name() const = 0;
    virtual net::StreamPtr dial(const std::string& host, std::uint16_t port, net::Deadline dl) = 0;
    // A packet connection through the proxy; packets are addressed per call.
    virtual net::PacketConnPtr listen_packet(net::Deadline dl);
    virtual bool supports_udp() const { return false; }

    std::string name;
    std::string server;
    std::uint16_t port = 0;
    std::string addr() const;  // net.JoinHostPort(server, port)
};
using OutboundPtr = std::unique_ptr<Outbound>;

// Builds the outbound described by a mihomo proxy map. Returns nullptr and
// sets `err` when the protocol or its options are unsupported.
OutboundPtr make_outbound(const YAML::Node& node, std::string& err);

// SOCKS address encoding (ATYP | addr | port), shared by several protocols.
std::string socks_addr(const std::string& host, std::uint16_t port);
// Parses a SOCKS address from `data` at `off`; advances `off`.
bool parse_socks_addr(const std::string& data, std::size_t& off, std::string& host, std::uint16_t& port);

// A stream that first returns already-read bytes, then reads the inner stream.
net::StreamPtr prefixed_stream(net::StreamPtr inner, std::string prefix);

// SOCKS5 client handshake over an existing stream (used by the socks5
// outbound and by the mihomo sidecar bridge).
void socks5_connect(net::Stream& s, const std::string& user, const std::string& pass, const std::string& host,
                    std::uint16_t port, net::Deadline dl);

// Shadowsocks AEAD primitives (exposed for tests).
namespace ss {
struct CipherInfo {
    std::string name;
    std::size_t key_len = 0;
    std::size_t salt_len = 0;
};
bool cipher_info(const std::string& method, CipherInfo& out);
std::string evp_bytes_to_key(const std::string& password, std::size_t key_len);
std::string hkdf_sha1(const std::string& key, const std::string& salt, const std::string& info, std::size_t len);
// Encrypts/decrypts a whole UDP packet: salt | AEAD(payload).
std::string seal_packet(const std::string& method, const std::string& key, const std::string& plaintext);
bool open_packet(const std::string& method, const std::string& key, const std::string& packet, std::string& plaintext);
// Wraps a stream with the AEAD chunk framing (both directions).
net::StreamPtr wrap_stream(net::StreamPtr inner, const std::string& method, const std::string& key);
}  // namespace ss

}  // namespace ms::vendors
