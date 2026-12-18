// Constructors of the native protocol implementations, one per mihomo
// proxy `type`. registry.cpp maps the type strings onto them.
#pragma once

#include "proxy/base.hpp"

namespace ms::proxy {

OutboundPtr make_socks5(const Opts& o, std::string& err);
OutboundPtr make_http(const Opts& o, std::string& err);
OutboundPtr make_shadowsocks(const Opts& o, std::string& err);
OutboundPtr make_shadowsocksr(const Opts& o, std::string& err);
OutboundPtr make_snell(const Opts& o, std::string& err);
OutboundPtr make_vmess(const Opts& o, std::string& err);
OutboundPtr make_vless(const Opts& o, std::string& err);
OutboundPtr make_trojan(const Opts& o, std::string& err);
OutboundPtr make_anytls(const Opts& o, std::string& err);
OutboundPtr make_ssh(const Opts& o, std::string& err);
OutboundPtr make_hysteria(const Opts& o, std::string& err);
OutboundPtr make_hysteria2(const Opts& o, std::string& err);
OutboundPtr make_tuic(const Opts& o, std::string& err);
OutboundPtr make_shadowquic(const Opts& o, std::string& err);
OutboundPtr make_masque(const Opts& o, std::string& err);
OutboundPtr make_trusttunnel(const Opts& o, std::string& err);
OutboundPtr make_wireguard(const Opts& o, std::string& err);
OutboundPtr make_openvpn(const Opts& o, std::string& err);
OutboundPtr make_mieru(const Opts& o, std::string& err);
OutboundPtr make_sudoku(const Opts& o, std::string& err);
OutboundPtr make_gost_relay(const Opts& o, std::string& err);
OutboundPtr make_x365(const Opts& o, std::string& err);
OutboundPtr make_miu(const Opts& o, std::string& err);
StreamPtr x365_stream(StreamPtr inner, const std::string& uuid, const std::string& host, std::uint16_t port);

// Shadowsocks AEAD stream framing (also used by trojan-go's ss-opts and
// by the obfs layers that wrap a Shadowsocks stream). `key` is the master
// key (EVP_BytesToKey of the password).
StreamPtr ss_aead_stream(StreamPtr inner, const std::string& method, const std::string& key);
// Reads the `smux` option: when enabled, the stream is multiplexed.
bool mux_enabled(const Opts& o);

// Common outbound fields.
void fill_common(Outbound& ob, const Opts& o);

}  // namespace ms::proxy
