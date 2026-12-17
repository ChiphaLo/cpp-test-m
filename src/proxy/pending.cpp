// Protocols that are unavailable in this build.
#include "proxy/protocols.hpp"

namespace ms::proxy {

#define MS_PENDING(fn, label)                                    \
    OutboundPtr fn(const Opts&, std::string& err) {              \
        err = label " is not implemented in the C++ port yet";   \
        return nullptr;                                          \
    }

MS_PENDING(make_shadowsocksr, "ShadowsocksR")
MS_PENDING(make_snell, "Snell")
MS_PENDING(make_anytls, "AnyTLS")
MS_PENDING(make_ssh, "SSH")
MS_PENDING(make_hysteria, "Hysteria")
#ifndef MIAOSPEED_HAVE_QUIC
OutboundPtr make_hysteria2(const Opts&, std::string& err) {
    err = "Hysteria2 requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
OutboundPtr make_tuic(const Opts&, std::string& err) {
    err = "TUIC requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
#endif
MS_PENDING(make_shadowquic, "ShadowQuic")
MS_PENDING(make_masque, "Masque")
MS_PENDING(make_trusttunnel, "TrustTunnel")
MS_PENDING(make_wireguard, "WireGuard")
MS_PENDING(make_openvpn, "OpenVPN")
MS_PENDING(make_mieru, "Mieru")
MS_PENDING(make_sudoku, "Sudoku")
MS_PENDING(make_gost_relay, "GostRelay")
MS_PENDING(make_x365, "X365")
MS_PENDING(make_miu, "Miu")

}  // namespace ms::proxy
