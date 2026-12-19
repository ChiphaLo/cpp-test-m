// Protocols that are unavailable in this build.
#include "proxy/protocols.hpp"

namespace ms::proxy {

#ifndef MIAOSPEED_HAVE_QUIC
OutboundPtr make_hysteria(const Opts&, std::string& err) {
    err = "Hysteria requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
OutboundPtr make_hysteria2(const Opts&, std::string& err) {
    err = "Hysteria2 requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
OutboundPtr make_tuic(const Opts&, std::string& err) {
    err = "TUIC requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
OutboundPtr make_shadowquic(const Opts&, std::string& err) {
    err = "ShadowQuic requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
OutboundPtr make_masque(const Opts&, std::string& err) {
    err = "Masque requires a build with MIAOSPEED_WITH_QUIC=ON";
    return nullptr;
}
#endif

}  // namespace ms::proxy
