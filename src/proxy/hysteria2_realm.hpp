#pragma once

#include "net/url.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy::hy2 {

class Realm {
public:
    explicit Realm(const Opts& o);
    UdpTarget connect(const Opts& outbound, Deadline dl) const;

private:
    net::Url controller_;
    TlsConfig tls_;
    std::string token_;
    std::vector<std::string> stun_servers_;
};

}  // namespace ms::proxy::hy2
