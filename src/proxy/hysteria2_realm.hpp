#pragma once

#include "net/url.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy::xhttp { class PostClient; }

namespace ms::proxy::hy2 {

class Realm {
public:
    Realm(const Opts& o, const Opts& outbound);
    UdpTarget connect(const Opts& outbound, Deadline dl) const;

private:
    net::Url controller_;
    std::shared_ptr<xhttp::PostClient> control_;
    std::string token_;
    std::vector<std::string> stun_servers_;
};

}  // namespace ms::proxy::hy2
