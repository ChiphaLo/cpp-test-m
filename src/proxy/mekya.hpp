// VMess Mekya: an mKCP stream over HTTP packet bundles.
#pragma once

#include "proxy/tls.hpp"

namespace ms::proxy::mekya {

class Client {
public:
    Client(const Opts& opts, const std::string& server, std::uint16_t port, TlsConfig tls);
    ~Client();
    StreamPtr dial(Deadline dl) const;

private:
    struct State;
    std::shared_ptr<State> state_;
};

}  // namespace ms::proxy::mekya
