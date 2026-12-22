#include "service/server.hpp"

#include <filesystem>
#include <thread>

#include "core/config.hpp"
#include "core/log.hpp"
#include "protocol/response.hpp"
#include "service/ipfilter.hpp"
#include "service/session.hpp"

namespace ms::service {

Server::Server(std::shared_ptr<boost::asio::ssl::context> tls, std::uint64_t max_connections) {
    const auto& cfg = core::gcfg();
    auto filter = std::make_shared<IpFilter>(cfg.AllowIPs);
    ListenerOptions opt;
    opt.binder = cfg.Binder;
    opt.max_connections = max_connections;
    // Upstream serves TLS on TCP only (a unix socket is always plain).
    if (cfg.MiaoKoSignedTLS && !(cfg.Binder.size() && cfg.Binder.front() == '/')) opt.tls = std::move(tls);
    opt.allow = [filter](const std::string& ip) { return filter->allowed(ip); };
    opt.on_upgrade = [](WsConnPtr conn, const std::string& path) {
        log::logf("MiaoServer | new unverified connection | remote={}", conn->remote());
        if (!core::gcfg().validate_ws_path(path)) {
            protocol::SlaveResponse r;
            r.Error = "invalid websocket path";
            conn->write_text(protocol::response_to_wire(r));
            log::warn("MiaoServer Test | websocket path error, error={}", "invalid websocket path");
            conn->close();
            return;
        }
        handle_ws_session(conn, conn->remote(), true);
    };
    listener_ = std::make_unique<WsListener>(std::move(opt));
}

Server::~Server() { stop(); }

void Server::start() {
    log::warn("MiaoSpeed Server | Start Listening, bind={}", core::gcfg().Binder);
    listener_->start();
}

void Server::stop() {
    if (listener_) listener_->stop();
}

std::uint16_t Server::port() const { return listener_->port(); }

void cleanup_server() {
    const auto& b = core::gcfg().Binder;
    if (!b.empty() && b.front() == '/') {
        std::error_code ec;
        if (!std::filesystem::remove(b, ec) && ec)
            log::error("MiaoServer CleanUp OS Error | Cannot remove unixsocket {}, error={}", b, ec.message());
    }
}

}  // namespace ms::service
