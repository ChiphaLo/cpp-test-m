#include "core/task_stop.hpp"
#include "vendors/request.hpp"

#include <algorithm>

#include "core/log.hpp"
#include "net/url.hpp"

namespace ms::vendors {

namespace {
int within(int v, int lo, int hi) { return std::clamp(v, lo, hi); }

net::Deadline deadline_for(std::int64_t timeout_ms, std::int64_t cap_ms) {
    std::int64_t t = std::min(std::max<std::int64_t>(timeout_ms, 0), cap_ms);
    return net::after_ms(t);
}
}  // namespace

net::Dialer dialer_for(const VendorPtr& p) {
    if (!p) return net::system_dialer();
    VendorPtr keep = p;
    return [keep](const std::string& host, std::uint16_t port, net::Network nw, net::Deadline dl) {
        return keep->dialer()(host, port, nw, dl);
    };
}

std::optional<net::HttpResponse> request(const VendorPtr& p, const net::HttpRequest& req, std::int64_t timeout_ms,
                                         std::string* err) {
    if (p && !p->operational()) {
        if (err) *err = "proxy is not ready";
        return std::nullopt;
    }
    try {
        auto dl = deadline_for(timeout_ms, 30000);
        return net::http_request(dialer_for(p), req, dl);
    } catch (const std::exception& e) {
        if (err) *err = e.what();
        log::debug("request {} failed: {}", req.url, e.what());
        return std::nullopt;
    }
}

std::optional<net::HttpResponse> request_with_retry(const VendorPtr& p, int retry, std::int64_t timeout_ms,
                                                    const net::HttpRequest& req) {
    std::optional<net::HttpResponse> resp;
    for (int i = 0; !core::cancelled() && !resp && i < within(retry, 1, 10); ++i) resp = request(p, req, timeout_ms);
    return resp;
}

NetCatResult netcat(const VendorPtr& p, const std::string& addr, const std::string& data, net::Network network,
                    std::int64_t timeout_ms) {
    NetCatResult r;
    auto dl = deadline_for(timeout_ms, INT64_MAX / 4);
    net::StreamPtr conn;
    try {
        if (p) {
            if (!p->operational()) {
                r.error = "proxy is not ready";
                return r;
            }
            conn = p->dial_tcp(addr, network, dl);
        } else {
            std::string host, perr;
            std::uint16_t port = 0;
            if (!parse_target(addr, host, port, perr)) {
                r.error = perr;
                return r;
            }
            net::DialOptions o;
            o.network = network;
            conn = net::tcp_connect(host, port, dl, o);
        }
        if (!conn) {
            r.error = "connection is nil";
            return r;
        }
        conn->write_all(data, dl);
        r.data = conn->read_all(dl, 64u << 20, true);
        conn->close();
    } catch (const net::NetError& e) {
        r.error = e.timeout() ? std::string("i/o timeout: ") + e.what() : e.what();
        r.data.clear();
    } catch (const std::exception& e) {
        r.error = e.what();
        r.data.clear();
    }
    return r;
}

NetCatResult netcat_with_retry(const VendorPtr& p, int retry, std::int64_t timeout_ms, const std::string& addr,
                               const std::string& data, net::Network network) {
    NetCatResult r{"", "request not send"};
    for (int i = 0; !core::cancelled() && !r.error.empty() && i < within(retry, 1, 10); ++i) r = netcat(p, addr, data, network, timeout_ms);
    return r;
}

}  // namespace ms::vendors
