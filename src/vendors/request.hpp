// Request helpers shared by macros and the script engine (vendors/commons.go).
//
// A null vendor means "use the host network directly"; a vendor that is not
// operational makes every call fail with "proxy is not ready".
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "net/http.hpp"
#include "vendors/vendor.hpp"

namespace ms::vendors {

// Dialer for `p`, or the system dialer when p is null.
net::Dialer dialer_for(const VendorPtr& p);

// RequestUnsafe + body read with a per-try timeout (ms). Go's http.Client
// timeout of 30s also applies. Returns nullopt on failure.
std::optional<net::HttpResponse> request(const VendorPtr& p, const net::HttpRequest& req, std::int64_t timeout_ms,
                                         std::string* err = nullptr);

// RequestWithRetry: up to WithIn(retry, 1, 10) tries until a response arrives.
std::optional<net::HttpResponse> request_with_retry(const VendorPtr& p, int retry, std::int64_t timeout_ms,
                                                    const net::HttpRequest& req);

struct NetCatResult {
    std::string data;
    std::string error;  // empty on success
};

// NetCat: dial `addr` ("host:port"), write `data`, read until EOF; a timeout
// while reading ends the read successfully.
NetCatResult netcat(const VendorPtr& p, const std::string& addr, const std::string& data, net::Network network,
                    std::int64_t timeout_ms);
// NetCatWithRetry: up to WithIn(retry, 1, 10) tries while failing.
NetCatResult netcat_with_retry(const VendorPtr& p, int retry, std::int64_t timeout_ms, const std::string& addr,
                               const std::string& data, net::Network network);

}  // namespace ms::vendors
