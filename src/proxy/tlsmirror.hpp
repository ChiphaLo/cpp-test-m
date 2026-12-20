// TLSMirror (mihomo's transport/tlsmirror, VMess `tlsmirror-opts`).
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "proxy/base.hpp"
#include "proxy/tls.hpp"

namespace ms::proxy::tlsmirror {

struct TimeSpec {
    std::uint64_t base_ns = 0, random_ns = 0;
};

struct TrafficStep {
    std::string name, host, path, method;
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::pair<std::int32_t, int>> next;  // weight, goto-location
    bool connection_ready = false, recall_exit = false, h2_no_wait = false;
    TimeSpec wait;
};

struct Config {
    std::string primary_key;  // base64, 32 bytes once decoded
    std::vector<std::uint16_t> explicit_nonce_suites;
    TimeSpec defer_first_write;
    bool padding = false;
    bool enrolment = false;
    std::string egress_outbound;
    bool watermark = false;
    std::vector<TrafficStep> steps;
};

// Reads tlsmirror-opts; `set` is false when primary-key is empty.
Config parse(const Opts& o, bool& set);

// Dials through `self` (the VMess outbound) for connection enrolment.
using EnrolmentDialer = std::function<StreamPtr(const std::string& host, std::uint16_t port, Deadline dl)>;

// Runs the carrier TLS handshake (`tls`: SNI, ALPN and certificate checks)
// over `raw` and returns the hidden stream.
StreamPtr dial(StreamPtr raw, const Config& cfg, const TlsConfig& tls, const EnrolmentDialer& enrol, Deadline dl);

}  // namespace ms::proxy::tlsmirror
