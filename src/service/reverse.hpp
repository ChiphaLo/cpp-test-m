// Reverse connector, protocol msr-v1 (service/reverse.go).
//
// With -connect the backend dials OUT to websocket endpoints hosted by the
// client, proves it holds the token with a hello/ack handshake, and then
// speaks the normal SlaveRequest/SlaveResponse protocol on that link. Each
// endpoint keeps a pool of such links (sized by the client's ack or, when
// the client supports it, by "scale" messages over a separate control
// link), reconnecting with exponential backoff.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ms::service {

struct ReverseHello {
    std::string Type, Protocol, Version, Nonce;
    std::int64_t Timestamp = 0;
    std::string Sign, Role;
};

struct ReverseAck {
    std::string Type, Protocol, Sign, Version, Name;
    std::int64_t Timestamp = 0;
    std::string SessionID;
    std::int64_t Heartbeat = 0;
    std::int64_t MaxTasks = 0;
    std::int64_t Pool = 0;
    bool Control = false;
    std::string Error;
};

inline constexpr const char* kReverseProtocolV1 = "msr-v1";

std::string reverse_hello_to_json(const ReverseHello& h);
ReverseAck parse_reverse_ack(const std::string& text);  // throws on bad JSON
// hashMiaoSpeed(token, "reverse-hello|nonce|timestamp")
std::string reverse_handshake_sign(const std::string& token, const std::string& nonce, std::int64_t ts);

// Starts one supervisor thread per valid endpoint (RunReverseConnectorWith).
void run_reverse_connector(const std::vector<std::string>& endpoints);
// Asks every supervisor to stop (used by tests and on shutdown).
void stop_reverse_connector();

// Test hook: SetReverseIdleTimeoutForTest; returns the previous value.
std::chrono::milliseconds set_reverse_idle_timeout_for_test(std::chrono::milliseconds d);

int clamp_reverse_pool_size(std::int64_t size);

}  // namespace ms::service
