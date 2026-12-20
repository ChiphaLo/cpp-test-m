// SlaveResponse and friends (interfaces/api_response.go).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/json.hpp"
#include "protocol/request.hpp"

namespace ms::protocol {

struct ProxyInfo {
    std::string Name;
    std::string Address;
    std::string Type;
};

struct MatrixResponse {
    std::string Type;
    std::string Payload;  // JSON text of the matrix data structure
};

struct EntrySlot {
    std::string Grouping;
    ProxyInfo Proxy;
    std::int64_t InvokeDuration = 0;
    std::optional<std::vector<MatrixResponse>> Matrices;
};

struct SlaveTask {
    SlaveRequest Request;
    std::vector<EntrySlot> Results;
};

struct SlaveProgress {
    int Index = 0;
    EntrySlot Record;
    int Queuing = 0;
};

struct SlaveResponse {
    std::string ID;
    std::string MiaoSpeedVersion;
    std::string Error;
    std::optional<SlaveTask> Result;
    std::optional<SlaveProgress> Progress;
};

void write_entry_slot(json::Writer& w, const EntrySlot& s);

// Serialises the response like gorilla's conn.WriteJSON (encoding/json
// Encoder: HTML escaping on, trailing newline).
std::string response_to_wire(const SlaveResponse& r);

// Parses a response (used by tests and by client tooling).
SlaveResponse parse_response(std::string_view text);

}  // namespace ms::protocol
