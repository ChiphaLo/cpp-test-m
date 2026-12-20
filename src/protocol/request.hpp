// SlaveRequest and friends (interfaces/api_request*.go).
//
// Field order matters: it is the order Go marshals them in, and the signature
// is computed over that serialisation. Slices that Go can hold as `nil` are
// std::optional<std::vector<...>> so that `null` and `[]` stay distinct.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "core/json.hpp"

namespace ms::protocol {

enum ApiVersion : int { ApiV0 = 0, ApiV1 = 1, ApiV2 = 2, ApiV3 = 3 };

struct MatrixEntry {
    std::string Type;
    std::string Params;
};

struct Script {
    std::string ID;
    std::string Type;  // "media" | "ip"
    std::string Content;
    std::uint64_t TimeoutMillis = 0;
};

struct RequestBasics {
    std::string ID, Slave, SlaveName, Invoker, Version;
};

struct RequestOptions {
    std::string Filter;
    std::optional<std::vector<MatrixEntry>> Matrices;
};

// SlaveRequestConfigsV3 with its embedded *V2 -> *V1 pointers flattened.
// `has_v1` / `has_v2` model whether Go would have allocated the embedded
// pointers while decoding (any of their promoted fields present).
struct RequestConfigs {
    bool has_v1 = false;
    bool has_v2 = false;
    // V1
    std::string STUNURL;
    std::string DownloadURL;
    std::int64_t DownloadDuration = 0;
    std::uint64_t DownloadThreading = 0;
    std::uint16_t PingAverageOver = 0;
    std::string PingAddress;
    std::uint64_t TaskRetry = 0;
    std::optional<std::vector<std::string>> DNSServers;
    std::uint64_t TaskTimeout = 0;
    std::optional<std::vector<Script>> Scripts;
    // V2
    int ApiVersion = 0;
    // V3
    std::string UploadURL;
    std::int64_t UploadDuration = 0;
    std::uint64_t UploadThreading = 0;
};

struct RequestNode {
    std::string Name;
    std::string Payload;
};

struct SlaveRequest {
    RequestBasics Basics;
    RequestOptions Options;
    RequestConfigs Configs;
    std::string Vendor;
    std::optional<std::vector<RequestNode>> Nodes;
    std::string RandomSequence;
    std::string Challenge;
};

class MalformedRequest : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Decodes a request the way json-iterator would decode it into the Go struct
// (case-insensitive keys, unknown keys ignored). Throws json::ParseError on
// syntax/type errors.
SlaveRequest parse_request(std::string_view text);

// Writes the request exactly like jsoniter.Marshal(SlaveRequest) would.
void write_request(json::Writer& w, const SlaveRequest& r);
std::string request_to_json(const SlaveRequest& r, json::Dialect d = json::Dialect::Jsoniter);

// The payload that is hashed for the request signature (utils/config.go
// SignRequest): the request is cloned to the struct of its ApiVersion,
// Vendor and Challenge are dropped, and V0/V1 requests without a
// RandomSequence have Scripts and Nodes reset to empty slices.
// Throws MalformedRequest where Go would nil-dereference.
std::string signing_payload(const SlaveRequest& r);

}  // namespace ms::protocol
