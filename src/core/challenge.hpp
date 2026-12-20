// Request / handshake signatures (utils/challenge.go).
#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "protocol/request.hpp"

namespace ms::core {

// BUILDTOKEN baked in at build time (see CMake option MIAOSPEED_BUILD_TOKEN).
std::string_view build_token();

// hashMiaoSpeed(token, payload) with an explicit build token.
std::string hash_miaospeed(std::string_view token, std::string_view build_token, std::string_view payload);

// SignChallenge: signs an arbitrary payload with the compiled-in build token.
std::string sign_challenge(std::string_view token, std::string_view payload);

// SignRequest. Returns std::nullopt when Go would never produce a matching
// signature (unknown ApiVersion -> random UUID) or would crash.
std::optional<std::string> sign_request(std::string_view token, std::string_view build_token,
                                        const protocol::SlaveRequest& req);
std::optional<std::string> sign_request(std::string_view token, const protocol::SlaveRequest& req);

bool verify_request(std::string_view token, const protocol::SlaveRequest& req);

// Go's base64.URLEncoding (padded, '-' and '_').
std::string base64_url(std::string_view bytes);
std::string base64_std(std::string_view bytes);
std::string base64_std_decode(std::string_view text);  // throws on bad input

}  // namespace ms::core
