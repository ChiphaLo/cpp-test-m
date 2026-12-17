// Small encoders used across protocols.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace ms::proxy {

// Decodes standard or URL-safe base64, padded or not. Returns "" on error.
std::string base64_decode_any(std::string_view text);
std::string base64_encode(std::string_view data, bool url = false, bool pad = true);

// Protobuf/gRPC unsigned varint.
void put_uvarint(std::string& out, std::uint64_t v);
bool get_uvarint(std::string_view in, std::size_t& off, std::uint64_t& v);

// QUIC variable-length integer (RFC 9000 section 16).
void put_quic_varint(std::string& out, std::uint64_t v);
bool get_quic_varint(std::string_view in, std::size_t& off, std::uint64_t& v);
std::size_t quic_varint_len(std::uint64_t v);

}  // namespace ms::proxy
