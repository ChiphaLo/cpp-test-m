// Miu (mihomo transport/miu, adapter/outbound/miu.go): one stream per TLS 1.3
// "lane", a PSK token, frames inside the outer TLS and AnyTLS-style padding of
// the first packets. The pieces exposed here are the deterministic ones that
// the unit tests check against the Go package.
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ms::proxy::miu {

enum FrameType : unsigned char {
    kPad = 0,
    kSettings = 1,
    kServerSettings = 2,
    kUpdatePadding = 3,
    kOpen = 4,
    kData = 5,
    kRaw = 6,
    kEnd = 7,
    kReset = 8,
};

constexpr std::size_t kFrameHead = 3;
constexpr std::size_t kMaxData = 16000;
constexpr std::size_t kMaxBatch = 2 * kMaxData;
constexpr int kCheckMark = -1;

extern const char kDefaultPaddingScheme[];

struct PaddingScheme {
    std::string raw, md5;
    std::uint32_t stop = 0;
    std::map<std::string, std::string> scheme;

    // sizesFor: record lengths for packet `pkt`; kCheckMark stands for "c".
    std::vector<int> sizes(std::uint32_t pkt) const;
    // padding0: the padding after the authentication token.
    std::uint16_t padding0() const;
};
using SchemePtr = std::shared_ptr<const PaddingScheme>;

// parsePaddingScheme: nullptr when `text` is not a usable scheme.
SchemePtr parse_padding_scheme(const std::string& text);
SchemePtr default_scheme();

// parseKV: newline separated key=value pairs, lines trimmed.
std::map<std::string, std::string> parse_kv(std::string_view text);

// pskToken: sha256 of the trimmed PSK; throws when it has under 16 characters.
std::string psk_token(std::string_view psk);

std::string frame(unsigned char type, std::string_view payload = {});
// DATA frames of at most kMaxData bytes each.
void append_data(std::string& dst, std::string_view p);

// The lane's opening write: token, padding length, padding, SETTINGS.
std::string hello(const std::string& token, const PaddingScheme& scheme);

// writePacket: the writes (TLS records) that carry packet `pkt`.
std::vector<std::string> shape_packet(const PaddingScheme* scheme, std::uint32_t pkt, std::string p);

}  // namespace ms::proxy::miu
