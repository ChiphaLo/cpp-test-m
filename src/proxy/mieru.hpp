// Mieru, following enfein/mieru v3 (pkg/protocol, pkg/cipher) and
// mihomo's adapter/outbound/mieru.go. The pieces exposed here are the
// deterministic ones that the unit tests compare with Go.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ms::proxy::mieru {

using Bytes = std::string;

// The key for `username`/`password` at Unix time `unix_ms`: PBKDF2-SHA256
// (64 rounds) of sha256(password 0x00 username), salted with the sha256 of
// the time rounded to two minutes. `offset` picks the neighbouring windows
// (-1, 0, +1) that a server also accepts.
Bytes derive_key(std::string_view username, std::string_view password, std::int64_t unix_ms, int offset = 0);

// The user hint: the last 4 nonce bytes become sha256(username ‖ nonce[:16])[:4].
void add_user_hint(Bytes& nonce, std::string_view username);

// rng.FixedInt(n, hint): sha256(hint) as a non-negative big-endian int32, mod n.
int fixed_int(int n, std::string_view hint);

// The parts of a TrafficPattern (base64 protobuf) that this client uses,
// after mieru's implicit generation from `seed` (trafficpattern.Config).
struct TrafficPattern {
    bool tcp_fragment = false;
    int tcp_fragment_sleep_ms = 0;
    // Nonce pattern.
    int nonce_type = 0;  // 0 random, 1 printable, 2 printable subset, 3 fixed
    bool nonce_all_udp = false;
    int nonce_min = 0, nonce_max = 0;
    std::vector<Bytes> nonce_fixed;  // decoded customHexStrings
    // Padding limits (-1: unlimited up to the protocol maximum).
    int max_middle_padding = -1, max_end_padding = -1;
    // Low entropy: mode 0 (off) or 1..4 (32/40/48/56 bits per 64).
    int low_entropy_mode = 0;
    int low_entropy_rotation = 0;
    // Original fields, for diagnostics.
    std::optional<std::int32_t> seed;
    bool unlock_all = false;
};

// Decodes and validates `traffic-pattern`, then fills the implicit values
// as mieru does. `host_seed` stands in for rng.FixedIntVH when the pattern
// has no seed. Returns false with `err` on a malformed pattern.
bool parse_traffic_pattern(std::string_view b64, TrafficPattern& out, std::string& err,
                           std::optional<int> host_seed = std::nullopt);

// Low-entropy payload codec (pkg/protocol/low_entropy.go).
Bytes low_entropy_encode(std::string_view src, int mode, std::uint32_t half_mask, int rotation, int padding_bit);
bool low_entropy_decode(std::string_view encoded, std::size_t extracted_len, int mode, std::uint32_t half_mask,
                        int rotation, Bytes& out);
std::size_t low_entropy_encoded_len(std::size_t extracted_len, int mode);

}  // namespace ms::proxy::mieru
