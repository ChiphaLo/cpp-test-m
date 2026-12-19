// Building blocks of the Sudoku protocol (mihomo's transport/sudoku),
// exposed for the unit tests. The outbound itself is make_sudoku.
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ms::proxy::sudoku {

// How one traffic direction maps puzzle hints (and packed 6-bit groups)
// onto wire bytes.
struct Layout {
    std::string name;
    std::array<bool, 256> hint{};               // byte carries a hint / group
    std::array<std::uint8_t, 256> group{};      // packed group of a hint byte
    std::array<std::array<std::uint8_t, 16>, 4> encode_hint{};
    std::array<std::uint8_t, 256> hint_vp{};    // (val << 4 | pos) of a hint, 0xFF if none
    std::vector<std::uint8_t> padding;
    std::uint8_t pad_marker = 0;
};

// A byte value is one of the 288 4x4 sudoku grids, in an order shuffled by
// the key; it is sent as four hints (cells) that pin the grid down. The
// encode and decode maps of mihomo's Table follow from the grid order and
// the key-independent list of such hint sets, so only the order is kept.
struct Table {
    Layout layout;
    std::array<std::uint16_t, 256> grid_of_byte{};
    std::array<std::int16_t, 288> byte_of_grid{};  // -1 for the 32 unused grids
    bool ascii = false;
    // The 4 wire bytes of puzzle `i` of byte `b` (mihomo's EncodeTable[b][i]).
    std::size_t puzzles(std::uint8_t b) const;
    std::array<std::uint8_t, 4> puzzle(std::uint8_t b, std::size_t i) const;
    // DecodeMap lookup; returns -1 when the hints are not a puzzle.
    int decode(const std::uint8_t h[4]) const;
};

// The client's uplink table and the table the server answers with (the
// same object when both directions share a layout).
struct TablePair {
    std::shared_ptr<const Table> up, down;
    std::uint32_t hint = 0;
};

// ClientAEADSeed: the key material the tables and record keys derive from.
// A public key passes through (re-encoded canonically); a private master or
// split key turns into its public key; anything else is used as given.
std::string client_seed(std::string_view key);
// kipUserHashFromKey: the first 8 bytes of SHA-256 over the hex-decoded
// key (or the key text itself when it is not hex).
std::string user_hash(std::string_view key);

// Canonical table-type string; throws on an unknown value.
std::string canonical_mode(std::string_view mode);
// NewTableWithCustom(seed, mode, pattern); throws on a bad pattern.
TablePair build_tables(const std::string& seed, const std::string& mode, const std::string& pattern);
// SHA-256 over the encode table and padding pool, for golden tests.
std::string table_digest(const Table& t);

// The xorshift generator the obfuscation uses for its random choices.
class Rand {
public:
    explicit Rand(std::uint64_t seed) : state_(seed ? seed : 0x9e3779b97f4a7c15ull) {}
    std::uint64_t u64();
    std::uint32_t u32();
    int intn(int n) { return n <= 1 ? 0 : static_cast<int>((std::uint64_t{u32()} * static_cast<std::uint64_t>(n)) >> 32); }

private:
    std::uint64_t state_;
    std::uint32_t cached_ = 0;
    bool have_cached_ = false;
};

// pickPaddingThreshold: a per-connection padding probability in 2^-32 units.
std::uint64_t padding_threshold(Rand& r, int min, int max);
// Appends the obfuscated form of `in` to `out`.
void encode(const Table& t, Rand& r, std::uint64_t threshold, std::string_view in, std::string& out);

// Turns obfuscated bytes back into data. `packed` selects the bandwidth-
// saving downlink encoding (6 bits per wire byte) instead of puzzles.
class Decoder {
public:
    Decoder(std::shared_ptr<const Table> t, bool packed) : t_(std::move(t)), packed_(packed) {}
    // Appends decoded bytes to `out`; throws on a byte sequence that is not
    // a valid puzzle.
    void feed(const char* data, std::size_t n, std::string& out);

private:
    std::shared_ptr<const Table> t_;
    bool packed_;
    std::uint8_t hints_[4]{};
    int hint_count_ = 0;
    std::uint64_t bits_ = 0;
    int bit_count_ = 0;
};

}  // namespace ms::proxy::sudoku
