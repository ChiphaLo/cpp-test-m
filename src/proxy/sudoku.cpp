// Sudoku, following mihomo's transport/sudoku and adapter/outbound/sudoku.
//
// Layers, from the TCP connection up:
//  1. Optional HTTP mask: legacy header, split stream/poll, or WebSocket.
//  2. Obfuscation: every byte becomes four cells ("hints") of the 4x4
//     sudoku grid the key assigns to it, mixed with padding bytes. The
//     server answers either the same way ("pure" downlink) or with a packed
//     encoding of 6 bits per wire byte. Directional table types use the
//     ASCII layout one way and the high-entropy layout the other.
//  3. Records: length-prefixed AEAD frames whose 12-byte header (epoch and
//     sequence number) is both nonce and associated data.
//  4. KIP: a ClientHello/ServerHello X25519 exchange that rekeys the record
//     layer, then OpenTCP with the target address, or StartUoT for UDP.
#include "proxy/sudoku.hpp"

#include <openssl/bn.h>
#include <openssl/err.h>

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstring>
#include <mutex>
#include <stdexcept>

#include "proxy/crypto.hpp"
#include "proxy/go_rand.hpp"
#include "proxy/protocols.hpp"
#include "proxy/sudoku_http.hpp"
#include "proxy/sudoku_mux.hpp"

namespace ms::proxy {
namespace {

// strings.TrimSpace
std::string trim(std::string_view s) {
    const auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; };
    while (!s.empty() && ws(s.front())) s.remove_prefix(1);
    while (!s.empty() && ws(s.back())) s.remove_suffix(1);
    return std::string(s);
}

}  // namespace

namespace sudoku {
namespace {

using Grid = std::array<std::uint8_t, 16>;

// ------------------------------------------------------------------ grids

// GenerateAllGrids: the 288 4x4 sudokus in backtracking order.
const std::vector<Grid>& all_grids() {
    static const std::vector<Grid> grids = [] {
        std::vector<Grid> out;
        Grid g{};
        auto backtrack = [&](auto&& self, int idx) -> void {
            if (idx == 16) {
                out.push_back(g);
                return;
            }
            const int row = idx / 4, col = idx % 4, br = row / 2 * 2, bc = col / 2 * 2;
            for (std::uint8_t num = 1; num <= 4; ++num) {
                bool ok = true;
                for (int i = 0; i < 4 && ok; ++i)
                    if (g[row * 4 + i] == num || g[i * 4 + col] == num) ok = false;
                for (int r = 0; r < 2 && ok; ++r)
                    for (int c = 0; c < 2 && ok; ++c)
                        if (g[(br + r) * 4 + bc + c] == num) ok = false;
                if (!ok) continue;
                g[idx] = num;
                self(self, idx + 1);
                g[idx] = 0;
            }
        };
        backtrack(backtrack, 0);
        return out;
    }();
    return grids;
}

// The 1820 sets of 4 cells, in lexicographic order, and for each grid the
// sets whose values match no other grid (the usable puzzles), plus the
// reverse lookup from a set and its values to the one grid they fit.
struct Puzzles {
    std::vector<std::array<std::uint8_t, 4>> combos;
    std::vector<std::int16_t> combo_of_mask = std::vector<std::int16_t>(1 << 16, -1);
    std::vector<std::vector<std::uint16_t>> unique;  // per grid: combo indices
    std::vector<std::int16_t> grid_for;              // combo * 256 + values -> grid or -1
};

std::uint8_t combo_key(const Grid& g, const std::array<std::uint8_t, 4>& c) {
    std::uint8_t k = 0;
    for (int i = 0; i < 4; ++i) k = static_cast<std::uint8_t>(k | (g[c[static_cast<std::size_t>(i)]] - 1) << (2 * i));
    return k;
}

const Puzzles& puzzles() {
    static const Puzzles p = [] {
        Puzzles out;
        const auto& grids = all_grids();
        for (std::uint8_t a = 0; a < 16; ++a)
            for (std::uint8_t b = a + 1; b < 16; ++b)
                for (std::uint8_t c = b + 1; c < 16; ++c)
                    for (std::uint8_t d = c + 1; d < 16; ++d) {
                        out.combo_of_mask[(1u << a) | (1u << b) | (1u << c) | (1u << d)] =
                            static_cast<std::int16_t>(out.combos.size());
                        out.combos.push_back({a, b, c, d});
                    }
        out.unique.resize(grids.size());
        out.grid_for.assign(out.combos.size() * 256, -1);
        std::vector<int> count(256);
        std::vector<int> last(256);
        for (std::size_t ci = 0; ci < out.combos.size(); ++ci) {
            std::fill(count.begin(), count.end(), 0);
            for (std::size_t gi = 0; gi < grids.size(); ++gi) {
                const auto k = combo_key(grids[gi], out.combos[ci]);
                ++count[k];
                last[k] = static_cast<int>(gi);
            }
            for (std::size_t gi = 0; gi < grids.size(); ++gi)
                if (count[combo_key(grids[gi], out.combos[ci])] == 1)
                    out.unique[gi].push_back(static_cast<std::uint16_t>(ci));
            for (int k = 0; k < 256; ++k)
                if (count[static_cast<std::size_t>(k)] == 1)
                    out.grid_for[ci * 256 + static_cast<std::size_t>(k)] =
                        static_cast<std::int16_t>(last[static_cast<std::size_t>(k)]);
        }
        return out;
    }();
    return p;
}

// ---------------------------------------------------------------- layouts

void index_hints(Layout& l) {
    l.hint_vp.fill(0xFF);
    for (int val = 0; val < 4; ++val)
        for (int pos = 0; pos < 16; ++pos)
            l.hint_vp[l.encode_hint[static_cast<std::size_t>(val)][static_cast<std::size_t>(pos)]] =
                static_cast<std::uint8_t>(val << 4 | pos);
}

Layout ascii_layout() {
    Layout l;
    l.name = "ascii";
    for (int i = 0; i < 32; ++i) l.padding.push_back(static_cast<std::uint8_t>(0x20 + i));
    l.pad_marker = 0x3F;
    for (int val = 0; val < 4; ++val)
        for (int pos = 0; pos < 16; ++pos) {
            auto b = static_cast<std::uint8_t>(0x40 | val << 4 | pos);
            if (b == 0x7F) b = '\n';
            l.encode_hint[static_cast<std::size_t>(val)][static_cast<std::size_t>(pos)] = b;
        }
    for (int b = 0; b < 256; ++b)
        if (b & 0x40) {
            l.hint[static_cast<std::size_t>(b)] = true;
            l.group[static_cast<std::size_t>(b)] = static_cast<std::uint8_t>(b & 0x3F);
        }
    l.hint['\n'] = true;
    l.group['\n'] = 0x3F;
    index_hints(l);
    return l;
}

Layout entropy_layout() {
    Layout l;
    l.name = "entropy";
    for (int i = 0; i < 8; ++i) {
        l.padding.push_back(static_cast<std::uint8_t>(0x80 + i));
        l.padding.push_back(static_cast<std::uint8_t>(0x10 + i));
    }
    l.pad_marker = 0x80;
    for (int val = 0; val < 4; ++val)
        for (int pos = 0; pos < 16; ++pos)
            l.encode_hint[static_cast<std::size_t>(val)][static_cast<std::size_t>(pos)] =
                static_cast<std::uint8_t>(val << 5 | pos);
    for (int b = 0; b < 256; ++b) {
        if (b & 0x90) continue;
        l.hint[static_cast<std::size_t>(b)] = true;
        l.group[static_cast<std::size_t>(b)] = static_cast<std::uint8_t>(((b >> 1) & 0x30) | (b & 0x0F));
    }
    index_hints(l);
    return l;
}

// An 8-symbol pattern of 2 'x' (always-set bits that mark a hint), 2 'p'
// (the value) and 4 'v' (the cell), most significant bit first.
Layout custom_layout(const std::string& pattern) {
    std::string cleaned;
    for (char c : trim(pattern))
        if (c != ' ') cleaned.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
    if (cleaned.size() != 8)
        throw std::runtime_error("custom table must have 8 symbols, got " + std::to_string(cleaned.size()));
    std::vector<int> x, p, v;
    for (int i = 0; i < 8; ++i) {
        const int bit = 7 - i;
        switch (cleaned[static_cast<std::size_t>(i)]) {
            case 'x': x.push_back(bit); break;
            case 'p': p.push_back(bit); break;
            case 'v': v.push_back(bit); break;
            default: throw std::runtime_error(std::string("invalid char '") + cleaned[static_cast<std::size_t>(i)] + "' in custom table");
        }
    }
    if (x.size() != 2 || p.size() != 2 || v.size() != 4)
        throw std::runtime_error("custom table must contain exactly 2 x, 2 p, 4 v");
    std::uint8_t xmask = 0;
    for (int b : x) xmask = static_cast<std::uint8_t>(xmask | 1 << b);
    auto bits = [&](int val, int pos, int drop) {
        std::uint8_t out = xmask;
        if (drop >= 0) out = static_cast<std::uint8_t>(out & ~(1 << x[static_cast<std::size_t>(drop)]));
        if (val & 2) out = static_cast<std::uint8_t>(out | 1 << p[0]);
        if (val & 1) out = static_cast<std::uint8_t>(out | 1 << p[1]);
        for (int i = 0; i < 4; ++i)
            if ((pos >> (3 - i)) & 1) out = static_cast<std::uint8_t>(out | 1 << v[static_cast<std::size_t>(i)]);
        return out;
    };
    Layout l;
    l.name = "custom(" + cleaned + ")";
    for (int drop = 0; drop < 2; ++drop)
        for (int val = 0; val < 4; ++val)
            for (int pos = 0; pos < 16; ++pos) {
                const auto b = bits(val, pos, drop);
                if (std::popcount(b) >= 5 && std::find(l.padding.begin(), l.padding.end(), b) == l.padding.end())
                    l.padding.push_back(b);
            }
    std::sort(l.padding.begin(), l.padding.end());
    if (l.padding.empty()) throw std::runtime_error("custom table produced empty padding pool");
    l.pad_marker = l.padding[0];
    for (int val = 0; val < 4; ++val)
        for (int pos = 0; pos < 16; ++pos)
            l.encode_hint[static_cast<std::size_t>(val)][static_cast<std::size_t>(pos)] = bits(val, pos, -1);
    for (int b = 0; b < 256; ++b) {
        if ((b & xmask) != xmask) continue;
        l.hint[static_cast<std::size_t>(b)] = true;
        int val = 0, pos = 0;
        if (b & 1 << p[0]) val |= 2;
        if (b & 1 << p[1]) val |= 1;
        for (int i = 0; i < 4; ++i)
            if (b & 1 << v[static_cast<std::size_t>(i)]) pos |= 1 << (3 - i);
        l.group[static_cast<std::size_t>(b)] = static_cast<std::uint8_t>(val << 4 | pos);
    }
    index_hints(l);
    return l;
}

struct Mode {
    std::string up, down;  // "ascii" or "entropy"
};

Mode parse_mode(std::string_view mode) {
    const std::string raw = lower(trim(mode));
    if (raw.empty() || raw == "entropy" || raw == "prefer_entropy") return {"entropy", "entropy"};
    if (raw == "ascii" || raw == "prefer_ascii") return {"ascii", "ascii"};
    auto token = [](std::string t, std::string& out) {
        t = lower(trim(t));
        if (t == "ascii" || t == "prefer_ascii") out = "ascii";
        else if (t == "entropy" || t == "prefer_entropy" || t.empty()) out = "entropy";
        else return false;
        return true;
    };
    const std::string bad = "invalid ascii mode: " + std::string(mode);
    if (raw.rfind("up_", 0) != 0) throw std::runtime_error(bad);
    const std::string rest = raw.substr(3);
    const auto at = rest.find("_down_");
    if (at == std::string::npos) throw std::runtime_error(bad);
    Mode m;
    if (!token(rest.substr(0, at), m.up) || !token(rest.substr(at + 6), m.down)) throw std::runtime_error(bad);
    return m;
}

std::string canonical(const Mode& m) {
    if (m.up == "ascii" && m.down == "ascii") return "prefer_ascii";
    if (m.up == "entropy" && m.down == "entropy") return "prefer_entropy";
    return "up_" + m.up + "_down_" + m.down;
}

std::shared_ptr<const Table> single_table(const std::string& seed, const std::string& dir, const std::string& pattern) {
    auto t = std::make_shared<Table>();
    if (dir == "ascii") t->layout = ascii_layout();
    else if (!trim(pattern).empty()) t->layout = custom_layout(pattern);
    else t->layout = entropy_layout();
    t->ascii = dir == "ascii";
    const auto h = crypto::sha256(seed);
    GoRand rng(static_cast<std::int64_t>(be64(h.data())));
    std::array<std::uint16_t, 288> order{};
    for (std::size_t i = 0; i < order.size(); ++i) order[i] = static_cast<std::uint16_t>(i);
    rng.shuffle(static_cast<int>(order.size()), [&](int i, int j) {
        std::swap(order[static_cast<std::size_t>(i)], order[static_cast<std::size_t>(j)]);
    });
    t->byte_of_grid.fill(-1);
    for (int b = 0; b < 256; ++b) {
        t->grid_of_byte[static_cast<std::size_t>(b)] = order[static_cast<std::size_t>(b)];
        t->byte_of_grid[order[static_cast<std::size_t>(b)]] = static_cast<std::int16_t>(b);
    }
    return t;
}

// ---------------------------------------------------------- edwards25519
// Just enough curve arithmetic (affine, with OpenSSL bignums) to turn a
// key into its public point once per outbound.
class Ed25519 {
public:
    using Point = std::pair<BIGNUM*, BIGNUM*>;

    Ed25519() : ctx_(BN_CTX_new()) {
        if (!ctx_) throw std::bad_alloc();
        p_ = bn();
        BN_set_bit(p_, 255);
        BN_sub_word(p_, 19);
        l_ = bn();
        BN_hex2bn(&l_, "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
        d_ = mul(sub(zero(), word(121665)), inv(word(121666)));
        const BIGNUM* by = mul(word(4), inv(word(5)));
        BIGNUM* bx = recover_x(by, 0);
        if (!bx) throw std::runtime_error("ed25519: base point");
        base_ = {bx, const_cast<BIGNUM*>(by)};
    }
    ~Ed25519() {
        for (auto* b : pool_) BN_free(b);
        BN_CTX_free(ctx_);
    }
    Ed25519(const Ed25519&) = delete;
    Ed25519& operator=(const Ed25519&) = delete;

    // Point.SetBytes: accepts non-canonical y; false when not on the curve.
    bool decode(std::string_view enc, Point& out) {
        unsigned char b[32];
        std::memcpy(b, enc.data(), 32);
        const int sign = b[31] >> 7;
        b[31] &= 0x7F;
        BIGNUM* y = bn();
        BN_lebin2bn(b, 32, y);
        BN_nnmod(y, y, p_, ctx_);
        BIGNUM* x = recover_x(y, sign);
        if (!x) return false;
        out = {x, y};
        return true;
    }

    std::string encode(const Point& pt) {
        unsigned char b[32];
        BN_bn2lebinpad(pt.second, b, 32);
        if (BN_is_odd(pt.first)) b[31] |= 0x80;
        return std::string(reinterpret_cast<char*>(b), 32);
    }

    // A little-endian scalar; null unless it is canonical (below L).
    BIGNUM* scalar(std::string_view enc) {
        BIGNUM* s = bn();
        BN_lebin2bn(reinterpret_cast<const unsigned char*>(enc.data()), 32, s);
        return BN_cmp(s, l_) < 0 ? s : nullptr;
    }
    BIGNUM* scalar_add(const BIGNUM* a, const BIGNUM* b) {
        BIGNUM* r = bn();
        BN_mod_add(r, a, b, l_, ctx_);
        return r;
    }

    Point base_mult(const BIGNUM* s) {
        Point acc{zero(), word(1)};
        for (int i = BN_num_bits(s) - 1; i >= 0; --i) {
            acc = add(acc, acc);
            if (BN_is_bit_set(s, i)) acc = add(acc, base_);
        }
        return acc;
    }

private:
    BIGNUM* bn() {
        BIGNUM* b = BN_new();
        if (!b) throw std::bad_alloc();
        pool_.push_back(b);
        return b;
    }
    BIGNUM* zero() { return bn(); }
    BIGNUM* word(unsigned long w) {
        BIGNUM* b = bn();
        BN_set_word(b, w);
        return b;
    }
    BIGNUM* mul(const BIGNUM* a, const BIGNUM* b) {
        BIGNUM* r = bn();
        BN_mod_mul(r, a, b, p_, ctx_);
        return r;
    }
    BIGNUM* addm(const BIGNUM* a, const BIGNUM* b) {
        BIGNUM* r = bn();
        BN_mod_add(r, a, b, p_, ctx_);
        return r;
    }
    BIGNUM* sub(const BIGNUM* a, const BIGNUM* b) {
        BIGNUM* r = bn();
        BN_mod_sub(r, a, b, p_, ctx_);
        return r;
    }
    BIGNUM* inv(const BIGNUM* a) {
        BIGNUM* r = bn();
        if (!BN_mod_inverse(r, a, p_, ctx_)) throw std::runtime_error("ed25519: inverse");
        return r;
    }
    // x from y on -x^2 + y^2 = 1 + d x^2 y^2, with the given parity.
    BIGNUM* recover_x(const BIGNUM* y, int sign) {
        const BIGNUM* y2 = mul(y, y);
        const BIGNUM* u = sub(y2, word(1));
        const BIGNUM* v = addm(mul(d_, y2), word(1));
        const BIGNUM* x2 = mul(u, inv(v));
        BIGNUM* x = bn();
        if (!BN_mod_sqrt(x, x2, p_, ctx_)) {
            ERR_clear_error();
            return nullptr;
        }
        if (!BN_is_zero(x) && BN_is_odd(x) != sign) x = sub(p_, x);
        return x;
    }
    // The complete twisted Edwards addition law (a = -1).
    Point add(const Point& a, const Point& b) {
        const BIGNUM* x1y2 = mul(a.first, b.second);
        const BIGNUM* y1x2 = mul(a.second, b.first);
        const BIGNUM* x1x2 = mul(a.first, b.first);
        const BIGNUM* y1y2 = mul(a.second, b.second);
        const BIGNUM* t = mul(d_, mul(x1x2, y1y2));
        BIGNUM* x3 = mul(addm(x1y2, y1x2), inv(addm(word(1), t)));
        BIGNUM* y3 = mul(addm(y1y2, x1x2), inv(sub(word(1), t)));
        return {x3, y3};
    }

    BN_CTX* ctx_;
    std::vector<BIGNUM*> pool_;
    BIGNUM *p_ = nullptr, *l_ = nullptr, *d_ = nullptr;
    Point base_{};
};

}  // namespace

std::string client_seed(std::string_view raw) {
    const std::string key = trim(raw);
    if (key.empty()) return {};
    std::string b;
    if (!crypto::unhex(key, b)) return key;
    if (b.size() != 32 && b.size() != 64) return key;
    Ed25519 ed;
    Ed25519::Point pt;
    if (b.size() == 32 && ed.decode(b, pt)) return crypto::hex(ed.encode(pt));
    // RecoverPublicKey: a master scalar, or the two halves of a split key.
    const BIGNUM* s = ed.scalar(std::string_view(b).substr(0, 32));
    if (!s) return key;
    if (b.size() == 64) {
        const BIGNUM* k = ed.scalar(std::string_view(b).substr(32));
        if (!k) return key;
        s = ed.scalar_add(s, k);
    }
    return crypto::hex(ed.encode(ed.base_mult(s)));
}

std::string user_hash(std::string_view raw) {
    const std::string key = trim(raw);
    if (key.empty()) return std::string(8, '\0');
    std::string b;
    if (crypto::unhex(key, b) && !b.empty()) return crypto::sha256(b).substr(0, 8);
    return crypto::sha256(key).substr(0, 8);
}

std::string canonical_mode(std::string_view mode) { return canonical(parse_mode(mode)); }

TablePair build_tables(const std::string& seed, const std::string& mode, const std::string& pattern) {
    const Mode m = parse_mode(mode);
    const std::string up_pattern = m.up == "entropy" ? pattern : "";
    const std::string down_pattern = m.down == "entropy" ? pattern : "";
    TablePair pair;
    const std::string sep(1, '\0');
    const auto sum = crypto::sha256("sudoku-table-hint" + sep + seed + sep + canonical(m) + sep +
                                    lower(trim(up_pattern)) + sep + lower(trim(down_pattern)));
    pair.hint = be32(sum.data());
    pair.up = single_table(seed, m.up, up_pattern);
    pair.down = m.up == m.down ? pair.up : single_table(seed, m.down, down_pattern);
    return pair;
}

std::size_t Table::puzzles(std::uint8_t b) const { return sudoku::puzzles().unique[grid_of_byte[b]].size(); }

std::array<std::uint8_t, 4> Table::puzzle(std::uint8_t b, std::size_t i) const {
    const auto& pz = sudoku::puzzles();
    const auto g = grid_of_byte[b];
    const auto& combo = pz.combos[pz.unique[g][i]];
    const auto& grid = all_grids()[g];
    std::array<std::uint8_t, 4> out{};
    for (std::size_t k = 0; k < 4; ++k)
        out[k] = layout.encode_hint[static_cast<std::size_t>(grid[combo[k]] - 1)][combo[k]];
    return out;
}

int Table::decode(const std::uint8_t h[4]) const {
    unsigned mask = 0;
    std::uint8_t val[16];
    for (int i = 0; i < 4; ++i) {
        const auto vp = layout.hint_vp[h[i]];
        if (vp == 0xFF) return -1;
        mask |= 1u << (vp & 0x0F);
        val[vp & 0x0F] = static_cast<std::uint8_t>(vp >> 4);
    }
    const auto& pz = sudoku::puzzles();
    const int ci = pz.combo_of_mask[mask];
    if (ci < 0) return -1;  // repeated cell
    const auto& combo = pz.combos[static_cast<std::size_t>(ci)];
    unsigned key = 0;
    for (int i = 0; i < 4; ++i) key |= static_cast<unsigned>(val[combo[static_cast<std::size_t>(i)]]) << (2 * i);
    const int g = pz.grid_for[static_cast<std::size_t>(ci) * 256 + key];
    return g < 0 ? -1 : byte_of_grid[static_cast<std::size_t>(g)];
}

std::string table_digest(const Table& t) {
    std::string data;
    for (int b = 0; b < 256; ++b) {
        const auto n = t.puzzles(static_cast<std::uint8_t>(b));
        put_be16(data, static_cast<std::uint16_t>(n));
        for (std::size_t i = 0; i < n; ++i) {
            const auto p = t.puzzle(static_cast<std::uint8_t>(b), i);
            data.append(reinterpret_cast<const char*>(p.data()), 4);
        }
    }
    data.append(reinterpret_cast<const char*>(t.layout.padding.data()), t.layout.padding.size());
    return crypto::hex(crypto::sha256(data)).substr(0, 16);
}

// ------------------------------------------------------- obfuscation codec

std::uint64_t Rand::u64() {
    have_cached_ = false;
    std::uint64_t x = state_;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state_ = x;
    return x * 0x2545f4914f6cdd1dull;
}

std::uint32_t Rand::u32() {
    if (have_cached_) {
        have_cached_ = false;
        return cached_;
    }
    const auto v = u64();
    cached_ = static_cast<std::uint32_t>(v);
    have_cached_ = true;
    return static_cast<std::uint32_t>(v >> 32);
}

constexpr std::uint64_t kProbOne = std::uint64_t{1} << 32;

std::uint64_t padding_threshold(Rand& r, int min, int max) {
    min = std::clamp(min, 0, 100);
    max = std::clamp(std::max(max, min), 0, 100);
    const std::uint64_t lo = static_cast<std::uint64_t>(min) * kProbOne / 100;
    const std::uint64_t hi = static_cast<std::uint64_t>(max) * kProbOne / 100;
    if (hi <= lo) return lo;
    return lo + ((std::uint64_t{r.u32()} * (hi - lo)) >> 32);
}

namespace {
constexpr std::uint8_t kPerm4[24][4] = {
    {0, 1, 2, 3}, {0, 1, 3, 2}, {0, 2, 1, 3}, {0, 2, 3, 1}, {0, 3, 1, 2}, {0, 3, 2, 1},
    {1, 0, 2, 3}, {1, 0, 3, 2}, {1, 2, 0, 3}, {1, 2, 3, 0}, {1, 3, 0, 2}, {1, 3, 2, 0},
    {2, 0, 1, 3}, {2, 0, 3, 1}, {2, 1, 0, 3}, {2, 1, 3, 0}, {2, 3, 0, 1}, {2, 3, 1, 0},
    {3, 0, 1, 2}, {3, 0, 2, 1}, {3, 1, 0, 2}, {3, 1, 2, 0}, {3, 2, 0, 1}, {3, 2, 1, 0},
};
}  // namespace

void encode(const Table& t, Rand& r, std::uint64_t threshold, std::string_view in, std::string& out) {
    const auto& pads = t.layout.padding;
    const int npad = static_cast<int>(pads.size());
    const bool always = threshold >= kProbOne;
    auto maybe_pad = [&] {
        if (threshold == 0) return;
        if (always || std::uint64_t{r.u32()} < threshold)
            out.push_back(static_cast<char>(pads[static_cast<std::size_t>(r.intn(npad))]));
    };
    out.reserve(out.size() + in.size() * (threshold ? 6 : 4) + 1);
    for (const char c : in) {
        const auto b = static_cast<std::uint8_t>(c);
        maybe_pad();
        const auto puzzle = t.puzzle(b, static_cast<std::size_t>(r.intn(static_cast<int>(t.puzzles(b)))));
        const auto* perm = kPerm4[r.intn(24)];
        for (int i = 0; i < 4; ++i) {
            maybe_pad();
            out.push_back(static_cast<char>(puzzle[perm[i]]));
        }
    }
    if (!in.empty()) maybe_pad();
}

void Decoder::feed(const char* data, std::size_t n, std::string& out) {
    const Table& t = *t_;
    const Layout& l = t.layout;
    for (std::size_t i = 0; i < n; ++i) {
        const auto b = static_cast<std::uint8_t>(data[i]);
        if (!l.hint[b]) {
            if (packed_ && b == l.pad_marker) {
                bits_ = 0;
                bit_count_ = 0;
            }
            continue;
        }
        if (packed_) {
            bits_ = bits_ << 6 | l.group[b];
            bit_count_ += 6;
            if (bit_count_ >= 8) {
                bit_count_ -= 8;
                out.push_back(static_cast<char>(bits_ >> bit_count_));
                bits_ &= (std::uint64_t{1} << bit_count_) - 1;
            }
            continue;
        }
        hints_[hint_count_++] = b;
        if (hint_count_ < 4) continue;
        hint_count_ = 0;
        const int v = t.decode(hints_);
        if (v < 0) fail("sudoku: INVALID_SUDOKU_MAP_MISS");
        out.push_back(static_cast<char>(v));
    }
}

}  // namespace sudoku
}  // namespace ms::proxy

namespace ms::proxy {
namespace {

constexpr unsigned char kKipClientHello = 0x01;
constexpr unsigned char kKipServerHello = 0x02;
constexpr unsigned char kKipOpenTcp = 0x10;
constexpr unsigned char kKipStartUot = 0x12;
constexpr std::uint32_t kKipFeatAll = 1 | 2 | 4 | 16;
constexpr unsigned char kKipStartMux = 0x11;
constexpr std::size_t kKipMaxPayload = 64 * 1024;

// The obfuscated connection: puzzles on the way up, puzzles or packed
// groups on the way down. A fake HTTP request header, if any, goes out raw
// in front of the first write.
class ObfsStream final : public net::Stream {
public:
    ObfsStream(StreamPtr raw, const sudoku::TablePair& tables, bool pure, int pmin, int pmax, std::string prefix)
        : raw_(std::move(raw)), up_(tables.up), dec_(tables.down, !pure), rng_(crypto::random_u64()),
          prefix_(std::move(prefix)) {
        threshold_ = sudoku::padding_threshold(rng_, pmin, pmax);
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::string out = std::move(prefix_);
        prefix_.clear();
        sudoku::encode(*up_, rng_, threshold_, std::string_view(static_cast<const char*>(buf), n), out);
        if (!out.empty()) raw_->write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        while (pos_ >= plain_.size()) {
            plain_.clear();
            pos_ = 0;
            if (eof_) return 0;
            char raw[32 * 1024];
            const std::size_t got = raw_->read_some(raw, sizeof raw, dl);
            if (got == 0) {
                eof_ = true;
                return 0;
            }
            dec_.feed(raw, got, plain_);
        }
        const std::size_t k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ += k;
        return k;
    }

    void close() override { raw_->close(); }
    std::string remote_address() const override { return raw_->remote_address(); }
    bool cooperative_reads() const override { return raw_->cooperative_reads(); }

private:
    StreamPtr raw_;
    std::shared_ptr<const sudoku::Table> up_;
    sudoku::Decoder dec_;
    sudoku::Rand rng_;
    std::uint64_t threshold_ = 0;
    std::string prefix_, plain_;
    std::size_t pos_ = 0;
    bool eof_ = false;
};

std::uint32_t random_counter32() {
    for (;;) {
        const auto v = static_cast<std::uint32_t>(crypto::random_u64());
        if (v != 0 && v != ~std::uint32_t{0}) return v;
    }
}

std::uint64_t random_counter64() {
    for (;;) {
        const auto v = crypto::random_u64();
        if (v != 0 && v != ~std::uint64_t{0}) return v;
    }
}

// crypto.RecordConn: frames of be16 body length, a 12-byte header (epoch,
// sequence number) and the sealed payload; the header is nonce and AAD.
// Each direction derives a key per epoch from its base key, and the sender
// moves to the next epoch every 32 MiB.
class RecordStream final : public net::Stream {
public:
    static constexpr std::size_t kHeader = 12, kMaxBody = 65535;
    static constexpr std::int64_t kKeyUpdateAfter = 32 << 20;

    RecordStream(StreamPtr inner, std::string method, std::string send_base, std::string recv_base)
        : inner_(std::move(inner)), method_(std::move(method)) {
        rekey(std::move(send_base), std::move(recv_base));
    }

    void rekey(std::string send_base, std::string recv_base) {
        send_base_ = std::move(send_base);
        recv_base_ = std::move(recv_base);
        send_epoch_ = random_counter32();
        send_seq_ = random_counter64();
        send_bytes_ = 0;
        send_updates_ = 0;
        recv_init_ = false;
        send_aead_.reset();
        recv_aead_.reset();
        plain_.clear();
        pos_ = 0;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        if (method_ == "none") return inner_->write_all(buf, n, dl);
        std::string_view p(static_cast<const char*>(buf), n);
        std::string out;
        while (!p.empty()) {
            if (!send_aead_ || send_aead_epoch_ != send_epoch_) {
                send_aead_ = make(send_base_, send_epoch_);
                send_aead_epoch_ = send_epoch_;
            }
            const std::size_t k = std::min(p.size(), kMaxBody - kHeader - send_aead_->overhead());
            std::string header;
            put_be32(header, send_epoch_);
            put_be64(header, send_seq_++);
            const std::string sealed = send_aead_->seal(header, p.substr(0, k), header);
            put_be16(out, static_cast<std::uint16_t>(kHeader + sealed.size()));
            out += header;
            out += sealed;
            p.remove_prefix(k);
            send_bytes_ += static_cast<std::int64_t>(k);
            if (send_bytes_ >= kKeyUpdateAfter * (send_updates_ + 1)) {
                ++send_epoch_;
                ++send_updates_;
                send_seq_ = random_counter64();
            }
        }
        inner_->write_all(out, dl);
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (method_ == "none") return inner_->read_some(buf, n, dl);
        while (pos_ >= plain_.size()) {
            plain_.clear();
            pos_ = 0;
            char len[2];
            const std::size_t got = inner_->read_some(len, 2, dl);
            if (got == 0) return 0;
            if (got == 1) inner_->read_exact(len + 1, 1, dl);
            const std::size_t body_len = be16(len);
            if (body_len < kHeader) fail("sudoku: frame too short");
            std::string body(body_len, '\0');
            inner_->read_exact(body.data(), body.size(), dl);
            const std::uint32_t epoch = be32(body.data());
            const std::uint64_t seq = be64(body.data() + 4);
            if (recv_init_) {
                if (epoch < recv_epoch_) fail("sudoku: replayed record epoch");
                if (epoch == recv_epoch_ && seq != recv_seq_) fail("sudoku: record out of order");
                if (epoch > recv_epoch_ && epoch - recv_epoch_ > 8) fail("sudoku: record epoch jump too large");
            }
            if (!recv_aead_ || recv_aead_epoch_ != epoch) {
                recv_aead_ = make(recv_base_, epoch);
                recv_aead_epoch_ = epoch;
            }
            const std::string_view header(body.data(), kHeader);
            if (!recv_aead_->open(header, std::string_view(body).substr(kHeader), plain_, header))
                fail("sudoku: record decryption failed");
            recv_epoch_ = epoch;
            recv_seq_ = seq + 1;
            recv_init_ = true;
        }
        const std::size_t k = std::min(n, plain_.size() - pos_);
        std::memcpy(buf, plain_.data() + pos_, k);
        pos_ += k;
        return k;
    }

    void close() override { inner_->close(); }
    std::string remote_address() const override { return inner_->remote_address(); }
    bool cooperative_reads() const override { return inner_->cooperative_reads(); }

private:
    crypto::AeadPtr make(const std::string& base, std::uint32_t epoch) const {
        std::string info = "sudoku-record:" + method_;
        put_be32(info, epoch);
        std::string key = crypto::hmac("SHA256", base, info);
        if (method_ == "aes-128-gcm") key.resize(16);
        auto a = crypto::make_aead(method_, key);
        if (!a) fail("sudoku: unsupported cipher: " + method_);
        return a;
    }

    StreamPtr inner_;
    std::string method_, send_base_, recv_base_;
    crypto::AeadPtr send_aead_, recv_aead_;
    std::uint32_t send_aead_epoch_ = 0, recv_aead_epoch_ = 0;
    std::uint32_t send_epoch_ = 0, recv_epoch_ = 0;
    std::uint64_t send_seq_ = 0, recv_seq_ = 0;
    std::int64_t send_bytes_ = 0;
    std::int64_t send_updates_ = 0;
    bool recv_init_ = false;
    std::string plain_;
    std::size_t pos_ = 0;
};

void write_kip(net::Stream& s, unsigned char type, std::string_view payload, Deadline dl) {
    if (payload.size() > kKipMaxPayload) fail("sudoku: kip payload too large");
    std::string m = "kip";
    m.push_back(static_cast<char>(type));
    put_be16(m, static_cast<std::uint16_t>(payload.size()));
    m += payload;
    s.write_all(m, dl);
}

std::string read_kip(net::Stream& s, unsigned char& type, Deadline dl) {
    char h[6];
    s.read_exact(h, sizeof h, dl);
    if (std::memcmp(h, "kip", 3) != 0) fail("sudoku: kip protocol error: bad magic");
    type = static_cast<unsigned char>(h[3]);
    std::string payload(be16(h + 4), '\0');
    if (!payload.empty()) s.read_exact(payload.data(), payload.size(), dl);
    return payload;
}

template <std::size_t N>
const char* pick(const char* const (&list)[N]) {
    return list[crypto::random_u64() % N];
}

std::string trim_port(const std::string& hostport) {
    if (!hostport.empty() && hostport.front() == '[') {
        const auto close = hostport.find(']');
        if (close != std::string::npos) return hostport.substr(1, close - 1);
    }
    const auto colon = hostport.rfind(':');
    if (colon != std::string::npos && hostport.find(':') == colon) return hostport.substr(0, colon);
    return hostport;
}

// httpmask.WriteRandomRequestHeaderWithPathRoot: a plausible upload POST,
// or (one time in five) a WebSocket upgrade.
std::string http_mask_header(const std::string& host, const std::string& path_root) {
    static const char* const kUserAgents[] = {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
    };
    static const char* const kAccepts[] = {
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "application/json, text/plain, */*",
        "application/octet-stream",
        "*/*",
    };
    static const char* const kLanguages[] = {
        "en-US,en;q=0.9", "en-GB,en;q=0.9", "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
    };
    static const char* const kEncodings[] = {"gzip, deflate, br", "gzip, deflate", "br, gzip, deflate"};
    static const char* const kPaths[] = {
        "/api/v1/upload", "/data/sync", "/uploads/raw", "/api/report", "/feed/update",
        "/v2/events",     "/v1/telemetry", "/session", "/stream",     "/ws",
    };
    static const char* const kContentTypes[] = {"application/octet-stream", "application/x-protobuf", "application/json"};

    std::string path = pick(kPaths);
    if (!path_root.empty()) path = "/" + path_root + path;
    const std::string common = "Host: " + host + "\r\nUser-Agent: " + pick(kUserAgents) + "\r\nAccept: " +
                               pick(kAccepts) + "\r\nAccept-Language: " + pick(kLanguages) +
                               "\r\nAccept-Encoding: " + pick(kEncodings) +
                               "\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n";
    std::string out;
    if (crypto::random_u64() % 10 < 2) {
        static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string key;  // base64 of 16 random bytes
        const std::string raw = crypto::random_bytes(16);
        for (std::size_t i = 0; i < 15; i += 3) {
            const auto v = static_cast<unsigned>(static_cast<unsigned char>(raw[i])) << 16 |
                           static_cast<unsigned>(static_cast<unsigned char>(raw[i + 1])) << 8 |
                           static_cast<unsigned char>(raw[i + 2]);
            for (int s = 18; s >= 0; s -= 6) key.push_back(kB64[(v >> s) & 63]);
        }
        const auto last = static_cast<unsigned char>(raw[15]);
        key.push_back(kB64[last >> 2]);
        key.push_back(kB64[(last & 3) << 4]);
        key += "==";
        out = "GET " + path + " HTTP/1.1\r\n" + common +
              "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key +
              "\r\nOrigin: https://" + trim_port(host) + "\r\n\r\n";
    } else {
        const auto length = 4 * 1024 + crypto::random_u64() % (10 * 1024 * 1024 - 4 * 1024 + 1);
        out = "POST " + path + " HTTP/1.1\r\n" + common + "Content-Type: " + pick(kContentTypes) +
              "\r\nContent-Length: " + std::to_string(length);
        if (crypto::random_u64() % 2 == 0) out += "\r\nX-Requested-With: XMLHttpRequest";
        if (crypto::random_u64() % 3 == 0) out += "\r\nReferer: https://" + trim_port(host) + "/";
        out += "\r\n\r\n";
    }
    return out;
}

// UoT over the session: be16 address length, be16 payload length, the
// SOCKS-style address, the payload.
class SudokuUdp final : public net::PacketConn {
public:
    explicit SudokuUdp(StreamPtr s) : s_(std::move(s)) {}

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        if (!s_) fail("sudoku: closed packet connection");
        if (n > 64 * 1024) fail("sudoku: UDP payload too large");
        if (to.host.empty() || to.host.size() > 255) fail("sudoku: invalid UDP destination");
        const std::string addr = socks_addr(to.host, to.port);
        std::string frame;
        put_be16(frame, static_cast<std::uint16_t>(addr.size()));
        put_be16(frame, static_cast<std::uint16_t>(n));
        frame += addr;
        frame.append(static_cast<const char*>(buf), n);
        s_->write_all(frame, dl);
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        for (;;) {
            if (!s_) fail("sudoku: closed packet connection");
            char h[4];
            const std::size_t got = s_->read_some(h, sizeof h, dl);
            if (got == 0) throw NetError(NetError::Kind::Closed, "sudoku: packet connection closed");
            if (got < sizeof h) s_->read_exact(h + got, sizeof h - got, dl);
            const std::size_t alen = be16(h), plen = be16(h + 2);
            if (alen == 0) fail("sudoku: invalid UoT address length");
            std::string addr(alen, '\0');
            s_->read_exact(addr.data(), addr.size(), dl);
            std::string payload(plen, '\0');
            if (plen) s_->read_exact(payload.data(), plen, dl);
            std::size_t off = 0;
            if (!parse_socks_addr(addr, off, from.host, from.port)) continue;  // dropped, as mihomo does
            const std::size_t k = std::min(n, payload.size());
            std::memcpy(buf, payload.data(), k);
            return k;
        }
    }

    void close() override {
        if (auto s = std::move(s_)) s->close();
    }

private:
    StreamPtr s_;
};

class SudokuOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Sudoku"; }
    bool supports_udp() const override { return true; }

    std::unique_ptr<RecordStream> handshake_mode(sudoku::HttpMaskOptions mask, Deadline dl) {
        const bool legacy = mask.mode == "legacy";
        auto raw = !http_mask || legacy ? dial_server(server, port, dl, opts)
                                        : sudoku::open_http_mask(mask, server, port, seed, opts, dl);
        std::size_t idx = 0;
        const bool has_hint = tables.size() > 1;
        if (has_hint) idx = static_cast<unsigned char>(crypto::random_bytes(1)[0]) % tables.size();
        const auto& pair = tables[idx];
        std::string prefix;
        if (http_mask && legacy) prefix = http_mask_header(addr(), mask.path_root);
        auto obfs = std::make_unique<ObfsStream>(std::move(raw), pair, pure_downlink, padding_min, padding_max,
                                                 std::move(prefix));
        auto rc = std::make_unique<RecordStream>(std::move(obfs), method, psk_c2s, psk_s2c);

        const auto kp = crypto::x25519_generate();
        const std::string nonce = crypto::random_bytes(16);
        std::string hello;
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        put_be64(hello, static_cast<std::uint64_t>(now));
        hello += user_hash;
        hello += nonce;
        hello += kp.pub;
        put_be32(hello, kKipFeatAll);
        if (has_hint) put_be32(hello, pair.hint);
        write_kip(*rc, kKipClientHello, hello, dl);

        unsigned char type = 0;
        const std::string sh = read_kip(*rc, type, dl);
        if (type != kKipServerHello) fail("sudoku: unexpected handshake message: " + std::to_string(type));
        if (sh.size() != 16 + 32 + 4) fail("sudoku: server hello bad len: " + std::to_string(sh.size()));
        if (sh.compare(0, 16, nonce) != 0) fail("sudoku: handshake nonce mismatch");
        const std::string shared = crypto::x25519_shared(kp.priv, sh.substr(16, 32));
        if (shared.empty()) fail("sudoku: ecdh failed");
        const std::string prk = crypto::hkdf_extract("SHA256", crypto::sha256(seed), shared + nonce);
        rc->rekey(crypto::hkdf_expand("SHA256", prk, "sudoku-session-c2s", 32),
                  crypto::hkdf_expand("SHA256", prk, "sudoku-session-s2c", 32));
        return rc;
    }

    std::unique_ptr<RecordStream> handshake(Deadline dl) {
        if (!http_mask || mask.mode != "auto") return handshake_mode(mask, dl);
        auto attempt = mask;
        attempt.mode = "stream";
        const auto now = net::Clock::now();
        const auto stream_deadline = now + std::min((dl - now) * 2 / 3,
                                                   std::chrono::duration_cast<net::Clock::duration>(std::chrono::seconds(20)));
        try {
            return handshake_mode(attempt, stream_deadline);
        } catch (const NetError& stream_error) {
            attempt.mode = "poll";
            try {
                return handshake_mode(attempt, dl);
            } catch (const NetError& poll_error) {
                throw NetError(poll_error.kind(), std::string("sudoku: auto HTTP mask: stream: ") +
                                                    stream_error.what() + "; poll: " + poll_error.what());
            }
        }
    }

    StreamPtr dial(const std::string& h, std::uint16_t p, Deadline dl) override {
        if (h.size() > 255) fail("sudoku: domain too long");
        if (multiplex) {
            const auto target = socks_addr(h, p);
            for (int attempt = 0;; ++attempt) {
                auto session = mux_session(dl);
                try {
                    return sudoku::open_mux_stream(session, target, dl);
                } catch (const NetError&) {
                    if (attempt != 0 || sudoku::mux_session_alive(session) || net::Clock::now() >= dl) throw;
                }
            }
        }
        auto rc = handshake(dl);
        write_kip(*rc, kKipOpenTcp, socks_addr(h, p), dl);
        return rc;
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto rc = handshake(dl);
        write_kip(*rc, kKipStartUot, {}, dl);
        return std::make_unique<SudokuUdp>(std::move(rc));
    }

    Opts opts;
    std::string seed, user_hash, method = "chacha20-poly1305", psk_c2s, psk_s2c;
    sudoku::HttpMaskOptions mask;
    std::vector<sudoku::TablePair> tables;
    int padding_min = 10, padding_max = 30;
    bool pure_downlink = true, http_mask = true;
    bool multiplex = false;

private:
    sudoku::MuxSessionPtr mux_session(Deadline dl) {
        std::unique_lock lock(mux_mu_, std::defer_lock);
        if (!lock.try_lock_until(dl)) throw NetError(NetError::Kind::Timeout, "sudoku: mux dial deadline");
        if (!sudoku::mux_session_alive(mux_)) {
            auto rc = handshake(dl);
            write_kip(*rc, kKipStartMux, {}, dl);
            mux_ = sudoku::start_mux_session(std::move(rc));
        }
        return mux_;
    }
    std::timed_mutex mux_mu_;
    sudoku::MuxSessionPtr mux_;
};

bool valid_path_root(const std::string& v) {
    if (v.empty()) return false;
    return std::all_of(v.begin(), v.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    });
}

std::string trim_slashes(std::string s) {
    while (!s.empty() && s.front() == '/') s.erase(0, 1);
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

}  // namespace

OutboundPtr make_sudoku(const Opts& o, std::string& err) {
    auto ob = std::make_unique<SudokuOutbound>();
    fill_common(*ob, o);
    ob->opts = o;
    if (ob->server.empty()) {
        err = "server is required";
        return nullptr;
    }
    const std::string key = o.str("key");
    if (key.empty()) {
        err = "key is required";
        return nullptr;
    }
    try {
        // ResolvePadding: a lone bound drags the default other bound along.
        const bool has_min = o.has("padding-min"), has_max = o.has("padding-max");
        int pmin = has_min ? static_cast<int>(o.integer("padding-min")) : 10;
        int pmax = has_max ? static_cast<int>(o.integer("padding-max")) : 30;
        if (!has_min && has_max && pmax < pmin) pmin = pmax;
        if (!has_max && has_min && pmax < pmin) pmax = pmin;
        if (pmin < 0 || pmin > 100) throw std::runtime_error("padding-min must be between 0 and 100, got " + std::to_string(pmin));
        if (pmax < 0 || pmax > 100) throw std::runtime_error("padding-max must be between 0 and 100, got " + std::to_string(pmax));
        if (pmax < pmin)
            throw std::runtime_error("padding-max (" + std::to_string(pmax) + ") must be >= padding-min (" +
                                     std::to_string(pmin) + ")");
        ob->padding_min = pmin;
        ob->padding_max = pmax;

        std::string mode;
        try {
            mode = sudoku::canonical_mode(o.str("table-type"));
        } catch (const std::exception&) {
            throw std::runtime_error(
                "table-type must be prefer_ascii, prefer_entropy, up_ascii_down_entropy, or up_entropy_down_ascii");
        }
        ob->pure_downlink = o.boolean("enable-pure-downlink", true);

        bool disable_mask = o.has("http-mask") ? !o.boolean("http-mask") : false;
        std::string mask_mode = o.str("http-mask-mode", "legacy");
        if (mask_mode.empty()) mask_mode = "legacy";
        bool mask_tls = o.boolean("http-mask-tls");
        std::string mask_host = trim(o.str("http-mask-host"));
        std::string path_root = trim(o.str("path-root"));
        std::string multiplex = "off";
        if (const auto m = trim(o.str("multiplex")); !m.empty()) multiplex = m;
        if (const auto m = trim(o.str("http-mask-multiplex")); !m.empty()) multiplex = m;
        if (const Opts hm = o.sub("httpmask"); hm.valid()) {
            disable_mask = hm.boolean("disable");
            if (const auto m = hm.str("mode"); !m.empty()) mask_mode = m;
            mask_tls = hm.boolean("tls");
            mask_host = trim(hm.str("host"));
            if (const auto pr = trim(hm.str("path-root")); !pr.empty()) path_root = pr;
            if (const auto m = trim(hm.str("multiplex")); !m.empty()) multiplex = m;
        }
        mask_mode = lower(trim(mask_mode));
        if (mask_mode != "legacy" && mask_mode != "stream" && mask_mode != "poll" && mask_mode != "auto" &&
            mask_mode != "ws")
            throw std::runtime_error("invalid http-mask-mode: " + mask_mode +
                                     ", must be one of: legacy, stream, poll, auto, ws");
        if (!path_root.empty()) {
            path_root = trim_slashes(path_root);
            if (!valid_path_root(path_root)) throw std::runtime_error("invalid http-mask-path-root");
        }
        multiplex = lower(multiplex);
        if (multiplex != "off" && multiplex != "auto" && multiplex != "on")
            throw std::runtime_error("invalid multiplex: \"" + multiplex + "\", must be one of: off, auto, on");
        ob->multiplex = multiplex == "on";
        ob->http_mask = !disable_mask;
        ob->mask = {mask_mode, path_root, mask_host, mask_tls, {}};
        if (ob->http_mask && multiplex == "auto" &&
            (mask_mode == "stream" || mask_mode == "poll" || mask_mode == "auto"))
            ob->mask.client = sudoku::make_http_mask_client();

        const std::string method = o.str("aead-method", "chacha20-poly1305");
        if (method != "aes-128-gcm" && method != "chacha20-poly1305" && method != "none")
            throw std::runtime_error("invalid aead-method: " + method +
                                     ", must be one of: aes-128-gcm, chacha20-poly1305, none");
        ob->method = method;

        ob->seed = sudoku::client_seed(key);
        ob->user_hash = sudoku::user_hash(key);
        const std::string base = crypto::sha256(ob->seed);
        ob->psk_c2s = crypto::hkdf_expand("SHA256", base, "sudoku-psk-c2s", 32);
        ob->psk_s2c = crypto::hkdf_expand("SHA256", base, "sudoku-psk-s2c", 32);

        std::vector<std::string> patterns = o.list("custom-tables");
        if (patterns.empty() && !trim(o.str("custom-table")).empty()) patterns.push_back(o.str("custom-table"));
        if (patterns.empty()) patterns.emplace_back();
        for (const auto& pattern : patterns) ob->tables.push_back(sudoku::build_tables(ob->seed, mode, trim(pattern)));
    } catch (const std::exception& e) {
        err = std::string("sudoku: ") + e.what();
        return nullptr;
    }
    return ob;
}

}  // namespace ms::proxy
