// Sudoku: Go's math/rand, the key-to-seed mapping and the obfuscation tables
// against values printed by mihomo's own code; the codec round trip; and
// option parsing. The wire protocol is covered by the interop tests.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include <numeric>
#include <set>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/go_rand.hpp"
#include "proxy/sudoku.hpp"

namespace sk = ms::proxy::sudoku;

TEST(GoRand, MatchesMathRand) {
    // rand.New(rand.NewSource(-1234567890123)): Uint32 x4, Intn(1000),
    // then Shuffle of 0..9.
    ms::proxy::GoRand r(-1234567890123);
    EXPECT_EQ(r.uint32(), 3050794065u);
    EXPECT_EQ(r.uint32(), 3187710817u);
    EXPECT_EQ(r.uint32(), 812918676u);
    EXPECT_EQ(r.uint32(), 2783646894u);
    EXPECT_EQ(r.intn(1000), 881);
    std::vector<int> xs(10);
    std::iota(xs.begin(), xs.end(), 0);
    r.shuffle(10, [&](int i, int j) { std::swap(xs[static_cast<std::size_t>(i)], xs[static_cast<std::size_t>(j)]); });
    EXPECT_EQ(xs, (std::vector<int>{8, 9, 1, 5, 6, 2, 3, 0, 4, 7}));
}

TEST(Sudoku, ClientSeed) {
    const std::string zero32(64, '0');
    const std::pair<const char*, const char*> cases[] = {
        {"test-key", "test-key"},
        {"  spaced key  ", "spaced key"},
        // Public keys (valid points) pass through, re-encoded canonically.
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "0000000000000000000000000000000000000000000000000000000000000000"},
        {"5866666666666666666666666666666666666666666666666666666666666666",
         "5866666666666666666666666666666666666666666666666666666666666666"},
        {"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         "0000000000000000000000000000000000000000000000000000000000000000"},
        {"ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F",
         "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
        // Non-canonical y (and x = 0 with the sign bit) decode like Go.
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         "1200000000000000000000000000000000000000000000000000000000000000"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "1200000000000000000000000000000000000000000000000000000000000080"},
        {"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
        {"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         "0100000000000000000000000000000000000000000000000000000000000000"},
        // 31 bytes: neither a key nor a scalar.
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
        // Master scalars.
        {"0200000000000000000000000000000000000000000000000000000000000000",
         "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"},
        {"0700000000000000000000000000000000000000000000000000000000000000",
         "b862409fb5c4c4123df2abf7462b88f041ad36dd6864ce872fd5472be363c5b1"},
        {"0d00000000000000000000000000000000000000000000000000000000000000",
         "801f40eaaee1ef8723279a28b2cf4037b889dad222604678748b53ed0db0db92"},
        // A split key r || k.
        {"0100000000000000000000000000000000000000000000000000000000000000"
         "0200000000000000000000000000000000000000000000000000000000000000",
         "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712"},
    };
    for (const auto& [in, want] : cases) EXPECT_EQ(sk::client_seed(in), want) << in;
}

TEST(Sudoku, UserHash) {
    EXPECT_EQ(ms::proxy::crypto::hex(sk::user_hash("test-key")), "62af8704764faf8e");
    EXPECT_EQ(ms::proxy::crypto::hex(sk::user_hash("abcd")), "123d4c7ef2d1600a");
    EXPECT_EQ(ms::proxy::crypto::hex(sk::user_hash("ABCD")), "123d4c7ef2d1600a");
    EXPECT_EQ(ms::proxy::crypto::hex(sk::user_hash("abc")), "ba7816bf8f01cfea");
    EXPECT_EQ(ms::proxy::crypto::hex(sk::user_hash(" 0102 ")), "a12871fee210fb86");
}

TEST(Sudoku, TablesMatchMihomo) {
    // obfs/sudoku.NewTableWithCustom("test-key", mode, pattern): hint and a
    // digest of EncodeTable and PaddingPool of each direction.
    struct Case {
        const char *mode, *pattern;
        std::uint32_t hint;
        const char *up, *down;
    };
    const Case cases[] = {
        {"prefer_entropy", "", 0x0f252fc1, "77a3ce247367bbab", "77a3ce247367bbab"},
        {"prefer_entropy", "xpxvvpvv", 0x8101d8af, "4886611a5e48325c", "4886611a5e48325c"},
        {"prefer_entropy", "VVPXPXVV", 0xb69eaef1, "ec8fcedef4bed644", "ec8fcedef4bed644"},
        {"prefer_ascii", "", 0x23d22c64, "03502584851679e7", "03502584851679e7"},
        {"prefer_ascii", "xpxvvpvv", 0x23d22c64, "03502584851679e7", "03502584851679e7"},
        {"up_ascii_down_entropy", "", 0xa61b6f55, "03502584851679e7", "77a3ce247367bbab"},
        {"up_ascii_down_entropy", "xpxvvpvv", 0x44d545a4, "03502584851679e7", "4886611a5e48325c"},
        {"up_entropy_down_ascii", "", 0x4832502a, "77a3ce247367bbab", "03502584851679e7"},
        {"up_entropy_down_ascii", "VVPXPXVV", 0x287099ea, "ec8fcedef4bed644", "03502584851679e7"},
    };
    for (const auto& c : cases) {
        const auto pair = sk::build_tables("test-key", c.mode, c.pattern);
        EXPECT_EQ(pair.hint, c.hint) << c.mode << " " << c.pattern;
        EXPECT_EQ(sk::table_digest(*pair.up), c.up) << c.mode << " " << c.pattern;
        EXPECT_EQ(sk::table_digest(*pair.down), c.down) << c.mode << " " << c.pattern;
        EXPECT_EQ(pair.up == pair.down, std::string(c.up) == c.down);
    }
}

TEST(Sudoku, Modes) {
    EXPECT_EQ(sk::canonical_mode(""), "prefer_entropy");
    EXPECT_EQ(sk::canonical_mode("ASCII"), "prefer_ascii");
    EXPECT_EQ(sk::canonical_mode("up_ascii_down_prefer_entropy"), "up_ascii_down_entropy");
    EXPECT_EQ(sk::canonical_mode("up_entropy_down_entropy"), "prefer_entropy");
    EXPECT_THROW(sk::canonical_mode("binary"), std::exception);
    EXPECT_THROW(sk::canonical_mode("up_ascii"), std::exception);
    EXPECT_THROW(sk::build_tables("k", "prefer_entropy", "xxpvvvvv"), std::exception);  // 2 x, 1 p
    EXPECT_THROW(sk::build_tables("k", "prefer_entropy", "xpxvvpv"), std::exception);
    EXPECT_THROW(sk::build_tables("k", "prefer_entropy", "xpxvvpvq"), std::exception);
}

TEST(Sudoku, CodecRoundTrip) {
    std::string data = ms::proxy::crypto::random_bytes(5000);
    for (int b = 0; b < 256; ++b) data.push_back(static_cast<char>(b));
    for (const char* mode : {"prefer_entropy", "prefer_ascii", "up_ascii_down_entropy"}) {
        for (const char* pattern : {"", "xpxvvpvv"}) {
            const auto pair = sk::build_tables("round-trip", mode, pattern);
            for (int pmax : {0, 30, 100}) {
                sk::Rand rng(ms::proxy::crypto::random_u64());
                const auto threshold = sk::padding_threshold(rng, pmax / 3, pmax);
                std::string wire;
                sk::encode(*pair.up, rng, threshold, data, wire);
                if (std::string(mode) == "prefer_ascii")
                    for (char c : wire) ASSERT_TRUE(c == '\n' || (c >= 0x20 && c < 0x7F)) << static_cast<int>(c);
                // Decode in uneven pieces.
                sk::Decoder dec(pair.up, false);
                std::string out;
                for (std::size_t off = 0; off < wire.size(); off += 7)
                    dec.feed(wire.data() + off, std::min<std::size_t>(7, wire.size() - off), out);
                EXPECT_EQ(out, data) << mode << " " << pattern << " " << pmax;
            }
        }
    }
}

TEST(Sudoku, PackedDecode) {
    // Packed downlink: 6 bits per hint byte; a pad marker drops the bits of a
    // partial group. Encode the way PackedConn does, without padding.
    for (const char* mode : {"prefer_entropy", "prefer_ascii"}) {
        const auto pair = sk::build_tables("packed", mode, "");
        const auto& l = pair.down->layout;
        std::array<std::uint8_t, 64> group_byte{};
        for (int b = 0; b < 256; ++b)
            if (l.hint[static_cast<std::size_t>(b)]) group_byte[l.group[static_cast<std::size_t>(b)]] = static_cast<std::uint8_t>(b);
        group_byte[0x3F] = l.name == "ascii" ? '\n' : group_byte[0x3F];
        const std::string data = ms::proxy::crypto::random_bytes(1001);
        auto pack = [&](const std::string& in) {
            std::string out;
            std::uint64_t bits = 0;
            int n = 0;
            for (char c : in) {
                bits = bits << 8 | static_cast<std::uint8_t>(c);
                n += 8;
                while (n >= 6) {
                    n -= 6;
                    out.push_back(static_cast<char>(group_byte[(bits >> n) & 0x3F]));
                }
            }
            if (n) {
                out.push_back(static_cast<char>(group_byte[(bits << (6 - n)) & 0x3F]));
                out.push_back(static_cast<char>(l.pad_marker));
            }
            return out;
        };
        sk::Decoder dec(pair.down, true);
        std::string out;
        const std::string wire = pack(data) + pack("second write");
        dec.feed(wire.data(), wire.size(), out);
        EXPECT_EQ(out, data + "second write") << mode;
    }
}

namespace {

std::string build(const std::string& extra) {
    std::string err;
    std::string yaml = "{name: s, type: sudoku, server: 127.0.0.1, port: 8443, key: test-key";
    if (!extra.empty()) yaml += ", " + extra;
    auto ob = ms::proxy::make_outbound(YAML::Load(yaml + "}"), err);
    return ob ? std::string("ok") : err;
}

bool has(const std::string& s, const char* what) { return s.find(what) != std::string::npos; }

}  // namespace

TEST(SudokuOptions, Parse) {
    EXPECT_EQ(build(""), "ok");
    EXPECT_EQ(build("aead-method: aes-128-gcm, table-type: up_ascii_down_entropy, enable-pure-downlink: false"), "ok");
    EXPECT_EQ(build("padding-max: 5"), "ok");   // min follows max down
    EXPECT_EQ(build("padding-min: 50"), "ok");  // max follows min up
    EXPECT_EQ(build("custom-tables: [xpxvvpvv, vvpxpxvv], http-mask: false"), "ok");
    EXPECT_EQ(build("httpmask: {disable: false, path-root: /edge/}"), "ok");
    EXPECT_EQ(build("http-mask: false, http-mask-mode: stream"), "ok");
    EXPECT_TRUE(has(build("aead-method: rc4"), "invalid aead-method"));
    EXPECT_TRUE(has(build("padding-min: 40, padding-max: 20"), "padding-max"));
    EXPECT_TRUE(has(build("padding-max: 101"), "padding-max"));
    EXPECT_TRUE(has(build("table-type: binary"), "table-type"));
    EXPECT_TRUE(has(build("custom-table: xxxxxxxx"), "custom table"));
    EXPECT_TRUE(has(build("path-root: 'a/b'"), "path-root"));
    EXPECT_TRUE(has(build("multiplex: sometimes"), "multiplex"));
    EXPECT_EQ(build("http-mask-mode: stream"), "ok");
    EXPECT_EQ(build("http-mask-mode: poll, http-mask-tls: true, http-mask-host: edge.example"), "ok");
    EXPECT_EQ(build("httpmask: {mode: ws, path-root: edge}"), "ok");
    EXPECT_EQ(build("http-mask-mode: auto"), "ok");
    EXPECT_EQ(build("multiplex: on, http-mask: false"), "ok");
    EXPECT_EQ(build("httpmask: {mode: poll, multiplex: on}"), "ok");
    EXPECT_TRUE(has(build("http-mask-mode: h3"), "invalid http-mask-mode"));
    std::string err;
    EXPECT_FALSE(ms::proxy::make_outbound(YAML::Load("{name: s, type: sudoku, server: a, port: 1}"), err));
    EXPECT_TRUE(has(err, "key"));
}
