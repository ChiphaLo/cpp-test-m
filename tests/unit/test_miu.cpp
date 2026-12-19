// Miu frames, padding and handshake bytes against mihomo's transport/miu
// (values printed by the Go package).
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/miu.hpp"

using namespace ms::proxy;

namespace {

std::string hexs(const std::vector<std::string>& v) {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : " ") + crypto::hex(s);
    return out;
}

}  // namespace

TEST(Miu, Token) {
    EXPECT_EQ(crypto::hex(miu::psk_token("  0123456789abcdef  ")),
              "9f9f5111f7b27a781f1f1ddde5ebc2dd2b796bfc7365c9c28b548e564176929f");
    try {
        miu::psk_token(" 0123456789abcde ");
        FAIL() << "short psk accepted";
    } catch (const std::exception& e) {
        EXPECT_STREQ(e.what(), "miu: psk too short (need at least 16 characters)");
    }
}

TEST(Miu, DefaultSchemeAndHello) {
    const auto sc = miu::default_scheme();
    ASSERT_TRUE(sc);
    EXPECT_EQ(sc->md5, "75cff2ad89aadf5e257059ee571ebe11");
    EXPECT_EQ(sc->stop, 8u);
    EXPECT_EQ(sc->padding0(), 30);
    const std::string token(32, 'T');
    const auto h = miu::hello(token, *sc);
    const std::string settings = "v=2\nraw=0\npadding-md5=75cff2ad89aadf5e257059ee571ebe11";
    ASSERT_EQ(h.size(), 32 + 2 + 30 + 3 + settings.size());
    EXPECT_EQ(h.substr(0, 32), token);
    EXPECT_EQ(crypto::hex(h.substr(32, 2)), "001e");
    EXPECT_EQ(h.substr(34, 30), std::string(30, '\0'));
    EXPECT_EQ(crypto::hex(h.substr(64, 3)), "01" + crypto::hex(std::string(1, '\0') + char(settings.size())));
    EXPECT_EQ(h.substr(67), settings);
}

TEST(Miu, PaddingSchemeParsing) {
    const auto sc = miu::parse_padding_scheme(" stop= 3 \n0=50-50\n1=10-10,c,20-20,c,7-7\n2= 9-9 , 2-2,3-3,x,5-a\nfoo");
    ASSERT_TRUE(sc);
    EXPECT_EQ(sc->stop, 3u);
    EXPECT_EQ(sc->padding0(), 50);
    EXPECT_EQ(sc->sizes(1), (std::vector<int>{10, -1, 20, -1, 7}));
    EXPECT_EQ(sc->sizes(2), (std::vector<int>{9, 2, 3}));
    EXPECT_TRUE(sc->sizes(3).empty());
    EXPECT_FALSE(miu::parse_padding_scheme(" stop = 3 \n1=5-5"));  // the key keeps its space
    EXPECT_FALSE(miu::parse_padding_scheme(""));
    EXPECT_FALSE(miu::parse_padding_scheme("stop=-1\n1=2-3"));
    // Random ranges stay inside [lo, hi).
    const auto def = miu::default_scheme();
    for (int i = 0; i < 200; ++i) {
        const auto s = def->sizes(1);
        ASSERT_EQ(s.size(), 1u);
        EXPECT_GE(s[0], 100);
        EXPECT_LT(s[0], 400);
    }
}

TEST(Miu, ShapePacketMatchesGo) {
    const auto sc = miu::parse_padding_scheme(" stop= 3 \n0=50-50\n1=10-10,c,20-20,c,7-7\n2= 9-9 , 2-2,3-3,x,5-a\nfoo");
    ASSERT_TRUE(sc);
    const std::pair<int, const char*> cases[] = {
        {0, "00000a00000000000000000000"},
        {5, "ababababab0000020000"},
        {12, "abababababababababab abab00000f000000000000000000000000000000"},
        {25, "abababababababababab ababababababababababababababab0000020000"},
        {40, "abababababababababab abababababababababababababababababababab ababababababab ababab"},
    };
    for (const auto& [n, want] : cases)
        EXPECT_EQ(hexs(miu::shape_packet(sc.get(), 1, std::string(static_cast<std::size_t>(n), '\xab'))), want) << n;
    // Packet 2 hits a size of 2 (no room for a frame head): the rest goes out unshaped.
    EXPECT_EQ(hexs(miu::shape_packet(sc.get(), 2, std::string(20, 'x'))),
              crypto::hex(std::string(9, 'x')) + " " + crypto::hex(std::string(11, 'x')));
    // At or past stop nothing is shaped.
    EXPECT_EQ(hexs(miu::shape_packet(sc.get(), 3, "xyz")), "78797a");
    EXPECT_EQ(hexs(miu::shape_packet(nullptr, 1, "xyz")), "78797a");
}

TEST(Miu, Frames) {
    std::string d;
    miu::append_data(d, std::string(16001, '\x01'));
    ASSERT_EQ(d.size(), 16007u);
    EXPECT_EQ(crypto::hex(d.substr(0, 3)), "053e80");
    EXPECT_EQ(crypto::hex(d.substr(16003, 3)), "050001");
    EXPECT_EQ(crypto::hex(miu::frame(miu::kOpen, socks_addr("example.com", 443))),
              "04000f030b6578616d706c652e636f6d01bb");
    const auto kv = miu::parse_kv(" v=2 \nraw=1\nidle=180\nnoeq\n");
    EXPECT_EQ(kv.at("v"), "2");
    EXPECT_EQ(kv.at("raw"), "1");
    EXPECT_EQ(kv.at("idle"), "180");
    EXPECT_EQ(kv.size(), 3u);
}

TEST(Miu, Options) {
    std::string err;
    auto ob = make_outbound(YAML::Load("{name: m, type: miu, server: 1.2.3.4, port: 443, psk: '0123456789abcdef',"
                                       " udp: true, servername: example.com}"),
                            err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Miu");
    EXPECT_TRUE(ob->supports_udp());
    EXPECT_FALSE(make_outbound(YAML::Load("{name: m, type: miu, server: 1.2.3.4, port: 443, psk: short}"), err));
    EXPECT_EQ(err, "miu: psk too short (need at least 16 characters)");
    EXPECT_FALSE(make_outbound(YAML::Load("{name: m, type: miu, server: 1.2.3.4, port: 443, psk: '0123456789abcdef',"
                                          " servername: example.com, reality-opts: {public-key: "
                                          "'Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw', short-id: '01'}}"),
                               err));
    EXPECT_EQ(err, "miu: reality-opts needs client-fingerprint");
}
