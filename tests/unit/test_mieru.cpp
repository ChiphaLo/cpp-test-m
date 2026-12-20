// Mieru: key derivation, user hints, FixedInt, the traffic pattern defaults
// and the low-entropy codec against values printed by mieru v3.38's own
// code; option validation. The wire protocol is covered by the interop
// tests against mihomo's mieru listener.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/mieru.hpp"

namespace mr = ms::proxy::mieru;
using ms::proxy::crypto::hex;

TEST(Mieru, DeriveKey) {
    const char* k_prev = "ae2591213d3e9fdd030b087e325ed0e2f82e874d786d3700bebc003641b07626";
    const char* k_cur = "31a22b78a54fa5a0185c1473bb22087fc0950067e52de6a2fdd211aaa0104dcc";
    const char* k_next = "064caa724f9adb6f2ee2266843088826441bfb81e90a5fd16459f64c4e5b9a8c";
    for (std::int64_t ms : {1700000000123LL, 1700000059999LL, 1700000060000LL}) {
        EXPECT_EQ(hex(mr::derive_key("alice", "p@ss", ms, -1)), k_prev) << ms;
        EXPECT_EQ(hex(mr::derive_key("alice", "p@ss", ms, 0)), k_cur) << ms;
        EXPECT_EQ(hex(mr::derive_key("alice", "p@ss", ms, 1)), k_next) << ms;
    }
    EXPECT_EQ(hex(mr::derive_key("alice", "p@ss", 1700000100000LL, 0)), k_next);
    EXPECT_EQ(hex(mr::derive_key("alice", "p@ss", 1700000100000LL, 1)),
              "d81c17ba31a89c81672050276ddebb91a669eb8cb1aa28b05ba285ce99196058");
}

TEST(Mieru, UserHint) {
    std::string nonce(24, '\0');
    for (int i = 0; i < 24; ++i) nonce[i] = static_cast<char>(i * 7);
    mr::add_user_hint(nonce, "alice");
    EXPECT_EQ(hex(nonce), "00070e151c232a31383f464d545b626970777e85cc46cc33");
}

TEST(Mieru, FixedInt) {
    EXPECT_EQ(mr::fixed_int(1000, "hello"), 114);
    EXPECT_EQ(mr::fixed_int(7, "42:nonce.minLen"), 6);
    EXPECT_EQ(mr::fixed_int(2, "alice 3.38.0"), 1);
}

TEST(Mieru, TrafficPatternDefaults) {
    struct Case {
        const char* b64;
        int type;
        bool all_udp;
        int min, max, mid, end, mode, rot;
    } cases[] = {
        {"CCo=", 1, false, 12, 12, 82, 255, 0, 240},
        {"CAcQAQ==", 1, true, 9, 12, 108, 152, 1, 112},
        {"CLlgIgoIAyoGMDBmZjEwMgIIAg==", 3, false, 10, 11, 7, 255, 2, 12},
        {"CPv//////////wEqBAgKEBQ=", 2, false, 8, 9, 10, 20, 0, 80},
    };
    for (const auto& c : cases) {
        mr::TrafficPattern tp;
        std::string err;
        ASSERT_TRUE(mr::parse_traffic_pattern(c.b64, tp, err)) << c.b64 << ": " << err;
        EXPECT_EQ(tp.nonce_type, c.type) << c.b64;
        EXPECT_EQ(tp.nonce_all_udp, c.all_udp) << c.b64;
        EXPECT_EQ(tp.nonce_min, c.min) << c.b64;
        EXPECT_EQ(tp.nonce_max, c.max) << c.b64;
        EXPECT_EQ(tp.max_middle_padding, c.mid) << c.b64;
        EXPECT_EQ(tp.max_end_padding, c.end) << c.b64;
        EXPECT_EQ(tp.low_entropy_mode, c.mode) << c.b64;
        EXPECT_EQ(tp.low_entropy_rotation, c.rot) << c.b64;
    }
    mr::TrafficPattern tp;
    std::string err;
    ASSERT_TRUE(mr::parse_traffic_pattern("CLlgIgoIAyoGMDBmZjEwMgIIAg==", tp, err));
    ASSERT_EQ(tp.nonce_fixed.size(), 1u);
    EXPECT_EQ(hex(tp.nonce_fixed[0]), "00ff10");
    // Without a seed the host's seed is used.
    ASSERT_TRUE(mr::parse_traffic_pattern("", tp, err, 42));
    EXPECT_EQ(tp.nonce_min, 12);
    EXPECT_EQ(tp.low_entropy_rotation, 240);
}

TEST(Mieru, TrafficPatternRejectsBadInput) {
    mr::TrafficPattern tp;
    std::string err;
    EXPECT_FALSE(mr::parse_traffic_pattern("!!!", tp, err));
    EXPECT_FALSE(mr::parse_traffic_pattern("IgIYDQ==", tp, err));  // nonce.minLen 13
    EXPECT_FALSE(mr::parse_traffic_pattern("MgIIBQ==", tp, err));  // lowEntropy.mode 5
    EXPECT_FALSE(mr::parse_traffic_pattern("MgIQEQ==", tp, err));  // maskRotation 17
}

TEST(Mieru, TrafficPatternTcpFragmentation) {
    mr::TrafficPattern tp;
    std::string err;
    ASSERT_TRUE(mr::parse_traffic_pattern("CCo=", tp, err));
    EXPECT_FALSE(tp.tcp_fragment);
    EXPECT_EQ(tp.tcp_fragment_sleep_ms, 0);
    ASSERT_TRUE(mr::parse_traffic_pattern("CAcQAQ==", tp, err));
    EXPECT_TRUE(tp.tcp_fragment);
    EXPECT_EQ(tp.tcp_fragment_sleep_ms, 92);
    ASSERT_TRUE(mr::parse_traffic_pattern("GgQIARAL", tp, err));
    EXPECT_TRUE(tp.tcp_fragment);
    EXPECT_EQ(tp.tcp_fragment_sleep_ms, 11);
    EXPECT_FALSE(mr::parse_traffic_pattern("GgIQZQ==", tp, err));  // maxSleepMs 101
}

TEST(Mieru, LowEntropyMatchesMieru) {
    const std::string src = "The quick brown fox jumps over the lazy dog!";
    struct Case {
        int mode, rot, pad;
        std::uint32_t mask;
        const char* enc;
    } cases[] = {
        {1, 0, 0, 0xa5295ad6u, "21080a402408420025004a9224204a062421420024010a8424294a962429020024090a562520020024210a9224284a802501420024294a9424084a8404000a9024200a1204000a5024004ac42520420024080a5624094202"},
        {1, 0, 1, 0xa5295ad6u, "7bdeaf697edee7297fd6efbb7ef6ef2f7ef7e7297ed7afad7effefbf7effa7297edfaf7f7ff6a7297ef7afbb7efeefa97fd7e7297effefbd7edeefad5ed6afb97ef6af3b5ed6af797ed6efed7ff6e7297edeaf7f7edfe72b"},
        {1, 3, 0, 0xa5295ad6u, "21080a402408420054010b1250810a0a18848100180405422952148d29500400286050952d00100031214842318948001614200014b4a8480a1234080200342009101421010014a024011a902521080014040a5a14054202"},
        {1, 3, 1, 0xa5295ad6u, "7bdeaf697edee7297f5bdfb77bdbdeafbdefdb94bd6f5fd6bdff7fdfbdfd6f527af5fdff7f95bd6a7b73fdef7bdbfdadbf5e76b5bdfefefdbf3b7edeb7297ef6dfb53d7bd7a53dfa7ed5bfbb7ff5ad2b7f5e9eff7f5fd6a7"},
        {1, 15, 0, 0xa5295ad6u, "21080a402408420034094842310940121421420014010b0852b1284a52a0200012050c6a129004001890250918c425000a4284000a169528284214840800148809101421010014a0280212a42d02020024205294242a1004"},
        {1, 15, 1, 0xa5295ad6u, "7bdeaf697edee7297e5bfdef7b5bf5bf7f7bd6a57f5b9fad7bfbfeff7beaf6b5bf6f5effbffa5695bdbb7fddbdef7fd4bfebce56bfbfdf7ebcef7fd69cad7fdadfb53d7bd7a53dfa7ab7bfee7fb7af4a7eb4f7ff7ebeb56f"},
        {1, 16, 0, 0xa5295ad6u, "21080a40240842000a4025890a1025051421420014010b08090ac695090a820012050c6a1290040024221a4424291a000a4284000a16952814092a1004002a4009101421010014a012012d0812a1080024205294242a1004"},
        {1, 16, 1, 0xa5295ad6u, "7bdeaf697edee729bfed6fdbbfbd6f577f7bd6a57f5b9faddfbfefdfdfbfab4abf6f5effbffa56957ef6bf6f7efdbf2bbfebce56bfbfdf7e7f5bbebd6f52beeddfb53d7bd7a53dfabf4b7fbdbfeb5ab57eb4f7ff7ebeb56f"},
        {1, 48, 0, 0xa5295ad6u, "21080a402408420009404691090846050a1284000a02150812352c4a12340800142862521580200029215084294950002a181000295894241844250208002508520028121000285030010ac43501020028080635280a4201"},
        {1, 48, 1, 0xa5295ad6u, "7bdeaf697edee729dff56fdbdfbd6f4fbfbbce56bfab5f5ebf7f7effbf7e5ab57e7af7ff7fd2b5ad7bb5fdef7bddfd6bbebd7b5abdfdff7ebd6f7fd6ad2b7fdc7b5afeb7395afef57ad7bfed7fd7b7297ebdaf7f7ebfeb4b"},
        {1, 240, 0, 0xa5295ad6u, "21080a40240842002c0950842909401428424200280206840a5a54250a5810002812052d2a4001000a4434210a5234001a0481001894854a12112c0802002c40520028121000285014012b1014a108003080485630a80802"},
        {1, 240, 1, 0xa5295ad6u, "7bdeaf697edee7297e9dfdef7b9ded7f7ef7eb4a7eb7afcedeff7f7fdefd3b5abdbf6f7fbfed6b52bf6d7ef7bf7b7ed6bf6fdb94bdffdfdebf5b7ebdaf4a7ef57b5afeb7395afef57f53bfbd7ff39cad7ad6fdff7afebdab"},
        {2, 0, 0, 0x5ad6b5afu, "1240a406121001a11a44a4260a5230801810b0865a54b18e0800a1865a5600801890b126525401a30800a5a7185091a20800b1064050908018c0a027485610800000a1065a50b081"},
        {2, 0, 1, 0x5ad6b5afu, "b769ee56b7394bf1bf6dee76af7b7ad0bd39fad6ff7dfbdead29ebd6ff7f4ad0bdb9fb76f77d4bf3ad29eff7bd79dbf2ad29fb56e579dad0bde9ea77ed7f5ad0fffdeb56ff79fad1"},
        {2, 3, 0, 0x5ad6b5afu, "1240a406121001a1691290942948c20030434214b9634a5410050a18d5a8020018a1a44a527005430802958d285225840801c414806142003181409690ac220000018418d4a1a202"},
        {2, 3, 1, 0x5ad6b5afu, "b769ee56b7394bf17db7b9de3dedeb4a72d7e73dfbf7ef7d38579ebdfdfa96a5bdabf6def77a57d79ca3dfdfbcf36fd65a95ed5ed2f56b4a7bd3c5bfdafea729fffbd4bdfdebf2a7"},
        {2, 15, 0, 0x5ad6b5afu, "1240a406121001a12a4a908c0a54a1002810d08c6a58d29c08028614ac78020029215254a46802c510031a9630c24a841001621480a121005305011a91a8420000018418d4a1a202"},
        {2, 15, 1, 0x5ad6b5afu, "b769ee56b7394bf1beebdade9ef5eb52bcb5f9cefefdfbde5a87af5efefd2b4a7bb5f75ef6fca7cf5a17bfbf7ad6efad5a53f63dcaf3b5297b5795bfb9fad6a5fffbd4bdfdebf2a7"},
        {2, 16, 0, 0x5ad6b5afu, "1240a406121001a13489484c14a461002810d08c6a58d29c10018518d4b4010029215254a46802c50800a5cb185091c21001621480a121002940c08d485a110000018418d4a1a202"},
        {2, 16, 1, 0x5ad6b5afu, "b769ee56b7394bf17edbdced5ef6f5a1bcb5f9cefefdfbde394bd79dfdfe53857bb5f75ef6fca7cfad29efdfbd79dbd65a53f63dcaf3b529bde5e8dfdcff3952fffbd4bdfdebf2a7"},
        {2, 48, 0, 0x5ad6b5afu, "1240a406121001a15491885814a4a10030216114b4a9635408014614ac6a02002910e48c6258058508018d4b185125421005481880a442003183009690e8420000028414ad42c201"},
        {2, 48, 1, 0x5ad6b5afu, "b769ee56b7394bf17ddbdadd3deef3857a73f53dfefbf77d5a95e75efefea34abdb5eedef6fd0fd7ad29dfdfbd7977d63947dcbda9e6d6a57b97a5bfdafce729fff7ad5efde7eb4b"},
        {2, 240, 0, 0x5ad6b5afu, "1240a406121001a11a45884a0a52a1005021a10ad4b1a52a10018a18d4b4020064854918d1a00b0a10015a9630a12a84100348148142420029414095886a120000028414ad42c201"},
        {2, 240, 1, 0x5ad6b5afu, "b769ee56b7394bf1bf6ddadeaf7af394796bf39efdfbf7be394b9ebdfdfe16a56ed7ddbddbf29faf5a53dfbf7af3afad5297ed3dc3d6e7297bd5e1dfdafeb34afff7ad5efde7eb4b"},
        {3, 0, 0, 0xb5ef7bdeu, "2486418a100709ca31261996100611c431e7399c1006319e3502019434a669c03462019e34c629c41007219030a20198302751d21006219e0000000000063882"},
        {3, 0, 1, 0xb5ef7bdeu, "6e96c5ab5a178deb7b369db75a1695e57bf7bdbd5a16b5bf7f1285b57eb6ede17e7285bf7ed6ade55a17a5b17ab285b97a37d5f35a16a5bffffffffffff6bca3"},
        {3, 3, 0, 0xb5ef7bdeu, "2486418a100709ca52150d531005096232d39cce100318cf6c0201946a4a65a038c200d7398a14e2201c419062880198505721711014815b00000000000c7081"},
        {3, 3, 1, 0xb5ef7bdeu, "6e96c5ab5a178deb7b571dd7394719e6b7fbdede952b5adf7ca709d67aef6de27ad6a1df7b9eb5ea285ed5b16aca95b9715f73f5311cd3dfffffffffffed7ad1"},
        {3, 15, 0, 0xb5ef7bdeu, "2486418a100709ca64982996201821c453ad6b38100c633a5c0401525a54a5601c6201ab1cc629c2100690c8314200cc304ea3a1100c432d00000000000a3481"},
        {3, 15, 1, 0xb5ef7bdeu, "6e96c5ab5a178deb6cdabdb7285ab5e57bef7bbd384e73bf7d0e51d67b5ef5e4bd6a43bfbdce6bd6942fd2d8b56b42dcb46fabf3942d4b7fffffffffffef3cc3"},
        {3, 16, 0, 0xb5ef7bdeu, "2486418a100709ca29161595080611a453ad6b38100c633a2e0202a42d2acac01c6201ab1cc629c2100e434031440350304ea3a1100c432d000000000018e202"},
        {3, 16, 1, 0xb5ef7bdeu, "6e96c5ab5a178debbd371dd79c2719e67bef7bbd384e73bf7e8623ae7daeebcabd6a43bfbdce6bd6521ec76973548779b46fabf3942d4b7fffffffffffdaf2a7"},
        {3, 48, 0, 0xb5ef7bdeu, "2486418a100709ca2a2a1aa5080a12c433ce732c100c632d5c0405225a5595407188031e7318a344100e40d0314400d4605a91b12018419d0000000000061c41"},
        {3, 48, 1, 0xb5ef7bdeu, "6e96c5ab5a178deb7aae3baf588e33ceb7ef7b7e942d6b7f7d0c47b67b5dd7d479ca17bf7b5ab7e5521ee5d87354a5dc70dfb9f3309d69dfffffffffffef5e51"},
        {3, 240, 0, 0xb5ef7bdeu, "2486418a100709ca344c18d3100c10e229739cd6080318d76c0802946a5992a06852019d694625a4100e41883144018c3013a8e9100310cf000000000014b101"},
        {3, 240, 1, 0xb5ef7bdeu, "6e96c5ab5a178deb765cbddb521cb5ea7bf7bdde5a8739df7c8c2bd67addbbe27cf309df7de72de6942f4bd8b5650bdcb53beaf9952b52dfffffffffffdcf395"},
        {4, 0, 0, 0x7bdeffffu, "290c865201c2756930ccb20611c46f773384066679d0206a394cd70718806f76314e220721906520330c17a74880646f0000000000006721"},
        {4, 0, 1, 0x7bdeffffu, "ad2d865285e37569b4edb20695e56f77b7a50666fdf1206abd6dd7079ca16f76b56f2207a5b16520b72d17a7cca1646fffffffffffff6721"},
        {4, 3, 0, 0x7bdeffffu, "290c865201c27569615952062348cf776d080a66f5c0406a75354e073201ae7665710807468314406c60b68d9206219d0000000000031c41"},
        {4, 3, 1, 0x7bdeffffu, "ad2d865285e3756971dd720633ccef776f188e66f7d0c46a75775e873243bef665794a17468b56506c61becf920729dffffffffffffb3d49"},
        {4, 15, 0, 0x7bdeffffu, "290c865201c27569636a900c272675ad67080ccceb6040d4756a9c0732035ce6314e440721a0ca406c605b47920310cf0000000000019c82"},
        {4, 15, 1, 0x7bdeffffu, "ad2d865285e37569636b984e27277def778c0ccefbe440d6756ebd0f32077dee735e440f63b0ca486c70df67921394effffffffffffd9ca3"},
        {4, 16, 0, 0x7bdeffffu, "290c865201c275696199640c2388deee67080ccceb6040d45a55ae0b1880deea314e440721a0ca40330c2f474880c8cf0000000000019c82"},
        {4, 16, 1, 0x7bdeffffu, "ad2d865285e3756969db640d2bcadeef778c0ccefbe440d67b5dae0f3988deee735e440f63b0ca48b72c2f57cca0c8dffffffffffffd9ca3"},
        {4, 48, 0, 0x7bdeffffu, "290c865201c2756950d5640a12c4deeb6708198cf3a08194395b5c071881bce662b9100d4343248036309d47490310cf0000000000052c41"},
        {4, 48, 1, 0x7bdeffffu, "ad2d865285e3756971dd640e33ccdeef6f4819adfbe081b57b5b5d0f5a81bdee72b9184f53432cc2b630df57c90352dffffffffffff73cc5"},
        {4, 240, 0, 0x7bdeffffu, "290c865201c2756931b5880613933ce756840666dae0206a5ab6ac0b19036d6a629c42074320c5206630ba8e9103219e0000000000014b21"},
        {4, 240, 1, 0x7bdeffffu, "ad2d865285e37569b1b5ca1693937ef7778c4666fbe8606a7ab6bc8f39037dee6ade52074b62d5206e30beaf990325bffffffffffffdcf21"}
    };
    for (const auto& c : cases) {
        const auto enc = mr::low_entropy_encode(src, c.mode, c.mask, c.rot, c.pad);
        EXPECT_EQ(hex(enc), c.enc) << c.mode << " " << c.rot << " " << c.pad;
        EXPECT_EQ(enc.size(), mr::low_entropy_encoded_len(src.size(), c.mode));
        std::string dec;
        ASSERT_TRUE(mr::low_entropy_decode(enc, src.size(), c.mode, c.mask, c.rot, dec));
        EXPECT_EQ(dec, src);
    }
}

TEST(Mieru, LowEntropyRejectsMixedPadding) {
    const std::string src(10, 'x');
    auto enc = mr::low_entropy_encode(src, 1, 0xffffu, 0, 0);
    std::string dec;
    ASSERT_TRUE(mr::low_entropy_decode(enc, src.size(), 1, 0xffffu, 0, dec));
    enc[0] = static_cast<char>(0x80);  // a padding bit set in chunk 0 only
    EXPECT_FALSE(mr::low_entropy_decode(enc, src.size(), 1, 0xffffu, 0, dec));
}

namespace {
std::string make_err(const std::string& yaml) {
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(yaml), err);
    return ob ? "" : err;
}
}  // namespace

TEST(Mieru, Options) {
    const std::string base = "{name: m, type: mieru, server: 1.2.3.4, username: u, password: p, transport: TCP";
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(base + ", port: 443, udp: true}"), err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Mieru");
    EXPECT_TRUE(ob->supports_udp());
    EXPECT_EQ(make_err(base + ", port-range: 1000-2000}"), "");
    EXPECT_EQ(make_err(base + ", port: 1, handshake-mode: HANDSHAKE_NO_WAIT, multiplexing: MULTIPLEXING_HIGH}"), "");
    EXPECT_EQ(make_err(base + "}"), "either port or port-range must be set");
    EXPECT_EQ(make_err(base + ", port: 1, port-range: 1-2}"), "port and port-range cannot be set at the same time");
    EXPECT_EQ(make_err(base + ", port-range: 2000-1000}"), "begin port must be less than or equal to end port");
    EXPECT_EQ(make_err(base + ", port-range: abc}"), "invalid port-range format");
    EXPECT_EQ(make_err(base + ", port: 1, multiplexing: X}"), "invalid multiplexing level: X");
    EXPECT_EQ(make_err(base + ", port: 1, handshake-mode: X}"), "invalid handshake mode: X");
    EXPECT_EQ(make_err("{name: m, type: mieru, server: a, port: 1, username: u, password: p, transport: QUIC}"),
              "transport must be TCP or UDP");
    EXPECT_EQ(make_err("{name: m, type: mieru, server: a, port: 1, password: p, transport: TCP}"), "username is empty");
    EXPECT_EQ(make_err("{name: m, type: mieru, server: a, port: 1, username: u, transport: TCP}"), "password is empty");
    EXPECT_NE(make_err(base + ", port: 1, traffic-pattern: IgIYDQ==}"), "");
}
