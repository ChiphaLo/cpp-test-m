// OpenVPN protocol pieces. Expected values come from mihomo's Go code
// (transport/openvpn at the pinned AirportR/mihomo tag) and rasky/go-lzo,
// run on the same inputs.
#include <gtest/gtest.h>
#include <yaml-cpp/yaml.h>

#include "proxy/crypto.hpp"
#include "proxy/lzo.hpp"
#include "proxy/openvpn.hpp"
#include "proxy/protocols.hpp"

using namespace ms::proxy;
using ms::proxy::ovpn::Bytes;

namespace {

Bytes seq(std::size_t n, unsigned char start) {
    Bytes b(n, '\0');
    for (std::size_t i = 0; i < n; ++i) b[i] = static_cast<char>(start + i);
    return b;
}

Bytes unhex(const std::string& h) {
    Bytes out;
    EXPECT_TRUE(crypto::unhex(h, out));
    return out;
}

std::string hex(const Bytes& b) { return crypto::hex(b); }

ovpn::KeyMaterial test_keys(std::size_t klen) {
    ovpn::KeyMaterial k;
    k.send_cipher = k.recv_cipher = seq(klen, 11);
    k.send_hmac = k.recv_hmac = seq(64, 77);
    return k;
}

}  // namespace

TEST(OpenVpn, Prf) {
    EXPECT_EQ(hex(ovpn::prf(seq(48, 1), "OpenVPN master secret", seq(32, 50), seq(32, 90), {}, {}, 40)),
              "201a0ba6d4839be012cc7fb8e495c57d5058dc83ae3889b09497ded1c5d7046eb1f36f43857b9cd6");
}

TEST(OpenVpn, KeyExpansion) {
    ovpn::KeySource src{seq(48, 3), seq(32, 60), seq(32, 100)};
    const auto km = ovpn::derive_keys(src, seq(32, 140), seq(32, 180), seq(8, 7), seq(8, 200));
    EXPECT_EQ(hex(km.send_cipher.substr(0, 32)), "a5f85b3ee6aa28a6409049983cea684e80b32ade5dacba5b6ba553dff79d93d6");
    EXPECT_EQ(hex(km.send_hmac), "55bbfc4f28fc81a72d89a33dd3f9d77e9b7adebb8afc37c222443ddbd321171bd5d2d5c1c12bc760a7f44e1aa8f6b49510db5618ce2e4fd0ca10d5bb0de1bb08");
    EXPECT_EQ(hex(km.recv_cipher.substr(0, 32)), "6783c8d8a4c766aa7db059e582bf3231de38d1a0cea7f5a6e8556f70700ca871");
    EXPECT_EQ(hex(km.recv_hmac), "dcf7fa5626a680409dcff5212e0a41f3ced08af7e3bb07713f918388c6f48389904b62d5422fc4e068d107bb52bdfed6cb93db2c3b70c95325560e4e61ee073e");
}

TEST(OpenVpn, TlsAuthMatchesMihomo) {
    const Bytes header = Bytes(1, static_cast<char>((4 << 3) | 2)) + seq(8, 30);
    ovpn::TlsAuth client(seq(256, 0), "1", "SHA256");
    const Bytes w = client.wrap(header, 7, 1700000000, "tls-auth payload");
    EXPECT_EQ(hex(w), "221e1f202122232425590c29eeef80bd3cda021b51681b852cf6b43f6e05cb10d24e7b0fb1e8938ada000000076553f100746c732d61757468207061796c6f6164");
    // The server direction (0) accepts it; the client direction does not.
    ovpn::TlsAuth server(seq(256, 0), "0", "SHA256");
    Bytes h, plain;
    std::uint32_t id = 0, t = 0;
    ASSERT_TRUE(server.unwrap(w, h, id, t, plain));
    EXPECT_EQ(plain, "tls-auth payload");
    EXPECT_EQ(id, 7u);
    EXPECT_EQ(t, 1700000000u);
    EXPECT_EQ(h, header);
    EXPECT_FALSE(client.unwrap(w, h, id, t, plain));
    Bytes bad = w;
    bad.back() ^= 1;
    EXPECT_FALSE(server.unwrap(bad, h, id, t, plain));
}

TEST(OpenVpn, TlsCryptMatchesMihomo) {
    const Bytes header = Bytes(1, static_cast<char>((4 << 3) | 2)) + seq(8, 30);
    ovpn::TlsCrypt client(seq(256, 0), true);
    const Bytes w = client.wrap(header, 9, 1700000001, "tls-crypt payload");
    EXPECT_EQ(hex(w), "221e1f202122232425000000096553f101a86e308cfc478a05addb479d32d0b0855a6d1ba2d0b853dc977f09814b629a82c47dce3bfe29c9ec6627631084e147ea1d");
    ovpn::TlsCrypt server(seq(256, 0), false);
    Bytes h, plain;
    std::uint32_t id = 0, t = 0;
    ASSERT_TRUE(server.unwrap(w, h, id, t, plain));
    EXPECT_EQ(plain, "tls-crypt payload");
    EXPECT_EQ(id, 9u);
    Bytes bad = w;
    bad[20] ^= 1;
    EXPECT_FALSE(server.unwrap(bad, h, id, t, plain));
}

TEST(OpenVpn, AeadDataChannelMatchesMihomo) {
    // Send and receive keys are equal here, so a key decrypts its own output.
    ovpn::DataKey gcm(test_keys(32), "AES-256-GCM", "SHA256", 5, 1);
    Bytes out, plain;
    ASSERT_TRUE(gcm.encrypt("data channel payload", out));
    EXPECT_EQ(hex(out), "4900000500000001edb92202f40ed90079354e9bca8608c4480788070f977b7a8e165339e446cdd32abbe5b9");
    ASSERT_TRUE(gcm.decrypt(out, plain));
    EXPECT_EQ(plain, "data channel payload");
    EXPECT_FALSE(gcm.decrypt(out, plain)) << "replay accepted";

    ovpn::DataKey chacha(test_keys(32), "CHACHA20-POLY1305", "SHA256", ovpn::kPeerIdUnset, 0);
    ASSERT_TRUE(chacha.encrypt("data channel payload", out));
    EXPECT_EQ(hex(out), "3000000001513edcd7b7b38382e1d2b20bba7ba2c99582cb4ccb3b822fef74e4e09d154f8dc99af48d");
}

TEST(OpenVpn, CbcDataChannelDecryptsMihomo) {
    ovpn::DataKey cbc(test_keys(16), "AES-128-CBC", "SHA1", 3, 2);
    Bytes plain;
    const Bytes go = unhex("4a00000323e4d867fe9cc53023231d0fd8bb9483e905f05fe3a681412d2c0631694a228b750e8bdc2c3fce4566dcfa724b2bd539447456249b51e2565cc1e075a0e9ef6c16c905ebf20f968846d190a0d1f0b8072cfc6ef7");
    ASSERT_TRUE(cbc.decrypt(go, plain));
    EXPECT_EQ(plain, "cbc payload, a bit longer than one block");
    Bytes out;
    ovpn::DataKey other(test_keys(16), "AES-128-CBC", "SHA1", 3, 2);
    ASSERT_TRUE(other.encrypt("round trip", out));
    ASSERT_TRUE(other.decrypt(out, plain));
    EXPECT_EQ(plain, "round trip");
    EXPECT_FALSE(cbc.decrypt(out, plain)) << "packet id 1 replayed";
    Bytes bad = go;
    bad.back() ^= 1;
    ovpn::DataKey fresh(test_keys(16), "AES-128-CBC", "SHA1", 3, 2);
    EXPECT_FALSE(fresh.decrypt(bad, plain));
}

TEST(OpenVpn, ReplayWindow) {
    ovpn::DataKey a(test_keys(16), "AES-128-GCM", "SHA256", 1, 0);
    ovpn::DataKey b(test_keys(16), "AES-128-GCM", "SHA256", 1, 0);
    std::vector<Bytes> pkts(100);
    for (auto& p : pkts) ASSERT_TRUE(a.encrypt("x", p));
    Bytes plain;
    ASSERT_TRUE(b.decrypt(pkts[80], plain));
    EXPECT_TRUE(b.decrypt(pkts[50], plain)) << "out of order within the window";
    EXPECT_FALSE(b.decrypt(pkts[50], plain)) << "duplicate";
    EXPECT_FALSE(b.decrypt(pkts[10], plain)) << "older than the window";
    EXPECT_TRUE(b.decrypt(pkts[99], plain));
}

TEST(OpenVpn, LzoDecompressesGoLzo) {
    std::string data;
    for (int i = 0; i < 200; ++i) data += "abcdabcdabcd0000";
    data += seq(200, 0);
    for (int i = 0; i < 3000; ++i) data += "xy";
    std::string out;
    ASSERT_TRUE(lzo::decompress1x(unhex("0561626364616263646c0001303030307c00ec00200000000000000000000000004f3c00004f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60223033005765666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7787978797879200000000000000000000000000000000000000000000000600c00110000"), out, 65536));
    EXPECT_EQ(out.size(), data.size());
    EXPECT_TRUE(out == data);
    ASSERT_TRUE(lzo::decompress1x(unhex("1673686f7274110000"), out, 65536));
    EXPECT_EQ(out, "short");
    // Truncated input, a too small limit and garbage are rejected.
    const Bytes good = unhex("0561626364616263646c0001303030307c00ec00200000000000000000000000004f3c00004f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60223033005765666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7787978797879200000000000000000000000000000000000000000000000600c00110000");
    for (std::size_t cut : {std::size_t{1}, std::size_t{10}, good.size() / 2, good.size() - 1})
        EXPECT_FALSE(lzo::decompress1x(std::string_view(good).substr(0, cut), out, 65536)) << cut;
    EXPECT_FALSE(lzo::decompress1x(good, out, 1000));
    EXPECT_FALSE(lzo::decompress1x(Bytes("\x40\xff\xff", 3), out, 65536));
}

TEST(OpenVpn, OptionsAndPeerInfoMatchMihomo) {
    ovpn::Config c;
    c.proto = "tcp";
    c.auth = "SHA256";
    c.comp_lzo = "yes";
    c.data_ciphers = {"aes-128-gcm", "CHACHA20-POLY1305"};
    c.peer_info = {{"UV_X", "1"}, {"IV_VER", "custom"}, {"IV_LZO", "9"}};
    EXPECT_EQ(ovpn::options_string(c, "AES-256-GCM"), "V4,dev-type tun,link-mtu 1544,tun-mtu 1500,proto TCPv4_CLIENT,comp-lzo,cipher AES-256-GCM,auth SHA256,keysize 256,key-method 2,tls-client");
    EXPECT_EQ(ovpn::peer_info(c, "AES-256-GCM"),
              "IV_VER=custom\nIV_PROTO=22\nIV_LZO=1\nIV_CIPHERS=AES-128-GCM:CHACHA20-POLY1305\nUV_X=1\n");
}

TEST(OpenVpn, ServerKeyMethodRecord) {
    Bytes rec(4, '\0');
    rec.push_back(2);
    rec += seq(32, 1) + seq(32, 40);
    auto str = [](Bytes& out, const std::string& s) {
        if (s.empty()) {
            out += Bytes(2, '\0');
            return;
        }
        out.push_back(static_cast<char>((s.size() + 1) >> 8));
        out.push_back(static_cast<char>(s.size() + 1));
        out += s;
        out.push_back('\0');
    };
    str(rec, "V4,dev-type tun");
    ovpn::ServerKm2 km;
    std::string err;
    // Incomplete until the three trailing strings or a control message arrive.
    EXPECT_EQ(ovpn::parse_server_km2(rec, km, err), 0);
    Bytes full = rec;
    str(full, "");
    str(full, "");
    str(full, "");
    EXPECT_EQ(ovpn::parse_server_km2(full, km, err), static_cast<int>(full.size()));
    EXPECT_EQ(km.options, "V4,dev-type tun");
    EXPECT_EQ(km.random1, seq(32, 1));
    EXPECT_EQ(km.random2, seq(32, 40));
    // OpenVPN may omit them when PUSH_REPLY follows at once.
    const Bytes with_push = rec + "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0";
    EXPECT_EQ(ovpn::parse_server_km2(with_push, km, err), static_cast<int>(rec.size()));
    Bytes bad = full;
    bad[0] = 1;
    EXPECT_EQ(ovpn::parse_server_km2(bad, km, err), -1);
    EXPECT_EQ(err, "invalid key method 2 prefix");
}

TEST(OpenVpn, PushReply) {
    const auto r = ovpn::parse_push_reply(
        "PUSH_REPLY,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,ifconfig 10.8.0.2 "
        "255.255.255.0,ifconfig-ipv6 fd00::1000/64 fd00::1,peer-id 7,cipher AES-256-GCM,"
        "auth-token tok,auth-token-user dXNlcg==");
    EXPECT_EQ(r.ip4, "10.8.0.2");
    EXPECT_EQ(r.ip4_bits, 24);
    EXPECT_EQ(r.ip6, "fd00::1000");
    EXPECT_EQ(r.peer_id, 7u);
    EXPECT_EQ(r.cipher, "AES-256-GCM");
    EXPECT_EQ(r.ping, 10);
    EXPECT_EQ(r.ping_restart, 60);
    EXPECT_EQ(r.auth_token, "tok");
    EXPECT_EQ(r.auth_token_user, "user");
    // net30 / p2p: "ifconfig <local> <remote>" gives a host address.
    const auto p2p = ovpn::parse_push_reply("PUSH_REPLY,ifconfig 10.8.0.6 10.8.0.5,data-ciphers AES-128-GCM:AES-256-GCM");
    EXPECT_EQ(p2p.ip4_bits, 32);
    EXPECT_EQ(p2p.data_ciphers, (std::vector<std::string>{"AES-128-GCM", "AES-256-GCM"}));
    EXPECT_EQ(p2p.peer_id, ovpn::kPeerIdUnset);
    EXPECT_THROW(ovpn::parse_push_reply("PUSH_REPLY,ifconfig nope 255.255.255.0"), std::exception);
    EXPECT_THROW(ovpn::parse_push_reply("PUSH_REPLY,peer-id 99999999"), std::exception);
    EXPECT_THROW(ovpn::parse_push_reply("AUTH_FAILED"), std::exception);
    EXPECT_EQ(ovpn::parse_push_reply("PUSH_REPLY,ping 5,push-continuation 2").continuation, 2);
}

TEST(OpenVpn, CipherNegotiation) {
    ovpn::Config c;
    c.cipher = "AES-128-GCM";
    EXPECT_EQ(c.negotiate({}, ""), "AES-128-GCM");
    EXPECT_EQ(c.negotiate({}, "aes-256-gcm"), "AES-256-GCM");
    EXPECT_THROW(c.negotiate({}, "BF-CBC"), std::exception);
    c.data_ciphers = {"CHACHA20-POLY1305", "AES-256-GCM"};
    EXPECT_EQ(c.negotiate({"AES-128-GCM", "AES-256-GCM"}, ""), "AES-256-GCM");
    EXPECT_THROW(c.negotiate({"AES-128-GCM"}, ""), std::exception);
    c.fallback_cipher = "aes-128-cbc";
    EXPECT_EQ(c.negotiate({"AES-128-GCM"}, ""), "AES-128-CBC");
}

namespace {

std::string make_error(const std::string& yaml) {
    std::string err;
    auto ob = make_outbound(YAML::Load(yaml), err);
    EXPECT_FALSE(ob);
    return err;
}

const char* kCa = "-----BEGIN CERTIFICATE-----\\nMA==\\n-----END CERTIFICATE-----\\n";

}  // namespace

TEST(OpenVpn, ConfigErrorsMatchMihomo) {
    const std::string base = std::string("{name: o, type: openvpn, server: 1.2.3.4, port: 1194, ca: \"") + kCa + "\"";
    EXPECT_EQ(make_error(base + "}"), "openvpn requires either cert+key or username (auth-user-pass)");
    EXPECT_EQ(make_error(base + ", username: u, dev: tap}"), "unsupported openvpn dev \"tap\": only dev tun is supported");
    EXPECT_EQ(make_error(base + ", username: u, proto: sctp}"),
              "unsupported openvpn proto \"sctp\": only udp and tcp are supported");
    EXPECT_EQ(make_error(base + ", username: u, auth: SHA224}"),
              "unsupported openvpn auth \"SHA224\": only MD5, SHA1, SHA256, SHA384 and SHA512 are supported");
    EXPECT_EQ(make_error(base + ", username: u, key-direction: '2'}"),
              "unsupported openvpn key-direction \"2\": only '1' and '0' are supported");
    EXPECT_EQ(make_error(base + ", username: u, cert: x}"),
              "openvpn cert and key must both be set when using client certificate auth");
    EXPECT_EQ(make_error("{name: o, type: openvpn, server: 1.2.3.4, port: 1194, ca: nope, username: u}"),
              "inline <ca> block is not PEM");
    EXPECT_EQ(make_error(base + ", username: u, tls-auth: x, tls-crypt: y}"),
              "openvpn tls-auth and tls-crypt are mutually exclusive");
    EXPECT_EQ(make_error(base + ", username: u, tls-auth: 'abcd'}"),
              "parse tls-auth key: invalid static key length 2, expected 256 bytes");
    EXPECT_EQ(make_error(base + ", username: u, tran-window: -1}"), "openvpn tran-window must be non-negative");
    EXPECT_EQ(make_error(base + ", username: u, ip-stack: {mode: lwip}}"),
              "invalid IP stack mode \"lwip\"; expected auto, gvisor, or mips");
    std::string err;
    auto ok = make_outbound(YAML::Load(base + ", username: u, cipher: aes-cbc}"), err);
    ASSERT_TRUE(ok) << err;
    EXPECT_EQ(ok->type_name(), "OpenVPN");
    EXPECT_TRUE(ok->supports_udp());
}
