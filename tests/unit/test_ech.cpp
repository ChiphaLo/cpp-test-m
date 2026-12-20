// Encrypted Client Hello pieces: HPKE (checked against OpenSSL's own HPKE
// where the build has it), ECHConfigList selection, the HTTPS record
// parser and the ech-opts checks.
#include <gtest/gtest.h>
#include <openssl/opensslv.h>
#include <yaml-cpp/yaml.h>

#include "net/dns.hpp"
#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/hpke.hpp"
#include "proxy/minitls.hpp"
#include "proxy/tls.hpp"

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
#include <openssl/evp.h>
#include <openssl/hpke.h>
#define HAVE_OSSL_HPKE 1
#endif

using namespace ms;

namespace {

// `mihomo generate ech-keypair public.example`.
const std::string kConfigB64 =
    "AEn+DQBFAAAgACAkxHpfYo3X3WA4ge1kb2nHNxcT+u/pJBFhuvcuOOZ5fAAMAAEAAQABAAIAAQADAA5wdWJsaWMuZXhhbXBsZQAA";

std::string be16(unsigned v) { return std::string{static_cast<char>(v >> 8), static_cast<char>(v)}; }
std::string vec16(const std::string& s) { return be16(static_cast<unsigned>(s.size())) + s; }

std::string config(unsigned version, unsigned kem, const std::string& pub, const std::string& suites,
                   const std::string& name, const std::string& exts = {}) {
    std::string c = std::string(1, '\x07') + be16(kem) + vec16(pub) + vec16(suites) + std::string(1, '\x20') +
                    std::string(1, static_cast<char>(name.size())) + name + vec16(exts);
    return be16(version) + vec16(c);
}

}  // namespace

TEST(Ech, PicksTheFirstUsableConfig) {
    const auto list = proxy::base64_decode_any(kConfigB64);
    const auto c = proxy::pick_ech_config(list);
    ASSERT_TRUE(c);
    EXPECT_EQ(c->public_name, "public.example");
    EXPECT_EQ(c->config_id, 0);
    EXPECT_EQ(c->kdf, proxy::hpke::kKdfSha256);
    EXPECT_EQ(c->aead, proxy::hpke::kAeadAes128Gcm);
    EXPECT_EQ(c->public_key.size(), 32u);
    EXPECT_EQ(c->config, list.substr(2));

    const std::string key(32, '\x09');
    const std::string sha384_chacha = be16(2) + be16(3);
    const std::string unknown_suite = be16(9) + be16(1);
    const std::string body = config(0xfe0c, 0x20, key, sha384_chacha, "old.example") +       // other version
                             config(0xfe0d, 0x10, std::string(65, 'k'), sha384_chacha, "p256.example") +  // P-256 KEM
                             config(0xfe0d, 0x20, key, unknown_suite, "suite.example") +
                             config(0xfe0d, 0x20, key, sha384_chacha, "mandatory.example", be16(0x8001) + vec16("")) +
                             config(0xfe0d, 0x20, key, unknown_suite + sha384_chacha, "ok.example", be16(1) + vec16("x"));
    const auto picked = proxy::pick_ech_config(vec16(body));
    ASSERT_TRUE(picked);
    EXPECT_EQ(picked->public_name, "ok.example");
    EXPECT_EQ(picked->config_id, 7);
    EXPECT_EQ(picked->kdf, proxy::hpke::kKdfSha384);
    EXPECT_EQ(picked->aead, proxy::hpke::kAeadChaCha20);
    EXPECT_EQ(picked->max_name_length, 0x20);

    EXPECT_FALSE(proxy::pick_ech_config(vec16(config(0xfe0d, 0x10, key, sha384_chacha, "x.example"))));
    EXPECT_FALSE(proxy::pick_ech_config(vec16({})));
    EXPECT_THROW(proxy::pick_ech_config(list.substr(0, 10)), std::exception);
    EXPECT_THROW(proxy::pick_ech_config(list + "x"), std::exception);
}

TEST(Ech, HttpsRecordParser) {
    // Header: 1 question, 3 answers; the question is example.com HTTPS.
    std::string msg = be16(0x1234) + be16(0x8180) + be16(1) + be16(3) + be16(0) + be16(0);
    msg += std::string("\x07" "example" "\x03" "com", 12) + std::string(1, '\0') + be16(65) + be16(1);
    auto answer = [](const std::string& rdata) {
        return be16(0xc00c) + be16(65) + be16(1) + std::string("\0\0\0\x3c", 4) + vec16(rdata);
    };
    const std::string root(1, '\0');
    // AliasMode (priority 0) is ignored; priority 1 wins over 2.
    msg += answer(be16(0) + std::string("\x03" "cdn" "\x03" "net", 8) + root);
    msg += answer(be16(2) + root + be16(1) + vec16(std::string("\x02h2", 3)) + be16(5) + vec16("second"));
    msg += answer(be16(1) + root + be16(4) + vec16("\x7f\0\0\x01") + be16(5) + vec16("first"));
    std::string out;
    ASSERT_TRUE(net::dns_parse_https_ech(msg, out));
    EXPECT_EQ(out, "first");

    std::string none = be16(1) + be16(0x8180) + be16(1) + be16(0) + be16(0) + be16(0);
    none += std::string("\x07" "example" "\x03" "com", 12) + root + be16(65) + be16(1);
    EXPECT_TRUE(net::dns_parse_https_ech(none, out));
    EXPECT_TRUE(out.empty());
    EXPECT_FALSE(net::dns_parse_https_ech(msg.substr(0, msg.size() - 3), out));
}

TEST(Ech, RejectsBadOptions) {
    auto build = [](const std::string& extra) {
        std::string err;
        auto ob = proxy::make_outbound(
            YAML::Load("{name: n, type: trojan, server: 127.0.0.1, port: 443, password: p" + extra + "}"), err);
        return ob ? std::string("ok") : err;
    };
    EXPECT_EQ(build(", ech-opts: {enable: true, config: " + kConfigB64 + "}"), "ok");
    EXPECT_EQ(build(", ech-opts: {enable: true}"), "ok");  // read from DNS at dial time
    EXPECT_EQ(build(", ech-opts: {enable: false, config: '!!!'}"), "ok");
    EXPECT_NE(build(", ech-opts: {enable: true, config: '!!!'}").find("not valid base64"), std::string::npos);
    EXPECT_NE(build(", ech-opts: {enable: true, config: AAA=}").find("ECH"), std::string::npos);
    EXPECT_NE(build(", ech-opts: {enable: true, config: " + kConfigB64 + "}, certificate: '-----BEGIN CERTIFICATE-----'")
                  .find("client certificates"),
              std::string::npos);
}

#ifdef HAVE_OSSL_HPKE
TEST(Ech, HpkeMatchesOpenSsl) {
    for (const auto [kdf, aead] : {std::pair{1, 1}, {1, 2}, {1, 3}, {2, 1}, {2, 3}, {3, 2}}) {
        SCOPED_TRACE(std::to_string(kdf) + "/" + std::to_string(aead));
        OSSL_HPKE_SUITE suite{OSSL_HPKE_KEM_ID_X25519, static_cast<std::uint16_t>(kdf),
                              static_cast<std::uint16_t>(aead)};
        unsigned char pub[64];
        std::size_t publen = sizeof pub;
        EVP_PKEY* priv = nullptr;
        ASSERT_EQ(OSSL_HPKE_keygen(suite, pub, &publen, &priv, nullptr, 0, nullptr, nullptr), 1);
        const std::string info("tls ech\0config", 14);
        std::string enc;
        auto ctx = proxy::hpke::setup_base_sender(static_cast<std::uint16_t>(kdf), static_cast<std::uint16_t>(aead),
                                                  std::string(reinterpret_cast<char*>(pub), publen), info, enc);
        const std::string ct1 = ctx.seal("aad1", "hello inner");
        const std::string ct2 = ctx.seal("aad2", "second message");

        OSSL_HPKE_CTX* r = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_RECEIVER, nullptr, nullptr);
        ASSERT_TRUE(r);
        ASSERT_EQ(OSSL_HPKE_decap(r, reinterpret_cast<const unsigned char*>(enc.data()), enc.size(), priv,
                                  reinterpret_cast<const unsigned char*>(info.data()), info.size()),
                  1);
        for (const auto& [aad, ct, want] : {std::tuple<std::string, std::string, std::string>{"aad1", ct1, "hello inner"},
                                           {"aad2", ct2, "second message"}}) {
            unsigned char pt[64];
            std::size_t ptlen = sizeof pt;
            ASSERT_EQ(OSSL_HPKE_open(r, pt, &ptlen, reinterpret_cast<const unsigned char*>(aad.data()), aad.size(),
                                     reinterpret_cast<const unsigned char*>(ct.data()), ct.size()),
                      1);
            EXPECT_EQ(std::string(reinterpret_cast<char*>(pt), ptlen), want);
        }
        OSSL_HPKE_CTX_free(r);
        EVP_PKEY_free(priv);
    }
}
#endif

TEST(Ech, HpkeRejectsBadInput) {
    std::string enc;
    EXPECT_THROW(proxy::hpke::setup_base_sender(1, 9, std::string(32, '\x09'), "", enc), std::exception);
    EXPECT_THROW(proxy::hpke::setup_base_sender(7, 1, std::string(32, '\x09'), "", enc), std::exception);
    EXPECT_THROW(proxy::hpke::setup_base_sender(1, 1, std::string(31, '\x09'), "", enc), std::exception);
    EXPECT_THROW(proxy::hpke::setup_base_sender(1, 1, std::string(32, '\0'), "", enc), std::exception);
}
