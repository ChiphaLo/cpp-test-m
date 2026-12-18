#include <gtest/gtest.h>

#include "proxy/crypto.hpp"

using namespace ms::proxy::crypto;

TEST(Blake2b, VariableLength) {
    // Vectors produced by golang.org/x/crypto/blake2b and RFC 7693 appendix A.
    EXPECT_EQ(hex(blake2b("abc", 64)),
              "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc95"
              "18d38aa8dbf1925ab92386edd4009923");
    EXPECT_EQ(hex(blake2b("abc", 20)), "384264f676f39536840523f284921cdc68b6846b");
}

TEST(Argon2id, Rfc9106Vector) {
    const std::string tag = argon2id(std::string(32, '\x01'), std::string(16, '\x02'), 3, 32, 4, 32,
                                     std::string(8, '\x03'), std::string(12, '\x04'));
    EXPECT_EQ(hex(tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
}

TEST(Argon2id, MatchesGoIDKey) {
    // argon2.IDKey outputs; the first two use Snell's parameters (3, 8, 1, 32).
    EXPECT_EQ(hex(argon2id("psk", "0123456789abcdef", 3, 8, 1, 32)),
              "1a61718f7296cfe71054a18c1f87a76055c1f4f84c6de2545a8cd76ab09fbb7f");
    std::string salt;
    for (int i = 0; i < 16; ++i) salt.push_back(static_cast<char>(i));
    EXPECT_EQ(hex(argon2id("a longer pre-shared key!", salt, 3, 8, 1, 32)),
              "38e0f9a1101c5018797739b642ad418decea6f6176752f00b541da99b76d0617");
    EXPECT_EQ(hex(argon2id("password", "somesaltsomesalt", 2, 64, 4, 48)),
              "bfb8d14a17af93e731e0a19749af8fc21b5736a24a8631a9cfe62b870cdbb23837f7733dc2c81d1a4e07f536a2de8919");
}
