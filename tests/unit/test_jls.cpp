// JLS fake randoms; the expected value comes from metacubex/jls-tls
// (jlsBuildFakeRandom) on the same inputs.
#include <gtest/gtest.h>

#include "proxy/crypto.hpp"
#include "proxy/minitls.hpp"

TEST(Jls, FakeRandomMatchesJlsTls) {
    const std::string auth = "client hello with a zeroed random";
    const std::string r = ms::proxy::jls_fake_random("user", "pass", std::string(16, 'a'), auth);
    EXPECT_EQ(ms::proxy::crypto::hex(r), "bfea37d67cc397f8d415641252809a8aba87d1c81fc8cac81a5291b704ad6314");
    EXPECT_TRUE(ms::proxy::jls_check_random("user", "pass", r, auth));
    EXPECT_FALSE(ms::proxy::jls_check_random("user", "other", r, auth));
    EXPECT_FALSE(ms::proxy::jls_check_random("other", "pass", r, auth));
    EXPECT_FALSE(ms::proxy::jls_check_random("user", "pass", r, auth + "x"));
}
