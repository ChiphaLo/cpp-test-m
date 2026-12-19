// Golden vectors produced by the upstream Go code (json-iterator + the real
// interfaces structs), see tests/data/README.md.
#include <gtest/gtest.h>

#include "core/challenge.hpp"
#include "core/json.hpp"
#include "protocol/request.hpp"
#include "test_util.hpp"

using namespace ms;

TEST(Signature, MatchesGoGoldenVectors) {
    const auto doc = json::parse(read_test_file("sign_vectors.json"));
    ASSERT_TRUE(doc.is_array());
    ASSERT_GE(doc.items.size(), 15u);
    int idx = 0;
    for (const auto& v : doc.items) {
        SCOPED_TRACE("vector #" + std::to_string(idx++));
        const auto token = v.field("Token")->as_string();
        const auto build = v.field("BuildToken")->as_string();
        const auto req = protocol::parse_request(core::base64_std_decode(v.field("RequestB64")->as_string()));
        EXPECT_EQ(protocol::signing_payload(req), v.field("Payload")->as_string());
        auto sig = core::sign_request(token, build, req);
        ASSERT_TRUE(sig.has_value());
        EXPECT_EQ(*sig, v.field("Signature")->as_string());
    }
}

TEST(Signature, UnknownApiVersionNeverVerifies) {
    auto req = protocol::parse_request(
        R"({"Configs":{"ApiVersion":9,"TaskTimeout":1},"Challenge":"x"})");
    EXPECT_FALSE(core::sign_request("t", req).has_value());
    EXPECT_FALSE(core::verify_request("t", req));
}

TEST(Signature, MissingConfigsIsRejected) {
    auto req = protocol::parse_request(R"({"Basics":{"ID":"a"}})");
    EXPECT_FALSE(core::sign_request("t", req).has_value());
}

TEST(Signature, Base64Url) {
    EXPECT_EQ(core::base64_url("\xfb\xff"), "-_8=");
    EXPECT_EQ(core::base64_std("\xfb\xff"), "+/8=");
    EXPECT_EQ(core::base64_std_decode("aGVsbG8="), "hello");
}
