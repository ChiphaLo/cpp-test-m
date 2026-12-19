#include <gtest/gtest.h>

#include "core/json.hpp"

using namespace ms::json;

TEST(GoJson, EscapesLikeJsoniter) {
    std::string out;
    append_quoted(out, "a<b>&\"\\\n\r\t\b\f\x01\x7f/\xe2\x80\xa8\xe2\x80\xa9 \xc3\xa9");
    EXPECT_EQ(out,
              "\"a\\u003cb\\u003e\\u0026\\\"\\\\\\n\\r\\t\\u0008\\u000c\\u0001\x7f/\\u2028\\u2029 \xc3\xa9\"");
}

TEST(GoJson, StdlibDialectUsesShortBF) {
    std::string out;
    append_quoted(out, "\b\f<", Dialect::StdlibJson);
    EXPECT_EQ(out, "\"\\b\\f\\u003c\"");
}

TEST(GoJson, InvalidUtf8BecomesReplacement) {
    std::string out;
    append_quoted(out, std::string("x\xff\xc3y\xed\xa0\x80", 7));
    EXPECT_EQ(out, "\"x\\ufffd\\ufffdy\\ufffd\\ufffd\\ufffd\"");
}

TEST(GoJson, FloatsMatchStrconv) {
    EXPECT_EQ(format_float64(0), "0");
    EXPECT_EQ(format_float64(1.5), "1.5");
    EXPECT_EQ(format_float64(100), "100");
    EXPECT_EQ(format_float64(0.1), "0.1");
    EXPECT_EQ(format_float64(1e-7), "1e-07");
    EXPECT_EQ(format_float64(1e21), "1e+21");
    EXPECT_EQ(format_float64(123456789012345680000.0), "123456789012345680000");
    EXPECT_EQ(format_float64(0.000001), "0.000001");
    EXPECT_EQ(format_float64(-0.0), "-0");
    EXPECT_EQ(format_float32(22.3f), "22.3");
    EXPECT_EQ(format_float32(-122.4194f), "-122.4194");
    EXPECT_THROW(format_float64(std::numeric_limits<double>::quiet_NaN()), std::domain_error);
}

TEST(GoJson, WriterCommas) {
    Writer w;
    w.begin_object().key("A").int64(-1).key("B").begin_array().uint64(1).string("x").null().end_array()
        .key("C").begin_object().end_object().end_object();
    EXPECT_EQ(w.str(), R"({"A":-1,"B":[1,"x",null],"C":{}})");
}

TEST(GoJson, ParserSurrogatesAndCase) {
    auto v = parse(R"({"Name":"\ud83d\ude00\ud800x","name":"last","n":[1,-2.5e3]})");
    ASSERT_TRUE(v.is_object());
    EXPECT_EQ(v.field("NAME")->as_string(), "last");
    EXPECT_EQ(v.members[0].second.text, "\xf0\x9f\x98\x80\xef\xbf\xbdx");
    EXPECT_EQ(v.field("n")->items[0].as_uint64(), 1u);
    EXPECT_DOUBLE_EQ(v.field("n")->items[1].as_double(), -2500.0);
    EXPECT_THROW(v.field("n")->items[1].as_int64(), ParseError);
    EXPECT_THROW(parse("{\"a\":1} x"), ParseError);
    EXPECT_THROW(parse("{\"a\":\"\\q\"}"), ParseError);
}

TEST(GoJson, UintRangeChecks) {
    EXPECT_EQ(parse("65535").as_uint64(65535), 65535u);
    EXPECT_THROW(parse("65536").as_uint64(65535), ParseError);
    EXPECT_THROW(parse("-1").as_uint64(), ParseError);
    EXPECT_EQ(parse("18446744073709551615").as_uint64(), UINT64_MAX);
}
