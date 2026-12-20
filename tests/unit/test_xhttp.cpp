#include <gtest/gtest.h>

#include <yaml-cpp/yaml.h>

#include <cstdlib>
#include <set>

#include "proxy/xhttp.hpp"
#ifdef MIAOSPEED_HAVE_QUIC
#include "proxy/xhttp_h3.hpp"
#endif

namespace x = ms::proxy::xhttp;

namespace {

x::Plan plan(const std::string& yaml) {
    const ms::proxy::Opts o(YAML::Load("{type: vless, server: example.com, port: 443, uuid: u, " + yaml + "}"));
    return x::parse_plan(o, o.str("server"), 443, ms::proxy::parse_tls(o, o.str("server")));
}

std::string plan_error(const std::string& yaml) {
    try {
        plan(yaml);
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

}  // namespace

TEST(Xhttp, ParsesRanges) {
    EXPECT_EQ(x::parse_range("", "100-1000").min, 100);
    EXPECT_EQ(x::parse_range("", "100-1000").max, 1000);
    EXPECT_EQ(x::parse_range(" 7 ", "1").max, 7);
    EXPECT_EQ(x::parse_range("3-3", "1").min, 3);
    EXPECT_THROW(x::parse_range("5-1", "1"), std::invalid_argument);
    EXPECT_THROW(x::parse_range("a", "1"), std::invalid_argument);
    EXPECT_THROW(x::parse_range("1-2-3", "1"), std::invalid_argument);
    const auto r = x::parse_range("10-12", "0");
    for (int i = 0; i < 50; ++i) {
        const auto v = r.rand();
        EXPECT_GE(v, 10);
        EXPECT_LE(v, 12);
    }
}

TEST(Xhttp, CanonicalHeaders) {
    EXPECT_EQ(x::canonical_header_key("x-session"), "X-Session");
    EXPECT_EQ(x::canonical_header_key("CONTENT-type"), "Content-Type");
    EXPECT_EQ(x::canonical_header_key("bad key"), "bad key");
    x::HeaderMap h;
    h.set("x-a", "1");
    h.add("X-A", "2");
    EXPECT_EQ(h.get("x-A"), "1");
    EXPECT_EQ(h.entries().at("X-A").size(), 2u);
    h.raw_set("Sec-CH-UA", "v");
    EXPECT_TRUE(h.entries().count("Sec-CH-UA"));
    h.del("x-a");
    EXPECT_FALSE(h.has("X-A"));
}

TEST(Xhttp, DefaultBrowserHeaders) {
    x::HeaderMap chrome;
    x::apply_default_headers(chrome);
    EXPECT_NE(chrome.get("User-Agent").find("Chrome/"), std::string::npos);
    EXPECT_EQ(chrome.entries().at("Sec-CH-UA-Mobile").front(), "?0");
    EXPECT_NE(chrome.entries().at("Sec-CH-UA").front().find("\"Google Chrome\";v=\""), std::string::npos);
    EXPECT_EQ(chrome.get("Sec-Fetch-Mode"), "cors");
    EXPECT_EQ(chrome.get("Priority"), "u=1, i");
    EXPECT_EQ(chrome.get("Accept"), "*/*");

    x::HeaderMap curl;
    curl.set("User-Agent", "curl");
    x::apply_default_headers(curl);
    EXPECT_EQ(curl.get("User-Agent").rfind("curl/8.", 0), 0u);
    EXPECT_FALSE(curl.has("Sec-Fetch-Mode"));

    x::HeaderMap golang;
    golang.set("User-Agent", "golang");
    x::apply_default_headers(golang);
    EXPECT_FALSE(golang.has("User-Agent"));

    x::HeaderMap custom;
    custom.set("User-Agent", "mine/1");
    x::apply_default_headers(custom);
    EXPECT_EQ(custom.get("User-Agent"), "mine/1");
    EXPECT_FALSE(custom.has("Sec-Fetch-Mode"));
}

TEST(Xhttp, HuffmanAndPadding) {
    // RFC 7541 C.4.1: "www.example.com" is 12 bytes Huffman coded.
    EXPECT_EQ(x::huffman_length("www.example.com"), 12u);
    EXPECT_EQ(x::huffman_length("no-cache"), 6u);
    EXPECT_EQ(x::generate_padding("", 5), "XXXXX");
    EXPECT_EQ(x::generate_padding("repeat-x", 0), "");
    for (int n : {1, 10, 100, 1000}) {
        const auto t = x::generate_padding("tokenish", n);
        EXPECT_LE(std::llabs(static_cast<long long>(x::huffman_length(t)) - n), 2) << n;
        for (char c : t) EXPECT_TRUE(std::isalnum(static_cast<unsigned char>(c)));
    }
}

TEST(Xhttp, StreamRequestDefaults) {
    x::Config c;
    c.host = "cdn.example";
    c.path = "up";
    const auto r = x::stream_request(c, "POST", "sess", true);
    EXPECT_EQ(r.method, "POST");
    EXPECT_EQ(r.path, "/up/sess");
    EXPECT_EQ(r.request_uri(), "/up/sess");
    EXPECT_EQ(r.headers.get("Content-Type"), "application/grpc");
    const auto referer = r.headers.get("Referer");
    EXPECT_EQ(referer.rfind("https://cdn.example/up/?x_padding=", 0), 0u) << referer;
    const auto pad = referer.size() - std::string("https://cdn.example/up/?x_padding=").size();
    EXPECT_GE(pad, 100u);
    EXPECT_LE(pad, 1000u);

    c.no_grpc_header = true;
    const auto get = x::stream_request(c, "GET", "sess", false);
    EXPECT_FALSE(get.headers.has("Content-Type"));
    EXPECT_EQ(get.body, x::Request::Body::None);
}

TEST(Xhttp, Placements) {
    x::Config c;
    c.host = "h";
    c.path = "/p";
    c.session_placement = "query";
    c.seq_placement = "header";
    c.obfs_mode = true;
    c.padding_placement = "cookie";
    c.padding_key = "pad";
    c.padding_method = "tokenish";
    c.x_padding_bytes = "20";
    c.uplink_data_placement = "header";
    c.uplink_data_key = "X-Data";
    c.uplink_chunk_size = "64";
    const std::string data(100, 'a');
    const auto r = x::packet_request(c, "abc", "7", data);
    EXPECT_EQ(r.path, "/p");
    EXPECT_EQ(r.request_uri(), "/p?x_session=abc");
    EXPECT_EQ(r.headers.get("X-Seq"), "7");
    EXPECT_EQ(r.headers.get("Cookie").rfind("pad=", 0), 0u);
    // 100 bytes are 134 base64url characters: chunks of 64, 64 and 6.
    EXPECT_EQ(r.headers.get("X-Data-0").size(), 64u);
    EXPECT_EQ(r.headers.get("X-Data-2").size(), 6u);
    EXPECT_TRUE(r.fixed.empty());
    EXPECT_FALSE(r.headers.has("Referer"));

    x::Config body;
    body.host = "h";
    body.seq_placement = "cookie";
    const auto b = x::packet_request(body, "s", "3", "xyz");
    EXPECT_EQ(b.path, "/s");
    EXPECT_EQ(b.fixed, "xyz");
    EXPECT_NE(b.headers.get("Cookie").find("x_seq=3"), std::string::npos);
    EXPECT_FALSE(b.headers.has("Content-Type"));

    x::Config path;
    path.host = "h";
    path.path = "/a";
    const auto pp = x::packet_request(path, "s", "0", "z");
    EXPECT_EQ(pp.path, "/a/s/0");

    EXPECT_EQ(x::encode_query({{"b", "x y"}, {"a", "&"}}), "a=%26&b=x+y");
}

TEST(Xhttp, SessionTables) {
    x::Config c;
    EXPECT_EQ(x::session_generator(c)().size(), 32u);
    c.session_table = "uuid";
    const auto u = x::session_generator(c)();
    EXPECT_EQ(u.size(), 36u);
    EXPECT_EQ(u[14], '4');
    c.session_table = "number";
    c.session_length = "12";
    const auto n = x::session_generator(c)();
    EXPECT_EQ(n.size(), 12u);
    EXPECT_EQ(n.find_first_not_of("0123456789"), std::string::npos);
    c.session_length = "3";
    EXPECT_THROW(x::session_generator(c), std::exception);
    c.session_table = "ab";
    c.session_length = "40";
    const auto ab = x::session_generator(c)();
    EXPECT_EQ(ab.find_first_not_of("ab"), std::string::npos);
}

TEST(Xhttp, PlansMirrorMihomoChecks) {
    const auto p = plan("network: xhttp, tls: true, servername: sni.example");
    EXPECT_EQ(p.mode, "packet-up");
    EXPECT_EQ(p.upload.host, "sni.example");
    EXPECT_EQ(p.up.version, x::Version::H2);
    EXPECT_EQ(p.up.tls.alpn, std::vector<std::string>{"h2"});
    EXPECT_EQ(p.min_interval.min, 30);

    const auto h1 = plan("network: xhttp, alpn: [http/1.1], xhttp-opts: {mode: stream-up}");
    EXPECT_EQ(h1.up.version, x::Version::H1);
    EXPECT_EQ(h1.upload.host, "example.com");

    const auto split = plan(
        "network: xhttp, tls: true, xhttp-opts: {path: /u, download-settings: "
        "{path: /d, server: dl.example, port: 8443, alpn: [http/1.1], host: dh.example}}");
    ASSERT_TRUE(split.down);
    EXPECT_EQ(split.down->server, "dl.example");
    EXPECT_EQ(split.down->port, 8443);
    EXPECT_EQ(split.down->version, x::Version::H1);
    EXPECT_TRUE(split.down->tls.enabled);
    EXPECT_EQ(split.download_cfg->path, "/d");
    EXPECT_EQ(split.download_cfg->host, "dh.example");

    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {mode: stream-one, download-settings: {path: /d}}")
                  .find("cannot be used with download-settings"),
              std::string::npos);
    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {mode: bogus}").find("not implemented"), std::string::npos);
    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {sc-max-each-post-bytes: 0}").find("greater than zero"),
              std::string::npos);
    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {x-padding-bytes: 9-1}").find("x-padding-bytes"),
              std::string::npos);
    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {session-table: hex, session-length: 2}").find("too small"),
              std::string::npos);
    EXPECT_NE(plan_error("network: xhttp, alpn: [h3]").find("HTTP/3 requires TLS"), std::string::npos);
    EXPECT_EQ(plan_error("network: xhttp, xhttp-opts: {reuse-settings: {max-concurrency: 16-32}}"), "");
    EXPECT_NE(plan_error("network: xhttp, xhttp-opts: {reuse-settings: {max-connections: x}}").find("max-connections"),
              std::string::npos);
}

TEST(Xhttp, XmuxDownloadSettingsInheritOrReplacePoolLimits) {
    const auto p = plan("network: xhttp, xhttp-opts: {reuse-settings: {max-connections: 2-3, "
                        "h-max-reusable-secs: 7}, download-settings: {server: dl.example}}");
    ASSERT_TRUE(p.up_reuse && p.down_reuse);
    EXPECT_EQ(p.up_reuse->max_connections.min, 2);
    EXPECT_EQ(p.down_reuse->max_connections.max, 3);
    EXPECT_EQ(p.down_reuse->h_max_reusable_secs.min, 7);

    const auto overridden = plan("network: xhttp, xhttp-opts: {reuse-settings: {max-connections: 2}, "
                                 "download-settings: {reuse-settings: {c-max-reuse-times: 4}}}");
    ASSERT_TRUE(overridden.down_reuse);
    EXPECT_EQ(overridden.down_reuse->max_connections.min, 0);
    EXPECT_EQ(overridden.down_reuse->c_max_reuse_times.min, 4);

    const auto download_only = plan("network: xhttp, xhttp-opts: {download-settings: "
                                    "{reuse-settings: {h-max-request-times: 2}}}");
    EXPECT_FALSE(download_only.up_reuse);
    ASSERT_TRUE(download_only.down_reuse);
    EXPECT_EQ(download_only.down_reuse->h_max_request_times.min, 2);
}

TEST(Xhttp, KeepaliveFollowsHttpVersionAndDownloadOverride) {
    using std::chrono::seconds;
    EXPECT_EQ(plan("network: xhttp").up.keep_alive, seconds(45));
    EXPECT_EQ(plan("network: xhttp, tls: true, alpn: [h3]").up.keep_alive, seconds(10));
    EXPECT_EQ(plan("network: xhttp, alpn: [http/1.1], xhttp-opts: {reuse-settings: "
                   "{h-keep-alive-period: 1}}").up.keep_alive, seconds(0));

    const auto inherited = plan("network: xhttp, tls: true, xhttp-opts: {reuse-settings: "
                                "{h-keep-alive-period: 8}, download-settings: {alpn: [h3]}}");
    ASSERT_TRUE(inherited.down);
    EXPECT_EQ(inherited.up.keep_alive, seconds(8));
    EXPECT_EQ(inherited.down->keep_alive, seconds(8));

    const auto override = plan("network: xhttp, tls: true, xhttp-opts: {reuse-settings: "
                               "{h-keep-alive-period: -1}, download-settings: {alpn: [h3], reuse-settings: {}}}");
    ASSERT_TRUE(override.down);
    EXPECT_EQ(override.up.keep_alive, seconds(0));
    EXPECT_EQ(override.down->keep_alive, seconds(10));
}

#ifdef MIAOSPEED_HAVE_QUIC
TEST(Xhttp, Http3HeaderSections) {
    x::h3::Head head{"POST", "h.example", "/p", {{"content-type", "application/grpc"}}};
    const auto section = x::h3::encode_headers(head);
    ASSERT_GE(section.size(), 3u);
    EXPECT_EQ(section.substr(0, 2), std::string("\0\0", 2));
    EXPECT_EQ(static_cast<unsigned char>(section[2]), 0x27u);  // literal name, length 7 (":method")
    // Indexed static :status 200 (index 25), literal :status 418 via name ref 24.
    EXPECT_EQ(x::h3::decode_status(std::string("\0\0\xd9", 3)), 200);
    EXPECT_EQ(x::h3::decode_status(std::string("\0\0\x5f\x09\x03" "418", 8)), 418);
    EXPECT_EQ(x::h3::decode_status(std::string("\0\0", 2)), 0);
}
#endif
