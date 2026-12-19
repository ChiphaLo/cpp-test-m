#include <gtest/gtest.h>

#include <chrono>

#include "engine/vm.hpp"
#include "resources/embedded.hpp"
#include "test_util.hpp"

using namespace ms;
using testsupport::TestServer;

TEST(Engine, PrintAndConstLookup) {
    engine::Vm vm;
    vm.run(std::string(resources::predefined_js) + "\nconst answer = () => print('x', 1, {a: 1});\nlet n = 5;");
    EXPECT_TRUE(vm.has_function("answer"));
    EXPECT_TRUE(vm.has_function("safeStringify"));
    EXPECT_FALSE(vm.has_function("n"));
    auto r = vm.call("answer");
    ASSERT_TRUE(r.ok()) << r.error;
    EXPECT_EQ(r.value.as_string().value_or(""), "Script Print | x 1 [object Object]");
    auto missing = vm.call("nope");
    EXPECT_TRUE(engine::is_not_extract_error(missing.error));
}

TEST(Engine, CallWithJsonAndMarshal) {
    engine::Vm vm;
    vm.run(std::string(resources::predefined_js) +
           "function matrice_formatter(m) { return {text: 'v=' + m.Value, color: '#fff', n: 3}; }");
    auto r = vm.call("matrice_formatter", {engine::Arg::json(R"({"Value": 42})")});
    ASSERT_TRUE(r.ok()) << r.error;
    ASSERT_TRUE(r.value.is_plain_object());
    EXPECT_EQ(r.value.get("text").as_string().value_or(""), "v=42");
    EXPECT_EQ(r.value.get("n").as_int64().value_or(0), 3);
    EXPECT_FALSE(r.value.get("n").as_string().has_value());
    EXPECT_EQ(vm.stringify(r.value).value_or(""), R"({"text":"v=42","color":"#fff","n":3})");
}

TEST(Engine, TimeoutInterruptsLoops) {
    engine::Vm vm;
    vm.run("function handler() { while (true) {} }");
    vm.set_timeout(std::chrono::milliseconds(10));  // clamped to 1s
    auto start = std::chrono::steady_clock::now();
    auto r = vm.call("handler");
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    EXPECT_FALSE(r.ok());
    EXPECT_GE(ms, 900);
    EXPECT_LT(ms, 5000);
}

TEST(Engine, FetchAndNetcatOnHost) {
    TestServer srv([](net::Stream& s) {
        std::string head = testsupport::read_http_head(s);
        auto dl = net::after_ms(2000);
        if (head.rfind("PING", 0) == 0) {
            s.write_all(std::string("PONG"), dl);
            return;
        }
        bool ok = head.find("X-Test: yes") != std::string::npos && head.find("Cookie: c=d") != std::string::npos;
        s.write_all(std::string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\nX-Multi: 1\r\nX-Multi: 2\r\n\r\n") +
                        (ok ? "ok" : "no"),
                    dl);
    });
    engine::Vm vm(nullptr, net::Network::Tcp);
    std::string port = std::to_string(srv.port());
    vm.run(std::string(resources::predefined_js) + "function handler() {\n"
           "  const r = fetch('http://127.0.0.1:" + port + "/', {headers: {'X-Test': 'yes'}, cookies: {c: 'd'}});\n"
           "  const n = netcat('127.0.0.1:" + port + "', 'PING\\r\\n\\r\\n', {timeout: 1000});\n"
           "  return [r.status, r.statusCode, r.body, r.headers['X-Multi'].join(','), r.cookies[0].Name, n.data, n.error, proxy === null].join('|');\n"
           "}");
    auto r = vm.call("handler");
    ASSERT_TRUE(r.ok()) << r.error;
    EXPECT_EQ(r.value.as_string().value_or(""), "200 OK|200|ok|1,2|a|PONG||true");
}

TEST(Engine, FetchCookieFieldsAndExpiry) {
    TestServer srv([](net::Stream& s) {
        testsupport::read_http_head(s);
        s.write_all("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                    "Set-Cookie: foo=bar\r\n"
                    "Set-Cookie: bad name=drop\r\n"
                    "Set-Cookie: q=\"hi there\"; pAtH=/test; DOMAIN=.example.org; HttpOnly; Secure; "
                    "Expires=Wed, 21-Oct-2015 07:28:00.1234567891 GMT; SameSite=lax; Partitioned; "
                    "Max-Age=4294967296; Max-Age=04; v=1\r\n"
                    "Set-Cookie: foo=new; Expires=never; SameSite=other; Max-Age=-30; Path=\"/ignore\"\r\n\r\n",
                    net::after_ms(2000));
    });
    engine::Vm vm(nullptr, net::Network::Tcp);
    vm.run(R"(
        function handler(url) {
            const c = fetch(url, {useHost: true}).cookies;
            const e = c[1].Expires, zero = c[0].Expires;
            return JSON.stringify({
                c, zero: zero.IsZero(), zeroUnix: zero.Unix(), expired: c[2].Expires.IsZero(),
                goString: e.String(), str: String(e), unix: e.Unix(), ms: e.UnixMilli(),
                micros: e.UnixMicro(), nanos: e.Nanosecond(), date: e instanceof Date,
                unparsedArray: Array.isArray(c[0].Unparsed)
            });
        }
    )");
    auto r = vm.call("handler", {engine::Arg::json("\"http://127.0.0.1:" + std::to_string(srv.port()) + "/\"")});
    ASSERT_TRUE(r.ok()) << r.error;
    EXPECT_EQ(r.value.as_string().value_or(""),
              R"({"c":[{"Name":"foo","Value":"bar","Quoted":false,"Path":"","Domain":"","Expires":"0001-01-01T00:00:00Z",)"
              R"("RawExpires":"","MaxAge":0,"Secure":false,"HttpOnly":false,"SameSite":0,"Partitioned":false,)"
              R"("Raw":"foo=bar","Unparsed":[]},)"
              R"({"Name":"q","Value":"hi there","Quoted":true,"Path":"/test","Domain":".example.org",)"
              R"("Expires":"2015-10-21T07:28:00.123456789Z","RawExpires":"Wed, 21-Oct-2015 07:28:00.1234567891 GMT",)"
              R"("MaxAge":4294967296,"Secure":true,"HttpOnly":true,"SameSite":2,"Partitioned":true,)"
              R"("Raw":"q=\"hi there\"; pAtH=/test; DOMAIN=.example.org; HttpOnly; Secure; )"
              R"(Expires=Wed, 21-Oct-2015 07:28:00.1234567891 GMT; SameSite=lax; Partitioned; Max-Age=4294967296; )"
              R"(Max-Age=04; v=1","Unparsed":["Max-Age=04","v=1"]},)"
              R"({"Name":"foo","Value":"new","Quoted":false,"Path":"","Domain":"","Expires":"0001-01-01T00:00:00Z",)"
              R"("RawExpires":"never","MaxAge":-1,"Secure":false,"HttpOnly":false,"SameSite":1,"Partitioned":false,)"
              R"("Raw":"foo=new; Expires=never; SameSite=other; Max-Age=-30; Path=\"/ignore\"",)"
              R"("Unparsed":["Expires=never","Path=\"/ignore\""]}],"zero":true,"zeroUnix":-62135596800,"expired":true,)"
              R"("goString":"2015-10-21 07:28:00.123456789 +0000 UTC","str":"2015-10-21 07:28:00.123456789 +0000 UTC",)"
              R"("unix":1445412480,"ms":1445412480123,"micros":1445412480123456,"nanos":123456789,"date":false,)"
              R"("unparsedArray":true})");
}
