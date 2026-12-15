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
