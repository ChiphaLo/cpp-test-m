// Native Sudoku against mihomo's Sudoku listener: the table layouts, the
// record AEADs, packed and pure downlinks, the legacy HTTP mask, padding,
// UDP over the stream and private-key client material.
#include "mihomo_harness.hpp"

#include <algorithm>
#include <charconv>
#include <future>
#include <mutex>

using interop::run_case;

namespace {

std::string sudoku_in(const std::string& extra = {}, const std::string& key = "sudoku-test-key") {
    return "{name: in, type: sudoku, listen: 127.0.0.1, port: {PORT}, key: " + key + extra + "}";
}

std::string sudoku_out(const std::string& extra = {}, const std::string& key = "sudoku-test-key") {
    return "{name: s, type: sudoku, server: 127.0.0.1, port: {PORT}, key: " + key + ", udp: true" + extra + "}";
}

class HttpMaskRelay {
public:
    HttpMaskRelay(std::uint16_t upstream, bool keepalive = false)
        : upstream_(upstream), keepalive_(keepalive), server_([this](auto& client) { handle(client); }) {}
    std::uint16_t port() const { return server_.port(); }
    unsigned pulls() const { return pulls_; }
    void cut_first_pull() { should_cut_ = true; }
    bool cut() const { return cut_; }
    auto authorizations() const {
        std::scoped_lock lock(mu_);
        return authorizations_;
    }
    auto pull_targets() const {
        std::scoped_lock lock(mu_);
        return pull_targets_;
    }
    auto upload_sockets() const {
        std::scoped_lock lock(mu_);
        return upload_sockets_;
    }

private:
    static std::size_t length(const std::string& head) {
        const auto lower = ms::proxy::lower(head);
        const auto start = lower.find("\r\ncontent-length:");
        if (start == std::string::npos) return 0;
        const auto first = lower.find_first_not_of(" \t", start + 17);
        if (first == std::string::npos) return 0;
        auto end = lower.find("\r\n", first);
        if (end == std::string::npos) end = lower.size();
        std::size_t n = 0;
        const auto r = std::from_chars(lower.data() + first, lower.data() + end, n);
        if (r.ec != std::errc{} || n > 1024 * 1024) throw std::runtime_error("bad relay content length");
        return n;
    }

    void handle(ms::net::Stream& client) {
        const auto socket = ++connections_;
        for (;;) {
            const auto head = testsupport::read_http_head(client);
            if (head.empty()) return;
            std::string method, target;
            std::istringstream line(head);
            line >> method >> target;
            const auto dl = ms::net::after_ms(6000);
            std::string request_body(length(head), '\0');
            if (!request_body.empty()) client.read_exact(request_body.data(), request_body.size(), dl);
            auto upstream = ms::net::tcp_connect("127.0.0.1", upstream_, dl);
            upstream->write_all(head + request_body, dl);
            if (method == "GET" && target.starts_with("/stream?")) {
                const auto k = ++pull_requests_;
                const auto response = testsupport::read_http_head(*upstream);
                if (response.empty()) return;
                client.write_all(response, dl);
                {
                    std::scoped_lock lock(mu_);
                    pull_targets_.push_back(target);
                }
                ++pulls_;
                char buf[16384];
                while (ms::net::Clock::now() < dl) {
                    if (k == 1 && should_cut_) {
                        // Both sockets are owned by this handler. Only cut the
                        // first response; never reconnect the upstream session.
                        upstream->close();
                        client.close();
                        cut_ = true;
                        return;
                    }
                    try {
                        const auto n = upstream->read_some(buf, sizeof buf, ms::net::after_ms(20));
                        if (!n) return;
                        client.write_all(buf, n, dl);
                    } catch (const ms::net::NetError& e) {
                        if (!e.timeout()) throw;
                    }
                }
                return;
            }
            auto response = testsupport::read_http_head(*upstream);
            if (response.empty()) return;
            std::string body(length(response), '\0');
            if (!body.empty()) upstream->read_exact(body.data(), body.size(), dl);
            if (method == "GET" && target == "/session") {
                std::scoped_lock lock(mu_);
                authorizations_.emplace_back(socket, body);
            }
            if (method == "POST" && target.find("&seq=") != std::string::npos) {
                std::scoped_lock lock(mu_);
                upload_sockets_.push_back(socket);
            }
            const auto close = response.find("\r\nConnection: close\r\n");
            const bool reuse = keepalive_ && close != std::string::npos &&
                               head.find("\r\nConnection: keep-alive\r\n") != std::string::npos;
            if (reuse) response.replace(close, std::string_view("\r\nConnection: close\r\n").size(),
                                        "\r\nConnection: keep-alive\r\n");
            client.write_all(response + body, dl);
            if (!reuse) return;
        }
    }

    std::uint16_t upstream_;
    bool keepalive_;
    std::atomic<unsigned> connections_{0}, pull_requests_{0}, pulls_{0};
    std::atomic<bool> should_cut_{false}, cut_{false};
    mutable std::mutex mu_;
    std::vector<std::pair<unsigned, std::string>> authorizations_;
    std::vector<std::string> pull_targets_;
    std::vector<unsigned> upload_sockets_;
    testsupport::TestServer server_;
};

bool wait_for(const std::function<bool()>& predicate) {
    const auto dl = ms::net::after_ms(2000);
    while (!predicate() && ms::net::Clock::now() < dl) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    return predicate();
}

}  // namespace

TEST(MihomoSudoku, DefaultTcpAndUdp) {
    run_case({"sudoku-default", sudoku_in(), sudoku_out(), true, 1024 * 1024});
}

TEST(MihomoSudoku, AsciiPacked) {
    const std::string o = ", table-type: prefer_ascii, enable-pure-downlink: false";
    run_case({"sudoku-ascii-packed", sudoku_in(o), sudoku_out(o), true, 1024 * 1024});
}

TEST(MihomoSudoku, UpAsciiDownEntropy) {
    const std::string o = ", table-type: up_ascii_down_entropy";
    run_case({"sudoku-up-ascii", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, UpEntropyDownAsciiPacked) {
    const std::string o = ", table-type: up_entropy_down_ascii, enable-pure-downlink: false";
    run_case({"sudoku-down-ascii", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, CustomTable) {
    const std::string o = ", custom-table: xpxvvpvv, enable-pure-downlink: false";
    run_case({"sudoku-custom", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, CustomTables) {
    // The client picks one of several tables per connection; the hint in
    // the ClientHello tells the server which.
    const std::string o = ", custom-tables: [xpxvvpvv, vvpxpxvv, pvxvxvpv]";
    run_case({"sudoku-custom-tables", sudoku_in(o), sudoku_out(o), true, 1024 * 1024});
}

TEST(MihomoSudoku, Aes128Gcm) {
    const std::string o = ", aead-method: aes-128-gcm";
    run_case({"sudoku-aes", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, AeadNone) {
    const std::string o = ", aead-method: none";
    run_case({"sudoku-none", sudoku_in(o), sudoku_out(o), true});
}

TEST(MihomoSudoku, NoHttpMaskNoPadding) {
    run_case({"sudoku-plain", sudoku_in(", disable-http-mask: true, padding-min: 0, padding-max: 0"),
              sudoku_out(", http-mask: false, padding-min: 0, padding-max: 0"), true});
}

TEST(MihomoSudoku, HttpMaskPathRoot) {
    run_case({"sudoku-path-root", sudoku_in(", path-root: edge"),
              sudoku_out(", httpmask: {path-root: /edge/}, padding-min: 60, padding-max: 90"), true});
}

TEST(MihomoSudoku, HttpMaskSplitStream) {
    run_case({"sudoku-stream", sudoku_in(", http-mask-mode: stream, path-root: edge"),
              sudoku_out(", httpmask: {mode: stream, path-root: /edge/, host: edge.test}"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskPoll) {
    run_case({"sudoku-poll", sudoku_in(", http-mask-mode: poll"), sudoku_out(", http-mask-mode: poll"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskAutoFallsBackToPoll) {
    run_case({"sudoku-auto-poll", sudoku_in(", http-mask-mode: poll"), sudoku_out(", http-mask-mode: auto"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskWebsocket) {
    run_case({"sudoku-ws", sudoku_in(", http-mask-mode: ws, path-root: edge"),
              sudoku_out(", httpmask: {mode: ws, path-root: /edge/, host: edge.test}"), true, 65537});
}

TEST(MihomoSudoku, HttpMaskRecoversInterruptedPullOnSameSession) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    for (const auto* mode : {"stream", "poll"}) {
        SCOPED_TRACE(mode);
        const auto option = std::string(", http-mask-mode: ") + mode;
        const auto port = interop::free_port();
        interop::MihomoServer origin({interop::replace_all(sudoku_in(option), "{PORT}", std::to_string(port))});
        ASSERT_TRUE(origin.ready()) << origin.log_text();
        HttpMaskRelay relay(port);
        testsupport::TestServer target([&](ms::net::Stream& stream) {
            const auto dl = ms::net::after_ms(5500);
            char ping[4];
            stream.read_exact(ping, sizeof ping, dl);
            stream.write_all(ping, sizeof ping, dl);
            if (wait_for([&] { return relay.pulls() >= 2; })) stream.write_all("second", dl);
        });
        std::string err;
        auto outbound = ms::proxy::make_outbound(YAML::Load(interop::replace_all(
            sudoku_out(option), "{PORT}", std::to_string(relay.port()))), err);
        ASSERT_TRUE(outbound) << err;
        const auto dl = ms::net::after_ms(5000);
        auto stream = outbound->dial("127.0.0.1", target.port(), dl);
        stream->write_all("ping", dl);
        std::string first(4, '\0');
        stream->read_exact(first.data(), first.size(), dl);
        ASSERT_EQ(first, "ping");
        relay.cut_first_pull();
        ASSERT_TRUE(wait_for([&] { return relay.cut(); }));
        std::string second(6, '\0');
        stream->read_exact(second.data(), second.size(), dl);
        EXPECT_EQ(second, "second");
        char eof;
        EXPECT_EQ(stream->read_some(&eof, 1, dl), 0u);
        EXPECT_EQ(relay.authorizations().size(), 1u);
        const auto pulls = relay.pull_targets();
        ASSERT_GE(pulls.size(), 2u);
        EXPECT_EQ(pulls[0], pulls[1]);  // same token, new HTTP connection
    }
}

TEST(MihomoSudoku, HttpMaskMultiplexAutoReusesHttpButNotSudokuSession) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    const std::string option = ", http-mask-mode: stream";
    interop::MihomoServer origin({interop::replace_all(sudoku_in(option), "{PORT}", std::to_string(port))});
    ASSERT_TRUE(origin.ready()) << origin.log_text();
    HttpMaskRelay relay(port, true);
    std::string err;
    auto outbound = ms::proxy::make_outbound(YAML::Load(interop::replace_all(
        sudoku_out(option + ", multiplex: auto"), "{PORT}", std::to_string(relay.port()))), err);
    ASSERT_TRUE(outbound) << err;
    auto echo = interop::echo_server();
    auto dl = ms::net::after_ms(5000);
    auto a = outbound->dial("127.0.0.1", echo->port(), dl);
    const auto first_uploads = relay.upload_sockets();
    auto b = outbound->dial("127.0.0.1", echo->port(), dl);
    const auto exchanges = relay.authorizations();
    ASSERT_EQ(exchanges.size(), 2u);
    // The first authorization socket may still carry its open pull. The
    // second authorization should be able to reuse a completed first upload.
    EXPECT_NE(std::find(first_uploads.begin(), first_uploads.end(), exchanges[1].first), first_uploads.end());
    EXPECT_NE(exchanges[0].second, exchanges[1].second);  // independent authorization tokens
    a->close();
    b->write_all("still open", dl);
    std::string echoed(10, '\0');
    b->read_exact(echoed.data(), echoed.size(), dl);
    EXPECT_EQ(echoed, "still open");
}

TEST(MihomoSudoku, MultiplexSharesOneCarrier) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const auto port = interop::free_port();
    interop::MihomoServer srv({interop::replace_all(sudoku_in(", disable-http-mask: true"), "{PORT}",
                                                   std::to_string(port))});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::atomic<unsigned> carriers{0};
    testsupport::TestServer relay([&](ms::net::Stream& client) {
        if (carriers.fetch_add(1) != 0) return;  // count and reject separate handshakes
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return;
        testsupport::FdStream upstream(fd);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) return;
        auto copy = [](ms::net::Stream& from, ms::net::Stream& to) {
            try {
                char buf[16384];
                while (auto k = from.read_some(buf, sizeof buf, ms::net::after_ms(5000)))
                    to.write_all(buf, k, ms::net::after_ms(5000));
            } catch (const ms::net::NetError&) {
            }
        };
        auto uplink = std::thread([&] {
            copy(client, upstream);
            ::shutdown(fd, SHUT_WR);
        });
        copy(upstream, client);
        uplink.join();
    });
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(
        sudoku_out(", http-mask: false, multiplex: on"), "{PORT}", std::to_string(relay.port()))), err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    const auto dl = ms::net::after_ms(6000);
    auto a = ob->dial("127.0.0.1", echo->port(), dl);
    auto b = ob->dial("127.0.0.1", echo->port(), dl);
    const auto exchange = [dl](ms::net::Stream& stream, std::string bytes) {
        stream.write_all(bytes, dl);
        std::string result(bytes.size(), '\0');
        stream.read_exact(result.data(), result.size(), dl);
        return result == bytes;
    };
    auto pending = std::async(std::launch::async, [&] { return exchange(*a, std::string(131073, 'a')); });
    EXPECT_TRUE(exchange(*b, std::string(65537, 'b')));
    EXPECT_TRUE(pending.get());
    a->close();
    EXPECT_TRUE(exchange(*b, "still open"));
    interop::check_tcp_echo(*ob, echo->port(), 4096);
    EXPECT_EQ(carriers.load(), 1u);
}

TEST(MihomoSudoku, MultiplexOverHttpMask) {
    for (const auto* mode : {"stream", "poll", "ws"}) {
        SCOPED_TRACE(mode);
        const auto option = std::string(", http-mask-mode: ") + mode;
        run_case({std::string("sudoku-mux-") + mode, sudoku_in(option),
                  sudoku_out(option + ", multiplex: on"), true, 65537});
    }
}

TEST(MihomoSudoku, PrivateKeyClient) {
    // The client holds the private scalar 2, the server its public key.
    run_case({"sudoku-private-key",
              sudoku_in({}, "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"),
              sudoku_out({}, "'0200000000000000000000000000000000000000000000000000000000000000'"), true});
}

TEST(MihomoSudoku, WrongKeyFails) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({interop::replace_all(sudoku_in(), "{PORT}", port)});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(YAML::Load(interop::replace_all(sudoku_out({}, "other-key"), "{PORT}", port)),
                                       err);
    ASSERT_TRUE(ob) << err;
    auto echo = interop::echo_server();
    EXPECT_ANY_THROW(interop::check_tcp_echo(*ob, echo->port()));
}

TEST(MihomoSudoku, RecordRekey) {
    // Past 32 MiB the sender moves to the next record epoch.
    const std::string o = ", padding-min: 0, padding-max: 0";
    run_case({"sudoku-rekey", sudoku_in(o), sudoku_out(o), false, 34 * 1024 * 1024});
}
