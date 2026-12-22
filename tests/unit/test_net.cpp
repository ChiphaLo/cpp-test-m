#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <random>
#include <stop_token>

#include "core/challenge.hpp"
#include "core/task_stop.hpp"
#include "net/dns.hpp"
#include "net/http.hpp"
#include "net/tls.hpp"
#include "net/url.hpp"
#include "test_util.hpp"
#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "vendors/vendor.hpp"

using namespace ms;
using testsupport::TestServer;

namespace {
std::string hex(const std::string& s) {
    static const char* h = "0123456789abcdef";
    std::string o;
    for (unsigned char c : s) {
        o.push_back(h[c >> 4]);
        o.push_back(h[c & 15]);
    }
    return o;
}

std::string pattern(std::size_t n, unsigned seed = 1) {
    std::mt19937 rng(seed);
    std::string s(n, '\0');
    for (auto& c : s) c = static_cast<char>(rng());
    return s;
}

// Bulk data for the server handlers below, which send it on request (B):
// enough to switch the client to batched wakeups.
const std::string& bulk_data() {
    static const std::string data = pattern(8 << 20);
    return data;
}

void read_bulk(net::Stream& s) {
    s.write_all(std::string("B"), net::after_ms(5000));
    std::string got(bulk_data().size(), '\0');
    s.read_exact(got.data(), got.size(), net::after_ms(20000));
    ASSERT_TRUE(got == bulk_data());
}

template <class F>
long long elapsed_ms(F&& f) {
    const auto start = net::Clock::now();
    f();
    return std::chrono::duration_cast<std::chrono::milliseconds>(net::Clock::now() - start).count();
}

// A TLS server over a test connection that splits its ciphertext into
// arbitrary pieces, so record boundaries never line up with reads.
class TlsPeer {
public:
    TlsPeer(net::Stream& raw, unsigned seed) : raw_(raw), rng_(seed) {
        ctx_.reset(SSL_CTX_new(TLS_server_method()));
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_EC_gen("P-256"), EVP_PKEY_free);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
        X509_set_pubkey(cert.get(), key.get());
        X509_sign(cert.get(), key.get(), EVP_sha256());
        SSL_CTX_use_certificate(ctx_.get(), cert.get());
        SSL_CTX_use_PrivateKey(ctx_.get(), key.get());
        ssl_.reset(SSL_new(ctx_.get()));
        in_ = BIO_new(BIO_s_mem());
        out_ = BIO_new(BIO_s_mem());
        SSL_set_bio(ssl_.get(), in_, out_);
        SSL_set_accept_state(ssl_.get());
        for (;;) {
            const int r = SSL_do_handshake(ssl_.get());
            send(take());
            if (r == 1) break;
            fill();
        }
    }
    std::string read(std::size_t n) {
        std::string got(n, '\0');
        for (std::size_t off = 0; off < n;) {
            const int r = SSL_read(ssl_.get(), got.data() + off, static_cast<int>(n - off));
            if (r > 0) off += static_cast<std::size_t>(r);
            else fill();
        }
        return got;
    }
    std::string seal(const std::string& plain) {
        EXPECT_EQ(SSL_write(ssl_.get(), plain.data(), static_cast<int>(plain.size())), static_cast<int>(plain.size()));
        return take();
    }
    void send(const std::string& wire) {
        for (std::size_t off = 0; off < wire.size();) {
            const std::size_t limit = rng_() % 4 ? 40000 : 7;
            const auto n = std::min<std::size_t>(wire.size() - off, 1 + rng_() % limit);
            raw_.write_all(wire.data() + off, n, net::after_ms(5000));
            off += n;
            if (rng_() % 8 == 0) std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }

private:
    std::string take() {
        std::string s(BIO_ctrl_pending(out_), '\0');
        if (!s.empty()) BIO_read(out_, s.data(), static_cast<int>(s.size()));
        return s;
    }
    void fill() {
        char buf[4096];
        const auto n = raw_.read_some(buf, sizeof buf, net::after_ms(5000));
        if (n == 0) throw std::runtime_error("closed");
        BIO_write(in_, buf, static_cast<int>(n));
    }
    net::Stream& raw_;
    std::mt19937 rng_;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx_{nullptr, SSL_CTX_free};
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, SSL_free};
    BIO *in_ = nullptr, *out_ = nullptr;
};
}  // namespace

TEST(TcpStream, SmallRepliesAfterBulkAreNotHeldBack) {
    TestServer srv([](net::Stream& s) {
        char c;
        while (s.read_some(&c, 1, net::after_ms(5000)) == 1)
            s.write_all(c == 'B' ? bulk_data() : std::string("pong"), net::after_ms(5000));
    });
    auto s = net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000));
    for (int round = 0; round < 2; ++round) {
        ASSERT_NO_FATAL_FAILURE(read_bulk(*s));
        const auto ms = elapsed_ms([&] {
            for (int i = 0; i < 20; ++i) {
                char got[4];
                s->write_all(std::string("p"), net::after_ms(5000));
                s->read_exact(got, sizeof got, net::after_ms(5000));
                ASSERT_EQ(std::string(got, 4), "pong");
            }
        });
        EXPECT_LT(ms, 1000);
    }
    s->close();
}

// Bulk data in short segments is batched as well; its tail must not be lost
// or delayed when the sender stops below a full batch.
TEST(TcpStream, ShortSegmentsKeepTheirTail) {
    TestServer srv([](net::Stream& s) {
        char c;
        while (s.read_some(&c, 1, net::after_ms(5000)) == 1)
            for (std::size_t off = 0; off < bulk_data().size(); off += 5000)
                s.write_all(bulk_data().data() + off, std::min<std::size_t>(5000, bulk_data().size() - off),
                            net::after_ms(5000));
    });
    auto s = net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000));
    const auto ms = elapsed_ms([&] {
        for (int i = 0; i < 5; ++i) read_bulk(*s);
    });
    EXPECT_LT(ms, 5000);
    s->close();
}

TEST(TcpStream, WaitAfterBulkEndsOnDeadlineInterruptAndCancellation) {
    TestServer srv([](net::Stream& s) {
        char c;
        while (s.read_some(&c, 1, net::after_ms(10000)) == 1)
            s.write_all(c == 'B' ? bulk_data() : std::string("pong"), net::after_ms(5000));
    });
    auto s = net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000));
    char buf[64];
    const auto timed_out = [&](int deadline_ms) {
        try {
            s->read_some(buf, sizeof buf, net::after_ms(deadline_ms));
        } catch (const net::NetError& e) {
            return e.kind() == net::NetError::Kind::Timeout;
        }
        return false;
    };
    ASSERT_NO_FATAL_FAILURE(read_bulk(*s));
    auto ms = elapsed_ms([&] { EXPECT_TRUE(timed_out(100)); });
    EXPECT_GE(ms, 95);
    EXPECT_LT(ms, 2000);

    ASSERT_NO_FATAL_FAILURE(read_bulk(*s));
    {
        std::jthread waker([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            s->interrupt();
        });
        ms = elapsed_ms([&] { EXPECT_TRUE(timed_out(8000)); });
    }
    EXPECT_LT(ms, 4000);

    ASSERT_NO_FATAL_FAILURE(read_bulk(*s));
    {
        std::stop_source stop;
        core::TaskScope scope(stop.get_token());
        std::jthread canceller([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            stop.request_stop();
        });
        ms = elapsed_ms([&] { EXPECT_TRUE(timed_out(8000)); });
    }
    EXPECT_LT(ms, 4000);

    // None of these ends the connection.
    s->write_all(std::string("p"), net::after_ms(5000));
    s->read_exact(buf, 4, net::after_ms(5000));
    EXPECT_EQ(std::string(buf, 4), "pong");
    s->close();
}

TEST(TlsStream, RecordsSplitAnywhere) {
    const std::string down = pattern(3 << 20, 2), up = pattern(300000, 3);
    for (const bool tls12 : {false, true}) {
        for (const bool record_mode : {false, true}) {
            SCOPED_TRACE(std::string(tls12 ? "1.2" : "1.3") + (record_mode ? " record" : " stream"));
            std::atomic<bool> up_ok{false};
            TestServer srv([&](net::Stream& raw) {
                TlsPeer peer(raw, 7);
                up_ok = peer.read(up.size()) == up;
                std::mt19937 rng(9);
                std::string wire;
                for (std::size_t off = 0; off < down.size();) {
                    const auto n = std::min<std::size_t>(down.size() - off, 1 + rng() % (rng() % 3 ? 16384 : 40));
                    wire += peer.seal(down.substr(off, n));
                    off += n;
                }
                peer.send(wire);
                peer.read(1);
            });
            net::TlsOptions opt;
            opt.verify = false;
            opt.tls12_max = tls12;
            opt.record_at_a_time = record_mode;
            auto s = net::tls_client(net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000)), opt,
                                     net::after_ms(5000));
            s->write_all(up, net::after_ms(5000));
            std::string got(down.size(), '\0');
            s->read_exact(got.data(), got.size(), net::after_ms(20000));
            EXPECT_TRUE(got == down);
            EXPECT_TRUE(up_ok);
            s->write_all(std::string("x"), net::after_ms(5000));
        }
    }
}

TEST(TlsStream, TimeoutInsideARecordLosesNothing) {
    const std::string first = pattern(16000, 4), second = pattern(100, 5);
    TestServer srv([&](net::Stream& raw) {
        TlsPeer peer(raw, 11);
        peer.read(1);
        std::string wire = peer.seal(first);
        wire += peer.seal(second);
        for (const std::size_t cut : {std::size_t{0}, std::size_t{3}, std::size_t{9000}}) {
            const std::size_t end = cut == 0 ? 3 : cut == 3 ? 9000 : wire.size();
            raw.write_all(wire.data() + cut, end - cut, net::after_ms(5000));
            peer.read(1);
        }
    });
    net::TlsOptions opt;
    opt.verify = false;
    auto s = net::tls_client(net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000)), opt, net::after_ms(5000));
    std::string got(first.size() + second.size(), '\0');
    for (int i = 0; i < 2; ++i) {
        s->write_all(std::string("x"), net::after_ms(5000));
        EXPECT_THROW(s->read_some(got.data(), got.size(), net::after_ms(100)), net::NetError);
    }
    s->write_all(std::string("x"), net::after_ms(5000));
    s->read_exact(got.data(), got.size(), net::after_ms(5000));
    EXPECT_TRUE(got == first + second);
    s->write_all(std::string("x"), net::after_ms(5000));
}

// The callback writes to the connection whose read is waiting.
TEST(TlsStream, CooperativeReadMayWriteToTheSameConnection) {
    TestServer srv([&](net::Stream& raw) {
        TlsPeer peer(raw, 13);
        for (int i = 0; i < 50; ++i) peer.send(peer.seal(peer.read(1000)));
    });
    net::TlsOptions opt;
    opt.verify = false;
    auto s = net::tls_client(net::tcp_connect("127.0.0.1", srv.port(), net::after_ms(5000)), opt, net::after_ms(5000));
    const std::string sent = pattern(50000, 6);
    std::string got(sent.size(), '\0');
    std::size_t off = 0;
    {
        net::ReadCooperation cooperate([&] {
            if (off == sent.size()) return;
            s->write_all(sent.data() + off, 1000, net::after_ms(5000));
            off += 1000;
        });
        s->read_exact(got.data(), got.size(), net::after_ms(10000));
    }
    EXPECT_TRUE(got == sent);
}

TEST(Url, ParseAndQuery) {
    auto u = net::Url::parse("https://user@example.com:8443/a%20b?x=1#frag");
    ASSERT_TRUE(u);
    EXPECT_EQ(u->scheme, "https");
    EXPECT_EQ(u->host, "example.com");
    EXPECT_EQ(u->port_or_default(), 8443);
    EXPECT_EQ(u->query, "x=1");
    auto v6 = net::Url::parse("http://[::1]/");
    ASSERT_TRUE(v6);
    EXPECT_EQ(v6->host, "::1");
    EXPECT_EQ(v6->port_or_default(), 80);
    EXPECT_EQ(net::join_host_port("::1", 80), "[::1]:80");
}

TEST(Http, ChunkedBodyAndRedirect) {
    TestServer srv([](net::Stream& s) {
        std::string head = testsupport::read_http_head(s);
        auto dl = net::after_ms(2000);
        if (head.rfind("GET /start", 0) == 0) {
            s.write_all(std::string("HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n"), dl);
        } else {
            EXPECT_NE(head.find("User-Agent: Go-http-client/1.1"), std::string::npos);
            s.write_all(std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=b; Path=/\r\n\r\n"
                                    "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
                        dl);
        }
    });
    net::HttpRequest req;
    req.url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/start";
    auto resp = net::http_request(net::system_dialer(), req, net::after_ms(5000));
    EXPECT_EQ(resp.status_code, 200);
    EXPECT_EQ(resp.body, "hello world");
    ASSERT_EQ(resp.redirects.size(), 1u);
    auto cookies = resp.cookies();
    ASSERT_EQ(cookies.size(), 1u);
    EXPECT_EQ(cookies[0].name, "a");
}

TEST(Shadowsocks, OrderedRecordsMatchStatelessAndRejectModifiedTags) {
    for (const char* method : {"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"}) {
        SCOPED_TRACE(method);
        const auto key = proxy::crypto::random_bytes(proxy::crypto::aead_key_size(method));
        auto ref = proxy::crypto::make_aead(method, key);
        auto enc = proxy::crypto::make_record_aead(method, key);
        auto dec = proxy::crypto::make_record_aead(method, key);
        std::string nonce(12, 0);
        for (int len : {2, 16383, 2, 65535, 7, 200}) {
            ++nonce[0];
            const auto input = proxy::crypto::random_bytes(len);
            std::string packet(input.size() + enc->overhead(), 0), out;
            enc->seal_to(packet.data(), nonce, input);
            ASSERT_EQ(packet, ref->seal(nonce, input));
            std::string direct(input.size(), 1);
            ASSERT_TRUE(dec->open_to(direct.data(), nonce, packet));
            ASSERT_EQ(direct, input);
            ASSERT_TRUE(dec->open(nonce, packet, out));
            ASSERT_EQ(out, input);
            if (len == 65535) {
                packet.back() ^= 1;
                EXPECT_FALSE(dec->open(nonce, packet, out));
                EXPECT_TRUE(out.empty());
                EXPECT_FALSE(dec->open_to(direct.data(), nonce, packet));
                EXPECT_EQ(direct, std::string(input.size(), 0));
            }
        }
    }
}

TEST(Shadowsocks, KeyDerivation) {
    EXPECT_EQ(hex(proxy::crypto::evp_bytes_to_key("password", 16)), "5f4dcc3b5aa765d61d8327deb882cf99");
    auto a = proxy::crypto::hkdf("SHA1", "k", "salt", "ss-subkey", 32);
    EXPECT_EQ(a.size(), 32u);
    EXPECT_EQ(a, proxy::crypto::hkdf("SHA1", "k", "salt", "ss-subkey", 32));
}

// A Shadowsocks server built from the same primitives: reads the target
// address, then echoes everything back.
TEST(Shadowsocks, TcpThroughOutbound) {
    const std::string method = "chacha20-ietf-poly1305";
    const std::string key = proxy::crypto::evp_bytes_to_key("secret", 32);
    std::string seen_host;
    std::uint16_t seen_port = 0;
    TestServer srv([&](net::Stream& raw) {
        struct Borrow final : net::Stream {
            net::Stream& r;
            explicit Borrow(net::Stream& s) : r(s) {}
            std::size_t read_some(void* b, std::size_t n, net::Deadline d) override { return r.read_some(b, n, d); }
            void write_all(const void* b, std::size_t n, net::Deadline d) override { r.write_all(b, n, d); }
            void close() override {}
        };
        auto s = proxy::ss_aead_stream(std::make_unique<Borrow>(raw), method, key);
        auto dl = net::after_ms(5000);
        std::string buf(4096, '\0');
        std::string got;
        std::size_t off = 0;
        while (!proxy::parse_socks_addr(got, off = 0, seen_host, seen_port)) {
            std::size_t n = s->read_some(buf.data(), buf.size(), dl);
            if (n == 0) return;
            got.append(buf, 0, n);
        }
        std::string rest = got.substr(off);
        if (!rest.empty()) s->write_all(rest, dl);
        for (;;) {
            std::size_t n = s->read_some(buf.data(), buf.size(), dl);
            if (n == 0) return;
            s->write_all(buf.data(), n, dl);
        }
    });
    YAML::Node node = YAML::Load("{name: n1, type: ss, server: 127.0.0.1, port: " + std::to_string(srv.port()) +
                                 ", cipher: chacha20-ietf-poly1305, password: secret}");
    std::string err;
    auto ob = proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    EXPECT_EQ(ob->type_name(), "Shadowsocks");
    auto s = ob->dial("example.com", 443, net::after_ms(5000));
    std::string big(40000, 'x');  // spans several AEAD chunks
    s->write_all(big, net::after_ms(5000));
    std::string back(big.size(), '\0');
    s->read_exact(back.data(), back.size(), net::after_ms(5000));
    EXPECT_EQ(back, big);
    EXPECT_EQ(seen_host, "example.com");
    EXPECT_EQ(seen_port, 443);
    s->close();
}

TEST(Socks5, ConnectWithAuth) {
    TestServer srv([](net::Stream& s) {
        auto dl = net::after_ms(5000);
        unsigned char h[4];
        s.read_exact(h, 4, dl);  // 05 02 00 02
        s.write_all(std::string("\x05\x02", 2), dl);
        unsigned char v, ul;
        s.read_exact(&v, 1, dl);
        s.read_exact(&ul, 1, dl);
        std::string user(ul, '\0');
        s.read_exact(user.data(), ul, dl);
        unsigned char pl;
        s.read_exact(&pl, 1, dl);
        std::string pass(pl, '\0');
        s.read_exact(pass.data(), pl, dl);
        bool ok = user == "u" && pass == "p";
        s.write_all(std::string(ok ? "\x01\x00" : "\x01\x01", 2), dl);
        if (!ok) return;
        unsigned char req[4];
        s.read_exact(req, 4, dl);
        unsigned char l;
        s.read_exact(&l, 1, dl);
        std::string host(l + 2u, '\0');
        s.read_exact(host.data(), host.size(), dl);
        s.write_all(std::string("\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50", 10), dl);
        s.write_all(std::string("hi:") + host.substr(0, l), dl);
    });
    YAML::Node node =
        YAML::Load("{name: s, type: socks5, server: 127.0.0.1, port: " + std::to_string(srv.port()) + ", username: u, password: p}");
    std::string err;
    auto ob = proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto s = ob->dial("target.test", 80, net::after_ms(5000));
    std::string got(14, '\0');
    s->read_exact(got.data(), got.size(), net::after_ms(5000));
    EXPECT_EQ(got, "hi:target.test");
}

TEST(HttpProxy, ConnectTunnel) {
    TestServer srv([](net::Stream& s) {
        std::string head = testsupport::read_http_head(s);
        EXPECT_EQ(head.rfind("CONNECT a.test:443 HTTP/1.1\r\n", 0), 0u);
        EXPECT_NE(head.find("Proxy-Authorization: Basic dTpw"), std::string::npos);
        s.write_all(std::string("HTTP/1.1 200 Connection established\r\n\r\ntunnel"), net::after_ms(2000));
    });
    YAML::Node node =
        YAML::Load("{name: h, type: http, server: 127.0.0.1, port: " + std::to_string(srv.port()) + ", username: u, password: p}");
    std::string err;
    auto ob = proxy::make_outbound(node, err);
    ASSERT_TRUE(ob) << err;
    auto s = ob->dial("a.test", 443, net::after_ms(5000));
    std::string got(6, '\0');
    s->read_exact(got.data(), 6, net::after_ms(5000));
    EXPECT_EQ(got, "tunnel");
}

TEST(ClashVendor, ProxyInfoAndUnsupported) {
    auto v = vendors::build("Clash", "ignored", "{name: node-a, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: x}");
    ASSERT_TRUE(v->operational());
    auto pi = v->proxy_info();
    EXPECT_EQ(pi.Name, "node-a");
    EXPECT_EQ(pi.Address, "1.2.3.4:8388");
    EXPECT_EQ(pi.Type, "Shadowsocks");

    // An unknown proxy type is not operational.
    auto vm = vendors::build("Clash", "x", "{name: v, type: bogus, server: 1.2.3.4, port: 1}");
    EXPECT_FALSE(vm->operational());
    EXPECT_EQ(vm->proxy_info().Name, "");

    auto local = vendors::build("Local", "local-node", "");
    EXPECT_EQ(local->proxy_info().Address, "127.0.0.1");
    EXPECT_FALSE(vendors::build("Nope", "n", "")->operational());
}

TEST(ClashVendor, MihomoDnsRewritesProxyServer) {
    const std::string yaml =
        "dns:\n"
        "  enable: true\n"
        "  ipv6: true\n"
        "hosts:\n"
        "  relay.corp.test:\n"
        "    - '2001:db8::1'\n"
        "    - 10.20.30.40\n";
    const std::string token = "mihomo://" + core::base64_std(yaml);
    auto v = vendors::build("Clash", "node",
                            "{name: node, type: ss, server: relay.corp.test, port: 8388, "
                            "cipher: aes-128-gcm, password: x}");
    ASSERT_TRUE(v->operational());
    EXPECT_EQ(v->proxy_info().Address, "relay.corp.test:8388");

    v->set_dns_servers({token});
    ASSERT_TRUE(v->operational());
    EXPECT_EQ(v->proxy_info().Address, "10.20.30.40:8388");

    // A later empty DNS list must rebuild from the original domain, not from
    // the previously rewritten node.
    v->set_dns_servers({});
    ASSERT_TRUE(v->operational());
    EXPECT_EQ(v->proxy_info().Address, "relay.corp.test:8388");
}

TEST(ClashVendor, MihomoDnsLeavesUnresolvedOrNonTokenServerAlone) {
    auto plain = vendors::build("Clash", "node",
                                 "{name: node, type: ss, server: relay.corp.test, port: 8388, "
                                 "cipher: aes-128-gcm, password: x}");
    ASSERT_TRUE(plain->operational());
    plain->set_dns_servers({"8.8.8.8"});
    EXPECT_EQ(plain->proxy_info().Address, "relay.corp.test:8388");
    plain->set_dns_servers({"mihomo://not-base64!!"});
    ASSERT_TRUE(plain->operational());
    EXPECT_EQ(plain->proxy_info().Address, "relay.corp.test:8388");

    auto literal = vendors::build("Clash", "node",
                                  "{name: node, type: ss, server: 192.0.2.10, port: 8388, "
                                  "cipher: aes-128-gcm, password: x}");
    ASSERT_TRUE(literal->operational());
    literal->set_dns_servers({"mihomo://not-base64!!"});
    EXPECT_EQ(literal->proxy_info().Address, "192.0.2.10:8388");
}

TEST(Dns, BuildAndParse) {
    std::string q = net::dns_build_query("example.com", 1, 0x1234);
    ASSERT_GE(q.size(), 12u + 13u + 4u);
    // Turn the query into a response with one compressed A answer.
    std::string r = q;
    r[2] = static_cast<char>(0x81);
    r[3] = static_cast<char>(0x80);
    r[7] = 1;
    r += std::string("\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22", 16);
    std::vector<std::string> out;
    bool tc = true;
    ASSERT_TRUE(net::dns_parse_answers(r, 1, out, &tc));
    EXPECT_FALSE(tc);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0], "93.184.216.34");
    EXPECT_TRUE(net::is_mihomo_dns_token("mihomo://ZG5zOgo="));
    EXPECT_FALSE(net::is_mihomo_dns_token("8.8.8.8"));
}

TEST(Dns, MihomoHostsSection) {
    // hosts: { "+.corp.test": 10.0.0.7 }
    std::string yaml = "hosts:\n  '+.corp.test': 10.0.0.7\n";
    std::string token = "mihomo://" + core::base64_std(yaml);
    bool ok = false;
    auto ips = net::dns_lookup_mihomo("a.corp.test", token, ok);
    EXPECT_TRUE(ok);
    ASSERT_EQ(ips.size(), 1u);
    EXPECT_EQ(ips[0], "10.0.0.7");
}
