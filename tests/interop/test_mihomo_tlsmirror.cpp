// VMess with tlsmirror-opts against mihomo's VMess listener with
// tlsmirror-config. The carrier TLS server ("dest") is a small HTTPS server
// in this process: TLS 1.3, or TLS 1.2 for the explicit-nonce suites, and it
// answers the embedded traffic generator's HTTP/1.1 requests.
#include <gtest/gtest.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <yaml-cpp/yaml.h>

#include <atomic>
#include <mutex>

#include "mihomo_harness.hpp"

namespace {

const std::string kUuid = "2b0c2e3a-8c4e-4c1d-9d3e-444444444444";
const std::string kKey = "2YxD4nlSivnQTuNbLeUtXJrbU1DM5I18OOLQXCI+k+A=";

class HttpsCarrier {
public:
    HttpsCarrier() {
        ctx_ = SSL_CTX_new(TLS_server_method());
        BIO* cb = BIO_new_mem_buf(interop::kCert, -1);
        X509* cert = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
        BIO_free(cb);
        BIO* kb = BIO_new_mem_buf(interop::kKey, -1);
        EVP_PKEY* key = PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr);
        BIO_free(kb);
        SSL_CTX_use_certificate(ctx_, cert);
        SSL_CTX_use_PrivateKey(ctx_, key);
        X509_free(cert);
        EVP_PKEY_free(key);
        SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a);
        socklen_t l = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l);
        port_ = ntohs(a.sin_port);
        ::listen(fd_, 16);
        thread_ = std::thread([this] {
            while (!stop_) {
                pollfd p{fd_, POLLIN, 0};
                if (::poll(&p, 1, 50) <= 0) continue;
                int c = ::accept(fd_, nullptr, nullptr);
                if (c < 0) continue;
                std::lock_guard<std::mutex> g(mu_);
                workers_.emplace_back([this, c] { serve(c); });
            }
        });
    }
    ~HttpsCarrier() {
        stop_ = true;
        thread_.join();
        std::lock_guard<std::mutex> g(mu_);
        for (auto& w : workers_) w.join();
        ::close(fd_);
        SSL_CTX_free(ctx_);
    }
    std::uint16_t port() const { return port_; }
    int handshakes() const { return handshakes_; }
    int requests() const { return requests_; }

private:
    void serve(int c) {
        timeval tv{0, 200000};
        ::setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        SSL* ssl = SSL_new(ctx_);
        SSL_set_fd(ssl, c);
        int r = -1;
        for (int i = 0; i < 50 && !stop_; ++i) {
            r = SSL_accept(ssl);
            if (r == 1) break;
            const int e = SSL_get_error(ssl, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) break;
        }
        if (r == 1) {
            ++handshakes_;
            std::string buf;
            char tmp[4096];
            while (!stop_) {
                const int n = SSL_read(ssl, tmp, sizeof tmp);
                if (n <= 0) {
                    const int e = SSL_get_error(ssl, n);
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                        ERR_clear_error();
                        continue;
                    }
                    break;
                }
                buf.append(tmp, static_cast<std::size_t>(n));
                for (std::size_t p; (p = buf.find("\r\n\r\n")) != std::string::npos;) {
                    buf.erase(0, p + 4);
                    ++requests_;
                    const std::string body(512, 'x');
                    const std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                                             std::to_string(body.size()) + "\r\n\r\n" + body;
                    SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
                }
            }
        }
        SSL_free(ssl);
        ::close(c);
    }

    SSL_CTX* ctx_ = nullptr;
    int fd_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> handshakes_{0}, requests_{0};
    std::thread thread_;
    std::mutex mu_;
    std::vector<std::thread> workers_;
};

// tests/interop/tlsserver (scripts/build_tlsserver.sh): Go's crypto/tls,
// whose TLS 1.2 AES-GCM explicit nonces count from zero as mihomo's mirror
// requires of the carrier server.
class GoTlsServer {
public:
    GoTlsServer(const char* bin, bool tls12) {
        port_ = interop::free_port();
        const std::string addr = "127.0.0.1:" + std::to_string(port_);
        char* argv[] = {const_cast<char*>(bin), const_cast<char*>("-listen"), const_cast<char*>(addr.c_str()),
                        const_cast<char*>(tls12 ? "-tls12" : nullptr), nullptr};
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
        if (posix_spawn(&pid_, bin, &fa, nullptr, argv, environ) != 0) pid_ = 0;
        posix_spawn_file_actions_destroy(&fa);
        for (int i = 0; i < 100 && pid_; ++i) {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a.sin_port = htons(port_);
            const bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0;
            ::close(fd);
            if (ok) {
                ready_ = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~GoTlsServer() {
        if (pid_) {
            ::kill(pid_, SIGTERM);
            ::waitpid(pid_, nullptr, 0);
        }
    }
    bool ready() const { return ready_; }
    std::uint16_t port() const { return port_; }

private:
    pid_t pid_ = 0;
    std::uint16_t port_ = 0;
    bool ready_ = false;
};

const char* go_tls_binary() {
    const char* b = std::getenv("MIAOSPEED_TEST_TLSSERVER");
    return (b && *b) ? b : nullptr;
}

struct Mode {
    std::string server;  // extra keys inside tlsmirror-config
    std::string client;  // extra keys inside tlsmirror-opts
    bool tls12 = false;
    std::size_t bytes = 1000000;
    bool generator = false;
    bool go = false;   // the Go server (TLS 1.3 with h2) instead of OpenSSL's
    std::string node;  // extra keys on the VMess node
};

const std::string kSuites = "[156, 157, 49195, 49196, 49199, 49200, 52392, 52393]";

void run(const Mode& m) {
    if (!interop::mihomo_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_MIHOMO not set";
    if ((m.tls12 || m.go) && !go_tls_binary()) GTEST_SKIP() << "MIAOSPEED_TEST_TLSSERVER not set";
    HttpsCarrier carrier;
    std::unique_ptr<GoTlsServer> go;
    std::uint16_t dest = carrier.port();
    if (m.tls12 || m.go) {
        go = std::make_unique<GoTlsServer>(go_tls_binary(), m.tls12);
        ASSERT_TRUE(go->ready()) << "tlsserver did not start";
        dest = go->port();
    }
    const std::string port = std::to_string(interop::free_port());
    interop::MihomoServer srv({"{name: in, type: vmess, listen: 127.0.0.1, port: " + port +
                               ", users: [{username: u, uuid: " + kUuid +
                               ", alterId: 0}], tlsmirror-config: {primary-key: '" + kKey + "', dest: '127.0.0.1:" +
                               std::to_string(dest) + "'" + m.server + "}}"});
    ASSERT_TRUE(srv.ready()) << srv.log_text();
    std::string err;
    auto ob = ms::proxy::make_outbound(
        YAML::Load("{name: n, type: vmess, server: 127.0.0.1, port: " + port + ", uuid: " + kUuid +
                   ", alterId: 0, cipher: auto, udp: true, tls: true, servername: example.com, skip-cert-verify: true" +
                   m.node + ", tlsmirror-opts: {primary-key: '" +
                   kKey + "'" + m.client + "}}"),
        err);
    ASSERT_TRUE(ob) << err;
    auto e = interop::echo_server();
    try {
        interop::check_tcp_echo(*ob, e->port(), m.bytes);
        interop::UdpEcho u;
        interop::check_udp_echo(*ob, u.port());
    } catch (const std::exception& ex) {
        ADD_FAILURE() << ex.what() << "\n" << srv.log_text();
    }
    if (!go) EXPECT_GE(carrier.handshakes(), 1);
    if (m.generator && !go) EXPECT_GE(carrier.requests(), 1);
}

const std::string kSteps =
    ", embedded-traffic-generator: {steps: [{host: example.com, path: /, method: GET, connection-ready: true, "
    "connection-recall-exit: true, wait-time: {base-nanoseconds: 10000000}, next-step: [{weight: 1, goto-location: "
    "0}]}]}";

}  // namespace

TEST(MihomoTlsMirror, Default) { run({}); }

TEST(MihomoTlsMirror, Padding) {
    run({", transport-layer-padding: {enabled: true}", ", transport-layer-padding: {enabled: true}"});
}

TEST(MihomoTlsMirror, Watermark) {
    run({", sequence-watermarking-enabled: true", ", sequence-watermarking-enabled: true"});
}

TEST(MihomoTlsMirror, Tls12ExplicitNonce) {
    run({", explicit-nonce-ciphersuites: " + kSuites, ", explicit-nonce-ciphersuites: " + kSuites, true});
}

TEST(MihomoTlsMirror, Tls12PaddingWatermark) {
    const std::string extra = ", explicit-nonce-ciphersuites: " + kSuites +
                              ", transport-layer-padding: {enabled: true}, sequence-watermarking-enabled: true";
    run({extra, extra, true});
}

TEST(MihomoTlsMirror, DeferredWrite) {
    const std::string d = ", defer-instance-derived-write-time: {base-nanoseconds: 20000000, "
                          "uniform-random-multiplier-nanoseconds: 10000000}";
    run({d, d, false, 300000});
}

TEST(MihomoTlsMirror, ConnectionEnrolment) {
    run({", connection-enrolment: {primary-ingress-outbound: tlsmirror-enrollment}",
         ", connection-enrolment: {primary-ingress-outbound: tlsmirror-enrollment}"});
}

TEST(MihomoTlsMirror, TrafficGenerator) {
    Mode m;
    m.client = kSteps;
    m.generator = true;
    run(m);
}

// The explicit-nonce list with a TLS 1.3 server: the carrier is the
// native client, which then speaks TLS 1.3.
TEST(MihomoTlsMirror, ExplicitNonceListOverTls13) {
    Mode m;
    m.server = m.client = ", explicit-nonce-ciphersuites: " + kSuites;
    m.go = true;
    run(m);
}

TEST(MihomoTlsMirror, H2TrafficGenerator) {
    Mode m;
    m.node = ", alpn: [h2]";
    m.client = kSteps;
    m.go = true;
    m.generator = true;
    run(m);
}

TEST(MihomoTlsMirror, Errors) {
    std::string err;
    auto e = interop::echo_server();
    auto make = [&](const std::string& extra) {
        return ms::proxy::make_outbound(
            YAML::Load("{name: n, type: vmess, server: 127.0.0.1, port: " + std::to_string(e->port()) + ", uuid: " +
                       kUuid + ", cipher: auto" + extra +
                       "}"),
            err);
    };
    EXPECT_FALSE(make(", tlsmirror-opts: {primary-key: '" + kKey + "'}"));
    EXPECT_EQ(err, "TLSMirror requires TLS");
    EXPECT_FALSE(make(", tls: true, jls-opts: {username: a, password: b}, tlsmirror-opts: {primary-key: '" + kKey + "'}"));
    EXPECT_EQ(err, "security modes are mutually exclusive: JLS, TLSMirror");
    auto ob = make(", tls: true, tlsmirror-opts: {primary-key: 'not-a-key'}");
    ASSERT_TRUE(ob) << err;
    try {
        ob->dial("example.com", 80, ms::net::after_ms(2000));
        ADD_FAILURE() << "dial with a bad key succeeded";
    } catch (const std::exception& ex) {
        EXPECT_NE(std::string(ex.what()).find("tlsmirror primary key must be standard base64"), std::string::npos)
            << ex.what();
    }
}
