#pragma once
#include <fstream>
#include <sstream>
#include <string>

inline std::string read_test_file(const std::string& name) {
    std::ifstream in(std::string(MIAOSPEED_TEST_DATA_DIR) + "/" + name, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// ---------------------------------------------------------------------------
// Minimal blocking TCP server for tests: each accepted connection is handed
// to `handler` on its own thread as an ms::net::Stream.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

#include "net/stream.hpp"

namespace testsupport {

inline int ms_until(ms::net::Deadline dl) {
    auto d = std::chrono::duration_cast<std::chrono::milliseconds>(dl - ms::net::Clock::now()).count();
    return d < 0 ? 0 : static_cast<int>(std::min<long long>(d, 60000));
}

class FdStream final : public ms::net::Stream {
public:
    explicit FdStream(int fd) : fd_(fd) {}
    ~FdStream() override { close(); }
    std::size_t read_some(void* buf, std::size_t n, ms::net::Deadline dl) override {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, ms_until(dl)) <= 0) throw ms::net::NetError(ms::net::NetError::Kind::Timeout, "timeout");
        ssize_t r = ::recv(fd_, buf, n, 0);
        if (r < 0) throw ms::net::NetError(ms::net::NetError::Kind::Closed, "recv");
        return static_cast<std::size_t>(r);
    }
    void write_all(const void* buf, std::size_t n, ms::net::Deadline) override {
        const char* p = static_cast<const char*>(buf);
        while (n) {
            ssize_t r = ::send(fd_, p, n, MSG_NOSIGNAL);
            if (r <= 0) throw ms::net::NetError(ms::net::NetError::Kind::Closed, "send");
            p += r;
            n -= static_cast<std::size_t>(r);
        }
    }
    void close() override {
        if (fd_ >= 0) {
            ::shutdown(fd_, SHUT_RDWR);
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_;
};

class TestServer {
public:
    using Handler = std::function<void(ms::net::Stream&)>;
    explicit TestServer(Handler h) : handler_(std::move(h)) {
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
                workers_.emplace_back([this, c] {
                    FdStream s(c);
                    try {
                        handler_(s);
                    } catch (...) {
                    }
                });
            }
        });
    }
    ~TestServer() {
        stop_ = true;
        thread_.join();
        for (auto& w : workers_) w.join();
        ::close(fd_);
    }
    std::uint16_t port() const { return port_; }

private:
    Handler handler_;
    int fd_ = -1;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread thread_;
    std::vector<std::thread> workers_;
};

// Reads an HTTP/1.1 request head (up to the blank line).
inline std::string read_http_head(ms::net::Stream& s) {
    std::string h;
    char c;
    auto dl = ms::net::after_ms(5000);
    // Accept bare-LF heads too: Go's netcat ping sends "\n" line endings.
    while (h.size() < 65536 && h.find("\r\n\r\n") == std::string::npos && h.find("\n\n") == std::string::npos) {
        if (s.read_some(&c, 1, dl) == 0) break;
        h.push_back(c);
    }
    return h;
}

}  // namespace testsupport
