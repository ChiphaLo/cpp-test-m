#pragma once

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <thread>

namespace testsupport {

struct LoopbackUdp {
    int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    std::uint16_t port;
    LoopbackUdp() {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof addr;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            if (fd >= 0) ::close(fd);
            throw std::runtime_error("cannot bind loopback UDP test socket");
        }
        port = ntohs(addr.sin_port);
    }
    ~LoopbackUdp() { ::close(fd); }
    LoopbackUdp(const LoopbackUdp&) = delete;
    LoopbackUdp& operator=(const LoopbackUdp&) = delete;
};

// Answers every STUN binding request with the sender's address and an
// OTHER-ADDRESS pointing at itself. The expected NAT result is FullCone.
class StunServer {
public:
    StunServer() : worker_([this](std::stop_token stop) { serve(stop); }) {}
    std::uint16_t port() const { return socket_.port; }

private:
    void serve(std::stop_token stop) {
        pollfd p{socket_.fd, POLLIN, 0};
        while (!stop.stop_requested()) {
            if (::poll(&p, 1, 20) <= 0 || !(p.revents & POLLIN)) continue;
            char buf[512];
            sockaddr_in from{};
            socklen_t fl = sizeof from;
            auto n = ::recvfrom(socket_.fd, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n < 20) continue;
            std::string resp;
            auto put16 = [&](std::uint16_t v) {
                resp.push_back(static_cast<char>(v >> 8));
                resp.push_back(static_cast<char>(v));
            };
            put16(0x0101);
            put16(24);
            resp.append(buf + 4, 16);  // cookie + txid
            // XOR-MAPPED-ADDRESS
            put16(0x0020);
            put16(8);
            put16(0x0001);
            put16(static_cast<std::uint16_t>(ntohs(from.sin_port) ^ 0x2112));
            std::uint32_t ip = ntohl(from.sin_addr.s_addr) ^ 0x2112A442;
            put16(static_cast<std::uint16_t>(ip >> 16));
            put16(static_cast<std::uint16_t>(ip));
            // OTHER-ADDRESS
            put16(0x802C);
            put16(8);
            put16(0x0001);
            put16(socket_.port);
            put16(0x7F00);
            put16(0x0001);
            ::sendto(socket_.fd, resp.data(), resp.size(), 0, reinterpret_cast<sockaddr*>(&from), fl);
        }
    }

    LoopbackUdp socket_;
    std::jthread worker_;
};

}  // namespace testsupport
