#include "core/task_stop.hpp"
#include "net/stream.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <boost/asio.hpp>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>

namespace ms::net {

namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using udp = asio::ip::udp;
using boost::system::error_code;

namespace {
thread_local const std::function<void()>* read_cooperation = nullptr;
}

ReadCooperation::ReadCooperation(std::function<void()> callback)
    : callback_(std::move(callback)), previous_(read_cooperation) {
    read_cooperation = callback_ ? &callback_ : nullptr;
}
ReadCooperation::~ReadCooperation() { read_cooperation = previous_; }
bool ReadCooperation::active() { return read_cooperation != nullptr; }

void Stream::read_exact(void* buf, std::size_t n, Deadline dl) {
    auto* p = static_cast<char*>(buf);
    while (n > 0) {
        std::size_t got = read_some(p, n, dl);
        if (got == 0) throw NetError(NetError::Kind::Closed, "unexpected EOF");
        p += got;
        n -= got;
    }
}

std::string Stream::read_all(Deadline dl, std::size_t limit, bool timeout_ok) {
    std::string out;
    char buf[16384];
    while (out.size() < limit) {
        std::size_t got = 0;
        try {
            got = read_some(buf, std::min(sizeof buf, limit - out.size()), dl);
        } catch (const NetError& e) {
            if (timeout_ok && e.timeout()) return out;
            if (e.kind() == NetError::Kind::Closed && !out.empty()) return out;
            throw;
        }
        if (got == 0) break;
        out.append(buf, got);
    }
    return out;
}

DialOptions& default_dial_options() {
    static DialOptions opts;
    return opts;
}

namespace {

// Runs the io_context until the pending operation completes or the deadline
// passes. On timeout the socket's operations are cancelled.
template <class Cancel>
bool run_until(asio::io_context& ioc, Deadline dl, Cancel&& cancel) {
    ioc.restart();
    if (core::task_token.stop_possible()) {
        // Cancel on the socket owner thread, then drain outstanding handlers.
        while (!core::cancelled() && Clock::now() < dl) {
            ioc.run_until(std::min(dl, Clock::now() + std::chrono::milliseconds(25)));
            if (ioc.stopped()) return true;
        }
    } else {
        ioc.run_until(dl);
        if (ioc.stopped()) return true;
    }
    cancel();
    ioc.restart();
    ioc.run();
    return false;
}

NetError::Kind kind_of(const error_code& ec) {
    if (ec == asio::error::eof || ec == asio::error::connection_reset || ec == asio::error::broken_pipe)
        return NetError::Kind::Closed;
    if (ec == asio::error::connection_refused) return NetError::Kind::Refused;
    if (ec == asio::error::timed_out || ec == asio::error::operation_aborted) return NetError::Kind::Timeout;
    return NetError::Kind::Other;
}

std::optional<asio::ip::address> interface_address(const std::string& name, bool v6) {
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return std::nullopt;
    std::optional<asio::ip::address> found;
    for (auto* it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || name != it->ifa_name) continue;
        if (!v6 && it->ifa_addr->sa_family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            asio::ip::address_v4::bytes_type b;
            std::memcpy(b.data(), &sin->sin_addr, 4);
            found = asio::ip::address_v4(b);
            break;
        }
        if (v6 && it->ifa_addr->sa_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(it->ifa_addr);
            asio::ip::address_v6::bytes_type b;
            std::memcpy(b.data(), &sin6->sin6_addr, 16);
            auto a = asio::ip::address_v6(b, sin6->sin6_scope_id);
            if (a.is_link_local()) continue;
            found = a;
            break;
        }
    }
    freeifaddrs(list);
    return found;
}

class TcpStream final : public Stream {
public:
    TcpStream() : wake_fd_(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {
        if (wake_fd_ < 0) throw NetError(NetError::Kind::Other, "tcp: cannot create a wake descriptor");
    }

    void connect(const std::string& host, std::uint16_t port, Deadline dl, const DialOptions& opt) {
        // Asio resolves and connects; the connected socket is then driven
        // directly, without a reactor behind every read and write.
        asio::io_context ioc_{1};
        tcp::socket sock_(ioc_);
        error_code ec;
        std::vector<tcp::endpoint> eps;
        auto literal = asio::ip::make_address(host, ec);
        if (!ec) {
            eps.emplace_back(literal, port);
        } else {
            tcp::resolver res(ioc_);
            tcp::resolver::results_type results;
            error_code rec = asio::error::would_block;
            res.async_resolve(host, std::to_string(port), [&](const error_code& e, tcp::resolver::results_type r) {
                rec = e;
                results = std::move(r);
            });
            if (!run_until(ioc_, dl, [&] { res.cancel(); }))
                throw NetError(NetError::Kind::Timeout, "dial " + host + ": i/o timeout");
            if (rec) throw NetError(NetError::Kind::Resolve, "lookup " + host + ": " + rec.message());
            for (const auto& r : results) eps.push_back(r.endpoint());
        }
        // Network filter + IPv4 first ordering similar to Go's dialer.
        std::vector<tcp::endpoint> v4, v6;
        for (auto& e : eps) (e.address().is_v6() ? v6 : v4).push_back(e);
        eps.clear();
        if (opt.network != Network::Tcp6) eps.insert(eps.end(), v4.begin(), v4.end());
        if (opt.network != Network::Tcp4) eps.insert(eps.end(), v6.begin(), v6.end());
        if (eps.empty()) throw NetError(NetError::Kind::Resolve, "no suitable address found for " + host);

        error_code last = asio::error::host_not_found;
        for (const auto& ep : eps) {
            if (Clock::now() >= dl) break;
            sock_.close(ec);
            sock_.open(ep.protocol(), ec);
            if (ec) { last = ec; continue; }
            if (!opt.interface_name.empty()) {
                if (auto local = interface_address(opt.interface_name, ep.address().is_v6()))
                    sock_.bind(tcp::endpoint(*local, 0), ec);
            }
            error_code cec = asio::error::would_block;
            sock_.async_connect(ep, [&](const error_code& e) { cec = e; });
            if (!run_until(ioc_, dl, [&] { sock_.cancel(ec); })) {
                throw NetError(NetError::Kind::Timeout, "dial tcp " + ep.address().to_string() + ": i/o timeout");
            }
            if (!cec) {
                sock_.set_option(tcp::no_delay(true), ec);
                remote_ = ep.address().to_string() + ":" + std::to_string(ep.port());
                const int fd = sock_.release(ec);
                if (ec) throw NetError(kind_of(ec), "dial tcp " + ep.address().to_string() + ": " + ec.message());
                fd_ = fd;
                return;
            }
            last = cec;
        }
        throw NetError(kind_of(last), "dial tcp " + host + ": " + last.message());
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "read: interrupted");
        if (const auto* cooperate = read_cooperation) {
            // No read is outstanding during the callback, so the same owner
            // may write, including through TLS and framed layers.
            coalesce(false);
            for (;;) {
                {
                    ReadCooperation disable({});
                    (*cooperate)();
                }
                if (core::cancelled()) throw NetError(NetError::Kind::Timeout, "task cancelled");
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(dl - Clock::now()).count();
                if (ms <= 0) throw NetError(NetError::Kind::Timeout, "read: i/o timeout");
                pollfd p{fd_, POLLIN, 0};
                const int ready = ::poll(&p, 1, static_cast<int>(std::min<std::int64_t>(ms, 10)));
                if (ready > 0) break;
                if (ready < 0 && errno != EINTR) throw NetError(NetError::Kind::Other, "read: poll failed");
            }
        }
        if (n == 0) return 0;
        bool stalled = false;  // the last wait ended before a full batch
        for (;;) {
            const auto got = ::recv(fd_, buf, n, MSG_DONTWAIT);
            if (got >= 0) {
                const auto size = static_cast<std::size_t>(got);
                if (!bulk_) measure(size);
                else if (stalled && size < std::min(n, kBulkRead)) leave_bulk();
                return size;
            }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) fail_errno("read: ");
            if (stalled) leave_bulk();
            coalesce(bulk_);
            stalled = !wait(POLLIN, dl, bulk_);
            if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "read: interrupted");
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const auto* p = static_cast<const char*>(buf);
        while (n > 0) {
            const auto sent = ::send(fd_, p, n, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent >= 0) {
                p += sent;
                n -= static_cast<std::size_t>(sent);
                if (n == 0) break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                fail_errno("write: ");
            }
            wait(POLLOUT, dl, false);
        }
    }

    void close() override {
        const int fd = fd_.exchange(-1);
        if (fd < 0) return;
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }

    std::string remote_address() const override { return remote_; }
    bool cooperative_reads() const override { return true; }

    void interrupt() override {
        interrupted_ = true;
        const std::uint64_t one = 1;
        [[maybe_unused]] const auto ig = ::write(wake_fd_, &one, sizeof one);
    }

    ~TcpStream() override {
        close();
        ::close(wake_fd_);
    }

private:
    // Bulk input is woken per batch rather than per segment, which spares a
    // wakeup and an ACK for each one. The delay is bounded by kBulkWait. A
    // connection enters this mode once kBulkStart arrives at a rate of at least
    // kBulkRead per kBulkWait, and leaves it when a whole wait brings less.
    // The size of single reads says nothing: some peers write short segments.
    static constexpr std::size_t kBulkRead = 16 * 1024;
    static constexpr std::size_t kBulkStart = 1024 * 1024;
    static constexpr int kBulkBatch = 512 * 1024;
    static constexpr std::chrono::milliseconds kBulkWait{1};

    [[noreturn]] static void fail_errno(const char* what) {
        const error_code e(errno, asio::error::get_system_category());
        throw NetError(kind_of(e), what + e.message());
    }

    void measure(std::size_t got) {
        window_ += got;
        if (window_ < kBulkStart) return;
        const auto now = Clock::now();
        bulk_ = now - window_start_ <= kBulkWait * (kBulkStart / kBulkRead);
        window_ = 0;
        window_start_ = now;
    }

    void leave_bulk() {
        bulk_ = false;
        window_ = 0;
        window_start_ = Clock::now();
    }

    void coalesce(bool on) {
        if (on == coalescing_) return;
        const int bytes = on ? kBulkBatch : 1;
        if (::setsockopt(fd_, SOL_SOCKET, SO_RCVLOWAT, &bytes, sizeof bytes) == 0) coalescing_ = on;
        else leave_bulk();
    }

    // Returns when the socket or interrupt() is ready, or false after
    // kBulkWait in brief mode. Throws at the deadline or on cancellation.
    bool wait(short events, Deadline dl, bool brief) {
        const bool reading = events == POLLIN;
        for (;;) {
            const auto now = Clock::now();
            if (core::cancelled() || now >= dl)
                throw NetError(NetError::Kind::Timeout, reading ? "read: i/o timeout" : "write: i/o timeout");
            auto until = core::task_token.stop_possible() ? std::min(dl, now + std::chrono::milliseconds(25)) : dl;
            if (brief) until = std::min<Deadline>(until, now + kBulkWait);
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(until - now).count();
            const timespec ts{static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
            pollfd fds[2] = {{fd_, events, 0}, {wake_fd_, POLLIN, 0}};
            const int r = ::ppoll(fds, reading ? 2 : 1, &ts, nullptr);
            if (r < 0 && errno != EINTR) fail_errno(reading ? "read: " : "write: ");
            if (r > 0) {
                if (reading && (fds[1].revents & POLLIN)) {
                    std::uint64_t v;
                    [[maybe_unused]] const auto ig = ::read(wake_fd_, &v, sizeof v);
                }
                return true;
            }
            if (r == 0 && brief) return false;
        }
    }

    std::atomic<int> fd_{-1};
    const int wake_fd_;
    std::string remote_;
    std::atomic<bool> interrupted_{false};
    bool bulk_ = false;
    std::size_t window_ = 0;  // bytes read since window_start_, outside bulk mode
    Deadline window_start_ = Clock::now();
    bool coalescing_ = false;
};

class UdpConn final : public PacketConn {
public:
    UdpConn(bool v6, const DialOptions& opt) : sock_(ioc_) {
        error_code ec;
        sock_.open(v6 ? udp::v6() : udp::v4(), ec);
        if (ec) throw NetError(NetError::Kind::Other, "udp open: " + ec.message());
        asio::ip::address bindAddr = v6 ? asio::ip::address(asio::ip::address_v6::any())
                                         : asio::ip::address(asio::ip::address_v4::any());
        if (!opt.interface_name.empty())
            if (auto a = interface_address(opt.interface_name, v6)) bindAddr = *a;
        sock_.bind(udp::endpoint(bindAddr, 0), ec);
        if (ec) throw NetError(NetError::Kind::Other, "udp bind: " + ec.message());
        v6_ = v6;
    }

    void send_to(const void* buf, std::size_t n, const Endpoint& to, Deadline dl) override {
        // Fast path for a peer sent to before: no address parsing and, while
        // the socket buffer has room, no event loop round trip.
        if (to.port == last_to_port_ && to.host == last_to_host_) {
            const auto r = ::sendto(sock_.native_handle(), buf, n, MSG_DONTWAIT, last_to_.data(),
                                    static_cast<socklen_t>(last_to_.size()));
            if (r == static_cast<ssize_t>(n)) return;
            if (r >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                const error_code e(errno, asio::error::get_system_category());
                throw NetError(kind_of(e), "udp write: " + e.message());
            }
            error_code sec = asio::error::would_block, ec;
            sock_.async_send_to(asio::buffer(buf, n), last_to_, [&](const error_code& e, std::size_t) { sec = e; });
            if (!run_until(ioc_, dl, [&] { sock_.cancel(ec); }) && sec)
                throw NetError(NetError::Kind::Timeout, "udp write: i/o timeout");
            if (sec) throw NetError(kind_of(sec), "udp write: " + sec.message());
            return;
        }
        error_code ec;
        auto addr = asio::ip::make_address(to.host, ec);
        if (ec) {
            auto ips = resolve_system(to.host, v6_ ? Network::Tcp6 : Network::Tcp4, dl);
            if (ips.empty()) throw NetError(NetError::Kind::Resolve, "lookup " + to.host + " failed");
            addr = asio::ip::make_address(ips.front(), ec);
        }
        if (addr.is_v4() && v6_) addr = asio::ip::make_address_v6(asio::ip::v4_mapped, addr.to_v4());
        if (!ec) {
            last_to_ = udp::endpoint(addr, to.port);
            last_to_host_ = to.host;
            last_to_port_ = to.port;
        }
        error_code sec = asio::error::would_block;
        sock_.async_send_to(asio::buffer(buf, n), udp::endpoint(addr, to.port),
                            [&](const error_code& e, std::size_t) { sec = e; });
        if (!run_until(ioc_, dl, [&] { sock_.cancel(ec); }) && sec)
            throw NetError(NetError::Kind::Timeout, "udp write: i/o timeout");
        if (sec) throw NetError(kind_of(sec), "udp write: " + sec.message());
    }

    // Reads bypass asio's reactor: a datagram is taken with a non-blocking
    // recvfrom, and otherwise the socket is polled together with an eventfd
    // that interrupt() signals. asio only ever sends on this socket, so its
    // speculative-read state can never miss datagrams that were queued.
    std::size_t recv_from(void* buf, std::size_t n, Endpoint& from, Deadline dl) override {
        for (;;) {
            if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "udp read: interrupted");
            std::size_t got = 0;
            if (read_now(buf, n, got, from)) return got;
            const auto now = Clock::now();
            if (now >= dl) throw NetError(NetError::Kind::Timeout, "udp read: i/o timeout");
            if (core::cancelled()) throw NetError(NetError::Kind::Timeout, "task cancelled");
            auto until = core::task_token.stop_possible() ? std::min(dl, now + std::chrono::milliseconds(25)) : dl;
            const auto wait = std::chrono::duration_cast<std::chrono::nanoseconds>(until - now);
            timespec ts{static_cast<time_t>(wait.count() / 1000000000), static_cast<long>(wait.count() % 1000000000)};
            pollfd fds[2] = {{sock_.native_handle(), POLLIN, 0}, {wake_fd_, POLLIN, 0}};
            const int r = ::ppoll(fds, wake_fd_ >= 0 ? 2 : 1, &ts, nullptr);
            if (r < 0 && errno != EINTR) {
                const error_code e(errno, asio::error::get_system_category());
                throw NetError(kind_of(e), "udp read: " + e.message());
            }
            if (r > 0 && wake_fd_ >= 0 && (fds[1].revents & POLLIN)) {
                std::uint64_t v;
                [[maybe_unused]] const auto ig = ::read(wake_fd_, &v, sizeof v);
            }
        }
    }

    bool try_recv_from(void* buf, std::size_t n, std::size_t& got, Endpoint& from) override {
        if (interrupted_.load()) return false;
        return read_now(buf, n, got, from);
    }

    void close() override {
        error_code ec;
        sock_.close(ec);
    }

    Endpoint local_endpoint() const override {
        error_code ec;
        auto ep = sock_.local_endpoint(ec);
        return {ep.address().to_string(), ep.port()};
    }

    void interrupt() override {
        interrupted_ = true;
        if (wake_fd_ >= 0) {
            const std::uint64_t one = 1;
            [[maybe_unused]] const auto ig = ::write(wake_fd_, &one, sizeof one);
        }
    }

    ~UdpConn() override {
        if (wake_fd_ >= 0) ::close(wake_fd_);
    }

private:
    bool read_now(void* buf, std::size_t n, std::size_t& got, Endpoint& from) {
        udp::endpoint sender;
        socklen_t len = static_cast<socklen_t>(sender.capacity());
        const auto r = ::recvfrom(sock_.native_handle(), buf, n, MSG_DONTWAIT, sender.data(), &len);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return false;
            const error_code e(errno, asio::error::get_system_category());
            throw NetError(kind_of(e), "udp read: " + e.message());
        }
        sender.resize(len);
        got = static_cast<std::size_t>(r);
        if (sender != last_from_) {
            auto a = sender.address();
            if (a.is_v6() && a.to_v6().is_v4_mapped()) a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
            last_from_ep_ = {a.to_string(), sender.port()};
            last_from_ = sender;
        }
        from = last_from_ep_;
        return true;
    }

    asio::io_context ioc_{1};
    udp::socket sock_;
    int wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    udp::endpoint last_to_, last_from_;
    std::string last_to_host_;
    std::uint16_t last_to_port_ = 0;
    Endpoint last_from_ep_;
    bool v6_ = false;
    std::atomic<bool> interrupted_{false};
};

}  // namespace

std::vector<std::string> resolve_system(const std::string& host, Network network, Deadline dl) {
    error_code ec;
    auto literal = asio::ip::make_address(host, ec);
    if (!ec) return {literal.to_string()};
    asio::io_context ioc(1);
    tcp::resolver res(ioc);
    tcp::resolver::results_type results;
    error_code rec = asio::error::would_block;
    res.async_resolve(host, "0", [&](const error_code& e, tcp::resolver::results_type r) {
        rec = e;
        results = std::move(r);
    });
    if (!run_until(ioc, dl, [&] { res.cancel(); })) throw NetError(NetError::Kind::Timeout, "lookup " + host + ": timeout");
    if (rec) throw NetError(NetError::Kind::Resolve, "lookup " + host + ": " + rec.message());
    std::vector<std::string> out;
    for (const auto& r : results) {
        const auto a = r.endpoint().address();
        if (network == Network::Tcp4 && !a.is_v4()) continue;
        if (network == Network::Tcp6 && !a.is_v6()) continue;
        std::string s = a.to_string();
        if (std::find(out.begin(), out.end(), s) == out.end()) out.push_back(s);
    }
    return out;
}

StreamPtr tcp_connect(const std::string& host, std::uint16_t port, Deadline dl, const DialOptions& opt) {
    auto s = std::make_unique<TcpStream>();
    DialOptions o = opt;
    if (o.interface_name.empty()) o.interface_name = default_dial_options().interface_name;
    s->connect(host, port, dl, o);
    return s;
}

PacketConnPtr udp_open(bool v6, const DialOptions& opt) {
    DialOptions o = opt;
    if (o.interface_name.empty()) o.interface_name = default_dial_options().interface_name;
    return std::make_unique<UdpConn>(v6, o);
}

bool validate_network_interface(const std::string& name, std::string& err) {
    if (name.empty()) return true;
    if (if_nametoindex(name.c_str()) == 0) {
        err = "network interface " + name + " not found";
        return false;
    }
    if (!interface_address(name, false) && !interface_address(name, true)) {
        err = "network interface " + name + " has no usable address";
        return false;
    }
    return true;
}

}  // namespace ms::net
