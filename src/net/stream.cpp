#include "net/stream.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>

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
    ioc.run_until(dl);
    if (ioc.stopped()) return true;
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
    TcpStream() : sock_(ioc_) {}

    void connect(const std::string& host, std::uint16_t port, Deadline dl, const DialOptions& opt) {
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
                return;
            }
            last = cec;
        }
        throw NetError(kind_of(last), "dial tcp " + host + ": " + last.message());
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "read: interrupted");
        if (const auto* cooperate = read_cooperation) {
            // No Asio operation is outstanding during callback, so the
            // same owner may write, including through TLS and framed layers.
            for (;;) {
                {
                    ReadCooperation disable({});
                    (*cooperate)();
                }
                const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(dl - Clock::now()).count();
                if (ms <= 0) throw NetError(NetError::Kind::Timeout, "read: i/o timeout");
                pollfd p{sock_.native_handle(), POLLIN, 0};
                const int ready = ::poll(&p, 1, static_cast<int>(std::min<std::int64_t>(ms, 10)));
                if (ready > 0) break;
                if (ready < 0 && errno != EINTR) throw NetError(NetError::Kind::Other, "read: poll failed");
            }
        }
        error_code rec = asio::error::would_block;
        std::size_t got = 0;
        sock_.async_read_some(asio::buffer(buf, n), [&](const error_code& e, std::size_t k) {
            rec = e;
            got = k;
        });
        error_code ig;
        reading_ = true;
        const bool done = run_until(ioc_, dl, [&] { sock_.cancel(ig); });
        reading_ = false;
        if (!done) {
            if (got > 0) return got;
            throw NetError(NetError::Kind::Timeout, "read: i/o timeout");
        }
        if (rec == asio::error::operation_aborted && !got && interrupted_.exchange(false))
            throw NetError(NetError::Kind::Timeout, "read: interrupted");
        if (rec == asio::error::eof) return got;
        if (rec) throw NetError(kind_of(rec), "read: " + rec.message());
        return got;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        error_code wec = asio::error::would_block;
        asio::async_write(sock_, asio::buffer(buf, n), [&](const error_code& e, std::size_t) { wec = e; });
        error_code ig;
        if (!run_until(ioc_, dl, [&] { sock_.cancel(ig); }))
            throw NetError(NetError::Kind::Timeout, "write: i/o timeout");
        if (wec) throw NetError(kind_of(wec), "write: " + wec.message());
    }

    void close() override {
        error_code ec;
        sock_.shutdown(tcp::socket::shutdown_both, ec);
        sock_.close(ec);
    }

    std::string remote_address() const override { return remote_; }
    bool cooperative_reads() const override { return true; }

    // The handler runs on the thread that runs ioc_, so it sees reading_ as
    // that thread left it; a write in progress is never cancelled.
    void interrupt() override {
        interrupted_ = true;
        asio::post(ioc_, [this] {
            error_code ig;
            if (reading_) sock_.cancel(ig);
        });
    }

    ~TcpStream() override { close(); }

private:
    asio::io_context ioc_{1};
    tcp::socket sock_;
    std::string remote_;
    std::atomic<bool> interrupted_{false};
    bool reading_ = false;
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

    std::size_t recv_from(void* buf, std::size_t n, Endpoint& from, Deadline dl) override {
        if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "udp read: interrupted");
        udp::endpoint sender;
        error_code rec = asio::error::would_block;
        std::size_t got = 0;
        sock_.async_receive_from(asio::buffer(buf, n), sender, [&](const error_code& e, std::size_t k) {
            rec = e;
            got = k;
        });
        error_code ig;
        // A receive may win the race with cancel(). run_until drains the
        // completion handler in either case. Never discard a packet that
        // already left the socket queue when a short QUIC timer fired.
        reading_ = true;
        const bool done = run_until(ioc_, dl, [&] { sock_.cancel(ig); });
        reading_ = false;
        if (!done && rec) throw NetError(NetError::Kind::Timeout, "udp read: i/o timeout");
        if (rec == asio::error::operation_aborted && interrupted_.exchange(false))
            throw NetError(NetError::Kind::Timeout, "udp read: interrupted");
        if (rec) throw NetError(kind_of(rec), "udp read: " + rec.message());
        auto a = sender.address();
        if (a.is_v6() && a.to_v6().is_v4_mapped()) a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
        from.host = a.to_string();
        from.port = sender.port();
        return got;
    }

    void grow_buffers(std::size_t bytes) override {
        const int fd = sock_.native_handle();
        const int want = static_cast<int>(std::min<std::size_t>(bytes, INT32_MAX));
        for (const auto [opt, force] : {std::pair{SO_RCVBUF, SO_RCVBUFFORCE}, std::pair{SO_SNDBUF, SO_SNDBUFFORCE}}) {
            int have = 0;
            socklen_t len = sizeof have;
            if (::getsockopt(fd, SOL_SOCKET, opt, &have, &len) == 0 && have >= want) continue;
            ::setsockopt(fd, SOL_SOCKET, opt, &want, sizeof want);
            len = sizeof have;
            // Linux reports the doubled value it books; past rmem_max only
            // the FORCE variant (with CAP_NET_ADMIN) gets the full size.
            if (::getsockopt(fd, SOL_SOCKET, opt, &have, &len) == 0 && have < want)
                ::setsockopt(fd, SOL_SOCKET, force, &want, sizeof want);
        }
    }

    bool try_recv_from(void* buf, std::size_t n, std::size_t& got, Endpoint& from) override {
        if (interrupted_.load()) return false;
        udp::endpoint sender;
        socklen_t len = static_cast<socklen_t>(sender.capacity());
        const auto r = ::recvfrom(sock_.native_handle(), buf, n, MSG_DONTWAIT, sender.data(), &len);
        if (r < 0) return false;  // nothing queued, or an error the next blocking read reports
        sender.resize(len);
        got = static_cast<std::size_t>(r);
        if (sender == last_from_) {
            from = last_from_ep_;
            return true;
        }
        auto a = sender.address();
        if (a.is_v6() && a.to_v6().is_v4_mapped()) a = asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
        from.host = a.to_string();
        from.port = sender.port();
        last_from_ = sender;
        last_from_ep_ = from;
        return true;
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
        asio::post(ioc_, [this] {
            error_code ig;
            if (reading_) sock_.cancel(ig);
        });
    }

private:
    asio::io_context ioc_{1};
    udp::socket sock_;
    udp::endpoint last_to_, last_from_;
    std::string last_to_host_;
    std::uint16_t last_to_port_ = 0;
    Endpoint last_from_ep_;
    bool v6_ = false;
    std::atomic<bool> interrupted_{false};
    bool reading_ = false;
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
