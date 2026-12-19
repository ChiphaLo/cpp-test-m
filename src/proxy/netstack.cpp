// lwIP behind a lock: the stack is NO_SYS, so every call into it holds
// Stack::mu, and one thread runs its timers.
#include "proxy/netstack.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "net/dns.hpp"
#include "proxy/crypto.hpp"

extern "C" {
u32_t sys_now(void) {
    using namespace std::chrono;
    return static_cast<u32_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}
unsigned int miaospeed_lwip_rand(void) { return static_cast<unsigned int>(ms::proxy::crypto::random_u64()); }
}

namespace ms::proxy::netstack {
namespace {

using net::NetError;

[[noreturn]] void fail(NetError::Kind k, const std::string& what) { throw NetError(k, "netstack: " + what); }

struct Stack {
    std::mutex mu;
    std::condition_variable timer_cv;
    std::thread timer;
    int users = 0;
    bool stop = false;
    bool initialized = false;
};

Stack& stack() {
    static Stack* s = new Stack;  // lives until exit; timers may still run
    return *s;
}

void stack_acquire() {
    auto& s = stack();
    std::unique_lock lk(s.mu);
    if (!s.initialized) {
        lwip_init();
        s.initialized = true;
    }
    if (s.users++ > 0) return;
    // A previous timer thread may still be joining; wait for it.
    if (s.timer.joinable()) {
        lk.unlock();
        s.timer.join();
        lk.lock();
    }
    s.stop = false;
    s.timer = std::thread([&s] {
        std::unique_lock lk(s.mu);
        while (!s.stop) {
            s.timer_cv.wait_for(lk, std::chrono::milliseconds(10));
            if (!s.stop) sys_check_timeouts();
        }
    });
}

void stack_release() {
    auto& s = stack();
    std::thread t;
    {
        std::lock_guard lk(s.mu);
        if (--s.users > 0) return;
        s.stop = true;
        s.timer_cv.notify_all();
        t = std::move(s.timer);
    }
    if (t.joinable()) t.join();
}

std::string error_text(err_t e) {
    switch (e) {
        case ERR_RST: return "connection reset";
        case ERR_ABRT: return "connection aborted";
        case ERR_CLSD: return "connection closed";
        case ERR_RTE: return "no route";
        case ERR_MEM: return "out of memory";
        case ERR_TIMEOUT: return "timeout";
        default: return "lwIP error " + std::to_string(e);
    }
}

bool parse_ip(const std::string& text, ip_addr_t& out) { return ipaddr_aton(text.c_str(), &out) == 1; }

std::string ip_text(const ip_addr_t& a) {
    char buf[IPADDR_STRLEN_MAX];
    return ipaddr_ntoa_r(&a, buf, sizeof buf) ? std::string(buf) : std::string();
}

class NicImpl;

// A TCP connection's state shared with the lwIP callbacks (arg pointer).
struct TcpState {
    tcp_pcb* pcb = nullptr;
    std::string rx;
    std::size_t rx_off = 0;
    bool connected = false;
    bool eof = false;
    err_t error = ERR_OK;
    std::condition_variable cv;
};

// UDP datagrams queued for recv_from.
struct UdpState {
    udp_pcb* pcb4 = nullptr;
    udp_pcb* pcb6 = nullptr;
    struct Datagram {
        std::string data;
        net::Endpoint from;
    };
    std::deque<Datagram> queue;
    bool closed = false;
    std::condition_variable cv;
};

class NicImpl final : public Nic, public std::enable_shared_from_this<NicImpl> {
public:
    NicImpl(Output output, const std::string& ip4, const std::string& ip6, int mtu) : output_(std::move(output)) {
        if (!ip4.empty() && !parse_ip(ip4, ip4_)) fail(NetError::Kind::Other, "invalid IPv4 address " + ip4);
        if (!ip6.empty() && !parse_ip(ip6, ip6_)) fail(NetError::Kind::Other, "invalid IPv6 address " + ip6);
        if (!ip4.empty() && !IP_IS_V4(&ip4_)) fail(NetError::Kind::Other, "not an IPv4 address: " + ip4);
        if (!ip6.empty() && !IP_IS_V6(&ip6_)) fail(NetError::Kind::Other, "not an IPv6 address: " + ip6);
        has4_ = !ip4.empty();
        has6_ = !ip6.empty();
        if (!has4_ && !has6_) fail(NetError::Kind::Other, "the tunnel has no address");
        mtu_ = static_cast<u16_t>(std::clamp(mtu, 576, 65535));
        stack_acquire();
        std::unique_lock lk(stack().mu);
        ip4_addr_t addr{}, mask{}, gw{};
        if (has4_) addr = *ip_2_ip4(&ip4_);
        if (!netif_add(&netif_, &addr, &mask, &gw, this, &NicImpl::init, ip_input)) {
            lk.unlock();
            stack_release();
            fail(NetError::Kind::Other, "cannot add an interface");
        }
        if (has6_) {
            netif_ip6_addr_set(&netif_, 0, ip_2_ip6(&ip6_));
            netif_ip6_addr_set_state(&netif_, 0, IP6_ADDR_PREFERRED);
        }
        netif_set_link_up(&netif_);
        netif_set_up(&netif_);
        added_ = true;
    }

    ~NicImpl() override {
        shutdown();
        stack_release();
    }

    void shutdown() override {
        std::lock_guard lk(stack().mu);
        if (!added_) return;
        added_ = false;
        for (auto* s : tcp_) abort_tcp(*s);
        tcp_.clear();
        for (auto* u : udp_) close_udp(*u);
        udp_.clear();
        // TIME_WAIT connections keep the interface index; drop them.
        for (tcp_pcb* p = tcp_tw_pcbs; p;) {
            tcp_pcb* next = p->next;
            if (p->netif_idx == netif_get_index(&netif_)) tcp_abort(p);
            p = next;
        }
        // Clear the addresses directly: setting them through the API would
        // abort every socket with the same address on other tunnels.
        ip_addr_set_zero_ip4(&netif_.ip_addr);
        for (int i = 0; i < LWIP_IPV6_NUM_ADDRESSES; ++i) netif_.ip6_addr_state[i] = IP6_ADDR_INVALID;
        netif_remove(&netif_);
        output_ = nullptr;
    }

    void input(const char* packet, std::size_t n) override {
        if (n == 0 || n > 0xffff) return;
        std::lock_guard lk(stack().mu);
        if (!added_) return;
        pbuf* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(n), PBUF_RAM);
        if (!p) return;
        pbuf_take(p, packet, static_cast<u16_t>(n));
        if (netif_.input(p, &netif_) != ERR_OK) pbuf_free(p);
    }

    bool has_ip4() const override { return has4_; }
    bool has_ip6() const override { return has6_; }

    StreamPtr tcp_connect(const std::string& ip, std::uint16_t port, Deadline dl,
                          std::shared_ptr<void> keepalive) override;
    PacketConnPtr udp_open(std::shared_ptr<void> keepalive) override;

    // --- used by the socket classes, under the stack lock
    void forget(TcpState* s) { tcp_.erase(s); }
    void forget(UdpState* u) { udp_.erase(u); }
    bool alive() const { return added_; }

    static void abort_tcp(TcpState& s) {
        if (s.pcb) {
            tcp_arg(s.pcb, nullptr);
            tcp_abort(s.pcb);
            s.pcb = nullptr;
        }
        if (s.error == ERR_OK) s.error = ERR_ABRT;
        s.cv.notify_all();
    }
    static void close_udp(UdpState& u) {
        if (u.pcb4) udp_remove(u.pcb4);
        if (u.pcb6) udp_remove(u.pcb6);
        u.pcb4 = u.pcb6 = nullptr;
        u.closed = true;
        u.cv.notify_all();
    }

    udp_pcb* new_udp(UdpState& u, bool v6);

private:
    static err_t init(netif* n) {
        auto* self = static_cast<NicImpl*>(n->state);
        n->name[0] = 'w';
        n->name[1] = 'g';
        n->mtu = self->mtu_;
#if LWIP_IPV6 && LWIP_ND6_ALLOW_RA_UPDATES
        n->mtu6 = self->mtu_;
#endif
        n->flags = NETIF_FLAG_LINK_UP;
        n->output = &NicImpl::output4;
        n->output_ip6 = &NicImpl::output6;
        return ERR_OK;
    }
    static err_t emit(netif* n, pbuf* p) {
        auto* self = static_cast<NicImpl*>(n->state);
        if (!self->output_) return ERR_IF;
        std::string buf(p->tot_len, '\0');
        pbuf_copy_partial(p, buf.data(), p->tot_len, 0);
        self->output_(buf.data(), buf.size());
        return ERR_OK;
    }
    static err_t output4(netif* n, pbuf* p, const ip4_addr_t*) { return emit(n, p); }
    static err_t output6(netif* n, pbuf* p, const ip6_addr_t*) { return emit(n, p); }

    Output output_;
    netif netif_{};
    ip_addr_t ip4_{}, ip6_{};
    bool has4_ = false, has6_ = false;
    bool added_ = false;
    u16_t mtu_ = 1420;
    std::set<TcpState*> tcp_;
    std::set<UdpState*> udp_;

    friend class TcpStream;
};

// ---------------------------------------------------------------- TCP
err_t on_tcp_recv(void* arg, tcp_pcb* pcb, pbuf* p, err_t) {
    auto* s = static_cast<TcpState*>(arg);
    if (!s) {
        if (p) {
            tcp_recved(pcb, p->tot_len);
            pbuf_free(p);
        }
        return ERR_OK;
    }
    if (!p) {
        s->eof = true;
    } else {
        if (s->rx_off > 0 && s->rx_off >= s->rx.size() / 2) {
            s->rx.erase(0, s->rx_off);
            s->rx_off = 0;
        }
        const auto old = s->rx.size();
        s->rx.resize(old + p->tot_len);
        pbuf_copy_partial(p, s->rx.data() + old, p->tot_len, 0);
        pbuf_free(p);
    }
    s->cv.notify_all();
    return ERR_OK;
}

err_t on_tcp_sent(void* arg, tcp_pcb*, u16_t) {
    if (auto* s = static_cast<TcpState*>(arg)) s->cv.notify_all();
    return ERR_OK;
}

err_t on_tcp_connected(void* arg, tcp_pcb*, err_t err) {
    if (auto* s = static_cast<TcpState*>(arg)) {
        if (err == ERR_OK) s->connected = true;
        else s->error = err;
        s->cv.notify_all();
    }
    return ERR_OK;
}

void on_tcp_err(void* arg, err_t err) {
    // The pcb is already freed.
    if (auto* s = static_cast<TcpState*>(arg)) {
        s->pcb = nullptr;
        s->error = err;
        s->cv.notify_all();
    }
}

class TcpStream final : public net::Stream {
public:
    TcpStream(std::shared_ptr<NicImpl> nic, std::shared_ptr<void> keepalive, std::unique_ptr<TcpState> state,
              std::string remote)
        : nic_(std::move(nic)), keepalive_(std::move(keepalive)), s_(std::move(state)), remote_(std::move(remote)) {}
    ~TcpStream() override { close(); }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (n == 0) return 0;
        std::unique_lock lk(stack().mu);
        for (;;) {
            if (!s_) fail(NetError::Kind::Closed, "use of closed connection");
            if (s_->rx_off < s_->rx.size()) break;
            if (s_->eof) return 0;
            if (s_->error != ERR_OK) fail(NetError::Kind::Closed, error_text(s_->error));
            if (s_->cv.wait_until(lk, dl) == std::cv_status::timeout && s_->rx_off >= s_->rx.size() && !s_->eof &&
                s_->error == ERR_OK)
                fail(NetError::Kind::Timeout, "read timeout");
        }
        const std::size_t k = std::min(n, s_->rx.size() - s_->rx_off);
        std::memcpy(buf, s_->rx.data() + s_->rx_off, k);
        s_->rx_off += k;
        if (s_->rx_off == s_->rx.size()) {
            s_->rx.clear();
            s_->rx_off = 0;
        }
        if (s_->pcb) {
            for (std::size_t left = k; left;) {
                const auto step = static_cast<u16_t>(std::min<std::size_t>(left, 0xffff));
                tcp_recved(s_->pcb, step);
                left -= step;
            }
        }
        return k;
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        std::unique_lock lk(stack().mu);
        while (n) {
            if (!s_) fail(NetError::Kind::Closed, "use of closed connection");
            if (s_->error != ERR_OK || !s_->pcb) fail(NetError::Kind::Closed, error_text(s_->error));
            std::size_t room = tcp_sndbuf(s_->pcb);
            if (tcp_sndqueuelen(s_->pcb) >= TCP_SND_QUEUELEN - 2) room = 0;
            if (room == 0) {
                if (s_->cv.wait_until(lk, dl) == std::cv_status::timeout) fail(NetError::Kind::Timeout, "write timeout");
                continue;
            }
            const auto k = static_cast<u16_t>(std::min<std::size_t>({n, room, 0xffff}));
            const err_t e = tcp_write(s_->pcb, p, k, TCP_WRITE_FLAG_COPY);
            if (e == ERR_MEM) {
                tcp_output(s_->pcb);
                if (s_->cv.wait_until(lk, dl) == std::cv_status::timeout) fail(NetError::Kind::Timeout, "write timeout");
                continue;
            }
            if (e != ERR_OK) fail(NetError::Kind::Closed, error_text(e));
            p += k;
            n -= k;
            if (n == 0 || tcp_sndbuf(s_->pcb) == 0) tcp_output(s_->pcb);
        }
    }

    void close() override {
        std::lock_guard lk(stack().mu);
        if (!s_) return;
        if (s_->pcb) {
            tcp_pcb* pcb = s_->pcb;
            tcp_arg(pcb, nullptr);
            tcp_recv(pcb, on_tcp_recv);  // drains anything that still arrives
            tcp_sent(pcb, nullptr);
            tcp_err(pcb, nullptr);
            if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
            s_->pcb = nullptr;
        }
        nic_->forget(s_.get());
        s_.reset();
    }

    std::string remote_address() const override { return remote_; }

private:
    std::shared_ptr<NicImpl> nic_;
    std::shared_ptr<void> keepalive_;
    std::unique_ptr<TcpState> s_;
    std::string remote_;
};

StreamPtr NicImpl::tcp_connect(const std::string& ip, std::uint16_t port, Deadline dl,
                               std::shared_ptr<void> keepalive) {
    ip_addr_t dst;
    if (!parse_ip(ip, dst)) fail(NetError::Kind::Resolve, "not an IP address: " + ip);
    const bool v6 = IP_IS_V6(&dst);
    if (v6 ? !has6_ : !has4_)
        fail(NetError::Kind::Refused, std::string("the tunnel has no IPv") + (v6 ? "6" : "4") + " address");
    auto state = std::make_unique<TcpState>();
    TcpState* s = state.get();
    std::unique_lock lk(stack().mu);
    if (!added_) fail(NetError::Kind::Closed, "the tunnel is closed");
    tcp_pcb* pcb = tcp_new_ip_type(v6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
    if (!pcb) fail(NetError::Kind::Other, "cannot allocate a socket");
    tcp_bind_netif(pcb, &netif_);
    if (tcp_bind(pcb, v6 ? &ip6_ : &ip4_, 0) != ERR_OK) {
        tcp_abort(pcb);
        fail(NetError::Kind::Other, "cannot bind a socket");
    }
    tcp_nagle_disable(pcb);
    tcp_arg(pcb, s);
    tcp_recv(pcb, on_tcp_recv);
    tcp_sent(pcb, on_tcp_sent);
    tcp_err(pcb, on_tcp_err);
    s->pcb = pcb;
    tcp_.insert(s);
    const err_t e = ::tcp_connect(pcb, &dst, port, on_tcp_connected);
    if (e != ERR_OK) {
        abort_tcp(*s);
        tcp_.erase(s);
        fail(NetError::Kind::Refused, error_text(e));
    }
    while (!s->connected && s->error == ERR_OK) {
        if (s->cv.wait_until(lk, dl) == std::cv_status::timeout && !s->connected && s->error == ERR_OK) {
            abort_tcp(*s);
            tcp_.erase(s);
            fail(NetError::Kind::Timeout, "connect timeout");
        }
    }
    if (!s->connected) {
        const err_t err = s->error;
        abort_tcp(*s);
        tcp_.erase(s);
        fail(err == ERR_RST ? NetError::Kind::Refused : NetError::Kind::Other,
             "connect to " + ip + ": " + (err == ERR_RST ? std::string("connection refused") : error_text(err)));
    }
    const std::string remote = v6 ? "[" + ip_text(dst) + "]:" + std::to_string(port)
                                  : ip_text(dst) + ":" + std::to_string(port);
    lk.unlock();
    return std::make_unique<TcpStream>(shared_from_this(), std::move(keepalive), std::move(state), remote);
}

// ---------------------------------------------------------------- UDP
void on_udp_recv(void* arg, udp_pcb*, pbuf* p, const ip_addr_t* addr, u16_t port) {
    auto* u = static_cast<UdpState*>(arg);
    if (!u || u->closed || u->queue.size() >= 1024) {
        pbuf_free(p);
        return;
    }
    UdpState::Datagram d;
    d.data.resize(p->tot_len);
    pbuf_copy_partial(p, d.data.data(), p->tot_len, 0);
    pbuf_free(p);
    d.from.host = ip_text(*addr);
    d.from.port = port;
    u->queue.push_back(std::move(d));
    u->cv.notify_all();
}

udp_pcb* NicImpl::new_udp(UdpState& u, bool v6) {
    udp_pcb* pcb = udp_new_ip_type(v6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
    if (!pcb) fail(NetError::Kind::Other, "cannot allocate a socket");
    udp_bind_netif(pcb, &netif_);
    if (udp_bind(pcb, v6 ? &ip6_ : &ip4_, 0) != ERR_OK) {
        udp_remove(pcb);
        fail(NetError::Kind::Other, "cannot bind a socket");
    }
    udp_recv(pcb, on_udp_recv, &u);
    return pcb;
}

class UdpConn final : public net::PacketConn {
public:
    UdpConn(std::shared_ptr<NicImpl> nic, std::shared_ptr<void> keepalive, std::unique_ptr<UdpState> state)
        : nic_(std::move(nic)), keepalive_(std::move(keepalive)), u_(std::move(state)) {}
    ~UdpConn() override { close(); }

    void send_to(const void* buf, std::size_t n, const net::Endpoint& to, Deadline) override {
        ip_addr_t dst;
        if (!parse_ip(to.host, dst)) fail(NetError::Kind::Resolve, "not an IP address: " + to.host);
        if (n > 0xffff - 48) fail(NetError::Kind::Other, "datagram too large");
        const bool v6 = IP_IS_V6(&dst);
        std::lock_guard lk(stack().mu);
        if (!u_ || u_->closed) fail(NetError::Kind::Closed, "use of closed connection");
        if (v6 ? !nic_->has_ip6() : !nic_->has_ip4())
            fail(NetError::Kind::Refused, std::string("the tunnel has no IPv") + (v6 ? "6" : "4") + " address");
        udp_pcb*& pcb = v6 ? u_->pcb6 : u_->pcb4;
        if (!pcb) pcb = nic_->new_udp(*u_, v6);
        pbuf* p = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(n), PBUF_RAM);
        if (!p) fail(NetError::Kind::Other, "out of memory");
        pbuf_take(p, buf, static_cast<u16_t>(n));
        const err_t e = udp_sendto(pcb, p, &dst, to.port);
        pbuf_free(p);
        if (e != ERR_OK) fail(NetError::Kind::Other, "send: " + error_text(e));
    }

    std::size_t recv_from(void* buf, std::size_t n, net::Endpoint& from, Deadline dl) override {
        std::unique_lock lk(stack().mu);
        for (;;) {
            if (!u_ || u_->closed) fail(NetError::Kind::Closed, "use of closed connection");
            if (!u_->queue.empty()) break;
            if (u_->cv.wait_until(lk, dl) == std::cv_status::timeout && u_->queue.empty())
                fail(NetError::Kind::Timeout, "read timeout");
        }
        auto d = std::move(u_->queue.front());
        u_->queue.pop_front();
        from = std::move(d.from);
        const std::size_t k = std::min(n, d.data.size());
        std::memcpy(buf, d.data.data(), k);
        return k;
    }

    void close() override {
        std::lock_guard lk(stack().mu);
        if (!u_) return;
        NicImpl::close_udp(*u_);
        nic_->forget(u_.get());
        u_.reset();
    }

private:
    std::shared_ptr<NicImpl> nic_;
    std::shared_ptr<void> keepalive_;
    std::unique_ptr<UdpState> u_;
};

PacketConnPtr NicImpl::udp_open(std::shared_ptr<void> keepalive) {
    auto state = std::make_unique<UdpState>();
    {
        std::lock_guard lk(stack().mu);
        if (!added_) fail(NetError::Kind::Closed, "the tunnel is closed");
        udp_.insert(state.get());
    }
    return std::make_unique<UdpConn>(shared_from_this(), std::move(keepalive), std::move(state));
}

}  // namespace

NicPtr Nic::create(Output output, const std::string& ip4, const std::string& ip6, int mtu) {
    return std::make_shared<NicImpl>(std::move(output), ip4, ip6, mtu);
}

std::vector<std::string> tunnel_dns_lookup(Nic& nic, const std::vector<std::string>& servers,
                                           const std::string& host, Deadline dl,
                                           const std::function<void(const std::string& ip)>& before) {
    std::vector<std::string> out;
    auto conn = nic.udp_open();
    for (const auto& server : servers) {
        std::string ip = server;
        std::uint16_t port = 53;
        if (ip.size() > 2 && ip.front() == '[') {
            const auto close = ip.find(']');
            if (close != std::string::npos && close + 2 < ip.size() && ip[close + 1] == ':')
                port = static_cast<std::uint16_t>(std::atoi(ip.c_str() + close + 2));
            ip = ip.substr(1, close - 1);
        } else if (std::count(ip.begin(), ip.end(), ':') == 1) {
            port = static_cast<std::uint16_t>(std::atoi(ip.c_str() + ip.find(':') + 1));
            ip = ip.substr(0, ip.find(':'));
        }
        if (before) {
            try {
                before(ip);
            } catch (const NetError&) {
                continue;
            }
        }
        for (std::uint16_t qtype : {std::uint16_t{1}, std::uint16_t{28}}) {
            if ((qtype == 1 && !nic.has_ip4()) || (qtype == 28 && !nic.has_ip6())) continue;
            const auto id = static_cast<std::uint16_t>(crypto::random_u64());
            const std::string q = net::dns_build_query(host, qtype, id);
            for (int attempt = 0; attempt < 2; ++attempt) {
                try {
                    conn->send_to(q.data(), q.size(), {ip, port}, dl);
                    std::string buf(4096, '\0');
                    net::Endpoint from;
                    const auto wait = std::min(dl, net::after_ms(2000));
                    const auto n = conn->recv_from(buf.data(), buf.size(), from, wait);
                    buf.resize(n);
                    if (buf.size() < 2 ||
                        ((static_cast<unsigned char>(buf[0]) << 8) | static_cast<unsigned char>(buf[1])) != id)
                        continue;
                    net::dns_parse_answers(buf, qtype, out);
                    break;
                } catch (const NetError& e) {
                    if (!e.timeout() || net::Clock::now() >= dl) break;
                }
            }
        }
        if (!out.empty()) break;
    }
    conn->close();
    return out;
}

}  // namespace ms::proxy::netstack
