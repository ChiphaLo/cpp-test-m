#include "service/ws.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>

#include <condition_variable>
#include <deque>
#include <filesystem>
#include <future>
#include <mutex>
#include <thread>

#include "core/log.hpp"
#include "net/url.hpp"
#include "resources/embedded.hpp"

namespace ms::service {

namespace beast = boost::beast;
namespace websocket = beast::websocket;
namespace http = beast::http;
namespace asio = boost::asio;
namespace ssl = asio::ssl;
using tcp = asio::ip::tcp;
using unix_proto = asio::local::stream_protocol;
using error_code = boost::system::error_code;

namespace {

using TcpLayer = beast::tcp_stream;
using UnixLayer = beast::basic_stream<unix_proto>;
using TlsLayer = beast::ssl_stream<beast::tcp_stream>;

constexpr auto kHandshakeTimeout = std::chrono::seconds(30);

// Go's URL.Path: the request target's path, percent-decoded ('+' kept).
std::string decode_path(std::string_view target) {
    auto q = target.find('?');
    std::string_view raw = target.substr(0, q);
    std::string out;
    out.reserve(raw.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '%' && i + 2 < raw.size() && hex(raw[i + 1]) >= 0 &&
            hex(raw[i + 2]) >= 0) {
            out.push_back(static_cast<char>(hex(raw[i + 1]) * 16 + hex(raw[i + 2])));
            i += 2;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::string ip_of(const asio::ip::address& a) {
    if (a.is_v6() && a.to_v6().is_v4_mapped())
        return asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6()).to_string();
    return a.to_string();
}

template <class Next>
constexpr bool kIsTls = std::is_same_v<Next, TlsLayer>;

template <class Next>
class BeastConn final : public WsConn {
public:
    explicit BeastConn(std::shared_ptr<ssl::context> ctx) : ctx_(std::move(ctx)) {
        if constexpr (kIsTls<Next>)
            ws_.emplace(ioc_.get_executor(), *ctx_);
        else
            ws_.emplace(ioc_.get_executor());
        ws_->read_message_max(256ull * 1024 * 1024);
    }

    ~BeastConn() override {
        asio::post(ioc_, [this] { finish_with("closed"); });
        guard_.reset();
        if (thread_.joinable()) {
            if (thread_.get_id() == std::this_thread::get_id()) {
                thread_.detach();  // never expected; avoid self-join
            } else {
                thread_.join();
            }
        }
    }

    auto& lowest() { return beast::get_lowest_layer(*ws_); }

    // Installed before the I/O thread starts. finish() fires exactly once.
    std::function<void()> on_closed;

    void start_thread() {
        thread_ = std::thread([this] { ioc_.run(); });
    }

    // ---------------------------------------------------------- server side
    using Done = std::function<void(bool ok, std::string path)>;

    void server_handshake(std::function<bool(const std::string&)> allow, Done done) {
        asio::post(ioc_, [this, allow = std::move(allow), done = std::move(done)]() mutable {
            lowest().expires_after(kHandshakeTimeout);
            if constexpr (kIsTls<Next>) {
                ws_->next_layer().async_handshake(
                    ssl::stream_base::server, [this, allow = std::move(allow), done = std::move(done)](error_code ec) mutable {
                        if (ec) {
                            log::debug("MiaoServer | TLS handshake error, error={}", ec.message());
                            finish_with(ec.message());
                            return done(false, {});
                        }
                        read_request(std::move(allow), std::move(done));
                    });
            } else {
                read_request(std::move(allow), std::move(done));
            }
        });
    }

    // ---------------------------------------------------------- client side
    struct DialState {
        std::promise<void> done;
        int status = 0;
        std::string error;
    };

    void client_handshake(const net::Url& u, std::chrono::milliseconds timeout, std::shared_ptr<DialState> st) {
        asio::post(ioc_, [this, u, timeout, st] {
            auto res = std::make_shared<tcp::resolver>(ioc_);
            res->async_resolve(u.host, std::to_string(u.port_or_default()),
                               [this, u, timeout, st, res](error_code ec, tcp::resolver::results_type r) {
                                   if (ec) return dial_fail(st, "dial failed: lookup " + u.host + ": " + ec.message());
                                   lowest().expires_after(timeout);
                                   lowest().async_connect(r, [this, u, timeout, st](error_code ec, const tcp::endpoint& ep) {
                                       if (ec) return dial_fail(st, "dial failed: " + ec.message());
                                       remote_ = endpoint_string(ep);
                                       if constexpr (kIsTls<Next>) {
                                           error_code ig;
                                           (void)asio::ip::make_address(u.host, ig);
                                           if (ig)  // SNI only for names
                                               SSL_set_tlsext_host_name(ws_->next_layer().native_handle(), u.host.c_str());
                                           ws_->next_layer().set_verify_mode(ssl::verify_peer);
                                           ws_->next_layer().set_verify_callback(ssl::host_name_verification(u.host));
                                           ws_->next_layer().async_handshake(ssl::stream_base::client,
                                                                             [this, u, st](error_code ec) {
                                                                                 if (ec)
                                                                                     return dial_fail(st, "dial failed: tls: " + ec.message());
                                                                                 ws_upgrade(u, st);
                                                                             });
                                       } else {
                                           ws_upgrade(u, st);
                                       }
                                   });
                               });
        });
    }

    // ---------------------------------------------------------------- WsConn
    std::optional<std::string> read(std::optional<std::chrono::milliseconds> timeout) override {
        std::unique_lock lk(mu_);
        auto ready = [&] { return !inbox_.empty() || end_.ended; };
        if (timeout) {
            if (!cv_.wait_for(lk, *timeout, ready)) {
                lk.unlock();
                asio::post(ioc_, [this] { finish_with("i/o timeout"); });
                lk.lock();
                cv_.wait(lk, [&] { return end_.ended; });
            }
        } else {
            cv_.wait(lk, ready);
        }
        if (!inbox_.empty()) {
            std::string m = std::move(inbox_.front());
            inbox_.pop_front();
            inbox_bytes_ -= m.size();
            if (paused_ && inbox_.size() <= 8 && inbox_bytes_ <= 16 * 1024 * 1024) {
                paused_ = false;
                asio::post(ioc_, [this] {
                    if (ended_io_) return;
                    pause_timer_.cancel();
                    read_paused_ = false;
                    last_pong_ = std::chrono::steady_clock::now();
                    do_read();
                });
            }
            return m;
        }
        return std::nullopt;
    }

    WsEnd end() const override {
        std::lock_guard lk(mu_);
        return end_;
    }

    bool write_text(const std::string& msg, std::chrono::milliseconds timeout) override {
        {
            std::lock_guard lk(mu_);
            if (end_.ended) return false;
        }
        auto p = std::make_shared<std::promise<bool>>();
        auto f = p->get_future();
        asio::post(ioc_, [this, m = msg, p]() mutable {
            if (ended_io_) return p->set_value(false);
            outq_.push_back({std::move(m), p});
            if (!writing_) do_write();
        });
        if (f.wait_for(timeout) != std::future_status::ready) {
            asio::post(ioc_, [this] { finish_with("write: i/o timeout"); });
            return false;
        }
        return f.get();
    }

    void close() override {
        asio::post(ioc_, [this] { finish_with("use of closed network connection"); });
    }

    void close_graceful(int code, const std::string& reason) override {
        asio::post(ioc_, [this, code, reason] {
            if (ended_io_) return;
            auto t = std::make_shared<asio::steady_timer>(ioc_, std::chrono::seconds(1));
            t->async_wait([this, t](error_code ec) {
                if (!ec) finish_with("close timeout");
            });
            ws_->async_close(websocket::close_reason(static_cast<websocket::close_code>(code), reason),
                             [this, t](error_code) {
                                 t->cancel();
                                 finish_with("use of closed network connection");
                             });
        });
    }

    std::string remote() const override { return remote_; }

    void start_keepalive(std::chrono::milliseconds interval, std::chrono::milliseconds window) override {
        asio::post(ioc_, [this, interval, window] {
            if (ended_io_) return;
            ka_interval_ = interval;
            ka_window_ = window;
            last_pong_ = std::chrono::steady_clock::now();
            schedule_ping();
            schedule_deadline_check();
        });
    }

    void on_ping(std::function<void()> cb) override {
        asio::post(ioc_, [this, cb = std::move(cb)] { ping_cb_ = std::move(cb); });
    }

    void set_remote(std::string r) { remote_ = std::move(r); }

private:
    struct Out {
        std::string msg;
        std::shared_ptr<std::promise<bool>> done;
    };

    static std::string endpoint_string(const tcp::endpoint& ep) {
        return net::join_host_port(ip_of(ep.address()), ep.port());
    }

    void dial_fail(const std::shared_ptr<DialState>& st, std::string err) {
        st->error = std::move(err);
        finish_with(st->error);
        st->done.set_value();
    }

    void ws_upgrade(const net::Url& u, std::shared_ptr<DialState> st) {
        ws_->set_option(websocket::stream_base::decorator([](websocket::request_type& req) {
            // gorilla's Dialer sends Go's default user agent.
            req.set(http::field::user_agent, "Go-http-client/1.1");
        }));
        auto res = std::make_shared<websocket::response_type>();
        ws_->async_handshake(*res, u.host_header(), u.request_target(), [this, st, res](error_code ec) {
            if (ec) {
                if (ec == websocket::error::upgrade_declined) {
                    st->status = static_cast<int>(res->result_int());
                    return dial_fail(st, "dial failed with http status " + std::to_string(st->status));
                }
                return dial_fail(st, "dial failed: " + ec.message());
            }
            after_upgrade();
            st->done.set_value();
        });
    }

    void read_request(std::function<bool(const std::string&)> allow, Done done) {
        http::async_read(ws_->next_layer(), hbuf_, req_,
                         [this, allow = std::move(allow), done = std::move(done)](error_code ec, std::size_t) {
                             if (ec) {
                                 finish_with(ec.message());
                                 return done(false, {});
                             }
                             std::string ip;
                             if constexpr (!std::is_same_v<Next, UnixLayer>) {
                                 error_code ig;
                                 auto ep = lowest().socket().remote_endpoint(ig);
                                 if (!ig) ip = ip_of(ep.address());
                             }
                             if (!allow || !allow(ip)) {
                                 return reply_status(http::status::forbidden, "Forbidden\n", false, std::move(done));
                             }
                             if (!websocket::is_upgrade(req_)) {
                                 return reply_status(http::status::bad_request, "Bad Request\n", true, std::move(done));
                             }
                             const std::string path = decode_path(req_.target());
                             // Beast always adds a Server header to the 101
                             // response (gorilla sends none); clients ignore it.
                             ws_->async_accept(req_, [this, path, done = std::move(done)](error_code ec) {
                                 if (ec) {
                                     finish_with(ec.message());
                                     return done(false, {});
                                 }
                                 after_upgrade();
                                 done(true, path);
                             });
                         });
    }

    // http.Error(w, text, status)
    void reply_status(http::status st, const char* body, bool ws_version, Done done) {
        auto res = std::make_shared<http::response<http::string_body>>(st, 11);
        res->set(http::field::content_type, "text/plain; charset=utf-8");
        res->set("X-Content-Type-Options", "nosniff");
        if (ws_version) res->set("Sec-Websocket-Version", "13");
        res->keep_alive(false);
        res->body() = body;
        res->prepare_payload();
        http::async_write(ws_->next_layer(), *res, [this, res, done = std::move(done)](error_code, std::size_t) {
            finish_with("http request rejected");
            done(false, {});
        });
    }

    void after_upgrade() {
        lowest().expires_never();
        ws_->set_option(websocket::stream_base::timeout{kHandshakeTimeout, websocket::stream_base::none(), false});
        ws_->control_callback([this](websocket::frame_type kind, beast::string_view) {
            if (kind == websocket::frame_type::pong) last_pong_ = std::chrono::steady_clock::now();
            if (kind == websocket::frame_type::ping && ping_cb_) ping_cb_();
        });
        do_read();
    }

    void do_read() {
        ws_->async_read(rbuf_, [this](error_code ec, std::size_t) {
            if (ec) {
                WsEnd e;
                e.ended = true;
                if (ec == websocket::error::closed) {
                    e.peer_closed = true;
                    e.close_code = ws_->reason().code;
                    if (e.close_code == 0) e.close_code = 1005;
                    e.error = "websocket: close " + std::to_string(e.close_code);
                    if (!ws_->reason().reason.empty()) e.error += " " + std::string(ws_->reason().reason);
                } else {
                    e.error = ec.message();
                }
                return finish(std::move(e));
            }
            bool pause;
            {
                std::lock_guard lk(mu_);
                if (ended_io_) return;
                inbox_.push_back(beast::buffers_to_string(rbuf_.data()));
                inbox_bytes_ += inbox_.back().size();
                // Keep the existing 256 MiB single-message limit. A single
                // large message may cross the byte watermark, then reads stop.
                pause = paused_ = inbox_.size() >= 16 || inbox_bytes_ >= 32 * 1024 * 1024;
            }
            rbuf_.consume(rbuf_.size());
            cv_.notify_all();
            if (!pause) return do_read();
            // Beast consumes control frames only during a read. Don't count
            // local backpressure as a lost heartbeat, but bound stalled peers.
            read_paused_ = true;
            pause_timer_.expires_after(std::chrono::seconds(60));
            pause_timer_.async_wait([this](error_code error) {
                if (!error && read_paused_ && !ended_io_) finish_with("receive queue stalled");
            });
        });
    }

    void do_write() {
        writing_ = true;
        ws_->text(true);
        ws_->async_write(asio::buffer(outq_.front().msg), [this](error_code ec, std::size_t) {
            auto o = std::move(outq_.front());
            outq_.pop_front();
            o.done->set_value(!ec);
            if (ec) {
                writing_ = false;
                return finish_with("write: " + ec.message());
            }
            if (!outq_.empty() && !ended_io_)
                do_write();
            else
                writing_ = false;
        });
    }

    void schedule_ping() {
        if (ended_io_) return;
        ping_timer_.expires_after(ka_interval_);
        ping_timer_.async_wait([this](error_code ec) {
            if (ec || ended_io_) return;
            if (!read_paused_ && !pinging_) {
                pinging_ = true;
                ws_->async_ping({}, [this](error_code ec) {
                    pinging_ = false;
                    if (ec) finish_with("ping: " + ec.message());
                });
            }
            schedule_ping();
        });
    }

    void schedule_deadline_check() {
        if (ended_io_) return;
        auto step = std::min<std::chrono::milliseconds>(std::chrono::milliseconds(1000), ka_window_ / 4 + std::chrono::milliseconds(1));
        deadline_timer_.expires_after(step);
        deadline_timer_.async_wait([this](error_code ec) {
            if (ec || ended_io_) return;
            if (!read_paused_ && std::chrono::steady_clock::now() - last_pong_ > ka_window_) return finish_with("read: i/o timeout");
            schedule_deadline_check();
        });
    }

    void finish_with(std::string err) {
        WsEnd e;
        e.ended = true;
        e.error = std::move(err);
        finish(std::move(e));
    }

    // Runs on the I/O thread.
    void finish(WsEnd e) {
        if (ended_io_) return;
        ended_io_ = true;
        error_code ig;
        lowest().socket().shutdown(asio::socket_base::shutdown_both, ig);
        lowest().close();
        if (on_closed) on_closed();
        pause_timer_.cancel();
        ping_timer_.cancel();
        deadline_timer_.cancel();
        const std::size_t keep = writing_ ? 1 : 0;
        for (std::size_t i = keep; i < outq_.size(); ++i) outq_[i].done->set_value(false);
        outq_.erase(outq_.begin() + static_cast<std::ptrdiff_t>(std::min(keep, outq_.size())), outq_.end());
        {
            std::lock_guard lk(mu_);
            end_ = std::move(e);
        }
        cv_.notify_all();
    }

    asio::io_context ioc_;
    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> guard_{ioc_.get_executor()};
    std::shared_ptr<ssl::context> ctx_;
    std::optional<websocket::stream<Next>> ws_;
    std::thread thread_;

    // I/O thread state
    beast::flat_buffer hbuf_, rbuf_;
    http::request<http::string_body> req_;
    std::deque<Out> outq_;
    bool writing_ = false;
    bool pinging_ = false;
    bool read_paused_ = false;  // I/O thread only
    asio::steady_timer pause_timer_{ioc_};
    bool ended_io_ = false;
    std::function<void()> ping_cb_;
    asio::steady_timer ping_timer_{ioc_};
    asio::steady_timer deadline_timer_{ioc_};
    std::chrono::milliseconds ka_interval_{30000}, ka_window_{60000};
    std::chrono::steady_clock::time_point last_pong_ = std::chrono::steady_clock::now();
    std::string remote_;

    // shared state
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::string> inbox_;
    std::size_t inbox_bytes_ = 0;
    bool paused_ = false;
    WsEnd end_;
};

std::mutex g_trust_mu;
std::vector<std::string> g_extra_pem;

}  // namespace

void ws_add_trusted_pem(const std::string& pem) {
    std::lock_guard lk(g_trust_mu);
    g_extra_pem.push_back(pem);
}

// ---------------------------------------------------------------- listener --

struct WsListener::Impl {
    ListenerOptions opt;
    asio::io_context ioc;
    std::optional<tcp::acceptor> tcp_acc;
    std::optional<unix_proto::acceptor> unix_acc;
    std::thread thread;
    std::uint16_t port = 0;

    // The listener may stop before detached sessions finish. Disarm the
    // notification under the same lock used by close callbacks before join.
    struct Notifications {
        std::mutex mu;
        std::function<void()> release;
    };
    std::shared_ptr<Notifications> notifications = std::make_shared<Notifications>();
    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work;
    std::uint64_t active = 0;

    bool at_capacity() const { return opt.max_connections && active >= opt.max_connections; }

    void release_slot() {
        const bool resume = at_capacity();
        --active;
        if (!resume) return;
        if (tcp_acc && tcp_acc->is_open()) accept_tcp();
        if (unix_acc && unix_acc->is_open()) accept_unix();
    }

    template <class Conn>
    void hand_over(std::shared_ptr<Conn> conn) {
        if (opt.max_connections) {
            ++active;
            conn->on_closed = [n = notifications] {
                std::lock_guard lock(n->mu);
                if (n->release) n->release();
            };
        }
        // Create the session owner before scheduling any handshake callback.
        // On thread creation failure there is no last-reference drop on the
        // connection I/O thread and the listener gets its slot back.
        try {
            std::thread([conn, allow = opt.allow, upgrade = opt.on_upgrade]() mutable {
                bool started = false;
                try {
                    conn->start_thread();
                    started = true;
                    auto ready = std::make_shared<std::promise<std::pair<bool, std::string>>>();
                    auto result = ready->get_future();
                    conn->server_handshake(std::move(allow), [ready](bool ok, std::string path) {
                        ready->set_value({ok, std::move(path)});
                    });
                    auto [ok, path] = result.get();
                    if (ok && upgrade) upgrade(conn, path);
                } catch (const std::exception& e) {
                    log::error("WebSocket session failed: {}", e.what());
                    if (started) conn->close();
                    else if (conn->on_closed) conn->on_closed();
                }
            }).detach();
        } catch (const std::system_error& e) {
            if (opt.max_connections) --active;
            log::error("WebSocket worker unavailable: {}", e.what());
        }
    }

    void accept_tcp() {
        if (!tcp_acc->is_open() || at_capacity()) return;
        if (opt.tls) {
            auto conn = std::make_shared<BeastConn<TlsLayer>>(opt.tls);
            auto& sock = conn->lowest().socket();
            tcp_acc->async_accept(sock, [this, conn](error_code ec) {
                if (ec == asio::error::operation_aborted) return;
                if (!ec) {
                    error_code ig;
                    auto ep = conn->lowest().socket().remote_endpoint(ig);
                    conn->set_remote(net::join_host_port(ip_of(ep.address()), ep.port()));
                    hand_over(conn);
                }
                accept_tcp();
            });
        } else {
            auto conn = std::make_shared<BeastConn<TcpLayer>>(nullptr);
            auto& sock = conn->lowest().socket();
            tcp_acc->async_accept(sock, [this, conn](error_code ec) {
                if (ec == asio::error::operation_aborted) return;
                if (!ec) {
                    error_code ig;
                    auto ep = conn->lowest().socket().remote_endpoint(ig);
                    conn->set_remote(net::join_host_port(ip_of(ep.address()), ep.port()));
                    hand_over(conn);
                }
                accept_tcp();
            });
        }
    }

    void accept_unix() {
        if (!unix_acc->is_open() || at_capacity()) return;
        auto conn = std::make_shared<BeastConn<UnixLayer>>(nullptr);
        auto& sock = conn->lowest().socket();
        unix_acc->async_accept(sock, [this, conn](error_code ec) {
            if (ec == asio::error::operation_aborted) return;
            if (!ec) {
                conn->set_remote("@");
                hand_over(conn);
            }
            accept_unix();
        });
    }
};

WsListener::WsListener(ListenerOptions opt) : impl_(std::make_unique<Impl>()) { impl_->opt = std::move(opt); }

WsListener::~WsListener() { stop(); }

void WsListener::start() {
    auto& im = *impl_;
    im.work.emplace(im.ioc.get_executor());
    im.notifications->release = [&im] { asio::post(im.ioc, [&im] { im.release_slot(); }); };
    const std::string& b = im.opt.binder;
    if (!b.empty() && b.front() == '/') {
        im.unix_acc.emplace(im.ioc);
        unix_proto::endpoint ep(b);
        im.unix_acc->open(ep.protocol());
        im.unix_acc->bind(ep);
        im.unix_acc->listen();
        im.accept_unix();
    } else {
        std::string host, port;
        if (!net::split_host_port(b, host, port)) throw std::runtime_error("invalid bind address " + b);
        unsigned long p = 0;
        try {
            p = std::stoul(port.empty() ? "0" : port);
        } catch (...) {
            throw std::runtime_error("invalid port in " + b);
        }
        im.tcp_acc.emplace(im.ioc);
        error_code ec;
        tcp::endpoint ep;
        if (host.empty() || host == "0.0.0.0" || host == "::") {
            // Like Go: a wildcard listen accepts IPv4 and IPv6 when possible.
            ep = tcp::endpoint(tcp::v6(), static_cast<std::uint16_t>(p));
            im.tcp_acc->open(ep.protocol(), ec);
            if (!ec) im.tcp_acc->set_option(asio::ip::v6_only(false), ec);
            if (ec) {
                ep = tcp::endpoint(tcp::v4(), static_cast<std::uint16_t>(p));
                im.tcp_acc.emplace(im.ioc);
                im.tcp_acc->open(ep.protocol());
            }
        } else {
            auto addr = asio::ip::make_address(host, ec);
            if (ec) {
                tcp::resolver r(im.ioc);
                auto res = r.resolve(host, port);
                if (res.empty()) throw std::runtime_error("cannot resolve " + host);
                ep = *res.begin();
            } else {
                ep = tcp::endpoint(addr, static_cast<std::uint16_t>(p));
            }
            im.tcp_acc->open(ep.protocol());
        }
        im.tcp_acc->set_option(asio::socket_base::reuse_address(true));
        im.tcp_acc->bind(ep);
        im.tcp_acc->listen();
        im.port = im.tcp_acc->local_endpoint().port();
        im.accept_tcp();
    }
    im.thread = std::thread([&im] { im.ioc.run(); });
}

void WsListener::stop() {
    auto& im = *impl_;
    if (!im.thread.joinable()) return;
    asio::post(im.ioc, [&im] {
        error_code ig;
        {
            std::lock_guard lock(im.notifications->mu);
            im.notifications->release = {};
        }
        im.work.reset();
        if (im.tcp_acc) im.tcp_acc->close(ig);
        if (im.unix_acc) im.unix_acc->close(ig);
    });
    im.thread.join();
}

std::uint16_t WsListener::port() const { return impl_->port; }

// ------------------------------------------------------------------ dialer --

DialResult ws_dial(const std::string& url, std::chrono::milliseconds timeout) {
    DialResult out;
    auto u = net::Url::parse(url);
    if (!u || (u->scheme != "ws" && u->scheme != "wss") || u->host.empty()) {
        out.error = "dial failed: malformed ws or wss URL";
        return out;
    }
    auto run = [&](auto conn) {
        conn->start_thread();
        auto st = std::make_shared<typename decltype(conn)::element_type::DialState>();
        auto f = st->done.get_future();
        conn->client_handshake(*u, timeout, st);
        if (f.wait_for(timeout + std::chrono::seconds(1)) != std::future_status::ready) {
            out.error = "dial failed: i/o timeout";
            conn->close();
            return;
        }
        if (!st->error.empty()) {
            out.error = st->error;
            out.http_status = st->status;
            return;
        }
        out.conn = conn;
    };
    if (u->scheme == "wss") {
        auto ctx = std::make_shared<ssl::context>(ssl::context::tls_client);
        ctx->set_default_verify_paths();
        error_code ig;
        const auto roots = resources::ca_certificates;
        ctx->add_certificate_authority(asio::buffer(roots.data(), roots.size()), ig);
        {
            std::lock_guard lk(g_trust_mu);
            for (const auto& pem : g_extra_pem) ctx->add_certificate_authority(asio::buffer(pem), ig);
        }
        run(std::make_shared<BeastConn<TlsLayer>>(ctx));
    } else {
        run(std::make_shared<BeastConn<TcpLayer>>(nullptr));
    }
    return out;
}

}  // namespace ms::service
