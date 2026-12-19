#pragma once

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <string_view>
#include <thread>

#include "proxy/base.hpp"

namespace ms::proxy::trusttunnel {

// The transport is owned by the session, not by any CONNECT. Only the
// worker performs TLS I/O. A session mutex protects nghttp2 and all request
// state, and is never held across a network read or write.
class H2Session : public std::enable_shared_from_this<H2Session> {
    friend class H2Pool;
    using Clock = net::Clock;
    using Lock = std::unique_lock<std::mutex>;
    static constexpr auto kIdle = std::chrono::seconds(30);
    static constexpr auto kCheck = std::chrono::seconds(7);
    struct Request {
        std::int32_t id = -1;
        std::string input;
        std::size_t input_pos = 0;
        std::string_view output;  // borrowed from the waiting writer
        std::uint64_t flush_batch = 0;
        bool finished = false, cancelled = false, interrupted = false, remote_end = false;
        bool submitted = false, writing = false, health = false;
        std::uint32_t error = NGHTTP2_NO_ERROR;
        int status = 0, header_status = 0;
    };

    class Tunnel final : public net::Stream {
    public:
        Tunnel(std::shared_ptr<H2Session> s, std::shared_ptr<Request> r)
            : session_(std::move(s)), request_(std::move(r)) {}
        ~Tunnel() override { close(); }
        std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
            return session_->read(*request_, buf, n, dl);
        }
        void write_all(const void* buf, std::size_t n, Deadline dl) override {
            session_->write(*request_, buf, n, dl);
        }
        void close() override { session_->cancel(*request_); }
        void interrupt() override {
            std::lock_guard lock(session_->mu_);
            request_->interrupted = true;
            session_->cv_.notify_all();
        }
        std::string remote_address() const override { return session_->address_; }

    private:
        std::shared_ptr<H2Session> session_;
        std::shared_ptr<Request> request_;
    };

public:
    // Retry only if the peer could not have processed the CONNECT. A TLS
    // write can fail after a partial send, so submitted is set before I/O.
    class Unprocessed final : public NetError {
    public:
        Unprocessed() : NetError(Kind::Closed, "trusttunnel h2: CONNECT not processed") {}
    };

    H2Session(StreamPtr tls, std::string check_agent, std::string authorization, bool health_check)
        : tls_(std::move(tls)), address_(tls_->remote_address()), agent_(std::move(check_agent)),
          auth_(std::move(authorization)), health_check_(health_check) {
        nghttp2_session_callbacks* cb = nullptr;
        check(nghttp2_session_callbacks_new(&cb));
        const auto cb_guard = std::unique_ptr<nghttp2_session_callbacks, decltype(&nghttp2_session_callbacks_del)>(
            cb, nghttp2_session_callbacks_del);
        nghttp2_session_callbacks_set_on_header_callback(cb, &on_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(cb, &on_frame);
        nghttp2_session_callbacks_set_on_frame_send_callback(cb, &on_send);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, &on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(cb, &on_close);
        nghttp2_option* opt = nullptr;
        check(nghttp2_option_new(&opt));
        const auto opt_guard = std::unique_ptr<nghttp2_option, decltype(&nghttp2_option_del)>(opt, nghttp2_option_del);
        nghttp2_option_set_no_auto_window_update(opt, 1);
        nghttp2_session* s = nullptr;
        check(nghttp2_session_client_new2(&s, cb, this, opt));
        h2_.reset(s);
        nghttp2_settings_entry settings[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                             {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 256 << 10}};
        check(nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, settings, 2));
        check(nghttp2_session_set_local_window_size(s, NGHTTP2_FLAG_NONE, 0, 4 << 20));
        worker_ = std::thread([this] { run(); });
    }

    ~H2Session() {
        {
            std::lock_guard lock(mu_);
            stopped_ = true;
            wake_worker();
        }
        worker_.join();
    }

    struct Load {
        std::size_t active;
        bool stopped, draining;
    };
    Load load() {
        std::lock_guard lock(mu_);
        return {active_, stopped_, draining_};
    }

    std::shared_ptr<Request> start(const std::string& authority, const std::string& agent, Deadline dl) {
        Lock lock(mu_);
        if (Clock::now() >= dl) timeout();
        if (stopped_ || draining_) throw Unprocessed();
        auto r = submit(authority, agent, false);
        wake_worker();
        return r;
    }

    StreamPtr finish(const std::shared_ptr<Request>& r, Deadline dl) {
        Lock lock(mu_);
        try {
            wait(lock, dl, [&] { return stopped_ || r->finished || r->status >= 200 || r->id > last_peer_stream_; });
            if (r->status >= 200 && r->status != 200)
                fail("unexpected status code: " + std::to_string(r->status));
            if (r->status == 0 && ((!r->submitted && stopped_) || r->id > last_peer_stream_ ||
                                   r->error == NGHTTP2_REFUSED_STREAM))
                throw Unprocessed();
            if (r->status != 200 || (r->finished && r->error) ||
                (stopped_ && r->input.empty() && !r->remote_end))
                closed();
            return std::make_unique<Tunnel>(shared_from_this(), r);
        } catch (...) {
            cancel_locked(*r);
            throw;
        }
    }

private:
    static void check(int rc) {
        if (rc < 0) fail(std::string("trusttunnel h2: ") + nghttp2_strerror(rc));
    }
    [[noreturn]] static void closed() {
        throw NetError(NetError::Kind::Closed, "trusttunnel h2: stream or session closed");
    }
    [[noreturn]] static void timeout() {
        throw NetError(NetError::Kind::Timeout, "trusttunnel h2: deadline exceeded");
    }
    template<class Pred>
    void wait(Lock& lock, Deadline dl, Pred ready) {
        if (!cv_.wait_until(lock, dl, ready)) timeout();
    }

    // The next wake is normally a socket interrupt, with a bounded read
    // deadline as a fallback for TLS wrappers that cannot interrupt.
    void wake_worker() noexcept {
        ++changes_;
        if (reading_) {
            try { tls_->interrupt(); } catch (...) {}
        }
    }

    std::shared_ptr<Request> submit(const std::string& authority, const std::string& agent, bool health) {
        const auto id = nghttp2_session_get_next_stream_id(h2_.get());
        if (id > static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max())) {
            draining_ = true;
            throw Unprocessed();
        }
        auto r = std::make_shared<Request>();
        r->id = static_cast<std::int32_t>(id);
        r->health = health;
        auto field = [](std::string_view name, std::string_view value, std::uint8_t flags = NGHTTP2_NV_FLAG_NONE) {
            return nghttp2_nv{reinterpret_cast<std::uint8_t*>(const_cast<char*>(name.data())),
                              reinterpret_cast<std::uint8_t*>(const_cast<char*>(value.data())),
                              name.size(), value.size(), flags};
        };
        nghttp2_nv fields[] = {field(":method", "CONNECT"), field(":authority", authority),
                               field("user-agent", agent), field("proxy-authorization", auth_, NGHTTP2_NV_FLAG_NO_INDEX)};
        nghttp2_data_provider provider{};
        provider.read_callback = &on_body;
        requests_.emplace(r->id, r);
        const auto rc = nghttp2_submit_request(h2_.get(), nullptr, fields, 4, health ? nullptr : &provider, nullptr);
        if (rc < 0) {
            requests_.erase(r->id);
            check(rc);
        }
        if (!health) ++active_;
        return r;
    }

    void consume(const Request& r, std::size_t n) noexcept {
        if (!n || stopped_) return;
        if (r.finished) nghttp2_session_consume_connection(h2_.get(), n);
        else nghttp2_session_consume(h2_.get(), r.id, n);
    }

    std::size_t read(Request& r, void* buf, std::size_t n, Deadline dl) {
        if (!n) return 0;
        Lock lock(mu_);
        wait(lock, dl, [&] {
            return r.interrupted || stopped_ || r.cancelled || r.finished || r.remote_end || !r.input.empty();
        });
        if (r.interrupted) {
            r.interrupted = false;
            throw NetError(NetError::Kind::Timeout, "trusttunnel h2: interrupted");
        }
        if (r.cancelled) closed();
        if (r.input.empty()) {
            if (r.error || (stopped_ && !r.remote_end)) closed();
            return 0;
        }
        n = std::min(n, r.input.size() - r.input_pos);
        std::memcpy(buf, r.input.data() + r.input_pos, n);
        r.input_pos += n;
        if (r.input_pos == r.input.size()) {
            r.input.clear();
            r.input_pos = 0;
        }
        consume(r, n);
        wake_worker();
        return n;
    }

    void write(Request& r, const void* buf, std::size_t n, Deadline dl) {
        if (!n) return;
        Lock lock(mu_);
        const auto ended = [&] { return stopped_ || r.finished || r.cancelled; };
        wait(lock, dl, [&] { return ended() || !r.writing; });
        if (ended()) closed();
        if (Clock::now() >= dl) timeout();
        r.writing = true;
        r.output = {static_cast<const char*>(buf), n};
        // Before the first DATA callback, the provider isn't yet deferred.
        nghttp2_session_resume_data(h2_.get(), r.id);
        wake_worker();
        try {
            wait(lock, dl, [&] { return ended() || (r.output.empty() && r.flush_batch <= sent_batch_); });
            if (ended()) closed();
            r.writing = false;
            cv_.notify_all();
        } catch (...) {
            // A partial write cannot safely be retried on this request.
            cancel_locked(r);
            throw;
        }
    }

    void cancel(Request& r) noexcept {
        std::lock_guard lock(mu_);
        cancel_locked(r);
    }

    void cancel_locked(Request& r) noexcept {
        if (r.cancelled) return;
        consume(r, r.input.size() - r.input_pos);
        if (!r.health && !r.finished) {
            --active_;
            last_use_ = Clock::now();
        }
        r.cancelled = true;
        r.input.clear();
        r.input_pos = 0;
        r.output = {};
        if (!stopped_ && !r.finished) nghttp2_submit_rst_stream(h2_.get(), NGHTTP2_FLAG_NONE, r.id, NGHTTP2_CANCEL);
        wake_worker();
        cv_.notify_all();
    }

    bool maintain() {
        const auto now = Clock::now();
        if (check_request_) {
            if (check_request_->finished || check_request_->status >= 200 || now >= check_deadline_) {
                if (check_request_->status == 200) last_use_ = now;
                // A timed-out health probe retires the connection from new
                // dials, without resetting existing application streams.
                if (!check_request_->finished && check_request_->status == 0 && now >= check_deadline_ &&
                    check_request_->submitted)
                    draining_ = true;
                cancel_locked(*check_request_);
                check_request_.reset();
                next_check_ = now + kCheck;
            }
        }
        if (requests_.empty() && (draining_ || now - last_use_ >= kIdle)) return false;
        if (!check_request_ && health_check_ && !draining_ && now >= next_check_) {
            try {
                check_request_ = submit("_check", agent_, true);
                check_deadline_ = now + kCheck;
            } catch (const Unprocessed&) {
                // Exhausted stream IDs: existing streams can still finish.
            }
        }
        return true;
    }

    void run() noexcept {
        try {
            Lock lock(mu_);
            while (!stopped_ && maintain()) {
                std::string out;
                const auto changes_at_send = changes_;
                ++batch_;
                while (out.size() < 64 * 1024) {
                    const std::uint8_t* data = nullptr;
                    const auto n = nghttp2_session_mem_send(h2_.get(), &data);
                    if (n < 0) check(static_cast<int>(n));
                    if (!n) break;
                    out.append(reinterpret_cast<const char*>(data), static_cast<std::size_t>(n));
                }
                if (out.empty() && !nghttp2_session_want_read(h2_.get()) && !nghttp2_session_want_write(h2_.get()))
                    break;
                if (!out.empty()) {
                    lock.unlock();
                    tls_->write_all(out, net::after_ms(2000));
                    lock.lock();
                }
                sent_batch_ = batch_;
                cv_.notify_all();
                if (stopped_) break;
                if (out.size() < 64 * 1024 && changes_at_send != changes_) continue;

                char bytes[32768];
                reading_ = true;
                lock.unlock();
                std::size_t got;
                try {
                    got = tls_->read_some(bytes, sizeof bytes, net::after_ms(out.size() >= 64 * 1024 ? 1 : 250));
                } catch (const NetError& e) {
                    if (!e.timeout()) throw;
                    lock.lock();
                    reading_ = false;
                    continue;
                }
                lock.lock();
                reading_ = false;
                if (!got) break;
                const auto rc = nghttp2_session_mem_recv(h2_.get(), reinterpret_cast<const std::uint8_t*>(bytes), got);
                if (rc < 0) check(static_cast<int>(rc));
                cv_.notify_all();
            }
        } catch (...) {
            // Failure of the physical transport affects all pending streams
            // but does not prevent the pool from establishing a replacement.
        }
        {
            std::lock_guard lock(mu_);
            reading_ = false;
            stopped_ = true;
            cv_.notify_all();
        }
        try { tls_->close(); } catch (...) {}
    }

    Request* request(std::int32_t id) {
        const auto it = requests_.find(id);
        return it == requests_.end() ? nullptr : it->second.get();
    }

    static int on_header(nghttp2_session*, const nghttp2_frame* f, const std::uint8_t* k, std::size_t kn,
                         const std::uint8_t* v, std::size_t vn, std::uint8_t, void* user) {
        if (auto* r = static_cast<H2Session*>(user)->request(f->hd.stream_id);
            r && r->status < 200 && kn == 7 && std::memcmp(k, ":status", 7) == 0 &&
            vn == 3 && v[0] >= '1' && v[0] <= '9' && v[1] >= '0' && v[1] <= '9' && v[2] >= '0' && v[2] <= '9') {
            r->header_status = (v[0] - '0') * 100 + (v[1] - '0') * 10 + v[2] - '0';
        }
        return 0;
    }

    static int on_frame(nghttp2_session*, const nghttp2_frame* f, void* user) {
        auto* self = static_cast<H2Session*>(user);
        if (f->hd.type == NGHTTP2_GOAWAY) {
            self->draining_ = true;
            self->last_peer_stream_ = std::min(self->last_peer_stream_, f->goaway.last_stream_id);
        }
        if (f->hd.type == NGHTTP2_DATA || f->hd.type == NGHTTP2_HEADERS) {
            if (auto* r = self->request(f->hd.stream_id)) {
                if (f->hd.flags & NGHTTP2_FLAG_END_STREAM) r->remote_end = true;
                if (f->hd.type == NGHTTP2_HEADERS && r->header_status >= 200 && r->status == 0) {
                    r->status = r->header_status;
                    if (r->status == 200 && !r->health) self->next_check_ = Clock::now() + kCheck;
                }
                r->header_status = 0;
            }
        }
        return 0;
    }

    static int on_send(nghttp2_session*, const nghttp2_frame* f, void* user) {
        if (f->hd.type == NGHTTP2_HEADERS) {
            if (auto* r = static_cast<H2Session*>(user)->request(f->hd.stream_id)) r->submitted = true;
        }
        return 0;
    }

    static int on_data(nghttp2_session* h, std::uint8_t, std::int32_t id, const std::uint8_t* data,
                       std::size_t n, void* user) {
        try {
            if (auto* r = static_cast<H2Session*>(user)->request(id); r && !r->cancelled) {
                if (r->input_pos && r->input_pos >= r->input.size() / 2) {
                    r->input.erase(0, r->input_pos);
                    r->input_pos = 0;
                }
                r->input.append(reinterpret_cast<const char*>(data), n);
            } else {
                nghttp2_session_consume(h, id, n);
            }
            return 0;
        } catch (...) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
    }

    static int on_close(nghttp2_session*, std::int32_t id, std::uint32_t err, void* user) {
        auto* self = static_cast<H2Session*>(user);
        if (auto* r = self->request(id)) {
            r->finished = true;
            r->error = err;
            if (!r->health && !r->cancelled) {
                --self->active_;
                self->last_use_ = Clock::now();
            }
            self->requests_.erase(id);
        }
        return 0;
    }

    static ssize_t on_body(nghttp2_session*, std::int32_t id, std::uint8_t* dest, std::size_t n, std::uint32_t*,
                           nghttp2_data_source*, void* user) {
        auto* self = static_cast<H2Session*>(user);
        auto* r = self->request(id);
        if (!r || r->output.empty() || r->cancelled) return NGHTTP2_ERR_DEFERRED;
        n = std::min(n, r->output.size());
        std::memcpy(dest, r->output.data(), n);
        r->output.remove_prefix(n);
        r->flush_batch = self->batch_;
        return static_cast<ssize_t>(n);
    }

    StreamPtr tls_;
    const std::string address_, agent_, auth_;
    const bool health_check_;
    std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)> h2_{nullptr, nghttp2_session_del};
    std::map<std::int32_t, std::shared_ptr<Request>> requests_;
    std::shared_ptr<Request> check_request_;
    Deadline last_use_ = Clock::now(), next_check_ = last_use_ + kCheck, check_deadline_{};
    std::size_t active_ = 0;
    std::int32_t last_peer_stream_ = std::numeric_limits<std::int32_t>::max();
    std::uint64_t batch_ = 0, sent_batch_ = 0, changes_ = 0;
    bool stopped_ = false, draining_ = false, reading_ = false;
    std::mutex mu_;
    std::condition_variable cv_;
    std::thread worker_;
};

class H2Pool {
public:
    explicit H2Pool(const Opts& o)
        : max_connections_(o.integer("max-connections")), min_streams_(o.integer("min-streams")),
          max_streams_(o.integer("max-streams")) {
        if (max_connections_ == 0 && min_streams_ == 0 && max_streams_ == 0) {
            max_connections_ = 8;
            min_streams_ = 5;
        }
    }

    template<class Connect>
    StreamPtr open(const std::string& authority, const std::string& agent, Deadline dl, Connect connect) {
        for (int attempt = 0;; ++attempt) {
            try {
                return open_once(authority, agent, dl, connect);
            } catch (const H2Session::Unprocessed&) {
                if (attempt || net::Clock::now() >= dl) throw;
            }
        }
    }

private:
    bool reuse(std::size_t connections, std::size_t load) const {
        if (load == 0) return true;
        if (max_connections_ > 0)
            return connections >= static_cast<std::uint64_t>(max_connections_) ||
                   (min_streams_ > 0 && load < static_cast<std::uint64_t>(min_streams_));
        return max_streams_ > 0 && load < static_cast<std::uint64_t>(max_streams_);
    }

    template<class Connect>
    StreamPtr open_once(const std::string& authority, const std::string& agent, Deadline dl, Connect& connect) {
        for (;;) {
            std::shared_ptr<H2Session> best;
            std::size_t best_load = std::numeric_limits<std::size_t>::max();
            std::size_t connections = 0;
            std::vector<std::shared_ptr<H2Session>> retired;
            std::unique_lock lock(mu_);
            if (net::Clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "trusttunnel h2: dial deadline exceeded");
            for (auto it = sessions_.begin(); it != sessions_.end();) {
                const auto load = (*it)->load();
                if (load.stopped) {
                    retired.push_back(std::move(*it));
                    it = sessions_.erase(it);
                    continue;
                }
                // Retain draining sessions until their worker stops, but
                // don't let them tie up a slot needed by a replacement.
                if (!load.draining) {
                    ++connections;
                    if (load.active < best_load) {
                        best = *it;
                        best_load = load.active;
                    }
                }
                ++it;
            }
            if (best && reuse(connections, best_load)) {
                // Reserve the slot while still holding the pool mutex. The
                // response wait will not hold up another dial.
                auto request = best->start(authority, agent, dl);
                lock.unlock();
                return best->finish(request, dl);
            }
            if (opening_) {
                // One pending connection counts as the next pool slot.
                pool_cv_.wait_until(lock, dl, [&] { return !opening_; });
                continue;
            }
            opening_ = true;
            lock.unlock();
            std::shared_ptr<H2Session> fresh;
            std::shared_ptr<H2Session::Request> request;
            try {
                fresh = connect();
                request = fresh->start(authority, agent, dl);
                lock.lock();
                sessions_.push_back(fresh);
            } catch (...) {
                if (!lock.owns_lock()) lock.lock();
                opening_ = false;
                lock.unlock();
                pool_cv_.notify_all();
                throw;
            }
            opening_ = false;
            lock.unlock();
            pool_cv_.notify_all();
            return fresh->finish(request, dl);
        }
    }

    std::int64_t max_connections_, min_streams_, max_streams_;
    bool opening_ = false;
    std::mutex mu_;
    std::condition_variable pool_cv_;
    std::vector<std::shared_ptr<H2Session>> sessions_;
};

}  // namespace ms::proxy::trusttunnel
