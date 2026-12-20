#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <mutex>
#include <thread>

#include "proxy/encoding.hpp"
#include "proxy/h3_tunnel.hpp"
#include "proxy/trusttunnel_pool.hpp"
#include "proxy/xhttp_h3.hpp"

namespace ms::proxy::trusttunnel {

// Owns the QUIC connection and all its streams on one thread. Requests
// buffer only a bounded amount of DATA and never block one another on
// stream-level flow control; QUIC itself keeps the wire offsets.
class H3Session : public std::enable_shared_from_this<H3Session> {
    friend class Pool<H3Session>;
    using Lock = std::unique_lock<std::mutex>;
    static constexpr auto kCheck = std::chrono::seconds(7);
    static constexpr auto kIdle = std::chrono::seconds(30);
    static constexpr std::uint64_t kCancelled = 0x10c, kGoAway = 0x7;
    static constexpr std::size_t kLimit = 64 << 10;

    struct Cursor {
        std::uint64_t type = 0, left = 0;
        bool ready = false;
        bool header(std::string& bytes) {
            if (ready) return true;
            std::size_t off = 0;
            if (!get_quic_varint(bytes, off, type) || !get_quic_varint(bytes, off, left)) return false;
            bytes.erase(0, off);
            ready = true;
            return true;
        }
    };
    struct Request {
        StreamPtr stream;
        std::int64_t id = -1;
        std::string address, raw, input, output;
        std::size_t offset = 0;
        Cursor cursor;
        int status = 0;
        bool cancelled = false, interrupted = false, writing = false, eof = false;
        bool health = false, attempted = false;
        std::exception_ptr error;
    };
    struct Uni {
        StreamPtr stream;
        std::optional<std::uint64_t> type;
        std::string bytes;
    };

    class Tunnel final : public net::Stream {
    public:
        Tunnel(std::shared_ptr<H3Session> session, std::shared_ptr<Request> request)
            : session_(std::move(session)), request_(std::move(request)) {}
        ~Tunnel() override { close(); }
        std::size_t read_some(void* p, std::size_t n, Deadline dl) override {
            return session_->read(*request_, p, n, dl);
        }
        void write_all(const void* p, std::size_t n, Deadline dl) override {
            session_->write(*request_, p, n, dl);
        }
        void close() override {
            std::lock_guard lock(session_->mu_);
            session_->cancel(*request_);
        }
        void interrupt() override {
            std::lock_guard lock(session_->mu_);
            request_->interrupted = true;
            session_->cv_.notify_all();
        }
        std::string remote_address() const override { return request_->address; }

    private:
        std::shared_ptr<H3Session> session_;
        std::shared_ptr<Request> request_;
    };

public:
    class Unprocessed final : public NetError {
    public:
        Unprocessed() : NetError(Kind::Closed, "trusttunnel h3: CONNECT not processed") {}
    };

    H3Session(QuicPtr q, std::string agent, std::string auth, bool health, Deadline dl)
        : q_(std::move(q)), agent_(std::move(agent)), auth_(std::move(auth)), health_(health) {
        h3::open_control(*q_, {}, dl);
        worker_ = std::thread([this] { run(); });
    }
    ~H3Session() {
        {
            std::lock_guard lock(mu_);
            stopped_ = true;
        }
        worker_.join();
    }
    struct Load { std::size_t active; bool stopped, draining; };
    Load load() {
        std::lock_guard lock(mu_);
        return {active_, stopped_, draining_};
    }
    std::shared_ptr<Request> start(const std::string& authority, const std::string& agent, Deadline dl) {
        Lock lock(mu_);
        if (net::Clock::now() >= dl) timeout();
        if (stopped_ || draining_) throw Unprocessed();
        return submit(authority, agent, false);
    }
    StreamPtr finish(const std::shared_ptr<Request>& r, Deadline dl) {
        Lock lock(mu_);
        try {
            wait(lock, dl, [&] { return stopped_ || ended(*r) || r->status >= 200 || rejected(*r); });
            if (r->status >= 200 && r->status != 200)
                fail("unexpected status code: " + std::to_string(r->status));
            if (r->status == 0 && ((!r->attempted && stopped_) || rejected(*r))) throw Unprocessed();
            if (r->error) std::rethrow_exception(r->error);
            if (r->status != 200 || r->cancelled || (stopped_ && !r->eof && r->input.empty())) closed();
            return std::make_unique<Tunnel>(shared_from_this(), r);
        } catch (...) {
            cancel(*r);
            throw;
        }
    }

private:
    [[noreturn]] static void closed() { throw NetError(NetError::Kind::Closed, "trusttunnel h3: stream closed"); }
    [[noreturn]] static void timeout() { throw NetError(NetError::Kind::Timeout, "trusttunnel h3: deadline exceeded"); }
    template<class Pred>
    void wait(Lock& lock, Deadline dl, Pred pred) {
        if (!cv_.wait_until(lock, dl, pred)) timeout();
    }
    static bool ended(const Request& r) { return r.cancelled || r.eof || r.error; }
    bool rejected(const Request& r) const {
        return draining_ && goaway_id_ && (r.id < 0 || static_cast<std::uint64_t>(r.id) >= *goaway_id_);
    }
    std::shared_ptr<Request> submit(const std::string& authority, const std::string& agent, bool is_health) {
        auto r = std::make_shared<Request>();
        r->health = is_health;
        r->output = h3::frame(h3::kFrameHeaders, h3::literal_headers({
            {":method", "CONNECT"}, {":authority", authority}, {"user-agent", agent}, {"proxy-authorization", auth_}}));
        requests_.push_back(r);
        if (!is_health) ++active_;
        return r;
    }
    void cancel(Request& r) {
        if (r.cancelled) return;
        r.cancelled = true;
        if (!r.health) {
            --active_;
            last_use_ = net::Clock::now();
        }
        cv_.notify_all();
    }

    std::size_t read(Request& r, void* p, std::size_t n, Deadline dl) {
        if (!n) return 0;
        Lock lock(mu_);
        wait(lock, dl, [&] { return stopped_ || ended(r) || r.interrupted || !r.input.empty(); });
        if (r.interrupted) {
            r.interrupted = false;
            throw NetError(NetError::Kind::Timeout, "trusttunnel h3: interrupted");
        }
        if (r.cancelled) closed();
        if (r.input.empty()) {
            if (r.error) std::rethrow_exception(r.error);
            if (r.eof) return 0;
            closed();
        }
        n = r.input.copy(static_cast<char*>(p), n);
        r.input.erase(0, n);
        return n;
    }
    void write(Request& r, const void* p, std::size_t n, Deadline dl) {
        if (!n) return;
        Lock lock(mu_);
        const auto gone = [&] { return stopped_ || r.cancelled || r.error; };
        wait(lock, dl, [&] { return gone() || !r.writing; });
        if (gone()) closed();
        if (net::Clock::now() >= dl) timeout();
        r.writing = true;
        try {
            const char* data = static_cast<const char*>(p);
            while (n) {
                const auto amount = std::min(n, kLimit);
                r.output = h3::frame(h3::kFrameData, {data, amount});
                wait(lock, dl, [&] { return gone() || r.output.empty(); });
                if (gone()) closed();
                data += amount;
                n -= amount;
            }
            r.writing = false;
            cv_.notify_all();
        } catch (...) {
            // A partially submitted DATA frame is not replayable.
            cancel(r);
            throw;
        }
    }

    // Called only on the worker with buffered data (or a terminal state).
    // Retain partial varints and frames across QUIC packets.
    std::size_t recv_ready(net::Stream& s, std::string& into) {
        const auto available = q_->buffered(s);
        if (!available) return 0;
        char buf[8192];
        const auto got = s.read_some(buf, std::min(available, sizeof buf), net::after_ms(100));
        if (got) into.append(buf, got);
        return got;
    }

    void parse_response(Request& r) {
        while (r.cursor.header(r.raw)) {
            auto& c = r.cursor;
            if (c.type == h3::kFrameHeaders && r.status == 0) {
                if (c.left > kLimit) fail("trusttunnel h3: oversized response headers");
                if (r.raw.size() < c.left) return;
                const auto status = xhttp::h3::decode_status(std::string_view(r.raw).substr(0, c.left));
                if (status < 100 || status > 599) fail("trusttunnel h3: invalid response status");
                if (status >= 200) {
                    r.status = status;
                    if (status == 200 && !r.health) next_check_ = net::Clock::now() + kCheck;
                }
                r.raw.erase(0, static_cast<std::size_t>(c.left));
                c.ready = false;
                if (r.status && (r.status != 200 || r.health)) return;
            } else {
                auto n = static_cast<std::size_t>(std::min<std::uint64_t>(c.left, r.raw.size()));
                if (c.type == h3::kFrameData) {
                    if (!r.status) fail("trusttunnel h3: DATA before the response");
                    n = std::min(n, kLimit - r.input.size());
                    r.input.append(r.raw, 0, n);
                }
                c.left -= n;
                r.raw.erase(0, n);
                if (c.left) return;
                c.ready = false;
            }
        }
    }

    void control_frame(std::uint64_t type, std::string_view value) {
        if (!settings_seen_ && type != h3::kFrameSettings) fail("trusttunnel h3: missing SETTINGS");
        if (type == h3::kFrameSettings) {
            if (settings_seen_) fail("trusttunnel h3: duplicate SETTINGS");
            settings_seen_ = true;
        } else if (type == kGoAway) {
            std::size_t off = 0;
            std::uint64_t id;
            if (!get_quic_varint(value, off, id) || off != value.size() || (id & 3) ||
                (goaway_id_ && id > *goaway_id_))
                fail("trusttunnel h3: invalid GOAWAY");
            goaway_id_ = id;
            draining_ = true;
        }
    }
    void parse_control(std::string& bytes) {
        for (;;) {
            std::size_t off = 0;
            std::uint64_t type, len;
            if (!get_quic_varint(bytes, off, type) || !get_quic_varint(bytes, off, len)) return;
            if (len > kLimit) fail("trusttunnel h3: oversized control frame");
            if (bytes.size() - off < len) return;
            control_frame(type, std::string_view(bytes).substr(off, len));
            bytes.erase(0, off + static_cast<std::size_t>(len));
        }
    }
    bool unidirectional() {
        while (auto s = q_->try_accept_uni_stream()) unis_.push_back({std::move(s), {}, {}});
        bool progress = false;
        for (auto it = unis_.begin(); it != unis_.end();) {
            auto& u = *it;
            if (!q_->buffered(*u.stream)) {
                ++it;
                continue;
            }
            progress = true;
            if (!recv_ready(*u.stream, u.bytes)) {
                if (u.type && (*u.type == 0 || *u.type == 2 || *u.type == 3))
                    fail("trusttunnel h3: peer closed a critical stream");
                q_->release_stream(*u.stream, std::nullopt);
                it = unis_.erase(it);
                continue;
            }
            if (!u.type) {
                std::size_t off = 0;
                std::uint64_t type;
                if (get_quic_varint(u.bytes, off, type)) {
                    u.type = type;
                    u.bytes.erase(0, off);
                    if (type == 1) fail("trusttunnel h3: unsolicited push stream");
                    if (type == 0 || type == 2 || type == 3) {
                        if (seen_[type]) fail("trusttunnel h3: duplicate critical stream");
                        seen_[type] = true;
                    }
                }
            }
            if (u.type) {
                if (*u.type == 0) parse_control(u.bytes);
                else u.bytes.clear();  // no dynamic QPACK entries or client push
            }
            ++it;
        }
        return progress;
    }
    void maintain() {
        const auto now = net::Clock::now();
        if (probe_ && (probe_->status || ended(*probe_) || now >= probe_deadline_)) {
            if (probe_->status == 200) last_use_ = now;
            if (!probe_->status && !ended(*probe_) && now >= probe_deadline_ && probe_->attempted) draining_ = true;
            cancel(*probe_);
            probe_.reset();
            next_check_ = now + kCheck;
        }
        if (!probe_ && health_ && !draining_ && now >= next_check_) {
            probe_ = submit("_check", agent_, true);
            probe_deadline_ = now + kCheck;
        }
    }
    void release(Request& r) {
        if (!r.stream) return;
        q_->release_stream(*r.stream, kCancelled);
        r.stream.reset();
    }

    void run() noexcept {
        try {
            Lock lock(mu_);
            while (!stopped_) {
                maintain();
                if (requests_.empty() && (draining_ || net::Clock::now() - last_use_ >= kIdle)) break;
                bool progress = unidirectional(), paced = false;
                for (auto it = requests_.begin(); it != requests_.end();) {
                    auto& r = **it;
                    if (r.cancelled) {
                        release(r);
                        it = requests_.erase(it);
                        continue;
                    }
                    ++it;
                    if (rejected(r) && !r.status) {
                        release(r);
                        continue;
                    }
                    if (r.error) continue;
                    try {
                        if (!r.stream) {
                            r.stream = q_->try_open_bidi(net::after_ms(100));
                            if (!r.stream) continue;
                            r.id = q_->stream_id(*r.stream);
                            r.address = r.stream->remote_address();
                            progress = true;
                        }
                        for (int batch = 0; batch < 24 && !r.output.empty(); ++batch) {
                            r.attempted = true;
                            const auto wrote = q_->write_some_bidi(*r.stream, std::string_view(r.output).substr(r.offset),
                                                                   r.health, net::after_ms(100));
                            paced |= wrote.wait_for_io;
                            r.offset += wrote.bytes;
                            progress |= wrote.bytes != 0;
                            if (r.offset == r.output.size()) {
                                r.output.clear();
                                r.offset = 0;
                            }
                            if (!wrote.bytes) break;
                        }
                        if (!r.eof && (!r.status || (r.status == 200 && !r.health))) {
                            parse_response(r);
                            if (r.input.size() < kLimit && q_->buffered(*r.stream) &&
                                (!r.status || (r.status == 200 && !r.health))) {
                                if (!recv_ready(*r.stream, r.raw)) {
                                    if (r.cursor.ready || !r.raw.empty()) fail("trusttunnel h3: truncated response");
                                    r.eof = true;
                                } else {
                                    parse_response(r);
                                }
                                progress = true;
                            }
                        }
                    } catch (...) {
                        if (!q_->alive()) throw;
                        r.error = std::current_exception();
                        release(r);
                    }
                }
                cv_.notify_all();
                lock.unlock();
                // When stream write hit pacing, wait without a control-only
                // flush which could consume the send opportunity.
                try {
                    const auto dl = net::after_ms(progress ? 1 : 10);
                    if (paced) q_->wait_io_only(dl);
                    else q_->poll(dl);
                } catch (const NetError& e) {
                    if (!e.timeout() || !q_->alive()) throw;
                }
                lock.lock();
            }
        } catch (...) {
            // Terminal QUIC/control failure retires this connection only.
        }
        try { q_->close(); } catch (...) {}
        std::lock_guard lock(mu_);
        stopped_ = true;
        cv_.notify_all();
    }

    QuicPtr q_;
    const std::string agent_, auth_;
    const bool health_;
    std::vector<std::shared_ptr<Request>> requests_;
    std::vector<Uni> unis_;
    std::shared_ptr<Request> probe_;
    std::optional<std::uint64_t> goaway_id_;
    Deadline last_use_ = net::Clock::now(), next_check_ = last_use_ + kCheck, probe_deadline_{};
    std::size_t active_ = 0;
    bool stopped_ = false, draining_ = false, settings_seen_ = false, seen_[4]{};
    std::mutex mu_;
    std::condition_variable cv_;
    std::thread worker_;
};

using H3Pool = Pool<H3Session>;

}  // namespace ms::proxy::trusttunnel
