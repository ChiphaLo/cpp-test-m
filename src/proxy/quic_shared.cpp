#include "proxy/quic_shared.hpp"

#include <algorithm>
#include <cstring>
#include <string>

namespace ms::proxy {

namespace {

using namespace std::chrono_literals;
// How long a reader drives the session before letting another stream in.
constexpr auto kTurn = 20ms;
// The most a reader takes from the session in one turn.
constexpr std::size_t kBatch = 256 << 10;
constexpr auto kNudge = 100us;

class SharedStream final : public net::Stream {
public:
    SharedStream(std::shared_ptr<SharedQuic> c, StreamPtr s) : c_(std::move(c)), s_(std::move(s)) {}
    ~SharedStream() override { SharedStream::close(); }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        if (pos_ < len_) return take(buf, n);
        for (;;) {
            if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "quic: read interrupted");
            const auto lk = c_->lock(dl);
            if (!s_) throw NetError(NetError::Kind::Closed, "quic: stream closed");
            try {
                // Take everything this stream has buffered in one turn, so
                // the other streams wait once per batch and not per read.
                if (!local_) local_.reset(new char[kBatch]);  // uninitialized: filled by reads
                pos_ = len_ = 0;
                std::size_t got = s_->read_some(local_.get(), kBatch, std::min(dl, net::Clock::now() + kTurn));
                while (got && got < kBatch) {
                    const auto more = c_->session().buffered(*s_);
                    if (!more || more == SIZE_MAX) break;
                    const auto k = s_->read_some(local_.get() + got, std::min(more, kBatch - got), dl);
                    if (!k) break;
                    got += k;
                }
                len_ = got;
                if (!got) return 0;
                // The reads above returned flow-control credit, and packets
                // may be waiting: send ACKs and window updates now instead of
                // when some stream next runs dry (quic-go's run loop does).
                try {
                    c_->session().poll(net::Clock::now() + kNudge);
                } catch (const NetError& e) {
                    if (!e.timeout()) c_->mark_broken();
                }
                return take(buf, n);
            } catch (const NetError& e) {
                pos_ = len_ = 0;
                if (e.timeout() && net::Clock::now() < dl) continue;
                if (!c_->session().alive()) c_->mark_broken();
                throw;
            }
        }
    }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const auto lk = c_->lock(dl);
        if (!s_) throw NetError(NetError::Kind::Closed, "quic: stream closed");
        try {
            s_->write_all(buf, n, dl);
        } catch (const NetError&) {
            if (!c_->session().alive()) c_->mark_broken();
            throw;
        }
    }
    void close() override {
        if (!s_) return;
        try {
            const auto lk = c_->lock();
            // As quic-go's Stream.CancelRead(0) and Close(): STOP_SENDING
            // and FIN, returning unread credit to the connection.
            if (c_->session().alive()) {
                c_->session().release_stream_read(*s_, 0);
                c_->session().finish_stream(*s_, net::Clock::now() + kTurn);
            }
        } catch (...) {
            // Best effort; the connection's state is unaffected.
        }
        s_->close();
        s_.reset();
    }
    std::string remote_address() const override { return s_ ? s_->remote_address() : std::string(); }
    void interrupt() override {
        interrupted_ = true;
        c_->session().wake();
    }

private:
    std::size_t take(void* buf, std::size_t n) {
        const auto k = std::min(n, len_ - pos_);
        std::memcpy(buf, local_.get() + pos_, k);
        pos_ += k;
        return k;
    }

    std::shared_ptr<SharedQuic> c_;
    StreamPtr s_;
    std::unique_ptr<char[]> local_;
    std::size_t pos_ = 0, len_ = 0;
    std::atomic<bool> interrupted_{false};
};

}  // namespace

SharedQuic::SharedQuic(QuicPtr q, std::chrono::milliseconds keep_alive) : q_(std::move(q)) {
    if (keep_alive.count() <= 0) return;
    const auto interval = xhttp::ConnectionTimer::sample_interval(keep_alive);
    timer_.start(net::after(interval), [this, interval]() -> std::optional<Deadline> {
        try {
            const auto lk = lock(net::after_ms(20));
            if (!usable()) return std::nullopt;
            try {
                q_->poll(net::after_ms(5));
            } catch (const NetError& e) {
                if (!e.timeout()) {
                    broken_ = true;
                    return std::nullopt;
                }
            }
        } catch (const NetError&) {
            // A stream holds the session and drives the same timers.
        }
        return net::after(interval);
    });
}

SharedQuic::~SharedQuic() {
    timer_.stop();
    if (q_) q_->close();
}

StreamPtr SharedQuic::open(Deadline dl) {
    for (;;) {
        const auto lk = lock(dl);
        if (!usable()) throw NetError(NetError::Kind::Closed, "quic: connection closed");
        try {
            if (auto s = q_->try_open_bidi(dl)) return std::make_unique<SharedStream>(shared_from_this(), std::move(s));
            // Out of stream credit: run the connection until MAX_STREAMS.
            q_->poll(std::min(dl, net::Clock::now() + kTurn));
        } catch (const NetError& e) {
            if (e.timeout() && net::Clock::now() < dl) continue;
            if (!q_->alive()) broken_ = true;
            throw;
        }
    }
}

}  // namespace ms::proxy
