#include "proxy/sudoku_mux.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <exception>
#include <limits>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace ms::proxy::sudoku {
namespace {

using namespace std::chrono_literals;

constexpr char kOpen = 1, kData = 2, kClose = 3, kReset = 4;
constexpr std::size_t kHeader = 9, kMaxFrame = 256 * 1024, kSendChunk = 32 * 1024;
constexpr std::size_t kMaxStreamQueue = 4u << 20, kMaxSessionQueue = 32u << 20;

[[noreturn]] void mux_closed() { throw NetError(NetError::Kind::Closed, "sudoku: mux closed"); }
[[noreturn]] void mux_timeout() { throw NetError(NetError::Kind::Timeout, "sudoku: mux deadline"); }

std::string frame(char type, std::uint32_t id, std::string_view data = {}) {
    std::string out;
    out.reserve(kHeader + data.size());
    out += type;
    put_be32(out, id);
    put_be32(out, static_cast<std::uint32_t>(data.size()));
    out += data;
    return out;
}

struct MuxChannel {
    std::uint32_t id = 0;
    std::deque<std::string> data;
    std::size_t buffered = 0, pos = 0;
    bool local_closed = false, remote_fin = false, reset = false, interrupted = false;
};

struct Pending {
    enum class State { Queued, Sending, Done, Cancelled };
    std::string wire;
    Deadline dl;
    State state = State::Queued;
};

struct StopWorker {};

}  // namespace

class MuxSession {
public:
    explicit MuxSession(StreamPtr carrier)
        : carrier_(std::move(carrier)), remote_(carrier_->remote_address()) {
        if (!carrier_->cooperative_reads()) fail("sudoku: mux carrier cannot service writes during reads");
        worker_ = std::thread([this] { run(); });
    }

    ~MuxSession() {
        {
            std::scoped_lock lock(mu_);
            stop_ = true;
        }
        worker_.join();
    }

    bool alive() const {
        std::scoped_lock lock(mu_);
        return !failed_ && next_id_ != std::numeric_limits<std::uint32_t>::max();
    }

    std::shared_ptr<MuxChannel> open(std::string_view destination, Deadline dl) {
        auto channel = std::make_shared<MuxChannel>();
        {
            std::scoped_lock lock(mu_);
            if (failed_) std::rethrow_exception(failed_);
            if (next_id_ == std::numeric_limits<std::uint32_t>::max()) mux_closed();
            channel->id = ++next_id_;
            streams_.emplace(channel->id, channel);
        }
        try {
            send(frame(kOpen, channel->id, destination), dl);
        } catch (...) {
            close(channel);
            throw;
        }
        return channel;
    }

    void write(const std::shared_ptr<MuxChannel>& channel, const void* buf, std::size_t n, Deadline dl) {
        if (n == 0) return;
        auto bytes = std::string_view(static_cast<const char*>(buf), n);
        while (!bytes.empty()) {
            {
                std::scoped_lock lock(mu_);
                if (channel->local_closed || channel->reset) mux_closed();
            }
            auto part = bytes.substr(0, kSendChunk);
            send(frame(kData, channel->id, part), dl);
            bytes.remove_prefix(part.size());
        }
    }

    std::size_t read(const std::shared_ptr<MuxChannel>& channel, void* buf, std::size_t n, Deadline dl) {
        if (n == 0) return 0;
        std::unique_lock lock(mu_);
        if (!cv_.wait_until(lock, dl, [&] {
                return channel->interrupted || channel->local_closed || channel->buffered ||
                       channel->remote_fin || channel->reset || failed_;
            })) mux_timeout();
        if (channel->interrupted) {
            channel->interrupted = false;
            throw NetError(NetError::Kind::Timeout, "sudoku: mux read interrupted");
        }
        if (channel->local_closed || channel->reset) mux_closed();
        if (channel->buffered) {
            auto& front = channel->data.front();
            const auto k = std::min(n, front.size() - channel->pos);
            std::memcpy(buf, front.data() + channel->pos, k);
            channel->pos += k;
            channel->buffered -= k;
            buffered_ -= k;
            if (channel->pos == front.size()) {
                channel->data.pop_front();
                channel->pos = 0;
            }
            return k;
        }
        if (channel->remote_fin) return 0;
        std::rethrow_exception(failed_);
    }

    void interrupt(const std::shared_ptr<MuxChannel>& channel) {
        std::scoped_lock lock(mu_);
        channel->interrupted = true;
        cv_.notify_all();
    }

    void close(const std::shared_ptr<MuxChannel>& channel) {
        {
            std::scoped_lock lock(mu_);
            if (channel->local_closed) return;
            channel->local_closed = true;
            clear_data(*channel);
            streams_.erase(channel->id);
            cv_.notify_all();
            if (channel->reset || failed_) return;
        }
        try {
            send(frame(kClose, channel->id), net::after_ms(250));
        } catch (...) {
        }
    }

    const std::string& remote() const { return remote_; }

private:
    void send(std::string wire, Deadline dl) {
        auto pending = std::make_shared<Pending>();
        pending->wire = std::move(wire);
        pending->dl = dl;
        std::unique_lock lock(mu_);
        if (!cv_.wait_until(lock, dl, [&] { return failed_ || queued_ + pending->wire.size() <= kMaxSessionQueue; }))
            mux_timeout();
        if (failed_) std::rethrow_exception(failed_);
        if (net::Clock::now() >= dl) mux_timeout();
        queued_ += pending->wire.size();
        tx_.push_back(pending);
        if (!cv_.wait_until(lock, dl, [&] { return pending->state == Pending::State::Done || failed_; })) {
            if (pending->state == Pending::State::Queued) pending->state = Pending::State::Cancelled;
            mux_timeout();
        }
        if (pending->state != Pending::State::Done) std::rethrow_exception(failed_);
    }

    void drain() {
        // Only the worker touches the carrier. The callback can run while a
        // read is suspended at TCP; TLS and record write state are independent
        // of the read buffers. Cap each drain to also give reads a turn.
        for (int count = 0; count < 8; ++count) {
            std::shared_ptr<Pending> pending;
            {
                std::scoped_lock lock(mu_);
                if (stop_) throw StopWorker{};
                while (!tx_.empty()) {
                    pending = tx_.front();
                    tx_.pop_front();
                    queued_ -= pending->wire.size();
                    cv_.notify_all();
                    if (pending->state == Pending::State::Queued && net::Clock::now() < pending->dl) {
                        pending->state = Pending::State::Sending;
                        break;
                    }
                    pending.reset();
                }
            }
            if (!pending) {
                if (net::Clock::now() - last_write_ >= 15s) {
                    carrier_->write_all(frame(kData, 0), net::after_ms(3000));
                    last_write_ = net::Clock::now();
                }
                return;
            }
            carrier_->write_all(pending->wire, std::min(pending->dl, net::Clock::now() + 20s));
            last_write_ = net::Clock::now();
            {
                std::scoped_lock lock(mu_);
                pending->state = Pending::State::Done;
                cv_.notify_all();
            }
        }
    }

    void clear_data(MuxChannel& channel) {
        buffered_ -= channel.buffered;
        channel.buffered = 0;
        channel.pos = 0;
        channel.data.clear();
    }

    void receive(char type, std::uint32_t id, std::string_view data) {
        bool reset = type == kOpen;
        {
            std::scoped_lock lock(mu_);
            auto it = streams_.find(id);
            auto* ch = it == streams_.end() ? nullptr : it->second.get();
            switch (type) {
            case kOpen: break;
            case kData:
                if (!ch || ch->remote_fin || data.empty()) return;
                if (ch->buffered + data.size() > kMaxStreamQueue || buffered_ + data.size() > kMaxSessionQueue) {
                    reset = ch->reset = true;
                    clear_data(*ch);
                    streams_.erase(it);
                    break;
                }
                ch->data.emplace_back(data);
                ch->buffered += data.size();
                buffered_ += data.size();
                break;
            case kClose:
                if (ch) ch->remote_fin = true;
                break;
            case kReset:
                if (ch) {
                    ch->reset = true;
                    clear_data(*ch);
                    streams_.erase(it);
                }
                break;
            default: fail("sudoku: invalid mux frame type");
            }
            cv_.notify_all();
        }
        if (reset) {
            carrier_->write_all(frame(kReset, id, type == kOpen ? "unexpected open" : "mux receive queue full") +
                                    frame(kClose, id), net::after_ms(1000));
            last_write_ = net::Clock::now();
        }
    }

    void run() noexcept {
        std::exception_ptr error;
        try {
            char buf[16384];
            std::string wire;
            for (;;) {
                drain();
                std::size_t n;
                {
                    net::ReadCooperation cooperative([this] { drain(); });
                    n = carrier_->read_some(buf, sizeof buf, Deadline::max());
                }
                if (n == 0) mux_closed();
                wire.append(buf, n);
                std::size_t pos = 0;
                while (wire.size() - pos >= kHeader) {
                    const auto* p = wire.data() + pos;
                    const auto size = be32(p + 5);
                    if (size > kMaxFrame) fail("sudoku: invalid mux frame length");
                    if (wire.size() - pos < kHeader + size) break;
                    receive(p[0], be32(p + 1), std::string_view(p + kHeader, size));
                    pos += kHeader + size;
                }
                wire.erase(0, pos);
            }
        } catch (const StopWorker&) {
            error = std::make_exception_ptr(NetError(NetError::Kind::Closed, "sudoku: mux stopped"));
        } catch (...) {
            error = std::current_exception();
        }
        {
            std::scoped_lock lock(mu_);
            failed_ = error;
            tx_.clear();
            queued_ = 0;
            cv_.notify_all();
        }
        try {
            carrier_->close();
        } catch (...) {
        }
    }

    StreamPtr carrier_;
    const std::string remote_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::unordered_map<std::uint32_t, std::shared_ptr<MuxChannel>> streams_;
    std::deque<std::shared_ptr<Pending>> tx_;
    std::size_t buffered_ = 0, queued_ = 0;
    std::uint32_t next_id_ = 0;
    std::exception_ptr failed_;
    bool stop_ = false;
    Deadline last_write_ = net::Clock::now();
    std::thread worker_;
};

namespace {

class MuxStream final : public net::Stream {
public:
    MuxStream(MuxSessionPtr session, std::shared_ptr<MuxChannel> channel)
        : session_(std::move(session)), channel_(std::move(channel)) {}
    ~MuxStream() override { close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override { return session_->read(channel_, buf, n, dl); }
    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock lock(write_mu_, std::defer_lock);
        if (!lock.try_lock_until(dl)) mux_timeout();
        session_->write(channel_, buf, n, dl);
    }
    void close() override {
        std::scoped_lock lock(write_mu_);
        session_->close(channel_);
    }
    void interrupt() override { session_->interrupt(channel_); }
    std::string remote_address() const override { return session_->remote(); }

private:
    MuxSessionPtr session_;
    std::shared_ptr<MuxChannel> channel_;
    std::timed_mutex write_mu_;
};

}  // namespace

MuxSessionPtr start_mux_session(StreamPtr carrier) { return std::make_shared<MuxSession>(std::move(carrier)); }
bool mux_session_alive(const MuxSessionPtr& session) { return session && session->alive(); }
StreamPtr open_mux_stream(const MuxSessionPtr& session, std::string_view destination, Deadline dl) {
    return std::make_unique<MuxStream>(session, session->open(destination, dl));
}

}  // namespace ms::proxy::sudoku
