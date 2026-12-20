// Fair access to a carrier shared by independent XHTTP tunnels. The
// underlying TLS/QUIC session is synchronous and must never run on two
// threads at once. Readers release the turn after each short poll.
#pragma once

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

#include "net/stream.hpp"

namespace ms::proxy::xhttp {

class IoGate {
public:
    explicit IoGate(const char* deadline_error) : deadline_error_(deadline_error) {}

    class Hold {
    public:
        ~Hold() {
            std::lock_guard lk(gate_.mu_);
            gate_.busy_ = false;
            gate_.cv_.notify_all();
        }
        Hold(const Hold&) = delete;
        Hold& operator=(const Hold&) = delete;

    private:
        friend class IoGate;
        explicit Hold(IoGate& gate) : gate_(gate) {}
        IoGate& gate_;
    };

    Hold acquire(std::optional<net::Deadline> deadline = std::nullopt) {
        std::unique_lock lk(mu_);
        if (deadline && net::Clock::now() >= *deadline) timed_out();
        if (busy_ || !waiting_.empty()) {
            // FIFO instead of reacquiring a timed_mutex in a loop: a
            // polling reader otherwise can repeatedly beat a queued write.
            const int ticket = 0;
            waiting_.push_back(&ticket);
            const auto turn = [&] { return !busy_ && waiting_.front() == &ticket; };
            if (deadline) {
                const bool acquired = cv_.wait_until(lk, *deadline, turn) && net::Clock::now() < *deadline;
                if (!acquired) {
                    std::erase(waiting_, &ticket);
                    cv_.notify_all();
                    timed_out();
                }
            } else {
                cv_.wait(lk, turn);
            }
            waiting_.pop_front();
        }
        busy_ = true;
        return Hold(*this);
    }

private:
    [[noreturn]] void timed_out() const { throw net::NetError(net::NetError::Kind::Timeout, deadline_error_); }

    const char* deadline_error_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<const int*> waiting_;
    bool busy_ = false;
};

// Periodic maintenance for a synchronous HTTP carrier. Cancellation wakes
// the timer immediately; callbacks must use bounded I/O under the gate.
class ConnectionTimer {
public:
    static std::chrono::milliseconds sample_interval(std::chrono::milliseconds keep_alive) {
        return std::min(keep_alive / 4, std::chrono::milliseconds(1000));
    }

    template <class Tick>
    void start(net::Deadline next, Tick tick) {
        worker_ = std::jthread([next, tick = std::move(tick)](std::stop_token stop) mutable {
            std::mutex mu;
            std::condition_variable_any cv;
            std::unique_lock lk(mu);
            while (!stop.stop_requested()) {
                cv.wait_until(lk, stop, next, [] { return false; });
                if (stop.stop_requested()) break;
                const auto again = tick();
                if (!again) break;
                next = *again;
            }
        });
    }

    void stop() {
        if (!worker_.joinable()) return;
        worker_.request_stop();
        worker_.join();
    }

private:
    std::jthread worker_;
};

}  // namespace ms::proxy::xhttp
