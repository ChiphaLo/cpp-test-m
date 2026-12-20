// One QUIC connection shared by many proxied TCP streams. mihomo's QUIC
// clients (Hysteria, Hysteria2, TUIC) keep a single connection per proxy
// and open one stream per dial, reconnecting only once it has failed.
#pragma once

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>

#include "proxy/quic.hpp"
#include "proxy/xhttp_io.hpp"

namespace ms::proxy {

class SharedQuic : public std::enable_shared_from_this<SharedQuic> {
public:
    // keep_alive: how often to drive the session's timers (ACKs, keep-alive
    // PINGs) while no stream is reading; zero for never.
    SharedQuic(QuicPtr q, std::chrono::milliseconds keep_alive);
    ~SharedQuic();
    SharedQuic(const SharedQuic&) = delete;
    SharedQuic& operator=(const SharedQuic&) = delete;

    bool usable() const { return !broken_ && q_->alive(); }
    void mark_broken() { broken_ = true; }
    // A new bidirectional stream that takes turns with the session's other
    // streams. Closing it stops reading and finishes the write side.
    StreamPtr open(Deadline dl);

    // For SharedStream: one thread drives the synchronous session at a time.
    xhttp::IoGate::Hold lock(std::optional<Deadline> dl = std::nullopt) { return io_.acquire(dl); }
    QuicSession& session() { return *q_; }

private:
    QuicPtr q_;
    std::atomic<bool> broken_{false};
    xhttp::IoGate io_{"quic: shared connection deadline"};
    xhttp::ConnectionTimer timer_;
};

// The connection a proxy reuses across dials: `make` builds a fresh one
// when there is none yet or the last one has failed.
class SharedQuicSlot {
public:
    template <class Make>
    std::shared_ptr<SharedQuic> get(Deadline dl, Make make) {
        std::unique_lock lk(mu_, dl);
        if (!lk.owns_lock()) throw net::NetError(net::NetError::Kind::Timeout, "quic: connection deadline");
        if (!conn_ || !conn_->usable()) {
            conn_.reset();
            conn_ = make();
        }
        return conn_;
    }

private:
    std::timed_mutex mu_;
    std::shared_ptr<SharedQuic> conn_;
};

}  // namespace ms::proxy
