#pragma once

#include <condition_variable>
#include <limits>
#include <mutex>

#include "proxy/base.hpp"

namespace ms::proxy::trusttunnel {

template<class Session>
class Pool {
public:
    explicit Pool(const Opts& o)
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
            } catch (const typename Session::Unprocessed&) {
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
            std::shared_ptr<Session> best;
            std::size_t best_load = std::numeric_limits<std::size_t>::max();
            std::size_t connections = 0;
            std::vector<std::shared_ptr<Session>> retired;
            std::unique_lock lock(mu_);
            if (net::Clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "trusttunnel: pool dial deadline exceeded");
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
            std::shared_ptr<Session> fresh;
            std::shared_ptr<typename Session::Request> request;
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
    std::vector<std::shared_ptr<Session>> sessions_;
};

}  // namespace ms::proxy::trusttunnel
