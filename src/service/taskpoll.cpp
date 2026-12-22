#include "service/taskpoll.hpp"

#include <algorithm>
#include <random>

#include "core/log.hpp"
#include "core/task_stop.hpp"

namespace ms::service {

namespace {
unsigned clamp_concurrency(std::uint64_t c) {
    if (c < 1 || c > 64) return 16;
    return static_cast<unsigned>(c);
}

int random_below(int n) {
    static thread_local std::mt19937 rng{std::random_device{}()};
    return std::uniform_int_distribution<int>(0, n - 1)(rng);
}
}  // namespace

Controller::Controller(std::string name, std::uint64_t concurrency, std::chrono::milliseconds interval,
                       std::chrono::milliseconds empty_wait, std::shared_ptr<QueueBudget> budget)
    : name_(std::move(name)),
      concurrency_(clamp_concurrency(concurrency)),
      interval_(interval),
      empty_wait_(empty_wait.count() > 0 ? empty_wait : std::chrono::milliseconds(200)),
      budget_(std::move(budget)) {}

Controller::~Controller() { stop(); }

void Controller::start() {
    std::lock_guard lk(mu_);
    if (dispatcher_.joinable()) return;
    stopping_ = false;
    dispatcher_ = std::thread([this] { run(); });
}

void Controller::stop() {
    std::vector<WrapperPtr> pending;
    {
        std::lock_guard lk(mu_);
        stopping_ = true;
        for (const auto& [id, w] : active_) w->stop.request_stop();
        for (auto& w : poll_) w->dequeue();
        pending.swap(poll_);
        woken_ = true;
    }
    wake_cv_.notify_all();
    if (dispatcher_.joinable() && dispatcher_.get_id() != std::this_thread::get_id()) dispatcher_.join();
    std::unique_lock lk(mu_);
    idle_cv_.wait(lk, [&] { return workers_ == 0; });
    lk.unlock();
    // Drain callbacks outside mu and after running completions. Partially
    // dispatched batches may already have exited; Wrapper enforces once.
    for (const auto& w : pending) w->exit(ExitCode::Interrupt);
}

void Controller::signal_wake() {
    woken_ = true;
    wake_cv_.notify_one();
}

Controller::WrapperPtr Controller::remove_unsafe(const std::string& id) {
    WrapperPtr found;
    poll_.erase(std::remove_if(poll_.begin(), poll_.end(),
                               [&](const WrapperPtr& w) {
                                   if (w->item->id() == id) {
                                       found = w;
                                       w->dequeue();
                                       return true;
                                   }
                                   return false;
                               }),
                poll_.end());
    return found;
}

std::pair<int, Controller::WrapperPtr> Controller::populate(std::vector<std::pair<WrapperPtr, ExitCode>>&) {
    if (current_ >= concurrency_) return {0, nullptr};
    int total_weight = 0;
    for (auto& w : poll_) total_weight += static_cast<int>(w->item->weight());
    int factor = total_weight > 0 ? random_below(total_weight) : 0;
    for (auto& w : poll_) {
        factor -= static_cast<int>(w->item->weight());
        if (factor < 0) {
            WrapperPtr picked = w;  // keep alive past removal
            const auto counter = picked->counter;
            ++picked->counter;
            // Fully handed out: leaves the queue; exits when its last node is released.
            if (picked->counter >= picked->item->count()) remove_unsafe(picked->item->id());
            ++current_;
            active_[picked->item->id()] = picked;
            ++running_task_[picked->item->id()];
            return {static_cast<int>(counter), picked};
        }
    }
    return {0, nullptr};
}

void Controller::release(const WrapperPtr& w) {
    bool exit_now = false;
    {
        std::lock_guard lk(mu_);
        const auto id = w->item->id();
        int& running = running_task_[id];
        --running;
        const bool waiting =
            std::any_of(poll_.begin(), poll_.end(), [&](const WrapperPtr& p) { return p->item->id() == id; });
        // A paused multi-node batch may be queued but have no running
        // worker. Only the queue should own it between dispatches.
        if (running == 0) {
            running_task_.erase(id);
            active_.erase(id);
            exit_now = !waiting;
        }
    }
    // Final serialization and transport writes count against concurrency.
    if (exit_now) w->exit(w->stop.stop_requested() ? ExitCode::Interrupt : ExitCode::Success);
    std::lock_guard lk(mu_);
    --current_;
    signal_wake();
}

void Controller::run() {
    for (;;) {
        std::unique_lock lk(mu_);
        if (stopping_) {
            log::debug("task server shutted down.");
            return;
        }
        std::vector<std::pair<WrapperPtr, ExitCode>> exits;
        auto [index, w] = populate(exits);
        if (w) {
            log::debug("Task Poll | Task Populate, poll={} type={} id={} index={}", name_, w->item->task_name(),
                       w->item->id(), index);
            ++workers_;
            lk.unlock();
            auto work = [this, index = index](WrapperPtr job) {
                try {
                    core::TaskScope scope(job->stop.get_token());
                    if (!core::cancelled()) job->item->yield(index, *this);
                } catch (const std::exception& e) {
                    log::error("Task population err, {}", e.what());
                } catch (...) {
                    log::error("Task population err");
                }
                release(job);
                job.reset();
                std::lock_guard g(mu_);
                if (--workers_ == 0) idle_cv_.notify_all();
            };
            try {
                std::thread(work, w).detach();
            } catch (const std::system_error& e) {
                // Dispatch already reserved the index and capacity. Run the
                // same completion path synchronously, never lose the node.
                log::warn("Task worker unavailable, running inline: {}", e.what());
                work(w);
            }
            // Never retain a completed batch or its budget during PauseSecond.
            w.reset();
            if (interval_.count() > 0) {
                std::unique_lock sl(mu_);
                wake_cv_.wait_for(sl, interval_, [&] { return stopping_; });
            }
            continue;
        }
        woken_ = false;
        wake_cv_.wait_for(lk, empty_wait_, [&] { return woken_ || stopping_; });
        woken_ = false;
    }
}

PollItemPtr Controller::push(PollItemPtr item, std::uint64_t wire_bytes) {
    {
        std::lock_guard lk(mu_);
        if (stopping_) return {};
        auto w = std::make_shared<Wrapper>();
        w->item = item;
        if (budget_ && budget_->limit) {
            if (!budget_->acquire()) return {};
            w->reservation = budget_;
        }
        if (budget_) {
            w->nodes = static_cast<std::uint64_t>(item->count());
            w->bytes = wire_bytes;
            if (!budget_->reserve(w->nodes, w->bytes)) return {};
            w->live_budget = budget_;
        }
        poll_.push_back(std::move(w));
        signal_wake();
    }
    return item;
}

void Controller::remove(const std::string& id, ExitCode code) {
    WrapperPtr removed;
    {
        std::lock_guard lk(mu_);
        removed = remove_unsafe(id);
        if (!removed) {
            if (auto it = active_.find(id); it != active_.end()) removed = it->second;
        }
        if (removed && code != ExitCode::Success) removed->stop.request_stop();
        signal_wake();
    }
    if (removed && code != ExitCode::Success) {
        log::warn("Task Poll | Task interrupted, id={} reason={}", id, static_cast<int>(code));
        removed->exit(code);
    }
}

int Controller::awaiting_count() {
    std::lock_guard lk(mu_);
    int total = 0;
    for (auto& w : poll_) total += w->item->count() - static_cast<int>(w->counter);
    return total;
}

}  // namespace ms::service
