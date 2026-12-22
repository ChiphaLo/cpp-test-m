#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stop_token>
#include <thread>
#include <utility>

namespace ms::core {
// Limit cancellation to this batch. Nested macro and speed workers explicitly
// inherit the token; unrelated services on other threads are unaffected.
inline thread_local std::stop_token task_token;
struct TaskScope {
    std::stop_token previous;
    explicit TaskScope(std::stop_token token) : previous(std::exchange(task_token, std::move(token))) {}
    ~TaskScope() { task_token = std::move(previous); }
    TaskScope(const TaskScope&) = delete;
    TaskScope& operator=(const TaskScope&) = delete;
};
inline bool cancelled() { return task_token.stop_requested(); }

template<class Rep, class Period>
void task_sleep(std::chrono::duration<Rep, Period> duration) {
    if (!task_token.stop_possible()) return std::this_thread::sleep_for(duration);
    std::mutex mu;
    std::condition_variable_any cv;
    std::unique_lock lock(mu);
    cv.wait_for(lock, task_token, duration, [] { return false; });
}
}  // namespace ms::core
