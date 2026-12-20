// Task poll controller (service/taskpoll).
//
// A controller holds the queued test batches. A dispatcher thread picks a
// batch by weight, hands out the batch's next node index and runs it on a
// worker thread, never running more than `concurrency` nodes at a time.
// Once every index of a batch has been handed out the batch leaves the
// queue; when its last running node finishes, the batch exits with
// Success. Removing a batch with another exit code ends it at once.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace ms::service {

enum class ExitCode { Success = 0, Error = 1, Interrupt = 2 };

class Controller;

class PollItem {
public:
    virtual ~PollItem() = default;
    virtual std::string id() const = 0;
    virtual std::string task_name() const = 0;
    virtual unsigned weight() const = 0;
    virtual int count() const = 0;
    virtual void yield(int index, Controller& controller) = 0;
    // Called at most once per item by the controller.
    virtual void on_exit(ExitCode code) = 0;
};
using PollItemPtr = std::shared_ptr<PollItem>;

class Controller {
public:
    // `concurrency` is clamped like structs.WithInDefault(c, 1, 64, 16).
    Controller(std::string name, std::uint64_t concurrency, std::chrono::milliseconds interval,
               std::chrono::milliseconds empty_wait);
    ~Controller();
    Controller(const Controller&) = delete;
    Controller& operator=(const Controller&) = delete;

    const std::string& name() const { return name_; }
    unsigned concurrency() const { return concurrency_; }

    void start();
    // Stops dispatching and waits for running nodes to finish.
    void stop();

    PollItemPtr push(PollItemPtr item);
    void remove(const std::string& id, ExitCode code);

    // Indexes not handed out yet, over all queued batches.
    int awaiting_count();
    int unsafe_awaiting_count() { return awaiting_count(); }

private:
    struct Wrapper {
        PollItemPtr item;
        std::int64_t counter = 0;
        std::once_flag exit_once;
        void exit(ExitCode c) {
            std::call_once(exit_once, [&] { item->on_exit(c); });
        }
    };
    using WrapperPtr = std::shared_ptr<Wrapper>;

    std::pair<int, WrapperPtr> populate(std::vector<std::pair<WrapperPtr, ExitCode>>& exits);
    void release(const WrapperPtr& w);
    WrapperPtr remove_unsafe(const std::string& id);
    void run();
    void signal_wake();

    std::string name_;
    unsigned concurrency_;
    std::chrono::milliseconds interval_;
    std::chrono::milliseconds empty_wait_;

    std::mutex mu_;
    std::condition_variable wake_cv_;
    std::condition_variable idle_cv_;
    bool woken_ = false;
    bool stopping_ = false;
    std::vector<WrapperPtr> poll_;
    std::map<std::string, int> running_task_;
    unsigned current_ = 0;
    unsigned workers_ = 0;
    std::thread dispatcher_;
};

}  // namespace ms::service
