// The miaospeed protocol over one websocket (service/server.go
// handleWsSession) and the per-request test batch (testingpollitem.go).
#pragma once

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "protocol/request.hpp"
#include "protocol/response.hpp"
#include "service/taskpoll.hpp"
#include "service/ws.hpp"

namespace ms::service {

// The two shared polls (service/task.go).
struct TaskPolls {
    std::shared_ptr<Controller> speed;
    std::shared_ptr<Controller> conn;
};
// Creates and starts the polls from the global configuration.
void start_task_server();
void stop_task_server();
TaskPolls& task_polls();

class TestingPollItem final : public PollItem, public std::enable_shared_from_this<TestingPollItem> {
public:
    using OnProcess = std::function<void(TestingPollItem&, int, const protocol::EntrySlot&)>;
    using OnExit = std::function<void(TestingPollItem&, ExitCode)>;

    TestingPollItem(std::string id, std::string name, std::shared_ptr<protocol::SlaveRequest> request,
                    std::map<std::string, protocol::MatrixEntry> extras, std::vector<std::string> macros,
                    OnProcess on_process, OnExit on_exit);

    std::string id() const override { return id_; }
    std::string task_name() const override { return name_; }
    unsigned weight() const override { return 1; }
    int count() const override;
    void yield(int index, Controller& controller) override;
    void on_exit(ExitCode code) override;

    std::vector<protocol::EntrySlot> results() const;
    const protocol::SlaveRequest& request() const { return *request_; }

private:
    void run_node(int index, protocol::EntrySlot& result);

    std::string id_, name_;
    std::shared_ptr<protocol::SlaveRequest> request_;
    std::map<std::string, protocol::MatrixEntry> extras_;
    std::vector<std::string> macros_;
    OnProcess on_process_;
    OnExit on_exit_;

    mutable std::mutex results_mu_;
    std::vector<protocol::EntrySlot> results_;
    std::mutex process_mu_;
    std::once_flag exit_once_;
};

// Runs the request/response loop until the connection ends; returns the
// reason (WsEnd of the connection, or the reason the backend ended it).
WsEnd handle_ws_session(const WsConnPtr& conn, const std::string& remote, bool inbound = false);

}  // namespace ms::service
