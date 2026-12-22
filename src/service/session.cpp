#include "service/session.hpp"

#include <algorithm>
#include <atomic>
#include <utility>
#include <thread>

#include "core/challenge.hpp"
#include "core/config.hpp"
#include "core/json.hpp"
#include "core/log.hpp"
#include "core/task_stop.hpp"
#include "core/uuid.hpp"
#include "macros/macro.hpp"
#include "matrices/matrix.hpp"
#include "vendors/vendor.hpp"

namespace ms::service {

namespace {
TaskPolls g_polls;
std::mutex g_polls_mu;

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string script_test_payload(const std::string& key, const macros::ScriptResult& r) {
    json::Writer w;
    w.begin_object()
        .key("Key")
        .string(key)
        .key("Text")
        .string(r.Text)
        .key("Color")
        .string(r.Color)
        .key("Background")
        .string(r.Background)
        .key("TimeElapsed")
        .int64(r.TimeElapsed)
        .end_object();
    return w.take();
}
}  // namespace

void start_task_server() {
    std::lock_guard lk(g_polls_mu);
    if (g_polls.speed) return;
    const auto& cfg = core::gcfg();
    auto budget = std::make_shared<QueueBudget>(cfg.TaskLimit);
    g_polls.speed = std::make_shared<Controller>("SpeedPoll", 1, std::chrono::seconds(cfg.PauseSecond),
                                                 std::chrono::milliseconds(200), budget);
    g_polls.conn = std::make_shared<Controller>("ConnPoll", cfg.ConnTaskTreading, std::chrono::milliseconds(0),
                                                std::chrono::milliseconds(200), budget);
    g_polls.speed->start();
    g_polls.conn->start();
}

void stop_task_server() {
    TaskPolls p;
    {
        std::lock_guard lk(g_polls_mu);
        p = std::exchange(g_polls, {});
    }
    if (p.speed) p.speed->stop();
    if (p.conn) p.conn->stop();
}

TaskPolls& task_polls() { return g_polls; }

// ------------------------------------------------------------------ item --

TestingPollItem::TestingPollItem(std::string id, std::string name, std::shared_ptr<protocol::SlaveRequest> request,
                                 std::map<std::string, protocol::MatrixEntry> extras, std::vector<std::string> macros,
                                 OnProcess on_process, OnExit on_exit)
    : id_(std::move(id)),
      name_(std::move(name)),
      request_(std::move(request)),
      extras_(std::move(extras)),
      macros_(std::move(macros)),
      on_process_(std::move(on_process)),
      on_exit_(std::move(on_exit)) {}

int TestingPollItem::count() const { return request_->Nodes ? static_cast<int>(request_->Nodes->size()) : 0; }

std::vector<protocol::EntrySlot> TestingPollItem::results() const {
    std::lock_guard lk(results_mu_);
    return results_;
}

void TestingPollItem::on_exit(ExitCode code) {
    std::call_once(exit_once_, [&] {
        if (on_exit_) on_exit_(*this, code);
    });
}

void TestingPollItem::yield(int index, Controller& controller) {
    protocol::EntrySlot result;
    result.InvokeDuration = -1;
    result.Matrices = std::vector<protocol::MatrixResponse>{};
    try {
        if (index < 0 || index >= count()) {
            log::warn("Task yield skipped due to invalid index, poll={} task={} idx={} nodes={}", controller.name(),
                      name_, index, count());
        } else {
            run_node(index, result);
        }
    } catch (const std::exception& e) {
        log::error("Task yield error, {}", e.what());
    } catch (...) {
        log::error("Task yield error");
    }
    {
        std::lock_guard lk(results_mu_);
        results_.push_back(result);
    }
    std::lock_guard lk(process_mu_);
    if (!core::cancelled() && on_process_) on_process_(*this, index, result);
}

void TestingPollItem::run_node(int index, protocol::EntrySlot& result) {
    const auto& req = *request_;
    const auto& node = (*req.Nodes)[static_cast<std::size_t>(index)];
    auto vendor = vendors::build(req.Vendor, node.Name, node.Payload);
    vendor->set_dns_servers(req.Configs.DNSServers ? *req.Configs.DNSServers : std::vector<std::string>{});
    result.Proxy = vendor->proxy_info();

    std::mutex macro_mu;
    std::map<std::string, macros::MacroPtr> done;

    // Many speed threads saturate the line and inflate latency, so PING
    // then runs alone first (same rule as upstream).
    std::vector<std::string> pre, post;
    if (req.Configs.DownloadThreading > 8 || req.Configs.UploadThreading > 8) {
        for (const auto& m : macros_) (m == macros::kPing ? pre : post).push_back(m);
    } else {
        post = macros_;
    }
    auto run_all = [&](const std::vector<std::string>& list) {
        if (core::cancelled()) return;
        // A single macro already runs on the controller worker. Avoid
        // creating another thread just to block this worker in join().
        if (list.size() == 1) {
            auto m = macros::find(list.front());
            try {
                m->run(vendor, req);
            } catch (const std::exception& e) {
                log::error("Macro {} error, {}", list.front(), e.what());
            }
            done[list.front()] = std::move(m);
            return;
        }
        std::vector<std::jthread> threads;
        for (const auto& name : list) {
            threads.emplace_back([&, name, token = core::task_token] {
                core::TaskScope scope(token);
                if (core::cancelled()) return;
                auto m = macros::find(name);
                try {
                    m->run(vendor, req);
                } catch (const std::exception& e) {
                    log::error("Macro {} error, {}", name, e.what());
                }
                std::lock_guard lk(macro_mu);
                done[name] = m;
            });
        }
        for (auto& t : threads) t.join();
    };
    const auto start = now_ms();
    run_all(pre);
    run_all(post);
    if (core::cancelled()) return;
    result.InvokeDuration = now_ms() - start;

    auto macro_for = [&](const std::string& job) -> macros::MacroPtr {
        auto it = done.find(job);
        if (it != done.end() && it->second) return it->second;
        return macros::find(macros::kInvalid);
    };

    std::vector<protocol::MatrixResponse> out;
    if (req.Options.Matrices) {
        for (const auto& me : *req.Options.Matrices) {
            auto m = matrices::find(me.Type);
            if (m->type() == "TEST_SCRIPT") {
                auto extra = extras_.find(me.Params);
                if (extra != extras_.end()) {
                    auto inner = matrices::find(extra->second.Type);
                    inner->extract(extra->second, *macro_for(inner->macro_job()));
                    macros::ScriptResult sr;
                    if (req.Configs.Scripts) {
                        for (const auto& s : *req.Configs.Scripts) {
                            if (s.ID == me.Params) {
                                sr = macros::script::format_extra_matrix(s.Content, inner->script_view());
                                break;
                            }
                        }
                    }
                    out.push_back({"TEST_SCRIPT", script_test_payload(me.Params, sr)});
                    continue;
                }
            }
            m->extract(me, *macro_for(m->macro_job()));
            out.push_back({m->type(), m->to_json()});
        }
    }
    result.Matrices = std::move(out);
}

// --------------------------------------------------------------- session --

WsEnd handle_ws_session(const WsConnPtr& conn, const std::string& remote, bool inbound) {
    // One socket may submit to both queues. Register before push so even
    // a fast completion cannot leave a stale entry on a long-lived socket.
    struct Shared {
        std::mutex mu;
        std::map<std::string, std::weak_ptr<Controller>> batches;
    };
    auto shared = std::make_shared<Shared>();

    auto write = [conn](const protocol::SlaveResponse& r) { conn->write_text(protocol::response_to_wire(r)); };
    auto cancel = [&] {
        decltype(shared->batches) pending;
        {
            std::lock_guard lk(shared->mu);
            pending.swap(shared->batches);
        }
        // remove() can call on_exit synchronously. Never hold mu here.
        for (const auto& [id, owner] : pending)
            if (auto poll = owner.lock()) poll->remove(id, ExitCode::Interrupt);
    };
    auto end_with = [&](const std::string& reason) {
        conn->close();
        cancel();
        WsEnd e = conn->end();
        e.ended = true;
        if (e.error.empty() || e.error == "use of closed network connection") e.error = reason;
        return e;
    };

    const auto& cfg = core::gcfg();
    for (;;) {
        // Do not let unauthenticated idle sockets hold all admission slots.
        // Reverse pool connections, unlike inbound clients, wait for work.
        auto msg = inbound ? conn->read(std::chrono::seconds(15)) : conn->read();
        inbound = false;
        if (!msg) {
            WsEnd e = conn->end();
            if (e.error.find("EOF") == std::string::npos && e.error.find("reset by peer") == std::string::npos &&
                e.error.find("end of stream") == std::string::npos && !e.peer_closed)
                log::error("MiaoServer Test | Task receiving error, error={}", e.error);
            conn->close();
            cancel();
            return e;
        }
        auto sr = std::make_shared<protocol::SlaveRequest>();
        try {
            *sr = protocol::parse_request(*msg);
        } catch (const std::exception& e) {
            log::error("MiaoServer Test | Task receiving error, error={}", e.what());
            return end_with(e.what());
        }
        const bool verified = core::verify_request(cfg.Token, *sr);
        log::logf("MiaoServer Test | Receive Task, name={} invoker={} verify={} remote={} payload={}", sr->Basics.ID,
                  sr->Basics.Invoker, verified, remote, sr->Nodes ? sr->Nodes->size() : 0);
        if (!verified) {
            protocol::SlaveResponse r;
            r.Error = "cannot verify the request, please check your token";
            write(r);
            return end_with("request verification failed");
        }
        sr->Challenge.clear();
        if (!cfg.in_whitelist(sr->Basics.Invoker)) {
            protocol::SlaveResponse r;
            r.Error = "the bot id is not in the whitelist";
            write(r);
            return end_with("bot id is not in the whitelist");
        }

        const auto& conf = sr->Configs;
        if ((sr->Nodes && sr->Nodes->size() > 10000) ||
            (conf.Scripts && conf.Scripts->size() > 256) ||
            (sr->Options.Matrices && sr->Options.Matrices->size() > 256) ||
            conf.DownloadThreading > 256 || conf.UploadThreading > 64 ||
            conf.DownloadDuration > 120 || conf.UploadDuration > 120 || conf.PingAverageOver > 999) {
            protocol::SlaveResponse r;
            r.Error = "task exceeds backend resource limits";
            write(r);
            continue;
        }

        std::map<std::string, protocol::MatrixEntry> extras;
        auto mtrx = matrices::find_batch_from_entry(
            sr->Options.Matrices ? *sr->Options.Matrices : std::vector<protocol::MatrixEntry>{},
            sr->Configs.Scripts ? *sr->Configs.Scripts : std::vector<protocol::Script>{}, extras);
        auto macro_list = matrices::extract_macros(mtrx);
        auto has = [&](const char* m) { return std::find(macro_list.begin(), macro_list.end(), m) != macro_list.end(); };

        TaskPolls polls;
        {
            std::lock_guard lk(g_polls_mu);
            polls = g_polls;
        }
        std::shared_ptr<Controller> poll;
        if (has(macros::kSpeed) || has(macros::kSleep)) {
            if (cfg.NoSpeedFlag) {
                protocol::SlaveResponse r;
                r.Error = "speedtest is disabled on backend";
                write(r);
                return end_with("speedtest is disabled on backend");
            }
            poll = polls.speed;
        } else if (has(macros::kUploadSpeed) && cfg.EnableUploadSpeedFlag) {
            poll = polls.speed;
        } else {
            poll = polls.conn;
        }
        if (!poll) {
            log::error("MiaoServer Test | task server is not running");
            return end_with("task server is not running");
        }
        log::logf("MiaoServer Test | Receive Task, name={} poll={}", sr->Basics.ID, poll->name());

        auto item = std::make_shared<TestingPollItem>(
            core::random_uuid(), sr->Basics.ID, sr, std::move(extras), std::move(macro_list),
            [socket = std::weak_ptr<WsConn>(conn), owner = std::weak_ptr<Controller>(poll)](TestingPollItem& self, int idx,
                                                           const protocol::EntrySlot& slot) {
                auto socket_ref = socket.lock();
                if (!socket_ref) return;
                auto p = owner.lock();
                protocol::SlaveResponse r;
                r.ID = self.id();
                r.MiaoSpeedVersion = MIAOSPEED_VERSION_STRING;
                r.Progress = protocol::SlaveProgress{idx, slot, p ? p->awaiting_count() : 0};
                socket_ref->write_text(protocol::response_to_wire(r));
            },
            [socket = std::weak_ptr<WsConn>(conn), shared, sr](TestingPollItem& self, ExitCode code) {
                {
                    std::lock_guard lk(shared->mu);
                    shared->batches.erase(self.id());
                }
                if (code == ExitCode::Interrupt) return;
                auto socket_ref = socket.lock();
                if (!socket_ref) return;
                protocol::SlaveResponse r;
                r.ID = self.id();
                r.MiaoSpeedVersion = MIAOSPEED_VERSION_STRING;
                r.Result = protocol::SlaveTask{*sr, self.results()};
                socket_ref->write_text(protocol::response_to_wire(r));
            });
        {
            std::lock_guard lk(shared->mu);
            shared->batches.emplace(item->id(), poll);
        }
        if (!poll->push(item, msg->size())) {
            {
                std::lock_guard lk(shared->mu);
                shared->batches.erase(item->id());
            }
            protocol::SlaveResponse r;
            r.ID = item->id();
            r.Error = "task queue is full or stopped";
            write(r);
            continue;
        }

        if (sr->Configs.ApiVersion >= 2) {
            protocol::SlaveResponse r;
            r.ID = item->id();
            r.MiaoSpeedVersion = MIAOSPEED_VERSION_STRING;
            r.Progress = protocol::SlaveProgress{};
            r.Progress->Queuing = poll->unsafe_awaiting_count();
            write(r);
        }
    }
}

}  // namespace ms::service
