#include "service/reverse.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <future>
#include <memory>
#include <mutex>
#include <thread>
#include <variant>

#include "core/challenge.hpp"
#include "core/config.hpp"
#include "core/json.hpp"
#include "core/log.hpp"
#include "core/uuid.hpp"
#include "net/url.hpp"
#include "service/session.hpp"
#include "service/ws.hpp"

namespace ms::service {

namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

constexpr int kDefaultPoolSize = 1;
constexpr int kPoolHardMax = 16;
constexpr std::int64_t kHeartbeatSecs = 30;
constexpr auto kDialTimeout = 15s;
constexpr auto kBackoffBase = 1s;
constexpr auto kBackoffMax = 60s;
constexpr auto kStableLink = 30s;
constexpr auto kMinClientCloseLink = 1s;
constexpr std::int64_t kHeartbeatMinSecs = 10;
constexpr std::int64_t kHeartbeatMaxSecs = 300;
constexpr auto kScaleReplyTimeout = 5s;

std::atomic<std::int64_t> g_idle_timeout_ms{5 * 60 * 1000};
std::atomic<bool> g_stopping{false};

std::chrono::milliseconds idle_timeout() { return std::chrono::milliseconds(g_idle_timeout_ms.load()); }
std::chrono::milliseconds idle_check_every() { return std::max(idle_timeout() / 10, std::chrono::milliseconds(50)); }

std::string response_line(const std::string& json) { return json + "\n"; }

// ------------------------------------------------------------- outcome --

enum class Outcome { Retired, RetiredAutonomous, ClientClosed, Error };
struct Result {
    Outcome outcome = Outcome::Error;
    std::string error;
};

// --------------------------------------------------------------- pools --

struct EndpointPool {
    std::mutex mu;
    int desired = kDefaultPoolSize;
    bool control_online = false;
    bool ack_drives = true;
    int retiring = 0;

    void set_desired(int n) {
        std::lock_guard lk(mu);
        desired = n;
    }
    void set_control_online(bool v) {
        std::lock_guard lk(mu);
        control_online = v;
    }
    void stop_ack_driven_growth() {
        std::lock_guard lk(mu);
        ack_drives = false;
    }
    bool ack_drives_pool() {
        std::lock_guard lk(mu);
        return ack_drives;
    }
    bool reserve_autonomous_retirement() {
        std::lock_guard lk(mu);
        if (control_online || desired - retiring <= kDefaultPoolSize) return false;
        ++retiring;
        return true;
    }
    void complete_retirement(int size, bool autonomous) {
        std::lock_guard lk(mu);
        if (autonomous && retiring > 0) --retiring;
        desired = size;
    }
};

struct Activity {
    std::atomic<std::int64_t> last_ns{0};
    std::atomic<bool> pinged{false};
    Activity() { touch(); }
    void touch() { last_ns = Clock::now().time_since_epoch().count(); }
    void mark() {
        touch();
        pinged = true;
    }
    Clock::duration idle_for() const { return Clock::now().time_since_epoch() - Clock::duration(last_ns.load()); }
};

// A one-shot, resettable signal (Go's buffered "retire" channel of size 1).
struct Signal {
    std::mutex mu;
    std::condition_variable cv;
    bool set = false;
    void raise() {
        {
            std::lock_guard lk(mu);
            set = true;
        }
        cv.notify_all();
    }
    // Waits up to `d`; true when the signal was raised (and consumes it).
    bool wait_for(Clock::duration d) {
        std::unique_lock lk(mu);
        bool got = cv.wait_for(lk, d, [&] { return set || g_stopping.load(); });
        if (set) {
            set = false;
            return true;
        }
        return got;
    }
    bool take() {
        std::lock_guard lk(mu);
        bool s = set;
        set = false;
        return s;
    }
};

// ---------------------------------------------------------- supervisor --

struct Supervisor;

struct Slot {
    std::string label;
    int id = 0;
    std::string url;
    std::shared_ptr<EndpointPool> pool;
    Activity activity;
    Signal retire;
    // Weak: a slot's exit event can still sit in the supervisor's queue
    // after the supervisor returned, and a strong reference there would
    // keep both alive forever.
    std::weak_ptr<Supervisor> sup;
    std::string name() const { return "Slot " + std::to_string(id); }
};
using SlotPtr = std::shared_ptr<Slot>;

struct EvAck {
    ReverseAck ack;
};
struct EvExited {
    SlotPtr slot;
    bool autonomous;
};
struct EvScale {
    std::int64_t pool;
    std::int64_t seq;
    std::shared_ptr<std::promise<int>> reply;
};
struct EvControl {
    bool up;
};
using Event = std::variant<EvAck, EvExited, EvScale, EvControl>;

struct Supervisor : std::enable_shared_from_this<Supervisor> {
    std::string label, url;
    std::mutex mu;
    std::condition_variable cv;
    std::deque<Event> events;

    void post(Event e) {
        {
            std::lock_guard lk(mu);
            events.push_back(std::move(e));
        }
        cv.notify_one();
    }
    void run();
};

// ---------------------------------------------------------- handshake --

struct Heartbeat {
    std::int64_t secs;
    std::chrono::milliseconds interval, window;
};

Heartbeat heartbeat_of(const ReverseAck& ack) {
    std::int64_t secs = kHeartbeatSecs;
    if (ack.Heartbeat > 0) secs = std::clamp(ack.Heartbeat, kHeartbeatMinSecs, kHeartbeatMaxSecs);
    auto interval = std::chrono::milliseconds(secs * 1000);
    return {secs, interval, 2 * interval};
}

std::optional<ReverseAck> handshake(const WsConnPtr& conn, const std::string& role, std::string& err) {
    const auto& token = core::gcfg().Token;
    ReverseHello h;
    h.Type = "hello";
    h.Protocol = kReverseProtocolV1;
    h.Version = MIAOSPEED_VERSION_STRING;
    h.Nonce = core::random_uuid();
    h.Timestamp = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                      .count();
    h.Sign = reverse_handshake_sign(token, h.Nonce, h.Timestamp);
    h.Role = role;
    if (!conn->write_text(response_line(reverse_hello_to_json(h)), kDialTimeout)) {
        err = "handshake write failed: " + conn->end().error;
        return std::nullopt;
    }
    auto msg = conn->read(2 * kDialTimeout);
    if (!msg) {
        err = "handshake read failed: " + conn->end().error;
        return std::nullopt;
    }
    ReverseAck ack;
    try {
        ack = parse_reverse_ack(*msg);
    } catch (const std::exception& e) {
        err = std::string("handshake read failed: ") + e.what();
        return std::nullopt;
    }
    if (ack.Type != "ack") {
        err = "handshake rejected by client: " + (ack.Error.empty() ? std::string("unknown reason") : ack.Error);
        return std::nullopt;
    }
    if (ack.Protocol != kReverseProtocolV1) {
        err = std::string("handshake protocol mismatch, backend=") + kReverseProtocolV1 + " client=" + ack.Protocol;
        return std::nullopt;
    }
    if (ack.Sign != core::sign_challenge(token, h.Sign)) {
        err = "handshake signature mismatch, check the token on both sides";
        return std::nullopt;
    }
    return ack;
}

WsConnPtr dial(const std::string& url, std::string& err) {
    auto r = ws_dial(url, kDialTimeout);
    if (!r.conn) err = r.error;
    return r.conn;
}

bool is_client_close(const WsEnd& e) {
    return e.peer_closed && (e.close_code == 1000 || e.close_code == 1001 || e.close_code == 1005);
}

// ------------------------------------------------------------- session --

Result run_session(const SlotPtr& slot) {
    std::string err;
    auto conn = dial(slot->url, err);
    if (!conn) return {Outcome::Error, err};
    log::logf("MiaoSpeed Reverse | [{}] {} connected, remote={}", slot->label, slot->name(), conn->remote());

    auto ack = handshake(conn, "", err);
    if (!ack) {
        conn->close();
        return {Outcome::Error, err};
    }
    if (auto sup = slot->sup.lock()) sup->post(EvAck{*ack});

    auto hb = heartbeat_of(*ack);
    log::warn(
        "MiaoSpeed Reverse | [{}] {} link established, remote={} client={}/{} session={} heartbeat={}s maxTasks={} "
        "pool={}",
        slot->label, slot->name(), conn->remote(), ack->Name, ack->Version, ack->SessionID, hb.secs, ack->MaxTasks,
        ack->Pool);
    slot->activity.touch();
    auto activity = &slot->activity;
    conn->on_ping([activity] { activity->mark(); });
    conn->start_keepalive(hb.interval, hb.window);

    // Idle watcher: retires the link when asked to, or by itself when it
    // sat idle while the client was pinging and the pool can shrink.
    std::atomic<bool> stop{false};
    std::atomic<int> retire_reason{-1};  // -1 none, 0 requested, 1 autonomous
    std::thread watcher([&] {
        bool requested = false;
        while (!stop) {
            if (slot->retire.wait_for(idle_check_every())) requested = true;
            if (stop) return;
            if (!requested && slot->activity.idle_for() < idle_timeout()) continue;
            bool autonomous = false;
            if (!requested) {
                if (!slot->activity.pinged || !slot->pool->reserve_autonomous_retirement()) continue;
                autonomous = true;
            }
            log::warn("MiaoSpeed Reverse | [{}] {} idle for {}s, retiring (autonomous={})", slot->label, slot->name(),
                      std::chrono::duration_cast<std::chrono::seconds>(slot->activity.idle_for()).count(), autonomous);
            retire_reason = autonomous ? 1 : 0;
            conn->close_graceful(1000, "idle");
            return;
        }
    });

    WsEnd end = handle_ws_session(conn, conn->remote());
    stop = true;
    slot->retire.cv.notify_all();
    watcher.join();

    if (retire_reason == 1) return {Outcome::RetiredAutonomous, "slot retired: idle shrink"};
    if (retire_reason == 0) return {Outcome::Retired, "slot retired"};
    if (is_client_close(end)) {
        log::logf("MiaoSpeed Reverse | [{}] {} closed by client, redialing immediately", slot->label, slot->name());
        return {Outcome::ClientClosed, "closed by client"};
    }
    if (!end.error.empty()) return {Outcome::Error, "session closed: " + end.error};
    return {Outcome::ClientClosed, "closed by client"};
}

Result retry_loop(const std::string& label, const std::string& what, const std::function<Result()>& serve,
                  Signal* retire) {
    auto backoff = std::chrono::duration_cast<Clock::duration>(kBackoffBase);
    for (;;) {
        if (g_stopping) return {Outcome::Retired, "stopping"};
        const auto started = Clock::now();
        Result r = serve();
        if (r.outcome == Outcome::Retired || r.outcome == Outcome::RetiredAutonomous) {
            log::logf("MiaoSpeed Reverse | [{}] {} retired", label, what);
            return r;
        }
        if (r.outcome == Outcome::ClientClosed && Clock::now() - started >= kMinClientCloseLink) {
            backoff = kBackoffBase;
            continue;
        }
        if (Clock::now() - started >= kStableLink) backoff = kBackoffBase;
        log::error("MiaoSpeed Reverse | [{}] {} connection lost, error={} retry_in={}s", label, what, r.error,
                   std::chrono::duration_cast<std::chrono::seconds>(backoff).count());
        if (retire) {
            if (retire->wait_for(backoff)) {
                log::logf("MiaoSpeed Reverse | [{}] {} retired while backing off", label, what);
                return {Outcome::Retired, "slot retired"};
            }
        } else {
            Signal never;
            never.wait_for(backoff);
        }
        backoff = std::min<Clock::duration>(backoff * 2, kBackoffMax);
    }
}

// ------------------------------------------------------------- control --

Result run_control_session(Supervisor& sup) {
    std::string err;
    auto conn = dial(sup.url, err);
    if (!conn) return {Outcome::Error, err};
    auto ack = handshake(conn, "control", err);
    if (!ack) {
        conn->close();
        return {Outcome::Error, err};
    }
    auto hb = heartbeat_of(*ack);
    log::warn("MiaoSpeed Reverse | [{}] Control link established, remote={} client={}/{} session={} heartbeat={}s",
              sup.label, conn->remote(), ack->Name, ack->Version, ack->SessionID, hb.secs);
    conn->start_keepalive(hb.interval, hb.window);
    sup.post(EvControl{true});
    struct Offline {
        Supervisor& s;
        WsConnPtr c;
        ~Offline() {
            c->close();
            s.post(EvControl{false});
        }
    } offline{sup, conn};

    for (;;) {
        auto msg = conn->read();
        if (!msg) return {Outcome::Error, "control read failed: " + conn->end().error};
        std::string type;
        std::int64_t pool = 0, seq = 0;
        try {
            auto v = json::parse(*msg);
            if (!v.is_object()) throw std::runtime_error("json: cannot unmarshal into Go value of type ReverseScale");
            if (auto* f = v.field("Type")) type = f->as_string();
            if (auto* f = v.field("Pool")) pool = f->as_int64();
            if (auto* f = v.field("Seq")) seq = f->as_int64();
        } catch (const std::exception& e) {
            return {Outcome::Error, std::string("control read failed: ") + e.what()};
        }
        if (type != "scale") {
            log::warn("MiaoSpeed Reverse | [{}] Control link ignored unsupported message type=\"{}\"", sup.label, type);
            continue;
        }
        auto reply = std::make_shared<std::promise<int>>();
        auto fut = reply->get_future();
        sup.post(EvScale{pool, seq, reply});
        int applied = 0;
        std::string scale_err;
        if (fut.wait_for(kScaleReplyTimeout) == std::future_status::ready)
            applied = fut.get();
        else
            scale_err = "backend did not apply the scale in time";

        json::Writer w(json::Dialect::StdlibJson);
        w.begin_object().key("Type").string("scale").key("Seq").int64(seq).key("Pool").int64(applied).key("Error").string(
            scale_err);
        w.end_object();
        if (!conn->write_text(response_line(w.take())))
            return {Outcome::Error, "control ack write failed: " + conn->end().error};
        log::warn("MiaoSpeed Reverse | [{}] Control link applied pool={} (requested={} seq={})", sup.label, applied,
                  pool, seq);
    }
}

// ----------------------------------------------------------- supervisor --

void Supervisor::run() {
    auto pool = std::make_shared<EndpointPool>();
    std::vector<SlotPtr> slots;
    int next_id = 0;
    bool control_started = false;

    auto spawn = [&] {
        auto s = std::make_shared<Slot>();
        s->label = label;
        s->id = next_id++;
        s->url = url;
        s->pool = pool;
        s->sup = shared_from_this();
        slots.push_back(s);
        std::thread([s] {
            Result r = retry_loop(s->label, s->name(), [&] { return run_session(s); }, &s->retire);
            if (auto sup = s->sup.lock()) sup->post(EvExited{s, r.outcome == Outcome::RetiredAutonomous});
        }).detach();
    };
    auto grow_to = [&](int target) {
        while (static_cast<int>(slots.size()) < target) spawn();
        pool->set_desired(static_cast<int>(slots.size()));
    };
    auto shrink_to = [&](int target) {
        while (static_cast<int>(slots.size()) > target) {
            std::size_t idx = 0;
            for (std::size_t i = 1; i < slots.size(); ++i)
                if (slots[i]->activity.idle_for() > slots[idx]->activity.idle_for()) idx = i;
            auto victim = slots[idx];
            slots.erase(slots.begin() + static_cast<std::ptrdiff_t>(idx));
            victim->retire.raise();
        }
        pool->set_desired(static_cast<int>(slots.size()));
    };

    grow_to(kDefaultPoolSize);

    for (;;) {
        Event ev;
        {
            std::unique_lock lk(mu);
            cv.wait_for(lk, 500ms, [&] { return !events.empty() || g_stopping.load(); });
            if (g_stopping) {
                for (auto& s : slots) s->retire.raise();
                return;
            }
            if (events.empty()) continue;
            ev = std::move(events.front());
            events.pop_front();
        }
        if (auto* a = std::get_if<EvAck>(&ev)) {
            if (!control_started && a->ack.Control) {
                control_started = true;
                log::warn("MiaoSpeed Reverse | [{}] client declared control support, starting control link", label);
                std::thread([self = shared_from_this()] {
                    retry_loop(self->label, "Control", [&] { return run_control_session(*self); }, nullptr);
                })
                    .detach();
            }
            if (!pool->ack_drives_pool()) continue;
            const int want = clamp_reverse_pool_size(a->ack.Pool);
            if (want > static_cast<int>(slots.size())) {
                log::warn("MiaoSpeed Reverse | [{}] pool scaled up to {} by client ack", label, want);
                grow_to(want);
            }
        } else if (auto* x = std::get_if<EvExited>(&ev)) {
            slots.erase(std::remove(slots.begin(), slots.end(), x->slot), slots.end());
            if (x->autonomous) pool->stop_ack_driven_growth();
            pool->complete_retirement(static_cast<int>(slots.size()), x->autonomous);
            log::warn("MiaoSpeed Reverse | [{}] pool is now {} (autonomous={})", label, slots.size(), x->autonomous);
        } else if (auto* s = std::get_if<EvScale>(&ev)) {
            const int target = clamp_reverse_pool_size(s->pool);
            if (target > static_cast<int>(slots.size()))
                grow_to(target);
            else
                shrink_to(target);
            log::warn("MiaoSpeed Reverse | [{}] pool set to {} by control request (requested={} seq={})", label,
                      slots.size(), s->pool, s->seq);
            s->reply->set_value(static_cast<int>(slots.size()));
        } else if (auto* c = std::get_if<EvControl>(&ev)) {
            pool->set_control_online(c->up);
            if (c->up) {
                pool->stop_ack_driven_growth();
                log::warn("MiaoSpeed Reverse | [{}] control link online, autonomous shrink suspended", label);
            } else {
                log::warn("MiaoSpeed Reverse | [{}] control link offline, autonomous shrink resumed", label);
            }
        }
    }
}

std::mutex g_sup_mu;
std::vector<std::thread> g_supervisors;

std::string endpoint_label(std::size_t idx, const std::string& raw) {
    auto u = net::Url::parse(raw);
    if (u && !u->host.empty()) return "ep" + std::to_string(idx) + "(" + u->host_header() + ")";
    return "ep" + std::to_string(idx);
}

}  // namespace

// ------------------------------------------------------------- exported --

std::string reverse_hello_to_json(const ReverseHello& h) {
    json::Writer w(json::Dialect::StdlibJson);
    w.begin_object()
        .key("Type")
        .string(h.Type)
        .key("Protocol")
        .string(h.Protocol)
        .key("Version")
        .string(h.Version)
        .key("Nonce")
        .string(h.Nonce)
        .key("Timestamp")
        .int64(h.Timestamp)
        .key("Sign")
        .string(h.Sign);
    if (!h.Role.empty()) w.key("Role").string(h.Role);
    w.end_object();
    return w.take();
}

ReverseAck parse_reverse_ack(const std::string& text) {
    auto v = json::parse(text);
    if (!v.is_object()) throw std::runtime_error("json: cannot unmarshal into Go value of type interfaces.ReverseAck");
    ReverseAck a;
    auto str = [&](const char* k, std::string& out) {
        if (auto* f = v.field(k)) out = f->as_string();
    };
    auto num = [&](const char* k, std::int64_t& out) {
        if (auto* f = v.field(k)) out = f->as_int64();
    };
    str("Type", a.Type);
    str("Protocol", a.Protocol);
    str("Sign", a.Sign);
    str("Version", a.Version);
    str("Name", a.Name);
    num("Timestamp", a.Timestamp);
    str("SessionID", a.SessionID);
    num("Heartbeat", a.Heartbeat);
    num("MaxTasks", a.MaxTasks);
    num("Pool", a.Pool);
    if (auto* f = v.field("Control")) a.Control = f->as_bool();
    str("Error", a.Error);
    return a;
}

std::string reverse_handshake_sign(const std::string& token, const std::string& nonce, std::int64_t ts) {
    return core::sign_challenge(token, "reverse-hello|" + nonce + "|" + std::to_string(ts));
}

int clamp_reverse_pool_size(std::int64_t size) {
    if (size < 1) return kDefaultPoolSize;
    if (size > kPoolHardMax) return kPoolHardMax;
    return static_cast<int>(size);
}

std::chrono::milliseconds set_reverse_idle_timeout_for_test(std::chrono::milliseconds d) {
    return std::chrono::milliseconds(g_idle_timeout_ms.exchange(d.count()));
}

void run_reverse_connector(const std::vector<std::string>& endpoints) {
    auto parsed = core::parse_connect_endpoints(endpoints);
    for (const auto& p : parsed.rejected) log::error("MiaoSpeed Reverse | Skipping invalid endpoint, {}", p);
    for (const auto& d : parsed.duplicated) log::logf("MiaoSpeed Reverse | Skipping duplicated endpoint, url={}", d);
    if (parsed.valid.empty()) {
        log::error("MiaoSpeed Reverse | No usable endpoint to serve, reverse connector not started");
        return;
    }
    g_stopping = false;
    log::warn("MiaoSpeed Reverse | Starting reverse connector, endpoints={} pool=negotiated(default {} per endpoint)",
              parsed.valid.size(), kDefaultPoolSize);
    std::lock_guard lk(g_sup_mu);
    for (std::size_t i = 0; i < parsed.valid.size(); ++i) {
        auto label = endpoint_label(i, parsed.valid[i]);
        log::warn("MiaoSpeed Reverse | [{}] endpoint registered, url={}", label, parsed.valid[i]);
        auto sup = std::make_shared<Supervisor>();
        sup->label = label;
        sup->url = parsed.valid[i];
        g_supervisors.emplace_back([sup] { sup->run(); });
    }
}

void stop_reverse_connector() {
    g_stopping = true;
    std::vector<std::thread> sups;
    {
        std::lock_guard lk(g_sup_mu);
        sups.swap(g_supervisors);
    }
    for (auto& t : sups) t.join();
}

}  // namespace ms::service
