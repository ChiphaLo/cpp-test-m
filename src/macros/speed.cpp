// SPEED / USPEED macros (service/macros/speed).
#include "core/task_stop.hpp"
#include <algorithm>
#include <atomic>
#include <functional>
#include <future>
#include <thread>

#include "core/config.hpp"
#include "core/json.hpp"
#include "core/log.hpp"
#include "macros/macro.hpp"
#include "vendors/request.hpp"

namespace ms::macros {
namespace speed {

using Clock = net::Clock;

std::vector<std::string> refetch_download_files(const vendors::VendorPtr& p, const std::string& file) {
    std::vector<std::string> def{kGoogleFile};
    if (!p || !p->operational()) return def;
    if (file == kDynIntl) return def;
    if (file == kDynFast) {
        net::HttpRequest req;
        req.url = "https://api.fast.com/netflix/speedtest/v2?https=false&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5";
        req.no_redirect = true;
        auto resp = vendors::request_with_retry(p, 3, 1000, req);
        if (resp) {
            try {
                auto doc = json::parse(resp->body);
                if (auto t = doc.field("targets"); t && t->is_array() && !t->items.empty())
                    if (auto u = t->items[0].field("url"); u && u->is_string() && !u->text.empty()) return {u->text};
            } catch (const std::exception&) {
            }
        }
        return def;
    }
    return {file};
}

std::string refetch_upload_url(const vendors::VendorPtr& p, const std::string& url) {
    if (!p || !p->operational()) return kUploadURL;
    if (url == kDynIntl) return kUploadURL;
    return url;
}

namespace {

struct Counter {
    std::atomic<std::uint64_t> n{0};
    std::uint64_t take() { return n.exchange(0); }
};

// ratelimit.NewBucketWithRate(rate*0.95, capacity=rate) applied after reads.
class Bucket {
public:
    explicit Bucket(std::int64_t limit) : rate_(static_cast<double>(limit) * 0.95), cap_(static_cast<double>(limit)), tokens_(cap_) {}
    void wait(std::size_t n) {
        auto now = Clock::now();
        tokens_ = std::min(cap_, tokens_ + rate_ * std::chrono::duration<double>(now - last_).count());
        last_ = now;
        tokens_ -= static_cast<double>(n);
        if (tokens_ < 0) core::task_sleep(std::chrono::duration<double>(-tokens_ / rate_));
    }

private:
    double rate_, cap_, tokens_;
    Clock::time_point last_ = Clock::now();
};

struct Worker {
    Counter counter;
    std::atomic<bool> cancelled{false};
    std::promise<void> ready;
    bool ready_set = false;
    std::jthread thread;
    void signal_ready() {
        if (!ready_set) {
            ready_set = true;
            ready.set_value();
        }
    }
};

void download_thread(Worker& w, std::vector<std::string> files, vendors::VendorPtr p, std::int64_t duration_s,
                     std::int64_t rate_limit) {
    auto deadline = Clock::now() + std::chrono::seconds(duration_s + 1);
    std::vector<char> buf(128 * 1024);
    for (int i = 0; i < 100; ++i) {
        if (core::cancelled() || w.cancelled || Clock::now() >= deadline) break;
        const std::string& file = files[static_cast<std::size_t>(i) % files.size()];
        net::HttpRequest req;
        req.url = file;
        if (file.find("dl.google.com") != std::string::npos) req.sni = "www.google.com";
        try {
            if (p && !p->operational()) throw net::NetError(net::NetError::Kind::Other, "proxy is not ready");
            auto resp = net::http_open(vendors::dialer_for(p), req, deadline);
            w.signal_ready();
            std::optional<Bucket> bucket;
            if (rate_limit >= 1024) bucket.emplace(rate_limit);
            for (;;) {
                if (core::cancelled() || w.cancelled) break;
                std::size_t n = resp.conn->read_body(buf.data(), buf.size(), deadline);
                if (n == 0) break;
                if (bucket) bucket->wait(n);
                w.counter.n += n;
            }
        } catch (const std::exception& e) {
            w.signal_ready();
            log::debug("Speed | {}: {}", file, e.what());
        }
    }
    w.signal_ready();
}

void upload_thread(Worker& w, std::string url, vendors::VendorPtr p, std::int64_t duration_s) {
    auto deadline = Clock::now() + std::chrono::seconds(duration_s + 3);
    // This upload payload is identical for every chunk. Build the wire
    // representation once; count only the bytes of the HTTP body.
    static constexpr std::size_t block = 256 * 1024;
    static_assert(block == 0x40000);
    static const std::string frame = std::string("40000\r\n") + std::string(block, '0') + "\r\n";
    const bool pace = !core::gcfg().UnpacedUpload;
    for (int i = 0; i < 100; ++i) {
        if (core::cancelled() || w.cancelled || Clock::now() >= deadline) break;
        // Each request lasts half the test. Upstream counts this in whole seconds
        // (timeoutSeconds/2), which is 0 for a 1 s test, so every request ended at
        // once and the result was 0 bytes; count in milliseconds instead.
        auto reqDeadline =
            std::min(deadline, Clock::now() + std::chrono::milliseconds(std::max<std::int64_t>(duration_s * 500, 500)));
        net::HttpRequest req;
        req.method = "POST";
        req.url = url;
        req.headers = {{"Content-Type", "application/octet-stream"}};
        try {
            if (p && !p->operational()) throw net::NetError(net::NetError::Kind::Other, "proxy is not ready");
            auto resp = net::http_open(vendors::dialer_for(p), req, reqDeadline, [&](net::HttpConnection& c) {
                for (;;) {
                    if (pace) core::task_sleep(std::chrono::milliseconds(10));
                    if (core::cancelled() || w.cancelled || Clock::now() >= reqDeadline) break;
                    c.stream().write_all(frame, reqDeadline);
                    w.counter.n += block;
                }
                c.write_chunk(nullptr, 0, reqDeadline);
            });
            w.signal_ready();
            resp.conn->read_body_all(reqDeadline);
        } catch (const std::exception& e) {
            w.signal_ready();
            std::string msg = e.what();
            if (msg.find("timeout") == std::string::npos && msg.find("EOF") == std::string::npos)
                log::debug("Upload Chunked Task | Request error: {}", msg);
        }
        if (core::cancelled() || w.cancelled || Clock::now() >= deadline) break;
        core::task_sleep(std::chrono::milliseconds(50));
    }
    w.signal_ready();
}

// Starts `threads` workers running `body`, waits until each has finished its
// first request, then samples the counters every 990ms for `duration_s`
// seconds (speed.Once / UploadOnceChunked).
void measure(SpeedResult& out, std::int64_t duration_s, std::uint64_t threads,
             const std::function<void(Worker&)>& body) {
    out = {};
    if (duration_s <= 0) return;  // upstream divides by zero here
    out.Speeds.assign(static_cast<std::size_t>(duration_s), 0);
    std::stop_source workers_stop;
    std::stop_callback propagate(core::task_token, [&] { workers_stop.request_stop(); });
    std::vector<std::unique_ptr<Worker>> workers;
    std::vector<std::future<void>> readies;
    workers.reserve(threads);
    readies.reserve(threads);
    for (std::uint64_t i = 0; i < threads && !core::cancelled(); ++i) {
        auto w = std::make_unique<Worker>();
        readies.push_back(w->ready.get_future());
        Worker* raw = w.get();
        try {
            w->thread = std::jthread([raw, &body, token = workers_stop.get_token()] {
                core::TaskScope scope(token);
                try {
                    body(*raw);
                } catch (...) {
                    raw->signal_ready();
                    log::error("Speed worker failed");
                }
            });
        } catch (...) {
            workers_stop.request_stop();
            for (auto& worker : workers) worker->thread.join();
            throw;
        }
        workers.push_back(std::move(w));
    }
    for (auto& f : readies) f.wait();
    for (auto& w : workers) w->counter.take();  // normalisation
    for (std::int64_t t = 0; t < duration_s && !core::cancelled(); ++t) {
        core::task_sleep(std::chrono::milliseconds(990));
        std::uint64_t bytes = 0;
        for (std::size_t i = 0; i < workers.size(); ++i) {
            auto n = workers[i]->counter.take();
            log::debug("Task Thread | time={} thread={} speed={}", t + 1, i + 1, n);
            bytes += n;
        }
        out.Speeds[static_cast<std::size_t>(t)] = bytes;
        out.TotalSize += bytes;
        out.MaxSpeed = std::max(out.MaxSpeed, bytes);
    }
    out.AvgSpeed = out.TotalSize / static_cast<std::uint64_t>(duration_s);
    workers_stop.request_stop();
    for (auto& w : workers) w->cancelled = true;
    for (auto& w : workers) w->thread.join();
}

}  // namespace

void download(SpeedResult& out, const vendors::VendorPtr& p, const std::vector<std::string>& files,
              std::int64_t duration_s, std::uint64_t threads, std::uint64_t speed_limit) {
    const auto rate = threads ? static_cast<std::int64_t>(speed_limit / threads) : 0;
    measure(out, duration_s, files.empty() ? 0 : threads,
            [&](Worker& w) { download_thread(w, files, p, duration_s, rate); });
}

void upload(SpeedResult& out, const vendors::VendorPtr& p, const std::string& url, std::int64_t duration_s,
            std::uint64_t threads, std::uint64_t /*speed_limit: unused upstream*/) {
    measure(out, duration_s, threads, [&](Worker& w) { upload_thread(w, url, p, duration_s); });
}

}  // namespace speed

void SpeedMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    auto t1 = net::Clock::now();
    const auto& c = r.Configs;
    auto files = speed::refetch_download_files(proxy, c.DownloadURL);
    speed::download(*this, proxy, files, c.DownloadDuration, c.DownloadThreading, core::gcfg().SpeedLimit);
    log::logf("Speed macro took {}ms",
              std::chrono::duration_cast<std::chrono::milliseconds>(net::Clock::now() - t1).count());
}

void UploadSpeedMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    const auto& c = r.Configs;
    *static_cast<SpeedResult*>(this) = {};
    if (c.UploadDuration > 0) Speeds.assign(static_cast<std::size_t>(c.UploadDuration), 0);
    if (!core::gcfg().EnableUploadSpeedFlag || c.ApiVersion < protocol::ApiV3) return;
    auto url = speed::refetch_upload_url(proxy, c.UploadURL);
    speed::upload(*this, proxy, url, c.UploadDuration, c.UploadThreading, core::gcfg().SpeedLimit);
}

}  // namespace ms::macros
