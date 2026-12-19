#include "proxy/mekya.hpp"

#include <algorithm>
#include <charconv>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

#include "net/url.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/mkcp.hpp"
#include "proxy/xhttp.hpp"

namespace ms::proxy::mekya {
namespace {

struct Config {
    mkcp::Config kcp;
    net::Url uri;
    std::size_t max_request_size = 65536, h2_pool_size = 1;
    std::chrono::milliseconds poll_interval{50}, write_delay{5};
};

unsigned number(const Opts& o, const char* key, unsigned fallback, unsigned max) {
    if (!o.has(key)) return fallback;
    const auto text = o.str(key);
    unsigned n = 0;
    const auto end = text.data() + text.size();
    const auto r = std::from_chars(text.data(), end, n);
    if (r.ec != std::errc{} || r.ptr != end || n > max) fail(std::string("mekya: invalid ") + key);
    return n ? n : fallback;
}

Config parse(const Opts& opts, const std::string& dial_address) {
    const Opts o = opts.sub("mekya-opts");
    Config c;
    const auto raw = o.str("url");
    const auto configured = raw.starts_with("//") ? "https:" + raw : raw;
    auto u = net::Url::parse(configured.empty() ? "https://" + dial_address : configured);
    if (!u || u->scheme != "https" || u->host.empty() || !u->port_or_default() || !u->userinfo.empty() ||
        configured.find_first_of("\r\n\0 \t", 0, 5) != std::string::npos)
        fail("mekya: expected an https URL without userinfo");
    c.uri = std::move(*u);
    c.h2_pool_size = number(o, "h2-pool-size", 1, 32);
    c.max_request_size = number(o, "max-request-size", 65536, 8 * 1024 * 1024);
    c.poll_interval = std::chrono::milliseconds(number(o, "polling-interval-initial", 50, 60000));
    c.write_delay = std::chrono::milliseconds(number(o, "max-write-delay", 5, 60000));
    c.kcp = mkcp::parse_kcp(o.sub("kcp"));
    if (c.kcp.mtu < 576 || c.kcp.mtu > 65500 || c.kcp.tti == 0 || c.kcp.tti > 1000)
        fail("mekya: invalid KCP mtu or tti");
    if (c.max_request_size < static_cast<std::size_t>(c.kcp.mtu) + 2)
        fail("mekya: max-request-size is too small for one KCP packet");
    return c;
}

// Each POST is a bundle of packets and offers a streaming downlink. Keep
// one worker available for an upload even while the poll workers are
// waiting for their responses.
class Carrier final : public mkcp::DatagramIo {
public:
    Carrier(const Config& config, std::shared_ptr<xhttp::PostClient> http, std::string remote)
        : cfg_(config), http_(std::move(http)), remote_(std::move(remote)),
          headers_{{"X-Session-ID", base64_encode(crypto::random_bytes(16), true, false)}},
          poll_at_(net::Clock::now() + cfg_.poll_interval) {
        try {
            constexpr int workers = 4;
            threads_.reserve(workers);
            for (int i = 0; i < workers; ++i)
                threads_.emplace_back([this, polling = i != 0] { run(polling); });
        } catch (...) {
            shutdown();
            throw;
        }
    }
    ~Carrier() override { shutdown(); }

    bool send(std::string_view data) override {
        if (data.empty() || data.size() > 65535 || data.size() + 2 > cfg_.max_request_size) return false;
        std::lock_guard lk(mu_);
        if (stopping_ || outgoing_.size() == kQueueLimit) return false;
        outgoing_.emplace_back(data, net::Clock::now());
        outgoing_size_ += data.size() + 2;
        cv_.notify_all();
        return true;
    }

    std::size_t receive(void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock lk(mu_);
        cv_.wait_until(lk, dl, [&] { return stopping_ || !incoming_.empty(); });
        if (stopping_ || incoming_.empty()) return 0;
        auto packet = std::move(incoming_.front());
        incoming_.pop_front();
        cv_.notify_all();
        return packet.copy(static_cast<char*>(buf), n);
    }

    void stop() noexcept override {
        std::lock_guard lk(mu_);
        stopping_ = true;
        cv_.notify_all();
    }

    std::string remote_address() const override { return remote_; }

private:
    static constexpr std::size_t kQueueLimit = 256;

    void shutdown() noexcept {
        stop();
        for (auto& t : threads_) if (t.joinable()) t.join();
    }

    bool take_batch(bool polling, std::string& body) {
        std::unique_lock lk(mu_);
        while (!stopping_) {
            const auto now = net::Clock::now();
            if (!outgoing_.empty()) {
                const auto ready = outgoing_.front().second + cfg_.write_delay;
                if (now < ready && outgoing_size_ < cfg_.max_request_size) {
                    cv_.wait_until(lk, ready);
                    continue;
                }
                while (!outgoing_.empty()) {
                    const auto& datagram = outgoing_.front().first;
                    if (body.size() + 2 + datagram.size() > cfg_.max_request_size) break;
                    put_be16(body, static_cast<std::uint16_t>(datagram.size()));
                    body += datagram;
                    outgoing_size_ -= datagram.size() + 2;
                    outgoing_.pop_front();
                }
                poll_at_ = now + cfg_.poll_interval;
                return true;
            }
            if (polling && now >= poll_at_) {
                poll_at_ = now + cfg_.poll_interval;
                return true;
            }
            if (polling) cv_.wait_until(lk, poll_at_);
            else cv_.wait(lk);
        }
        return false;
    }

    void run(bool polling) noexcept {
        for (;;) {
            try {
                std::string body;
                if (!take_batch(polling, body)) return;
                // Bound the lifetime of a response and of a worker on
                // shutdown. Abandoned bundles are recovered by mKCP ARQ.
                const auto dl = net::after_ms(2000);
                auto response = http_->post(cfg_.uri.host_header(), cfg_.uri.request_target(), headers_,
                                            std::move(body), dl);
                if (response.status < 200 || response.status >= 300)
                    fail("mekya: POST returned HTTP " + std::to_string(response.status));
                char header[2];
                while (response.body->read_some(header, 1, dl)) {
                    response.body->read_exact(header + 1, 1, dl);
                    const auto size = be16(header);
                    if (size == 0) continue;
                    std::string datagram(size, '\0');
                    response.body->read_exact(datagram.data(), datagram.size(), dl);
                    std::unique_lock lk(mu_);
                    cv_.wait_until(lk, dl, [&] { return stopping_ || incoming_.size() < kQueueLimit; });
                    if (stopping_) return;
                    if (incoming_.size() == kQueueLimit) break;
                    incoming_.push_back(std::move(datagram));
                    cv_.notify_all();
                }
            } catch (...) {
                // Network failures don't inject bytes into KCP. A later
                // poll/retransmission may establish a new HTTP connection.
                std::unique_lock lk(mu_);
                if (cv_.wait_until(lk, net::after_ms(20), [&] { return stopping_; })) return;
            }
        }
    }

    const Config cfg_;
    const std::shared_ptr<xhttp::PostClient> http_;
    const std::string remote_;
    const std::vector<std::pair<std::string, std::string>> headers_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::pair<std::string, Deadline>> outgoing_;
    std::deque<std::string> incoming_;
    Deadline poll_at_;
    std::size_t outgoing_size_ = 0;
    bool stopping_ = false;
    std::vector<std::thread> threads_;
};

}  // namespace

struct Client::State {
    State(const Opts& opts, const std::string& server, std::uint16_t port, TlsConfig tls)
        : remote(net::join_host_port(server, port)), cfg(parse(opts, remote)) {
        if (tls.enabled && tls.alpn.empty()) tls.alpn = {"h2", "http/1.1"};
        http = std::make_shared<xhttp::PostClient>(
            xhttp::Endpoint{opts, server, port, std::move(tls), xhttp::Version::H2}, cfg.h2_pool_size);
    }

    std::string remote;
    Config cfg;
    std::shared_ptr<xhttp::PostClient> http;
};

Client::Client(const Opts& opts, const std::string& server, std::uint16_t port, TlsConfig tls)
    : state_(std::make_shared<State>(opts, server, port, std::move(tls))) {}
Client::~Client() = default;

StreamPtr Client::dial(Deadline dl) const {
    if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "mekya: dial deadline exceeded");
    return mkcp::dial(std::make_unique<Carrier>(state_->cfg, state_->http, state_->remote), state_->cfg.kcp);
}

}  // namespace ms::proxy::mekya
