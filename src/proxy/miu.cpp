// Miu outbound (mihomo adapter/outbound/miu.go, transport/miu).
//
// A lane is a TCP connection with TLS 1.3 on it, authenticated by
// sha256(psk). It carries one stream at a time: OPEN with the destination,
// DATA both ways and END for each direction, in frames inside the outer TLS.
// The first packets of the uplink are cut into TLS records of the lengths the
// padding scheme gives, the last one filled with a PAD frame.
//
// TCP and UoT v2 streams can reuse a synchronized TLS lane. Raw segments
// need access to the underlying TLS buffers; this client declares raw=0,
// as mihomo does when they are unusable.
#include "proxy/miu.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>

#include "proxy/base.hpp"
#include "proxy/crypto.hpp"
#include "proxy/protocols.hpp"
#include "proxy/tls.hpp"
#include "proxy/uot.hpp"

namespace ms::proxy {
namespace miu {

const char kDefaultPaddingScheme[] =
    "stop=8\n"
    "0=30-30\n"
    "1=100-400\n"
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n"
    "4=500-1000\n"
    "5=500-1000\n"
    "6=500-1000\n"
    "7=500-1000";

namespace {

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }

std::string_view trim(std::string_view s) {
    while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
    while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
    return s;
}

std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    for (;;) {
        const auto pos = s.find(sep);
        out.push_back(s.substr(0, pos));
        if (pos == std::string_view::npos) return out;
        s.remove_prefix(pos + 1);
    }
}

// strconv.Atoi: optional sign, decimal digits, within int64.
std::optional<std::int64_t> atoi(std::string_view s) {
    if (s.empty()) return std::nullopt;
    const bool neg = s[0] == '-';
    if (s[0] == '+' || s[0] == '-') s.remove_prefix(1);
    if (s.empty()) return std::nullopt;
    std::int64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        if (v > (INT64_MAX - (c - '0')) / 10) return std::nullopt;
        v = v * 10 + (c - '0');
    }
    return neg ? -v : v;
}

// strconv.ParseUint(s, 10, 32): digits only.
std::optional<std::uint32_t> parse_u32(std::string_view s) {
    if (s.empty()) return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : s) {
        if (c < '0' || c > '9') return std::nullopt;
        v = v * 10 + static_cast<std::uint64_t>(c - '0');
        if (v > UINT32_MAX) return std::nullopt;
    }
    return static_cast<std::uint32_t>(v);
}

}  // namespace

std::map<std::string, std::string> parse_kv(std::string_view text) {
    std::map<std::string, std::string> m;
    for (auto line : split(text, '\n')) {
        line = trim(line);
        const auto eq = line.find('=');
        if (eq != std::string_view::npos) m[std::string(line.substr(0, eq))] = std::string(line.substr(eq + 1));
    }
    return m;
}

SchemePtr parse_padding_scheme(const std::string& text) {
    auto m = parse_kv(text);
    if (m.empty()) return nullptr;
    const auto it = m.find("stop");
    const auto stop = parse_u32(trim(it == m.end() ? std::string_view() : std::string_view(it->second)));
    if (!stop) return nullptr;
    auto p = std::make_shared<PaddingScheme>();
    p->raw = text;
    p->md5 = crypto::hex(crypto::md5(text));
    p->stop = *stop;
    p->scheme = std::move(m);
    return p;
}

SchemePtr default_scheme() {
    static const SchemePtr p = parse_padding_scheme(kDefaultPaddingScheme);
    return p;
}

std::vector<int> PaddingScheme::sizes(std::uint32_t pkt) const {
    std::vector<int> out;
    const auto it = scheme.find(std::to_string(pkt));
    if (it == scheme.end()) return out;
    for (auto r : split(it->second, ',')) {
        r = trim(r);
        if (r == "c") {
            out.push_back(kCheckMark);
            continue;
        }
        const auto dash = r.find('-');
        if (dash == std::string_view::npos) continue;
        auto lo = atoi(r.substr(0, dash)), hi = atoi(r.substr(dash + 1));
        if (!lo || !hi) continue;
        if (*lo > *hi) std::swap(lo, hi);
        if (*lo <= 0 || *hi > INT32_MAX) continue;
        if (*lo == *hi) {
            out.push_back(static_cast<int>(*lo));
            continue;
        }
        out.push_back(static_cast<int>(*lo + static_cast<std::int64_t>(crypto::random_u64() %
                                                                         static_cast<std::uint64_t>(*hi - *lo))));
    }
    return out;
}

std::uint16_t PaddingScheme::padding0() const {
    const auto s = sizes(0);
    if (!s.empty() && s[0] != kCheckMark && s[0] <= 0xffff) return static_cast<std::uint16_t>(s[0]);
    return 30;
}

std::string psk_token(std::string_view psk) {
    psk = trim(psk);
    if (psk.size() < 16) fail("miu: psk too short (need at least 16 characters)");
    return crypto::sha256(psk);
}

std::string frame(unsigned char type, std::string_view payload) {
    std::string f;
    f.reserve(kFrameHead + payload.size());
    f.push_back(static_cast<char>(type));
    put_be16(f, static_cast<std::uint16_t>(payload.size()));
    f.append(payload);
    return f;
}

void append_data(std::string& dst, std::string_view p) {
    while (!p.empty()) {
        const auto k = std::min(p.size(), kMaxData);
        dst += frame(kData, p.substr(0, k));
        p.remove_prefix(k);
    }
}

std::string hello(const std::string& token, const PaddingScheme& scheme) {
    const std::uint16_t padlen = scheme.padding0();
    std::string h = token;
    put_be16(h, padlen);
    h.append(padlen, '\0');
    h += frame(kSettings, "v=2\nraw=0\npadding-md5=" + scheme.md5);
    return h;
}

std::vector<std::string> shape_packet(const PaddingScheme* scheme, std::uint32_t pkt, std::string p) {
    std::vector<std::string> out;
    std::vector<int> sizes;
    if (scheme && pkt < scheme->stop) sizes = scheme->sizes(pkt);
    std::string_view rest(p);
    for (const int size : sizes) {
        if (size == kCheckMark) {
            if (rest.empty()) break;
            continue;
        }
        if (size <= static_cast<int>(kFrameHead) || size >= 8192) break;  // broken scheme
        const auto sz = static_cast<std::size_t>(size);
        if (rest.size() > sz) {
            out.emplace_back(rest.substr(0, sz));
            rest.remove_prefix(sz);
        } else if (!rest.empty()) {
            std::string last(rest);
            if (const long pad = static_cast<long>(sz) - static_cast<long>(rest.size()) - long(kFrameHead); pad > 0)
                last += frame(kPad, std::string(static_cast<std::size_t>(pad), '\0'));
            out.push_back(std::move(last));
            rest = {};
        } else {
            out.push_back(frame(kPad, std::string(sz, '\0')));
        }
    }
    if (!rest.empty()) out.emplace_back(rest);
    return out;
}

}  // namespace miu

namespace {

using namespace miu;

// Negotiation is for the lane's lifetime, not the individual OPEN. Frame
// cursors and packet numbers belong to the stream and start over on reuse.
struct MiuLane {
    StreamPtr conn;
    SchemePtr scheme = default_scheme();
    std::chrono::seconds peer_idle{0};
    std::optional<char> prefetched;
    bool used = false;
};

class MiuLanePool {
public:
    using Dial = std::function<std::unique_ptr<MiuLane>(Deadline)>;
    using Seconds = std::chrono::seconds;
    static constexpr std::size_t kMaxIdle = 32;

    MiuLanePool(Seconds idle, std::size_t min_idle, Dial dial)
        : idle_timeout_(idle), min_idle_(min_idle), dial_(std::move(dial)) {}

    ~MiuLanePool() {
        {
            std::lock_guard lk(mu_);
            stopping_ = true;
            cv_.notify_all();
        }
        if (reaper_.joinable()) reaper_.join();
        if (warmer_.joinable()) warmer_.join();
    }

    std::unique_ptr<MiuLane> get(Deadline dl) {
        auto lane = take(dl);
        {
            std::lock_guard lk(mu_);
            const auto now = net::Clock::now();
            const bool burst = last_open_ != Deadline{} && now - last_open_ <= Seconds(10);
            last_open_ = now;
            if (burst && idle_.size() + pending_ < min_idle_) {
                if (!warmer_.joinable()) {
                    try {
                        warmer_ = std::thread(&MiuLanePool::warm, this);
                    } catch (const std::system_error&) {
                        // Warm lanes are an optimization, not a dial prerequisite.
                    }
                }
                if (warmer_.joinable()) {
                    const auto n = min_idle_ - idle_.size() - pending_;
                    queued_ += n;
                    pending_ += n;
                    cv_.notify_all();
                }
            }
        }
        if (lane) return lane;
        return dial_(dl);
    }

    void put(std::unique_ptr<MiuLane> lane) {
        std::lock_guard lk(mu_);
        put_locked(std::move(lane));
    }

private:
    struct IdleLane {
        std::unique_ptr<MiuLane> lane;
        Deadline since;
    };

    void put_locked(std::unique_ptr<MiuLane> lane) {
        if (stopping_) return;
        const auto now = net::Clock::now();
        if (idle_.size() == kMaxIdle) idle_.erase(idle_.begin());
        idle_.push_back({std::move(lane), now});
        sweep(now);
        if (!reaper_.joinable()) {
            try {
                reaper_ = std::thread(&MiuLanePool::reap, this);
            } catch (const std::system_error&) {
                // Checkout/return still expire idle lanes.
            }
        }
        cv_.notify_all();
    }

    std::unique_ptr<MiuLane> take(Deadline dl) {
        for (;;) {
            std::unique_ptr<MiuLane> lane;
            {
                std::lock_guard lk(mu_);
                sweep(net::Clock::now());
                if (idle_.empty()) return nullptr;
                lane = std::move(idle_.back().lane);
                idle_.pop_back();
                cv_.notify_all();  // TTL ranks changed.
            }
            if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "miu: dial deadline");
            // After END, any Miu bytes or EOF invalidate the idle lane.
            // Fresh warm lanes can have SETTINGS in flight: retain the
            // byte consumed by the probe for their first stream reader.
            if (lane->prefetched) return lane;
            char byte;
            try {
                if (lane->conn->read_some(&byte, 1, std::min(dl, net::after_ms(1))) && !lane->used) {
                    lane->prefetched = byte;
                    return lane;
                }
            } catch (const NetError& e) {
                if (e.timeout() && net::Clock::now() < dl) return lane;
            }
        }
    }

    Deadline expiration(const IdleLane& idle, std::size_t rank) const {
        auto ttl = rank < 4 ? std::max(idle_timeout_, Seconds(120)) : idle_timeout_;
        const auto peer_idle = idle.lane->peer_idle;
        if (peer_idle > Seconds(10)) ttl = std::min(ttl, peer_idle - Seconds(5));
        return idle.since + ttl;
    }

    void sweep(Deadline now) {
        for (std::size_t i = idle_.size(), rank = 0; i > 0; ++rank) {
            auto it = idle_.begin() + --i;
            if (now >= expiration(*it, rank)) idle_.erase(it);
        }
    }

    void reap() {
        std::unique_lock lk(mu_);
        while (!stopping_) {
            sweep(net::Clock::now());
            auto next = Deadline::max();
            for (std::size_t i = 0; i < idle_.size(); ++i)
                next = std::min(next, expiration(idle_[i], idle_.size() - 1 - i));
            if (next == Deadline::max()) cv_.wait(lk);
            else cv_.wait_until(lk, next);
        }
    }

    void warm() {
        std::unique_lock lk(mu_);
        while (!stopping_) {
            cv_.wait(lk, [&] { return stopping_ || queued_ > 0; });
            if (stopping_) return;
            --queued_;
            lk.unlock();
            std::unique_ptr<MiuLane> lane;
            try {
                // Each warm dial is bounded and uses only an immutable
                // endpoint snapshot. It does not inherit an app deadline.
                lane = dial_(net::after_ms(10000));
            } catch (...) {
            }
            lk.lock();
            --pending_;
            if (lane) {
                try {
                    put_locked(std::move(lane));
                } catch (...) {
                }
            }
        }
    }

    const Seconds idle_timeout_;
    const std::size_t min_idle_;
    const Dial dial_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::vector<IdleLane> idle_;
    std::thread reaper_, warmer_;
    Deadline last_open_{};
    std::size_t queued_ = 0, pending_ = 0;
    bool stopping_ = false;
};

// One exclusive lane lease. The underlying TLS object and TCP io_context
// cannot be driven concurrently. Bound each read turn so a waiting writer
// or close can take the lane without waiting for the full read deadline.
class MiuStream final : public net::Stream {
public:
    MiuStream(std::unique_ptr<MiuLane> lane, std::string open, std::weak_ptr<MiuLanePool> pool)
        : lane_(std::move(lane)), open_(std::move(open)), pool_(std::move(pool)),
          remote_(lane_->conn->remote_address()) {}
    ~MiuStream() override { close(); }

    using net::Stream::write_all;

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        auto lk = acquire(dl);
        const auto* p = static_cast<const char*>(buf);
        check_open();
        while (n > 0) {
            check_open();
            const std::size_t k = std::min(n, kMaxBatch);
            send_packet(std::string_view(p, k), dl);
            p += k;
            n -= k;
        }
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (n == 0) return 0;
        for (;;) {
            auto lk = acquire(dl);
            check_open();
            if (interrupted_.exchange(false)) throw NetError(NetError::Kind::Timeout, "miu: read interrupted");
            // Servers that speak first must not wait for an application write.
            if (!opened_) send_packet({}, dl);
            try {
                return read_down(buf, n, std::min(dl, net::after_ms(20)));
            } catch (const NetError& e) {
                if (!e.timeout() || net::Clock::now() >= dl) throw;
                // The frame cursor survives an I/O timeout.
            }
        }
    }

    void close() override {
        if (closing_.exchange(true)) return;
        const auto dl = net::after_ms(3000);
        std::unique_lock lk(io_, dl);
        // If in-flight I/O cannot give up the lane in time, it stays owned by
        // this closed stream and is destroyed, never returned to the pool.
        if (!lk.owns_lock()) return;

        if (broken_) {
            lane_.reset();
            return;
        }
        // Anything short of a complete END discards the connection.
        try {
            auto pool = pool_.lock();
            if (opened_) {
                lane_->conn->write_all(frame(down_ended_ ? kEnd : kReset), dl);
                if (pool) {
                    char discard[4096];
                    while (!down_ended_) read_down(discard, sizeof discard, dl);
                    lane_->used = true;
                }
            }
            if (pool) pool->put(std::move(lane_));
        } catch (...) {
            // Incomplete write, drain timeout, EOF or protocol error.
        }
        lane_.reset();
    }

    std::string remote_address() const override { return remote_; }
    void interrupt() override { interrupted_ = true; }

private:
    std::unique_lock<std::timed_mutex> acquire(Deadline dl) {
        if (closing_) throw NetError(NetError::Kind::Closed, "miu: closed stream");
        // A writer waiting for the current read to finish holds turn_,
        // preventing the reader from immediately starting another slice.
        std::unique_lock turn(turn_, dl);
        if (!turn.owns_lock()) throw NetError(NetError::Kind::Timeout, "miu: I/O deadline");
        std::unique_lock lk(io_, dl);
        if (!lk.owns_lock() || net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "miu: I/O deadline");
        return lk;
    }

    void check_open() const {
        if (closing_) throw NetError(NetError::Kind::Closed, "miu: closed stream");
        if (broken_) fail("miu: broken lane");
    }

    // One batch as the next packet, preceded by OPEN if that is still to go.
    void send_packet(std::string_view b, Deadline dl) {
        std::string frames;
        frames.reserve((opened_ ? 0 : open_.size()) + b.size() + (b.size() / kMaxData + 1) * kFrameHead);
        if (!opened_) frames = open_;
        append_data(frames, b);
        try {
            for (const auto& rec : shape_packet(lane_->scheme.get(), pkt_, std::move(frames)))
                lane_->conn->write_all(rec, dl);
        } catch (...) {
            broken_ = true;  // A TLS record may have been partially written.
            throw;
        }
        opened_ = true;
        ++pkt_;
    }

    std::size_t read_lane(void* p, std::size_t size, Deadline dl) {
        if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "miu: read deadline");
        if (lane_->prefetched) {
            *static_cast<char*>(p) = *lane_->prefetched;
            lane_->prefetched.reset();
            return 1;
        }
        try {
            const auto got = lane_->conn->read_some(p, size, dl);
            if (got == 0) throw NetError(NetError::Kind::Closed, "miu: lane closed before END");
            return got;
        } catch (const NetError& e) {
            if (!e.timeout()) broken_ = true;
            throw;
        }
    }

    std::size_t read_down(void* p, std::size_t size, Deadline dl) {
        while (!down_ended_) {
            if (data_left_ > 0) {
                const auto got = read_lane(p, std::min(size, data_left_), dl);
                data_left_ -= got;
                return got;
            }
            next_frame(dl);
        }
        return 0;
    }

    // Reads until `got` reaches `size`; progress survives a timeout.
    void fill(char* p, std::size_t size, std::size_t& got, Deadline dl) {
        while (got < size) got += read_lane(p + got, size - got, dl);
    }

    void next_frame(Deadline dl) {
        fill(head_, kFrameHead, head_n_, dl);
        const auto typ = static_cast<unsigned char>(head_[0]);
        const std::size_t len = be16(head_ + 1);
        if (typ == kData) {
            head_n_ = 0;
            data_left_ = len;
            return;
        }
        if (typ == kRaw) {
            broken_ = true;
            fail("miu: unexpected RAW frame");
        }
        body_.resize(len);
        fill(body_.data(), len, body_n_, dl);
        head_n_ = body_n_ = 0;
        switch (typ) {
            case kPad:
                return;
            case kEnd:
                if (len != 0) {
                    broken_ = true;
                    fail("miu: bad END frame");
                }
                down_ended_ = true;
                return;
            case kServerSettings: {
                const auto kv = parse_kv(body_);
                const auto it = kv.find("idle");
                if (it != kv.end()) {
                    const auto seconds = atoi(trim(it->second));
                    if (seconds && *seconds > 0)
                        lane_->peer_idle = std::chrono::seconds(std::min<std::int64_t>(*seconds, INT32_MAX));
                }
                return;
            }
            case kUpdatePadding:
                if (auto scheme = parse_padding_scheme(body_)) lane_->scheme = std::move(scheme);
                return;
            default:
                broken_ = true;
                fail("miu: unexpected frame type " + std::to_string(typ));
        }
    }

    std::unique_ptr<MiuLane> lane_;
    const std::string open_;
    const std::weak_ptr<MiuLanePool> pool_;
    const std::string remote_;
    std::timed_mutex turn_, io_;
    std::uint32_t pkt_ = 1;
    bool opened_ = false, down_ended_ = false, broken_ = false;
    std::atomic<bool> closing_{false}, interrupted_{false};
    char head_[kFrameHead] = {};
    std::size_t head_n_ = 0, body_n_ = 0, data_left_ = 0;
    std::string body_;
};

std::string open_frame(const std::string& host, std::uint16_t port) {
    if (host.empty() || host.size() > 255) fail("miu: bad domain length");
    return frame(kOpen, socks_addr(host, port));
}

class MiuOutbound final : public Outbound {
public:
    std::string type_name() const override { return "Miu"; }
    bool supports_udp() const override { return udp; }

    std::unique_ptr<MiuStream> open(std::string dest, Deadline dl) {
        return std::make_unique<MiuStream>(lanes->get(dl), std::move(dest), lanes);
    }

    StreamPtr dial(const std::string& host, std::uint16_t p, Deadline dl) override {
        // The server does not acknowledge OPEN: an unreachable target shows
        // up as an immediate END on the first read.
        return open(open_frame(host, p), dl);
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        if (!udp) fail("miu: UDP is disabled");
        // UoT v2, not connected: the request (isConnect 0 and the first
        // destination) leaves with the first packet, right after OPEN.
        return std::make_unique<UotPacketConn>(open(open_frame(uot_destination(true), 0), dl), true);
    }

    std::shared_ptr<MiuLanePool> lanes;
    bool udp = false;
};

}  // namespace

OutboundPtr make_miu(const Opts& o, std::string& err) {
    auto ob = std::make_unique<MiuOutbound>();
    fill_common(*ob, o);
    ob->udp = o.boolean("udp");
    auto tls = parse_tls(o, ob->server, "sni");
    tls.enabled = true;  // `tls` is accepted for compatibility: Miu always runs over TLS
    tls.tls13_only = true;
    if (tls.reality.enabled && o.str("client-fingerprint").empty()) {
        err = "miu: reality-opts needs client-fingerprint";
        return nullptr;
    }
    std::string token;
    try {
        token = psk_token(o.str("psk"));
    } catch (const std::exception& e) {
        err = e.what();
        return nullptr;
    }

    const auto idle = o.integer("idle-session-timeout");
    const auto min_idle = o.integer("min-idle-session");
    ob->lanes = std::make_shared<MiuLanePool>(
        std::chrono::seconds(idle > 0 ? std::min<std::int64_t>(idle, INT32_MAX) : 30),
        min_idle > 0 ? std::min<std::uint64_t>(min_idle, MiuLanePool::kMaxIdle) : 2,
        [o, tls = std::move(tls), token = std::move(token), host = ob->server, port = ob->port](Deadline dl) {
            // A new physical lane performs TLS once, then sends the Miu
            // authentication header and SETTINGS together.
            auto lane = std::make_unique<MiuLane>();
            auto s = dial_server(host, port, dl, o);
            lane->conn = tls_handshake(std::move(s), tls, dl);
            lane->conn->write_all(hello(token, *lane->scheme), dl);
            return lane;
        });
    return ob;
}

}  // namespace ms::proxy
