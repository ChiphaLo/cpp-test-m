// mKCP (mihomo's transport/mkcp, the VMess `network: mkcp` / `kcp`): V2Ray's
// KCP variant over UDP. Segments (data, ack, ping, terminate) carry a
// 16-bit conversation; packets are sealed by the FNV-1a "simple
// authenticator" or, with a `seed`, AES-128-GCM keyed by SHA-256(seed)
// with a random nonce, behind an optional fake header (srtp, utp,
// wechat-video, dtls, wireguard). Retransmission, RTT/RTO, the in-flight
// windows from uplink/downlink capacity, optional congestion control and
// the close handshake follow mihomo's Conn.
#include "proxy/mkcp.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>

#include "proxy/crypto.hpp"

namespace ms::proxy::mkcp {

namespace {

using crypto::Bytes;
using net::NetError;

constexpr std::uint8_t kAck = 0, kData = 1, kTerminate = 2, kPing = 3;
constexpr std::uint8_t kOptClose = 1;
constexpr int kDataOverhead = 18;

std::uint16_t rand16() { return static_cast<std::uint16_t>(crypto::random_u64() >> 48); }

void be16put(char* p, std::uint16_t v) {
    p[0] = static_cast<char>(v >> 8);
    p[1] = static_cast<char>(v);
}
void be32put(char* p, std::uint32_t v) {
    p[0] = static_cast<char>(v >> 24);
    p[1] = static_cast<char>(v >> 16);
    p[2] = static_cast<char>(v >> 8);
    p[3] = static_cast<char>(v);
}

// ------------------------------------------------------------- headers
class Header {
public:
    explicit Header(const std::string& name) {
        const std::string n = lower(name);
        if (n == "srtp") kind_ = Srtp, a_ = 0xb5e8, b_ = rand16();
        else if (n == "utp") kind_ = Utp, a_ = 1, b_ = rand16();
        else if (n == "wechat-video" || n == "wechat") kind_ = Wechat, sn_ = rand16();
        else if (n == "dtls") kind_ = Dtls, a_ = rand16(), b_ = 17;
        else if (n == "wireguard") kind_ = Wireguard;
    }
    int size() const {
        switch (kind_) {
            case Srtp: case Utp: case Wireguard: return 4;
            case Wechat: case Dtls: return 13;
            default: return 0;
        }
    }
    void serialize(char* b) {
        switch (kind_) {
            case Srtp:
                ++b_;
                be16put(b, a_);
                be16put(b + 2, b_);
                break;
            case Utp:
                be16put(b, b_);
                b[2] = static_cast<char>(a_);
                b[3] = 0;
                break;
            case Wechat: {
                ++sn_;
                static const unsigned char tail[] = {0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30};
                b[0] = static_cast<char>(0xa1);
                b[1] = 0x08;
                be32put(b + 2, sn_);
                std::memcpy(b + 6, tail, sizeof tail);
                break;
            }
            case Dtls:
                b[0] = 23;
                b[1] = static_cast<char>(254);
                b[2] = static_cast<char>(253);
                be16put(b + 3, a_);
                b[5] = b[6] = 0;
                be32put(b + 7, seq_++);
                be16put(b + 11, b_);
                b_ = static_cast<std::uint16_t>(b_ + 17);
                if (b_ > 100) b_ = static_cast<std::uint16_t>(b_ - 50);
                break;
            case Wireguard:
                b[0] = 0x04;
                b[1] = b[2] = b[3] = 0;
                break;
            default:
                break;
        }
    }

private:
    enum Kind { None, Srtp, Utp, Wechat, Dtls, Wireguard } kind_ = None;
    std::uint16_t a_ = 0, b_ = 0;
    std::uint32_t sn_ = 0, seq_ = 0;
};

// ------------------------------------------------------------ security
class Security {
public:
    explicit Security(const std::string& seed) {
        if (!seed.empty()) gcm_ = crypto::make_aead("aes-128-gcm", crypto::sha256(seed).substr(0, 16));
    }
    int nonce_size() const { return gcm_ ? 12 : 0; }
    int overhead() const { return gcm_ ? 16 : 6; }

    Bytes seal(const Bytes& plain) const {
        if (gcm_) {
            const Bytes nonce = crypto::random_bytes(12);
            return nonce + gcm_->seal(nonce, plain);
        }
        Bytes d(6, '\0');
        be16put(d.data() + 4, static_cast<std::uint16_t>(plain.size()));
        d += plain;
        be32put(d.data(), crypto::fnv1a32(std::string_view(d).substr(4)));
        const std::size_t len = d.size();
        if (len % 4) d.append(4 - len % 4, '\0');
        for (std::size_t i = 4; i < d.size(); ++i) d[i] ^= d[i - 4];
        d.resize(len);
        return d;
    }
    bool open(std::string_view in, Bytes& out) const {
        if (gcm_) {
            if (in.size() <= 12 + 16) return false;
            return gcm_->open(in.substr(0, 12), in.substr(12), out);
        }
        Bytes d(in);
        const std::size_t len = d.size();
        if (len % 4) d.append(4 - len % 4, '\0');
        for (std::size_t i = d.size(); i-- > 4;) d[i] ^= d[i - 4];
        d.resize(len);
        if (d.size() < 6) return false;
        if (be32(d.data()) != crypto::fnv1a32(std::string_view(d).substr(4))) return false;
        if (d.size() - 6 != be16(d.data() + 4)) return false;
        out = d.substr(6);
        return true;
    }

private:
    crypto::AeadPtr gcm_;
};

// ------------------------------------------------------------ segments
struct DataSeg {
    std::uint8_t option = 0;
    std::uint32_t timestamp = 0, number = 0, sending_next = 0, timeout = 0, transmit = 0;
    Bytes payload;
};

struct Parsed {
    std::uint16_t conv = 0;
    std::uint8_t cmd = 0, option = 0;
    // data
    std::uint32_t timestamp = 0, number = 0, sending_next = 0;
    Bytes payload;
    // ack
    std::uint32_t receiving_window = 0, receiving_next = 0;
    std::vector<std::uint32_t> numbers;
    // command only
    std::uint32_t peer_rto = 0;
};

std::vector<Parsed> parse_segments(std::string_view b) {
    std::vector<Parsed> out;
    while (b.size() >= 4) {
        Parsed p;
        p.conv = be16(b.data());
        p.cmd = static_cast<std::uint8_t>(b[2]);
        p.option = static_cast<std::uint8_t>(b[3]);
        b.remove_prefix(4);
        if (p.cmd == kData) {
            if (b.size() < 14) break;
            const std::size_t n = be16(b.data() + 12);
            if (b.size() < 14 + n) break;
            p.timestamp = be32(b.data());
            p.number = be32(b.data() + 4);
            p.sending_next = be32(b.data() + 8);
            p.payload = Bytes(b.substr(14, n));
            b.remove_prefix(14 + n);
        } else if (p.cmd == kAck) {
            if (b.size() < 13) break;
            const std::size_t count = static_cast<unsigned char>(b[12]);
            if (b.size() < 13 + count * 4) break;
            p.receiving_window = be32(b.data());
            p.receiving_next = be32(b.data() + 4);
            p.timestamp = be32(b.data() + 8);
            for (std::size_t i = 0; i < count; ++i) p.numbers.push_back(be32(b.data() + 13 + 4 * i));
            b.remove_prefix(13 + count * 4);
        } else {
            if (b.size() < 12) break;
            p.sending_next = be32(b.data());
            p.receiving_next = be32(b.data() + 4);
            p.peer_rto = be32(b.data() + 8);
            b.remove_prefix(12);
        }
        out.push_back(std::move(p));
    }
    return out;
}

Bytes data_bytes(std::uint16_t conv, const DataSeg& s) {
    Bytes b(kDataOverhead + s.payload.size(), '\0');
    be16put(b.data(), conv);
    b[2] = static_cast<char>(kData);
    b[3] = static_cast<char>(s.option);
    be32put(b.data() + 4, s.timestamp);
    be32put(b.data() + 8, s.number);
    be32put(b.data() + 12, s.sending_next);
    be16put(b.data() + 16, static_cast<std::uint16_t>(s.payload.size()));
    std::memcpy(b.data() + 18, s.payload.data(), s.payload.size());
    return b;
}

std::atomic<std::uint32_t> g_conv{static_cast<std::uint32_t>(crypto::random_u64() >> 48)};

enum State { Active, ReadyToClose, PeerClosed, Terminating, PeerTerminating, Terminated };

class UdpIo final : public DatagramIo {
public:
    UdpIo(int fd, std::string remote) : fd_(fd), remote_(std::move(remote)) {}
    ~UdpIo() override { ::close(fd_); }
    bool send(std::string_view data) override { return ::send(fd_, data.data(), data.size(), 0) >= 0; }
    std::size_t receive(void* buf, std::size_t n, Deadline dl) override {
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(dl - net::Clock::now()).count();
        if (wait <= 0) return 0;
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, static_cast<int>(std::min<std::int64_t>(wait, 200))) <= 0) return 0;
        const auto nread = ::recv(fd_, buf, n, MSG_DONTWAIT);
        return nread > 0 ? static_cast<std::size_t>(nread) : 0;
    }
    void stop() noexcept override {}  // reader already has a bounded poll deadline
    std::string remote_address() const override { return remote_; }

private:
    int fd_;
    std::string remote_;
};

// ---------------------------------------------------------------- conn
class Conn final : public net::Stream {
public:
    Conn(std::unique_ptr<DatagramIo> io, const Config& cfg)
        : io_(std::move(io)), cfg_(cfg), header_(cfg.header), security_(cfg.seed),
          conv_(static_cast<std::uint16_t>(++g_conv)), created_(std::chrono::steady_clock::now()) {
        const int overhead = security_.overhead() + header_.size();
        mss_ = static_cast<int>(cfg_.mtu) - overhead - kDataOverhead;
        if (mss_ < 576) mss_ = 576;
        min_rtt_ = cfg_.tti;
        control_window_ = cfg_.sending_in_flight();
        try {
            reader_ = std::thread([this] { read_loop(); });
            flusher_ = std::thread([this] { flush_loop(); });
        } catch (...) {
            stop_ = true;
            io_->stop();
            if (reader_.joinable()) reader_.join();
            throw;
        }
    }
    ~Conn() override {
        // Tell the peer at once instead of running mihomo's slow close.
        Bytes terminate;
        {
            std::lock_guard<std::mutex> l(mu_);
            if (state_ != Terminated) terminate = ping_locked(kTerminate, elapsed());
        }
        if (!terminate.empty()) write_raw(terminate);
        stop_ = true;
        io_->stop();
        wake_.notify_all();
        cv_.notify_all();
        if (flusher_.joinable()) flusher_.join();
        if (reader_.joinable()) reader_.join();
    }

    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        std::unique_lock<std::mutex> l(mu_);
        for (;;) {
            if (read_pos_ < read_buf_.size()) {
                const std::size_t k = std::min(n, read_buf_.size() - read_pos_);
                std::memcpy(buf, read_buf_.data() + read_pos_, k);
                read_pos_ += k;
                if (read_pos_ == read_buf_.size()) {
                    read_buf_.clear();
                    read_pos_ = 0;
                }
                l.unlock();
                wake_flush();
                return k;
            }
            if (state_ == ReadyToClose || state_ == Terminating || state_ == Terminated || stop_) return 0;
            if (interrupted_) {
                interrupted_ = false;
                throw NetError(NetError::Kind::Timeout, "interrupted");
            }
            if (cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "mkcp: read timeout");
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        const char* p = static_cast<const char*>(buf);
        std::size_t done = 0;
        while (done < n) {
            const std::size_t k = std::min<std::size_t>(n - done, static_cast<std::size_t>(mss_));
            std::unique_lock<std::mutex> l(mu_);
            for (;;) {
                if (state_ != Active || stop_) throw NetError(NetError::Kind::Closed, "mkcp: io: read/write on closed pipe");
                if (send_window_.size() <= cfg_.sending_buffer()) break;
                if (cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                    throw NetError(NetError::Kind::Timeout, "mkcp: write timeout");
            }
            DataSeg s;
            s.number = send_next_++;
            s.payload.assign(p + done, k);
            send_window_.push_back(std::move(s));
            l.unlock();
            cv_.notify_all();
            wake_flush();
            done += k;
        }
    }

    void close() override {
        bool terminate = false;
        {
            std::lock_guard<std::mutex> l(mu_);
            switch (state_) {
                case Active: set_state(ReadyToClose); break;
                case PeerClosed: set_state(Terminating); break;
                case PeerTerminating:
                    set_state(Terminated);
                    terminate = true;
                    break;
                default: break;
            }
        }
        if (!terminate) flush();
        cv_.notify_all();
    }

    std::string remote_address() const override { return io_->remote_address(); }
    void interrupt() override {
        std::lock_guard<std::mutex> l(mu_);
        interrupted_ = true;
        cv_.notify_all();
    }

private:
    std::uint32_t elapsed() const {
        return static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - created_).count());
    }

    void wake_flush() {
        {
            std::lock_guard<std::mutex> l(wake_mu_);
            wake_flag_ = true;
        }
        wake_.notify_one();
    }

    Bytes pack(const Bytes& segment) {
        Bytes out(static_cast<std::size_t>(header_.size()), '\0');
        if (header_.size()) header_.serialize(out.data());
        out += security_.seal(segment);
        return out;
    }
    void write_raw(const Bytes& segment) {
        const Bytes pkt = pack(segment);
        for (int i = 0; i < 5 && !stop_; ++i) {
            if (io_->send(pkt)) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    void read_loop() {
        std::string buf(64 * 1024, '\0');
        while (!stop_) {
            const auto got = io_->receive(buf.data(), buf.size(), net::after_ms(200));
            if (got == 0) continue;
            std::string_view b(buf.data(), got);
            const int hs = header_.size();
            if (static_cast<int>(b.size()) <= hs) continue;
            b.remove_prefix(static_cast<std::size_t>(hs));
            Bytes plain;
            if (!security_.open(b, plain)) continue;
            input(parse_segments(plain));
        }
    }

    void input(std::vector<Parsed> segs) {
        if (segs.empty()) return;
        bool wake = false, terminate = false;
        {
            std::lock_guard<std::mutex> l(mu_);
            const std::uint32_t current = elapsed();
            if (state_ == Terminated) return;
            last_incoming_ = current;
            for (auto& s : segs) {
                if (s.conv != conv_) break;
                if (s.cmd == kData) {
                    handle_option(s.option);
                    process_sending_next(s.sending_next);
                    const std::uint32_t idx = s.number - recv_next_;
                    if (idx < cfg_.receiving_in_flight()) {
                        acks_.push_back({s.number, s.timestamp, 0});
                        ack_dirty_ = true;
                        if (!recv_cache_.count(s.number)) recv_cache_[s.number] = std::move(s.payload);
                    }
                    deliver();
                    wake = true;
                } else if (s.cmd == kAck) {
                    handle_option(s.option);
                    if (s.receiving_window > remote_recv_win_) remote_recv_win_ = s.receiving_window;
                    process_receiving_next(s.receiving_next);
                    if (s.numbers.empty()) continue;
                    std::uint32_t maxack = 0;
                    bool maxack_removed = false;
                    for (auto number : s.numbers) {
                        const bool removed = process_ack(number);
                        if (maxack < number) {
                            maxack = number;
                            maxack_removed = removed;
                        }
                    }
                    if (maxack_removed) {
                        fast_ack(maxack);
                        if (current - s.timestamp < 10000) update_rtt(current - s.timestamp, current);
                    }
                    wake = true;
                } else {
                    handle_option(s.option);
                    if (s.cmd == kTerminate) {
                        switch (state_) {
                            case Active: case PeerClosed: set_state(PeerTerminating); break;
                            case ReadyToClose: set_state(Terminating); break;
                            case Terminating:
                                set_state(Terminated);
                                terminate = true;
                                break;
                            default: break;
                        }
                    }
                    process_receiving_next(s.receiving_next);
                    process_sending_next(s.sending_next);
                    update_peer_rto(s.peer_rto, current);
                }
            }
        }
        cv_.notify_all();
        if (wake) wake_flush();
        (void)terminate;
    }

    void handle_option(std::uint8_t opt) {
        if (opt & kOptClose) {
            if (state_ == ReadyToClose) set_state(Terminating);
            else if (state_ == Active) set_state(PeerClosed);
        }
    }
    void deliver() {
        for (;;) {
            auto it = recv_cache_.find(recv_next_);
            if (it == recv_cache_.end()) break;
            read_buf_ += it->second;
            recv_cache_.erase(it);
            ++recv_next_;
        }
    }
    void process_sending_next(std::uint32_t next) {
        const std::size_t before = acks_.size();
        acks_.erase(std::remove_if(acks_.begin(), acks_.end(), [&](const AckItem& a) { return a.number < next; }),
                    acks_.end());
        if (acks_.size() != before) ack_dirty_ = true;
    }
    void process_receiving_next(std::uint32_t next) {
        send_window_.erase(std::remove_if(send_window_.begin(), send_window_.end(),
                                          [&](const DataSeg& s) { return s.number < next; }),
                           send_window_.end());
        find_first_unacked();
    }
    bool process_ack(std::uint32_t number) {
        if (number - first_unacked_ > 0x7fffffff || number - send_next_ < 0x7fffffff) return false;
        for (auto it = send_window_.begin(); it != send_window_.end(); ++it) {
            if (it->number != number) continue;
            if (total_in_flight_ > 0) --total_in_flight_;
            send_window_.erase(it);
            find_first_unacked();
            return true;
        }
        return false;
    }
    void fast_ack(std::uint32_t number) {
        if (send_window_.empty()) return;
        const std::uint32_t reduction = rto_ / 3;
        if (!reduction) return;
        for (auto& s : send_window_) {
            if (number == s.number || number - s.number > 0x7fffffff) return;
            if (s.transmit > 0 && s.timeout > reduction) s.timeout -= reduction;
        }
    }
    void find_first_unacked() {
        const std::uint32_t first = first_unacked_;
        first_unacked_ = send_window_.empty() ? send_next_ : send_window_.front().number;
        if (first != first_unacked_) first_unacked_updated_ = true;
    }
    void set_state(State s) {
        if (state_ == s) return;
        state_ = s;
        state_begin_ = elapsed();
        if (s == PeerClosed || s == Terminating || s == PeerTerminating || s == Terminated) send_window_.clear();
    }
    void update_rtt(std::uint32_t rtt, std::uint32_t current) {
        if (rtt > 0x7fffffff) return;
        if (srtt_ == 0) {
            srtt_ = rtt;
            rtt_var_ = rtt / 2;
        } else {
            const std::uint32_t delta = srtt_ > rtt ? srtt_ - rtt : rtt - srtt_;
            rtt_var_ = (3 * rtt_var_ + delta) / 4;
            srtt_ = (7 * srtt_ + rtt) / 8;
            if (srtt_ < min_rtt_) srtt_ = min_rtt_;
        }
        std::uint32_t rto = min_rtt_ < 4 * rtt_var_ ? srtt_ + 4 * rtt_var_ : srtt_ + rtt_var_;
        if (rto > 10000) rto = 10000;
        rto_ = rto * 5 / 4;
        rto_updated_ = current;
    }
    void update_peer_rto(std::uint32_t rto, std::uint32_t current) {
        if (rto == 0 || current - rto_updated_ < 3000) return;
        rto_updated_ = current;
        rto_ = rto;
    }
    void on_packet_loss(std::uint32_t rate) {
        if (rto_ == 0) return;
        if (rate >= 15) control_window_ = 3 * control_window_ / 4;
        else if (rate <= 5) control_window_ += control_window_ / 4;
        if (control_window_ < 16) control_window_ = 16;
        const std::uint32_t max = 2 * cfg_.sending_in_flight();
        if (control_window_ > max) control_window_ = max;
    }

    Bytes ping_locked(std::uint8_t cmd, std::uint32_t current) {
        Bytes b(16, '\0');
        be16put(b.data(), conv_);
        b[2] = static_cast<char>(cmd);
        b[3] = static_cast<char>(state_ == ReadyToClose ? kOptClose : 0);
        be32put(b.data() + 4, first_unacked_);
        be32put(b.data() + 8, recv_next_);
        be32put(b.data() + 12, rto_);
        last_ping_ = current;
        return b;
    }
    Bytes ack_bytes(const std::vector<std::uint32_t>& numbers, std::uint32_t ts) const {
        Bytes b(17 + 4 * numbers.size(), '\0');
        be16put(b.data(), conv_);
        b[2] = static_cast<char>(kAck);
        b[3] = static_cast<char>(state_ == ReadyToClose ? kOptClose : 0);
        be32put(b.data() + 4, recv_next_ + cfg_.receiving_in_flight());
        be32put(b.data() + 8, recv_next_);
        be32put(b.data() + 12, ts);
        b[16] = static_cast<char>(numbers.size());
        for (std::size_t i = 0; i < numbers.size(); ++i) be32put(b.data() + 17 + 4 * i, numbers[i]);
        return b;
    }

    void flush_acks(std::uint32_t current, std::vector<Bytes>& out) {
        if (acks_.empty()) return;
        std::vector<std::uint32_t> candidates, list;
        std::uint32_t ts = 0;
        for (auto& item : acks_) {
            if (item.next_flush > current) {
                if (candidates.size() < 128) candidates.push_back(item.number);
                continue;
            }
            list.push_back(item.number);
            if (item.timestamp - ts < 0x7fffffff) ts = item.timestamp;
            std::uint32_t timeout = rto_ / 2;
            if (timeout < 20) timeout = 20;
            item.next_flush = current + timeout;
            if (list.size() == 128) {
                out.push_back(ack_bytes(list, ts));
                list.clear();
                ts = 0;
                ack_dirty_ = false;
            }
        }
        if (ack_dirty_ || !list.empty()) {
            for (auto n : candidates) {
                if (list.size() == 128) break;
                list.push_back(n);
            }
            out.push_back(ack_bytes(list, ts));
            ack_dirty_ = false;
        }
    }

    void flush_send(std::uint32_t current, std::vector<Bytes>& out) {
        if (send_window_.empty()) {
            if (first_unacked_updated_) {
                first_unacked_updated_ = false;
                out.push_back(ping_locked(kPing, current));
            }
            return;
        }
        std::uint32_t cwnd = cfg_.sending_in_flight();
        const std::uint32_t remote = remote_recv_win_ - first_unacked_;
        if (cwnd > remote) cwnd = remote;
        if (cfg_.congestion && cwnd > control_window_) cwnd = control_window_;
        cwnd *= 20;
        std::uint32_t lost = 0, in_flight = 0;
        for (auto& s : send_window_) {
            if (current - s.timeout >= 0x7fffffff) continue;
            if (s.transmit == 0) ++total_in_flight_;
            else ++lost;
            s.timestamp = current;
            s.sending_next = first_unacked_;
            s.option = state_ == ReadyToClose ? kOptClose : 0;
            ++s.transmit;
            s.timeout = current + std::max(rto_, cfg_.tti);
            out.push_back(data_bytes(conv_, s));
            if (++in_flight >= cwnd) break;
        }
        if (cfg_.congestion && in_flight > 0 && total_in_flight_ != 0) on_packet_loss(lost * 100 / total_in_flight_);
        first_unacked_updated_ = false;
    }

    void flush() {
        std::vector<Bytes> out;
        {
            std::lock_guard<std::mutex> l(mu_);
            const std::uint32_t current = elapsed();
            if (state_ == Terminated) return;
            if (state_ == Active && current - last_incoming_ >= 30000) set_state(ReadyToClose);
            if (state_ == ReadyToClose && send_window_.empty()) set_state(Terminating);
            if (state_ == Terminating) {
                out.push_back(ping_locked(kTerminate, current));
                if (current - state_begin_ > 8000) set_state(Terminated);
            } else {
                if (state_ == PeerTerminating && current - state_begin_ > 4000) set_state(Terminating);
                if (state_ == ReadyToClose && current - state_begin_ > 15000) set_state(Terminating);
                flush_acks(current, out);
                flush_send(current, out);
                if (current - last_ping_ >= 3000) out.push_back(ping_locked(kPing, current));
            }
        }
        cv_.notify_all();
        for (const auto& seg : out) write_raw(seg);
    }

    void flush_loop() {
        const auto tti = std::chrono::milliseconds(cfg_.tti);
        auto next = std::chrono::steady_clock::now() + tti;
        while (!stop_) {
            {
                std::unique_lock<std::mutex> l(wake_mu_);
                wake_.wait_until(l, next, [&] { return wake_flag_ || stop_.load(); });
                wake_flag_ = false;
            }
            if (stop_) return;
            if (std::chrono::steady_clock::now() >= next) next = std::chrono::steady_clock::now() + tti;
            flush();
        }
    }

    struct AckItem {
        std::uint32_t number, timestamp, next_flush;
    };

    std::unique_ptr<DatagramIo> io_;
    Config cfg_;
    Header header_;
    Security security_;
    std::uint16_t conv_;
    std::chrono::steady_clock::time_point created_;
    int mss_ = 0;

    std::mutex mu_;
    std::condition_variable cv_;
    std::mutex wake_mu_;
    std::condition_variable wake_;
    bool wake_flag_ = false;
    std::atomic<bool> stop_{false};
    bool interrupted_ = false;

    State state_ = Active;
    std::uint32_t state_begin_ = 0, last_incoming_ = 0, last_ping_ = 0;
    std::uint32_t rto_ = 100, rtt_var_ = 0, srtt_ = 0, min_rtt_ = 0, rto_updated_ = 0;
    Bytes read_buf_;
    std::size_t read_pos_ = 0;
    std::map<std::uint32_t, Bytes> recv_cache_;
    std::uint32_t recv_next_ = 0;
    std::vector<AckItem> acks_;
    bool ack_dirty_ = false;
    std::vector<DataSeg> send_window_;
    std::uint32_t send_next_ = 0, first_unacked_ = 0, remote_recv_win_ = 32;
    std::uint32_t total_in_flight_ = 0, control_window_ = 0;
    bool first_unacked_updated_ = false;

    std::thread reader_, flusher_;
};

}  // namespace

Config parse(const Opts& o) {
    return parse_kcp(o.sub("mkcp-opts"));
}

Config parse_kcp(const Opts& k) {
    Config c;
    auto u32 = [&](const char* key, std::uint32_t def) {
        const auto v = k.integer(key, 0);
        return v > 0 ? static_cast<std::uint32_t>(v) : def;
    };
    c.mtu = u32("mtu", 1350);
    c.tti = u32("tti", 50);
    c.uplink = u32("uplink-capacity", 5);
    c.downlink = u32("downlink-capacity", 20);
    c.congestion = k.boolean("congestion");
    c.write_buffer = u32("write-buffer", 2 * 1024 * 1024);
    c.read_buffer = u32("read-buffer", 2 * 1024 * 1024);
    c.seed = k.str("seed");
    c.header = k.str("header");
    return c;
}

std::uint32_t Config::sending_in_flight() const {
    std::uint32_t s = uplink * 1024 * 1024 / mtu / (1000 / tti);
    return s < 8 ? 8 : s;
}
std::uint32_t Config::receiving_in_flight() const {
    std::uint32_t s = downlink * 1024 * 1024 / mtu / (1000 / tti);
    return s < 8 ? 8 : s;
}
std::uint32_t Config::sending_buffer() const { return write_buffer / mtu; }

StreamPtr dial(std::unique_ptr<DatagramIo> io, const Config& cfg) {
    if (cfg.tti == 0 || cfg.tti > 1000 || cfg.mtu == 0) fail("mkcp: invalid mtu or tti");
    return std::make_unique<Conn>(std::move(io), cfg);
}

StreamPtr dial(const std::string& host, std::uint16_t port, const Config& cfg, Deadline dl, const Opts& o) {
    if (cfg.tti == 0 || cfg.tti > 1000 || cfg.mtu == 0) fail("mkcp: invalid mtu or tti");
    const net::DialOptions d = dial_options(o);
    for (const auto& ip : net::resolve_system(host, d.network, dl)) {
        sockaddr_storage ss{};
        socklen_t len = 0;
        auto* a4 = reinterpret_cast<sockaddr_in*>(&ss);
        auto* a6 = reinterpret_cast<sockaddr_in6*>(&ss);
        if (inet_pton(AF_INET, ip.c_str(), &a4->sin_addr) == 1) {
            a4->sin_family = AF_INET;
            a4->sin_port = htons(port);
            len = sizeof(sockaddr_in);
        } else if (inet_pton(AF_INET6, ip.c_str(), &a6->sin6_addr) == 1) {
            a6->sin6_family = AF_INET6;
            a6->sin6_port = htons(port);
            len = sizeof(sockaddr_in6);
        } else {
            continue;
        }
        const int fd = ::socket(ss.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) fail("mkcp: cannot open a UDP socket");
        // Bursts of a whole window would overflow the default buffers.
        const int buf = 4 << 20;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        if (!d.interface_name.empty())
            ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, d.interface_name.c_str(),
                         static_cast<socklen_t>(d.interface_name.size()));
        if (::connect(fd, reinterpret_cast<sockaddr*>(&ss), len) != 0) {
            ::close(fd);
            continue;
        }
        const std::string remote = ss.ss_family == AF_INET6 ? "[" + ip + "]:" + std::to_string(port)
                                                             : ip + ":" + std::to_string(port);
        return dial(std::make_unique<UdpIo>(fd, remote), cfg);
    }
    throw NetError(NetError::Kind::Refused, "mkcp: cannot reach " + host);
}

}  // namespace ms::proxy::mkcp
