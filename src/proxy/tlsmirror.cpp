// TLSMirror (mihomo's transport/tlsmirror, from V2Ray): a real TLS
// "carrier" handshake with the server's mirrored site runs over an
// in-memory pipe, and a mirror between that pipe and the socket copies
// every TLS record. Hidden data travels in extra application-data records
// sealed with AES-128-GCM keys derived from the primary key and both
// handshake randoms; the receiving mirror takes out records that open
// with those keys and passes the rest to the carrier. Options follow
// mihomo: TLS 1.2 explicit-nonce suites, a delayed first write, length
// padding, sequence watermarking (XChaCha20 over the last 16 bytes of
// every record), an embedded HTTP traffic generator on the carrier and
// connection enrolment through the outbound itself.
#include "proxy/tlsmirror.hpp"
#include "proxy/minitls.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <set>
#include <thread>

#include "net/tls.hpp"
#include "proxy/crypto.hpp"
#include "proxy/encoding.hpp"
#include "proxy/xhttp.hpp"

namespace ms::proxy::tlsmirror {

namespace {

using crypto::Bytes;
using net::NetError;

constexpr std::uint8_t kCcs = 20, kAlert = 21, kHandshake = 22, kAppData = 23;
constexpr std::size_t kMaxRecord = 16384;
constexpr const char* kEnrolPostfix = ".tlsmirror-controlconnection.v2fly.arpa";

thread_local bool t_enrol_bypass = false;
thread_local bool t_loopback_protect = false;

[[noreturn]] void tfail(const std::string& what) { throw NetError(NetError::Kind::Protocol, "tlsmirror: " + what); }

Bytes decode_key(const std::string& v) {
    if (v.empty()) fail("missing tlsmirror primary key");
    const bool std_alphabet = v.find_first_of("-_") == std::string::npos && v.size() % 4 == 0;
    const Bytes k = std_alphabet ? base64_decode_any(v) : Bytes();
    if (k.size() != 32) fail("tlsmirror primary key must be standard base64 and decode to 32 bytes");
    return k;
}

std::uint64_t random_below(std::uint64_t n) { return n ? crypto::random_u64() % n : 0; }

std::chrono::nanoseconds duration(const TimeSpec& t) {
    return std::chrono::nanoseconds(t.base_ns + random_below(t.random_ns));
}

// --------------------------------------------------------------- pipe
struct PipeBuf {
    std::mutex mu;
    std::condition_variable cv;
    std::string data;
    bool closed = false, interrupted = false;
};

class PipeEnd final : public net::Stream {
public:
    PipeEnd(std::shared_ptr<PipeBuf> in, std::shared_ptr<PipeBuf> out) : in_(std::move(in)), out_(std::move(out)) {}
    ~PipeEnd() override { PipeEnd::close(); }
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        std::unique_lock<std::mutex> l(in_->mu);
        for (;;) {
            if (!in_->data.empty()) {
                const std::size_t k = std::min(n, in_->data.size());
                std::memcpy(buf, in_->data.data(), k);
                in_->data.erase(0, k);
                return k;
            }
            if (in_->closed) return 0;
            if (in_->interrupted) {
                in_->interrupted = false;
                throw NetError(NetError::Kind::Timeout, "interrupted");
            }
            if (in_->cv.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "tlsmirror: pipe read timeout");
        }
    }
    void write_all(const void* buf, std::size_t n, Deadline) override {
        std::lock_guard<std::mutex> l(out_->mu);
        if (out_->closed) throw NetError(NetError::Kind::Closed, "tlsmirror: io: read/write on closed pipe");
        out_->data.append(static_cast<const char*>(buf), n);
        out_->cv.notify_all();
    }
    void close() override {
        for (auto* b : {in_.get(), out_.get()}) {
            std::lock_guard<std::mutex> l(b->mu);
            b->closed = true;
            b->cv.notify_all();
        }
    }
    void interrupt() override {
        std::lock_guard<std::mutex> l(in_->mu);
        in_->interrupted = true;
        in_->cv.notify_all();
    }

private:
    std::shared_ptr<PipeBuf> in_, out_;
};

// ------------------------------------------------------------- records
struct Record {
    std::uint8_t type = 0;
    std::uint8_t version[2] = {3, 3};
    Bytes fragment;
    bool inserted = false;
    Bytes encode() const {
        Bytes b;
        b.push_back(static_cast<char>(type));
        b.push_back(static_cast<char>(version[0]));
        b.push_back(static_cast<char>(version[1]));
        put_be16(b, static_cast<std::uint16_t>(fragment.size()));
        return b + fragment;
    }
};

// Reads whole records; a read that times out keeps what it has.
class RecordReader {
public:
    RecordReader(net::Stream& s, std::atomic<bool>& stop, std::function<void()> before_read = {})
        : s_(s), stop_(stop), before_(std::move(before_read)) {}
    // False at EOF or on stop. A malformed header sets `bad` and leaves the
    // unread bytes in raw().
    bool next(Record& r, bool& bad) {
        bad = false;
        if (!fill(5)) return false;
        const std::size_t len = be16(buf_.data() + 3);
        if (len > kMaxRecord) {
            bad = true;
            return true;
        }
        if (!fill(5 + len)) return false;
        r.type = static_cast<std::uint8_t>(buf_[0]);
        r.version[0] = static_cast<std::uint8_t>(buf_[1]);
        r.version[1] = static_cast<std::uint8_t>(buf_[2]);
        r.fragment = buf_.substr(5, len);
        r.inserted = false;
        buf_.erase(0, 5 + len);
        return true;
    }
    Bytes take_raw() { return std::move(buf_); }
    // Raw bytes, for the fallback copy.
    std::size_t read_raw(char* p, std::size_t n) {
        for (;;) {
            if (before_) before_();
            if (stop_) return 0;
            try {
                return s_.read_some(p, n, net::after_ms(500));
            } catch (const NetError& e) {
                if (!e.timeout()) return 0;
            }
        }
    }

private:
    bool fill(std::size_t n) {
        char tmp[16384];
        while (buf_.size() < n) {
            const std::size_t got = read_raw(tmp, sizeof tmp);
            if (!got) return false;
            buf_.append(tmp, got);
        }
        return true;
    }
    net::Stream& s_;
    std::atomic<bool>& stop_;
    std::function<void()> before_;
    Bytes buf_;
};

bool zero_explicit_nonce(const Bytes& f) { return f.size() >= 8 && f.compare(0, 8, Bytes(8, '\0')) == 0; }

// AES-128-GCM with the 8-byte counter XORed into the nonce mask.
class XorAead {
public:
    XorAead(const Bytes& key, const Bytes& mask) : aead_(crypto::make_aead("aes-128-gcm", key)), mask_(mask) {}
    Bytes nonce(const unsigned char n8[8]) const {
        Bytes m = mask_;
        for (int i = 0; i < 8; ++i) m[4 + i] = static_cast<char>(m[4 + i] ^ n8[i]);
        return m;
    }
    crypto::AeadPtr aead_;
    Bytes mask_;
};

// The hidden stream's counter: little-endian increment from all ones.
struct NonceGen {
    unsigned char next[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const unsigned char* step() {
        for (auto& b : next)
            if (++b != 0) break;
        return next;
    }
};

std::pair<Bytes, Bytes> derive(const Bytes& key, const Bytes& cr, const Bytes& sr, const std::string& tag) {
    const Bytes prk = key + cr + sr;
    return {crypto::hkdf_expand("SHA256", prk, "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption" + tag, 16),
            crypto::hkdf_expand("SHA256", prk, "v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask" + tag, 12)};
}

crypto::StreamCipherPtr watermark(const Bytes& key, const Bytes& cr, const Bytes& sr, const std::string& tag) {
    const Bytes prk = key + cr + sr;
    const Bytes k = crypto::hkdf_expand(
        "SHA256", prk, "v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-encryption" + tag, 32);
    const Bytes n = crypto::hkdf_expand(
        "SHA256", prk, "v2ray-xv64FXUU-GxMn8UYz-bTy6UDeE:tlsmirror-sequence-watermark-noncemask" + tag, 24);
    return crypto::make_stream_cipher("xchacha20", k, n, true);
}

Bytes secondary_key(const Bytes& key, const std::string& tag) {
    return crypto::hkdf_expand("SHA256", key, "v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary" + tag, 16);
}

std::string base32_lower(const Bytes& d) {
    static const char* a = "0123456789abcdefghijklmnopqrstuv";
    std::string out;
    std::uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : d) {
        acc = (acc << 8) | c;
        bits += 8;
        while (bits >= 5) {
            out.push_back(a[(acc >> (bits - 5)) & 31]);
            bits -= 5;
        }
    }
    if (bits > 0) out.push_back(a[(acc << (5 - bits)) & 31]);
    return out;
}

void proto_varint(Bytes& b, std::uint64_t v) {
    while (v >= 0x80) {
        b.push_back(static_cast<char>((v & 0x7f) | 0x80));
        v >>= 7;
    }
    b.push_back(static_cast<char>(v));
}
void proto_bytes(Bytes& b, int field, const Bytes& v) {
    if (v.empty()) return;
    proto_varint(b, (static_cast<std::uint64_t>(field) << 3) | 2);
    proto_varint(b, v.size());
    b += v;
}
bool proto_read_varint(std::string_view& d, std::uint64_t& v) {
    v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
        if (d.empty()) return false;
        const unsigned char c = static_cast<unsigned char>(d[0]);
        d.remove_prefix(1);
        v |= static_cast<std::uint64_t>(c & 0x7f) << shift;
        if (!(c & 0x80)) return true;
    }
    return false;
}
bool parse_enrol_response(std::string_view d) {
    bool enrolled = false;
    while (!d.empty()) {
        std::uint64_t key = 0;
        if (!proto_read_varint(d, key) || (key >> 3) == 0) tfail("invalid protobuf field number");
        const auto wire = key & 7;
        if (wire == 0) {
            std::uint64_t v = 0;
            if (!proto_read_varint(d, v)) tfail("truncated protobuf");
            if ((key >> 3) == 1) enrolled = v != 0;
        } else if (wire == 2) {
            std::uint64_t n = 0;
            if (!proto_read_varint(d, n) || n > d.size()) tfail("truncated protobuf");
            d.remove_prefix(n);
        } else if (wire == 1 || wire == 5) {
            const std::size_t n = wire == 1 ? 8 : 4;
            if (d.size() < n) tfail("truncated protobuf");
            d.remove_prefix(n);
        } else {
            tfail("unsupported protobuf wire type");
        }
    }
    return enrolled;
}

// ---------------------------------------------------------------- mirror
class Mirror final : public net::Stream {
public:
    Mirror(StreamPtr raw, Config cfg, Bytes key)
        : raw_(std::move(raw)), cfg_(std::move(cfg)), key_(std::move(key)),
          suites_(cfg_.explicit_nonce_suites.begin(), cfg_.explicit_nonce_suites.end()) {
        auto a = std::make_shared<PipeBuf>(), b = std::make_shared<PipeBuf>();
        carrier_in_ = a;   // mirror -> carrier
        carrier_out_ = b;  // carrier -> mirror
        tside_ = std::make_unique<PipeEnd>(a, b);
        mside_ = std::make_unique<PipeEnd>(b, a);
        first_write_delay_ = duration(cfg_.defer_first_write);
    }
    ~Mirror() override {
        cancel();
        for (auto* t : {&c2s_, &s2c_, &carrier_thread_})
            if (t->joinable()) t->join();
        try {
            raw_->close();
        } catch (...) {
        }
    }

    StreamPtr take_carrier_side() { return std::move(tside_); }
    void start() {
        c2s_ = std::thread([this] { c2s_loop(); });
        s2c_ = std::thread([this] { s2c_loop(); });
    }
    void run_carrier(StreamPtr carrier, std::string alpn) {
        carrier_thread_ = std::thread([this, c = std::move(carrier), alpn]() mutable { carrier_loop(std::move(c), alpn); });
    }
    // Blocks until the generator marked the carrier ready, if it will.
    void wait_ready(Deadline dl) {
        bool waits = false;
        for (const auto& s : cfg_.steps) waits = waits || s.connection_ready;
        if (!waits) return;
        std::unique_lock<std::mutex> l(mu_);
        while (!generator_ready_) {
            if (generator_done_) tfail("carrier traffic generator exited before ready");
            if (stop_) tfail("connection closed");
            if (cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "tlsmirror: carrier traffic generator timeout");
        }
    }
    void randoms(Bytes& cr, Bytes& sr) {
        std::lock_guard<std::mutex> l(mu_);
        if (cr_.empty() || sr_.empty()) tfail("handshake random is not ready");
        cr = cr_;
        sr = sr_;
    }

    // -------------------------------------------------- hidden stream
    std::size_t read_some(void* buf, std::size_t n, Deadline dl) override {
        if (!n) return 0;
        std::unique_lock<std::mutex> l(mu_);
        for (;;) {
            if (read_pos_ < read_cur_.size()) {
                const std::size_t k = std::min(n, read_cur_.size() - read_pos_);
                std::memcpy(buf, read_cur_.data() + read_pos_, k);
                read_pos_ += k;
                return k;
            }
            if (!readq_.empty()) {
                read_cur_ = std::move(readq_.front());
                readq_.pop_front();
                read_pos_ = 0;
                continue;
            }
            if (stop_) return 0;
            if (interrupted_) {
                interrupted_ = false;
                throw NetError(NetError::Kind::Timeout, "interrupted");
            }
            if (cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                throw NetError(NetError::Kind::Timeout, "tlsmirror: read timeout");
        }
    }

    void write_all(const void* buf, std::size_t n, Deadline dl) override {
        {
            std::unique_lock<std::mutex> l(mu_);
            while (!c2s_ready_) {
                if (stop_) throw NetError(NetError::Kind::Closed, "tlsmirror: connection closed");
                if (cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                    throw NetError(NetError::Kind::Timeout, "tlsmirror: write timeout");
            }
        }
        if (first_write_) {
            first_write_ = false;
            if (first_write_delay_.count() > 0) {
                std::unique_lock<std::mutex> l(mu_);
                cv_.wait_for(l, first_write_delay_, [&] { return stop_.load(); });
            }
        }
        ensure_crypto();
        const std::size_t overhead = explicit_overhead();
        std::size_t max_plain = kMaxRecord - overhead - 16;
        if (cfg_.padding) max_plain -= 4;
        const char* p = static_cast<const char*>(buf);
        for (std::size_t done = 0; done < n;) {
            const std::size_t k = std::min(max_plain, n - done);
            Bytes plain(p + done, k);
            if (cfg_.padding) put_be32(plain, static_cast<std::uint32_t>(k));
            Record r;
            r.type = kAppData;
            r.fragment = Bytes(overhead, '\0');
            {
                std::lock_guard<std::mutex> l(crypto_mu_);
                r.fragment += enc_->aead_->seal(enc_->nonce(enc_nonce_.step()), plain);
            }
            r.inserted = true;
            write_c2s(r, dl);
            done += k;
        }
    }

    void close() override { cancel(); }
    void interrupt() override {
        std::lock_guard<std::mutex> l(mu_);
        interrupted_ = true;
        cv_.notify_all();
    }
    std::string remote_address() const override { return raw_->remote_address(); }

    void cancel() {
        if (stop_.exchange(true)) return;
        {
            std::lock_guard<std::mutex> l(mu_);
            recall_ = true;
        }
        cv_.notify_all();
        {
            std::lock_guard<std::mutex> l(out_mu_);
        }
        out_cv_.notify_all();
        for (auto& b : {carrier_in_, carrier_out_}) {
            std::lock_guard<std::mutex> l(b->mu);
            b->closed = true;
            b->cv.notify_all();
        }
        try {
            raw_->interrupt();
        } catch (...) {
        }
    }

private:
    std::size_t explicit_overhead() {
        std::lock_guard<std::mutex> l(mu_);
        return tls12_explicit_ ? 8 : 0;
    }

    void ensure_crypto() {
        std::lock_guard<std::mutex> l(crypto_mu_);
        if (enc_) return;
        Bytes cr, sr;
        randoms(cr, sr);
        auto e = derive(key_, cr, sr, ":c2s");
        auto d = derive(key_, cr, sr, ":s2c");
        enc_ = std::make_unique<XorAead>(e.first, e.second);
        dec_ = std::make_unique<XorAead>(d.first, d.second);
    }

    // c2s writer: the explicit nonce of inserted records, the watermark,
    // then the socket.
    void write_c2s(Record& r, Deadline dl) {
        std::lock_guard<std::mutex> l(c2s_mu_);
        if (r.inserted && r.fragment.size() >= 8 && (r.type == kAppData || r.type == kAlert)) {
            bool explicit_on = false;
            {
                std::lock_guard<std::mutex> g(mu_);
                explicit_on = explicit_ready_ && tls12_explicit_;
            }
            if (explicit_on) {
                for (int i = 7; i >= 0; --i)
                    if (++c2s_explicit_[i] != 0) break;
                std::memcpy(r.fragment.data(), c2s_explicit_, 8);
            }
        }
        if (cfg_.watermark) {
            if (wm_tx_ && (r.type == kAppData || r.type == kAlert) && r.fragment.size() >= 16)
                wm_tx_->process(r.fragment.data() + r.fragment.size() - 16, 16);
            if (r.inserted && !wm_tx_) {
                Bytes cr, sr;
                randoms(cr, sr);
                wm_tx_ = watermark(key_, cr, sr, ":c2s");
            }
        }
        rawq_.write_all(r.encode(), dl);
        if (r.type == kAlert) {
            std::lock_guard<std::mutex> g(out_mu_);
            close_after_flush_ = true;
        }
    }

    void set_ready(bool c2s) {
        std::lock_guard<std::mutex> l(mu_);
        (c2s ? c2s_ready_ : s2c_ready_) = true;
        cv_.notify_all();
    }

    // Copies the rest of a direction unchanged, as mihomo's fallback does.
    void fallback(RecordReader& rr, net::Stream& to, const Bytes& pending) {
        try {
            if (!pending.empty()) to.write_all(pending, net::after_ms(10000));
            const Bytes rest = rr.take_raw();
            if (!rest.empty()) to.write_all(rest, net::after_ms(10000));
            char buf[16384];
            for (;;) {
                const std::size_t n = rr.read_raw(buf, sizeof buf);
                if (!n) break;
                to.write_all(buf, n, net::after_ms(10000));
            }
        } catch (...) {
        }
        cancel();
    }

    static bool first_record_ok(const Record& r) {
        if (r.type != kHandshake) return false;
        if (r.version[0] == 1 || r.version[0] == 2) return true;
        return r.version[0] == 3 && r.version[1] <= 3;
    }

    void c2s_loop() {
        try {
            RecordReader rr(*mside_, stop_);
            Record r;
            bool bad = false;
            if (!rr.next(r, bad)) return cancel();
            if (bad || !first_record_ok(r)) return fallback(rr, rawq_, bad ? Bytes() : r.encode());
            if (r.fragment.size() < 38 || r.fragment[0] != 1) {
                rawq_.write_all(r.encode(), net::after_ms(10000));
                return fallback(rr, rawq_, {});
            }
            {
                std::lock_guard<std::mutex> l(mu_);
                cr_ = r.fragment.substr(6, 32);
            }
            rawq_.write_all(r.encode(), net::after_ms(10000));
            bool after_ccs = false;
            while (!stop_) {
                if (!rr.next(r, bad)) return cancel();
                if (bad) return fallback(rr, rawq_, {});
                bool explicit_ready = false, explicit_on = false;
                {
                    std::lock_guard<std::mutex> l(mu_);
                    explicit_ready = explicit_ready_;
                    explicit_on = tls12_explicit_;
                }
                if (r.type == kHandshake && after_ccs && !zero_explicit_nonce(r.fragment))
                    return fallback(rr, rawq_, r.encode());
                if (r.type == kCcs && !explicit_ready) return fallback(rr, rawq_, r.encode());
                write_c2s(r, net::after_ms(10000));
                if (r.type == kCcs && explicit_on) {
                    after_ccs = true;
                    continue;
                }
                if (r.type == kAppData || (r.type == kHandshake && after_ccs)) set_ready(true);
                after_ccs = false;
            }
        } catch (...) {
            cancel();
        }
    }

    // The hidden stream's inbound hook: true when `r` was hidden data.
    bool inbound(Record& r) {
        if (cfg_.watermark && wm_rx_ && (r.type == kAppData || r.type == kAlert) && r.fragment.size() >= 16)
            wm_rx_->process(r.fragment.data() + r.fragment.size() - 16, 16);
        if (r.type != kAppData) return false;
        try {
            ensure_crypto();
        } catch (...) {
            return false;
        }
        const std::size_t overhead = explicit_overhead();
        if (r.fragment.size() < overhead + 8) return false;
        Bytes payload;
        {
            std::lock_guard<std::mutex> l(crypto_mu_);
            if (!dec_pending_) {
                std::memcpy(dec_next_, dec_nonce_.step(), 8);
                dec_pending_ = true;
            }
            if (!dec_->aead_->open(dec_->nonce(dec_next_), std::string_view(r.fragment).substr(overhead), payload))
                return false;
            dec_pending_ = false;
        }
        if (cfg_.watermark && !wm_rx_) {
            Bytes cr, sr;
            randoms(cr, sr);
            wm_rx_ = watermark(key_, cr, sr, ":s2c");
        }
        if (cfg_.padding) {
            if (payload.size() < 4) return true;
            const std::size_t len = be32(payload.data() + payload.size() - 4);
            if (len > payload.size() - 4) return true;
            payload.resize(len);
        }
        {
            std::lock_guard<std::mutex> l(mu_);
            readq_.push_back(std::move(payload));
        }
        cv_.notify_all();
        return true;
    }

    void s2c_loop() {
        try {
            RecordReader rr(*raw_, stop_, [this] { flush_out(); });
            Record r;
            bool bad = false;
            if (!rr.next(r, bad)) return cancel();
            if (bad || !first_record_ok(r)) return fallback(rr, *mside_, bad ? Bytes() : r.encode());
            if (r.fragment.size() < 41 || r.fragment[0] != 2 ||
                r.fragment.size() < 39 + static_cast<unsigned char>(r.fragment[38]) + 2u) {
                mside_->write_all(r.encode(), net::after_ms(10000));
                return fallback(rr, *mside_, {});
            }
            {
                std::lock_guard<std::mutex> l(mu_);
                sr_ = r.fragment.substr(6, 32);
                const std::size_t off = 39 + static_cast<unsigned char>(r.fragment[38]);
                tls12_explicit_ = suites_.count(be16(r.fragment.data() + off)) > 0;
                explicit_ready_ = true;
            }
            cv_.notify_all();
            mside_->write_all(r.encode(), net::after_ms(10000));
            bool after_ccs = false;
            while (!stop_) {
                if (!rr.next(r, bad)) return cancel();
                if (bad) return fallback(rr, *mside_, {});
                bool explicit_on = false;
                {
                    std::lock_guard<std::mutex> l(mu_);
                    explicit_on = tls12_explicit_;
                }
                if (r.type == kHandshake && after_ccs && !zero_explicit_nonce(r.fragment))
                    return fallback(rr, *mside_, r.encode());
                if (inbound(r)) continue;
                mside_->write_all(r.encode(), net::after_ms(10000));
                if (r.type == kAlert) return cancel();
                if (r.type == kCcs && explicit_on) {
                    after_ccs = true;
                    continue;
                }
                if (r.type == kAppData || (r.type == kHandshake && after_ccs)) set_ready(false);
                after_ccs = false;
            }
        } catch (...) {
            cancel();
        }
    }

    // ------------------------------------------------ carrier traffic
    void carrier_loop(StreamPtr carrier, std::string alpn) {
        try {
            if (cfg_.steps.empty()) {
                char buf[16384];
                while (!stop_) {
                    try {
                        if (!carrier->read_some(buf, sizeof buf, net::after_ms(1000))) break;
                    } catch (const NetError& e) {
                        if (!e.timeout()) break;
                    }
                }
            } else {
                run_generator(std::move(carrier), alpn);
            }
        } catch (...) {
        }
        std::lock_guard<std::mutex> l(mu_);
        generator_done_ = true;
        cv_.notify_all();
    }

    void run_generator(StreamPtr carrier, const std::string& alpn) {
        xhttp::Version v;
        if (alpn == "h2") v = xhttp::Version::H2;
        else if (alpn == "http/1.1" || alpn.empty()) v = xhttp::Version::H1;
        else return;
        auto rt = xhttp::make_round_tripper(std::move(carrier), v, net::after_ms(30000));
        for (std::size_t cur = 0; !stop_;) {
            if (cur >= cfg_.steps.size()) return;
            const TrafficStep& step = cfg_.steps[cur];
            xhttp::Request req;
            req.method = step.method.empty() ? "GET" : step.method;
            req.authority = step.host;
            req.path = step.path.empty() ? "/" : step.path;
            for (const auto& [k, val] : step.headers) req.headers.add(k, val);
            const auto start = std::chrono::steady_clock::now();
            rt->round_trip(req, nullptr, net::after_ms(60000));
            if (step.connection_ready) {
                std::lock_guard<std::mutex> l(mu_);
                generator_ready_ = true;
                cv_.notify_all();
            }
            if (step.recall_exit) {
                std::lock_guard<std::mutex> l(mu_);
                if (recall_) return;
            }
            const auto delay = duration(step.wait);
            const auto spent = std::chrono::steady_clock::now() - start;
            if (delay > spent) {
                std::unique_lock<std::mutex> l(mu_);
                cv_.wait_for(l, delay - spent, [&] { return stop_.load(); });
            }
            if (step.next.empty()) {
                ++cur;
                continue;
            }
            std::int64_t total = 0;
            for (const auto& [w, to] : step.next) total += w;
            if (total <= 0) return;
            const auto selected = static_cast<std::int64_t>(random_below(static_cast<std::uint64_t>(total)));
            std::int64_t cursor = 0;
            std::size_t next = cur + 1;
            for (const auto& [w, to] : step.next) {
                if (cursor >= selected) {
                    next = static_cast<std::size_t>(to);
                    break;
                }
                cursor += w;
            }
            cur = next;
        }
    }

    // Writes to raw_ are queued and done by the thread that reads raw_:
    // a stream may not support a read and a write from two threads.
    class QueuedWriter final : public net::Stream {
    public:
        explicit QueuedWriter(Mirror& m) : m_(m) {}
        using net::Stream::write_all;
        std::size_t read_some(void*, std::size_t, Deadline) override {
            throw NetError(NetError::Kind::Other, "tlsmirror: write-only stream");
        }
        void write_all(const void* buf, std::size_t n, Deadline dl) override { m_.enqueue(buf, n, dl); }
        void close() override {}

    private:
        Mirror& m_;
    };

    void enqueue(const void* buf, std::size_t n, Deadline dl) {
        {
            std::unique_lock<std::mutex> l(out_mu_);
            if (stop_ || out_failed_) throw NetError(NetError::Kind::Closed, "tlsmirror: connection closed");
            out_q_.append(static_cast<const char*>(buf), n);
            while (out_q_.size() > kMaxQueued && !stop_ && !out_failed_) {
                if (out_cv_.wait_until(l, dl) == std::cv_status::timeout && std::chrono::steady_clock::now() >= dl)
                    throw NetError(NetError::Kind::Timeout, "tlsmirror: write timeout");
            }
        }
        try {
            raw_->interrupt();
        } catch (...) {
        }
    }

    // Runs on the raw reader thread before each read.
    void flush_out() {
        for (;;) {
            Bytes chunk;
            bool close_after = false;
            {
                std::lock_guard<std::mutex> l(out_mu_);
                if (out_q_.empty()) return;
                chunk.swap(out_q_);
                close_after = close_after_flush_;
            }
            try {
                raw_->write_all(chunk, net::after_ms(30000));
            } catch (...) {
                {
                    std::lock_guard<std::mutex> l(out_mu_);
                    out_failed_ = true;
                }
                out_cv_.notify_all();
                cancel();
                return;
            }
            out_cv_.notify_all();
            if (close_after) {
                cancel();
                return;
            }
        }
    }

    static constexpr std::size_t kMaxQueued = 1 << 20;

    StreamPtr raw_;
    QueuedWriter rawq_{*this};
    std::mutex out_mu_;
    std::condition_variable out_cv_;
    Bytes out_q_;
    bool out_failed_ = false, close_after_flush_ = false;
    Config cfg_;
    Bytes key_;
    std::set<std::uint16_t> suites_;
    std::shared_ptr<PipeBuf> carrier_in_, carrier_out_;
    StreamPtr tside_, mside_;
    std::thread c2s_, s2c_, carrier_thread_;
    std::atomic<bool> stop_{false};

    std::mutex mu_;
    std::condition_variable cv_;
    Bytes cr_, sr_;
    bool explicit_ready_ = false, tls12_explicit_ = false, c2s_ready_ = false, s2c_ready_ = false;
    bool generator_ready_ = false, generator_done_ = false, recall_ = false, interrupted_ = false;
    std::deque<Bytes> readq_;
    Bytes read_cur_;
    std::size_t read_pos_ = 0;

    std::mutex crypto_mu_;
    std::unique_ptr<XorAead> enc_, dec_;
    NonceGen enc_nonce_, dec_nonce_;
    unsigned char dec_next_[8] = {};
    bool dec_pending_ = false;

    std::mutex c2s_mu_;
    unsigned char c2s_explicit_[8] = {};
    crypto::StreamCipherPtr wm_tx_, wm_rx_;

    bool first_write_ = true;
    std::chrono::nanoseconds first_write_delay_{0};
};

void enrol(Mirror& m, const Bytes& key, const Config& cfg, const EnrolmentDialer& dialer) {
    if (!dialer) tfail("connection enrolment requires an enrollment dialer");
    Bytes cr, sr;
    m.randoms(cr, sr);
    const Bytes server_id = secondary_key(key, ":connection-enrollment-server-identifier-av38NNGF-TJvRw7C3-p8KM8yKd");
    const std::string host = base32_lower(server_id) + kEnrolPostfix;
    const Deadline dl = net::after_ms(30000);
    StreamPtr control;
    {
        // The control connection goes through this same outbound, which
        // must not enrol again (and, with an egress outbound named, must
        // not loop back to itself).
        const bool prev_bypass = t_enrol_bypass, prev_loop = t_loopback_protect;
        t_enrol_bypass = true;
        t_loopback_protect = !cfg.egress_outbound.empty();
        try {
            control = dialer(host, 80, dl);
        } catch (...) {
            t_enrol_bypass = prev_bypass;
            t_loopback_protect = prev_loop;
            throw;
        }
        t_enrol_bypass = prev_bypass;
        t_loopback_protect = prev_loop;
    }
    Bytes body;
    proto_bytes(body, 1, server_id);
    proto_bytes(body, 2, cr);
    proto_bytes(body, 3, sr);
    auto rt = xhttp::make_round_tripper(std::move(control), xhttp::Version::H2, dl);
    xhttp::Request req;
    req.method = "POST";
    req.authority = host;
    req.path = "/";
    req.body = xhttp::Request::Body::Fixed;
    req.fixed = body;
    Bytes resp;
    const int status = rt->round_trip(req, &resp, dl);
    if (status != 200) tfail("unexpected enrollment response status " + std::to_string(status));
    if (!parse_enrol_response(resp)) tfail("connection enrollment failed");
}

}  // namespace

Config parse(const Opts& o, bool& set) {
    Config c;
    const Opts t = o.sub("tlsmirror-opts");
    c.primary_key = t.str("primary-key");
    set = !c.primary_key.empty();
    if (!set) return c;
    if (t.node()["explicit-nonce-ciphersuites"]) {
        for (const auto& v : t.node()["explicit-nonce-ciphersuites"]) c.explicit_nonce_suites.push_back(v.as<std::uint16_t>());
    }
    auto spec = [](const Opts& s) {
        TimeSpec ts;
        ts.base_ns = static_cast<std::uint64_t>(s.integer("base-nanoseconds"));
        ts.random_ns = static_cast<std::uint64_t>(s.integer("uniform-random-multiplier-nanoseconds"));
        return ts;
    };
    c.defer_first_write = spec(t.sub("defer-instance-derived-write-time"));
    c.padding = t.sub("transport-layer-padding").boolean("enabled");
    if (t.sub("connection-enrolment").valid()) {
        c.enrolment = true;
        c.egress_outbound = t.sub("connection-enrolment").str("primary-egress-outbound");
    }
    c.watermark = t.boolean("sequence-watermarking-enabled");
    const YAML::Node steps = t.node()["embedded-traffic-generator"] ? t.node()["embedded-traffic-generator"]["steps"]
                                                                     : YAML::Node();
    if (steps && steps.IsSequence()) {
        for (const auto& n : steps) {
            const Opts s(n);
            TrafficStep st;
            st.name = s.str("name");
            st.host = s.str("host");
            st.path = s.str("path");
            st.method = s.str("method");
            if (n["headers"] && n["headers"].IsSequence()) {
                for (const auto& h : n["headers"]) {
                    const Opts ho(h);
                    const std::string name = ho.str("name");
                    if (name.empty()) continue;
                    if (!ho.str("value").empty()) st.headers.emplace_back(name, ho.str("value"));
                    for (const auto& v : ho.list("values")) st.headers.emplace_back(name, v);
                }
            }
            if (n["next-step"] && n["next-step"].IsSequence()) {
                for (const auto& x : n["next-step"]) {
                    const Opts xo(x);
                    st.next.emplace_back(static_cast<std::int32_t>(xo.integer("weight")),
                                         static_cast<int>(xo.integer("goto-location")));
                }
            }
            st.connection_ready = s.boolean("connection-ready");
            st.recall_exit = s.boolean("connection-recall-exit");
            st.h2_no_wait = s.boolean("h2-do-not-wait-for-download-finish");
            st.wait = spec(s.sub("wait-time"));
            c.steps.push_back(std::move(st));
        }
    }
    return c;
}

StreamPtr dial(StreamPtr raw, const Config& cfg, const TlsConfig& tls, const EnrolmentDialer& enrol_dialer,
               Deadline dl) {
    const Bytes key = decode_key(cfg.primary_key);
    if (cfg.enrolment && t_loopback_protect) tfail("loopback protection refused dialing to self");
    if (tls.sni.empty() && !tls.skip_verify)
        tfail("server-name is required when certificate verification is enabled");
    auto mirror = std::make_unique<Mirror>(std::move(raw), cfg, key);
    StreamPtr carrier_side = mirror->take_carrier_side();
    mirror->start();
    TlsConfig carrier_cfg = tls;
    carrier_cfg.security.reset();
    StreamPtr carrier;
    try {
        if (!cfg.explicit_nonce_suites.empty()) {
            // An explicit-nonce carrier needs TLS 1.2 AES-GCM nonces that
            // count from zero, as Go's crypto/tls (and uTLS) send them:
            // mihomo's mirror stops at a server or client Finished with any
            // other nonce. OpenSSL starts from a random value.
            MiniTlsOptions mo;
            mo.sni = tls.sni;
            mo.alpn = tls.alpn;
            mo.verify = !tls.skip_verify;
            mo.pin_sha256 = tls.fingerprint;
            mo.tls12 = true;
            carrier = minitls_client(std::move(carrier_side), mo, dl);
        } else {
            carrier = tls_handshake(std::move(carrier_side), carrier_cfg, dl);
        }
    } catch (const std::exception& e) {
        throw NetError(NetError::Kind::Protocol, std::string("tlsmirror: carrier handshake failed: ") + e.what());
    }
    std::string alpn;
    if (auto* t = dynamic_cast<net::TlsConn*>(carrier.get())) alpn = t->negotiated_alpn();
    mirror->run_carrier(std::move(carrier), alpn);
    mirror->wait_ready(dl);
    if (cfg.enrolment && !t_enrol_bypass) enrol(*mirror, key, cfg, enrol_dialer);
    return mirror;
}

}  // namespace ms::proxy::tlsmirror
