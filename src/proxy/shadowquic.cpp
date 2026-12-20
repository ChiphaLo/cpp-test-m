// ShadowQuic (mihomo adapter/outbound/shadowquic.go, transport/shadowquic):
// QUIC whose TLS handshake is authenticated with JLS (quic_jls.hpp), so the
// server needs no certificate and answers strangers as the site it imitates.
//
// Each bidirectional stream starts with a command byte and a SOCKS address:
// 0x01 connects TCP; 0x03 and 0x04 open a UDP association whose packets go
// by QUIC datagram or by unidirectional stream. A UDP association's control
// stream then carries [SOCKS address][u16 id] in both directions, binding an
// id to a peer; datagrams are [u16 id][payload] and packet streams are
// [u16 id] followed by [u16 length][payload] records. 0xff is mihomo's
// private extension, used to negotiate a Brutal send rate (as Hysteria 2).
//
// A single authenticated QUIC connection is shared by TCP streams and UDP
// associations. UDP context IDs belong to the connection, not an association.
#include <charconv>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "proxy/protocols.hpp"
#include "proxy/quic.hpp"

namespace ms::proxy {
namespace {

constexpr std::uint64_t kBrutalOpcode = 0x6d69686f6d6f0001;  // "mihomo" + extension 1
constexpr std::size_t kMaxPacket = 0xffff;
constexpr std::size_t kPendingPerId = 32, kPendingIds = 256;

// utils.StringToBps: a bare integer is Mbps; anything unparsable is 0.
std::uint64_t string_to_bps(const std::string& s) {
    if (s.empty()) return 0;
    {
        std::string_view digits(s);
        if (!digits.empty() && digits.front() == '+') digits.remove_prefix(1);
        std::int64_t v = 0;
        const auto end = digits.data() + digits.size();
        const auto r = std::from_chars(digits.data(), end, v);
        if (!digits.empty() && r.ec == std::errc() && r.ptr == end)
            return v < 0 ? 0 : static_cast<std::uint64_t>(v) * 1000000 / 8;
    }
    std::size_t i = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    if (!i) return 0;
    std::uint64_t v = 0;
    std::from_chars(s.data(), s.data() + i, v);  // overflow leaves 0, as ParseUint's error
    std::size_t j = i;
    while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' || s[j] == '\f' ||
                            s[j] == '\v'))
        ++j;
    std::uint64_t scale = 1;
    if (j < s.size()) {
        const auto prefix = std::string_view("KMGT").find(s[j]);
        if (prefix != std::string_view::npos) {
            for (std::size_t k = 0; k <= prefix; ++k) scale *= 1000;
            ++j;
        }
    }
    const auto unit = std::string_view(s).substr(j);
    if (unit != "bps" && unit != "Bps") return 0;
    const auto n = scale * v;
    return unit == "bps" ? n / 8 : n;
}

int quic_version(const std::string& value) {
    std::string v;
    for (const char c : value) v += c == '_' ? '-' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const auto first = v.find_first_not_of(" \t\r\n");
    v = first == std::string::npos ? "" : v.substr(first, v.find_last_not_of(" \t\r\n") - first + 1);
    if (v == "v1" || v == "1" || v == "rfc9000" || v == "rfc-9000") return 1;
    if (v == "v2" || v == "2" || v == "rfc9369" || v == "rfc-9369") return 2;
    fail("unsupported QUIC version \"" + value + "\" (supported: v1, v2)");
}

// The length of the SOCKS address at the front of `b`: 0 while incomplete.
std::size_t socks_length(std::string_view b) {
    if (b.empty()) return 0;
    switch (static_cast<unsigned char>(b[0])) {
        case 1: return 7;
        case 4: return 19;
        case 3: return b.size() < 2 ? 0 : 4 + static_cast<unsigned char>(b[1]);
        default: fail("shadowquic: invalid address");
    }
}


[[noreturn]] void closed() { throw NetError(NetError::Kind::Closed, "shadowquic: stream closed"); }
[[noreturn]] void timeout() { throw NetError(NetError::Kind::Timeout, "shadowquic: deadline exceeded"); }

// One worker owns the transport and the connection-global UDP namespace.
// A blocked stream is skipped until QUIC supplies more credit; no public
// stream or packet operation uses the underlying QUIC object directly.
class Connection {
    using Lock = std::unique_lock<std::mutex>;
    enum class Kind { Tcp, Udp, Brutal };
    static constexpr std::size_t kReadAhead = 64 << 10, kPacketQueue = 128;

    struct Outgoing {
        std::string bytes;
        std::size_t pos = 0;
        bool idle() const { return bytes.empty(); }
        void set(std::string next) { bytes = std::move(next); pos = 0; }
    };
    struct Context { std::uint16_t id; StreamPtr uni; };
    struct Packet { net::Endpoint peer; std::string bytes; };
    struct PacketWrite {
        std::string key, payload;
        Outgoing record;
        Deadline dl;
        bool started = false, binding = false, done = false, cancelled = false;
        std::exception_ptr error;
    };

public:
    struct Channel {
        explicit Channel(Kind kind) : kind(kind) {}
        const Kind kind;
        StreamPtr stream;
        std::string remote, input;
        Outgoing output;
        bool over_stream = false, attempted = false, ready = false, closing = false, eof = false;
        bool interrupted = false, writing = false, abort = false;
        std::exception_ptr error;
        std::map<std::string, Context> tx;
        std::set<std::uint16_t> rx;
        std::deque<Packet> packets;
        std::shared_ptr<PacketWrite> packet_write;
    };
    struct Unprocessed : NetError {
        Unprocessed() : NetError(NetError::Kind::Closed, "shadowquic: connection closed before the request") {}
    };

    Connection(QuicPtr q, std::uint64_t send_bps, std::uint64_t receive_bps)
        : q_(std::move(q)), send_bps_(send_bps), brutal_deadline_(net::after_ms(10000)) {
        if (send_bps || receive_bps) {
            std::string req(1, '\xff');
            put_be64(req, kBrutalOpcode);
            req.append("\x01\x00", 2);
            put_be16(req, 8);
            put_be64(req, receive_bps);
            auto c = std::make_shared<Channel>(Kind::Brutal);
            c->output.set(std::move(req));
            channels_.push_back(std::move(c));
        }
        worker_ = std::thread([this] { run(); });
    }
    ~Connection() { shutdown(); }

    bool usable() {
        std::lock_guard lock(mu_);
        return !stopped_;
    }

    void shutdown() noexcept {
        {
            std::lock_guard lock(mu_);
            stopped_ = true;
            cv_.notify_all();
        }
        if (worker_.joinable()) worker_.join();
    }

    std::shared_ptr<Channel> open_tcp(std::string target, Deadline dl) {
        return open(Kind::Tcp, '\x01' + target, false, dl);
    }
    std::shared_ptr<Channel> open_udp(bool over_stream, Deadline dl) {
        return open(Kind::Udp, std::string(1, over_stream ? '\x04' : '\x03') + socks_addr("0.0.0.0", 0), over_stream, dl);
    }

    std::size_t read(Channel& c, void* buf, std::size_t n, Deadline dl) {
        if (!n) return 0;
        Lock lock(mu_);
        wait(lock, dl, [&] { return gone(c) || c.interrupted || c.eof || !c.input.empty(); });
        check_read(c);
        if (!c.input.empty()) {
            const auto got = c.input.copy(static_cast<char*>(buf), n);
            c.input.erase(0, got);
            return got;
        }
        if (c.error) std::rethrow_exception(c.error);
        if (c.eof) return 0;
        closed();
    }

    void write(Channel& c, const void* buf, std::size_t n, Deadline dl) {
        if (!n) return;
        Lock lock(mu_);
        wait(lock, dl, [&] { return gone(c) || !c.writing; });
        check_write(c);
        if (net::Clock::now() >= dl) timeout();
        c.writing = true;
        auto* data = static_cast<const char*>(buf);
        try {
            while (n) {
                const auto chunk = std::min(n, kReadAhead);
                c.output.set(std::string(data, chunk));
                wait(lock, dl, [&] { return gone(c) || c.output.idle(); });
                check_write(c);
                data += chunk;
                n -= chunk;
            }
            c.writing = false;
            cv_.notify_all();
        } catch (...) {
            c.abort = c.closing = true;
            cv_.notify_all();
            throw;
        }
    }

    void send_packet(Channel& c, std::string key, const void* buf, std::size_t n, Deadline dl) {
        if (n > kMaxPacket) fail("shadowquic: packet too large");
        auto job = std::make_shared<PacketWrite>();
        job->key = std::move(key);
        if (n) job->payload.assign(static_cast<const char*>(buf), n);
        job->dl = dl;
        Lock lock(mu_);
        wait(lock, dl, [&] { return gone(c) || !c.packet_write; });
        check_write(c);
        if (net::Clock::now() >= dl) timeout();
        c.packet_write = job;
        try {
            wait(lock, dl, [&] { return gone(c) || job->done; });
            check_write(c);
            if (job->error) std::rethrow_exception(job->error);
        } catch (...) {
            job->cancelled = true;
            throw;
        }
    }

    std::size_t recv_packet(Channel& c, void* buf, std::size_t n, net::Endpoint& from, Deadline dl) {
        Lock lock(mu_);
        wait(lock, dl, [&] { return gone(c) || c.interrupted || !c.packets.empty(); });
        check_read(c);
        if (c.packets.empty()) {
            if (c.error) std::rethrow_exception(c.error);
            closed();
        }
        auto packet = std::move(c.packets.front());
        c.packets.pop_front();
        from = std::move(packet.peer);
        return packet.bytes.copy(static_cast<char*>(buf), n);
    }

    void close(Channel& c) noexcept {
        std::lock_guard lock(mu_);
        c.closing = true;
        cv_.notify_all();
    }
    void interrupt(Channel& c) noexcept {
        std::lock_guard lock(mu_);
        c.interrupted = true;
        cv_.notify_all();
    }

private:
    struct Target { std::shared_ptr<Channel> channel; net::Endpoint peer; };
    struct Incoming {
        StreamPtr stream;
        std::string bytes;
        std::optional<std::uint16_t> id;
        std::optional<Target> target;
        Deadline until = net::after_ms(5000);
    };
    struct Closing { StreamPtr stream; Deadline expires; bool uni; };
    struct Work {
        bool progress = false, paced = false;
        Deadline io() const { return net::after_ms(100); }
    };

    template<class Pred> void wait(Lock& lock, Deadline dl, Pred pred) {
        if (!cv_.wait_until(lock, dl, pred)) timeout();
    }
    bool gone(const Channel& c) const { return stopped_ || c.closing || c.error; }
    void check_write(const Channel& c) {
        if (c.error) std::rethrow_exception(c.error);
        if (stopped_ || c.closing) closed();
    }
    void check_read(Channel& c) {
        if (c.interrupted) {
            c.interrupted = false;
            throw NetError(NetError::Kind::Timeout, "shadowquic: interrupted");
        }
        if (c.closing) closed();
    }

    std::shared_ptr<Channel> open(Kind kind, std::string request, bool over_stream, Deadline dl) {
        Lock lock(mu_);
        if (stopped_) throw Unprocessed();
        if (net::Clock::now() >= dl) timeout();
        auto c = std::make_shared<Channel>(kind);
        c->over_stream = over_stream;
        c->output.set(std::move(request));
        channels_.push_back(c);
        try {
            wait(lock, dl, [&] { return gone(*c) || c->ready; });
            if (stopped_ && !c->attempted) throw Unprocessed();
            check_write(*c);
            return c;
        } catch (...) {
            c->abort = c->closing = true;
            throw;
        }
    }

    void feed(net::Stream& stream, Outgoing& out, bool uni, Work& work) {
        for (int i = 0; i != 24 && !out.idle(); ++i) {
            const auto data = std::string_view(out.bytes).substr(out.pos);
            const auto sent = uni ? q_->write_some_uni(stream, data, false, work.io())
                                  : q_->write_some_bidi(stream, data, false, work.io());
            work.paced |= sent.wait_for_io;
            if (!sent.bytes) break;
            work.progress = true;
            out.pos += sent.bytes;
            if (out.pos == out.bytes.size()) out.set({});
        }
    }

    bool receive(net::Stream& stream, std::string& buf, std::size_t limit, Work& work) {
        if (buf.size() >= limit) return true;
        const auto avail = q_->buffered(stream);
        if (!avail) return true;
        char scratch[8192];
        const auto got = stream.read_some(scratch, std::min({avail, sizeof scratch, limit - buf.size()}), work.io());
        work.progress = true;
        if (got) buf.append(scratch, got);
        return got != 0;
    }

    std::uint16_t allocate_id() {
        const auto start = next_id_;
        do {
            const auto id = next_id_++;
            if (send_ids_.insert(id).second) return id;
        } while (next_id_ != start);
        fail("shadowquic: too many UDP contexts");
    }

    void give(const Target& target, std::string packet) {
        auto& c = *target.channel;
        if (!c.closing && !c.error && c.packets.size() < kPacketQueue)
            c.packets.push_back({target.peer, std::move(packet)});
    }

    void register_rx(const std::shared_ptr<Channel>& c, std::uint16_t id, net::Endpoint peer) {
        auto existing = recv_ids_.find(id);
        if (existing != recv_ids_.end() && existing->second.channel != c)
            fail("shadowquic: duplicate live UDP context ID");
        c->rx.insert(id);
        auto& target = recv_ids_.insert_or_assign(id, Target{c, std::move(peer)}).first->second;
        if (auto pending = pending_.find(id); pending != pending_.end()) {
            for (auto& bytes : pending->second) give(target, std::move(bytes));
            pending_.erase(pending);
        }
    }

    void udp_receive(const std::shared_ptr<Channel>& c, Work& work) {
        auto& buf = c->input;
        const bool open = receive(*c->stream, buf, kReadAhead, work);
        for (;;) {
            const auto size = socks_length(buf);
            if (!size || buf.size() < size + 2) break;
            net::Endpoint from;
            std::size_t off = 0;
            if (!parse_socks_addr(buf, off, from.host, from.port)) fail("shadowquic: invalid UDP peer");
            register_rx(c, be16(buf.data() + size), std::move(from));
            buf.erase(0, size + 2);
        }
        if (!open) closed();
    }

    void finish_job(Channel& c, std::exception_ptr error = {}) {
        c.packet_write->error = std::move(error);
        c.packet_write->done = true;
        c.packet_write.reset();
    }

    void drop_packet_write(Channel& c) {
        auto& j = *c.packet_write;
        if (!j.started) return;
        if (j.binding && !c.output.idle()) {
            // The control stream may hold a partially written address.
            c.abort = c.closing = true;
        } else if (c.over_stream && !j.record.idle()) {
            auto& uni = c.tx.at(j.key).uni;
            if (uni) q_->release_stream(*uni, 0);
            uni.reset();  // the next record starts a fresh uni for this ID
        }
    }

    void udp_send(Channel& c, Work& work) {
        if (!c.packet_write) return;
        auto& j = *c.packet_write;
        try {
            if (j.cancelled || net::Clock::now() >= j.dl) timeout();
            if (!j.started) {
                if (!c.over_stream) {
                    const auto limit = q_->max_datagram_size();
                    if (!limit) fail("shadowquic: datagrams disabled by server");
                    if (j.payload.size() + 2 > limit) fail("shadowquic: datagram too large");
                }
                if (!c.tx.contains(j.key)) {
                    auto binding = j.key;
                    const auto id = allocate_id();
                    try {
                        put_be16(binding, id);
                        c.tx.emplace(j.key, Context{id, {}});
                    } catch (...) { send_ids_.erase(id); throw; }
                    c.output.set(std::move(binding));
                    j.binding = true;
                }
                j.started = true;
            }
            if (j.binding) {
                feed(*c.stream, c.output, false, work);
                if (!c.output.idle()) return;
                j.binding = false;
            }
            auto& target = c.tx.at(j.key);
            if (c.over_stream) {
                if (j.record.idle()) {
                    std::string bytes;
                    if (!target.uni) {
                        target.uni = q_->try_open_uni(work.io());
                        if (!target.uni) return;
                        put_be16(bytes, target.id);
                    }
                    put_be16(bytes, static_cast<std::uint16_t>(j.payload.size()));
                    bytes += j.payload;
                    j.record.set(std::move(bytes));
                }
                feed(*target.uni, j.record, true, work);
                if (!j.record.idle()) return;
            } else {
                if (j.record.idle()) {
                    std::string bytes;
                    put_be16(bytes, target.id);
                    bytes += j.payload;
                    j.record.set(std::move(bytes));
                }
                const auto result = q_->try_send_datagram(j.record.bytes, work.io());
                work.paced |= result.wait_for_io;
                if (!result.bytes) return;
                work.progress = true;
            }
            finish_job(c);
        } catch (...) {
            if (!q_->alive()) throw;
            auto error = std::current_exception();
            drop_packet_write(c);
            finish_job(c, std::move(error));
        }
    }

    void datagrams(Work& work) {
        std::string bytes;
        for (int i = 0; i != 128 && q_->try_recv_datagram(bytes); ++i) {
            work.progress = true;
            if (bytes.size() < 2) continue;
            const auto id = be16(bytes.data());
            if (const auto target = recv_ids_.find(id); target != recv_ids_.end())
                give(target->second, bytes.substr(2));
            else {
                auto it = pending_.find(id);
                if (it == pending_.end()) {
                    if (pending_.size() >= kPendingIds) continue;
                    it = pending_.try_emplace(id).first;
                }
                if (it->second.size() < kPendingPerId) it->second.push_back(bytes.substr(2));
            }
        }
    }

    void unis(Work& work) {
        while (auto stream = q_->try_accept_managed_uni()) incoming_.push_back({std::move(stream), {}, {}, {}});
        for (auto it = incoming_.begin(); it != incoming_.end();) {
            auto& in = *it;
            bool drop = in.target && (in.target->channel->closing || in.target->channel->error);
            bool eof = false;
            try {
                if (!drop && !in.id) {
                    eof = !receive(*in.stream, in.bytes, 2, work);
                    if (in.bytes.size() == 2) {
                        in.id = be16(in.bytes.data());
                        in.bytes.clear();
                    }
                }
                if (!drop && in.id && !in.target) {
                    if (const auto target = recv_ids_.find(*in.id); target != recv_ids_.end()) in.target = target->second;
                }
                if (!drop && in.target) {
                    eof = !receive(*in.stream, in.bytes, kMaxPacket + 2, work);
                    std::size_t off = 0;
                    while (in.bytes.size() - off >= 2) {
                        const auto n = be16(in.bytes.data() + off);
                        if (in.bytes.size() - off - 2 < n) break;
                        give(*in.target, in.bytes.substr(off + 2, n));
                        off += 2 + n;
                    }
                    in.bytes.erase(0, off);
                }
                if (!in.target && net::Clock::now() >= in.until) drop = true;
            } catch (const NetError&) {
                if (!q_->alive()) throw;
                drop = true;
            }
            if (eof || drop) {
                q_->release_stream(*in.stream, drop ? std::optional<std::uint64_t>{0} : std::nullopt);
                it = incoming_.erase(it);
            } else ++it;
        }
    }

    void read_brutal(Channel& c, Work& work) {
        const auto open = receive(*c.stream, c.input, 68, work);
        const auto& s = c.input;
        if (s.size() >= 4) {
            const auto len = be16(s.data() + 2);
            if (s[0] != 1 || len < 8 || len > 64) c.closing = true;
            else if (s.size() >= 4u + len) {
                const auto rx = be64(s.data() + 4);
                const auto tx = rx ? std::min(rx, send_bps_) : send_bps_;
                if (!(s[1] & 1) && tx) q_->activate_hysteria2(tx);
                c.closing = true;
            }
        }
        if (!open) c.closing = true;
    }

    void retire(Channel& c) {
        for (const auto id : c.rx) {
            auto it = recv_ids_.find(id);
            if (it != recv_ids_.end() && it->second.channel.get() == &c) recv_ids_.erase(it);
        }
        for (auto& [key, tx] : c.tx) {
            send_ids_.erase(tx.id);
            if (tx.uni) closing_.push_back({std::move(tx.uni), net::after_ms(500), true});
        }
        if (c.stream) {
            if (c.abort) q_->release_stream(*c.stream, 0);
            else {
                q_->release_stream_read(*c.stream, 0);
                closing_.push_back({std::move(c.stream), net::after_ms(500), false});
            }
            c.stream.reset();
        }
        c.tx.clear();
        c.rx.clear();
    }

    void finish_wires(Work& work) {
        for (auto it = closing_.begin(); it != closing_.end();) {
            try {
                if (net::Clock::now() >= it->expires) timeout();
                const auto sent = it->uni ? q_->write_some_uni(*it->stream, {}, true, work.io())
                                          : q_->write_some_bidi(*it->stream, {}, true, work.io());
                work.paced |= sent.wait_for_io;
                if (sent.finished) {
                    work.progress = true;
                    it = closing_.erase(it);
                } else ++it;
            } catch (const NetError&) {
                if (!q_->alive()) throw;
                q_->release_stream(*it->stream, 0);
                it = closing_.erase(it);
            }
        }
    }

    void run() noexcept {
        try {
            Lock lock(mu_);
            while (!stopped_) {
                Work work;
                for (auto it = channels_.begin(); it != channels_.end();) {
                    auto& c = **it;
                    if (c.kind == Kind::Brutal && net::Clock::now() >= brutal_deadline_) c.closing = true;
                    if (c.closing || c.error) {
                        retire(c);
                        it = channels_.erase(it);
                        continue;
                    }
                    auto handle = *it++;
                    try {
                        if (!c.stream) {
                            c.stream = q_->try_open_bidi(work.io());
                            if (!c.stream) continue;
                            c.remote = c.stream->remote_address();
                            work.progress = true;
                        }
                        if (!c.ready || c.kind == Kind::Tcp) {
                            if (!c.output.idle()) {
                                c.attempted = true;
                                feed(*c.stream, c.output, false, work);
                            }
                            if (c.output.idle()) c.ready = true;
                        }
                        switch (c.kind) {
                        case Kind::Tcp:
                            if (!c.eof) c.eof = !receive(*c.stream, c.input, kReadAhead, work);
                            break;
                        case Kind::Udp:
                            udp_receive(handle, work);
                            if (c.ready) udp_send(c, work);
                            break;
                        case Kind::Brutal:
                            read_brutal(c, work);
                            break;
                        }
                    } catch (...) {
                        if (!q_->alive()) throw;
                        c.error = std::current_exception();
                        c.abort = true;
                    }
                }
                unis(work);
                datagrams(work);
                finish_wires(work);
                cv_.notify_all();
                lock.unlock();
                try {
                    const auto dl = net::after_ms(work.progress ? 1 : 10);
                    if (work.paced) q_->wait_io_only(dl);
                    else q_->poll(dl);
                } catch (const NetError& e) {
                    if (!e.timeout() || !q_->alive()) throw;
                }
                lock.lock();
            }
        } catch (...) {
            // Transport failure retires only this connection. The next
            // outbound operation can establish a new authenticated carrier.
        }
        {
            std::lock_guard lock(mu_);
            stopped_ = true;
            cv_.notify_all();
        }
        try { q_->close(); } catch (...) {}
    }

    QuicPtr q_;
    const std::uint64_t send_bps_;
    const Deadline brutal_deadline_;
    std::uint16_t next_id_ = 0;
    std::set<std::uint16_t> send_ids_;
    std::map<std::uint16_t, Target> recv_ids_;
    std::map<std::uint16_t, std::vector<std::string>> pending_;
    std::vector<std::shared_ptr<Channel>> channels_;
    std::vector<Incoming> incoming_;
    std::vector<Closing> closing_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool stopped_ = false;
    std::thread worker_;
};

class TcpStream final : public net::Stream {
public:
    TcpStream(std::shared_ptr<Connection> conn, std::shared_ptr<Connection::Channel> c)
        : connection_(std::move(conn)), channel_(std::move(c)) {}
    ~TcpStream() override { close(); }
    std::size_t read_some(void* p, std::size_t n, Deadline dl) override {
        return connection_->read(*channel_, p, n, dl);
    }
    void write_all(const void* p, std::size_t n, Deadline dl) override {
        connection_->write(*channel_, p, n, dl);
    }
    void close() override { connection_->close(*channel_); }
    void interrupt() override { connection_->interrupt(*channel_); }
    std::string remote_address() const override { return channel_->remote; }

private:
    std::shared_ptr<Connection> connection_;
    std::shared_ptr<Connection::Channel> channel_;
};

class Packets final : public net::PacketConn {
public:
    Packets(std::shared_ptr<Connection> conn, std::shared_ptr<Connection::Channel> c)
        : connection_(std::move(conn)), channel_(std::move(c)) {}
    ~Packets() override { close(); }
    void send_to(const void* p, std::size_t n, const net::Endpoint& to, Deadline dl) override {
        connection_->send_packet(*channel_, socks_addr(to.host, to.port), p, n, dl);
    }
    std::size_t recv_from(void* p, std::size_t n, net::Endpoint& from, Deadline dl) override {
        return connection_->recv_packet(*channel_, p, n, from, dl);
    }
    void close() override { connection_->close(*channel_); }
    void interrupt() override { connection_->interrupt(*channel_); }

private:
    std::shared_ptr<Connection> connection_;
    std::shared_ptr<Connection::Channel> channel_;
};

class ShadowQuic final : public Outbound {
public:
    explicit ShadowQuic(const Opts& o) : opts_(o), quic_(o) {
        quic_.jls = true;
        quic_.jls_username = o.str("username");
        quic_.jls_password = o.str("password");
        if (o.has("quic-versions")) {
            for (const auto& v : o.list("quic-versions")) {
                const auto version = quic_version(v);
                if (std::find(quic_.versions.begin(), quic_.versions.end(), version) == quic_.versions.end())
                    quic_.versions.push_back(version);
            }
        }
        if (quic_.versions.empty()) quic_.versions.push_back(1);
        over_stream_ = o.boolean("udp-over-stream");
        quic_.incremental_uni = true;
        // The upstream names are reversed relative to the transport
        // parameter names: recv-window-conn controls the per-stream window.
        const auto stream_window = quic_uint_option(o, "recv-window-conn");
        const auto conn_window = quic_uint_option(o, "recv-window");
        constexpr unsigned kDefaultStreamWindow = 15u << 20, kDefaultConnWindow = 64u << 20;
        if (stream_window > kDefaultConnWindow || conn_window > kDefaultConnWindow)
            fail("shadowquic: receive windows above 64 MiB are unsupported");
        quic_.initial_rx_stream_window = stream_window ? stream_window : kDefaultStreamWindow / 10;
        quic_.max_rx_stream_window = stream_window ? stream_window : kDefaultStreamWindow;
        quic_.initial_rx_conn_window = conn_window ? conn_window : kDefaultConnWindow / 10;
        quic_.max_rx_conn_window = conn_window ? conn_window : kDefaultConnWindow;
        std::int64_t max_open = 0;
        if (o.has("max-open-streams")) {
            const auto value = o.str("max-open-streams");
            const auto end = value.data() + value.size();
            const auto r = std::from_chars(value.data(), end, max_open);
            if (r.ec != std::errc{} || r.ptr != end) fail("shadowquic: invalid max-open-streams");
        }
        if (max_open > 4096) fail("shadowquic: max-open-streams exceeds 4096");
        // ShadowQuic uses server-initiated uni streams for UDP-over-stream;
        // it has no use for unsolicited server-initiated bidi streams.
        quic_.incoming_uni_streams = max_open > 0 ? max_open : max_open == 0 ? 1024 : 0;
        quic_.path_mtu_discovery = !o.boolean("disable-mtu-discovery");
        const auto keep_alive = o.integer("keep-alive-interval");
        if (keep_alive > 0) quic_.keep_alive_ms = static_cast<std::uint64_t>(keep_alive);
        const auto frame = o.integer("max-datagram-frame-size");
        quic_.max_datagram_frame = frame ? static_cast<std::uint64_t>(frame) : 1400;
        // quic-go's default controller is CUBIC; mihomo leaves unknown names on it.
        const auto cc = o.str("congestion-controller");
        if (cc == "new_reno") quic_.congestion = "reno";
        else if (cc == "bbr" || cc == "bbr_meta_v1" || cc == "bbr_meta_v2") quic_.congestion = "bbr";
        else quic_.congestion = "cubic";
        send_bps_ = string_to_bps(o.str("up"));
        receive_bps_ = string_to_bps(o.str("down"));
    }
    std::string type_name() const override { return "ShadowQuic"; }
    bool supports_udp() const override { return true; }
    ~ShadowQuic() override { if (connection_) connection_->shutdown(); }

    StreamPtr dial(const std::string& host, std::uint16_t port, Deadline dl) override {
        const auto target = socks_addr(host, port);
        auto [conn, channel] = open(dl, [&](Connection& c) { return c.open_tcp(target, dl); });
        try { return std::make_unique<TcpStream>(conn, channel); }
        catch (...) { conn->close(*channel); throw; }
    }

    PacketConnPtr listen_packet(Deadline dl) override {
        auto [conn, channel] = open(dl, [&](Connection& c) { return c.open_udp(over_stream_, dl); });
        try { return std::make_unique<Packets>(conn, channel); }
        catch (...) { conn->close(*channel); throw; }
    }

private:
    std::shared_ptr<Connection> get_connection(Deadline dl) {
        for (;;) {
            std::unique_lock lock(mu_);
            if (net::Clock::now() >= dl) timeout();
            if (connection_ && connection_->usable()) return connection_;
            if (opening_) {
                if (!cv_.wait_until(lock, dl, [&] { return !opening_; })) timeout();
                continue;
            }
            auto retired = std::move(connection_);
            opening_ = true;
            lock.unlock();
            std::shared_ptr<Connection> fresh;
            try {
                auto q = quic_connect(opts_, quic_, dl);
                fresh = std::make_shared<Connection>(std::move(q), send_bps_, receive_bps_);
            } catch (...) {
                lock.lock();
                opening_ = false;
                cv_.notify_all();
                throw;
            }
            lock.lock();
            connection_ = fresh;
            opening_ = false;
            lock.unlock();
            cv_.notify_all();
            return fresh;
        }
    }

    template<class Open>
    std::pair<std::shared_ptr<Connection>, std::shared_ptr<Connection::Channel>> open(Deadline dl, Open f) {
        for (int attempt = 0;; ++attempt) {
            auto conn = get_connection(dl);
            try { return {conn, f(*conn)}; }
            catch (const Connection::Unprocessed&) {
                if (attempt || net::Clock::now() >= dl) throw;
            }
        }
    }

    Opts opts_;
    QuicOptions quic_;
    bool over_stream_ = false;
    std::uint64_t send_bps_ = 0, receive_bps_ = 0;
    std::mutex mu_;
    std::condition_variable cv_;
    bool opening_ = false;
    std::shared_ptr<Connection> connection_;
};

}  // namespace

OutboundPtr make_shadowquic(const Opts& o, std::string&) { return std::make_unique<ShadowQuic>(o); }

}  // namespace ms::proxy
