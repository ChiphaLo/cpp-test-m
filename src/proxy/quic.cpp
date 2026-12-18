#include "proxy/quic.hpp"

#include <arpa/inet.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <deque>
#include <map>
#include <utility>

#include "net/tls_internal.hpp"
#include "proxy/brutal.h"
#include "proxy/crypto.hpp"

namespace ms::proxy {
namespace {

using Byte = std::uint8_t;
using Id = std::int64_t;
using namespace std::chrono;
// Leave room for IPv6, UDP and the optional Salamander salt at the minimum
// IPv6 MTU. Do not require larger PMTUs for the packet protocols.
constexpr std::size_t kPacket = 1200;
constexpr std::size_t kMaxBuffered = 4 * 1024 * 1024;
constexpr std::size_t kMaxUni = 65536 + 512;
constexpr std::size_t kMaxPackets = 128;

ngtcp2_tstamp timestamp() {
    return duration_cast<nanoseconds>(net::Clock::now().time_since_epoch()).count();
}

const Byte* bytes(std::string_view s) { return reinterpret_cast<const Byte*>(s.data()); }

ngtcp2_socklen address(sockaddr_storage& dst, const net::Endpoint& ep) {
    if (ep.host.find(':') != std::string::npos) {
        auto& a = reinterpret_cast<sockaddr_in6&>(dst);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(ep.port);
        if (inet_pton(AF_INET6, ep.host.c_str(), &a.sin6_addr) != 1) fail("quic: invalid IPv6 address");
        return sizeof a;
    }
    auto& a = reinterpret_cast<sockaddr_in&>(dst);
    a.sin_family = AF_INET;
    a.sin_port = htons(ep.port);
    if (inet_pton(AF_INET, ep.host.c_str(), &a.sin_addr) != 1) fail("quic: invalid IPv4 address");
    return sizeof a;
}

class Session;
class Stream final : public net::Stream {
public:
    Stream(std::shared_ptr<Session> session, Id id) : session_(std::move(session)), id_(id) {}
    std::size_t read_some(void* dst, std::size_t n, Deadline dl) override;
    void write_all(const void* src, std::size_t n, Deadline dl) override;
    void close() override { session_.reset(); }
    std::string remote_address() const override;
    Id id() const { return id_; }

private:
    std::shared_ptr<Session> session_;
    Id id_;
};

// ngtcp2 does all packet protection, loss recovery and congestion control.
// Its stream writer borrows application memory until acknowledged, including
// across calls to write_all and retransmissions after that call returns.
struct Sent {
    std::uint64_t end;
    std::shared_ptr<const std::string> data;
};
struct Tx {
    std::uint64_t offset = 0;
    std::deque<Sent> pending;
};
struct Rx {
    std::string data;
    std::size_t pos = 0;
    bool fin = false, reset = false;
};

class Session final : public QuicSession, public std::enable_shared_from_this<Session> {
public:
    Session(UdpTarget target, QuicOptions options) : udp_(std::move(target)), options_(std::move(options)) {}
    ~Session() override {
        close();
        if (ssl_) {
            SSL_set_app_data(ssl_, nullptr);
            SSL_free(ssl_);
        }
        if (conn_) ngtcp2_conn_del(conn_);
        if (tls_) ngtcp2_crypto_ossl_ctx_del(tls_);
    }

    void connect(const Opts& o, Deadline dl) {
        static const int crypto_init = ngtcp2_crypto_ossl_init();
        if (crypto_init != 0) fail("quic: failed to initialize OpenSSL");
        configure_tls(o);
        sockaddr_storage local{}, remote{};
        const auto llen = address(local, udp_.conn->local_endpoint());
        const auto rlen = address(remote, udp_.server);
        ngtcp2_path_storage_init(&path_, reinterpret_cast<sockaddr*>(&local), llen,
                                 reinterpret_cast<sockaddr*>(&remote), rlen, &brutal_);
        ngtcp2_settings settings;
        ngtcp2_settings_default(&settings);
        settings.initial_ts = timestamp();
        settings.no_pmtud = 1;
        settings.max_tx_udp_payload_size = kPacket;
        if (options_.congestion == "bbr") settings.cc_algo = NGTCP2_CC_ALGO_BBR;
        else if (options_.congestion == "reno") settings.cc_algo = NGTCP2_CC_ALGO_RENO;
        else if (options_.congestion != "cubic") fail("quic: unsupported congestion controller");
        ngtcp2_transport_params p;
        ngtcp2_transport_params_default(&p);
        p.initial_max_streams_uni = 32;
        p.initial_max_stream_data_uni = kMaxUni;
        p.initial_max_stream_data_bidi_local = kMaxBuffered;
        p.initial_max_data = 2 * kMaxBuffered;
        p.max_datagram_frame_size = options_.max_datagram_frame;
        p.max_idle_timeout = 60 * NGTCP2_SECONDS;
        p.active_connection_id_limit = 4;
        ngtcp2_cid dcid{}, scid{};
        dcid.datalen = scid.datalen = 12;
        if (RAND_bytes(dcid.data, 12) != 1 || RAND_bytes(scid.data, 12) != 1) fail("quic: random CID failed");
        const auto cb = callbacks();
        check(ngtcp2_conn_client_new(&conn_, &dcid, &scid, &path_.path, NGTCP2_PROTO_VER_V1,
                                     &cb, &settings, &p, nullptr, this));
        ngtcp2_conn_set_tls_native_handle(conn_, tls_);
        while (!ngtcp2_conn_get_handshake_completed2(conn_)) pump(dl);
        net::check_tls_pin(ssl_, options_.pin);
        const unsigned char* alpn;
        unsigned int len;
        SSL_get0_alpn_selected(ssl_, &alpn, &len);
        if (!len) fail("quic: no ALPN negotiated");
        flush(dl);
    }

    StreamPtr open_bidi(Deadline dl, std::string_view complete_request) override {
        const Id id = open_stream(false, dl);
        rx_.try_emplace(id);
        if (!complete_request.empty()) write(id, complete_request, true, dl);
        return std::make_unique<Stream>(shared_from_this(), id);
    }
    Id open_uni(Deadline dl) override { return open_stream(true, dl); }
    void write_uni(Id id, std::string_view data, bool fin, Deadline dl) override {
        if ((id & 3) != 2) fail("quic: invalid local unidirectional stream");
        write(id, data, fin, dl);
    }
    void finish_stream(net::Stream& stream, Deadline dl) override {
        auto* s = dynamic_cast<Stream*>(&stream);
        if (!s) fail("quic: not a QUIC stream");
        write(s->id(), {}, true, dl);
    }
    void abort_stream(net::Stream& stream, std::uint64_t error_code) noexcept override {
        auto* s = dynamic_cast<Stream*>(&stream);
        if (!s || closed_ || !conn_) return;
        ngtcp2_conn_shutdown_stream(conn_, 0, s->id(), error_code);
        try {
            flush(net::after_ms(100));
        } catch (...) {
            // Best effort: the next write or read on the session sends it.
        }
    }
    std::string recv_uni(Deadline dl) override {
        ready(dl);
        while (uni_.empty()) pump(dl);
        std::string packet = std::move(uni_.front());
        uni_.pop_front();
        ngtcp2_conn_extend_max_offset(conn_, packet.size());
        ngtcp2_conn_extend_max_streams_uni(conn_, 1);
        return packet;
    }
    void send_datagram(std::string_view data, Deadline dl) override {
        if (data.empty() || data.size() > max_datagram_size()) fail("quic: invalid datagram size");
        for (;;) {
            ready(dl);
            int accepted = 0;
            const auto n = ngtcp2_conn_write_datagram(conn_, nullptr, nullptr, out_.data(), out_.size(),
                                                       &accepted, 0, 0, bytes(data), data.size(), timestamp());
            check(n);
            if (n) send(n, dl);
            if (accepted) return;
            if (!n) wait_io(dl);
        }
    }
    std::string recv_datagram(Deadline dl) override {
        ready(dl);
        while (datagrams_.empty()) pump(dl);
        auto packet = std::move(datagrams_.front());
        datagrams_.pop_front();
        return packet;
    }
    std::size_t max_datagram_size() const override {
        if (closed_) return 0;
        const auto* params = ngtcp2_conn_get_remote_transport_params2(conn_);
        if (!params || params->max_datagram_frame_size <= 3) return 0;
        // Short header (up to 25 bytes), tag, DATAGRAM type and length.
        return std::min<std::size_t>(kPacket - 44, params->max_datagram_frame_size - 3);
    }
    void activate_hysteria2(std::uint64_t brutal_bytes_per_second) override {
        if (closed_) throw NetError(NetError::Kind::Closed, "quic: closed");
        if (brutal_bytes_per_second) ms_brutal_enable(conn_, brutal_bytes_per_second);
        if (options_.hopping && options_.hopping->ports.size() > 1)
            next_hop_ = net::Clock::now() + options_.hopping->interval();
    }
    std::string export_key(std::string_view label, std::string_view context, std::size_t size) override {
        std::string key(size, '\0');
        if (SSL_export_keying_material(ssl_, reinterpret_cast<Byte*>(key.data()), size, label.data(),
                                       label.size(), bytes(context), context.size(), 1) != 1)
            fail("quic: TLS exporter failed");
        return key;
    }
    void close() noexcept override {
        if (closed_) return;
        closed_ = true;
        if (conn_ && ngtcp2_conn_get_handshake_completed2(conn_) &&
            !ngtcp2_conn_in_draining_period2(conn_) && !ngtcp2_conn_in_closing_period2(conn_)) {
            ngtcp2_ccerr reason;
            ngtcp2_ccerr_default(&reason);
            const auto n = ngtcp2_conn_write_connection_close(conn_, nullptr, nullptr, out_.data(), out_.size(),
                                                                &reason, timestamp());
            if (n > 0) {
                try { send(n, net::after_ms(100)); } catch (...) {
                    // CONNECTION_CLOSE is best effort, including during unwinding.
                }
            }
        }
        udp_.conn->close();
    }

private:
    friend class Stream;
    void configure_tls(const Opts& o) {
        ssl_ = SSL_new(net::client_tls_context(false));
        if (!ssl_ || ngtcp2_crypto_ossl_ctx_new(&tls_, ssl_) ||
            ngtcp2_crypto_ossl_configure_client_session(ssl_) != 0)
            fail("quic: cannot configure TLS 1.3");
        ref_.user_data = this;
        ref_.get_conn = [](ngtcp2_crypto_conn_ref* ref) { return static_cast<Session*>(ref->user_data)->conn_; };
        SSL_set_app_data(ssl_, &ref_);
        SSL_set_connect_state(ssl_);
        SSL_set_min_proto_version(ssl_, TLS1_3_VERSION);
        auto name = o.str("sni");
        if (name.empty()) name = o.str("servername");
        if (name.empty()) name = o.str("server");
        if (name.empty() || name.find('\0') != std::string::npos) fail("quic: invalid server name");
        unsigned char addr[16];
        const bool ip = inet_pton(AF_INET, name.c_str(), addr) == 1 || inet_pton(AF_INET6, name.c_str(), addr) == 1;
        if (!ip && !options_.disable_sni && SSL_set_tlsext_host_name(ssl_, name.c_str()) != 1)
            fail("quic: invalid SNI");
        if (!o.boolean("skip-cert-verify") && options_.pin.empty()) {
            SSL_set_verify(ssl_, SSL_VERIFY_PEER, nullptr);
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl_);
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if ((ip ? X509_VERIFY_PARAM_set1_ip_asc(param, name.c_str()) : SSL_set1_host(ssl_, name.c_str())) != 1)
                fail("quic: cannot configure certificate verification");
        } else {
            SSL_set_verify(ssl_, SSL_VERIFY_NONE, nullptr);
        }
        std::string wire;
        for (const auto& a : options_.alpn) {
            wire += static_cast<char>(a.size());
            wire += a;
        }
        if (wire.empty() || wire.size() > 65535 || SSL_set_alpn_protos(ssl_, bytes(wire), wire.size()))
            fail("quic: invalid ALPN list");
    }

    static ngtcp2_callbacks callbacks();
    void ready(Deadline dl) const {
        if (closed_) throw NetError(NetError::Kind::Closed, "quic: closed");
        if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "quic: deadline exceeded");
    }
    void check(ngtcp2_ssize rv) {
        if (rv >= 0) return;
        // An idle timeout requires a silent close. No further library calls
        // may be made on the connection after a terminal transport error.
        if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
            closed_ = true;
            udp_.conn->close();
        } else {
            close();
        }
        if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT)
            throw NetError(NetError::Kind::Timeout, "quic: connection timeout");
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING)
            throw NetError(NetError::Kind::Closed, "quic: peer closed connection");
        if (rv == NGTCP2_ERR_CRYPTO) {
            const long result = SSL_get_verify_result(ssl_);
            if (result != X509_V_OK)
                fail(std::string("quic: certificate verification failed: ") + X509_verify_cert_error_string(result));
            fail("quic: TLS handshake failed (alert " + std::to_string(ngtcp2_conn_get_tls_alert2(conn_)) + ")");
        }
        fail(std::string("quic: ") + ngtcp2_strerror(static_cast<int>(rv)));
    }

    void send(std::size_t len, Deadline dl) {
        // A hop changes the UDP forwarding port, not the QUIC path. Keep
        // the same socket, TLS keys, stream offsets and congestion state.
        // No background timer is needed when there is nothing to send.
        if (options_.hopping && net::Clock::now() >= next_hop_) {
            previous_port_ = udp_.server.port;
            udp_.server.port = options_.hopping->pick(previous_port_);
            next_hop_ = net::Clock::now() + options_.hopping->interval();
        }
        if (options_.encode_packet) {
            auto encoded = options_.encode_packet({reinterpret_cast<const char*>(out_.data()), len});
            udp_.conn->send_to(encoded.data(), encoded.size(), udp_.server, dl);
        } else {
            udp_.conn->send_to(out_.data(), len, udp_.server, dl);
        }
        ms_quic_update_tx_time(conn_, timestamp());
    }
    void flush(Deadline dl) {
        for (;;) {
            ready(dl);
            const auto n = ngtcp2_conn_write_pkt(conn_, nullptr, nullptr, out_.data(), out_.size(), timestamp());
            check(n);
            if (!n) return;
            send(n, dl);
        }
    }
    // Wait only until the next QUIC timer, even if the application has a
    // much longer deadline. This drives ACKs, pacing and loss recovery.
    void pump(Deadline dl) {
        flush(dl);
        wait_io(dl);
    }
    void wait_io(Deadline dl) {
        ready(dl);
        const auto expiry = ngtcp2_conn_get_expiry2(conn_);
        const auto until = expiry == UINT64_MAX ? dl : std::min(dl, Deadline(nanoseconds(expiry)));
        net::Endpoint from;
        std::size_t n = 0;
        if (net::Clock::now() < until) {
            try {
                n = udp_.conn->recv_from(in_.data(), in_.size(), from, until);
            } catch (const NetError& e) {
                if (!e.timeout() || until == dl) throw;
            }
        }
        // Datagrams sent before the hop can still arrive on the old mapping.
        if (n && from.host == udp_.server.host &&
            (from.port == udp_.server.port || (previous_port_ && from.port == previous_port_))) {
            std::string_view pkt(in_.data(), n);
            std::string decoded;
            if (options_.decode_packet) {
                decoded = options_.decode_packet(pkt);
                pkt = decoded;
            }
            if (!pkt.empty())
                check(ngtcp2_conn_read_pkt(conn_, &path_.path, nullptr, bytes(pkt), pkt.size(), timestamp()));
        }
        if (timestamp() >= ngtcp2_conn_get_expiry2(conn_)) check(ngtcp2_conn_handle_expiry(conn_, timestamp()));
    }
    Id open_stream(bool uni, Deadline dl) {
        for (;;) {
            ready(dl);
            Id id;
            int rv = uni ? ngtcp2_conn_open_uni_stream(conn_, &id, nullptr)
                         : ngtcp2_conn_open_bidi_stream(conn_, &id, nullptr);
            if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
                pump(dl);
                continue;
            }
            check(rv);
            return id;
        }
    }
    std::size_t read(Id id, void* dst, std::size_t n, Deadline dl) {
        if (!n) return 0;
        ready(dl);
        auto& r = rx_.at(id);
        while (r.data.empty()) {
            if (r.reset) throw NetError(NetError::Kind::Closed, "quic: stream reset");
            if (r.fin) return 0;
            pump(dl);
        }
        const auto got = r.data.copy(static_cast<char*>(dst), n, r.pos);
        r.pos += got;
        if (r.pos == r.data.size()) {
            r.data.clear();
            r.pos = 0;
        }
        check(ngtcp2_conn_extend_max_stream_offset(conn_, id, got));
        ngtcp2_conn_extend_max_offset(conn_, got);
        return got;
    }
    void write(Id id, std::string_view data, bool fin, Deadline dl);

    UdpTarget udp_;
    QuicOptions options_;
    ngtcp2_path_storage path_{};
    ngtcp2_crypto_conn_ref ref_{};
    ngtcp2_conn* conn_ = nullptr;
    ngtcp2_crypto_ossl_ctx* tls_ = nullptr;
    SSL* ssl_ = nullptr;
    bool closed_ = false;
    std::array<Byte, kPacket> out_;
    std::array<char, 65536> in_;
    std::map<Id, Rx> rx_;
    std::map<Id, Tx> tx_;
    std::size_t buffered_ = 0;
    ms_brutal_state brutal_{};
    Deadline next_hop_ = Deadline::max();
    std::uint16_t previous_port_ = 0;
    std::deque<std::string> uni_, datagrams_;
};

void Session::write(Id id, std::string_view data, bool fin, Deadline dl) try {
    do {
        ready(dl);
        const auto len = std::min<std::size_t>(data.size(), 32768);
        while (buffered_ + len > kMaxBuffered) pump(dl);
        auto chunk = std::make_shared<const std::string>(data.substr(0, len));
        data.remove_prefix(len);
        if (len) {
            auto& tx = tx_[id];
            tx.offset += len;
            tx.pending.push_back({tx.offset, chunk});
            buffered_ += len;
        }
        auto flags = (fin && data.empty()) ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
        std::size_t sent = 0;
        do {
            ready(dl);
            ngtcp2_ssize consumed = -1;
            auto n = ngtcp2_conn_write_stream(conn_, nullptr, nullptr, out_.data(), out_.size(), &consumed,
                                               flags, id, bytes(*chunk) + sent, len - sent, timestamp());
            if (n == 0) {
                // A second write_pkt with no payload could consume the
                // pacing timer before we get to retry this stream.
                wait_io(dl);
                continue;
            }
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                pump(dl);
                continue;
            }
            check(n);
            send(n, dl);
            // A packet can carry only control frames or retransmitted data.
            if (consumed >= 0) {
                sent += static_cast<std::size_t>(consumed);
                if (sent == len) break;
            }
        } while (true);
    } while (!data.empty());
} catch (...) {
    // A partially submitted write cannot be replayed safely. The stream
    // may own unacknowledged storage and an unreturned stream credit.
    close();
    throw;
}

ngtcp2_callbacks Session::callbacks() {
    ngtcp2_callbacks c{};
    c.client_initial = ngtcp2_crypto_client_initial_cb;
    c.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    c.encrypt = ngtcp2_crypto_encrypt_cb;
    c.decrypt = ngtcp2_crypto_decrypt_cb;
    c.hp_mask = ngtcp2_crypto_hp_mask_cb;
    c.recv_retry = ngtcp2_crypto_recv_retry_cb;
    c.update_key = ngtcp2_crypto_update_key_cb;
    c.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    c.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    c.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    c.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    c.rand = [](Byte* dst, std::size_t n, const ngtcp2_rand_ctx*) {
        // The random callback is for non-cryptographic values only.
        if (RAND_bytes(dst, static_cast<int>(n)) != 1) std::fill_n(dst, n, 0);
    };
    c.get_new_connection_id2 = [](ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token,
                                   std::size_t n, void*) -> int {
        cid->datalen = n;
        if (RAND_bytes(cid->data, static_cast<int>(n)) != 1 || RAND_bytes(token->data, sizeof token->data) != 1)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        return 0;
    };
    c.recv_stream_data = [](ngtcp2_conn*, std::uint32_t flags, Id id, std::uint64_t, const Byte* data,
                            std::size_t len, void* user, void*) -> int {
        auto& s = *static_cast<Session*>(user);
        try {
            const bool uni = (id & 3) == 3;
            auto& r = s.rx_[id];
            if (r.pos) {
                r.data.erase(0, r.pos);
                r.pos = 0;
            }
            if (r.data.size() + len > (uni ? kMaxUni : kMaxBuffered)) return NGTCP2_ERR_CALLBACK_FAILURE;
            if (len) r.data.append(reinterpret_cast<const char*>(data), len);
            if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
                r.fin = true;
                if (uni) {
                    if (s.uni_.size() >= kMaxPackets) return NGTCP2_ERR_CALLBACK_FAILURE;
                    s.uni_.push_back(std::move(r.data));
                    s.rx_.erase(id);
                }
            }
            return 0;
        } catch (...) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    };
    c.recv_datagram = [](ngtcp2_conn*, std::uint32_t, const Byte* data, std::size_t len, void* user) -> int {
        auto& queue = static_cast<Session*>(user)->datagrams_;
        try {
            if (len && queue.size() < kMaxPackets) queue.emplace_back(reinterpret_cast<const char*>(data), len);
            return 0;
        } catch (...) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    };
    c.acked_stream_data_offset = [](ngtcp2_conn*, Id id, std::uint64_t off, std::uint64_t len,
                                    void* user, void*) -> int {
        auto& s = *static_cast<Session*>(user);
        const auto it = s.tx_.find(id);
        if (it == s.tx_.end()) return 0;
        auto& queue = it->second.pending;
        while (!queue.empty() && queue.front().end <= off + len) {
            s.buffered_ -= queue.front().data->size();
            queue.pop_front();
        }
        return 0;
    };
    c.stream_reset = [](ngtcp2_conn*, Id id, std::uint64_t, std::uint64_t, void* user, void*) {
        auto& s = *static_cast<Session*>(user);
        if (auto it = s.rx_.find(id); it != s.rx_.end()) it->second.reset = true;
        return 0;
    };
    c.stream_close = [](ngtcp2_conn*, std::uint32_t flags, Id id, std::uint64_t, void* user, void*) {
        auto& s = *static_cast<Session*>(user);
        if (auto it = s.tx_.find(id); it != s.tx_.end()) {
            for (const auto& chunk : it->second.pending) s.buffered_ -= chunk.data->size();
            s.tx_.erase(it);
        }
        if ((id & 3) == 3) s.rx_.erase(id);
        else if (auto it = s.rx_.find(id); it != s.rx_.end()) {
            it->second.fin = true;
            if (flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET) it->second.reset = true;
        }
        return 0;
    };
    return c;
}

std::size_t Stream::read_some(void* dst, std::size_t n, Deadline dl) {
    if (!session_) throw NetError(NetError::Kind::Closed, "quic: stream closed");
    return session_->read(id_, dst, n, dl);
}
void Stream::write_all(const void* src, std::size_t n, Deadline dl) {
    if (!session_) throw NetError(NetError::Kind::Closed, "quic: stream closed");
    if (n) session_->write(id_, {static_cast<const char*>(src), n}, false, dl);
}
std::string Stream::remote_address() const {
    if (!session_) return {};
    const auto& ep = session_->udp_.server;
    return (ep.host.find(':') != std::string::npos ? "[" + ep.host + "]" : ep.host) + ":" + std::to_string(ep.port);
}

}  // namespace

std::uint16_t QuicPorts::pick(std::uint16_t previous) const {
    if (ports.empty()) fail("quic: empty port list");
    if (ports.size() == 1) return ports.front();
    if (!previous) return ports[crypto::random_u64() % ports.size()];
    // Choose uniformly from all other ports, including for a two-port pool.
    auto index = crypto::random_u64() % (ports.size() - 1);
    if (ports[index] >= previous) ++index;
    return ports[index];
}

net::Clock::duration QuicPorts::interval() const {
    const auto span = std::chrono::duration_cast<net::Clock::duration>(max_interval - min_interval);
    if (span.count() == 0) return min_interval;
    return min_interval + net::Clock::duration(crypto::random_u64() % (span.count() + 1));
}

QuicOptions::QuicOptions(const Opts& o) {
    if (o.sub("ech-opts").boolean("enable") || o.has("reality-opts") || !o.str("certificate").empty() ||
        !o.str("private-key").empty() || !o.str("name-cert-verify").empty())
        fail("quic: unsupported TLS options");
    for (const auto* key : {"sni", "servername", "fingerprint", "skip-cert-verify"}) {
        if (o.has(key) && !o.node()[key].IsScalar()) fail(std::string("quic: invalid ") + key);
    }
    if (o.has("alpn")) {
        alpn = o.list("alpn");
        if (alpn.empty()) fail("quic: ALPN must not be empty");
        for (const auto& name : alpn)
            if (name.empty() || name.size() > 255) fail("quic: invalid ALPN");
    }
    pin = o.str("fingerprint");
    if (!pin.empty()) {
        std::erase_if(pin, [](char c) { return c == ':' || c == ' '; });
        if (pin.size() != 64 || pin.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
            fail("quic: invalid SHA-256 fingerprint");
    }
}

unsigned quic_uint_option(const Opts& o, const char* key) {
    if (!o.has(key)) return 0;
    const auto value = o.str(key);
    unsigned n = 0;
    const auto end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, n);
    if (result.ec != std::errc() || result.ptr != end) fail(std::string("quic: invalid ") + key);
    return n;
}

QuicPtr quic_connect(const Opts& o, const QuicOptions& options, Deadline dl) {
    const auto port = options.hopping ? options.hopping->pick() : static_cast<std::uint16_t>(o.integer("port"));
    auto udp = open_udp_to(o.str("server"), port, dl, o);
    auto session = std::make_shared<Session>(std::move(udp), options);
    session->connect(o, dl);
    return session;
}

}  // namespace ms::proxy
