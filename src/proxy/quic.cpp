#include "proxy/quic.hpp"

#include <arpa/inet.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#if OPENSSL_VERSION_MAJOR >= 4 && !defined(OPENSSL_NO_ECH)
#include <openssl/ech.h>
#define MIAOSPEED_QUIC_ECH 1
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <climits>
#include <deque>
#include <map>
#include <utility>

#include "net/tls_internal.hpp"
#include "proxy/brutal.h"
#include "proxy/crypto.hpp"
#include "proxy/quic_jls.hpp"

// From ngtcp2's crypto/shared.h (not installed as a public header; the
// symbols are in libngtcp2_crypto). The JLS handshake uses them to drive
// packet protection without an OpenSSL TLS object, and the OpenSSL client
// to send quic-go's transport parameter encoding. The ngtcp2
// version is pinned in cmake/Dependencies.cmake.
extern "C" {
ngtcp2_crypto_aead* ngtcp2_crypto_aead_init(ngtcp2_crypto_aead* aead, void* aead_native_handle);
int ngtcp2_crypto_derive_and_install_initial_key(ngtcp2_conn* conn, uint8_t* rx_secret, uint8_t* tx_secret,
                                                 uint8_t* initial_secret, uint8_t* rx_key, uint8_t* rx_iv,
                                                 uint8_t* rx_hp, uint8_t* tx_key, uint8_t* tx_iv, uint8_t* tx_hp,
                                                 uint32_t version, const ngtcp2_cid* client_dcid);
int ngtcp2_crypto_derive_packet_protection_key(uint8_t* key, uint8_t* iv, uint8_t* hp, uint32_t version,
                                               const ngtcp2_crypto_aead* aead, const ngtcp2_crypto_md* md,
                                               const uint8_t* secret, size_t secretlen);
int ngtcp2_crypto_hkdf_expand_label(uint8_t* dest, size_t destlen, const ngtcp2_crypto_md* md,
                                    const uint8_t* secret, size_t secretlen, const uint8_t* label, size_t labellen);
int ngtcp2_crypto_set_local_transport_params(void* tls, const uint8_t* buf, size_t len);
}

namespace ms::proxy {

struct QuicClientIdentity {
    using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
    std::vector<Cert> chain;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};

    QuicClientIdentity(const std::string& cert_pem, const std::string& key_pem) {
        if (cert_pem.empty() || key_pem.empty() || cert_pem.size() > INT_MAX || key_pem.size() > INT_MAX)
            fail("quic: certificate and private-key must both contain valid PEM");
        using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
        const Bio certs(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())), BIO_free);
        const Bio keys(BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())), BIO_free);
        if (!certs || !keys) fail("quic: cannot allocate TLS identity");

        ERR_clear_error();
        while (X509* cert = PEM_read_bio_X509(certs.get(), nullptr, nullptr, nullptr)) {
            Cert owned(cert, X509_free);
            chain.push_back(std::move(owned));
        }
        const auto cert_error = ERR_peek_last_error();
        ERR_clear_error();
        if (chain.empty() || ERR_GET_LIB(cert_error) != ERR_LIB_PEM ||
            ERR_GET_REASON(cert_error) != PEM_R_NO_START_LINE)
            fail("quic: invalid client certificate chain");
        // Never ask for a passphrase on stdin.
        key.reset(PEM_read_bio_PrivateKey(keys.get(), nullptr, +[](char*, int, int, void*) { return 0; }, nullptr));
        const bool valid = key && X509_check_private_key(chain.front().get(), key.get()) == 1;
        ERR_clear_error();
        if (!valid) fail("quic: invalid client private key or certificate mismatch");
    }

    void install(SSL* ssl) const {
        if (SSL_use_certificate(ssl, chain.front().get()) != 1 || SSL_use_PrivateKey(ssl, key.get()) != 1)
            fail("quic: cannot install the client certificate and private key");
        for (std::size_t i = 1; i < chain.size(); ++i)
            if (SSL_add1_chain_cert(ssl, chain[i].get()) != 1) fail("quic: cannot install the client certificate chain");
    }
};

namespace {

// Packet limits per AEAD (RFC 9001 section 6.6), as in crypto/shared.h.
constexpr std::uint64_t kMaxEncryptionAesGcm = 1ULL << 23, kMaxDecryptionFailureAesGcm = 1ULL << 52;
constexpr std::uint64_t kMaxEncryptionChaCha = 1ULL << 62, kMaxDecryptionFailureChaCha = 1ULL << 36;

using Byte = std::uint8_t;
using Id = std::int64_t;
using namespace std::chrono;
// quic-go's packet sizes: the RFC 9000 minimum for any path, and its
// MaxPacketBufferSize (also the advertised max_udp_payload_size), the
// ceiling of DPLPMTUD. Probes run from the largest down, as quic-go's
// search settles on the largest size the path carries.
constexpr std::size_t kPacket = 1200;
constexpr std::size_t kProbedPacketLimit = 1452;
constexpr std::uint16_t kPmtudProbes[] = {1452, 1440, 1420, 1400, 1380, 1350, 1320, 1300};
constexpr std::size_t kMaxBuffered = 4 * 1024 * 1024;
constexpr std::size_t kMaxPackets = 128;
constexpr int kReadBurst = 64;

struct VersionRestart { std::uint32_t version; };

std::uint32_t quic_wire_version(int version) {
    return version == 2 ? NGTCP2_PROTO_VER_V2 : NGTCP2_PROTO_VER_V1;
}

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
    bool announced = false;  // queued for accept_uni_stream
    bool credited = false;
    bool managed = false, discarded = false, closed = false;
    std::uint64_t received = 0, consumed = 0;
};

class Session final : public QuicSession, public std::enable_shared_from_this<Session> {
public:
    Session(UdpTarget target, QuicOptions options)
        : udp_(std::move(target)), options_(std::move(options)),
          codec_(options_.make_packet_codec ? options_.make_packet_codec() : nullptr) {}
    ~Session() override {
        close();
        if (ssl_) {
            SSL_set_app_data(ssl_, nullptr);
            SSL_free(ssl_);
        }
        if (conn_) ngtcp2_conn_del(conn_);
        if (tls_) ngtcp2_crypto_ossl_ctx_del(tls_);
    }

    void connect(const Opts& o, Deadline dl, std::uint32_t version, std::uint32_t original_version) {
        static const int crypto_init = ngtcp2_crypto_ossl_init();
        if (crypto_init != 0) fail("quic: failed to initialize OpenSSL");
        if (options_.jls) {
            if (options_.ech.enabled) fail("quic: ECH cannot be combined with JLS");
            if (options_.identity || !options_.verify_name.empty())
                fail("quic: certificate options cannot be combined with JLS");
            auto name = o.str("sni");
            if (name.empty()) name = o.str("servername");
            if (name.empty()) name = o.str("server");
            jls_ = std::make_unique<QuicJlsClient>(name, options_.alpn, options_.jls_username, options_.jls_password);
        } else {
            configure_tls(o);
        }
        udp_.conn->grow_buffers(8 << 20);  // quic-go's Desired{Receive,Send}BufferSize
        sockaddr_storage local{}, remote{};
        const auto llen = address(local, udp_.conn->local_endpoint());
        const auto rlen = address(remote, udp_.server);
        ngtcp2_path_storage_init(&path_, reinterpret_cast<sockaddr*>(&local), llen,
                                 reinterpret_cast<sockaddr*>(&remote), rlen, &brutal_);
        ngtcp2_settings settings;
        ngtcp2_settings_default(&settings);
        settings.initial_ts = timestamp();
        for (const auto allowed : options_.versions) versions_.push_back(quic_wire_version(allowed));
        if (!versions_.empty()) {
            settings.preferred_versions = settings.available_versions = versions_.data();
            settings.preferred_versionslen = settings.available_versionslen = versions_.size();
            // On a restart ngtcp2 checks the authenticated peer Version
            // Information against the original offer (RFC 9368).
            settings.original_version = original_version;
        }
        // Start like quic-go: every packet, the first Initial included, is
        // InitialPacketSize until the handshake ends; then PMTUD (if on)
        // probes up to kProbedPacketLimit (ms_quic_set_packet_sizes).
        base_packet_ = std::clamp<std::size_t>(options_.initial_packet_size, kPacket, kProbedPacketLimit);
        settings.no_pmtud = 1;
        settings.no_tx_udp_payload_size_shaping = 1;
        settings.max_tx_udp_payload_size = base_packet_;
        settings.pmtud_probes = kPmtudProbes;
        settings.pmtud_probeslen = std::size(kPmtudProbes);
        settings.max_stream_window = std::max(options_.max_rx_stream_window, options_.initial_rx_stream_window);
        settings.max_window = std::max(options_.max_rx_conn_window, options_.initial_rx_conn_window);
        if (options_.congestion == "bbr") settings.cc_algo = NGTCP2_CC_ALGO_BBR;
        else if (options_.congestion == "reno") settings.cc_algo = NGTCP2_CC_ALGO_RENO;
        else if (options_.congestion != "cubic") fail("quic: unsupported congestion controller");
        // quic-go's client transport parameters: one receive window for all
        // stream kinds, MaxAckDelay plus timer granularity, and its packet
        // buffer size as max_udp_payload_size.
        ngtcp2_transport_params p;
        ngtcp2_transport_params_default(&p);
        p.initial_max_streams_bidi = options_.incoming_bidi_streams;
        p.initial_max_streams_uni = options_.incoming_uni_streams;
        p.initial_max_stream_data_bidi_local = options_.initial_rx_stream_window;
        p.initial_max_stream_data_bidi_remote = options_.initial_rx_stream_window;
        p.initial_max_stream_data_uni = options_.initial_rx_stream_window;
        p.initial_max_data = options_.initial_rx_conn_window;
        p.max_datagram_frame_size = options_.max_datagram_frame;
        p.max_idle_timeout = options_.idle_timeout_ms * NGTCP2_MILLISECONDS;
        p.max_ack_delay = 26 * NGTCP2_MILLISECONDS;
        p.max_udp_payload_size = kProbedPacketLimit;
        p.active_connection_id_limit = 4;
        ngtcp2_cid dcid{}, scid{};
        if (options_.cid_length) {
            const auto cid = std::clamp<std::size_t>(options_.cid_length, 8, NGTCP2_MAX_CIDLEN);
            dcid.datalen = scid.datalen = cid;
        } else {
            // quic-go: GenerateConnectionIDForInitial (8 to 20 bytes), and a
            // zero-length connection ID for a client that owns its socket.
            Byte n = 0;
            if (RAND_bytes(&n, 1) != 1) fail("quic: random CID failed");
            dcid.datalen = 8 + n % (NGTCP2_MAX_CIDLEN - 8 + 1);
        }
        if (RAND_bytes(dcid.data, static_cast<int>(dcid.datalen)) != 1 ||
            (scid.datalen && RAND_bytes(scid.data, static_cast<int>(scid.datalen)) != 1))
            fail("quic: random CID failed");
        const auto cb = callbacks(options_.jls);
        check(ngtcp2_conn_client_new(&conn_, &dcid, &scid, &path_.path, version, &cb, &settings, &p, nullptr, this));
        ms_quic_plain_initial_crypto(conn_);
        if (tls_) ngtcp2_conn_set_tls_native_handle(conn_, tls_);
        if (options_.keep_alive_ms) ngtcp2_conn_set_keep_alive_timeout(conn_, options_.keep_alive_ms * NGTCP2_MILLISECONDS);
        while (!ngtcp2_conn_get_handshake_completed2(conn_)) pump(dl);
        ms_quic_set_packet_sizes(conn_, base_packet_, kProbedPacketLimit, options_.path_mtu_discovery);
        if (!versions_.empty() &&
            std::find(versions_.begin(), versions_.end(), ngtcp2_conn_get_negotiated_version2(conn_)) == versions_.end())
            fail("quic: negotiated version is not in the configured allowlist");
        if (jls_) {
            if (jls_->alpn().empty()) fail("quic: no ALPN negotiated");
        } else {
#ifdef MIAOSPEED_QUIC_ECH
            if (options_.ech.enabled) {
                char* inner = nullptr;
                char* outer = nullptr;
                const auto status = SSL_ech_get1_status(ssl_, &inner, &outer);
                OPENSSL_free(inner);
                OPENSSL_free(outer);
                // BAD_NAME also covers verification errors ignored by an
                // explicitly unverified/pinned connection. ECH itself
                // must still have succeeded; fingerprint checks follow.
                const bool verify = SSL_get_verify_mode(ssl_) & SSL_VERIFY_PEER;
                if (status != SSL_ECH_STATUS_SUCCESS && (verify || status != SSL_ECH_STATUS_BAD_NAME))
                    fail("quic: ECH was not accepted");
            }
#endif
            net::check_tls_pin(ssl_, options_.pin);
            if (options_.after_handshake) options_.after_handshake(ssl_);
            const unsigned char* alpn;
            unsigned int len;
            SSL_get0_alpn_selected(ssl_, &alpn, &len);
            if (!len) fail("quic: no ALPN negotiated");
        }
        flush(dl);
    }

    UdpTarget take_restart_socket() { return std::move(udp_); }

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
    StreamPtr try_open_bidi(Deadline dl) override {
        ready(dl);
        Id id;
        const auto result = ngtcp2_conn_open_bidi_stream(conn_, &id, nullptr);
        if (result == NGTCP2_ERR_STREAM_ID_BLOCKED) return {};
        check(result);
        try {
            rx_[id].managed = true;
            return std::make_unique<Stream>(shared_from_this(), id);
        } catch (...) {
            close();
            throw;
        }
    }
    StreamPtr try_open_uni(Deadline dl) override {
        ready(dl);
        Id id;
        const auto result = ngtcp2_conn_open_uni_stream(conn_, &id, nullptr);
        if (result == NGTCP2_ERR_STREAM_ID_BLOCKED) return {};
        check(result);
        try {
            return std::make_unique<Stream>(shared_from_this(), id);
        } catch (...) {
            close();
            throw;
        }
    }
    StreamPtr try_accept_managed_uni() override {
        auto stream = try_accept_uni_stream();
        if (stream) {
            auto& r = rx_.at(stream_id(*stream));
            r.managed = true;
            r.received = r.data.size();
        }
        return stream;
    }
    WriteProgress write_some_bidi(net::Stream& stream, std::string_view data, bool fin, Deadline dl) override;
    WriteProgress write_some_uni(net::Stream& stream, std::string_view data, bool fin, Deadline dl) override;
    void wait_io_only(Deadline dl) override { wait_io(dl); }
    bool alive() const override { return !closed_; }
    void release_stream(net::Stream& stream, std::optional<std::uint64_t> error) override {
        auto* s = dynamic_cast<Stream*>(&stream);
        if (!s || closed_) return;
        const auto id = s->id();
        if (auto it = rx_.find(id); it != rx_.end()) {
            auto& r = it->second;
            if (r.managed) {
                discard_read(it);
            } else {
                // Incremental server uni streams are released after EOF:
                // read() has already returned the data and stream credit.
                rx_.erase(it);
            }
        }
        if (error) check(ngtcp2_conn_shutdown_stream(conn_, 0, id, *error));
    }
    void release_stream_read(net::Stream& stream, std::uint64_t error) override {
        auto* s = dynamic_cast<Stream*>(&stream);
        if (!s || closed_) return;
        const auto id = s->id();
        if (auto it = rx_.find(id); it != rx_.end() && it->second.managed) discard_read(it);
        check(ngtcp2_conn_shutdown_stream_read(conn_, 0, id, error));
    }
    StreamPtr accept_uni_stream(Deadline dl) override {
        if (!options_.incremental_uni) fail("quic: incremental unidirectional streams are off");
        ready(dl);
        while (new_uni_.empty()) pump(dl);
        const Id id = new_uni_.front();
        new_uni_.pop_front();
        return std::make_unique<Stream>(shared_from_this(), id);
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
    WriteProgress try_send_datagram(std::string_view data, Deadline dl) override {
        ready(dl);
        if (data.empty() || data.size() > max_datagram_size()) fail("quic: invalid datagram size");
        int accepted = 0;
        const auto n = ngtcp2_conn_write_datagram(conn_, nullptr, nullptr, out_.data(), out_.size(),
                                                  &accepted, 0, 0, bytes(data), data.size(), timestamp());
        check(n);
        if (n) send(n, dl);
        return {accepted ? data.size() : 0, n == 0};
    }
    std::string recv_datagram(Deadline dl) override {
        ready(dl);
        while (datagrams_.empty()) pump(dl);
        auto packet = std::move(datagrams_.front());
        datagrams_.pop_front();
        return packet;
    }
    void wake() override { udp_.conn->interrupt(); }
    std::int64_t stream_id(net::Stream& stream) const override {
        auto* s = dynamic_cast<Stream*>(&stream);
        return s ? s->id() : -1;
    }
    void poll(Deadline dl) override {
        ready(dl);
        pump(dl);
    }
    bool try_recv_datagram(std::string& out) override {
        if (datagrams_.empty()) return false;
        out = std::move(datagrams_.front());
        datagrams_.pop_front();
        return true;
    }
    StreamPtr try_accept_uni_stream() override {
        if (!options_.incremental_uni || new_uni_.empty()) return nullptr;
        const Id id = new_uni_.front();
        new_uni_.pop_front();
        return std::make_unique<Stream>(shared_from_this(), id);
    }
    std::size_t buffered(net::Stream& stream) const override {
        auto* s = dynamic_cast<Stream*>(&stream);
        if (!s) return 0;
        if (closed_) return SIZE_MAX;
        const auto it = rx_.find(s->id());
        if (it == rx_.end()) return SIZE_MAX;
        const auto& r = it->second;
        if (!r.data.empty()) return r.data.size() - r.pos;
        return r.fin || r.reset ? SIZE_MAX : 0;
    }
    std::size_t max_datagram_size() const override {
        if (closed_) return 0;
        const auto* params = ngtcp2_conn_get_remote_transport_params2(conn_);
        if (!params || params->max_datagram_frame_size <= 3) return 0;
        // Short header (up to 25 bytes), tag, DATAGRAM type and length.
        const auto path_mtu = ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn_);
        return std::min<std::size_t>(path_mtu - 44, params->max_datagram_frame_size - 3);
    }
    void activate_hysteria2(std::uint64_t brutal_bytes_per_second) override {
        if (closed_) throw NetError(NetError::Kind::Closed, "quic: closed");
        if (brutal_bytes_per_second) ms_brutal_enable(conn_, brutal_bytes_per_second);
        if (options_.hopping && options_.hopping->ports.size() > 1)
            next_hop_ = net::Clock::now() + options_.hopping->interval();
    }
    std::string export_key(std::string_view label, std::string_view context, std::size_t size) override {
        if (!ssl_) fail("quic: TLS exporter unavailable");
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
        ssl_ = SSL_new(net::client_tls_context(false, net::TlsContextKind::Quic));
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
        if (options_.ech.enabled) {
            if (ip || options_.disable_sni) fail("quic: ECH requires a DNS server name and SNI");
#ifdef MIAOSPEED_QUIC_ECH
            const auto config = ech_config_list(options_.ech, name);
            if (SSL_set1_ech_config_list(ssl_, bytes(config), config.size()) != 1)
                fail("quic: cannot configure ECH");
#endif
        }
        if ((!o.boolean("skip-cert-verify") || !options_.verify_name.empty()) && options_.pin.empty()) {
            const auto& verify_name = options_.verify_name.empty() ? name : options_.verify_name;
            const bool verify_ip = inet_pton(AF_INET, verify_name.c_str(), addr) == 1 ||
                                   inet_pton(AF_INET6, verify_name.c_str(), addr) == 1;
            SSL_set_verify(ssl_, SSL_VERIFY_PEER, nullptr);
            net::use_root_store(ssl_, false);
            X509_VERIFY_PARAM* param = SSL_get0_param(ssl_);
            X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if ((verify_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, verify_name.c_str())
                           : SSL_set1_host(ssl_, verify_name.c_str())) != 1)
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
        if (options_.identity) options_.identity->install(ssl_);
        if (options_.before_handshake) options_.before_handshake(ssl_);
    }

    static ngtcp2_callbacks callbacks(bool jls);
    // The JLS handshake (QuicJlsClient) in place of ngtcp2_crypto_ossl.
    static int jls_client_initial(ngtcp2_conn* conn, void* user);
    static int go_client_initial(ngtcp2_conn* conn, void* user);
    static int jls_recv_crypto(ngtcp2_conn* conn, ngtcp2_encryption_level level, std::uint64_t,
                               const Byte* data, std::size_t len, void* user);
    int jls_progress();
    static int jls_update_key(ngtcp2_conn* conn, Byte* rx_secret, Byte* tx_secret, ngtcp2_crypto_aead_ctx* rx_aead_ctx,
                              Byte* rx_iv, ngtcp2_crypto_aead_ctx* tx_aead_ctx, Byte* tx_iv,
                              const Byte* current_rx_secret, const Byte* current_tx_secret, std::size_t secretlen,
                              void* user);
    void ready(Deadline dl) const {
        if (closed_) throw NetError(NetError::Kind::Closed, "quic: closed");
        if (net::Clock::now() >= dl) throw NetError(NetError::Kind::Timeout, "quic: deadline exceeded");
    }
    void check(ngtcp2_ssize rv) {
        if (rv >= 0) return;
        if (rv == NGTCP2_ERR_RECV_VERSION_NEGOTIATION && !versions_.empty()) {
            // This result comes only from ngtcp2's pre-handshake,
            // connection-ID-validated Version Negotiation packet path.
            // The socket stays open for the bounded restart, not the
            // original ngtcp2 state or JLS/TLS transcript.
            closed_ = true;
            if (restart_version_) throw VersionRestart{restart_version_};
            fail("quic: no mutually supported version");
        }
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
        if (!jls_error_.empty()) fail("quic: " + jls_error_);
        if (rv == NGTCP2_ERR_CRYPTO && ssl_) {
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
        if (codec_) {
            for (const auto& encoded : codec_->encode({reinterpret_cast<const char*>(out_.data()), len}))
                udp_.conn->send_to(encoded.data(), encoded.size(), udp_.server, dl);
        } else if (options_.encode_packet) {
            auto encoded = options_.encode_packet({reinterpret_cast<const char*>(out_.data()), len});
            udp_.conn->send_to(encoded.data(), encoded.size(), udp_.server, dl);
        } else {
            try {
                udp_.conn->send_to(out_.data(), len, udp_.server, dl);
            } catch (const NetError& e) {
                // A probe may be rejected locally before it hits the
                // wire (e.g. an interface with a smaller MTU). Let the
                // PMTUD loss machinery handle it, not a session abort.
                if (!options_.path_mtu_discovery || e.kind() != NetError::Kind::Other ||
                    len <= ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn_))
                    throw;
            }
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
        } else if (!udp_.conn->try_recv_from(in_.data(), in_.size(), n, from)) {
            // A timer is already due: still take what has arrived, so that a
            // timer that stays due cannot keep queued packets unread.
            n = 0;
        }
        if (n) {
            deliver(n, from);
            // Take the rest of a burst before writing, as quic-go's run loop
            // does: one ACK covers the batch instead of one per two packets.
            for (int i = 0; i < kReadBurst && !closed_; ++i) {
                if (!udp_.conn->try_recv_from(in_.data(), in_.size(), n, from)) break;
                deliver(n, from);
            }
        }
        if (timestamp() >= ngtcp2_conn_get_expiry2(conn_)) check(ngtcp2_conn_handle_expiry(conn_, timestamp()));
    }
    void deliver(std::size_t n, const net::Endpoint& from) {
        // Datagrams sent before the hop can still arrive on the old mapping.
        if (from.host != udp_.server.host ||
            (from.port != udp_.server.port && (!previous_port_ || from.port != previous_port_)))
            return;
        std::string_view pkt(in_.data(), n);
        std::string decoded;
        if (codec_) {
            decoded = codec_->decode(pkt, from);
            pkt = decoded;
        } else if (options_.decode_packet) {
            decoded = options_.decode_packet(pkt);
            pkt = decoded;
        }
        if (!pkt.empty())
            check(ngtcp2_conn_read_pkt(conn_, &path_.path, nullptr, bytes(pkt), pkt.size(), timestamp()));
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
            if (r.fin) {
                // A finished server stream frees one stream credit.
                if ((id & 3) == 3 && !r.credited) {
                    r.credited = true;
                    ngtcp2_conn_extend_max_streams_uni(conn_, 1);
                }
                return 0;
            }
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
        if (r.managed) r.consumed += got;
        return got;
    }
    void rebate(Rx& r) {
        if (r.received > r.consumed) {
            ngtcp2_conn_extend_max_offset(conn_, r.received - r.consumed);
            r.consumed = r.received;
        }
    }
    void discard_read(std::map<Id, Rx>::iterator it) {
        auto& r = it->second;
        rebate(r);
        r.discarded = true;
        std::string().swap(r.data);
        r.pos = 0;
        if (r.closed) {
            if ((it->first & 3) == 3 && !r.credited) ngtcp2_conn_extend_max_streams_uni(conn_, 1);
            rx_.erase(it);
        }
    }
    void write(Id id, std::string_view data, bool fin, Deadline dl);
    WriteProgress write_some(Id id, std::string_view data, bool fin, Deadline dl);

    UdpTarget udp_;
    QuicOptions options_;
    std::unique_ptr<QuicPacketCodec> codec_;
    ngtcp2_path_storage path_{};
    ngtcp2_crypto_conn_ref ref_{};
    ngtcp2_conn* conn_ = nullptr;
    ngtcp2_crypto_ossl_ctx* tls_ = nullptr;
    SSL* ssl_ = nullptr;
    bool closed_ = false;
    std::array<Byte, kProbedPacketLimit> out_;
    std::array<char, 65536> in_;
    std::map<Id, Rx> rx_;
    std::map<Id, Tx> tx_;
    std::size_t buffered_ = 0;
    ms_brutal_state brutal_{};
    std::size_t base_packet_ = kPacket;
    Deadline next_hop_ = Deadline::max();
    std::uint16_t previous_port_ = 0;
    std::deque<std::string> uni_, datagrams_;
    std::deque<Id> new_uni_;
    std::unique_ptr<QuicJlsClient> jls_;
    std::string jls_error_;
    std::vector<std::uint32_t> versions_;
    std::uint32_t restart_version_ = 0;
    bool jls_hs_installed_ = false, jls_tp_set_ = false, jls_done_ = false;
};

namespace {

void append_varint(std::string& b, std::uint64_t v) {
    if (v < 64) {
        b.push_back(static_cast<char>(v));
    } else if (v < 16384) {
        b.push_back(static_cast<char>(0x40 | (v >> 8)));
        b.push_back(static_cast<char>(v));
    } else if (v < (1ULL << 30)) {
        for (int i = 3; i >= 0; --i) b.push_back(static_cast<char>((i == 3 ? 0x80 : 0) | ((v >> (8 * i)) & 0xff)));
    } else {
        for (int i = 7; i >= 0; --i) b.push_back(static_cast<char>((i == 7 ? 0xc0 : 0) | ((v >> (8 * i)) & 0xff)));
    }
}

std::size_t varint_len(std::uint64_t v) { return v < 64 ? 1 : v < 16384 ? 2 : v < (1ULL << 30) ? 4 : 8; }

void append_varint_param(std::string& b, std::uint64_t id, std::uint64_t v) {
    append_varint(b, id);
    append_varint(b, varint_len(v));
    append_varint(b, v);
}

// quic-go's client TransportParameters.Marshal: a GREASE parameter first,
// then its fixed order, leaving out values equal to the RFC defaults where
// quic-go does. The values are ngtcp2's own local parameters.
std::string quic_go_transport_params(const ngtcp2_transport_params& p) {
    std::string b;
    Byte random[18];
    if (RAND_bytes(random, sizeof random) != 1) fail("quic: random GREASE parameter failed");
    append_varint(b, 27 + 31 * std::uint64_t(random[0]));
    const auto length = random[1] % 16;
    append_varint(b, length);
    b.append(reinterpret_cast<const char*>(random + 2), length);
    append_varint_param(b, 0x05, p.initial_max_stream_data_bidi_local);
    append_varint_param(b, 0x06, p.initial_max_stream_data_bidi_remote);
    append_varint_param(b, 0x07, p.initial_max_stream_data_uni);
    append_varint_param(b, 0x04, p.initial_max_data);
    append_varint_param(b, 0x08, p.initial_max_streams_bidi);
    append_varint_param(b, 0x09, p.initial_max_streams_uni);
    append_varint_param(b, 0x01, p.max_idle_timeout / NGTCP2_MILLISECONDS);
    if (p.max_udp_payload_size) append_varint_param(b, 0x03, p.max_udp_payload_size);
    if (p.max_ack_delay != NGTCP2_DEFAULT_MAX_ACK_DELAY) append_varint_param(b, 0x0b, p.max_ack_delay / NGTCP2_MILLISECONDS);
    if (p.ack_delay_exponent != NGTCP2_DEFAULT_ACK_DELAY_EXPONENT) append_varint_param(b, 0x0a, p.ack_delay_exponent);
    if (p.disable_active_migration) {
        append_varint(b, 0x0c);
        append_varint(b, 0);
    }
    if (p.active_connection_id_limit != NGTCP2_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT)
        append_varint_param(b, 0x0e, p.active_connection_id_limit);
    append_varint(b, 0x0f);
    append_varint(b, p.initial_scid.datalen);
    b.append(reinterpret_cast<const char*>(p.initial_scid.data), p.initial_scid.datalen);
    if (p.max_datagram_frame_size) append_varint_param(b, 0x20, p.max_datagram_frame_size);
    return b;
}

}  // namespace

int Session::jls_client_initial(ngtcp2_conn* conn, void* user) {
    auto& s = *static_cast<Session*>(user);
    try {
        if (ngtcp2_crypto_derive_and_install_initial_key(conn, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                                         nullptr, nullptr, nullptr,
                                                         ngtcp2_conn_get_client_chosen_version2(conn),
                                                         ngtcp2_conn_get_dcid2(conn)) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        const auto tp = quic_go_transport_params(*ngtcp2_conn_get_local_transport_params2(conn));
        const std::string hello = s.jls_->client_hello(tp);
        return ngtcp2_conn_submit_crypto_data(conn, NGTCP2_ENCRYPTION_LEVEL_INITIAL, bytes(hello), hello.size());
    } catch (const std::exception& e) {
        s.jls_error_ = e.what();
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
}

int Session::jls_recv_crypto(ngtcp2_conn*, ngtcp2_encryption_level level, std::uint64_t, const Byte* data,
                             std::size_t len, void* user) {
    auto& s = *static_cast<Session*>(user);
    try {
        const int l = level == NGTCP2_ENCRYPTION_LEVEL_INITIAL     ? 0
                      : level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE ? 1
                      : level == NGTCP2_ENCRYPTION_LEVEL_1RTT      ? 2
                                                                   : -1;
        s.jls_->feed(l, std::string_view(reinterpret_cast<const char*>(data), len));
        return s.jls_progress();
    } catch (const std::exception& e) {
        s.jls_error_ = e.what();
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
}

// quic-go (and so jls-quic-go in mihomo) derives the next 1-RTT secret with
// "quic ku" under QUIC v2 as well, where RFC 9369 says "quicv2 ku". quic-go
// updates keys after its first 100 packets, so ngtcp2's own callback would
// stall a v2 connection there. Keys and IVs keep the v2 labels.
int Session::jls_update_key(ngtcp2_conn* conn, Byte* rx_secret, Byte* tx_secret, ngtcp2_crypto_aead_ctx* rx_aead_ctx,
                            Byte* rx_iv, ngtcp2_crypto_aead_ctx* tx_aead_ctx, Byte* tx_iv,
                            const Byte* current_rx_secret, const Byte* current_tx_secret, std::size_t secretlen,
                            void*) {
    static constexpr Byte label[] = {'q', 'u', 'i', 'c', ' ', 'k', 'u'};
    const auto* ctx = ngtcp2_conn_get_crypto_ctx(conn);
    const auto version = ngtcp2_conn_get_negotiated_version2(conn);
    const auto ivlen = ngtcp2_crypto_packet_protection_ivlen(&ctx->aead);
    Byte rx_key[64], tx_key[64];
    int rv = -1;
    if (ngtcp2_crypto_hkdf_expand_label(rx_secret, secretlen, &ctx->md, current_rx_secret, secretlen, label,
                                        sizeof label) == 0 &&
        ngtcp2_crypto_hkdf_expand_label(tx_secret, secretlen, &ctx->md, current_tx_secret, secretlen, label,
                                        sizeof label) == 0 &&
        ngtcp2_crypto_derive_packet_protection_key(rx_key, rx_iv, nullptr, version, &ctx->aead, &ctx->md, rx_secret,
                                                   secretlen) == 0 &&
        ngtcp2_crypto_derive_packet_protection_key(tx_key, tx_iv, nullptr, version, &ctx->aead, &ctx->md, tx_secret,
                                                   secretlen) == 0 &&
        ngtcp2_crypto_aead_ctx_decrypt_init(rx_aead_ctx, &ctx->aead, rx_key, ivlen) == 0) {
        if (ngtcp2_crypto_aead_ctx_encrypt_init(tx_aead_ctx, &ctx->aead, tx_key, ivlen) == 0) rv = 0;
        else ngtcp2_crypto_aead_ctx_free(rx_aead_ctx);
    }
    OPENSSL_cleanse(rx_key, sizeof rx_key);
    OPENSSL_cleanse(tx_key, sizeof tx_key);
    return rv == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

// Installs the secrets that the handshake has produced so far.
int Session::jls_progress() {
    auto& j = *jls_;
    if (j.handshake_ready() && !jls_hs_installed_) {
        ngtcp2_crypto_ctx ctx{};
        const auto suite = j.cipher_suite();
        if (suite == 0x1303) {
            ngtcp2_crypto_aead_init(&ctx.aead, const_cast<EVP_CIPHER*>(EVP_chacha20_poly1305()));
            ctx.hp.native_handle = const_cast<EVP_CIPHER*>(EVP_chacha20());
            ctx.max_encryption = kMaxEncryptionChaCha;
            ctx.max_decryption_failure = kMaxDecryptionFailureChaCha;
        } else {
            const bool big = suite == 0x1302;
            ngtcp2_crypto_aead_init(&ctx.aead, const_cast<EVP_CIPHER*>(big ? EVP_aes_256_gcm() : EVP_aes_128_gcm()));
            ctx.hp.native_handle = const_cast<EVP_CIPHER*>(big ? EVP_aes_256_ecb() : EVP_aes_128_ecb());
            ctx.max_encryption = kMaxEncryptionAesGcm;
            ctx.max_decryption_failure = kMaxDecryptionFailureAesGcm;
        }
        ctx.md.native_handle = const_cast<EVP_MD*>(suite == 0x1302 ? EVP_sha384() : EVP_sha256());
        ngtcp2_conn_set_crypto_ctx(conn_, &ctx);
        const auto& rx = j.server_handshake_secret();
        const auto& tx = j.client_handshake_secret();
        if (ngtcp2_crypto_derive_and_install_rx_key(conn_, nullptr, nullptr, nullptr, NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE,
                                                    bytes(rx), rx.size()) != 0 ||
            ngtcp2_crypto_derive_and_install_tx_key(conn_, nullptr, nullptr, nullptr, NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE,
                                                    bytes(tx), tx.size()) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        jls_hs_installed_ = true;
    }
    if (!j.server_transport_params().empty() && !jls_tp_set_) {
        const auto& tp = j.server_transport_params();
        const auto rv = ngtcp2_conn_decode_and_set_remote_transport_params(conn_, bytes(tp), tp.size());
        if (rv != 0) {
            jls_error_ = rv == NGTCP2_ERR_VERSION_NEGOTIATION_FAILURE
                ? "peer QUIC version information did not validate"
                : "invalid QUIC transport parameters from the server";
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        jls_tp_set_ = true;
    }
    if (j.complete() && !jls_done_) {
        const auto& rx = j.server_app_secret();
        const auto& tx = j.client_app_secret();
        if (ngtcp2_crypto_derive_and_install_rx_key(conn_, nullptr, nullptr, nullptr, NGTCP2_ENCRYPTION_LEVEL_1RTT,
                                                    bytes(rx), rx.size()) != 0 ||
            ngtcp2_crypto_derive_and_install_tx_key(conn_, nullptr, nullptr, nullptr, NGTCP2_ENCRYPTION_LEVEL_1RTT,
                                                    bytes(tx), tx.size()) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        const auto& fin = j.client_finished();
        if (ngtcp2_conn_submit_crypto_data(conn_, NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE, bytes(fin), fin.size()) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        ngtcp2_conn_tls_handshake_completed(conn_);
        jls_done_ = true;
    }
    return 0;
}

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

QuicSession::WriteProgress Session::write_some_bidi(net::Stream& stream, std::string_view data, bool fin, Deadline dl) {
    auto* s = dynamic_cast<Stream*>(&stream);
    if (!s || (s->id() & 3) != 0) fail("quic: not a local bidirectional stream");
    return write_some(s->id(), data, fin, dl);
}

QuicSession::WriteProgress Session::write_some_uni(net::Stream& stream, std::string_view data, bool fin, Deadline dl) {
    auto* s = dynamic_cast<Stream*>(&stream);
    if (!s || (s->id() & 3) != 2) fail("quic: not a local unidirectional stream");
    return write_some(s->id(), data, fin, dl);
}

QuicSession::WriteProgress Session::write_some(Id id, std::string_view data, bool fin, Deadline dl) {
    ready(dl);
    // One packet's worth: ngtcp2 keeps the whole chunk until it is acked.
    const auto len = std::min<std::size_t>(data.size(), ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn_));
    if (buffered_ + len > kMaxBuffered) return {0, false};
    // ngtcp2 retains accepted bytes until acknowledged. Allocate the
    // ownership record before asking it to borrow the buffer.
    auto chunk = std::make_shared<const std::string>(data.substr(0, len));
    const auto [owned, fresh] = tx_.try_emplace(id);
    auto& tx = owned->second;
    tx.pending.push_back({tx.offset, chunk});
    const auto flags = fin && len == data.size() ? NGTCP2_WRITE_STREAM_FLAG_FIN : NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_ssize consumed = -1;
    const auto n = ngtcp2_conn_write_stream(conn_, nullptr, nullptr, out_.data(), out_.size(), &consumed,
                                           flags, id, bytes(*chunk), len, timestamp());
    if (consumed > 0) {
        tx.offset += static_cast<std::uint64_t>(consumed);
        tx.pending.back().end = tx.offset;
        buffered_ += len;
    } else {
        tx.pending.pop_back();
        if (fresh) tx_.erase(owned);
    }
    if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) return {0, false};
    if (n == NGTCP2_ERR_STREAM_SHUT_WR || n == NGTCP2_ERR_STREAM_NOT_FOUND)
        throw NetError(NetError::Kind::Closed, "quic: stream write side shut down");
    check(n);
    if (n) send(n, dl);
    return {consumed > 0 ? static_cast<std::size_t>(consumed) : 0u, n == 0,
            n > 0 && fin && len == data.size() && consumed == static_cast<ngtcp2_ssize>(len)};
}

int Session::go_client_initial(ngtcp2_conn* conn, void* user) {
    (void)user;
    // quic-go sends no version_information, also with a version allowlist:
    // it only follows Version Negotiation packets.
    try {
        const auto* dcid = ngtcp2_conn_get_dcid2(conn);
        if (ngtcp2_crypto_derive_and_install_initial_key(conn, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                                         nullptr, nullptr, nullptr,
                                                         ngtcp2_conn_get_client_chosen_version2(conn), dcid) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        const auto params = quic_go_transport_params(*ngtcp2_conn_get_local_transport_params2(conn));
        if (ngtcp2_crypto_set_local_transport_params(ngtcp2_conn_get_tls_native_handle2(conn), bytes(params),
                                                     params.size()) != 0 ||
            ngtcp2_crypto_read_write_crypto_data(conn, NGTCP2_ENCRYPTION_LEVEL_INITIAL, nullptr, 0) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        return 0;
    } catch (...) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
}

ngtcp2_callbacks Session::callbacks(bool jls) {
    ngtcp2_callbacks c{};
    c.client_initial = jls ? &Session::jls_client_initial : &Session::go_client_initial;
    c.recv_crypto_data = jls ? &Session::jls_recv_crypto : ngtcp2_crypto_recv_crypto_data_cb;
    c.encrypt = ngtcp2_crypto_encrypt_cb;
    c.decrypt = ngtcp2_crypto_decrypt_cb;
    c.hp_mask = ngtcp2_crypto_hp_mask_cb;
    c.recv_retry = ngtcp2_crypto_recv_retry_cb;
    c.update_key = jls ? &Session::jls_update_key : ngtcp2_crypto_update_key_cb;
    c.recv_version_negotiation = [](ngtcp2_conn*, const ngtcp2_pkt_hd*, const std::uint32_t* offered,
                                      std::size_t count, void* user) {
        auto& s = *static_cast<Session*>(user);
        if (!s.versions_.empty())
            s.restart_version_ = ngtcp2_select_version(s.versions_.data(), s.versions_.size(), offered, count);
        return 0;
    };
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
    c.recv_stream_data = [](ngtcp2_conn*, std::uint32_t flags, Id id, std::uint64_t off, const Byte* data,
                            std::size_t len, void* user, void*) -> int {
        auto& s = *static_cast<Session*>(user);
        try {
            const bool uni = (id & 3) == 3;
            auto& r = s.rx_[id];
            if (r.managed) {
                r.received = std::max(r.received, off + len);
                if (r.discarded) {
                    s.rebate(r);
                    return 0;
                }
            }
            // Compact only once the consumed prefix outweighs the rest, so a
            // large backlog is not moved again for every packet.
            if (r.pos && r.pos >= r.data.size() - r.pos) {
                r.data.erase(0, r.pos);
                r.pos = 0;
            }
            const bool incremental = uni && s.options_.incremental_uni;
            if (incremental && !r.announced) {
                r.announced = true;
                s.new_uni_.push_back(id);
            }
            const auto limit = std::max({std::uint64_t(kMaxBuffered), s.options_.initial_rx_stream_window,
                                         s.options_.max_rx_stream_window});
            if (r.data.size() - r.pos + len > limit)
                return NGTCP2_ERR_CALLBACK_FAILURE;
            if (len) r.data.append(reinterpret_cast<const char*>(data), len);
            if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
                r.fin = true;
                if (uni && !incremental) {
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
        // ngtcp2 restores credit for bytes not passed to the application's
        // recv callback when the stream closes. Only delivered bytes need
        // the application's rebate on discarding its receive buffer.
        if (auto it = s.rx_.find(id); it != s.rx_.end()) it->second.reset = true;
        return 0;
    };
    c.stream_close = [](ngtcp2_conn*, std::uint32_t flags, Id id, std::uint64_t, void* user, void*) {
        auto& s = *static_cast<Session*>(user);
        if (auto it = s.tx_.find(id); it != s.tx_.end()) {
            for (const auto& chunk : it->second.pending) s.buffered_ -= chunk.data->size();
            s.tx_.erase(it);
        }
        if ((id & 3) == 3 && !s.options_.incremental_uni) s.rx_.erase(id);
        else if (auto it = s.rx_.find(id); it != s.rx_.end()) {
            if (it->second.discarded) {
                if ((id & 3) == 3 && !it->second.credited) ngtcp2_conn_extend_max_streams_uni(s.conn_, 1);
                s.rx_.erase(it);
                return 0;
            }
            it->second.closed = true;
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

bool quic_ech_available() {
#ifdef MIAOSPEED_QUIC_ECH
    return true;
#else
    return false;
#endif
}

QuicOptions::QuicOptions(const Opts& o) : ech(parse_ech_config(o)) {
    if (ech.enabled && !quic_ech_available()) fail("quic: ECH requires OpenSSL 4 with ECH enabled");
    if (o.has("reality-opts")) fail("quic: REALITY is unsupported");
    for (const auto* key : {"sni", "servername", "fingerprint", "skip-cert-verify", "name-cert-verify",
                            "certificate", "private-key"}) {
        if (o.has(key) && !o.node()[key].IsScalar()) fail(std::string("quic: invalid ") + key);
    }
    verify_name = o.str("name-cert-verify");
    if (verify_name.find('\0') != std::string::npos) fail("quic: invalid name-cert-verify");
    const auto cert = o.str("certificate");
    const auto key = o.str("private-key");
    if (!cert.empty() || !key.empty())
        identity = std::make_shared<QuicClientIdentity>(load_pem_option(cert), load_pem_option(key));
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
    return quic_connect(open_udp_to(o.str("server"), port, dl, o), o, options, dl);
}

QuicPtr quic_connect(UdpTarget udp, const Opts& o, const QuicOptions& options, Deadline dl) {
    const auto initial = quic_wire_version(options.versions.empty() ? options.version : options.versions.front());
    auto session = std::make_shared<Session>(std::move(udp), options);
    try {
        session->connect(o, dl, initial, initial);
        return session;
    } catch (const VersionRestart& retry) {
        auto retry_udp = session->take_restart_socket();
        session.reset();
        auto restarted = std::make_shared<Session>(std::move(retry_udp), options);
        // ngtcp2 discards further VN packets on this attempt. TLS and
        // timeout errors are deliberately not caught or retried.
        try {
            restarted->connect(o, dl, retry.version, initial);
        } catch (const VersionRestart&) {
            fail("quic: repeated version negotiation");
        }
        return restarted;
    }
}

}  // namespace ms::proxy
