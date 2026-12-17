#include "proxy/vision.hpp"

#include <utility>

#include "proxy/crypto.hpp"

namespace ms::proxy {
namespace {

// Parse the first handshake message, not arbitrary occurrences of the
// supported_versions bytes in a session ID, random or subsequent record.
bool supports_direct(std::string_view record) {
    if (record.size() < 49 || record[6] != 0) return false;
    const std::size_t end = 9 + be16(record.data() + 7);
    if (end > record.size() || record.substr(9, 2) != "\x03\x03") return false;
    const auto sid = static_cast<unsigned char>(record[43]);
    const std::size_t pos = 44 + sid;
    if (sid > 32 || pos + 5 > end || record[pos + 2] != 0) return false;
    const auto suite = be16(record.data() + pos);
    if (suite < 0x1301 || suite > 0x1304) return false;
    auto extensions = record.substr(pos + 5, end - pos - 5);
    if (be16(record.data() + pos + 3) != extensions.size()) return false;
    bool tls13 = false;
    while (!extensions.empty()) {
        if (extensions.size() < 4) return false;
        const auto type = be16(extensions.data()), size = be16(extensions.data() + 2);
        extensions.remove_prefix(4);
        if (size > extensions.size()) return false;
        if (type == 43) {
            if (tls13 || extensions.substr(0, size) != "\x03\x04") return false;
            tls13 = true;
        }
        extensions.remove_prefix(size);
    }
    return tls13;
}

}  // namespace

VisionStream::VisionStream(StreamPtr vless, net::TlsConn& tls, std::string uuid)
    : EarlyStream(std::move(vless)), tls_(tls), uuid_(std::move(uuid)) {
    if (uuid_.size() != 16) fail("vision: invalid UUID length");
}

void VisionStream::inspect_server(std::string_view data) {
    if (data.empty()) return;
    if (probes_) --probes_;
    // A fragmented hello can span more frames than the non-TLS budget.
    if (!client_tls_ || inspected_) return;
    constexpr std::size_t max_record = 5 + 16384;
    server_hello_.append(data.substr(0, max_record - server_hello_.size()));
    if (server_hello_.size() < 6) return;
    const std::size_t size = 5 + be16(server_hello_.data() + 3);
    if (server_hello_.starts_with("\x16\x03\x03") && server_hello_[5] == 2 && size <= max_record) {
        server_tls_ = true;
        if (server_hello_.size() < size) return;
        tls13_ = supports_direct(std::string_view(server_hello_).substr(0, size));
    }
    inspected_ = true;
    probes_ = 0;
    server_hello_.clear();
}

void VisionStream::write_all(const void* buf, std::size_t n, Deadline dl) {
    if (!n) return;
    std::string_view data(static_cast<const char*>(buf), n);
    while (!data.empty() && write_mode_ == Command::Continue) {
        // Leave space for the UUID and header in an 8 KiB peer buffer.
        const auto part = data.size() >= 8192 - 21 ? data.substr(0, 4096) : data;
        if (probes_) --probes_;
        if (client_prefix_.size() < 6) {
            client_prefix_.append(part.substr(0, 6 - client_prefix_.size()));
            client_tls_ = client_prefix_.size() == 6 && client_prefix_.starts_with("\x16\x03") &&
                          client_prefix_[5] == 1;
        }
        Command next = Command::Continue;
        if (client_tls_ && part.size() > 6 && part.starts_with("\x17\x03\x03"))
            next = tls13_ ? Command::Direct : Command::End;
        else if (!server_tls_ && probes_ <= 1)
            next = Command::End;

        std::size_t padding = 0;
        if (part.size() < 900)
            padding = client_tls_ ? 900 - part.size() + crypto::random_u64() % 500 : crypto::random_u64() % 256;
        std::string frame;
        if (first_write_) frame = uuid_;
        frame += static_cast<char>(next);
        put_be16(frame, static_cast<std::uint16_t>(part.size()));
        put_be16(frame, static_cast<std::uint16_t>(padding));
        frame.append(part);
        frame.append(padding, '\0');
        inner_->write_all(frame, dl);
        first_write_ = false;
        write_mode_ = next;
        data.remove_prefix(part.size());
    }
    if (!data.empty()) (direct_write() ? tls_.inner() : *inner_).write_all(data.data(), data.size(), dl);
}

bool VisionStream::read_frame(Deadline dl) {
    char header[21];
    const std::size_t size = first_read_ ? 21 : 5;
    // Timeouts between complete frames are retryable. A partial frame
    // cannot safely be interpreted as the start of a new header.
    const auto got = inner_->read_some(header, size, dl);
    if (!got) return false;
    failed_ = true;
    inner_->read_exact(header + got, size - got, dl);
    if (first_read_ && uuid_.compare(0, 16, header, 16) != 0) fail("vision: unexpected UUID");
    const char* h = header + size - 5;
    const auto cmd = static_cast<Command>(static_cast<unsigned char>(h[0]));
    if (cmd > Command::Direct) fail("vision: invalid command");
    const std::size_t len = be16(h + 1), padding = be16(h + 3);
    pending_.resize(len + padding);
    inner_->read_exact(pending_.data(), pending_.size(), dl);
    pending_.resize(len);
    offset_ = 0;
    inspect_server(pending_);
    if (cmd == Command::Direct) {
        if (!tls13_) fail("vision: unexpected Direct before TLS 1.3 ServerHello");
        pending_ += tls_.take_unconsumed();
    }
    read_mode_ = cmd;
    first_read_ = failed_ = false;
    return true;
}

std::size_t VisionStream::read_some(void* buf, std::size_t n, Deadline dl) {
    if (!n) return 0;
    if (failed_) fail("vision: invalid receive state");
    while (offset_ == pending_.size()) {
        if (read_mode_ != Command::Continue)
            return (direct_read() ? tls_.inner() : *inner_).read_some(buf, n, dl);
        if (!read_frame(dl)) return 0;
    }
    const auto got = pending_.copy(static_cast<char*>(buf), n, offset_);
    offset_ += got;
    return got;
}

}  // namespace ms::proxy
