// PING macro (service/macros/ping).
#include "core/task_stop.hpp"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <map>

#include "core/log.hpp"
#include "macros/macro.hpp"
#include "net/http.hpp"
#include "net/tls.hpp"
#include "net/url.hpp"

#ifndef MIAOSPEED_VERSION_STRING
#define MIAOSPEED_VERSION_STRING "4.6.X"
#endif

namespace ms::macros {
namespace ping {

using Clock = net::Clock;

std::uint16_t duration_to_millis_u16(std::chrono::nanoseconds d) {
    if (d.count() <= 0) return 0;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(d).count();
    if (ms == 0) ms = 1;
    if (ms > 65535) return 65535;
    return static_cast<std::uint16_t>(ms);
}

namespace {

std::uint16_t elapsed(Clock::time_point a, Clock::time_point b) {
    if (a == Clock::time_point{} || b == Clock::time_point{}) return 0;
    return duration_to_millis_u16(b - a);
}

class PingError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

// A small bufio.Reader over a Stream.
class BufReader {
public:
    BufReader(net::Stream& s, net::Deadline dl) : s_(s), dl_(dl) {}
    std::size_t buffered() const { return buf_.size() - pos_; }
    // Peek(1)
    void peek1() {
        if (buffered() == 0 && !fill()) throw PingError("EOF");
    }
    bool fill() {
        if (pos_ == buf_.size()) {
            buf_.clear();
            pos_ = 0;
        }
        char tmp[4096];
        std::size_t n = s_.read_some(tmp, sizeof tmp, dl_);
        if (n == 0) return false;
        buf_.append(tmp, n);
        return true;
    }
    // ReadLine (bufio): returns false on error.
    bool read_line(std::string& line, std::size_t& budget, net::Deadline local) {
        for (;;) {
            auto nl = buf_.find('\n', pos_);
            if (nl != std::string::npos) {
                std::size_t take = nl + 1 - pos_;
                if (take > budget) return false;
                budget -= take;
                line.assign(buf_, pos_, nl - pos_);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                pos_ = nl + 1;
                return true;
            }
            if (buffered() > budget) return false;
            if (Clock::now() > local) return false;
            try {
                if (!fill()) return false;
            } catch (const std::exception&) {
                return false;
            }
        }
    }
    void drain_lines() {
        // for reader.Buffered() > 0 { reader.ReadLine() }
        while (buffered() > 0) {
            std::string line;
            std::size_t budget = SIZE_MAX;
            if (!read_line(line, budget, dl_)) {
                pos_ = buf_.size();
                return;
            }
        }
    }

private:
    net::Stream& s_;
    net::Deadline dl_;
    std::string buf_;
    std::size_t pos_ = 0;
};

// saferParseHTTPStatus: http.ReadResponse over a 1MB/5s limited reader.
// Only the head is consumed. Returns 0 on failure.
int parse_status(BufReader& r) {
    std::size_t budget = 1024 * 1024;
    auto local = Clock::now() + std::chrono::seconds(5);
    std::string line;
    if (!r.read_line(line, budget, local)) return 0;
    // "HTTP/1.1 200 OK"
    auto sp = line.find(' ');
    if (sp == std::string::npos || line.rfind("HTTP/", 0) != 0) return 0;
    std::string rest = line.substr(sp + 1);
    std::string codeStr = rest.substr(0, rest.find(' '));
    int code = 0;
    if (codeStr.size() != 3 || std::from_chars(codeStr.data(), codeStr.data() + 3, code).ec != std::errc() || code < 100)
        return 0;
    for (;;) {
        if (!r.read_line(line, budget, local)) return 0;
        if (line.empty()) break;
        if (line.find(':') == std::string::npos) return 0;  // malformed MIME header line
    }
    return code;
}

}  // namespace

std::string netcat_path(const std::string& raw) {
    auto u = net::Url::parse(raw);
    if (!u) return "";
    std::string path = u->path;
    if (!u->query.empty()) {
        // url.Values.Encode(): keys sorted, values in order.
        std::map<std::string, std::vector<std::string>> q;
        std::size_t start = 0;
        while (start <= u->query.size()) {
            auto amp = u->query.find('&', start);
            std::string part = u->query.substr(start, amp == std::string::npos ? std::string::npos : amp - start);
            if (!part.empty() && part.find(';') == std::string::npos) {
                auto eq = part.find('=');
                std::string k = net::url_unescape(part.substr(0, eq));
                std::string v = eq == std::string::npos ? "" : net::url_unescape(part.substr(eq + 1));
                q[k].push_back(v);
            }
            if (amp == std::string::npos) break;
            start = amp + 1;
        }
        std::string enc;
        for (const auto& [k, vs] : q)
            for (const auto& v : vs) {
                if (!enc.empty()) enc += '&';
                enc += net::url_query_escape(k) + "=" + net::url_query_escape(v);
            }
        path += "?" + enc;
    }
    return path;
}

namespace {

Sample ping_via_trace(const vendors::VendorPtr& p, const std::string& url, net::Deadline dl) {
    auto u = net::Url::parse(url);
    if (!u || u->host.empty()) throw PingError("invalid url");
    auto connStart = Clock::now();
    auto raw = p->dial_tcp(url, net::Network::Tcp, dl);
    net::TlsOptions o;
    o.sni = u->host;
    o.tls13_only = true;
    o.embedded_roots_only = true;
    o.profile = net::TlsProfile::Probe;
    auto tlsStart = Clock::now();
    auto s = net::tls_client(std::move(raw), o, std::min(dl, Clock::now() + std::chrono::seconds(3)));
    auto tlsEnd = Clock::now();
    net::HttpConnection conn(std::move(s));
    conn.write_request("GET", *u, {{"Accept-Encoding", "gzip"}}, "", dl);
    net::HttpResponse resp;
    if (!conn.read_head(resp, dl)) throw PingError("EOF");
    auto firstByte = Clock::now();
    log::debug("Ping trace | {} conn={} tls={} rtt={}", url, elapsed(connStart, tlsStart), elapsed(tlsStart, tlsEnd),
               elapsed(tlsEnd, firstByte));
    conn.stream().close();
    return {elapsed(tlsEnd, firstByte), elapsed(connStart, firstByte), resp.status_code};
}

Sample ping_via_netcat(const vendors::VendorPtr& p, const std::string& url, net::Deadline dl) {
    auto u = net::Url::parse(url);
    std::string payload = "GET " + netcat_path(url) + " HTTP/1.1\nAccept: */*\nAccept-Encoding: gzip, deflate\nHost: " +
                          (u ? u->host : std::string()) + "\nUser-Agent: HTTPie/3.0.2 MiaoSpeed/" +
                          MIAOSPEED_VERSION_STRING + "\n\n";
    auto connStart = Clock::now();
    net::StreamPtr conn;
    try {
        conn = p->dial_tcp(url, net::Network::Tcp, dl);
    } catch (const std::exception& e) {
        throw PingError(std::string("dial failed: ") + e.what());
    }
    auto io = Clock::now() + std::chrono::seconds(6);
    BufReader reader(*conn, io);
    auto tcpStart = Clock::now();
    try {
        conn->write_all(payload, io);
    } catch (const std::exception& e) {
        throw PingError(std::string("write failed 1: ") + e.what());
    }
    try {
        reader.peek1();
    } catch (const std::exception& e) {
        throw PingError(std::string("read failed 1: ") + e.what());
    }
    Sample first{duration_to_millis_u16(Clock::now() - tcpStart), duration_to_millis_u16(Clock::now() - connStart), 0};
    first.status = parse_status(reader);
    if (first.status == 0) return first;
    reader.drain_lines();
    tcpStart = Clock::now();
    try {
        conn->write_all(payload, io);
        reader.peek1();
    } catch (const std::exception&) {
        return first;
    }
    std::uint16_t second = duration_to_millis_u16(Clock::now() - tcpStart);
    int secondStatus = parse_status(reader);
    if (secondStatus == 0) return first;
    return {second, first.request, secondStatus};
}

}  // namespace

Sample perform(const vendors::VendorPtr& p, const std::string& url, std::int64_t timeout_ms) {
    auto dl = net::after_ms(std::max<std::int64_t>(timeout_ms, 0));
    if (url.rfind("https:", 0) == 0) return ping_via_trace(p, url, dl);
    return ping_via_netcat(p, url, dl);
}

std::uint16_t calc_avg(const std::vector<std::uint16_t>& values) {
    std::vector<std::uint16_t> nz;
    for (auto v : values)
        if (v != 0) nz.push_back(v);
    if (nz.empty()) return 0;
    if (nz.size() == 1) return nz[0];
    if (nz.size() == 2) return static_cast<std::uint16_t>(static_cast<std::uint16_t>(nz[0] + nz[1]) / 2);
    std::sort(nz.begin(), nz.end());
    std::vector<std::uint16_t> trimmed(nz.begin() + 1, nz.end() - 1);
    if (trimmed.size() == 1) return trimmed[0];
    std::uint16_t sum = 0;  // uint16 arithmetic, wraps like Go
    for (auto v : trimmed) sum = static_cast<std::uint16_t>(sum + v);
    return static_cast<std::uint16_t>(static_cast<double>(sum) / static_cast<double>(trimmed.size()));
}

double calc_stddev(const std::vector<std::uint16_t>& values) {
    if (values.empty()) return std::round(0.0);
    double mean = 0;
    for (auto v : values) mean += v;
    mean /= static_cast<double>(values.size());
    double var = 0;
    for (auto v : values) var += (v - mean) * (v - mean);
    var /= static_cast<double>(values.size());
    return std::round(std::sqrt(var) * 10) / 10;
}

void run(PingMacro& obj, const vendors::VendorPtr& p, const std::string& url, std::uint16_t with_avg,
         std::uint64_t timeout_ms) {
    if (!p) {
        obj.RTT = obj.Request = 0;
        obj.PacketLoss = 100.0;
        obj.Jitter = 0;
        obj.RTTList.reset();
        obj.RequestList.reset();
        obj.StatusCodes.reset();
        return;
    }
    std::vector<std::uint16_t> rtts, reqs;
    std::vector<int> codes;
    unsigned failed = 0;
    for (int i = 0; i < with_avg && !core::cancelled(); ++i) {
        try {
            auto s = perform(p, url, static_cast<std::int64_t>(std::min<std::uint64_t>(timeout_ms, INT64_MAX / 2)));
            obj.MaxRTT = std::max(obj.MaxRTT, s.rtt);
            obj.MaxRequest = std::max(obj.MaxRequest, s.request);
            rtts.push_back(s.rtt);
            reqs.push_back(s.request);
            codes.push_back(s.status);
        } catch (const std::exception& e) {
            log::debug("ping failed: {}", e.what());
            ++failed;
        }
    }
    obj.PacketLoss = static_cast<double>(failed) / static_cast<double>(with_avg) * 100;  // NaN when with_avg == 0
    if (!codes.empty()) obj.StatusCodes = codes;
    if (!rtts.empty()) {
        obj.RTT = calc_avg(rtts);
        obj.Jitter = calc_stddev(rtts);
        obj.RTTSD = obj.Jitter;
        obj.RTTList = rtts;
    }
    if (!reqs.empty()) {
        obj.Request = calc_avg(reqs);
        obj.RequestSD = calc_stddev(reqs);
        obj.RequestList = reqs;
    }
}

}  // namespace ping

void PingMacro::run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) {
    ping::run(*this, proxy, r.Configs.PingAddress, r.Configs.PingAverageOver, r.Configs.TaskTimeout);
}

}  // namespace ms::macros
