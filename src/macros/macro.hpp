// Macros: the jobs that run against one proxy node (service/macros).
//
// Several matrices share one macro (e.g. TEST_PING_RTT and TEST_PING_CONN
// both read the PING macro), so a node runs each needed macro once and the
// matrices extract their values from the macro afterwards.
#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "protocol/request.hpp"
#include "vendors/vendor.hpp"

namespace ms::macros {

inline constexpr const char* kSpeed = "SPEED";
inline constexpr const char* kUploadSpeed = "USPEED";
inline constexpr const char* kPing = "PING";
inline constexpr const char* kUDP = "UDP";
inline constexpr const char* kScript = "SCRIPT";
inline constexpr const char* kGeo = "GEO";
inline constexpr const char* kSleep = "SLEEP";
inline constexpr const char* kHijack = "HIJACK";
inline constexpr const char* kInvalid = "INVALID";

class Macro {
public:
    virtual ~Macro() = default;
    virtual std::string type() const = 0;
    virtual void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) = 0;
};
using MacroPtr = std::shared_ptr<Macro>;

// macros.Find: a fresh macro of the type, or the Invalid macro.
MacroPtr find(const std::string& type);

// ------------------------------------------------------------------ PING

struct PingMacro final : Macro {
    std::uint16_t RTT = 0, Request = 0, MaxRTT = 0, MaxRequest = 0;
    double RTTSD = 0, RequestSD = 0;
    std::optional<std::vector<std::uint16_t>> RTTList, RequestList;
    std::optional<std::vector<int>> StatusCodes;
    double PacketLoss = 0, Jitter = 0;

    std::string type() const override { return kPing; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

namespace ping {
struct Sample {
    std::uint16_t rtt = 0, request = 0;
    int status = 0;
};
// One probe (performPing): HTTPS URLs use a traced HTTP request, anything
// else a raw HTTP/1.1 exchange ("netcat") that measures the second request
// on a kept-alive connection. Throws on failure.
Sample perform(const vendors::VendorPtr& p, const std::string& url, std::int64_t timeout_ms);
// The ping loop (ping()); a null vendor marks everything failed.
void run(PingMacro& obj, const vendors::VendorPtr& p, const std::string& url, std::uint16_t with_avg,
         std::uint64_t timeout_ms);
std::uint16_t calc_avg(const std::vector<std::uint16_t>& values);
double calc_stddev(const std::vector<std::uint16_t>& values);
std::uint16_t duration_to_millis_u16(std::chrono::nanoseconds d);
// The request target sent by the netcat probe (EscapedPath + sorted query).
std::string netcat_path(const std::string& url);
}  // namespace ping

// ----------------------------------------------------------------- SPEED

struct SpeedResult {
    std::uint64_t AvgSpeed = 0, MaxSpeed = 0, TotalSize = 0;
    std::vector<std::uint64_t> Speeds;
};

struct SpeedMacro final : Macro, SpeedResult {
    std::string type() const override { return kSpeed; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

struct UploadSpeedMacro final : Macro, SpeedResult {
    std::string type() const override { return kUploadSpeed; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

namespace speed {
inline constexpr const char* kGoogleFile =
    "https://dl.google.com/android/studio/maven-google-com/stable/offline-gmaven-stable.zip";
inline constexpr const char* kUploadURL = "https://speed.cloudflare.com/__up";
inline constexpr const char* kDynIntl = "DYNAMIC:INTL";
inline constexpr const char* kDynFast = "DYNAMIC:FAST";
std::vector<std::string> refetch_download_files(const vendors::VendorPtr& p, const std::string& file);
std::string refetch_upload_url(const vendors::VendorPtr& p, const std::string& url);
// Download test with explicit parameters (Once).
void download(SpeedResult& out, const vendors::VendorPtr& p, const std::vector<std::string>& files,
              std::int64_t duration_s, std::uint64_t threads, std::uint64_t speed_limit);
void upload(SpeedResult& out, const vendors::VendorPtr& p, const std::string& url, std::int64_t duration_s,
            std::uint64_t threads, std::uint64_t speed_limit);
}  // namespace speed

// ------------------------------------------------------------------- UDP

struct UdpMacro final : Macro {
    std::string NATType;
    std::string type() const override { return kUDP; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

namespace stun {
enum class MapType { Failed, Independent, AddrIndependent, AddrPortIndependent, NoNat };
enum class FilterType { Failed, Independent, AddrIndependent, AddrPortIndependent };
std::string nat_type_to_string(MapType m, FilterType f);

struct Message {
    std::uint16_t type = 0;
    std::string txid;  // 12 bytes
    std::vector<std::pair<std::uint16_t, std::string>> attrs;
};
std::string build_binding_request(const std::string& txid, std::optional<std::uint32_t> change_request = {});
// pion/stun Message.Decode; nullopt on malformed input.
std::optional<Message> decode(const std::string& raw);
// XOR-MAPPED-ADDRESS / OTHER-ADDRESS as "ip:port" ("[v6]:port").
std::optional<std::string> xor_mapped_address(const Message& m);
std::optional<std::string> other_address(const Message& m);

// RFC 5780 tests over an already "dialed" packet connection.
MapType mapping_tests(net::PacketConn& conn, const std::string& addr, std::chrono::milliseconds timeout);
FilterType filtering_tests(net::PacketConn& conn, const std::string& addr, std::chrono::milliseconds timeout);
// strings.TrimLeft(url, "udp://") - note: a cutset, not a prefix.
std::string trim_left_cutset(const std::string& s, const std::string& cutset);
}  // namespace stun

// ------------------------------------------------------------------- GEO

struct GeoInfo {
    std::string Org;
    float Lon = 0, Lat = 0;
    std::string TimeZone, ISP;
    std::int64_t ASN = 0;
    std::string ASNOrg, Country, IP, ContinentCode, CountryCode, StackType;
};
using GeoInfoPtr = std::shared_ptr<GeoInfo>;

struct MultiStacks {
    std::string Domain;
    GeoInfoPtr MainStack;  // null = JSON null
    std::optional<std::vector<GeoInfoPtr>> IPv4Stack, IPv6Stack;
    std::size_t count() const {
        return (IPv4Stack ? IPv4Stack->size() : 0) + (IPv6Stack ? IPv6Stack->size() : 0);
    }
};

struct GeoMacro final : Macro {
    MultiStacks InStacks, OutStacks;
    std::string type() const override { return kGeo; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

namespace geo {
// Loads comma separated MaxMind databases (-mmdb). Throws on failure.
void load_maxmind(const std::string& path_list);
bool maxmind_loaded();
// Decodes a GeoInfo the way jsoniter would (case-insensitive keys, strict
// types). nullopt when the JSON does not fit the struct.
std::optional<GeoInfo> parse_geo_info(const std::string& json);
GeoInfoPtr run_geo_check(const vendors::VendorPtr& p, const std::string& script, const std::string& ip, int retry,
                         net::Network network);
void detecting_source(const vendors::VendorPtr& p, const std::string& script, int retry,
                      const std::vector<std::string>& dns_servers, MultiStacks& in, MultiStacks& out);
}  // namespace geo

// ---------------------------------------------------------------- SCRIPT

struct ScriptResult {
    std::string Text, Color, Background;
    std::int64_t TimeElapsed = 0;
};

struct ScriptMacro final : Macro {
    std::map<std::string, ScriptResult> Store;
    std::string type() const override { return kScript; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

namespace script {
ScriptResult exec_script(const vendors::VendorPtr& p, const protocol::Script& s);
// FormatExtraMatriceScriptResult: matrice_formatter(matrix) or matrix_extract.
ScriptResult format_extra_matrix(const std::string& script, const std::string& matrix_json);
}  // namespace script

// ----------------------------------------------------------- SLEEP/HIJACK

struct SleepMacro final : Macro {
    std::string Value;
    std::string type() const override { return kSleep; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};

struct HijackMacro final : Macro {
    std::string SpeedIP, RealIP;
    std::string type() const override { return kHijack; }
    void run(const vendors::VendorPtr& proxy, const protocol::SlaveRequest& r) override;
};
namespace hijack {
std::string extract_ip_address(const std::string& body);
}

struct InvalidMacro final : Macro {
    std::string type() const override { return kInvalid; }
    void run(const vendors::VendorPtr&, const protocol::SlaveRequest&) override {}
};

// Process-wide knobs.
void set_sleep_duration_for_tests(std::chrono::milliseconds d);

}  // namespace ms::macros
