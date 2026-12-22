#include "matrices/matrix.hpp"

#include <cmath>
#include <set>

#include "engine/vm.hpp"
#include "resources/embedded.hpp"

namespace ms::matrices {

using macros::Macro;
using protocol::MatrixEntry;

namespace {

template <class T>
const T* as(const Macro& m) {
    return dynamic_cast<const T*>(&m);
}

bool f64(json::Writer& w, double v) {
    if (!std::isfinite(v)) return false;
    w.float64(v);
    return true;
}

template <class T>
void write_u_list(json::Writer& w, const std::optional<std::vector<T>>& v) {
    w.array(v, [](json::Writer& ww, T x) { ww.uint64(x); });
}

// ---- scalar matrices: {"Value": X}

template <class Derived, class V>
class ValueMatrix : public Matrix {
public:
    V Value{};
    bool write(json::Writer& w, bool) const override {
        w.begin_object().key("Value");
        bool ok = true;
        if constexpr (std::is_same_v<V, double>) {
            ok = f64(w, Value);
            if (!ok) w.null();
        } else if constexpr (std::is_same_v<V, std::string>) {
            w.string(Value);
        } else {
            w.uint64(Value);
        }
        w.end_object();
        return ok;
    }
};

#define MS_MATRIX(Name, TypeStr, MacroStr)                          \
    std::string type() const override { return TypeStr; }          \
    std::string macro_job() const override { return MacroStr; }

struct HTTPPing : ValueMatrix<HTTPPing, std::uint16_t> {
    MS_MATRIX(HTTPPing, "TEST_PING_CONN", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->Request;
    }
};
struct RTTPing : ValueMatrix<RTTPing, std::uint16_t> {
    MS_MATRIX(RTTPing, "TEST_PING_RTT", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->RTT;
    }
};
struct MaxRTTPing : ValueMatrix<MaxRTTPing, std::uint16_t> {
    MS_MATRIX(MaxRTTPing, "TEST_PING_MAX_RTT", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->MaxRTT;
    }
};
struct SDRTT : ValueMatrix<SDRTT, double> {
    MS_MATRIX(SDRTT, "TEST_PING_SD_RTT", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->RTTSD;
    }
};
struct SDHTTP : ValueMatrix<SDHTTP, double> {
    MS_MATRIX(SDHTTP, "TEST_PING_SD_CONN", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->RequestSD;
    }
};
struct PacketLoss : ValueMatrix<PacketLoss, double> {
    MS_MATRIX(PacketLoss, "TEST_PING_PACKET_LOSS", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Value = p->PacketLoss;
    }
};
template <class MacroT, const char* TypeStr, const char* MacroStr, bool Max>
struct SpeedValue : ValueMatrix<SpeedValue<MacroT, TypeStr, MacroStr, Max>, std::uint64_t> {
    std::string type() const override { return TypeStr; }
    std::string macro_job() const override { return MacroStr; }
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<MacroT>(m)) this->Value = Max ? p->MaxSpeed : p->AvgSpeed;
    }
};
inline constexpr char kAvg[] = "SPEED_AVERAGE", kMax[] = "SPEED_MAX", kUAvg[] = "USPEED_AVERAGE",
                      kUMax[] = "USPEED_MAX", kSpeedMacro[] = "SPEED", kUSpeedMacro[] = "USPEED";
using AverageSpeed = SpeedValue<macros::SpeedMacro, kAvg, kSpeedMacro, false>;
using MaxSpeed = SpeedValue<macros::SpeedMacro, kMax, kSpeedMacro, true>;
using AverageUploadSpeed = SpeedValue<macros::UploadSpeedMacro, kUAvg, kUSpeedMacro, false>;
using MaxUploadSpeed = SpeedValue<macros::UploadSpeedMacro, kUMax, kUSpeedMacro, true>;

struct UDPType : ValueMatrix<UDPType, std::string> {
    MS_MATRIX(UDPType, "UDP_TYPE", macros::kUDP)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::UdpMacro>(m)) Value = p->NATType;
    }
};
struct SleepDS : ValueMatrix<SleepDS, std::string> {
    MS_MATRIX(SleepDS, "DEBUG_SLEEP", macros::kSleep)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::SleepMacro>(m)) Value = p->Value;
    }
};

// ---- lists

struct HTTPStatusCode : Matrix {
    std::optional<std::vector<int>> Values;
    MS_MATRIX(HTTPStatusCode, "TEST_HTTP_CODE", macros::kPing)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Values = p->StatusCodes;
    }
    bool write(json::Writer& w, bool) const override {
        w.begin_object().key("Values");
        w.array(Values, [](json::Writer& ww, int x) { ww.int64(x); });
        w.end_object();
        return true;
    }
};
template <bool Rtt>
struct TotalPing : Matrix {
    std::optional<std::vector<std::uint16_t>> Values;
    std::string type() const override { return Rtt ? "TEST_PING_TOTAL_RTT" : "TEST_PING_TOTAL_CONN"; }
    std::string macro_job() const override { return macros::kPing; }
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::PingMacro>(m)) Values = Rtt ? p->RTTList : p->RequestList;
    }
    bool write(json::Writer& w, bool) const override {
        w.begin_object().key("Values");
        write_u_list(w, Values);
        w.end_object();
        return true;
    }
};
template <class MacroT, bool Upload>
struct PerSecond : Matrix {
    std::uint64_t Max = 0, Average = 0;
    std::optional<std::vector<std::uint64_t>> Speeds;
    std::string type() const override { return Upload ? "USPEED_PER_SECOND" : "SPEED_PER_SECOND"; }
    std::string macro_job() const override { return Upload ? macros::kUploadSpeed : macros::kSpeed; }
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<MacroT>(m)) {
            Speeds = p->Speeds;
            Average = p->AvgSpeed;
            Max = p->MaxSpeed;
        }
    }
    bool write(json::Writer& w, bool) const override {
        w.begin_object().key("Max").uint64(Max).key("Average").uint64(Average).key("Speeds");
        write_u_list(w, Speeds);
        w.end_object();
        return true;
    }
};

// ---- geo / hijack / script / invalid

template <bool Inbound>
struct GeoIP : Matrix {
    macros::MultiStacks Stacks;
    std::string type() const override { return Inbound ? "GEOIP_INBOUND" : "GEOIP_OUTBOUND"; }
    std::string macro_job() const override { return macros::kGeo; }
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::GeoMacro>(m)) Stacks = Inbound ? p->InStacks : p->OutStacks;
    }
    bool write(json::Writer& w, bool go_names) const override {
        write_multi_stacks(w, Stacks, go_names);
        return true;
    }
};

struct Hijack : Matrix {
    std::string SpeedIP, RealIP;
    MS_MATRIX(Hijack, "TEST_HIJACK_DETECTION", macros::kHijack)
    void extract(const MatrixEntry&, const Macro& m) override {
        if (auto p = as<macros::HijackMacro>(m)) {
            SpeedIP = p->SpeedIP;
            RealIP = p->RealIP;
        }
    }
    bool write(json::Writer& w, bool) const override {
        w.begin_object().key("SpeedIP").string(SpeedIP).key("RealIP").string(RealIP).end_object();
        return true;
    }
};

struct ScriptTest : Matrix {
    std::string Key;
    macros::ScriptResult Result;
    MS_MATRIX(ScriptTest, "TEST_SCRIPT", macros::kScript)
    void extract(const MatrixEntry& e, const Macro& m) override {
        if (auto p = as<macros::ScriptMacro>(m)) {
            Key = e.Params;
            auto it = p->Store.find(e.Params);
            Result = it == p->Store.end() ? macros::ScriptResult{} : it->second;
        }
    }
    bool write(json::Writer& w, bool) const override {
        w.begin_object()
            .key("Key").string(Key)
            .key("Text").string(Result.Text)
            .key("Color").string(Result.Color)
            .key("Background").string(Result.Background)
            .key("TimeElapsed").int64(Result.TimeElapsed)
            .end_object();
        return true;
    }
};

struct Invalid : Matrix {
    MS_MATRIX(Invalid, "INVALID", macros::kInvalid)
    void extract(const MatrixEntry&, const Macro&) override {}
    bool write(json::Writer& w, bool) const override {
        w.begin_object().end_object();
        return true;
    }
};

}  // namespace

std::string Matrix::to_json() const {
    json::Writer w(json::Dialect::Jsoniter);
    if (!write(w, false)) return "";
    return w.take();
}

std::string Matrix::script_view() const {
    json::Writer w(json::Dialect::Jsoniter);
    write(w, true);  // non-finite floats are written as null here
    return w.take();
}

void write_geo_info(json::Writer& w, const macros::GeoInfo& g, bool go) {
    w.begin_object()
        .key(go ? "Org" : "organization").string(g.Org)
        .key(go ? "Lon" : "longitude").float32(g.Lon)
        .key(go ? "Lat" : "latitude").float32(g.Lat)
        .key(go ? "TimeZone" : "timezone").string(g.TimeZone)
        .key(go ? "ISP" : "isp").string(g.ISP)
        .key(go ? "ASN" : "asn").int64(g.ASN)
        .key(go ? "ASNOrg" : "asn_organization").string(g.ASNOrg)
        .key(go ? "Country" : "country").string(g.Country)
        .key(go ? "IP" : "ip").string(g.IP)
        .key(go ? "ContinentCode" : "continent_code").string(g.ContinentCode)
        .key(go ? "CountryCode" : "country_code").string(g.CountryCode)
        .key(go ? "StackType" : "stackType").string(g.StackType)
        .end_object();
}

void write_multi_stacks(json::Writer& w, const macros::MultiStacks& s, bool go) {
    auto one = [go](json::Writer& ww, const macros::GeoInfoPtr& g) {
        if (g) write_geo_info(ww, *g, go);
        else ww.null();
    };
    w.begin_object().key("Domain").string(s.Domain).key("MainStack");
    one(w, s.MainStack);
    w.key("IPv4Stack");
    w.array(s.IPv4Stack, one);
    w.key("IPv6Stack");
    w.array(s.IPv6Stack, one);
    w.end_object();
}

MatrixPtr find(const std::string& t) {
    if (t == "TEST_PING_CONN") return std::make_shared<HTTPPing>();
    if (t == "TEST_PING_RTT") return std::make_shared<RTTPing>();
    if (t == "UDP_TYPE") return std::make_shared<UDPType>();
    if (t == "SPEED_AVERAGE") return std::make_shared<AverageSpeed>();
    if (t == "SPEED_MAX") return std::make_shared<MaxSpeed>();
    if (t == "SPEED_PER_SECOND") return std::make_shared<PerSecond<macros::SpeedMacro, false>>();
    if (t == "GEOIP_INBOUND") return std::make_shared<GeoIP<true>>();
    if (t == "GEOIP_OUTBOUND") return std::make_shared<GeoIP<false>>();
    if (t == "TEST_SCRIPT") return std::make_shared<ScriptTest>();
    if (t == "TEST_PING_MAX_RTT") return std::make_shared<MaxRTTPing>();
    if (t == "TEST_PING_SD_RTT") return std::make_shared<SDRTT>();
    if (t == "TEST_PING_SD_CONN") return std::make_shared<SDHTTP>();
    if (t == "TEST_HTTP_CODE") return std::make_shared<HTTPStatusCode>();
    if (t == "TEST_PING_TOTAL_RTT") return std::make_shared<TotalPing<true>>();
    if (t == "TEST_PING_TOTAL_CONN") return std::make_shared<TotalPing<false>>();
    if (t == "DEBUG_SLEEP") return std::make_shared<SleepDS>();
    if (t == "TEST_PING_PACKET_LOSS") return std::make_shared<PacketLoss>();
    if (t == "USPEED_PER_SECOND") return std::make_shared<PerSecond<macros::UploadSpeedMacro, true>>();
    if (t == "USPEED_AVERAGE") return std::make_shared<AverageUploadSpeed>();
    if (t == "USPEED_MAX") return std::make_shared<MaxUploadSpeed>();
    if (t == "TEST_HIJACK_DETECTION") return std::make_shared<Hijack>();
    return std::make_shared<Invalid>();
}

bool valid_type(const std::string& t) {
    static const std::set<std::string> ok = {
        "SPEED_AVERAGE", "SPEED_MAX", "SPEED_PER_SECOND", "USPEED_AVERAGE", "USPEED_MAX", "USPEED_PER_SECOND",
        "UDP_TYPE", "GEOIP_INBOUND", "GEOIP_OUTBOUND", "TEST_SCRIPT", "TEST_PING_CONN", "TEST_PING_RTT",
        "TEST_PING_MAX_RTT", "TEST_PING_TOTAL_CONN", "TEST_PING_TOTAL_RTT", "TEST_PING_SD_RTT", "TEST_PING_SD_CONN",
        "TEST_HTTP_CODE", "TEST_PING_PACKET_LOSS", "TEST_HIJACK_DETECTION"};
    return ok.count(t) > 0;
}

bool exec_extra_matrix_extract(const std::string& script, MatrixEntry& out) {
    engine::Vm vm;
    vm.set_timeout(std::chrono::seconds(5));
    vm.run(std::string(resources::predefined_js) + script);
    auto text = vm.stringify(vm.get("MS_MATRIX_ENTRY"));
    if (!text) return false;
    std::string name, params;
    try {
        auto doc = json::parse(*text);
        if (!doc.is_object()) return false;
        // jsoniter: case-insensitive keys, strings only.
        for (const auto& [k, v] : doc.members) {
            std::string lk;
            for (char c : k) lk.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            if (lk == "name" || lk == "params") {
                if (v.is_null()) continue;
                if (!v.is_string()) return false;
                (lk == "name" ? name : params) = v.text;
            }
        }
    } catch (const std::exception&) {
        return false;
    }
    if (name.empty()) return false;
    out = MatrixEntry{name, params};
    return true;
}

std::vector<MatrixPtr> find_batch_from_entry(const std::vector<MatrixEntry>& entries,
                                             const std::vector<protocol::Script>& scripts,
                                             std::map<std::string, MatrixEntry>& extras) {
    std::vector<MatrixPtr> out;
    for (const auto& m : entries) {
        if (m.Type == "TEST_SCRIPT") {
            const protocol::Script* found = nullptr;
            for (const auto& s : scripts)
                if (s.ID == m.Params) {
                    found = &s;
                    break;
                }
            if (!found) {
                out.push_back(std::make_shared<Invalid>());
                continue;
            }
            MatrixEntry entry;
            if (exec_extra_matrix_extract(found->Content, entry)) {
                extras[m.Params] = entry;
                out.push_back(find(entry.Type));
            } else {
                out.push_back(find(m.Type));
            }
            continue;
        }
        out.push_back(find(m.Type));
    }
    return out;
}

std::vector<std::string> extract_macros(const std::vector<MatrixPtr>& ms) {
    std::vector<std::string> out;
    for (const auto& m : ms) {
        auto job = m->macro_job();
        if (std::find(out.begin(), out.end(), job) != out.end()) continue;
        if (macros::find(job)->type() == macros::kInvalid) continue;
        out.push_back(job);
    }
    return out;
}

}  // namespace ms::matrices
