// A benchmark driver: sends one signed request to a miaospeed server (the
// C++ build or upstream Go, which speak the same protocol) and prints how
// long the task took and each node's matrix payloads.
//
//   miaospeed_bench_client -url ws://127.0.0.1:PORT/path -token T -nodes nodes.txt
//       -matrices SPEED_AVERAGE,TEST_PING_RTT -download http://... -duration 5 -threads 4
//
// nodes.txt holds one mihomo proxy map per line (YAML flow style).
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <yaml-cpp/yaml.h>

#include "core/challenge.hpp"
#include "protocol/request.hpp"
#include "protocol/response.hpp"
#include "service/session.hpp"

using namespace ms;

int main(int argc, char** argv) {
    std::map<std::string, std::string> a;
    for (int i = 1; i + 1 < argc; i += 2) a[argv[i]] = argv[i + 1];
    auto get = [&](const char* k, const std::string& d = {}) { return a.count(k) ? a[k] : d; };
    if (get("-url").empty() || get("-nodes").empty()) {
        std::fprintf(stderr, "usage: %s -url URL -token T -nodes FILE [-matrices A,B] [-download URL] "
                             "[-duration S] [-threads N] [-ping URL] [-pingavg N] [-timeout MS] [-vendor Clash]\n",
                     argv[0]);
        return 2;
    }
    protocol::SlaveRequest r;
    r.Basics.ID = "bench";
    r.Basics.Slave = r.Basics.SlaveName = "bench";
    r.Basics.Invoker = "bench";
    r.Basics.Version = "1.0";
    std::vector<protocol::MatrixEntry> m;
    std::stringstream ms(get("-matrices", "TEST_PING_RTT"));
    for (std::string t; std::getline(ms, t, ',');)
        if (!t.empty()) m.push_back({t, ""});
    r.Options.Matrices = m;
    r.Configs.has_v1 = r.Configs.has_v2 = true;
    r.Configs.DownloadURL = get("-download");
    r.Configs.DownloadDuration = std::stoll(get("-duration", "0"));
    r.Configs.DownloadThreading = std::stoull(get("-threads", "1"));
    r.Configs.PingAddress = get("-ping", "http://127.0.0.1/generate_204");
    r.Configs.PingAverageOver = static_cast<std::uint16_t>(std::stoul(get("-pingavg", "1")));
    r.Configs.TaskTimeout = std::stoull(get("-timeout", "5000"));
    r.Configs.TaskRetry = 1;
    r.Configs.ApiVersion = 2;
    r.Vendor = get("-vendor", "Clash");
    std::vector<protocol::RequestNode> nodes;
    std::ifstream in(get("-nodes"));
    for (std::string line; std::getline(in, line);) {
        if (line.empty() || line[0] == '#') continue;
        nodes.push_back({YAML::Load(line)["name"].as<std::string>(), line});
    }
    r.Nodes = nodes;
    r.RandomSequence = "bench-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    r.Challenge = *core::sign_request(get("-token"), r);

    const auto t0 = std::chrono::steady_clock::now();
    auto c = service::ws_dial(get("-url"), std::chrono::seconds(5));
    if (!c.conn) {
        std::fprintf(stderr, "dial: %s\n", c.error.c_str());
        return 1;
    }
    if (!c.conn->write_text(protocol::request_to_json(r))) return 1;
    for (;;) {
        auto msg = c.conn->read(std::chrono::seconds(600));
        if (!msg) {
            std::fprintf(stderr, "connection closed before the result\n");
            return 1;
        }
        auto resp = protocol::parse_response(*msg);
        if (!resp.Error.empty()) {
            std::fprintf(stderr, "error: %s\n", resp.Error.c_str());
            return 1;
        }
        if (!resp.Result) continue;
        const auto ms_taken =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        std::printf("elapsed_ms %lld\n", static_cast<long long>(ms_taken));
        for (const auto& slot : resp.Result->Results) {
            std::printf("node %s %s invoke_ms=%lld", slot.Proxy.Name.c_str(), slot.Proxy.Type.c_str(),
                        static_cast<long long>(slot.InvokeDuration));
            if (slot.Matrices)
                for (const auto& mx : *slot.Matrices) std::printf(" %s=%s", mx.Type.c_str(), mx.Payload.c_str());
            std::printf("\n");
        }
        return 0;
    }
}
