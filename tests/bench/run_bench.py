#!/usr/bin/env python3
"""Compares two miaospeed servers (e.g. this C++ build and upstream Go) on
the same machine with the same requests.

  run_bench.py --impl cpp=/path/miaospeed --impl go=/path/miaospeed-go \
      --client build/tests/miaospeed_bench_client --nodes nodes.txt \
      --target http://127.0.0.1:21000 --cpus 0,1 --out results.json

The proxy server (mihomo) and the download target must already run, ideally
pinned to other CPUs. Measured per implementation:
  startup   time from exec until the listening port accepts, idle RSS
  speed     per node: SPEED_AVERAGE / SPEED_MAX, server CPU seconds and
            peak RSS (VmHWM) of a fresh server process
  conn      one task with many nodes (TEST_PING_RTT + TEST_HTTP_CODE):
            wall time, CPU seconds, peak RSS
"""
import argparse, json, os, socket, statistics, subprocess, time

CLK = os.sysconf("SC_CLK_TCK")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cpu_s(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / CLK


def status(pid, key):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith(key + ":"):
            return int(line.split()[1])
    return 0


class Server:
    def __init__(self, binary, cpus, token, extra=()):
        self.port = free_port()
        args = ["taskset", "-c", cpus, binary, "server", "-bind", f"127.0.0.1:{self.port}", "-token", token,
                "-path", "/bench", "-allowip", "127.0.0.1"] + list(extra)
        self.t0 = time.perf_counter()
        self.p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.05).close()
                break
            except OSError:
                time.sleep(0.001)
                if time.perf_counter() - self.t0 > 10:
                    raise RuntimeError("server did not start")
        self.startup_ms = (time.perf_counter() - self.t0) * 1000
        self.url = f"ws://127.0.0.1:{self.port}/bench"

    def close(self):
        self.p.terminate()
        self.p.wait()


def run_client(a, srv, nodes_file, matrices, extra):
    cmd = [a.client, "-url", srv.url, "-token", a.token, "-nodes", nodes_file, "-matrices", matrices,
           "-ping", a.target + "/generate_204"] + extra
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    if out.returncode != 0:
        raise RuntimeError(out.stderr)
    res = {"elapsed_ms": None, "nodes": {}}
    for line in out.stdout.splitlines():
        if line.startswith("elapsed_ms"):
            res["elapsed_ms"] = int(line.split()[1])
        elif line.startswith("node "):
            parts = line.split(" ")
            d = {"type": parts[2], "invoke_ms": int(parts[3].split("=")[1])}
            for kv in parts[4:]:
                k, v = kv.split("=", 1)
                d[k] = json.loads(v)
            res["nodes"][parts[1]] = d
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", action="append", required=True)
    ap.add_argument("--client", required=True)
    ap.add_argument("--nodes", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--cpus", default="0,1")
    ap.add_argument("--token", default="benchtok")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--startup-runs", type=int, default=20)
    ap.add_argument("--duration", default="5")
    ap.add_argument("--threads", default="4")
    ap.add_argument("--conn-nodes", type=int, default=200)
    ap.add_argument("--out", required=True)
    ap.add_argument("--phases", default="startup,speed,conn", help="comma-separated subset to run")
    a = ap.parse_args()
    phases = set(a.phases.split(","))
    impls = dict(i.split("=", 1) for i in a.impl)
    nodes = [l.strip() for l in open(a.nodes) if l.strip() and not l.startswith("#")]
    R = {k: {"startup_ms": [], "idle_rss_kb": [], "speed": {}, "conn": []} for k in impls}

    for _ in range(a.startup_runs if "startup" in phases else 0):
        for k, b in impls.items():
            s = Server(b, a.cpus, a.token)
            R[k]["startup_ms"].append(s.startup_ms)
            time.sleep(1)
            R[k]["idle_rss_kb"].append(status(s.p.pid, "VmRSS"))
            s.close()

    tmp = "/tmp/bench-node.txt"
    for rep in range(a.reps if "speed" in phases else 0):
        for line in nodes:
            open(tmp, "w").write(line + "\n")
            order = list(impls.items()) if rep % 2 == 0 else list(reversed(impls.items()))
            for k, b in order:
                s = Server(b, a.cpus, a.token)
                c0 = cpu_s(s.p.pid)
                r = run_client(a, s, tmp, "SPEED_AVERAGE,SPEED_MAX",
                               ["-download", a.target + "/download", "-duration", a.duration, "-threads", a.threads,
                                "-timeout", "5000"])
                cpu = cpu_s(s.p.pid) - c0
                hwm = status(s.p.pid, "VmHWM")
                s.close()
                (name, d), = r["nodes"].items()
                avg = d["SPEED_AVERAGE"]["Value"]
                R[k]["speed"].setdefault(name, []).append(
                    {"avg_Bps": avg, "max_Bps": d["SPEED_MAX"]["Value"], "cpu_s": cpu, "peak_rss_kb": hwm,
                     "cpu_s_per_GB": cpu / (avg * float(a.duration) / 1e9) if avg else None})

    # Many nodes in one connectivity task: the node lines, repeated with unique names.
    many = "/tmp/bench-many.txt"
    with open(many, "w") as f:
        for i in range(a.conn_nodes):
            line = nodes[i % len(nodes)]
            name = line.split("name:", 1)[1].split(",", 1)[0].strip()
            f.write(line.replace(f"name: {name},", f"name: {name}-{i},", 1) + "\n")
    json.dump(R, open(a.out, "w"), indent=1)  # keep the earlier phases if this one fails
    for rep in range(a.reps if "conn" in phases else 0):
        order = list(impls.items()) if rep % 2 == 0 else list(reversed(impls.items()))
        for k, b in order:
            s = Server(b, a.cpus, a.token)
            c0 = cpu_s(s.p.pid)
            r = run_client(a, s, many, "TEST_PING_RTT,TEST_HTTP_CODE", ["-pingavg", "3", "-timeout", "5000"])
            cpu = cpu_s(s.p.pid) - c0
            hwm = status(s.p.pid, "VmHWM")
            s.close()
            codes = {n: ((d.get("TEST_HTTP_CODE") or {}).get("Values") or [0])[0] for n, d in r["nodes"].items()}
            ok = sum(1 for c in codes.values() if c == 204)
            failed = sorted(n for n, c in codes.items() if c != 204)
            rtts = [d["TEST_PING_RTT"]["Value"] for d in r["nodes"].values() if "TEST_PING_RTT" in d]
            R[k]["conn"].append({"elapsed_ms": r["elapsed_ms"], "cpu_s": cpu, "peak_rss_kb": hwm, "ok_nodes": ok,
                                 "nodes": len(r["nodes"]), "mean_rtt_ms": statistics.mean(rtts) if rtts else None,
                                 "failed": failed})

    json.dump(R, open(a.out, "w"), indent=1)

    med = statistics.median
    print("== startup / idle")
    for k in (impls if "startup" in phases else []):
        print(f"{k:4} startup median {med(R[k]['startup_ms']):7.1f} ms  min {min(R[k]['startup_ms']):6.1f}"
              f"  idle RSS median {med(R[k]['idle_rss_kb'])/1024:6.1f} MB")
    print("== speed (median of reps): MB/s avg | MB/s max | CPU s per GB | peak RSS MB")
    for name in R[list(impls)[0]]["speed"]:
        row = [f"{name:14}"]
        for k in impls:
            xs = R[k]["speed"][name]
            row.append(f"{k}: {med([x['avg_Bps'] for x in xs])/1e6:7.1f} {med([x['max_Bps'] for x in xs])/1e6:7.1f} "
                       f"{med([x['cpu_s_per_GB'] or 0 for x in xs]):5.2f} {med([x['peak_rss_kb'] for x in xs])/1024:6.1f}")
        print("  ".join(row))
    print(f"== connectivity task, {a.conn_nodes} nodes: wall s | CPU s | peak RSS MB | ok | mean RTT ms")
    for k in (impls if "conn" in phases else []):
        xs = R[k]["conn"]
        print(f"{k:4} {med([x['elapsed_ms'] for x in xs])/1000:6.2f} {med([x['cpu_s'] for x in xs]):6.2f} "
              f"{med([x['peak_rss_kb'] for x in xs])/1024:6.1f} {med([x['ok_nodes'] for x in xs])}/{a.conn_nodes} "
              f"{med([x['mean_rtt_ms'] or 0 for x in xs]):5.2f}")


if __name__ == "__main__":
    main()
