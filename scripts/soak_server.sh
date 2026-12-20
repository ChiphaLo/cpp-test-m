#!/usr/bin/env bash
# Memory soak: runs the signed-request e2e sessions (E2E.*AgainstMihomoServer)
# against one long-lived `miaospeed server` process and records its RSS,
# thread count and open descriptors after every round.
#
#   MIAOSPEED_TEST_MIHOMO=/path/to/mihomo scripts/soak_server.sh build 100 soak.txt
set -euo pipefail
BUILD=$(realpath "$1"); ROUNDS=$2; OUT=$3
PORT=$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])")
"$BUILD/miaospeed" server -bind "127.0.0.1:$PORT" -token e2e-token -path /miaospeed -allowip 127.0.0.1/32 \
    > "$OUT.server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
sleep 1
echo "round rss_kb threads fds failed" > "$OUT"
for r in $(seq 1 "$ROUNDS"); do
    MIAOSPEED_TEST_CPP_PORT=$PORT "$BUILD/tests/miaospeed_e2e_tests" --gtest_filter='E2E.*AgainstMihomoServer' \
        > "$OUT.round.log" 2>&1 || true
    failed=$(grep -c '^\[  FAILED  \] E2E' "$OUT.round.log" || true)
    echo "$r $(awk '/VmRSS/{print $2}' /proc/$SPID/status) $(awk '/Threads/{print $2}' /proc/$SPID/status)" \
        "$(ls /proc/$SPID/fd | wc -l) $failed" >> "$OUT"
done
