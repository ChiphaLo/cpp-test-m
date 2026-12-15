#!/usr/bin/env bash
# Builds the upstream Go miaospeed and runs the C++ e2e client against it,
# to check that request signing and the response format interoperate.
#
#   scripts/interop_go.sh /path/to/upstream/miaospeed /path/to/cpp/build
#
# The upstream tree needs utils/embeded/BUILDTOKEN.key (written here with the
# same build token as the C++ default) and at least one TLS pair under
# preconfigs/embeded/tls (a throwaway self-signed pair is generated).
set -euo pipefail
UPSTREAM=$(cd "$1" && pwd)
BUILD=$(cd "$2" && pwd)
WORK=$(mktemp -d)
trap 'kill ${PID:-0} 2>/dev/null || true; rm -rf "$WORK"' EXIT

cp -r "$UPSTREAM" "$WORK/src"
printf '%s' 'MIAOKO4|580JxAo049R|GEnERAl|1X571R930|T0kEN' > "$WORK/src/utils/embeded/BUILDTOKEN.key"
mkdir -p "$WORK/src/preconfigs/embeded/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=miaospeed -days 1 \
    -keyout "$WORK/src/preconfigs/embeded/tls/miaospeed_tls.key" \
    -out "$WORK/src/preconfigs/embeded/tls/miaospeed_tls.crt" 2>/dev/null
(cd "$WORK/src" && go build -o "$WORK/miaospeed-go" .)

PORT=$((20000 + RANDOM % 20000))
"$WORK/miaospeed-go" server -bind "127.0.0.1:$PORT" -token e2e-token -path /interop -allowip 127.0.0.1 &
PID=$!
sleep 1
MIAOSPEED_INTEROP_URL="ws://127.0.0.1:$PORT/interop" "$BUILD/tests/miaospeed_e2e_tests" --gtest_filter='Interop.*'
