#!/usr/bin/env bash
# Builds the Miu server used by the Miu interop tests: tests/interop/miuserver
# around the transport/miu package of the mihomo fork (AirportR/mihomo), which
# uses only the Go standard library. Set MIHOMO_SRC to use a local checkout.
#
#   scripts/build_miuserver.sh /path/to/output/miuserver
#   MIAOSPEED_TEST_MIUSERVER=/path/to/output/miuserver ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
HERE=$(cd "$(dirname "$0")/../tests/interop/miuserver" && pwd)
REF=${MIHOMO_REF:-v1.19.33-x365-miu.2}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SRC=${MIHOMO_SRC:-}
if [ -z "$SRC" ]; then
  git clone --depth 1 --branch "$REF" https://github.com/AirportR/mihomo.git "$WORK/mihomo"
  SRC="$WORK/mihomo"
fi
mkdir -p "$WORK/build/miu"
cp "$HERE/main.go" "$HERE/go.mod" "$WORK/build/"
find "$SRC/transport/miu" -maxdepth 1 -name '*.go' ! -name '*_test.go' -exec cp {} "$WORK/build/miu/" \;
(cd "$WORK/build" && go build -trimpath -buildvcs=false -o "$OUT" .)
