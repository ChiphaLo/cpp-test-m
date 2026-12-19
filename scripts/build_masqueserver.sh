#!/usr/bin/env bash
# Builds the MASQUE server used by the Masque interop tests:
# tests/interop/masqueserver, a MASQUE endpoint on the connect-ip-go,
# quic-go and mipstack versions of the mihomo fork (AirportR/mihomo). It builds
# as a package inside a copy of the mihomo module, so it uses mihomo's own
# dependency versions. Set MIHOMO_SRC to use a local checkout.
#
#   scripts/build_masqueserver.sh /path/to/output/masqueserver
#   MIAOSPEED_TEST_MASQUE=/path/to/output/masqueserver ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
HERE=$(cd "$(dirname "$0")/../tests/interop/masqueserver" && pwd)
REF=${MIHOMO_REF:-v1.19.33-x365-miu.2}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
if [ -n "${MIHOMO_SRC:-}" ]; then
  mkdir -p "$WORK/mihomo"
  (cd "$MIHOMO_SRC" && tar --exclude=.git -cf - .) | (cd "$WORK/mihomo" && tar -xf -)
else
  git clone --depth 1 --branch "$REF" https://github.com/AirportR/mihomo.git "$WORK/mihomo"
fi
mkdir -p "$WORK/mihomo/masqueserver"
cp "$HERE/main.go" "$WORK/mihomo/masqueserver/"
(cd "$WORK/mihomo" && go build -trimpath -buildvcs=false -o "$OUT" ./masqueserver)
