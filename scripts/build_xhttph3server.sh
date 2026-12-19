#!/usr/bin/env bash
# Builds the HTTP/3 XHTTP server used by the xhttp HTTP/3 interop tests:
# tests/interop/xhttph3server around the transport/xhttp server handler of
# the mihomo fork (AirportR/mihomo) and its quic-go http3 server. It builds
# as a package inside a copy of the mihomo module, so it uses mihomo's own
# dependency versions. Set MIHOMO_SRC to use a local checkout.
#
#   scripts/build_xhttph3server.sh /path/to/output/xhttph3server
#   MIAOSPEED_TEST_XHTTPH3=/path/to/output/xhttph3server ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
HERE=$(cd "$(dirname "$0")/../tests/interop/xhttph3server" && pwd)
REF=${MIHOMO_REF:-v1.19.33-x365-miu.2}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
if [ -n "${MIHOMO_SRC:-}" ]; then
  mkdir -p "$WORK/mihomo"
  (cd "$MIHOMO_SRC" && tar --exclude=.git -cf - .) | (cd "$WORK/mihomo" && tar -xf -)
else
  git clone --depth 1 --branch "$REF" https://github.com/AirportR/mihomo.git "$WORK/mihomo"
fi
mkdir -p "$WORK/mihomo/xhttph3server"
cp "$HERE/main.go" "$WORK/mihomo/xhttph3server/"
(cd "$WORK/mihomo" && go build -trimpath -buildvcs=false -o "$OUT" ./xhttph3server)
