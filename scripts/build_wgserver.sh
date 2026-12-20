#!/usr/bin/env bash
# Builds the WireGuard server used by the WireGuard interop tests
# (tests/interop/wgserver: wireguard-go, or amneziawg-go with -awg options,
# on a gVisor netstack, serving TCP and UDP echo and a small DNS responder
# inside the tunnel):
#
#   scripts/build_wgserver.sh /path/to/output/wgserver
#   MIAOSPEED_TEST_WGSERVER=/path/to/output/wgserver ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
cd "$(dirname "$0")/../tests/interop/wgserver"
go build -trimpath -buildvcs=false -o "$OUT" .
