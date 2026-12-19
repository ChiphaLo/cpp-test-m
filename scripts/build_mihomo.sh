#!/usr/bin/env bash
# Builds the mihomo fork that upstream miaospeed embeds (AirportR/mihomo),
# used only as the *server* side of the interop tests:
#
#   scripts/build_mihomo.sh /path/to/output/mihomo
#   MIAOSPEED_TEST_MIHOMO=/path/to/output/mihomo ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
REF=${MIHOMO_REF:-v1.19.33-x365-miu.2}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
git clone --depth 1 --branch "$REF" https://github.com/AirportR/mihomo.git "$WORK/mihomo"
(cd "$WORK/mihomo" && go build -trimpath -o "$OUT" .)
"$OUT" -v
