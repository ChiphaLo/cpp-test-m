#!/usr/bin/env bash
# Builds the upstream Hysteria v1 server (apernet/hysteria app/v1.3.5),
# used only as the *server* side of the Hysteria v1 interop tests (mihomo
# has no Hysteria v1 listener):
#
#   scripts/build_hysteria1.sh /path/to/output/hysteria
#   MIAOSPEED_TEST_HYSTERIA1=/path/to/output/hysteria ctest -L interop
#
# Its quic-go 0.34 needs Go 1.20; with Go 1.21+ installed, the go command
# fetches that toolchain itself.
set -euo pipefail
OUT=$(realpath -m "$1")
REF=${HYSTERIA1_REF:-app/v1.3.5}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
git clone --depth 1 --branch "$REF" https://github.com/apernet/hysteria.git "$WORK/hysteria"
(cd "$WORK/hysteria/app" && GOTOOLCHAIN=go1.20.14 go build -trimpath -buildvcs=false -o "$OUT" ./cmd)
"$OUT" --no-check --version
