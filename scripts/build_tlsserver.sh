#!/usr/bin/env bash
# Builds the Go HTTPS server used by the TLSMirror interop tests
# (tests/interop/tlsserver: Go's crypto/tls, optionally TLS 1.2 only):
#
#   scripts/build_tlsserver.sh /path/to/output/tlsserver
#   MIAOSPEED_TEST_TLSSERVER=/path/to/output/tlsserver ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
cd "$(dirname "$0")/../tests/interop/tlsserver"
go build -trimpath -buildvcs=false -o "$OUT" .
