#!/usr/bin/env bash
# Builds the SSH server used by the SSH interop tests (tests/interop/sshd,
# golang.org/x/crypto/ssh):
#
#   scripts/build_test_sshd.sh /path/to/output/sshd
#   MIAOSPEED_TEST_SSHD=/path/to/output/sshd ctest -L interop
set -euo pipefail
OUT=$(realpath -m "$1")
cd "$(dirname "$0")/../tests/interop/sshd"
go build -trimpath -buildvcs=false -o "$OUT" .
