#!/bin/bash
###############################################################################
# tests/run-tests-linux.sh — Run the lib test suite on Linux (Debian: mawk, GNU
# grep, GNU find and xargs) from a macOS workstation.
#
# CI runs on Ubuntu; a macOS-only run cannot see differences in awk, grep, find
# and xargs behaviour. The parallel file-listing helper spliced long paths on
# Linux only, and the first signal was a red CI run. Needs Docker; the repository
# is mounted read-only and the container is removed afterwards.
#
#   tests/run-tests-linux.sh                      # whole suite
#   tests/run-tests-linux.sh tests/lib/test_x.sh  # one lib test file
###############################################################################
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }

if [[ $# -gt 0 ]]; then
  # shellcheck disable=SC2016  # expanded inside the container
  inner='cd /repo && ROOT=/repo; export ROOT; PASS=0; FAIL=0; FAIL_NAMES=()
assert() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); FAIL_NAMES+=("$1"); echo "  FAIL: $1"; echo "    expected: $3"; echo "    actual:   $2"; fi; }
assert_contains() { if [[ "$2" == *"$3"* ]]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); FAIL_NAMES+=("$1"); echo "  FAIL: $1"; fi; }
source tests/lib/_check_harness.sh; source "$1"; echo "PASS=$PASS FAIL=$FAIL"; [[ "$FAIL" -eq 0 ]]'
else
  inner='cd /repo && bash tests/run-tests.sh'
fi

exec docker run --rm -v "$ROOT":/repo:ro debian:stable-slim bash -c \
  'apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends openssl jq curl git ca-certificates >/dev/null 2>&1; git config --global --add safe.directory /repo; '"$inner" _ "$@"
