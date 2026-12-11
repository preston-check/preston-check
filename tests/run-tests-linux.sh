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
  # One lib test file, through the real runner, so it sees exactly the helpers it sees in the full run.
  inner='cd /repo && PRESTON_TEST_ONLY="$1" bash tests/run-tests.sh'
else
  inner='cd /repo && bash tests/run-tests.sh'
fi

exec docker run --rm -v "$ROOT":/repo:ro debian:stable-slim bash -c \
  'apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends openssl jq curl git ca-certificates >/dev/null 2>&1; git config --global --add safe.directory /repo; '"$inner" _ "$@"
