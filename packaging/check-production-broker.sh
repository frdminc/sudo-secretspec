#!/usr/bin/env bash
# Match raw bytes without writing binary content into the release log.
set -eu
if LC_ALL=C grep -aFq 'sudo-secretspec-test' "${1:?binary}"; then
  echo 'release binary contains the test-boundary layout' >&2
  exit 1
else
  status=$?
  [[ $status -eq 1 ]] || exit "$status"
fi
