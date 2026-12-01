#!/usr/bin/env bash
# Guard for a runner-capacity fallback run (.github/CI-FALLBACK.md; contract
# version 1 of djbclark-ade docs/ci-runners.md section G).
#
# Reads EVENT, REF_TYPE, REF_NAME, RUN_SHA and the three dispatch inputs
# EXPECTED_SHA, RUNNER_LABEL and TIMEOUT_MINUTES. Writes runner= and minutes=
# to GITHUB_OUTPUT: both empty for an ordinary run, both set for an accepted
# fallback. Anything else fails the job.
#
# An ordinary run is recognised by its empty inputs, never by the event name:
# a workflow called from a dispatched Pre-release run also reports
# workflow_dispatch.
set -euo pipefail

# Fixed messages only: input values are never echoed into the log.
refuse() {
  echo "::error::capacity fallback refused: $1" >&2
  exit 1
}

if [[ -z "${EXPECTED_SHA:-}${RUNNER_LABEL:-}${TIMEOUT_MINUTES:-}" ]]; then
  printf 'runner=\nminutes=\n' >>"$GITHUB_OUTPUT"
  exit 0
fi

[[ "${EVENT:-}" == workflow_dispatch ]] || refuse "only workflow_dispatch may choose a runner"
[[ "${REF_TYPE:-}" == branch ]] || refuse "tags stay on GitHub-hosted runners"
case "${REF_NAME:-}" in
  # A job holds a cache token. On a default branch what it writes is restored by
  # every other run, tag builds included, so a third-party runner never gets one.
  sudo-main | main) refuse "default branches stay on GitHub-hosted runners" ;;
  release/* | release-*) refuse "release branches stay on GitHub-hosted runners" ;;
esac
[[ "${EXPECTED_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || refuse "expected_sha must be a full commit SHA"
[[ "$EXPECTED_SHA" == "${RUN_SHA:-}" ]] || refuse "the branch no longer points at expected_sha"
# The only approved paid runner.
[[ "${RUNNER_LABEL:-}" == warp-macos-26-arm64-6x ]] || refuse "runner_label is not allowed"
# 25 minutes of this runner is the router's USD 2.00 single-job cap.
[[ "${TIMEOUT_MINUTES:-}" =~ ^[1-9][0-9]?$ ]] || refuse "timeout_minutes must be 1..25"
((TIMEOUT_MINUTES <= 25)) || refuse "timeout_minutes must be 1..25"

printf 'runner=%s\nminutes=%s\n' "$RUNNER_LABEL" "$TIMEOUT_MINUTES" >>"$GITHUB_OUTPUT"
