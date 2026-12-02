#!/usr/bin/env bash
# Guard for a runner-capacity fallback run (.github/CI-FALLBACK.md; contract
# version 1 of djbclark-ade docs/ci-runners.md section G, plus fallback_job and
# source_sha).
#
# Reads EVENT, REF_TYPE, REF_NAME, RUN_SHA, ELIGIBLE_JOB (fixed in the workflow)
# and the dispatch inputs EXPECTED_SHA, RUNNER_LABEL, TIMEOUT_MINUTES,
# FALLBACK_JOB and the optional SOURCE_SHA. Writes runner=, minutes= and source=
# to GITHUB_OUTPUT: all empty for an ordinary run; runner and minutes set for an
# accepted fallback, and source set when a proven SOURCE_SHA was given. Anything
# else fails the job.
#
# Checking SOURCE_SHA calls gh api, which needs GH_TOKEN (contents: read) and
# GITHUB_REPOSITORY.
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

if [[ -z "${EXPECTED_SHA:-}${RUNNER_LABEL:-}${TIMEOUT_MINUTES:-}${FALLBACK_JOB:-}${SOURCE_SHA:-}" ]]; then
  printf 'runner=\nminutes=\nsource=\n' >>"$GITHUB_OUTPUT"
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
[[ -n "${ELIGIBLE_JOB:-}" && "${FALLBACK_JOB:-}" == "$ELIGIBLE_JOB" ]] ||
  refuse "fallback_job is not this workflow's eligible job"

# source_sha makes the fallback job test a merge instead of the branch head. Only
# GitHub's own merge commit for an open pull request of that head qualifies.
if [[ -n "${SOURCE_SHA:-}" ]]; then
  [[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]] || refuse "source_sha must be a full commit SHA"
  [[ -n "${GITHUB_REPOSITORY:-}" ]] || refuse "the repository is unknown"
  # Pinned: REST API version 2026-03-10 drops merge_commit_sha. gh's own error
  # text can repeat the request path, which holds an input, so it is discarded.
  api=(gh api -H "X-GitHub-Api-Version: 2022-11-28")

  parents="$("${api[@]}" "repos/$GITHUB_REPOSITORY/commits/$SOURCE_SHA" \
    --jq '[.parents[].sha] | join(" ")' 2>/dev/null)" || refuse "cannot read the source_sha commit"
  read -r first second rest <<<"$parents"
  [[ -n "$first" && "$second" == "$EXPECTED_SHA" && -z "$rest" ]] ||
    refuse "source_sha must have two parents, the second being expected_sha"

  pulls="$("${api[@]}" "repos/$GITHUB_REPOSITORY/commits/$EXPECTED_SHA/pulls?per_page=100" \
    --jq '.[] | [.state, .head.sha, (.head.repo.full_name // "-"), (.base.repo.full_name // "-"), (.merge_commit_sha // "-")] | join(" ")' \
    2>/dev/null)" || refuse "cannot list the pull requests of expected_sha"
  proven=
  while read -r state head head_repo base_repo merge; do
    if [[ "$state" == open && "$head" == "$EXPECTED_SHA" && "$merge" == "$SOURCE_SHA" &&
      "$head_repo" == "$GITHUB_REPOSITORY" && "$base_repo" == "$GITHUB_REPOSITORY" ]]; then
      proven=yes
    fi
  done <<<"$pulls"
  [[ -n "$proven" ]] ||
    refuse "source_sha is not the merge commit of an open pull request here for expected_sha"
fi

printf 'runner=%s\nminutes=%s\nsource=%s\n' "$RUNNER_LABEL" "$TIMEOUT_MINUTES" "${SOURCE_SHA:-}" >>"$GITHUB_OUTPUT"
