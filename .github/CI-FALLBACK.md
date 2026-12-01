# CI runner capacity fallback

GitHub-hosted runners are the default for every job. This page covers the one
exception: GitHub cannot supply a macOS runner, so a job is cancelled with no
steps and the annotation "The job was not acquired by Runner of type hosted",
or it stays queued past the router's threshold
([actions/runner-images#15291](https://github.com/actions/runner-images/issues/15291)).
A test failure is never a reason to switch runners.

`gh run rerun` keeps the original `runs-on`, so a fallback is a new
`workflow_dispatch` run. The shared router in `djbclark/djbclark-ade`
(`bin/ci-capacity-fallback`, `docs/ci-runners.md`) decides when to retry, run
locally or use WarpBuild, and it holds the spend approval and budget.

## Eligible jobs

| Workflow | Job that runs in a fallback | `fallback_job` | Local run on a developer Mac |
|---|---|---|---|
| `test.yml` | `tests (macos-latest)` only | `tests-macos` | router decides |
| `sdks.yml` | `Swift SDK` only | `swift` | router decides |
| `test-boundary.yml` | install-to-purge lifecycle | `lifecycle` | never: it installs and purges a real boundary |

Release, signing, publishing and attestation jobs always stay on GitHub-hosted
runners. So does any job with a secret, a deployment environment or a write
permission.

## Dispatch

| Input | In a fallback | Value |
|---|---|---|
| `expected_sha` | required | full 40-hex head of the dispatched branch |
| `runner_label` | required | `warp-macos-26-arm64-6x` |
| `timeout_minutes` | required | 1 to 25 |
| `fallback_job` | required | the workflow's one eligible job, from the table above |
| `source_sha` | optional | full 40-hex merge commit of an open pull request for `expected_sha` |

Dispatch on the branch whose head needs the check:

```bash
gh workflow run test.yml --repo frdminc/sudo-secretspec --ref BRANCH \
  -f expected_sha=FULL_40_CHARACTER_SHA \
  -f runner_label=warp-macos-26-arm64-6x \
  -f timeout_minutes=25 \
  -f fallback_job=tests-macos
```

To test the pull request's merge instead of the branch head, add
`-f source_sha=MERGE_SHA`. Read the value with:

```bash
gh api -H 'X-GitHub-Api-Version: 2022-11-28' \
  repos/frdminc/sudo-secretspec/pulls/NUMBER --jq .merge_commit_sha
```

Take the command from `ci-capacity-fallback dispatch-plan` (its `--job` sets
`fallback_job`, and `--source-sha` sets `source_sha`), after the router has
allowed the spend. `scripts/ci-fallback-guard.sh` refuses the run unless the
branch still points at
`expected_sha`, the label is the approved one, the time limit is 1 to 25 minutes,
`fallback_job` names this workflow's eligible job and any `source_sha` passes the
check below. Tags, `sudo-main`, `main` and release branches are refused.

With every input empty, a manual run behaves as an ordinary hosted run. Setting
only some of the required inputs, or `source_sha` without them, fails the run.

## Repository and organization settings

The guard only covers dispatched runs. A pull request from a fork brings its own
workflow files and can name any runner label the repository can reach, so the
settings are what keep the paid runners from outside contributors:

- Actions, fork pull request workflows: require approval for **all external
  contributors**. Read a fork pull request's `.github/` diff before approving it.
- Limit WarpBuild's runner group to the repositories that need it, and set a
  spend and concurrency cap in the WarpBuild console.

## What the result proves

Without `source_sha`, the fallback job tests the branch head. A `pull_request`
run tests the merge of that head into its base.

With `source_sha`, the fallback job checks out that commit. The guard first asks
the GitHub API, using the job's `GITHUB_TOKEN` (no permission beyond
`contents: read`), and refuses on any failed call unless:

- the commit has exactly two parents and the second is `expected_sha`; and
- it is the `merge_commit_sha` of an open pull request whose head is
  `expected_sha`, with both the head and the base in this repository.

So the tested tree is a merge GitHub made for that pull request. It does not
prove that the first parent is still the tip of the base branch, or that the
cancelled hosted run had the same merge commit: GitHub makes the merge after the
fact and the base can move. Update the branch if the base has changed in a way
that matters. A pull request without a merge commit, for example a new one with
conflicts, cannot use `source_sha`.

The workflow file, the guard and the scripts it runs always come from the
dispatched branch. Only the fallback job's checkout moves to `source_sha`, and
the run stays attached to the branch head.

Also:

- The check name ends in `[warp fallback]`. It does not turn the cancelled
  hosted check green; link the fallback run from the pull request.
- The branch must already contain these inputs. Merge or rebase `sudo-main`
  into an older branch first, which gives it a new head.
- Fallback runs do not write the Rust build cache.

## Keeping macOS demand down

- A new push to a pull request cancels that pull request's superseded runs in
  the workflows with macOS jobs, except `sudo-release.yml`. Pushes, tags,
  manual runs and releases are never cancelled by a later run.
- `test.yml` drops its macOS row, and `sdks.yml` skips the Swift job, when a
  pull request only touches paths listed in `scripts/ci-macos-needed.sh`. The
  Linux jobs still run. Add a path there only when neither macOS job builds or
  reads it.
