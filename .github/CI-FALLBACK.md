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

| Workflow | Job that runs in a fallback | Local run on a developer Mac |
|---|---|---|
| `test.yml` | `tests (macos-latest)` only | router decides |
| `sdks.yml` | `Swift SDK` only | router decides |
| `test-boundary.yml` | install-to-purge lifecycle | never: it installs and purges a real boundary |

Release, signing, publishing and attestation jobs always stay on GitHub-hosted
runners. So does any job with a secret, a deployment environment or a write
permission.

## Dispatch

All three inputs together, on the branch whose head needs the check:

```bash
gh workflow run test.yml --repo frdminc/sudo-secretspec --ref BRANCH \
  -f expected_sha=FULL_40_CHARACTER_SHA \
  -f runner_label=warp-macos-26-arm64-6x \
  -f timeout_minutes=25
```

Take the command from `ci-capacity-fallback dispatch-plan`, after the router has
allowed the spend. `scripts/ci-fallback-guard.sh` refuses the run unless the
branch still points at `expected_sha`, the label is the approved one and the
time limit is 1 to 25 minutes. Tags, `sudo-main`, `main` and release branches
are refused.

With all three inputs empty, a manual run behaves as an ordinary hosted run.

## Repository and organization settings

The guard only covers dispatched runs. A pull request from a fork brings its own
workflow files and can name any runner label the repository can reach, so the
settings are what keep the paid runners from outside contributors:

- Actions, fork pull request workflows: require approval for **all external
  contributors**. Read a fork pull request's `.github/` diff before approving it.
- Limit WarpBuild's runner group to the repositories that need it, and set a
  spend and concurrency cap in the WarpBuild console.

## What the result proves

- The run tests the branch head. A `pull_request` run tests the merge of that
  head into its base, so update the branch first if the base has moved.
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
