# CI runner capacity fallback

GitHub-hosted runners are the default for every job. This page covers the one
exception: GitHub cannot supply a macOS runner, so a job is cancelled with no
steps and the annotation "The job was not acquired by Runner of type hosted"
([actions/runner-images#15291](https://github.com/actions/runner-images/issues/15291)).
A job that is only still queued does not count, and a test failure is never a
reason to switch runners.

`gh run rerun` keeps the original `runs-on`, so a WarpBuild fallback is a new
`workflow_dispatch` run. The shared router in `djbclark/djbclark-ade`
(`bin/ci-capacity-fallback`; contract `ade-ci-fallback-dispatch/v1` in
`docs/ci-runners.md` section G) decides where one job on one head commit runs,
and it holds the spend approval and budget. Its order is: two hosted attempts; a
local run in an isolated VM, when the job allows one and the router chooses it
(`run_local_isolated_vm`); after a cooldown, one more hosted attempt; then
WarpBuild.

## Eligible jobs

| Workflow | Job that runs in a fallback | `fallback_job` | Local run on a developer Mac |
|---|---|---|---|
| `test.yml` | `tests (macos-latest)` only | `tests-macos` | allowed, see [Local leg](#local-leg) |
| `sdks.yml` | `Swift SDK` only | `swift` | allowed, see [Local leg](#local-leg) |
| `test-boundary.yml` | install-to-purge lifecycle | `lifecycle` | never: it installs and purges a real boundary |

The lifecycle job is a three-row matrix on hosted runners (macOS, Ubuntu 24.04
and Ubuntu 26.04 with `sudo-rs`), with a 45-minute limit. A fallback run keeps
the macOS row alone: the guard job filters the rows, so the Ubuntu rows never
run on WarpBuild. Whether the macOS leg fits the 25-minute fallback limit has not
been measured; a run that does not fit ends at the limit.

Release, signing, publishing and attestation jobs always stay on GitHub-hosted
runners. So does any job with a secret, a deployment environment or a write
permission, any `pull_request_target` job, and every job on `sudo-main`, `main`,
a release branch or a tag. None of these has a local or WarpBuild fallback.

GitHub-hosted Intel macOS (`macos-15-intel`, `macos-26-intel` and the x64
`macos-15-large`, `macos-26-large`, `macos-latest-large`) is not a substitute or
a fallback tier: the evidence the eligible jobs above need is arm64. The router
keys its records on repository, head commit and job, and ignores the runner label
of a job's own records when it decides about that job, so an Intel result
recorded under the same job could be read as the arm64 one. Do not record an
Intel run under these job names.

## Local leg

**Do not take the local leg until
[djbclark-ade PR 1168](https://github.com/djbclark/djbclark-ade/pull/1168) is
deployed on the machine that would run it.** The router and `load-watch` checks
described here come with that pull request (unmerged when this was written), and
a router without it does not enforce them. `dispatch-plan` and the section G
contract come with it too.

This repository provides nothing for a local run: no script and no fixed command
line. The operator runs the repository's own test command for the job in a
checkout whose `HEAD` is the exact head commit, on a named branch that tracks
`origin` (a detached `HEAD` is refused; tracking `origin` does not make a commit
trusted), through `bgrun` (the operator's load-governed runner) with `BG_CI_JOB`
set to the `fallback_job` name:

```bash
BG_CI_PLATFORM=macos BG_CI_JOB=tests-macos bgrun COMMAND
```

- Run locally only a trusted head: the head of a branch in
  `frdminc/sudo-secretspec`, written by someone trusted with the repository.
  Never run the head of a fork pull request. `bgrun` is not isolated: the command
  and its build scripts run on the operator's Mac, under the operator's account.
- Pass the router what it cannot see:
  `ci-capacity-fallback decide ... --dry-run --branch BRANCH --event
  pull_request --attested-not-fork --attested-no-secrets
  --attested-no-environment --attested-read-only` (use the real event;
  `--dry-run` because a live `decide` that allows WarpBuild claims a dispatch,
  see [Dispatch](#dispatch)). It refuses a local run for a head
  not attested as not a fork, for `pull_request_target`, and for a hosted-only
  branch. It checks the branch and event only when you pass them and takes your
  word on fork status; you still check the author.
- Once the job has two recorded `failure` or `cancelled` results or a `slow`
  mark (the next point), `load-watch ci route` answers `wait denied` for a
  detached `HEAD`, for a checked-out branch named `sudo-main`, `main`,
  `release/*` or `release-*`, and for a branch tracking another repository.
  Before that it answers `ci` whatever the branch, and after it a load or memory
  pressure check can still answer `wait load` or `wait pressure`. These checks read only the local
  branch name and its tracking remote, never where the commit came from: a branch
  that tracks nothing passes, and so does a fork pull request's head on a branch
  that tracks `origin`. The fork and author rules above are always yours to check.
- It answers `local 16` only after two recorded `failure` or `cancelled` results
  for the job (test failures included; counted per job, not per head) or one
  `slow` mark (do not set `BG_CI_SLOW=1` for a fallback). `capacity` results
  never open it, so an outage recorded only as `capacity` leaves it closed. Do
  not record a result as anything else to open it.
- `local 16` is not a capacity verdict, and the only local run the router itself
  chooses is an isolated VM (`run_local_isolated_vm`), which `bgrun` is not. Use
  this route only after `decide`, run with the options above, reports
  `hosted_capacity_attempts` of exactly 2 for this head, with action
  `cooldown_wait` or `retry_hosted_final`, and lists nothing in
  `local_ui_prediction.reasons` except `isolated-vm-unavailable` and
  `missing-host-pressure`. At 3 attempts, or once a dispatch is claimed, the
  hosted attempts are used up and the local leg is not the next step. Never pass `--vm-available` for a `bgrun` run.
- `bgrun` takes this route only for a repository in `load-watch` CI mode, and only
  when `load-watch ci route` answers `local 16`.
- Without `BG_CI_JOB`, `bgrun` names the job after the command text, so the
  router cannot match it.
- The result is local evidence for that head. It is not a hosted check, and it
  does not test a `source_sha` merge.
- `bgrun` is not an isolated VM: where you report its result (for example in the
  pull request), label it `local-unisolated-host`, never `local-isolated-vm`. Do
  not record it in the router, which cannot apply that label: `--source local_vm`
  means `local-isolated-vm`, and `load-watch ci record` with `--head` records a
  hosted result unless told otherwise.
- Never run `lifecycle` locally, by any route. The router refuses it
  (`local_allowed = false`), but it matches on repository and job text and is not
  a sandbox: it cannot stop a command run by hand or by another path.

## Dispatch

| Input | In a fallback | Value |
|---|---|---|
| `expected_sha` | required | full 40-hex head of the dispatched branch |
| `runner_label` | required | `warp-macos-26-arm64-6x` |
| `timeout_minutes` | required | 1 to 25; use at most 24 and no more than the router's `recommended_timeout_minutes` |
| `fallback_job` | required | the workflow's one eligible job, from the table above |
| `source_sha` | optional | full 40-hex merge commit of an open pull request for `expected_sha` |

Pass `--duration-min` to `decide` with the limit you will dispatch; without it
the router recommends its default of 10. WarpBuild rounds minutes up, so 24
leaves one minute of setup margin under the single-job cost cap.

Dispatch on the branch whose head needs the check:

```bash
gh workflow run test.yml --repo frdminc/sudo-secretspec --ref BRANCH \
  -f expected_sha=FULL_40_CHARACTER_SHA \
  -f runner_label=warp-macos-26-arm64-6x \
  -f timeout_minutes=24 \
  -f fallback_job=tests-macos
```

To test the pull request's merge instead of the branch head, add
`-f source_sha=MERGE_SHA`. Read the value with:

```bash
gh api -H 'X-GitHub-Api-Version: 2022-11-28' \
  repos/frdminc/sudo-secretspec/pulls/NUMBER --jq .merge_commit_sha
```

Take the command from `ci-capacity-fallback dispatch-plan` (its `--job` sets
`fallback_job`, and `--source-sha` sets `source_sha`; like the router checks
above it comes with djbclark-ade PR 1168). It runs nothing and authorizes no
spend, so run it before a live `decide`, which does the claiming below: it
refuses a branch, label, job or time limit the opt-in list does not allow.

Neither `decide` nor `dispatch-plan` checks that the branch has these inputs, so
check that first. A `decide` without `--dry-run` that allows the spend claims the
dispatch even if the branch lacks them. When GitHub then rejects the dispatch,
the claim and its estimated cost stay for that head and job. A claim has no
expiry and the CLI has no command that releases one: a later `decide` for the
same head and job answers `noop_already_dispatched`, so a stuck claim needs a new
head. A WarpBuild dispatch picked by hand from `present_options` records no
claim, so nothing there limits repeats: apply the concurrency limit and the
spend cap yourself.

`scripts/ci-fallback-guard.sh` refuses the run unless the branch still points at
`expected_sha`, the label is the approved one, the time limit is 1 to 25 minutes,
`fallback_job` names this workflow's eligible job and any `source_sha` passes the
check below. Tags, `sudo-main`, `main` and release branches are refused.

With every input empty, a manual run behaves as an ordinary hosted run. Setting
only some of the required inputs, or `source_sha` without them, fails the run.

## Concurrency limit

At most three macOS fallback jobs run on WarpBuild at once from this
repository's workflows: one for each eligible job. Each of the three has a
job-level `concurrency` group that, when the guard has accepted a fallback, is
one fixed name for the whole repository (`warp-macos-fallback-<fallback_job>`).
Every other run gets a group of its own, so the limit never makes ordinary runs
wait for or cancel each other.

A second fallback of the same job waits as pending. With `queue: max` and
`cancel-in-progress: false`, GitHub lets up to 100 wait, starts them in the
order they began waiting (it does not guarantee that order) and cancels any
beyond 100. Without `queue: max`, a newer one would cancel the one already
waiting. A waiting job keeps the commit the guard accepted, even if the branch
or pull request moves meanwhile, so cancel a run that is no longer wanted.
Expect a job that holds the slot to keep it while it waits for a runner, which
`timeout-minutes` does not limit; cancel a stuck run to free the slot.

What the limit does not cover:

- It allows one job of each type, not three of one type: two `swift` fallbacks
  never run together, even when nothing else is running.
- Other repositories in the same WarpBuild runner group, or on the same
  WarpBuild account. A concurrency group covers one repository.
- Branches without this change. A dispatched run, or a rerun of one, uses the
  workflow files of its own commit.
- Fork pull requests, which bring their own workflow files, and workflows edited
  on a branch. Either can name the runner without the group, or use the group's
  name to hold a slot or to cancel the job that has it.
- The WarpBuild account itself: the limit lives only in these workflow files.

actionlint 1.7.12 rejects `queue`
([rhysd/actionlint#657](https://github.com/rhysd/actionlint/issues/657));
`.github/actionlint.yaml` ignores that one message in these three files.

## Repository and organization settings

The guard only covers dispatched runs. A pull request from a fork brings its own
workflow files and can name any runner label the repository can reach, so the
settings are what keep the paid runners from outside contributors:

- Actions, fork pull request workflows: require approval for **all external
  contributors**. Read a fork pull request's `.github/` diff before approving it.
- Limit WarpBuild's runner group to the repositories that need it, and set a
  spend cap, and a concurrency cap where WarpBuild offers one, in the WarpBuild
  console.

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
- A run that sets `runner_label` skips every job except the guard job and, when
  the guard accepts it, the fallback job. GitHub reports a skipped job as
  successful, even for a required check, on the same commit as the hosted run.
  Read the pull request's required checks from the hosted run, never from a
  fallback run.
- So that a skipped job does not carry its ordinary check name, every job name
  except a guard job's holds an expression. GitHub shows a skipped job's name as
  the raw expression text, also in ordinary runs that skip it (a docs-only or
  `Release ` pull request), so a required check named after such a job would stay
  pending there. The guard jobs (`Classify changes`, `Choose Swift runner`,
  `Choose runner`) keep their names.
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
