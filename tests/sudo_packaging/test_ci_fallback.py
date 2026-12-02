"""The runner-capacity fallback: dispatch guard, macOS skip list and workflow wiring."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "scripts/ci-fallback-guard.sh"
NEEDED = ROOT / "scripts/ci-macos-needed.sh"
WORKFLOWS = ROOT / ".github/workflows"
RUNNER = "warp-macos-26-arm64-6x"
SHA = "0123456789abcdef0123456789abcdef01234567"
BASE = "b" * 40
MERGE = "a" * 40
REPO = "owner/repo"
API_VERSION = "X-GitHub-Api-Version: 2022-11-28"
COMMIT_PATH = f"repos/{REPO}/commits/{MERGE}"
PULLS_PATH = f"repos/{REPO}/commits/{SHA}/pulls?per_page=100"
# Workflow file: (job that runs the guard, job that may fall back, its eligible id).
ELIGIBLE = {
    "test.yml": ("changes", "tests", "tests-macos"),
    "sdks.yml": ("changes", "swift", "swift"),
    "test-boundary.yml": ("guard", "lifecycle", "lifecycle"),
}

if not GUARD.is_file():
    pytest.skip("checkout without the CI scripts", allow_module_level=True)

FALLBACK = {
    "EVENT": "workflow_dispatch",
    "REF_TYPE": "branch",
    "REF_NAME": "fix/something",
    "RUN_SHA": SHA,
    "EXPECTED_SHA": SHA,
    "RUNNER_LABEL": RUNNER,
    "TIMEOUT_MINUTES": "25",
    "FALLBACK_JOB": "tests-macos",
    "ELIGIBLE_JOB": "tests-macos",
}

# Stands in for gh: logs its arguments, answers the paths it was given by running
# the real jq filter over them, and fails like gh (path in stderr) for the rest.
GH_STUB = """
import json, os, subprocess, sys
args = sys.argv[1:]
with open(os.environ["GH_STUB_LOG"], "a") as log:
    print(json.dumps(args), file=log)
assert args[:2] == ["api", "-H"] and args[4] == "--jq", args
path, query = args[3], args[5]
responses = json.loads(os.environ["GH_STUB_RESPONSES"])
if path not in responses:
    sys.exit("gh: Not Found (HTTP 404) " + path)
done = subprocess.run(["jq", "-r", query], input=json.dumps(responses[path]), text=True)
sys.exit(done.returncode)
"""


def guard(tmp_path, responses=None, **env):
    out = tmp_path / "out"
    out.write_text("")
    # Always shadow gh: no test may reach the network.
    stub = tmp_path / "bin" / "gh"
    stub.parent.mkdir(exist_ok=True)
    stub.write_text(f"#!{sys.executable}\n{GH_STUB}")
    stub.chmod(0o755)
    done = subprocess.run(
        ["bash", str(GUARD)],
        env={
            "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(out),
            "GH_STUB_LOG": str(tmp_path / "gh.log"),
            "GH_STUB_RESPONSES": json.dumps(responses or {}),
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    return done, out.read_text()


def gh_calls(tmp_path):
    log = tmp_path / "gh.log"
    return (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )


def commit(*parents):
    return {"sha": MERGE, "parents": [{"sha": parent} for parent in parents]}


def pull(**change):
    return {
        "state": "open",
        "head": {"sha": SHA, "repo": {"full_name": REPO}},
        "base": {"repo": {"full_name": REPO}},
        "merge_commit_sha": MERGE,
        **change,
    }


def source_guard(tmp_path, responses, **change):
    if shutil.which("jq") is None:
        pytest.skip("jq is not installed")
    env = {**FALLBACK, "SOURCE_SHA": MERGE, "GITHUB_REPOSITORY": REPO, **change}
    return guard(tmp_path, responses, **env)


@pytest.mark.parametrize("event", ["pull_request", "push", "workflow_dispatch"])
def test_ordinary_run_selects_no_runner(tmp_path, event):
    # workflow_dispatch included: Pre-release calls these workflows from a dispatch.
    done, out = guard(
        tmp_path,
        EVENT=event,
        REF_TYPE="branch",
        REF_NAME="sudo-main",
        RUN_SHA=SHA,
        EXPECTED_SHA="",
        RUNNER_LABEL="",
        TIMEOUT_MINUTES="",
        FALLBACK_JOB="",
        SOURCE_SHA="",
        ELIGIBLE_JOB="tests-macos",
    )
    assert done.returncode == 0, done.stderr
    assert out == "runner=\nminutes=\nsource=\n"
    assert gh_calls(tmp_path) == []


def test_accepted_fallback(tmp_path):
    done, out = guard(tmp_path, **FALLBACK)
    assert done.returncode == 0, done.stderr
    assert out == f"runner={RUNNER}\nminutes=25\nsource=\n"
    assert gh_calls(tmp_path) == []


@pytest.mark.parametrize(
    "name",
    ["EXPECTED_SHA", "RUNNER_LABEL", "TIMEOUT_MINUTES", "FALLBACK_JOB", "SOURCE_SHA"],
)
def test_one_input_alone_is_refused(tmp_path, name):
    inputs = {**FALLBACK, "SOURCE_SHA": MERGE}
    done, out = guard(
        tmp_path,
        EVENT="workflow_dispatch",
        REF_TYPE="branch",
        REF_NAME="fix/something",
        RUN_SHA=SHA,
        ELIGIBLE_JOB="tests-macos",
        GITHUB_REPOSITORY=REPO,
        **{name: inputs[name]},
    )
    assert done.returncode == 1
    assert out == ""
    assert "capacity fallback refused" in done.stderr
    assert gh_calls(tmp_path) == []


@pytest.mark.parametrize(
    "change",
    [
        {"EVENT": "pull_request"},
        {"EVENT": "push"},
        {"REF_TYPE": "tag"},
        {"REF_NAME": "release/1.0"},
        {"REF_NAME": "release-1.0"},
        {"REF_NAME": "sudo-main"},
        {"REF_NAME": "main"},
        {"EXPECTED_SHA": ""},
        {"EXPECTED_SHA": SHA[:12]},
        {"RUN_SHA": "f" * 40},
        {"RUNNER_LABEL": ""},
        {"RUNNER_LABEL": "warp-macos-26-arm64-12x"},
        {"RUNNER_LABEL": f"{RUNNER}\nrunner=self-hosted"},
        {"TIMEOUT_MINUTES": ""},
        {"TIMEOUT_MINUTES": "0"},
        {"TIMEOUT_MINUTES": "26"},
        {"TIMEOUT_MINUTES": "360"},
        {"TIMEOUT_MINUTES": "08"},
        {"TIMEOUT_MINUTES": "a[$(id)]"},
        {"FALLBACK_JOB": ""},
        {"FALLBACK_JOB": "swift"},
        {"FALLBACK_JOB": "tests"},
        {"FALLBACK_JOB": "*"},
        {"FALLBACK_JOB": "tests-macos\nrunner=self-hosted"},
        {"ELIGIBLE_JOB": ""},
        {"ELIGIBLE_JOB": "", "FALLBACK_JOB": ""},
    ],
)
def test_refused_fallback_selects_nothing(tmp_path, change):
    done, out = guard(tmp_path, **{**FALLBACK, **change})
    assert done.returncode == 1
    assert out == ""
    assert "capacity fallback refused" in done.stderr
    assert gh_calls(tmp_path) == []


@pytest.mark.parametrize(
    "others",
    [
        [],
        [pull(state="closed")],
        [pull(merge_commit_sha=BASE), pull(head={"sha": BASE, "repo": None})],
    ],
)
def test_accepted_source_commit(tmp_path, others):
    responses = {COMMIT_PATH: commit(BASE, SHA), PULLS_PATH: [*others, pull()]}
    done, out = source_guard(tmp_path, responses)
    assert done.returncode == 0, done.stderr
    assert out == f"runner={RUNNER}\nminutes=25\nsource={MERGE}\n"
    calls = gh_calls(tmp_path)
    assert [call[3] for call in calls] == [COMMIT_PATH, PULLS_PATH]
    # merge_commit_sha is missing from newer REST API versions.
    assert all(call[2] == API_VERSION for call in calls)


@pytest.mark.parametrize(
    "responses",
    [
        pytest.param({PULLS_PATH: [pull()]}, id="commit-api-fails"),
        pytest.param({COMMIT_PATH: commit(BASE, SHA)}, id="pulls-api-fails"),
        pytest.param(
            {COMMIT_PATH: {"message": "no"}, PULLS_PATH: [pull()]},
            id="commit-unreadable",
        ),
        pytest.param(
            {COMMIT_PATH: commit(BASE, SHA), PULLS_PATH: {"message": "no"}},
            id="pulls-unreadable",
        ),
        *[
            pytest.param({COMMIT_PATH: commit(*parents), PULLS_PATH: [pull()]}, id=name)
            for name, parents in [
                ("no-parent", ()),
                ("one-parent", (SHA,)),
                ("three-parents", (BASE, SHA, BASE)),
                ("head-is-first-parent", (SHA, BASE)),
                ("other-head", (BASE, "c" * 40)),
            ]
        ],
        *[
            pytest.param({COMMIT_PATH: commit(BASE, SHA), PULLS_PATH: pulls}, id=name)
            for name, pulls in [
                ("no-pull-request", []),
                ("closed", [pull(state="closed")]),
                ("head-moved", [pull(head={"sha": BASE, "repo": {"full_name": REPO}})]),
                (
                    "fork-head",
                    [pull(head={"sha": SHA, "repo": {"full_name": "other/repo"}})],
                ),
                ("deleted-head", [pull(head={"sha": SHA, "repo": None})]),
                ("other-base", [pull(base={"repo": {"full_name": "upstream/repo"}})]),
                ("other-merge", [pull(merge_commit_sha=BASE)]),
                ("no-merge", [pull(merge_commit_sha=None)]),
                (
                    "split-across-two",
                    [pull(merge_commit_sha=BASE), pull(state="closed")],
                ),
            ]
        ],
    ],
)
def test_refused_source_commit(tmp_path, responses):
    done, out = source_guard(tmp_path, responses)
    assert done.returncode == 1
    assert out == ""
    assert "capacity fallback refused" in done.stderr
    assert MERGE not in done.stdout + done.stderr
    assert SHA not in done.stdout + done.stderr


@pytest.mark.parametrize(
    "change",
    [
        {"SOURCE_SHA": MERGE[:12]},
        {"SOURCE_SHA": MERGE.upper()},
        {"SOURCE_SHA": "refs/pull/1/merge"},
        {"SOURCE_SHA": f"{MERGE}\nrunner=self-hosted"},
        {"GITHUB_REPOSITORY": ""},
        {"EXPECTED_SHA": ""},
        {"FALLBACK_JOB": ""},
        {"REF_NAME": "sudo-main"},
        {"EVENT": "pull_request"},
    ],
)
def test_source_commit_refused_before_any_api_call(tmp_path, change):
    responses = {COMMIT_PATH: commit(BASE, SHA), PULLS_PATH: [pull()]}
    done, out = source_guard(tmp_path, responses, **change)
    assert done.returncode == 1
    assert out == ""
    assert "capacity fallback refused" in done.stderr
    assert gh_calls(tmp_path) == []


def git(repo, *args):
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            *args,
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def needed(tmp_path, changes, moves=()):
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    for source, _ in moves:
        (repo / source).parent.mkdir(parents=True, exist_ok=True)
        (repo / source).write_text("moved content\n" * 20)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    for name in changes:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("x\n")
    for source, target in moves:
        (repo / target).parent.mkdir(parents=True, exist_ok=True)
        git(repo, "mv", source, target)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "head")
    head = git(repo, "rev-parse", "HEAD")
    return subprocess.run(
        ["bash", str(NEEDED), base, head],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.mark.parametrize(
    "changes",
    [
        [
            "CHANGELOG.md",
            "skills/secretspec/scripts/a.py",
            "tests/sudo_postinstall/test_a.py",
        ],
        ["packaging/release.py", "justfile", ".github/workflows/sudo-release.yml"],
        ["sudo-secretspec-cli/src/main.rs", "nix/module.nix"],
        ["docs/a name with spaces.ts"],
    ],
)
def test_macos_skipped_for_unrelated_paths(tmp_path, changes):
    assert needed(tmp_path, changes) == "false"


@pytest.mark.parametrize(
    "changes",
    [
        ["Cargo.toml"],
        ["Cargo.lock"],
        ["secretspec/src/lib.rs"],
        ["secretspec-swift/Sources/a.swift"],
        ["conformance/fixtures/a/secretspec.toml"],
        ["docs/public/schema/a.json"],
        [".github/workflows/test.yml"],
        [".github/workflows/sdks.yml"],
        ["scripts/ci-macos-needed.sh"],
        ["a-new-directory/file"],
        ["conformance/fixtures/new/README.md"],
        ["secretspec-ipc/tests/fixtures/a.md"],
        ["schema/ipc/v1/README.md"],
        ["packaging/release.py", "secretspec-ipc/src/lib.rs"],
        ["docs/ünïcode.md", "secretspec/ünïcode.rs"],
        [],
    ],
)
def test_macos_kept(tmp_path, changes):
    assert needed(tmp_path, changes) == "true"


def test_move_into_skipped_directory_keeps_macos(tmp_path):
    assert needed(tmp_path, [], moves=[("secretspec/src/a.rs", "docs/a.rs")]) == "true"


def test_macos_kept_when_diff_fails(tmp_path):
    done = subprocess.run(
        ["bash", str(NEEDED), "0" * 40, "1" * 40],
        check=False,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={
            "PATH": os.environ["PATH"],
            "GIT_CEILING_DIRECTORIES": str(tmp_path.parent),
        },
    )
    assert done.returncode == 0
    assert done.stdout.strip() == "true"


def workflow(name):
    path = WORKFLOWS / name
    # scripts/github-ci-run removes other workflows from its overlay commits.
    if not path.is_file():
        pytest.skip(f"{name} is not in this checkout")
    return path.read_text()


def job_blocks(text):
    # Every two-space key under jobs: starts a job, however it is spelled.
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(
        r"^  ([^\s#][^\n]*?):[ \t]*(?:#[^\n]*)?\n", body, flags=re.MULTILINE
    )
    return dict(zip(parts[1::2], parts[2::2]))


@pytest.mark.parametrize("name", ELIGIBLE)
def test_fallback_job_and_source_wiring(name):
    text = workflow(name)
    guard_job, fallback_job, job_id = ELIGIBLE[name]
    jobs = job_blocks(text)
    for new_input in ("fallback_job", "source_sha"):
        assert re.search(
            rf"^      {new_input}:\n        description: .+\n        required: false\n        type: string\n",
            text,
            re.MULTILINE,
        )
    for line in (
        "source: ${{ steps.fallback.outputs.source }}",
        "FALLBACK_JOB: ${{ inputs.fallback_job }}",
        "SOURCE_SHA: ${{ inputs.source_sha }}",
        "GH_TOKEN: ${{ github.token }}",
    ):
        assert line in jobs[guard_job]
    # The eligible id is fixed by the workflow, never taken from an input.
    assert re.findall(r"^\s*ELIGIBLE_JOB: (.+)$", text, re.MULTILINE) == [job_id]
    assert f"ELIGIBLE_JOB: {job_id}\n" in jobs[guard_job]
    # Only the fallback job tests the proven merge; the guard keeps the dispatched ref.
    ref = f"ref: ${{{{ needs.{guard_job}.outputs.source || github.sha }}}}"
    assert re.findall(r"^\s*(ref: .+)$", text, re.MULTILINE) == [ref]
    first_step = re.split(
        r"\n *- ", jobs[fallback_job].split("uses: actions/checkout@", 1)[1]
    )[0]
    assert ref in first_step
    # Reusable-workflow callers grant contents: read, so nothing more may be asked.
    assert text.count("permissions:") == 1
    assert "\npermissions:\n  contents: read\n\n" in text


@pytest.mark.parametrize("name", ELIGIBLE)
def test_fallback_workflows_go_through_the_guard(name):
    text = workflow(name)
    for line in (
        "EXPECTED_SHA: ${{ inputs.expected_sha }}",
        "RUNNER_LABEL: ${{ inputs.runner_label }}",
        "TIMEOUT_MINUTES: ${{ inputs.timeout_minutes }}",
        "run: bash scripts/ci-fallback-guard.sh",
    ):
        assert line in text
    # Only the guard's output may pick a runner, never the raw input.
    for runs_on in re.findall(r"^\s*runs-on:\s*(.+)$", text, re.MULTILINE):
        assert "inputs." not in runs_on
        if "outputs.runner" in runs_on:
            assert re.search(r"needs\.(changes|guard)\.outputs\.runner \|\|", runs_on)
    assert "secrets." not in text
    assert "environment:" not in text
    assert not re.search(r"^\s*[a-z-]+: write$", text, re.MULTILINE)


@pytest.mark.parametrize("name", ELIGIBLE)
def test_skipped_jobs_do_not_report_under_their_ordinary_names(name):
    # A skipped job reports success on the dispatched head. GitHub leaves a skipped
    # job's name unevaluated, so an expression in it keeps it off the ordinary check.
    guard_job = ELIGIBLE[name][0]
    suffix = (
        rf"\$\{{\{{ (inputs\.runner_label|needs\.{guard_job}\.outputs\.runner)"
        r" && ' \[warp fallback\]' \|\| '' \}\}$"
    )
    for job, block in job_blocks(workflow(name)).items():
        if job == guard_job:
            continue
        found = re.search(r"^    name: (.+)$", block, re.MULTILINE)
        assert found, job
        assert re.search(suffix, found[1]), job


def test_only_the_three_eligible_jobs_can_take_the_guards_runner():
    takers = set()
    for name in ELIGIBLE:
        for job, block in job_blocks(workflow(name)).items():
            runs_on = re.findall(r"^    runs-on:(.*)$", block, re.MULTILINE)
            assert len(runs_on) == 1, (name, job)
            # Anything but a plain hosted label counts, so an unfamiliar spelling fails.
            if runs_on[0].strip() not in ("ubuntu-latest", "windows-latest"):
                takers.add((name, job))
    assert takers == {(name, jobs[1]) for name, jobs in ELIGIBLE.items()}


@pytest.mark.parametrize("name", ELIGIBLE)
def test_fallback_job_has_one_repository_wide_slot(name):
    # At most one running job per group: a fixed name per eligible job caps the
    # fallbacks at three. Any other run must get a group no other job can share.
    guard_job, fallback_job, job_id = ELIGIBLE[name]
    text = workflow(name)
    block = job_blocks(text)[fallback_job]
    runner = f"needs.{guard_job}.outputs.runner"
    assert re.search(
        rf"^    runs-on: \$\{{\{{ {re.escape(runner)} \|\| [^}}]+\}}\}}$",
        block,
        re.MULTILINE,
    )
    found = re.findall(r"^    concurrency:\n((?:      .*\n)+)", block, re.MULTILINE)
    fixed = f"'warp-macos-fallback-{job_id}'"
    own = f"format('hosted-{job_id}-{{0}}-{{1}}', github.run_id, strategy.job-index)"
    group = f"      group: ${{{{ {runner} && {fixed} || {own} }}}}\n"
    # single, the default queue, would cancel an older pending fallback.
    assert found == [group + "      cancel-in-progress: false\n      queue: max\n"]
    # Nothing else in the file may join, and so hold or cancel, the slot.
    assert text.count("warp-macos-fallback-") == 1


def test_job_blocks_finds_every_job_key():
    text = 'on: push\njobs:\n  a:\n    x: 1\n  Lint:\n    y: 2\n  b-c: # note\n  # comment:\n  "d":\n    z: 3\n'
    assert list(job_blocks(text)) == ["a", "Lint", "b-c", '"d"']


def test_only_the_three_test_workflows_accept_a_runner():
    others = [
        path.name
        for path in sorted(WORKFLOWS.glob("*.yml"))
        if path.name not in ELIGIBLE
        and ("runner_label" in path.read_text() or "warp-" in path.read_text())
    ]
    # linux-ci.yml belongs to the ci/base overlay, not to this contract.
    assert [name for name in others if name != "linux-ci.yml"] == []


@pytest.mark.parametrize(
    "name",
    [
        "dotnet-package.yml",
        "ffi-build.yml",
        "go-embed.yml",
        "jvm-package.yml",
        "node-addon.yml",
        "php-ext.yml",
        "python-wheels.yml",
        "ruby-gems.yml",
        "swift-package.yml",
        "sdks.yml",
        "test.yml",
        "test-boundary.yml",
    ],
)
def test_only_pull_request_runs_are_cancelled(name):
    text = workflow(name)
    block = re.search(
        r"^concurrency:\n  group: (.+)\n  cancel-in-progress: (.+)\n",
        text,
        re.MULTILINE,
    )
    assert block, name
    assert (
        "github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id"
        in block[1]
    )
    assert block[2] == "${{ github.event_name == 'pull_request' }}"
    # Only the workflows with a fallback job separate their groups by it.
    assert block[1].endswith("-${{ inputs.fallback_job }}") == (name in ELIGIBLE)
    assert ("fallback_job" in block[1]) == (name in ELIGIBLE)


def lifecycle_rows(tmp_path, fallback_runner):
    """Run the guard's row-choosing step the way the workflow does and return its rows."""
    if shutil.which("jq") is None:
        pytest.skip("jq is not installed")
    text = workflow("test-boundary.yml")
    found = re.search(
        r"^      - name: Choose lifecycle rows\n(?:        .*\n|\n)*?        run: \|\n((?:          .*\n|\n)+)",
        text,
        re.MULTILINE,
    )
    assert found
    script = "".join(
        line[10:] if line.strip() else "\n"
        for line in found[1].splitlines(keepends=True)
    )
    out = tmp_path / "out"
    out.write_text("")
    done = subprocess.run(
        ["bash", "-c", script],
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(out),
            "FALLBACK_RUNNER": fallback_runner,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    lines = out.read_text().splitlines()
    assert len(lines) == 1 and lines[0].startswith("rows=")
    return json.loads(lines[0][len("rows=") :])


def test_lifecycle_rows_are_the_hosted_matrix_unless_a_fallback_runs(tmp_path):
    hosted = lifecycle_rows(tmp_path, "")
    assert [(row["os"], row["runner"]) for row in hosted] == [
        ("macos", "macos-latest"),
        ("linux", "ubuntu-24.04"),
        ("linux-sudo-rs", "ubuntu-26.04"),
    ]
    # A fallback run keeps the macOS row alone: Linux never runs on the paid runner.
    fallback = lifecycle_rows(tmp_path, RUNNER)
    assert fallback == hosted[:1]
    assert fallback[0]["os"] == "macos"


def test_every_lifecycle_row_has_every_key_the_steps_read(tmp_path):
    text = workflow("test-boundary.yml")
    used = set(re.findall(r"matrix\.([a-z_]+)", text))
    assert used >= {"os", "runner", "sudo", "service_account", "sudoers", "production"}
    for row in lifecycle_rows(tmp_path, ""):
        assert used <= set(row), row["os"]
        assert all(isinstance(row[key], str) and row[key] for key in used)


def test_lifecycle_matrix_comes_only_from_the_guard():
    text = workflow("test-boundary.yml")
    block = job_blocks(text)["lifecycle"]
    # A literal include row would be re-added to a filtered matrix, and a job-level
    # `if` cannot read `matrix`, so the guard is the only filter.
    assert re.search(
        r"^      matrix:\n        include: \$\{\{ fromJSON\(needs\.guard\.outputs\.rows\) \}\}\n",
        block,
        re.MULTILINE,
    )
    assert "      fail-fast: false\n" in block
    assert not re.search(r"^    if:", block, re.MULTILINE)
    assert len(re.findall(r"^\s*os: ", text, re.MULTILINE)) == 0
    assert "rows: ${{ steps.rows.outputs.rows }}" in job_blocks(text)["guard"]
    # Hosted values are PR 21's: the matrix runner and a 45 minute limit.
    assert "    runs-on: ${{ needs.guard.outputs.runner || matrix.runner }}\n" in block
    assert (
        "    timeout-minutes: ${{ fromJSON(needs.guard.outputs.minutes || '45') }}\n"
        in block
    )
    assert (
        "    name: install to purge (${{ matrix.os }})${{ needs.guard.outputs.runner && ' [warp fallback]' || '' }}\n"
        in block
    )


def test_a_fallback_run_never_writes_the_rust_cache():
    block = job_blocks(workflow("test-boundary.yml"))["lifecycle"]
    found = re.findall(
        r"uses: Swatinem/rust-cache@[0-9a-f]{40}.*\n((?:        .*\n)+)", block
    )
    assert len(found) == 1
    assert "          save-if: ${{ !needs.guard.outputs.runner }}\n" in found[0]


def test_the_rows_step_reads_the_guards_accepted_runner_and_nothing_else():
    guard_block = job_blocks(workflow("test-boundary.yml"))["guard"]
    steps = re.split(r"^      - ", guard_block, flags=re.MULTILINE)[1:]
    by_id = {}
    for step in steps:
        found = re.search(r"^        id: (\S+)$", step, re.MULTILINE)
        if found:
            by_id[found[1]] = step
    assert list(by_id) == ["fallback", "rows"]
    # The runner is what the guard script accepted, never a raw input, and the
    # rows step comes after the guard so it can read that output.
    assert "        run: bash scripts/ci-fallback-guard.sh\n" in by_id["fallback"]
    env = re.search(
        r"^        env:\n((?:          .*\n)+)", by_id["rows"], re.MULTILINE
    )
    assert (
        env
        and env[1]
        == "          FALLBACK_RUNNER: ${{ steps.fallback.outputs.runner }}\n"
    )
    assert "inputs." not in by_id["rows"]
    assert guard_block.index("id: fallback") < guard_block.index("id: rows")
