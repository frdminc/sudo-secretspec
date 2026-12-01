"""The runner-capacity fallback: dispatch guard, macOS skip list and workflow wiring."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "scripts/ci-fallback-guard.sh"
NEEDED = ROOT / "scripts/ci-macos-needed.sh"
WORKFLOWS = ROOT / ".github/workflows"
RUNNER = "warp-macos-26-arm64-6x"
SHA = "0123456789abcdef0123456789abcdef01234567"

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
}


def guard(tmp_path, **env):
    out = tmp_path / "out"
    out.write_text("")
    done = subprocess.run(
        ["bash", str(GUARD)],
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **env},
        capture_output=True,
        text=True,
        check=False,
    )
    return done, out.read_text()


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
    )
    assert done.returncode == 0, done.stderr
    assert out == "runner=\nminutes=\n"


def test_accepted_fallback(tmp_path):
    done, out = guard(tmp_path, **FALLBACK)
    assert done.returncode == 0, done.stderr
    assert out == f"runner={RUNNER}\nminutes=25\n"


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
    ],
)
def test_refused_fallback_selects_nothing(tmp_path, change):
    done, out = guard(tmp_path, **{**FALLBACK, **change})
    assert done.returncode == 1
    assert out == ""
    assert "capacity fallback refused" in done.stderr


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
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
        ["bash", str(NEEDED), base, head], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.mark.parametrize(
    "changes",
    [
        ["CHANGELOG.md", "skills/secretspec/scripts/a.py", "tests/sudo_postinstall/test_a.py"],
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
        ["bash", str(NEEDED), "0" * 40, "1" * 40], check=False, cwd=tmp_path, capture_output=True, text=True,
        env={"PATH": os.environ["PATH"], "GIT_CEILING_DIRECTORIES": str(tmp_path.parent)},
    )
    assert done.returncode == 0
    assert done.stdout.strip() == "true"


def workflow(name):
    path = WORKFLOWS / name
    # scripts/github-ci-run removes other workflows from its overlay commits.
    if not path.is_file():
        pytest.skip(f"{name} is not in this checkout")
    return path.read_text()


@pytest.mark.parametrize("name", ["test.yml", "sdks.yml", "test-boundary.yml"])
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


def test_only_the_three_test_workflows_accept_a_runner():
    others = [
        path.name
        for path in sorted(WORKFLOWS.glob("*.yml"))
        if path.name not in {"test.yml", "sdks.yml", "test-boundary.yml"}
        and ("runner_label" in path.read_text() or "warp-" in path.read_text())
    ]
    # linux-ci.yml belongs to the ci/base overlay, not to this contract.
    assert [name for name in others if name != "linux-ci.yml"] == []


@pytest.mark.parametrize(
    "name",
    [
        "dotnet-package.yml", "ffi-build.yml", "go-embed.yml", "jvm-package.yml", "node-addon.yml",
        "php-ext.yml", "python-wheels.yml", "ruby-gems.yml", "swift-package.yml", "sdks.yml",
        "test.yml", "test-boundary.yml",
    ],
)
def test_only_pull_request_runs_are_cancelled(name):
    text = workflow(name)
    block = re.search(r"^concurrency:\n  group: (.+)\n  cancel-in-progress: (.+)\n", text, re.MULTILINE)
    assert block, name
    assert "github.event_name == 'pull_request' && github.event.pull_request.number || github.run_id" in block[1]
    assert block[2] == "${{ github.event_name == 'pull_request' }}"
