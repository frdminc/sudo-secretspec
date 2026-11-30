"""Exercise CI overlay selection with a local receiver and no hosted workflow."""

import os
from pathlib import Path
import shutil
import subprocess

import pytest


WRAPPER = Path(__file__).resolve().parents[2] / "scripts" / "github-ci-run"


def test_overlay_uses_newer_fetched_workflow_without_moving_local_branch(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    receiver = tmp_path / "receiver.git"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for alias, name in [("gsed", "sed"), ("ggrep", "grep"), ("timeout", "gtimeout")]:
        tool = shutil.which(alias) or shutil.which(name)
        if not tool:
            pytest.skip(f"CI wrapper requires {alias}")
        (bin_dir / alias).symlink_to(tool)
    env = dict(
        os.environ,
        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
        HOME=str(tmp_path),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ALLOW_PROTOCOL="file",
        GITHUB_CI_REMOTE="origin",
    )

    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=checkout, env=env, text=True
        ).strip()

    git("init", "--bare", str(receiver))
    git("init", "-b", "main")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "user.name", "Fixture")
    git("remote", "add", "origin", str(receiver))
    script = checkout / "scripts/github-ci-run"
    script.parent.mkdir()
    shutil.copy2(WRAPPER, script)
    workflow = checkout / ".github/workflows/linux-ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("name: old\n")
    git("add", ".")
    git("commit", "-m", "old local workflow")
    old = git("rev-parse", "HEAD")
    git("branch", "ci/base", old)
    workflow.write_text("name: updated\n")
    git("commit", "-am", "updated workflow")
    git("push", "origin", "HEAD:refs/heads/ci/base")
    git("fetch", "origin", "ci/base")
    subprocess.run(
        ["bash", script, "--no-wait", old], cwd=checkout, env=env, check=True
    )
    ref = git(
        "--git-dir",
        str(receiver),
        "for-each-ref",
        "--format=%(refname)",
        "refs/heads/ci/run",
    )
    assert (
        git("--git-dir", str(receiver), "show", f"{ref}:.github/workflows/linux-ci.yml")
        == "name: updated"
    )
    assert git("rev-parse", "ci/base") == old
