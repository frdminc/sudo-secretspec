"""Check the committed workflow against cargo-dist, allowing the fork's tag exclusion."""

import subprocess
import tempfile
from pathlib import Path


def replace_once(path, original, replacement):
    text = path.read_text(encoding="utf-8")
    if text.count(original) != 1:
        raise SystemExit(f"{path.name}: expected one occurrence of {original!r}")
    path.write_text(text.replace(original, replacement), encoding="utf-8")


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="secretspec-dist-check-") as tmp:
        checkout = Path(tmp) / "source"
        subprocess.run(
            ["git", "worktree", "add", "--quiet", "--detach", checkout, "HEAD"],
            cwd=root, check=True,
        )
        try:
            check(checkout)
        finally:
            subprocess.run(
                ["git", "restore", "--", "dist-workspace.toml", ".github/workflows/v-release.yml"],
                cwd=checkout, check=True,
            )
            subprocess.run(["git", "worktree", "remove", checkout], cwd=root, check=True)


def check(checkout):
    config = checkout / "dist-workspace.toml"
    workflow = checkout / ".github/workflows/v-release.yml"
    replace_once(config, 'allow-dirty = ["ci"]\n', "")
    tag = "      - 'v**[0-9]+.[0-9]+.[0-9]+*'\n"
    replace_once(workflow, tag + "      # Not this fork's -sudo.N tags (see sudo-release.yml).\n"
                 "      - '!v*-sudo.*'\n", tag)
    replace_once(workflow, "      - run: python3 scripts/check-dist-workflow.py\n      - id: plan\n",
                 "      - id: plan\n")
    for before, after in (
        (
            '  plan:\n    runs-on: "ubuntu-22.04"\n    timeout-minutes: 15\n',
            '  plan:\n    runs-on: "ubuntu-22.04"\n',
        ),
        (
            (
                "    runs-on: ${{ matrix.runner }}\n    timeout-minutes: 60\n"
                "    container: ${{ matrix.container && matrix.container.image || null }}\n"
            ),
            (
                "    runs-on: ${{ matrix.runner }}\n"
                "    container: ${{ matrix.container && matrix.container.image || null }}\n"
            ),
        ),
        (
            '      - build-local-artifacts\n    runs-on: "ubuntu-22.04"\n    timeout-minutes: 20\n',
            '      - build-local-artifacts\n    runs-on: "ubuntu-22.04"\n',
        ),
        (
            '    runs-on: "ubuntu-22.04"\n    timeout-minutes: 20\n    outputs:\n      val: ${{ steps.host.outputs.manifest }}\n',
            '    runs-on: "ubuntu-22.04"\n    outputs:\n      val: ${{ steps.host.outputs.manifest }}\n',
        ),
        (
            '    if: ${{ always() && needs.host.result == \'success\' }}\n    runs-on: "ubuntu-22.04"\n    timeout-minutes: 10\n',
            '    if: ${{ always() && needs.host.result == \'success\' }}\n    runs-on: "ubuntu-22.04"\n',
        ),
    ):
        replace_once(workflow, before, after)
    subprocess.run(["dist", "generate", "--mode", "ci", "--check"], cwd=checkout, check=True)


if __name__ == "__main__":
    main()
