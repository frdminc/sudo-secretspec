#!/usr/bin/env bash
# Does a pull request need the macOS legs of test.yml and sdks.yml (the Rust
# workspace tests without sudo-secretspec-cli, and the Swift SDK)?
#
# Usage: ci-macos-needed.sh BASE_SHA HEAD_SHA   (prints true or false)
#
# This is a skip list: it names only paths that neither leg builds or reads.
# Any other path, an empty diff or a diff that fails keeps macOS. The Linux
# legs are not affected by this answer.
set -euo pipefail

list="$(mktemp)"
trap 'rm -f "$list"' EXIT

# --no-renames: a file moved into a skipped directory must still list its old path.
if ! git diff --name-only --no-renames -z "$1...$2" >"$list"; then
  echo "cannot diff the pull request; keeping the macOS legs" >&2
  echo true
  exit 0
fi

count=0
while IFS= read -r -d '' path; do
  count=$((count + 1))
  case "$path" in
    docs/public/schema/*) echo true; exit 0 ;;
    # Tests read these directories whole, Markdown included.
    conformance/* | */fixtures/* | schema/*) echo true; exit 0 ;;
    docs/* | *.md | *.mdx) ;;
    # The downstream companion and its packaging have their own macOS jobs
    # (test-boundary.yml, sudo-release.yml).
    sudo-secretspec-cli/* | sudo-secretspec/* | packaging/* | skills/* | nix/*) ;;
    tests/sudo_packaging/* | tests/sudo_postinstall/*) ;;
    .forgejo/* | .github/dependabot.yml | justfile | scripts/debian-smoke.sh) ;;
    .github/workflows/sudo-*.yml | .github/workflows/apt-pages.yml) ;;
    .github/workflows/gitleaks.yml | .github/workflows/test-boundary.yml) ;;
    *) echo true; exit 0 ;;
  esac
done <"$list"

if ((count == 0)); then
  echo true
else
  echo false
fi
