#!/usr/bin/env bash
# Build a Linux x86_64 tarball for secretspec-peer (system SQLite; no bundled).
# Shape mirrors packaging/build-linux-artifact.sh so a future release job can
# attach peer media the same way as the companion. Does not cut a release tag.
set -euo pipefail
if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  echo 'peer Linux artifact requires an x86_64 Linux build host.' >&2
  exit 1
fi
binary=$(realpath "${1:?binary}")
version=${2:?version}
epoch=${3:?tag commit timestamp}
out=$(realpath -m "${4:?output directory}")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+-sudo\.[1-9][0-9]*$|^0\.0\.0-phase2\.[0-9]+$ ]]
[[ $epoch =~ ^[0-9]+$ ]]
root=$(git rev-parse --show-toplevel)
name="secretspec-peer-$version-x86_64-unknown-linux-gnu"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
media="$work/$name"
install -Dm755 "$binary" "$media/bin/secretspec-peer"
install -Dm644 "$root/secretspec-peer/README.md" "$media/README.md"
install -Dm644 "$root/LICENSE" "$media/LICENSE"
cat > "$media/INSTALL.txt" <<'INSTALL'
secretspec-peer for x86_64 Linux (glibc). Requires libsqlite3-0.
Extract, place bin/secretspec-peer on PATH, then explicitly:
  secretspec-peer setup --executable /absolute/path/to/secretspec-peer
Packages never write providers.d claims or edit sudoers/users/vaults.
INSTALL
chmod 644 "$media/INSTALL.txt"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
  --mode='u+rwX,go+rX,go-w' --format=ustar -C "$work" -cf "$work/media.tar" "$name"
gzip -n -c "$work/media.tar" > "$out/$name.tar.gz"
(cd "$out"; sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
