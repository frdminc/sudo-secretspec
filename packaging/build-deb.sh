#!/usr/bin/env bash
# Build native Debian installer media. Package installation never configures a vault.
set -euo pipefail
# Package directory permissions must be independent of the builder’s login umask.
umask 022
engine=$(realpath "${1:?path to secretspec}")
broker=$(realpath "${2:?path to sudo-secretspec}")
version=${3:?downstream version}
out=$(realpath -m "${4:?output directory}")
[[ "$version" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-sudo\.([1-9][0-9]*)$ ]]
deb_version="${BASH_REMATCH[1]}+sudo.${BASH_REMATCH[2]}"
arch=$(dpkg --print-architecture)
case "$arch" in amd64|arm64) ;; *) echo "Unsupported Debian architecture: $arch" >&2; exit 1 ;; esac
test "$("$engine" --version)" = "secretspec $version"
test "$("$broker" --version)" = "sudo-secretspec $version"
root=$(git rev-parse --show-toplevel)
bash "$root/packaging/check-production-broker.sh" "$broker"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
stage=debian/sudo-secretspec
mkdir -p "$stage/DEBIAN"
# dpkg-shlibdeps uses the distro's shlibs and symbols files for the linked ELF dependencies.
cat > debian/control <<'CONTROL'
Source: sudo-secretspec
Section: utils
Priority: optional
Maintainer: Downstream SecretSpec maintainers <djbclark@users.noreply.github.com>

Package: sudo-secretspec
Architecture: amd64 arm64
Description: SecretSpec user CLI and broker installer media
CONTROL
media="$stage/usr/lib/sudo-secretspec/installer"
install -Dm755 "$engine" "$stage/usr/bin/secretspec"
# The engine selects each credential helper from the name it was started by.
for helper in git-credential-secretspec docker-credential-secretspec; do
    ln -s secretspec "$stage/usr/bin/$helper"
done
install -Dm755 "$broker" "$media/libexec/sudo-secretspec"
share="$media/share/sudo-secretspec"
observer="$share/backup/sudo-secretspec-fsobserve"
mkdir -p "$share/backup"
sh "$root/sudo-secretspec/backup/build_observer_linux.sh" "$share/backup"
deps=$(dpkg-shlibdeps -O -e"$stage/usr/bin/secretspec" -e"$media/libexec/sudo-secretspec" -e"$observer")
[[ "$deps" == shlibs:Depends=* ]]
for doc in AI-GUIDANCE.md BACKUPS.md sudo-secretspec-retired.toml; do
    install -Dm644 "$root/sudo-secretspec/$doc" "$share/$doc"
done
bash "$root/packaging/install-skills.sh" "$share/skills"
for helper in install.py backup.py observer.py observer_linux.py benchmark.py; do
    install -Dm644 "$root/sudo-secretspec/backup/$helper" "$share/backup/$helper"
done
install -Dm644 "$root/LICENSE" "$stage/usr/share/doc/sudo-secretspec/copyright"
# dpkg-gencontrol does Debian's Installed-Size accounting (KiB) over the staged
# tree, so every payload file has to be in place by now. It would count the
# control directory as well; size the payload alone. It wants a changelog.
rmdir "$stage/DEBIAN"
cat > debian/changelog <<CHANGELOG
sudo-secretspec ($deb_version) unstable; urgency=medium

  * Downstream package.

 -- Downstream SecretSpec maintainers <djbclark@users.noreply.github.com>  Thu, 01 Jan 1970 00:00:00 +0000
CHANGELOG
installed_size=$(dpkg-gencontrol -psudo-secretspec -P"$stage" -O | sed -n 's/^Installed-Size: //p')
[[ "$installed_size" =~ ^[1-9][0-9]*$ ]]
mkdir "$stage/DEBIAN"
cat >"$stage/DEBIAN/control" <<CONTROL
Package: sudo-secretspec
Version: $deb_version
Section: utils
Priority: optional
Architecture: $arch
Installed-Size: $installed_size
Maintainer: Downstream SecretSpec maintainers <djbclark@users.noreply.github.com>
Homepage: https://github.com/frdminc/sudo-secretspec
Depends: ${deps#shlibs:Depends=}
Recommends: git, age, python3, openssh-client, sudo
Description: SecretSpec user CLI and privilege-separated broker installer media
 Includes the fork engine for SOPS/age sharing and explicit broker provisioning.
CONTROL
name="sudo-secretspec_${deb_version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$out/$name"
(cd "$out" && sha256sum "$name" > "$name.sha256")
