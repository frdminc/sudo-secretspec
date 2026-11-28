#!/usr/bin/env bash
# Destructive integration proof: ONLY run as root in a disposable Debian container.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'requires root in a disposable Debian container' >&2; exit 1; }
[[ -f /.dockerenv || -f /run/.containerenv ]] || { echo 'requires a disposable container' >&2; exit 1; }
[[ ! -e /etc/sudo-secretspec.toml && ! -e /var/lib/sudo-secretspec ]]
[[ ! -e /run/current-system && ! -L /run/current-system && ! -e /etc/NIXOS && ! -L /etc/NIXOS ]]
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# Reproduce Debian's staff-writable local prefix in this disposable fixture;
# the installer must leave it alone while putting the client under /usr/bin.
chown root:staff /usr/local /usr/local/bin
chmod 2775 /usr/local /usr/local/bin
local_before=$(stat -c '%a %U:%G' /usr/local/bin)
printf 'Debian /usr/local/bin before install: %s\n' "$local_before"
binary=$(realpath "${1:-target/release/sudo-secretspec}")
# Actions' root container need not trust the mounted checkout's Git owner.
# Only source fixtures are needed here, so derive their root from this script.
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/..")
work=$(mktemp -d /opt/sudo-secretspec-smoke.XXXXXX)
trap 'rm -f /run/current-system /etc/NIXOS; rm -rf "$work"' EXIT
ok() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
must_fail() {
  local label=$1
  shift
  if "$@"; then fail "$label unexpectedly succeeded"; fi
  ok "$label refused as expected"
}
forbid_match() {
  local status
  if grep -E "$1" "$2"; then fail "forbidden match in $2: $1";
  else status=$?; fi
  [[ $status == 1 ]] || fail "grep failed with status $status"
}
meta() {
  local actual
  actual=$(stat -c '%a %U:%G' "$1")
  [[ $actual == "$2" ]] || { echo "FAIL: $1: $actual (expected $2)" >&2; exit 1; }
  ok "$1 mode and ownership: $actual"
}
absent() { [[ ! -e $1 && ! -L $1 ]]; ok "$1 absent"; }
useradd --create-home --shell /bin/bash --groups sudo opuser
ok 'ordinary operator account created with password-required sudo'
media="$work/media"
install -Dm755 "$binary" "$media/libexec/sudo-secretspec"
install -Dm644 "$root/sudo-secretspec/AI-GUIDANCE.md" "$media/share/sudo-secretspec/AI-GUIDANCE.md"
install -Dm644 "$root/sudo-secretspec/sudo-secretspec-retired.toml" "$media/share/sudo-secretspec/sudo-secretspec-retired.toml"
install -Dm644 "$root/skills/sudo-secretspec/SKILL.md" "$media/share/sudo-secretspec/skills/sudo-secretspec/SKILL.md"
cat > "$work/secretspec.toml" <<'TOML'
[project]
name = "debian-installer-smoke"
revision = "1.0"
[profiles.default]
SMOKE_OPTIONAL = { description = "No real secret used by installer smoke", required = false }
SMOKE_REQUIRED = { description = "Required only in the scope that requests it", required = true }
[scopes.consumer]
secrets = ["SMOKE_OPTIONAL"]
[scopes.required]
secrets = ["SMOKE_REQUIRED"]
TOML
chmod 644 "$work/secretspec.toml"
bootstrap="$media/libexec/sudo-secretspec"
install_boundary() {
  SUDO_USER=opuser "$bootstrap" install --declarations "$work/secretspec.toml" --non-interactive
}
install_boundary > "$work/first-install.log"
cat "$work/first-install.log"
ok 'fresh install with SUDO_USER=opuser'
entry=$(getent passwd sudo-secretspec)
IFS=: read -r _ _ service_uid service_gid _ _ service_shell <<< "$entry"
[[ $service_uid -gt 0 && $service_uid -lt 1000 ]]
[[ $service_gid -gt 0 && $service_gid -lt 1000 ]]
[[ $service_shell == */nologin || $service_shell == */false ]]
getent group sudo-secretspec
[[ $(getent group sudo-secretspec | cut -d: -f3) == "$service_gid" ]]
ok 'service system user/group exist with a non-login shell'
meta /var/lib/sudo-secretspec '700 sudo-secretspec:sudo-secretspec'
meta /etc/sudo-secretspec.toml '444 sudo-secretspec:sudo-secretspec'
meta /usr/libexec/sudo-secretspec '755 sudo-secretspec:sudo-secretspec'
meta /usr/bin/sudo-secretspec '755 root:root'
[[ $(stat -c '%d:%i' /usr/libexec/sudo-secretspec) != $(stat -c '%d:%i' /usr/bin/sudo-secretspec) ]]
cmp /usr/libexec/sudo-secretspec /usr/bin/sudo-secretspec
sha256sum /usr/libexec/sudo-secretspec /usr/bin/sudo-secretspec
ok 'client and broker are separate files with identical hashes'
meta /etc/sudoers.d/sudo-secretspec '440 root:root'
visudo -c
ok 'combined sudoers accepted by visudo'
policy=/etc/sudoers.d/sudo-secretspec
forbid_match '^ALL[[:space:]].*NOPASSWD|NOPASSWD:.*[[:space:]](install|uninstall|rollback|doctor)([[:space:]]|$)' "$policy"
[[ $(grep -c 'NOPASSWD:' "$policy") == 12 ]]
for verb in source-add source-set source-delete source-undeclare source-get source-check source-export source-template-check source-schema source-export-declarations source-restore; do
  grep -Fx "opuser ALL=(sudo-secretspec) NOPASSWD: /usr/libexec/sudo-secretspec __broker $verb --*" "$policy"
done
grep -Fx 'opuser ALL=(sudo-secretspec) NOPASSWD: /usr/libexec/sudo-secretspec __broker audit-verify' "$policy"
grep -F 'secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$policy"
grep -Fx 'Defaults!/usr/bin/sudo-secretspec timestamp_timeout=0' "$policy"
ok 'only the twelve broker verbs are granted NOPASSWD; Debian PATH and client timeout are pinned'
su opuser -c 'sudo -n -l' > "$work/sudo-list.txt"
cat "$work/sudo-list.txt"
# sudo wraps this human-readable listing to the terminal width. Preserve the
# full command assertion while treating those display line breaks as spaces.
tr -s '[:space:]' ' ' < "$work/sudo-list.txt" > "$work/sudo-list-flat.txt"
grep -F '/usr/libexec/sudo-secretspec __broker source-get --*' "$work/sudo-list-flat.txt"
grep -F '/usr/libexec/sudo-secretspec __broker audit-verify' "$work/sudo-list-flat.txt"
ok 'operator can list the mediated broker grants without a password'
if su opuser -c 'sudo -n /usr/bin/sudo-secretspec install --declarations x' > "$work/denied.txt" 2>&1; then
  echo 'FAIL: install unexpectedly allowed without authentication' >&2; exit 1
fi
cat "$work/denied.txt"
grep -Ei 'password.*required|password is required' "$work/denied.txt"
ok 'public-client install requires interactive authentication'
# Exercise the actual boundary as the ordinary operator, including system SQLite.
su opuser -c 'sudo-secretspec add SMOKE_BROKER --optional --description "Disposable CI value" --reason debian-smoke'
printf '%s' 'smoke-value' | su opuser -c 'sudo-secretspec set SMOKE_BROKER --reason debian-smoke'
su opuser -c 'sudo-secretspec get SMOKE_BROKER --reason debian-smoke' > "$work/value.txt"
[[ $(cat "$work/value.txt") == smoke-value ]]
printf '%s' 'required-fixture' | su opuser -c 'sudo-secretspec set SMOKE_REQUIRED --reason debian-smoke'
su opuser -c 'sudo-secretspec check --reason debian-smoke'
su opuser -c 'sudo-secretspec run --reason debian-smoke -- /bin/sh -c '\''test "$SMOKE_BROKER" = smoke-value'\'''
meta /var/lib/sudo-secretspec/secrets.db '600 sudo-secretspec:sudo-secretspec'
must_fail 'operator reading private SQLite vault' su opuser -c 'cat /var/lib/sudo-secretspec/secrets.db'
ok 'add, stdin set, get, check and run work through the installed public client'

su opuser -c 'sudo-secretspec delete SMOKE_REQUIRED --reason debian-smoke'
must_fail 'get of requested missing key' su opuser -c 'sudo-secretspec get SMOKE_REQUIRED --reason debian-smoke'
printf '%s' 'scoped-fixture' | su opuser -c 'sudo-secretspec set SMOKE_OPTIONAL --reason debian-smoke'
su opuser -c 'sudo-secretspec get SMOKE_OPTIONAL --reason debian-smoke' > "$work/value.txt"
[[ $(cat "$work/value.txt") == scoped-fixture ]]
su opuser -c 'SMOKE_BROKER=inherited SMOKE_REQUIRED=inherited SMOKE_CONTEXT=kept sudo-secretspec run --scope consumer --reason debian-smoke -- /bin/sh -ec '\''test "$SMOKE_OPTIONAL" = scoped-fixture; test -z "${SMOKE_BROKER+x}"; test -z "${SMOKE_REQUIRED+x}"; test "$SMOKE_CONTEXT" = kept'\'''
must_fail 'run with a missing required scope member' su opuser -c 'sudo-secretspec run --scope required --reason debian-smoke -- /bin/true'
must_fail 'run with an unknown scope' su opuser -c 'sudo-secretspec run --scope unavailable --reason debian-smoke -- /bin/true'
su opuser -c 'sudo-secretspec delete SMOKE_OPTIONAL --reason debian-smoke'
ok 'scoped run exports only its declared keys, and named operations work with an unrelated required key missing'
# Runtime additions deliberately cause declaration drift; remove the fixture.
su opuser -c 'sudo-secretspec delete SMOKE_BROKER --reason debian-smoke'
su opuser -c 'sudo-secretspec undeclare SMOKE_BROKER --reason debian-smoke'
/usr/bin/sudo-secretspec doctor
ok 'doctor accepts the Debian layout'
# The staff-writable directory stays outside the protected chain. Its earlier
# client must still be reported as a shadow by doctor.
[[ $(stat -c '%a %U:%G' /usr/local/bin) == "$local_before" ]]
install -m755 /usr/bin/sudo-secretspec /usr/local/bin/sudo-secretspec
must_fail 'doctor with earlier PATH client' /usr/bin/sudo-secretspec doctor > "$work/shadow.txt" 2>&1
cat "$work/shadow.txt"
grep -F 'CLIENT_SHADOWED' "$work/shadow.txt"
rm /usr/local/bin/sudo-secretspec
[[ $(stat -c '%a %U:%G' /usr/local/bin) == "$local_before" ]]
/usr/bin/sudo-secretspec doctor
ok 'earlier client detected; /usr/local metadata unchanged'
# Prove purge on a fresh vault before adoption makes it ineligible.
/usr/bin/sudo-secretspec uninstall --purge-vault --remove-service-user --non-interactive
absent /var/lib/sudo-secretspec
must_fail 'service user lookup after purge' getent passwd sudo-secretspec
must_fail 'service group lookup after purge' getent group sudo-secretspec
ok 'fresh purge removes vault and service identity'
groupadd --system sudo-secretspec
must_fail 'fresh install with pre-existing group' install_boundary > "$work/group-denied.txt" 2>&1
cat "$work/group-denied.txt"
grep -F -- '--adopt-existing' "$work/group-denied.txt"
absent /etc/sudo-secretspec.toml
absent /var/lib/sudo-secretspec
groupdel sudo-secretspec
install_boundary
# A first installation has no prior artifacts. Reinstall to produce a real,
# restorable snapshot; timestamp-based snapshot names require a distinct second.
sleep 1
install_boundary > "$work/upgrade.log"
cat "$work/upgrade.log"
snapshot=$(awk -F= '/^rollback_snapshot=/{print substr($0,index($0,"=")+1)}' "$work/upgrade.log")
[[ $snapshot == /usr/libexec/sudo-secretspec-rollback-* && -d $snapshot ]]
ls -la "$snapshot"
/usr/bin/sudo-secretspec rollback "$snapshot"
/usr/bin/sudo-secretspec doctor
ok 'upgrade snapshot listed, restored and accepted by doctor'
/usr/bin/sudo-secretspec uninstall --non-interactive
for path in /etc/sudo-secretspec.toml /etc/sudoers.d/sudo-secretspec /usr/libexec/sudo-secretspec /usr/bin/sudo-secretspec; do absent "$path"; done
getent passwd sudo-secretspec >/dev/null
getent group sudo-secretspec >/dev/null
meta /var/lib/sudo-secretspec '700 sudo-secretspec:sudo-secretspec'
ok 'default uninstall retains the service identity and vault'
SUDO_USER=opuser "$bootstrap" install --adopt-existing --vault /var/lib/sudo-secretspec --declarations "$work/secretspec.toml" --non-interactive
must_fail 'purge of adopted vault' /usr/bin/sudo-secretspec uninstall --purge-vault --remove-service-user --non-interactive > "$work/adopted-denied.txt" 2>&1
cat "$work/adopted-denied.txt"
grep -F 'the vault was adopted' "$work/adopted-denied.txt"
meta /var/lib/sudo-secretspec '700 sudo-secretspec:sudo-secretspec'
[[ -f /etc/sudo-secretspec.toml && -f /etc/sudoers.d/sudo-secretspec ]]
/usr/bin/sudo-secretspec uninstall --remove-service-user --non-interactive
# This disposable adopted fixture requires manual teardown, as asserted above.
rm -rf /var/lib/sudo-secretspec
must_fail 'service user lookup after removal' getent passwd sudo-secretspec
must_fail 'service group lookup after removal' getent group sudo-secretspec
ok 'adopted purge refusal preserves the boundary before removal'
ln -s /nonexistent /run/current-system
set +e
install_boundary > "$work/nixos.txt" 2>&1
status=$?
set -e
cat "$work/nixos.txt"
[[ $status == 2 ]]
grep -F 'services.sudo-secretspec' "$work/nixos.txt"
absent /etc/sudo-secretspec.toml
ok 'dangling NixOS system marker refuses install with exit 2 before mutation'
rm /run/current-system
touch /etc/NIXOS
must_fail 'NixOS chroot install' install_boundary > "$work/nixos-chroot.txt" 2>&1
cat "$work/nixos-chroot.txt"
grep -F 'services.sudo-secretspec' "$work/nixos-chroot.txt"
absent /etc/sudo-secretspec.toml
rm /etc/NIXOS
install_boundary
/usr/bin/sudo-secretspec doctor
ok 'ordinary Debian installation works again after removing the NixOS marker'
/usr/bin/sudo-secretspec uninstall --purge-vault --remove-service-user --non-interactive
visudo -c
ok 'final cleanup complete; Debian installer smoke passed'
