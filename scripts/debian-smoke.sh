#!/usr/bin/env bash
# Destructive integration proof: ONLY run as root in a disposable Debian container.
set -Eeuo pipefail
# CI needs the failing assertion's location. Its expanded argv may contain a value.
trap 'printf "FAIL: %s:%d (exit %d)\n" "${BASH_SOURCE[0]##*/}" "$LINENO" "$?" >&2' ERR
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
version=$("$binary" --version)
version=${version#sudo-secretspec }
# Actions' root container need not trust the mounted checkout's Git owner.
# Only source fixtures are needed here, so derive their root from this script.
root=$(realpath "$(dirname "${BASH_SOURCE[0]}")/..")
bash "$root/packaging/check-production-broker.sh" "$binary"
work=$(mktemp -d /opt/sudo-secretspec-smoke.XXXXXX)
trap 'rm -f /run/current-system /etc/NIXOS /etc/sudoers.d/zz-smoke-rep; rm -rf "$work" ${rep_work:+"$rep_work"}' EXIT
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
bash "$root/packaging/install-skills.sh" "$media/share/sudo-secretspec/skills"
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
meta /etc/sudo-secretspec.toml '444 root:root'
meta /usr/libexec/sudo-secretspec '755 root:root'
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
[[ $(grep -c 'NOPASSWD:' "$policy") == 13 ]]
for verb in source-add source-set source-delete source-undeclare source-get source-check source-export source-template-check source-schema source-export-declarations source-restore; do
  grep -Fx "opuser ALL=(sudo-secretspec) NOPASSWD: /usr/libexec/sudo-secretspec __broker $verb *" "$policy"
done
grep -Fx 'opuser ALL=(sudo-secretspec) NOPASSWD: /usr/libexec/sudo-secretspec __broker audit-verify' "$policy"
grep -Fx "opuser ALL=(sudo-secretspec) NOPASSWD: /usr/libexec/sudo-secretspec __broker audit-verify --client-version $version" "$policy"
grep -F 'secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$policy"
grep -Fx 'Defaults!/usr/bin/sudo-secretspec timestamp_timeout=0' "$policy"
ok 'the broker grants are scoped, including both exact audit spellings'
su opuser -c 'sudo -n -l' > "$work/sudo-list.txt"
cat "$work/sudo-list.txt"
# sudo wraps this human-readable listing to the terminal width. Preserve the
# full command assertion while treating those display line breaks as spaces.
tr -s '[:space:]' ' ' < "$work/sudo-list.txt" > "$work/sudo-list-flat.txt"
grep -F '/usr/libexec/sudo-secretspec __broker source-get *' "$work/sudo-list-flat.txt"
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
status=0
install_boundary > "$work/nixos.txt" 2>&1 || status=$?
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

# Provision additional pools only in this disposable fixture. Keep the original
# default route and its exact sudoers rules in place.
cp -p /etc/sudo-secretspec.toml "$work/default-config.toml"
pins=/usr/share/sudo-secretspec/MANIFEST.sha256
template=/usr/share/sudo-secretspec/secretspec.toml
cp -p "$pins" "$work/default-pins"
# Replace formerly service-owned assets from reviewed bytes under root ownership.
install -m 0444 "$work/secretspec.toml" "$template.new"
mv "$template.new" "$template"
install -m 0444 "$work/default-pins" "$pins.new"
mv "$pins.new" "$pins"
for pool in blue green; do
  account="ss-smoke-$pool"
  vault="/var/lib/ss-smoke-$pool"
  useradd --system --user-group --shell /usr/sbin/nologin "$account"
  install -d -m 0700 -o "$account" -g "$account" "$vault"
  install -m 0600 -o "$account" -g "$account" "$work/secretspec.toml" "$vault/secretspec.toml"
  cat >> /etc/sudo-secretspec.toml <<TOML

[pools.$pool]
service_user = "$account"
service_group = "$account"
declarations = "$template"
vault = "$vault"
vault_realpath = "$vault"
TOML
  policy="/etc/sudoers.d/ss-smoke-$pool"
  /usr/bin/sudo-secretspec --pool "$pool" print-sudoers --operator opuser --service-user "$account" > "$work/policy-$pool"
  visudo -cf "$work/policy-$pool"
  install -m 0440 "$work/policy-$pool" "$policy"
done
visudo -c
must_fail 'stale registry pin' /usr/bin/sudo-secretspec doctor > "$work/doctor-stale" 2>&1
grep -F 'INSTALLED_HASH_MISMATCH' "$work/doctor-stale"
awk '$2 != "/etc/sudo-secretspec.toml"' "$pins" > "$work/pins"
install -m 0444 "$work/pins" "$pins.new"
mv "$pins.new" "$pins"
must_fail 'missing registry pin' /usr/bin/sudo-secretspec doctor > "$work/doctor-missing" 2>&1
grep -F 'REGISTRY_PIN_INVALID' "$work/doctor-missing"
sha256sum /etc/sudo-secretspec.toml >> "$work/pins"
install -m 0444 "$work/pins" "$pins.new"
mv "$pins.new" "$pins"
/usr/bin/sudo-secretspec doctor

printf '%s' 'default-fixture' | su opuser -c 'sudo-secretspec set SMOKE_OPTIONAL --reason default-pool-smoke'
for pool in blue green; do
  printf '%s' "$pool-fixture" | su opuser -c "sudo-secretspec --pool $pool set SMOKE_OPTIONAL --reason named-pool-smoke"
done
[[ $(su opuser -c 'sudo-secretspec get SMOKE_OPTIONAL --reason default-pool-smoke') == default-fixture ]]
[[ $(su opuser -c 'sudo-secretspec --pool default get SMOKE_OPTIONAL --reason default-pool-smoke') == default-fixture ]]
[[ $(su opuser -c 'sudo-secretspec --pool blue get SMOKE_OPTIONAL --reason named-pool-smoke') == blue-fixture ]]
[[ $(su opuser -c 'sudo-secretspec --pool green get SMOKE_OPTIONAL --reason named-pool-smoke') == green-fixture ]]
su opuser -c 'sudo-secretspec --pool blue run --scope consumer --reason named-pool-smoke -- /bin/sh -ec '\''test "$SMOKE_OPTIONAL" = blue-fixture'\'''
ok 'two named pools isolate the same key, and the legacy and explicit default routes agree'

for pool in blue green; do
  account="ss-smoke-$pool"
  vault="/var/lib/ss-smoke-$pool"
  meta "$vault/secrets.db" "600 $account:$account"
  meta "$vault/broker-audit.sqlite3" "600 $account:$account"
  forbid_match 'blue-fixture|green-fixture|default-fixture' "$vault/broker-audit.sqlite3"
  su opuser -c "sudo-secretspec --pool $pool audit-verify" > "$work/audit-$pool"
done
su opuser -c 'sudo-secretspec audit-verify' > "$work/audit-default"
su opuser -c 'sudo-secretspec --pool green get SMOKE_OPTIONAL --reason independent-ledger' > /dev/null
su opuser -c 'sudo-secretspec --pool blue audit-verify' | cmp "$work/audit-blue" -
su opuser -c 'sudo-secretspec audit-verify' | cmp "$work/audit-default" -
su opuser -c 'sudo-secretspec --pool green audit-verify' > "$work/audit-green-after"
if cmp -s "$work/audit-green" "$work/audit-green-after"; then fail 'green operation did not advance its ledger'; fi
mv "$work/audit-green-after" "$work/audit-green"
[[ -s $work/audit-blue && -s $work/audit-green ]]
if cmp -s "$work/audit-blue" "$work/audit-green"; then fail 'pools reported identical audit ledgers'; fi
must_fail 'absent selector' su opuser -c 'sudo-secretspec --pool absent get SMOKE_OPTIONAL --reason named-pool-smoke' > "$work/unknown-pool.txt" 2>&1
grep -F 'invalid sudo-secretspec config: unknown pool' "$work/unknown-pool.txt"
must_fail 'mismatched sudoers pool and service account' su opuser -c "sudo -n -u ss-smoke-blue /usr/libexec/sudo-secretspec __broker audit-verify --pool green --client-version $version"
must_fail 'broker selected under the wrong effective UID' su -s /bin/sh ss-smoke-blue -c "/usr/libexec/sudo-secretspec __broker audit-verify --pool green --client-version $version" > "$work/wrong-uid" 2>&1
grep -F 'broker: must run as service user' "$work/wrong-uid"
must_fail 'service account reading another pool vault' su -s /bin/sh ss-smoke-blue -c 'test -r /var/lib/ss-smoke-green/secrets.db'
for pool in blue green; do
  su opuser -c "sudo-secretspec --pool $pool audit-verify" | cmp "$work/audit-$pool" -
done
ok 'audit ledgers are independent and value-free, and rejected routes leave them unchanged'

# Exercise real-binary vault replication between the existing blue (writer) and
# green (follower) pools over an unprivileged directory relay. Only SMOKE_REQUIRED
# is enrolled so SMOKE_OPTIONAL proves non-enrolled follower writes stay allowed.
rep_work=$(mktemp -d /tmp/sudo-secretspec-rep-smoke.XXXXXX)
chown opuser:opuser "$rep_work"
chmod 0700 "$rep_work"
relay="$rep_work/relay"
su opuser -c "mkdir -m 0700 '$relay'"
group_uuid=$(</proc/sys/kernel/random/uuid)
slot_uuid=$(</proc/sys/kernel/random/uuid)
root_pubkey=$(su opuser -c "sudo-secretspec replication keygen --kind root --output '$rep_work/root.key'" | awk -F': ' '$1=="root_verifying_key"{print $2}')
writer_pubkey=$(su opuser -c "sudo-secretspec replication keygen --kind writer --output '$rep_work/writer.key'" | awk -F': ' '$1=="writer_pubkey"{print $2}')
recipient_pub=$(su opuser -c "sudo-secretspec replication keygen --kind recipient --output '$rep_work/recipient.key'" | awk -F': ' '$1=="recipient"{print $2}')
[[ -n $root_pubkey && -n $writer_pubkey && -n $recipient_pub ]]
for key_file in "$rep_work/root.key" "$rep_work/writer.key" "$rep_work/recipient.key"; do
  meta "$key_file" '600 opuser:opuser'
done
enrollment_digest=$(su opuser -c "sudo-secretspec replication sign-enrollment \
  --root-key '$rep_work/root.key' \
  --group '$group_uuid' \
  --epoch 1 \
  --writer-pubkey '$writer_pubkey' \
  --recipient '$recipient_pub' \
  --slot '$slot_uuid' \
  --output '$rep_work/enrollment.bin'" | awk -F': ' '$1=="enrollment_digest"{print $2}')
[[ -n $enrollment_digest ]]
# Direct-root capture and sync must refuse so root never reads/writes --relay.
must_fail 'direct root replication capture' /usr/bin/sudo-secretspec --pool blue replication capture --relay "$relay" --reason debian-smoke-root > "$work/rep-root-cap.txt" 2>&1
grep -F 'as the unprivileged operator so relay I/O never executes as root' "$work/rep-root-cap.txt"
must_fail 'direct root replication sync' /usr/bin/sudo-secretspec --pool green replication sync --relay "$relay" --reason debian-smoke-root > "$work/rep-root-sync.txt" 2>&1
grep -F 'as the unprivileged operator so relay I/O never executes as root' "$work/rep-root-sync.txt"
# Temporary scoped sudoers drop-in so non-interactive opuser can exercise the
# real unprivileged -> sudo -k -> root pipe; removed immediately after this block.
rep_sudoers=/etc/sudoers.d/zz-smoke-rep
cat > "$work/rep-sudoers" <<'SUDOERS'
opuser ALL=(root) NOPASSWD: /usr/bin/sudo-secretspec --pool blue replication *, /usr/bin/sudo-secretspec --pool green replication *
SUDOERS
visudo -cf "$work/rep-sudoers"
install -m 0440 "$work/rep-sudoers" "$rep_sudoers"
visudo -c
su opuser -c "sudo-secretspec --pool blue replication enroll \
  --role writer \
  --group '$group_uuid' \
  --root-pubkey '$root_pubkey' \
  --enrollment-digest '$enrollment_digest' \
  --enrollment '$rep_work/enrollment.bin' \
  --writer-key '$rep_work/writer.key' \
  --slot '${slot_uuid}=SMOKE_REQUIRED'"
su opuser -c "sudo-secretspec --pool green replication enroll \
  --role follower \
  --group '$group_uuid' \
  --root-pubkey '$root_pubkey' \
  --enrollment-digest '$enrollment_digest' \
  --enrollment '$rep_work/enrollment.bin' \
  --recipient-key '$rep_work/recipient.key' \
  --slot '${slot_uuid}=SMOKE_REQUIRED'"
# Follower refuses local mutation on enrolled slot, allows non-enrolled slot.
must_fail 'follower set on enrolled slot' su opuser -c "printf '%s' 'bad-local' | sudo-secretspec --pool green set SMOKE_REQUIRED --reason debian-smoke-rep" > "$work/rep-follower-set.txt" 2>&1
grep -F 'cannot locally modify enrolled replication slot' "$work/rep-follower-set.txt"
must_fail 'follower delete on enrolled slot' su opuser -c "sudo-secretspec --pool green delete SMOKE_REQUIRED --reason debian-smoke-rep" > "$work/rep-follower-del.txt" 2>&1
grep -F 'cannot locally modify enrolled replication slot' "$work/rep-follower-del.txt"
printf '%s' 'green-local-2' | su opuser -c 'sudo-secretspec --pool green set SMOKE_OPTIONAL --reason debian-smoke-rep'
/usr/bin/sudo-secretspec doctor
# Writer sets SMOKE_REQUIRED, captures seq 1, then proves backwards gap-healing at seq 2.
printf '%s' 'rep-secret-v1' | su opuser -c 'sudo-secretspec --pool blue set SMOKE_REQUIRED --reason debian-smoke-rep'
su opuser -c "sudo-secretspec --pool blue replication capture --relay '$relay' --reason debian-smoke-rep" > "$work/rep-cap1.txt"
grep -Fx 'sequence: 1' "$work/rep-cap1.txt"
grep -Fx 'published_new: 1' "$work/rep-cap1.txt"
[[ -f "$relay/${enrollment_digest}-1.sealed" ]]
forbid_match 'rep-secret-v1' "$relay/${enrollment_digest}-1.sealed"
rm -f "$relay/${enrollment_digest}-1.sealed"
printf '%s' 'rep-secret-v2' | su opuser -c 'sudo-secretspec --pool blue set SMOKE_REQUIRED --reason debian-smoke-rep'
su opuser -c "sudo-secretspec --pool blue replication capture --relay '$relay' --reason debian-smoke-rep" > "$work/rep-cap2.txt"
grep -Fx 'sequence: 2' "$work/rep-cap2.txt"
grep -Fx 'published_new: 2' "$work/rep-cap2.txt"
[[ -f "$relay/${enrollment_digest}-1.sealed" && -f "$relay/${enrollment_digest}-2.sealed" ]]
forbid_match 'rep-secret-v2' "$relay/${enrollment_digest}-2.sealed"
# Follower syncs both sequences, verifies values and replay idempotence.
su opuser -c "sudo-secretspec --pool green replication sync --relay '$relay' --reason debian-smoke-rep" > "$work/rep-sync1.txt"
grep -Fx 'start_sequence: 0' "$work/rep-sync1.txt"
grep -Fx 'end_sequence: 2' "$work/rep-sync1.txt"
grep -Fx 'applied: 2' "$work/rep-sync1.txt"
[[ $(su opuser -c 'sudo-secretspec --pool green get SMOKE_REQUIRED --reason debian-smoke-rep') == rep-secret-v2 ]]
[[ $(su opuser -c 'sudo-secretspec --pool green get SMOKE_OPTIONAL --reason debian-smoke-rep') == green-local-2 ]]
su opuser -c "sudo-secretspec --pool green replication sync --relay '$relay' --reason debian-smoke-rep" > "$work/rep-sync-replay.txt"
grep -Fx 'applied: 0' "$work/rep-sync-replay.txt"
# Delete tombstone propagation.
su opuser -c 'sudo-secretspec --pool blue delete SMOKE_REQUIRED --reason debian-smoke-rep'
su opuser -c "sudo-secretspec --pool blue replication capture --relay '$relay' --reason debian-smoke-rep" | grep -Fx 'sequence: 3'
su opuser -c "sudo-secretspec --pool green replication sync --relay '$relay' --reason debian-smoke-rep" | grep -Fx 'applied: 1'
must_fail 'follower get after delete tombstone' su opuser -c 'sudo-secretspec --pool green get SMOKE_REQUIRED --reason debian-smoke-rep'
# Value-free ledgers, status, reconcile, audit-verify, and doctor.
for pool in blue green; do
  forbid_match 'rep-secret-v1|rep-secret-v2|green-local-2' "/var/lib/ss-smoke-$pool/broker-audit.sqlite3"
  su opuser -c "sudo-secretspec --pool $pool replication status" | grep -Fx 'sequence: 3'
  su opuser -c "sudo-secretspec --pool $pool replication status" | grep -Fx 'pending_audit: none'
  su opuser -c "sudo-secretspec --pool $pool replication reconcile"
  su opuser -c "sudo-secretspec --pool $pool audit-verify" > /dev/null
done
/usr/bin/sudo-secretspec --pool green audit-rotate --yes --discard
su opuser -c 'sudo-secretspec --pool green audit-verify' > /dev/null
rm -f "$rep_sudoers"
rm -rf "$rep_work"
visudo -c
/usr/bin/sudo-secretspec doctor
ok 'real-binary two-pool vault replication (enroll, capture, gap-heal, sync, tombstone, reconcile, audit-rotate) passed'

rm /etc/sudoers.d/ss-smoke-blue /etc/sudoers.d/ss-smoke-green
cp -p "$work/default-config.toml" /etc/sudo-secretspec.toml
cp -p "$work/default-pins" "$pins"
chown sudo-secretspec:sudo-secretspec "$template"
for pool in blue green; do
  rm -rf "/var/lib/ss-smoke-$pool"
  userdel "ss-smoke-$pool"
done
/usr/bin/sudo-secretspec uninstall --purge-vault --remove-service-user --non-interactive
visudo -c
ok 'final cleanup complete; Debian installer smoke passed'
