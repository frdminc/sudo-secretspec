#!/usr/bin/env bash
# Run in a disposable Debian container as root. Arguments are the unmodified
# stock CLI, the companion's production Linux binary, and the provider endpoint.
set -Eeuo pipefail
trap 'printf "FAIL: %s line %d (exit %d)\n" "${BASH_SOURCE[0]##*/}" "$LINENO" "$?" >&2' ERR
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $# == 3 && $(id -u) == 0 && ( -f /.dockerenv || -f /run/.containerenv ) ]]
for bin in "$@"; do [[ -x $bin ]]; done
command -v sudo visudo sqlite3 runuser >/dev/null
umask 077

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
client=/usr/bin/sudo-secretspec
broker=/usr/libexec/sudo-secretspec
deploy=/opt/ss-endpoint-proof
claims=/etc/secretspec/providers.d
registry=/etc/sudo-secretspec.toml
operator=ss-endpoint-op
consumer=/home/$operator/secretspec.toml
for path in "$client" "$broker" "$deploy" "$registry" "/home/$operator"; do
  [[ ! -e $path && ! -L $path ]]
done
[[ ! -e /etc/sudoers.d/ss-endpoint-tmp && ! -L /etc/sudoers.d/ss-endpoint-tmp ]]
for pool in default blue green; do
  ! getent passwd "ss-endpoint-$pool" >/dev/null || exit 1
  for path in "/var/lib/ss-endpoint-$pool" "/etc/sudoers.d/ss-endpoint-$pool" "$claims/ss$pool.secretspec.json"; do
    [[ ! -e $path && ! -L $path ]]
  done
done
! getent passwd "$operator" >/dev/null || exit 1
install -d -m 0755 "$deploy" "$claims"
install -m 0755 "$1" "$deploy/secretspec"
install -Dm 0755 "$2" "$client"
install -Dm 0755 "$2" "$broker"
install -m 0755 "$3" "$deploy/endpoint"
"$deploy/secretspec" --version
useradd -m -s /bin/sh "$operator"

cat > "$work/manifest" <<'TOML'
[project]
name = "endpoint-proof"
revision = "1.0"
[profiles.default]
PROOF_BYTES = { description = "Synthetic byte fixture", required = true }
PROOF_FILE = { description = "File-backed fixture", as_path = true }
PROOF_ABSENT = { description = "Deliberately unseeded", required = false }
TOML
# The endpoint carries bytes as base64 over the text-valued v1 IPC protocol.
# Only the consuming manifest declares this encoding; the vault contains bytes.
sed 's/description =/encoding = "base64", description =/' "$work/manifest" > "$consumer"
# Generation is declared only inside the protected vault. The stock consumer
# must receive a provider error for this request.
printf '%s\n' 'PROOF_GENERATED = { description = "Read-only fixture", encoding = "base64" }' >> "$consumer"
printf '%s\n' 'PROOF_GENERATED = { description = "Read-only fixture", type = "hex", generate = { bytes = 32 } }' >> "$work/manifest"
chmod 0644 "$consumer"
cat > "$registry" <<TOML
engine = "$broker"
audit_helper = "$broker"
TOML
for pool in default blue green; do
  account="ss-endpoint-$pool"
  vault="/var/lib/$account"
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$account"
  install -d -m 0700 -o "$account" -g "$account" "$vault"
  install -m 0600 -o "$account" -g "$account" "$work/manifest" "$vault/secretspec.toml"
  if [[ $pool != default ]]; then printf '\n[pools.%s]\n' "$pool" >> "$registry"; fi
  cat >> "$registry" <<TOML
service_user = "$account"
service_group = "$account"
vault = "$vault"
vault_realpath = "$vault"
TOML
done
chmod 0444 "$registry"
for pool in blue green; do
  account="ss-endpoint-$pool"
  vault="/var/lib/$account"
  policy="/etc/sudoers.d/$account"
  "$client" --pool "$pool" print-sudoers --operator "$operator" --service-user "$account" > "$work/policy"
  visudo -cf "$work/policy" >/dev/null
  install -m 0440 "$work/policy" "$policy"

  # Deploy a protocol-compatible executable for this scheme; the JSON claim
  # launches it with exactly one "provider" argument. The pool is fixed here.
  cat > "$deploy/launch-$pool" <<EOF
#!/bin/sh
[ "\$#" -eq 1 ] && [ "\$1" = provider ] || exit 2
exec "$deploy/endpoint" --client "$client" --pool "$pool"
EOF
  chmod 0755 "$deploy/launch-$pool"
  printf '{"executable":"%s/launch-%s"}\n' "$deploy" "$pool" > "$claims/ss$pool.secretspec.json"
  chmod 0644 "$claims/ss$pool.secretspec.json"

  # Seed under the service identity. The read-only endpoint does not expose
  # a write API. Include NUL, invalid UTF-8, and two final line feeds.
  printf 'fixture-%s-private-marker\000\377\n\n' "$pool" > "$work/$pool.bytes"
  install -m 0600 -o "$account" -g "$account" "$work/$pool.bytes" "$vault/seed"
  runuser -u "$account" -- sqlite3 "$vault/secrets.db" <<SQL
CREATE TABLE secrets (item TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
INSERT INTO secrets VALUES ('endpoint-proof/default/PROOF_BYTES', readfile('$vault/seed')),
                           ('endpoint-proof/default/PROOF_FILE', readfile('$vault/seed'));
SQL
  rm "$vault/seed"
done
visudo -c >/dev/null

stock_get() {
  local pool=$1 name=$2
  runuser -u "$operator" -- "$deploy/secretspec" --file "$consumer" --reason endpoint-integration \
    get --provider "ss$pool://system" "$name"
}
for pool in blue green; do
  stock_get "$pool" PROOF_BYTES > "$work/actual" 2> "$work/$pool.stderr"
  cmp -s "$work/$pool.bytes" "$work/actual"
  runuser -u "$operator" -- "$client" --pool "$pool" audit-verify > "$work/$pool.audit"
  grep -Eq '^audit-verify: [1-9][0-9]* events' "$work/$pool.audit"
done
printf 'PASS: two stock CLI registrations read distinct byte-exact values through sudo\n'

# Give the broker a dedicated writable temporary directory through sudo's
# root-owned environment file. Its directory modification time also records a
# transient create/unlink, which a final directory listing would miss.
temp_probe="$deploy/blue-tmp"
install -d -m 0700 -o ss-endpoint-blue -g ss-endpoint-blue "$temp_probe"
printf 'TMPDIR=%s\n' "$temp_probe" > "$deploy/broker-env"
printf 'Defaults!%s env_file="%s/broker-env"\n' "$broker" "$deploy" > "$work/probe-policy"
visudo -cf "$work/probe-policy" >/dev/null
install -m 0440 "$work/probe-policy" /etc/sudoers.d/ss-endpoint-tmp
touch -d '2000-01-01 UTC' "$temp_probe"
before=$(stat -c %y "$temp_probe")
if runuser -u "$operator" -- "$client" --pool blue get PROOF_FILE --machine --reason=file-proof \
  > "$work/file.stdout" 2> "$work/file.stderr"; then exit 1; fi
[[ ! -s $work/file.stdout && -s $work/file.stderr ]]
[[ $(stat -c %y "$temp_probe") == "$before" ]]
printf 'PASS: a stored file-backed declaration is refused without creating a temporary file\n'

if stock_get blue PROOF_GENERATED > "$work/generated.stdout" 2> "$work/generated.stderr"; then exit 1; fi
[[ ! -s $work/generated.stdout && -s $work/generated.stderr ]]
if grep -Fiq "Secret 'PROOF_GENERATED' not found" "$work/generated.stderr"; then exit 1; fi
rows=$(sqlite3 -readonly /var/lib/ss-endpoint-blue/secrets.db \
  "SELECT count(*) FROM secrets WHERE item = 'endpoint-proof/default/PROOF_GENERATED'")
[[ $rows == 0 ]]
printf 'PASS: reading an unseeded generatable key fails without writing a value\n'

if stock_get green PROOF_ABSENT > "$work/missing.stdout" 2> "$work/missing.stderr"; then exit 1; fi
[[ ! -s $work/missing.stdout ]]
grep -Fiq "Secret 'PROOF_ABSENT' not found" "$work/missing.stderr"
mv /etc/sudoers.d/ss-endpoint-green "$work/revoked-grant"
visudo -c >/dev/null
if stock_get green PROOF_ABSENT > "$work/denied.stdout" 2> "$work/denied.stderr"; then exit 1; fi
[[ ! -s $work/denied.stdout && -s $work/denied.stderr ]]
if grep -Fiq "Secret 'PROOF_ABSENT' not found" "$work/denied.stderr"; then exit 1; fi
stock_get blue PROOF_BYTES > "$work/actual" 2> "$work/after-revocation.stderr"
cmp -s "$work/blue.bytes" "$work/actual"
printf 'PASS: revoking the green sudo grant yields a provider failure distinct from absence\n'

# Refuse the terminal event for a fixture read, after the attempt was recorded.
# Inspect the public machine stream directly as well as the stock CLI result.
ledger=/var/lib/ss-endpoint-blue/broker-audit.sqlite3
sqlite3 "$ledger" <<'SQL'
CREATE TRIGGER fixture_refuse_terminal BEFORE INSERT ON events
WHEN NEW.phase != 'attempt' BEGIN SELECT RAISE(ABORT, 'fixture terminal write failure'); END;
SQL
if runuser -u "$operator" -- "$client" --pool blue get PROOF_BYTES --machine --reason=terminal-proof \
  > "$work/terminal.stdout" 2> "$work/terminal.stderr"; then exit 1; else status=$?; fi
[[ $status == 126 && ! -s $work/terminal.stdout ]]
grep -Fq 'audit terminal failed' "$work/terminal.stderr"
if stock_get blue PROOF_BYTES > "$work/stock-terminal.stdout" 2> "$work/stock-terminal.stderr"; then exit 1; fi
[[ ! -s $work/stock-terminal.stdout && -s $work/stock-terminal.stderr ]]
[[ $(sqlite3 -readonly "$ledger" 'SELECT phase FROM events ORDER BY sequence DESC LIMIT 1') == attempt ]]
printf 'PASS: a terminal audit failure releases zero bytes through both interfaces\n'

# Check both stock diagnostics and persisted audit data. Only the redirected
# successful value stream may carry either synthetic marker.
for pool in blue green; do
  vault="/var/lib/ss-endpoint-$pool"
  sqlite3 -readonly "$vault/broker-audit.sqlite3" .dump > "$work/$pool.ledger"
  cp "$vault/.state/secretspec/audit.log" "$work/$pool.engine-audit"
done
base64 -w0 "$work/blue.bytes" > "$work/blue.b64"
base64 -w0 "$work/green.bytes" > "$work/green.b64"
if grep -aFq -f "$work/blue.b64" -f "$work/green.b64" -e 'fixture-blue-private-marker' -e 'fixture-green-private-marker' \
  "$work"/*.stderr "$work"/*.stdout "$work"/*.audit "$work"/*.ledger "$work"/*.engine-audit; then exit 1; fi
printf 'PASS: CLI diagnostics and both audit trails contain no fixture values\n'
