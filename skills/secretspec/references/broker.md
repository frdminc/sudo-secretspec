# Managed broker: `sudo-secretspec`

The rules in [SKILL.md](../SKILL.md) apply. `sudo-secretspec` is a
privilege-separated client: the vault belongs to a service account, and each
credential command reaches it through a narrow, passwordless `sudo` rule that
records a value-free audit entry.

## Contents

[Platforms](#platforms-and-versions) · [Commands](#commands) ·
[Verification](#verifying-presence-without-values) ·
[Supplying values](#supplying-a-value) ·
[Declarations](#declaration-lifecycle) · [History](#history-restore-and-destroy) ·
[Backups](#independent-backups) · [Lifecycle](#install-upgrade-and-removal) ·
[Pitfalls](#pitfalls) · [Health](#health-and-failures)

## Platforms and versions

| Host | Installed client | Configuration |
| --- | --- | --- |
| macOS | `/usr/local/bin/sudo-secretspec` | `/usr/local/etc/sudo-secretspec.toml` |
| Linux (`.deb` or tar installer) | `/usr/bin/sudo-secretspec` | `/etc/sudo-secretspec.toml` |
| NixOS | `/run/current-system/sw/bin/sudo-secretspec` | `/etc/sudo-secretspec.toml` |

The Debian and Ubuntu packages described here require 0.21.1-sudo.10 or later.
NixOS declares the boundary with `services.sudo-secretspec` and refuses
`install`, `uninstall`, `rollback` and `doctor`. A packaged bootstrap copy is
not the installed client.

`sudo-secretspec --version` is the authority for version markers such as
`0.21.1-sudo.8+`. An older client rejects newer flags. The package's
`AI-GUIDANCE.md`, where shipped, is the full policy contract.

## Commands

| Command | Purpose |
| --- | --- |
| `add NAME --description D --reason R [--optional\|--required]` | Declare a name (defaults to `required = false`). Stores no value. |
| `undeclare NAME --reason R` | Inverse of `add`; guarded (see below). |
| `set NAME --reason R` | Supply or rotate a value. |
| `delete NAME --reason R` | Drop a value, keeping the declaration. |
| `check --reason R` | Validate that required credentials are present. |
| `run [--scope S] --reason R -- cmd args...` | Run a child with the secrets. `--scope` selects a protected manifest scope (0.21.1-sudo.8+). |
| `get [--machine] NAME --reason R` | Writes one value to standard output. `--machine` (0.21.1-sudo.8+) frames it for a program. |
| `export --reason R` | Writes all resolved values as JSON to standard output. |
| `template-check --reason R` | Compare the runtime manifest with the tracked declarations. |
| `schema --reason R` | JSON Schema of the manifest's shape. |
| `export-declarations --reason R` | The manifest's exact bytes: names and descriptions, never values. |
| `restore`, `destroy` | Value history; operator decisions (see below). |
| `audit-verify` | Verify the audit ledger's hash chain. No reason. |
| `doctor` | Drift and health check. No reason. |
| `backup status\|run\|restore` | Independent backups. No reason. |
| `install`, `uninstall`, `rollback` | Operator-only lifecycle. |

There is no `config`, `import`, `init`, `cache` or `audit` command. The absence
is deliberate: ask the operator instead of using `secretspec`.

```sh
sudo-secretspec run --reason "query provider API" -- command args...
sudo-secretspec check --reason "validate required credentials"
sudo-secretspec template-check --reason "confirm manifest matches declarations"
```

### What `run` puts in the child

- The child inherits your environment (without `SECRETSPEC_*` variables) plus
  every resolved secret, or only the scope's members under `--scope`.
- Without `--scope`, an unset optional secret is simply omitted, so an older
  inherited variable of the same name survives.
- A missing required secret stops the child from starting.
- A long-lived program started under `run` passes all of it to its own
  subprocesses. Have it read what it needs and remove the rest before starting
  any.

A service that needs one value in memory can instead be given the secret's
**name** and call `get` itself: argument list, empty standard input, captured
output, nothing logged. That value goes to the program, never to you. Declare
the name first.

## Verifying presence without values

All required secrets (exit 0 present; 1 missing or failed; 2 refused; 126
outcome not recorded):

```sh
sudo-secretspec check --reason "validate required credentials"
```

Judge by exit status. The report names secrets without values; it is written to
standard error, and some releases used standard output, so capture both. `check`
can generate and store a missing secret that is declared with `generate`.

One name. Replace `NAME` throughout:

```sh
env -u NAME sudo-secretspec run --reason "verify NAME resolves" -- \
  sh -c 'if [ -n "${NAME:-}" ]; then echo "NAME present"; else echo "NAME empty or absent"; fi'
```

`env -u` stops a stale inherited variable from passing. No output means the
broker did not run the child: the result is unknown.

A non-empty value can still be wrong (a masked on-screen rendering or a copied
label). When the issuer documents a format, test it inside the child and print
only pass or fail:

```sh
env -u NAME sudo-secretspec run --reason "check NAME format" -- \
  sh -c 'case "${NAME:-}" in EXPECTED_PUBLIC_PREFIX*) echo pass ;; *) echo fail ;; esac'
```

To prove what a token can reach, run a short probe under `run` that prints only
HTTP statuses or pass/fail, then delete the probe. If a stored value is wrong,
do not parse a key out of it: `delete` it and collect it again.

## Supplying a value

`set` shows a hidden prompt on a terminal. Otherwise it reads all of standard
input, requires UTF-8, trims leading and trailing whitespace and rejects an
empty value.

- When a person holds the value, use the collection helper in
  [collect.md](collect.md). Never ask them to paste it into the chat.
- When piping from a clipboard or password manager, validate and forward in one
  process, so a later copy cannot be stored by mistake. Nothing in the pipeline
  may print the value.
- Never read the value back to compare it.

## Declaration lifecycle

Tracked files hold declarations only.

- **Persistent name:** add it to the tracked declarations source through review
  and release.
- **Runtime declaration:** `add` changes the runtime manifest at once, so
  `template-check` reports drift until you mirror the declaration or undo it. On
  a host with no tracked source (`template-check` says `no tracked declaration
  source configured`) there is nothing to mirror.

```sh
sudo-secretspec add NAME --description "what it is" --reason "purpose"
sudo-secretspec set NAME --reason "purpose"
# undo, in this order:
sudo-secretspec delete NAME --reason "purpose"
sudo-secretspec undeclare NAME --reason "purpose"
```

- Names must match `^[A-Z][A-Z0-9_]*$`. A bad name fails as `invalid secret
  name`; ignore any hint from an old client about `--reason-sha256`.
- `set` on an undeclared name fails (`is not defined in profile`) and writes
  nothing. Declare it only with the operator's authorisation, then mirror it.
  `install --declarations` neither merges new names into an adopted vault nor
  removes old ones.
- Without `--optional` or `--required`, `add` explicitly writes
  `required = false` so declaring a name ahead of `set` does not break `run`
  for unrelated consumers. Pass `--required` only when you want `required = true`
  immediately; `--optional` remains accepted and conflicts with `--required`.
  (Older releases omitted `required` and inherited the profile default,
  usually required — pass `--optional` when talking to an older client.)
- Between `add` and `set` (the declaration-to-value gap), an optional
  declaration is simply absent from `run` (without `--scope`) and passes
  `check`, whereas a required but unset declaration fails `check` and stops
  every `run` on the host until `set` or `undeclare`. `add` cannot change an
  existing declaration.
- `undeclare` refuses a tracked name and a name that still holds a value.
- The broker rolls back a failed change and records `unknown` if it cannot
  prove restoration. Report that state.
- `database is locked` before a command starts means another broker call holds
  the ledger and nothing ran. Retry after a few seconds; `doctor` names a lasting
  holder as `LEDGER_LOCK_HELD`.

## History: restore and destroy

`restore [NAME] --to SEQ [--force] [--all]` writes captured historical values
back over current ones. `destroy NAME` removes a name's captured history for
good. Run either only when the operator asks for that exact action. `--force`,
`--all` and `destroy` also require the operator to authenticate.

## Independent backups

`backup status` is a non-secret health report. `backup run` captures and
replicates a snapshot; `backup restore COMMIT DESTINATION` decrypts a full
commit into a new isolated directory and never overwrites the live vault. Both
require operator authentication. They require 0.21.1-sudo.6 or later on macOS
and 0.21.1-sudo.10 or later on Linux.

Missing, stale or unreplicated backups are advisory `doctor` findings: report
them and carry on. An advisory never authorises installing services, decrypting
backups, repairing a vault or changing keys. Keep recovery keys outside the vault
and Git. A successful push is not a verified restore.

## Install, upgrade and removal

Only with explicit operator authorisation. These commands authenticate through
interactive `sudo` even with `--dry-run`, so never loop or schedule them.

- Package upgrades replace files only. The boundary stays on the old version
  until the operator runs `install` **from the newly delivered media**, because
  `install` copies from the tree of its own executable:
  - Homebrew: `"$(brew --prefix)"/opt/sudo-secretspec/libexec/sudo-secretspec install`
  - Debian/Ubuntu: `/usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec install`
  - Tar media: `./libexec/sudo-secretspec install` from the extracted directory
  - NixOS: rebuild the system
- On a boundary at 0.19.1-sudo.16 or earlier, `install` without
  `--adopt-existing` can destroy stored values, and a successful `--dry-run`
  does not prove otherwise. Newer installers adopt the configured vault
  themselves; the flag is still needed for a vault found only by path scan.
- Before 0.19.1-sudo.24, adoption refused a vault without a `.env` file although
  a migrated vault need not have one.
- Rehearse a cross-version upgrade in a disposable macOS guest before the live
  cutover (`tart` skill): baseline, install the new media, adopt, roll back,
  and boot a pre-adoption clone, checking `doctor`, `template-check`,
  `audit-verify` and a synthetic value at each step. The 0.21.1-sudo.5 → .16 →
  .5 path passed this way on 2026-12-13. A passing rehearsal does not replace a
  restore-tested recovery point for the live host.
- Install the release through the package manager, not a hand-extracted bottle.
  A hand-extracted 0.21.1-sudo.5 bottle crashed in `sqlite3_threadsafe()`
  opening the ledger; the Homebrew install, with its `sqlite` dependency, did
  not.
- Homebrew 7 needs `HOMEBREW_DEVELOPER=1` to install a local bottle file
  (otherwise `Invalid tap name`), and prompts `[y/n]` on a TTY when an upgrade
  adds a dependency (0.21.1-sudo.16 adds `age`); pass `--yes` or
  `HOMEBREW_NO_ASK=1` when scripted.
- 0.21.1-sudo.5 `install --declarations` accepts a manifest without `[project] revision`, but
  the broker then refuses it (`missing field revision`). Include
  `revision = "1.0"`.
- Run `template-check` before upgrading. A failure usually means names were
  added with `add` and the installed template never refreshed. Releases before
  0.21.1-sudo.16 cannot show the difference (no `export-declarations`). Upgrade
  anyway: the installer keeps the runtime manifest and warns. Then commit the
  value-free `export-declarations` output as the tracked declarations and run
  `install --declarations` with it again; `template-check` then passes. Runtime
  order and flags win (mac, 2026-12-13: order plus one `required` flag).
- Never run `uninstall` to get around a failed check, and never pass
  `--purge-vault` or `--remove-service-user`.

## Pitfalls

- Credential commands need no password. `sudo -n true` failing does not mean
  `run` will fail: the passwordless rule covers only the broker. Try the command
  before calling it blocked.
- Permission denied when inspecting the protected store is expected and does not
  mean files are missing.
- `template-check` compares raw bytes by design; formatting changes are drift.
- A consumer may rename a secret downstream. Find the declared name in the
  consumer's configuration before concluding a secret is missing.
- Reasons are hashed in the ledger but may reach other audit interfaces. Never
  put values in them.
- Client labels are hints, not authenticated identities: every authorised local
  caller can use every managed credential.
- A watchdog may alert but must never repair.
- `check | head` can end in a broken-pipe error; that is not a missing secret.

## Health and failures

```sh
sudo-secretspec audit-verify
```

`audit-verify` checks the ledger without reading secret values. On macOS,
operators can also run `sudo-secretspec doctor`. On Debian and Ubuntu, ask a
host administrator to run it. On NixOS, check the declarative module and use
the mediated `check` and `audit-verify` commands.
Exit 0 can include advisory findings: read each finding's `advisory` field,
report advisories and continue. Any non-advisory finding is a hard stop.
`CLIENT_SHADOWED` means another binary would run instead of the installed
client; report the path and stop.

On any broker, audit, authorisation or drift failure, report the non-secret
error and stop. Attempt no fallback store, manifest, provider, link, copy,
permission change or repair.
