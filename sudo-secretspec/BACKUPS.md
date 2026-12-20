# Encrypted vault backups

The backup commands ship on macOS from 0.21.1-sudo.6. The Debian, Ubuntu and NixOS instructions below require 0.21.1-sudo.10 or later. On .9 and earlier Linux releases, use the host’s existing backup system and verify an isolated restore before changing the broker.

## What is protected (0.21.1-sudo.6+)

The backup captures the complete managed vault, including declarations,
`secrets.db`, `broker-audit.sqlite3`, and `broker-history.sqlite3` when present.
SQLite's backup API folds committed journal/WAL state into standalone database
images. The service verifies integrity and the audit chain, and rejects a capture
that changes while it is being assembled or contains a new unresolved audit attempt.
An interrupted operation can leave an audit attempt unresolved indefinitely:
this is an operator-visible backup failure, never an excuse to invent an audit
outcome or replace the last good snapshot with incomplete data.

An explicitly validated offline recovery may carry a root-controlled historical
audit anchor: the original ledger head plus the exact sequence, transaction UUID,
and event hash of every acknowledged interrupted attempt. Capture verifies the
anchored prefix and rejects any new pending event. It never learns an exception
from the live vault, advances an age cutoff, or rewrites audit outcomes. The
anchor is retained inside encrypted snapshots; the historical count is public
health metadata. Without such offline evidence, an unresolved attempt still
blocks capture.

### Unfinished audit attempts (0.21.1-sudo.13+ for the behaviour described)

The broker writes an `attempt` event before it reads or changes anything and a
`success`, `failure` or `unknown` event when it finishes. A broker process which
is killed in between (a caller timeout, a `kill`, a reboot) leaves an attempt with
no outcome. The ledger cannot say what happened to it and nothing may guess: the
event stays, unchanged, and capture refuses a vault holding one the anchor does
not list (`AUDIT_NEW_UNFINISHED_OPERATION`). The ledger records the operation,
the secret names and the time, but not the caller's process; the client family
(`claude`, `codex`, ...) is recorded, and a launcher that is none of them can
name itself with `SUDO_SECRETSPEC_CLIENT` (only a family the ledger knows is
accepted).

**Broker calls settle their own attempts (0.21.1-sudo.13+).** Before a broker
call appends its `attempt` it creates `.inflight/<transaction>` in the vault and
holds a lock on it until it has appended its outcome. The kernel releases that
lock when the process ends for any reason, `SIGKILL` and a reboot included, so a
marker nobody holds, for a transaction with an attempt and no outcome, proves
that the broker is gone. The next broker call (at most 50 markers per call, only
ones older than a minute) appends an `unknown` event (result code 125) for it
through the normal chained append and removes the marker. Nothing in the ledger
is rewritten and the chain stays valid; the outcome is not invented, it is
`unknown` because the one process that knew it is dead. A broker that receives
`SIGTERM`, `SIGHUP` or `SIGINT` between the two events appends the `unknown`
event itself and exits `128` plus the signal number. Backups do not include
`.inflight`, and `doctor` reports a marker left unsettled as the advisory
`INFLIGHT_STALE`.

This covers only attempts written by a broker of that version, and only those: an
attempt without a marker (every earlier one) is never touched, because nothing
proves it is dead. Those stay unfinished. To preserve the existing audit chain,
install an offline anchor (`build_offline_anchor` in the helper, run by an
operator against a protected image of the vault) listing the interrupted
attempts as `audit_anchor` in the protected configuration. It records the
attempts as honestly incomplete history and never changes a byte of the ledger.
Acknowledging an attempt on the strength of its age or of a live-vault claim is
deliberately not offered: a service that learned exceptions that way would let a
process which can kill the broker, or write the ledger, hide its own attempts.

If preserving historical audit events is not required for a vault, an
authenticated host operator can instead start a fresh ledger chain with
`sudo-secretspec audit-rotate` (0.21.1-sudo.18+). It always requires
authenticated `sudo` (never granted via NOPASSWD sudoers), refuses while any
broker write or `.inflight` lock is active or while `audit_anchor` is set for
that vault, moves `broker-audit.sqlite3` (its SQLite sidecars, and unlocked
`.inflight` markers) into a root-only archive directory beside the vault
(`<vault-parent>/sudo-secretspec-audit-archive-<UTC-timestamp>` by default, or
`--archive-dir`) — or removes them with `--discard` — and initializes a fresh
empty ledger while leaving `secrets.db`, `secretspec.toml`, and
`broker-history.sqlite3` untouched. On NixOS, where the broker skips the
imperative vault directory lock, run `audit-rotate` while no new broker calls
are being launched. After rotation, confirm with `sudo-secretspec audit-verify`,
`sudo-secretspec doctor`, and `sudo-secretspec backup run`.

Capture remembers its last audit verification (0.21.1-sudo.12+) in
`audit-verified.json` in the state directory, readable by root only. A captured
audit database identical to that one is not verified again. In a changed one,
every earlier row is read and compared exactly with what was verified, and only
the new rows have their hashes derived again. Any other difference, a missing or
damaged file, or a different helper, Python or SQLite verifies every row. Pending
attempts and the historical anchor are checked on every capture. Restore,
migration and verification never use the file. Deleting it is safe.

Every accepted changed snapshot is encrypted with `age` before being committed
to a dedicated local Git repository. The repository is separate from the vault
and from source control. A second machine holds an append-only bare Git copy.
There is no GitHub hosting requirement. Retained commits are not automatically
pruned; storage exhaustion produces a warning/failure, not history deletion.
Deleting or destroying a secret in the live vault does **not** erase it from
previous encrypted backups. Backups and their recovery keys are sensitive.

The root-owned backup service captures at startup, hourly, and after debounced
filesystem changes. Parent-directory watches detect removal and recreation;
file watches detect content updates and replacement. Missing vaults generate an
incident and preserve the last valid backup. Backups do not recreate a missing
live vault. Replication retries independently after remote outages.

## Explicit setup (0.21.1-sudo.6+)

Package installation only ships files. It never edits sudoers, creates recovery
keys, enables services, or provisions a remote repository. Review the shipped
installer and choose an SSH destination before running setup explicitly:

**New installations should use the [compact archive](#compact-archive-0211-sudo11)
(0.21.1-sudo.12+)**, which stores only the changed pages of each point instead of
a full copy of the vault. Name a new local directory with `--compact-archive` and
a new, empty repository with `--remote-repo`:

```bash
# macOS; replace the operator, host, and remote path with your own values.
# --compact-archive requires 0.21.1-sudo.12+; setup needs administrator authentication.
sudo /usr/bin/python3 "$(brew --prefix sudo-secretspec)/share/sudo-secretspec/backup/install.py" \
  --operator YOUR_LOCAL_USER \
  --remote-host YOUR_BACKUP_HOST \
  --remote-repo /absolute/path/to/sudo-secretspec-compact.git \
  --compact-archive /var/db/sudo-secretspec-backup/compact \
  --activate
```

Without `--compact-archive` a first installation uses the full format.

Use `--remote-user YOUR_MIRROR_USER` (0.21.1-sudo.17+) when the mirror uses a
different login. `--operator` still names the local account that runs the
bootstrap SSH connection. When `--remote-user` is omitted, the remote login
defaults to the operator and takes precedence over the SSH alias's `User`.
For a new setup with `--remote-user`, the installer records the alias's
resolved hostname, port and host key alias for the root backup service.
Use a directly reachable mirror.

Use `--source-id SOURCE_ID` when two or more independent backup sources share
one remote Unix mirror account (see
[Multiple independent sources under one mirror account](#multiple-independent-sources-under-one-mirror-account)).
`SOURCE_ID` must be a strict slug matching `[a-z0-9][a-z0-9._-]{0,63}` with no
`..`, no leading dot/dash/underscore, and no trailing dot. Each source keeps its
own recovery identity, bare repository, `git-only` forced-command wrapper, and
`authorized_keys` binding under `~/.config/sudo-secretspec-backup/sources/<source-id>/`
on the mirror account. Omitting `--source-id` preserves the existing
single-source layout.

### Running the installer again (0.21.1-sudo.12+)

Run it again with the same `--operator`, `--remote-host`, `--remote-repo`,
`--remote-user` (if supplied), and `--source-id` (if configured) to
upgrade the helpers. A rerun keeps the format, archive, mirror, source ID,
recipient, SSH command and other settings in the protected configuration. It
creates no keys, copies none to the mirror, changes nothing on the mirror or in
the pinned host keys, and starts the service only with `--activate`. Before
changing anything it reads the configured mirror with the installed key, and it
refuses a different mirror, a missing or changed `--source-id` (including
adding `--source-id` to an existing legacy single-source configuration), a
different or newly added `--compact-archive`, other vault or state
directories, and a damaged configuration. After a migration, pass the compact
mirror (`compact_remote`) as `--remote-repo`. Repair a changed host key or
mirror access yourself before rerunning.

The compact archive directory must not exist yet (or be empty and owner-only),
sit in the backup state directory or under a root-owned parent, and stay apart
from the vault, keys, helpers, original history and temporary or system
directories. A first compact installation refuses a mirror that already holds
history, and a host that has history but no configuration.

The operator must already be able to authenticate to the remote host using SSH,
independently of credentials held in the vault being backed up. Verify the SSH
host key before setup. The installer creates a dedicated recovery identity
outside the vault and Git, copies it to a protected location on the second
machine, and verifies decryption with both copies. It provisions a separate
restricted SSH key for Git replication and refuses destructive remote updates.
Neither recovery identity belongs in Git, logs, command arguments, or chat.

Installed macOS paths (0.21.1-sudo.6+):

| Purpose | Path |
|---|---|
| Protected helper | `/usr/local/libexec/sudo-secretspec-backup/backup.py` |
| Protected configuration | `/usr/local/etc/sudo-secretspec-backup.json` |
| Local encrypted history and private state | `/var/db/sudo-secretspec-backup/` |
| Local recovery identity | `/var/root/.config/sudo-secretspec-backup/recovery.agekey` |
| Public non-secret health summary | `/usr/local/var/run/sudo-secretspec-backup/status.json` |

### Multiple independent sources under one mirror account

By default (no `--source-id`), the mirror account reserves one recovery
identity (`~/.config/sudo-secretspec-backup/recovery.agekey`) and one
forced-command wrapper (`~/.config/sudo-secretspec-backup/git-only`). That
works when each source has its own remote Unix account via `--remote-user`.

When multiple independent hosts or vaults share a single mirror Unix account,
give each source a unique `--source-id` and its own bare repository path:

```bash
# Source A
sudo /usr/bin/python3 /usr/lib/sudo-secretspec/installer/share/sudo-secretspec/backup/install.py \
  --operator YOUR_LOCAL_USER \
  --remote-host YOUR_BACKUP_HOST \
  --remote-user shared-backup \
  --source-id host-a \
  --remote-repo /srv/backups/host-a-compact.git \
  --compact-archive /var/lib/sudo-secretspec-backup/compact \
  --activate

# Source B (same --remote-user, distinct --source-id and --remote-repo)
sudo /usr/bin/python3 /usr/lib/sudo-secretspec/installer/share/sudo-secretspec/backup/install.py \
  --operator YOUR_LOCAL_USER \
  --remote-host YOUR_BACKUP_HOST \
  --remote-user shared-backup \
  --source-id host-b \
  --remote-repo /srv/backups/host-b-compact.git \
  --compact-archive /var/lib/sudo-secretspec-backup/compact \
  --activate
```

Remote layout under the mirror account's `$HOME`:

| Layout | Recovery identity | Forced-command wrapper | Repository metadata |
|---|---|---|---|
| Legacy single-source (no `--source-id`) | `~/.config/sudo-secretspec-backup/recovery.agekey` | `~/.config/sudo-secretspec-backup/git-only` | None (append-only Git config only) |
| Namespaced (`--source-id <id>`) | `~/.config/sudo-secretspec-backup/sources/<id>/recovery.agekey` | `~/.config/sudo-secretspec-backup/sources/<id>/git-only` | `~/.config/sudo-secretspec-backup/sources/<id>/repository.json` and `sudo-secretspec.sourceid` in the bare repo |

Isolation and compatibility guarantees:

- **Per-key repository binding.** Each source's `authorized_keys` line uses
  `restrict,command="<home>/.config/sudo-secretspec-backup/sources/<id>/git-only"`
  and accepts only `git-receive-pack` and `git-upload-pack` for that source's
  exact repository path. Requests naming another source's repository exit 126
  with no output.
- **No key or repository reuse.** Provisioning refuses to bind an SSH public
  key that is already authorized with a different binding (including an
  unrestricted key), refuses to bind a repository owned by another source (via
  `sudo-secretspec.sourceid`, another source's `repository.json`, or the legacy
  `git-only` wrapper), and refuses to repoint an existing `--source-id` to a
  different repository.
- **Append-only and per-source recovery verification.** Every source repository
  sets `receive.denyDeletes=true`, `receive.denyNonFastForwards=true`,
  `gc.auto=0`, `receive.autogc=false`, and `maintenance.auto=false`, and
  initial provisioning runs the `age` decryption challenge against that
  source's own remote `recovery.agekey`.
- **Coexistence without touching legacy sources.** An existing single-source
  host can remain on the legacy layout indefinitely while new sources join the
  same Unix account with distinct `--source-id` values and separate
  repositories. Adding a new namespaced source never modifies legacy
  `recovery.agekey`, legacy `git-only`, or existing `authorized_keys` entries.
- **Local configuration stays private.** When `--source-id` is configured, the
  source host records `"source_id"` in its protected backup JSON config (and
  `backup.py` validates it fails closed). The public `status.json` health file
  does not expose `source_id`.

#### Migrating a single-source host to `--source-id`

You do not need to migrate an existing single-source host just to add another
source with `--source-id`. If you want every source under the shared account to
use the namespaced layout, migrate one source at a time while keeping a rollback
copy:

1. **Stop the source backup service and snapshot rollback state.**
   On Linux stop `sudo-secretspec-backup.service` (on macOS boot out
   `system/com.djbclark.sudo-secretspec-backup`). Save a root-only copy of the
   local protected configuration (`/etc/sudo-secretspec-backup.json` or
   `/usr/local/etc/sudo-secretspec-backup.json`) and, on the mirror account,
   save a `0600` backup copy of `~/.ssh/authorized_keys`. Note the remote bare
   repository path (`<repo>`) and its current `refs/heads/main` commit ID.
2. **Stage the namespaced remote directory (keep legacy files for rollback).**
   As the mirror account, with `umask 077`:
   - Create `~/.config/sudo-secretspec-backup/sources/<id>` (`0700`).
   - Copy `~/.config/sudo-secretspec-backup/recovery.agekey` to
     `~/.config/sudo-secretspec-backup/sources/<id>/recovery.agekey` (`0600`)
     and verify the two files match byte-for-byte.
   - Write `~/.config/sudo-secretspec-backup/sources/<id>/repository.json`
     (`0600`) containing:
     `{"repo": "<repo>", "resolved_repo": "<realpath-of-repo>", "source_id": "<id>"}`.
   - Copy `~/.config/sudo-secretspec-backup/git-only` to
     `~/.config/sudo-secretspec-backup/sources/<id>/git-only` (`0700`) and
     confirm it accepts only `git-receive-pack` and `git-upload-pack` for
     `<repo>`.
3. **Bind the repository and SSH key.**
   As the mirror account:
   - Run `git --git-dir "<repo>" config --local sudo-secretspec.sourceid "<id>"`
     and confirm `receive.denyDeletes=true`, `receive.denyNonFastForwards=true`,
     `gc.auto=0`, `receive.autogc=false`, and `maintenance.auto=false` remain set.
   - Replace only this source's line in `~/.ssh/authorized_keys` so its forced
     command points to
     `restrict,command="<home>/.config/sudo-secretspec-backup/sources/<id>/git-only"`.
     Leave all other `authorized_keys` lines untouched.
4. **Update the source host configuration.**
   Add `"source_id": "<id>"` to the local protected backup JSON config, leaving
   `remote` / `compact_remote`, `compact_archive`, `identity`, `recipient`, and
   `ssh_command` unchanged.
5. **Verify before retiring legacy files.**
   - Rerun `install.py` with the same flags plus `--source-id <id>` (and
     `--activate` once ready); confirm it succeeds without changing remote keys
     or mirror settings.
   - Run `sudo-secretspec backup run` and `sudo-secretspec backup status`.
   - Confirm cross-repository refusal: probe a different repository path over
     SSH with this source's replication key and confirm exit status `126` with
     no output.
   - Verify an isolated restore from `<repo>` using
     `sources/<id>/recovery.agekey`.
6. **Retire legacy files (only after verification passes).**
   Remove `~/.config/sudo-secretspec-backup/git-only` and
   `~/.config/sudo-secretspec-backup/recovery.agekey` only if no other source
   still relies on the legacy single-source layout.

**Rollback.** If any check fails before step 6, stop the backup service,
restore the saved `~/.ssh/authorized_keys` line pointing back to
`~/.config/sudo-secretspec-backup/git-only`, run
`git --git-dir "<repo>" config --local --unset sudo-secretspec.sourceid`,
restore the saved local JSON config (without `source_id`), remove
`~/.config/sudo-secretspec-backup/sources/<id>`, and restart the service.

## Linux setup

**Debian and Ubuntu with systemd.** Install the fork’s Debian package, provision the broker, and confirm that the backup operator can reach the mirror over SSH using a verified host key. Review the backup installer from the package. Run it explicitly to provision the encrypted history and start the backup service.

```sh
# New installation, compact format (--compact-archive requires 0.21.1-sudo.12+).
sudo /usr/bin/python3 -I /usr/lib/sudo-secretspec/installer/share/sudo-secretspec/backup/install.py \
  --operator YOUR_LOCAL_USER --remote-host YOUR_BACKUP_HOST \
  --remote-repo /absolute/path/to/vault-compact.git \
  --compact-archive /var/lib/sudo-secretspec-backup/compact --activate
sudo-secretspec backup status
```

See [running the installer again](#running-the-installer-again-0211-sudo11)
before an upgrade.

**NixOS.** Use the fork’s flake module. Provision a protected recovery identity outside the Nix store and an append-only bare Git mirror. Set `services.sudo-secretspec.backup.enable`, and configure the runtime key and known-hosts paths for the chosen mirror. For a new installation (0.21.1-sudo.12+) set `backup.compact.archive` and `backup.compact.remote` (a new, empty mirror) and leave `backup.remote` unset; the full format uses `backup.remote` alone. The module builds the protected configuration at runtime. [Module options](../nix/backup.nix)

**Mirror resource use (next downstream release after .10).** Each changed capture still appends an encrypted snapshot. The helper streams large ciphertexts, disables Git delta search and uses one pack thread. On a command timeout or service stop it kills the command’s local process group. After a failed push the running watcher continues local captures and waits five minutes before another mirror attempt. The watcher catches up one snapshot per push, verifies the remote ref, then schedules another attempt after five seconds while behind. Health continues to report the mirror as stale until it reaches the current local commit. A link too slow to deliver even one snapshot within the 60-second push timeout still needs attention. Check `mirror_error` and the last verified mirror time before relying on the remote copy.

For an existing or manually provisioned mirror, run the following on the receiving host as the repository owner before resuming replication. Replace the example path with the bare backup repository. These repository-local settings prevent a push from launching a detached automatic repack of the encrypted history. Preserve the existing delete and non-fast-forward protections.

```sh
git -C "/path/to/history.git" config --local receive.autogc false
git -C "/path/to/history.git" config --local maintenance.auto false
git -C "/path/to/history.git" config --local --get receive.autogc
git -C "/path/to/history.git" config --local --get maintenance.auto
```

Both reads should print `false`. The updated backup installer sets these on mirrors that it provisions.

**Verification.** Run `sudo-secretspec backup status` before and after a broker change. A nonzero exit calls for investigation even when the local and mirrored commits match. A failed capture leaves both repositories at the last good snapshot. Restore a known revision to a fresh directory in an isolated guest and verify both its contents and audit ledger. Deletion attribution is a separate opt-in, [described below](#deletion-attribution-on-linux).

## Commands and health (0.21.1-sudo.6+)

```bash
sudo-secretspec backup status
sudo-secretspec backup run
sudo-secretspec doctor
```

`backup status` reads only a bounded, root-owned health summary and returns
nonzero when backup protection needs attention. It does not open the vault or
read keys. `backup run` authenticates through sudo and invokes only the fixed
installed helper/configuration. There are no caller-selected helper, provider,
configuration, or repository flags on the public command. The existing
NOPASSWD broker rules do not authorize backup lifecycle operations.

`doctor` remains read-only. Backup findings are **advisory** and do not disable
credential operations or make an otherwise healthy boundary fail:

| Finding (0.21.1-sudo.6+) | Meaning |
|---|---|
| `BACKUP_NOT_CONFIGURED` | No protected health record exists; setup or the first backup has not completed. |
| `BACKUP_UNHEALTHY` | The health record is invalid/unsafe, capture or replication failed, or no validated snapshot exists. |
| `BACKUP_SCRUB_FAILED` | The compact archive failed its scheduled integrity check. Verify a restore from the other copy before upgrading or retiring backup media. |
| `BACKUP_STALE` | No successful current-vault check within two hours, or timestamps are invalid/future-dated. |
| `BACKUP_REPLICATION_STALE` | The mirror has not recently verified the current local backup commit. |
| `BACKUP_HISTORICAL_UNRESOLVED` | Known interrupted attempts from an anchored offline recovery remain preserved; this alone does not make backup status fail. |

An old snapshot is healthy when recent checks prove the vault remains unchanged.
A recent failed attempt is not successful protection. Inspect the private
incident log and service health rather than rerunning setup over a missing
vault. Normal backup use requires no plaintext export to the caller.

## Compact archive (0.21.1-sudo.12+)

The original format stores a complete encrypted copy of the vault for every
changed point. The compact archive (0.21.1-sudo.12+) stores one immutable segment
per point: the file list and metadata, the original backup manifest and the
changed 4 KiB pages of every file. A segment is one xz stream (Python's built-in
`lzma`) encrypted with `age`. No other library or interpreter is needed.

It is off until the protected configuration names it. Installing the package never
sets these keys. A first setup does with `--compact-archive` or the NixOS
`backup.compact` options (0.21.1-sudo.12+); an existing full-format host changes
only through the migration below.

NixOS options (0.21.1-sudo.12+), under `services.sudo-secretspec.backup`:

```nix
# 0.21.1-sudo.12+
compact.archive = "/var/lib/sudo-secretspec-backup/compact";
compact.remote = "backup@mirror.example.net:/srv/backup/vault-compact.git";
# optional: compact.pushBatchBytes, compact.memoryLimitBytes, minChangeIntervalSeconds
```

On a NixOS host with full-format history, keep `remote`, run `compact-migrate`
first (`systemctl cat sudo-secretspec-backup.service` shows the interpreter,
helper and `--config` path to use), then add the `compact` options and rebuild.
Without a completed migration in that directory the configuration unit fails and
backups stay stopped until the options are removed or the migration is finished.

| Key (0.21.1-sudo.12+) | Meaning | Default |
|---|---|---|
| `compact_archive` | New dedicated directory. Ongoing capture writes here and leaves the original history alone. | unset |
| `compact_remote` | New bare mirror for the compact archive. It must differ from `remote`; without it there is no replication. | unset |
| `compact_push_batch_bytes` | Ciphertext grouped into one catch-up push. A larger single segment is pushed alone. | 4 MiB |
| `compact_memory_limit_bytes` | Largest total file size of one point. Capture, migration, restore and verification refuse more (see Memory use). | 1 GiB |
| `compact_checkpoint_points` | Write a self-contained full point after this many points. `0` disables. | 1024 |
| `compact_checkpoint_bytes` | Write one after this much delta ciphertext. `0` disables. | 256 MiB |
| `compact_scrub_interval_seconds` | How often every stored object is checked against its id. `0` disables. | 86400 |
| `min_change_interval_seconds` | Minimum spacing between change-triggered captures, grouping frequent small writes into one point. Hourly capture is unaffected. | 0 |
| `audit_batch_seconds` (0.21.1-sudo.12+) | Maximum seconds from the first pending audit-only change to a capture attempt (0–300). Other changes inside the backed-up vault, including secrets and `secretspec.toml`, trigger a prompt capture. The next point includes all committed audit rows since the previous point. Set `min_change_interval_seconds` to 0 when enabling this option. | 0 |

Managed reads may append to both the SQLite audit ledger and
`.state/secretspec/audit.log`. These writes share one audit window. Some engines
also reset permissions on `secrets.db` during a read. When only its change time
moves, the watcher checks up to 1 MiB against the last capture. A larger file,
a failed check, or different content triggers a prompt capture.
After a failed capture, the watcher retries on new changes after two quiet seconds,
or after 30 seconds of continuous writes. A successful capture restores audit batching.
If the same audit ledger error comes back (0.21.1-sudo.13+: an unfinished attempt,
a broken chain or head, or an unusable anchor), further change-triggered captures
wait 60 seconds, then 120, doubling up to 30 minutes. The hourly capture still runs.
A success, a different error, or a replaced anchor file ends the wait; other errors
keep the schedule above. An unfinished attempt is retried once, a second later, in
case its operation was still running, and waits 15 minutes before backing off, so a
long prompt does not delay captures; a broken chain, head or anchor is not
retried inside the capture. A failed capture contacts the mirror only to deliver
a snapshot it lacks.

The directory's parent must be owned by the executing user and not writable by
others, and no other user may be able to replace any directory above it. A
directory holding anything else is refused. The installer and the NixOS module
also refuse temporary directories and directories the service cannot write, such
as `/usr` and `/efi` on Linux. The mirror needs the same
append-only settings as the original one (no deletes, no non-fast-forward
updates, automatic maintenance off), and its SSH restriction must allow the new
repository path.

### Migrate, verify, switch (0.21.1-sudo.12+)

Run as root on the recovery host with the installed helper. Migration and
verification need the recovery identity named in the configuration.

```sh
# 0.21.1-sudo.12+. Use /usr/libexec/... and /etc/... on Linux.
helper=/usr/local/libexec/sudo-secretspec-backup/backup.py
sudo /usr/bin/python3 -I "$helper" compact-migrate /var/db/sudo-secretspec-backup/compact
sudo /usr/bin/python3 -I "$helper" compact-verify \
  --archive /var/db/sudo-secretspec-backup/compact \
  --source-repo /var/db/sudo-secretspec-backup/history
```

`compact-migrate` reads the original history without changing it. It decrypts one
snapshot at a time in memory, checks every file against that snapshot's manifest,
writes the segment, then decrypts it again and compares before publishing. After
an interruption, run the same command: it re-verifies what exists and continues.
Run it again to pick up points captured since the last run. Capture into an
archive is refused while its migration is incomplete. A source commit older than
one already migrated, or than the one an unfinished run asked for, is refused with
`MIGRATION_SOURCE_OLDER` and nothing changes.

`compact-verify` replays every point. `--source-repo` decrypts each original and
compares all file hashes. If the original history has advanced, either migrate
again or pass the migrated commit as `--source-tip`. Database integrity and audit
chain checks write plaintext, so they run only with `--workdir` naming a private
directory: the latest point, plus every Nth point with `--check-every N`. The
temporary copy is removed.

To switch: stop the backup service, run `compact-migrate` once more, verify, add
`compact_archive` (and `compact_remote`) to the configuration, then start the
service. Capture refuses to start over full-format history which the archive does
not hold completely: `COMPACT_MIGRATION_REQUIRED` for an empty archive,
`COMPACT_MIGRATION_STALE` when the history is newer than the last migrated point.
Run `compact-migrate` again in either case. The first point captured into a
migrated archive is a full one, so allow space for it locally and on the mirror.
Keep the original history until both compact copies have passed restores
and removal has been approved separately. Removing the two keys returns to the
original format with a fresh snapshot. Once an archive has captured its own
points, `compact-migrate` cannot add later original points to it. Those stay
restorable from the original history. Migrate into a new directory to hold both.

### Restore (0.21.1-sudo.12+)

```sh
# 0.21.1-sudo.12+. COMMIT is an original or a compact full commit id.
sudo /usr/bin/python3 -I "$helper" restore COMMIT /var/db/sudo-secretspec-recovery-check \
  --archive /var/db/sudo-secretspec-backup/compact
```

With `compact_archive` configured, `sudo-secretspec backup restore` finds the
commit there and falls back to the original history if the archive cannot restore
it. The result then says `"source": "original_history"` and carries the archive's
error as `compact_error`; treat that error as damage to investigate unless the
point was simply never migrated.
`--repo` accepts a recovered compact mirror. `compact-list` prints each point's
compact and original commit ids. A restored point has the same files, modes and
owners as an original restore, passes the same manifest, database and audit
checks, and keeps any historical audit anchor.

### Integrity and limits (0.21.1-sudo.12+)

- Restore refuses damaged, missing, reordered or repeated segments. Each segment
  names its position and the hash of the segment before it, and carries file
  hashes. Migrated points carry the original commit object, which must hash to
  the original commit id.
- `age` proves a segment was not altered, not who wrote it: anyone with write
  access to a repository and the public recipient can replace its latest
  segments, or truncate the history. Keep the mirror append-only and record a
  trusted commit id. `--tip COMMIT` restores from that exact history.
- Later points depend on every earlier segment back to the last full one. One
  damaged segment makes them unrecoverable from that copy; recover from the other.
  Periodic full points bound that range. A restore which starts at a full point
  whose predecessor is damaged succeeds and reports `damaged_before_point`. Each
  full point is about the size of a compressed vault, so frequent ones can use
  more space than the changes between them.
- Before appending or mirroring, capture checks that the newest segment is the one
  it published. If it is damaged, a full point is written even when the vault is
  unchanged (`COMPACT_HEAD_DAMAGED`, `COMPACT_FULL_CHECKPOINT`). The daily check of
  all stored objects reports `COMPACT_SCRUB_FAILED` and asks for one full point;
  it cannot check decryption or file contents, which `compact-verify` does.
- A mirror only receives commits the writer published. Otherwise the health status
  shows `mirror_error` with `COMPACT_ARCHIVE_DIVERGED`, `COMPACT_HEAD_DAMAGED` or
  `COMPACT_SEGMENT_MISSING`. `COMPACT_PUBLISH_FAILED` (often a full disk) is not
  retried until the next capture, and `COMPACT_REPACK_FAILED` means a published
  point could not yet be packed. `OUT_OF_MEMORY` reports a capture which ran out.
  `CAPTURE_IMAGE_CHANGED` reports a staged copy which changed while it was read;
  nothing is published.
- Capture needs only the recipient. It keeps `writer-state.json` in the archive
  directory: keyed digests of each page, readable by root only and never pushed.
  If it is lost, the next point is a full one (`COMPACT_FULL_CHECKPOINT`
  incident), which is about the size of a compressed vault. If the repository no
  longer matches the index, capture stops with `COMPACT_ARCHIVE_DIVERGED` and
  needs an operator.
- Restore replays segments in order, so it takes longer for later points.
- Capture uses the same short-lived, root-only plaintext staging as the original
  format. Migration and verification without `--workdir` write no plaintext; they
  and restore use unnamed temporary files for ciphertext only. Staging left by a
  killed run is removed by the next capture (`STAGING_REMOVED`).

### Memory use (0.21.1-sudo.12+)

Restore and verification hold the files of one recovery point in memory and read
everything else a block at a time. Capture and migration hold the current and, at
most, the previous point, and give a large file's memory back after each point.
Peak resident memory, including child commands, measured with a synthetic 123 MiB
database (Linux on twelve recovery points, macOS on twenty-four):

| Command | Linux | macOS |
|---|---|---|
| Compact restore | 189 MiB | 257 MiB |
| `compact-verify`, with or without `--source-repo` and `--workdir` | 189 MiB | 259 MiB |
| `compact-migrate` | 339 MiB | 454 MiB |
| Compact capture, repeated in one process | not measured | 516 MiB |
| Original-format restore | 94 MiB | 140 MiB |

Expect these to grow with the size of a point, not with the number of points.
Allow about five times the vault size for migration and capture on macOS.

## Isolated recovery (0.21.1-sudo.6+)

Find the full forty-character commit ID in the encrypted repository's Git log.
Choose an absolute, **new** destination on the same filesystem as backup state:

```bash
# Replace COMMIT with the full lowercase object ID, not a branch or short hash.
sudo-secretspec backup restore COMMIT /var/db/sudo-secretspec-recovery-check
```

The command authenticates, decrypts, verifies checksums, database integrity and
the audit chain, restores original ownership/modes, and refuses existing or live
vault destinations. It never promotes the restored directory into service.
Validate the isolated recovery before an operator restores the live boundary.
Reinstallation and boundary rollback snapshots cannot recover deleted secrets.

If the local history has been lost, recover the remote bare repository into a
protected local directory and recover its separately stored `age` identity.
An authenticated operator can use the installed helper's `restore` command with
`--repo /absolute/path/to/recovered.git` for an isolated recovery; the public CLI
intentionally does not expose repository overrides. Keep the recovered key out
of source control and remove temporary plaintext staging after verification.

Exercise recovery from both copies and from older commits periodically. A
successful Git push alone does not prove decryption or restoration works.

## Deletion attribution and limits (0.21.1-sudo.6+)

Optional macOS Endpoint Security observation records vault-related deletion and
rename events, including the process executable, PID and UID, but never process
arguments, environments or secret contents. It requires root and Full Disk
Access. Enable continuous observation only after its ten-minute benchmark meets
the configured CPU and memory limits. Missing permissions, unsupported schemas,
event loss, and observer failure must be reported; this instrumentation is
independent of backup capture and does not promise retroactive attribution.

After installing the helpers, run the protected fixture benchmark:

```bash
sudo /usr/bin/python3 /usr/local/libexec/sudo-secretspec-backup/benchmark.py
```

It runs for ten minutes and requires both rename/unlink fixture coverage,
average CPU at or below 1% of one core, and peak resident memory at or below
100 MiB. If it passes, repeat the explicit setup command above with
`--enable-observer` added. The installer checks the protected benchmark report
before enabling the separate observer LaunchDaemon. Full Disk Access failures
or unsupported event formats leave attribution disabled; backup capture keeps
working independently.

The installer also checks fresh health in the launchd context. A successful
interactive benchmark does not prove that the background service has Full Disk
Access. On activation failure, the observer is unloaded and its LaunchDaemon
removed; grant the required access in System Settings and repeat setup.

Because the observer launches `eslogger` as a child, macOS may attribute access
to the Python interpreter rather than `eslogger` itself. The installer resolves
the selected interpreter directly to avoid Apple's shared `/usr/bin/python3`
tool-shim identity. Authorize that interpreter's application in Full Disk Access
(Xcode's Python application for the standard system interpreter). This grant
also applies to other scripts run by that interpreter. Verify launchd health
after authorization; an interactive terminal test is insufficient.

Filesystem event delivery and debouncing cannot preserve every intermediate
state of a rapidly changing file. Hourly reconciliation covers missed events;
offline/asleep machines cannot capture or replicate until they resume. The
current external capture protocol detects concurrent changes but is not a
global transaction lock against arbitrary root writes or filesystem damage.
An actor able to delete both repositories and their keys can defeat this
protection; indefinite retention is a policy, not unlimited physical storage.

### Deletion attribution on Linux

Optional, off by default, and independent of backups. Installing a package or
running backup setup never starts it. It records successful deletions and
renames that involve the vault, with the PID, UID, executable and paths, using
the fork's own eBPF tracer (`sudo-secretspec-fsobserve`). It needs Linux 5.19 or later
with BTF, on x86_64 or arm64. Where the kernel cannot attach the preferred probe
type, the tracer falls back to kprobes. Older kernels are refused. The benchmark
on your own host decides whether attribution works there. Process arguments, environments and file contents are
never recorded. Events are attributed in the kernel; a process that has already
exited is not looked up afterwards.

The observer starts only after a benchmark has passed on the same host. The
benchmark runs for ten minutes. At the start, middle and end it makes disposable
renames and removals with short-lived processes under UID 65534, including
relative paths, renames into and out of the observed directory, directory
removal, a burst of removals and one removal the kernel refuses. It passes only
if every successful operation is recorded exactly once with the right PID, UID,
executable and paths, the refused one is not recorded, no event was lost, average
CPU stays at or below 1% of one core and peak resident memory at or below
100 MiB. CPU includes the observer's processes and the run time of its in-kernel
probes. Memory covers the processes; the report lists kernel map memory
separately.

A result is valid for the running kernel, the observer helpers and the tracer
binary. **After a kernel, tracer or SecretSpec update the service refuses to
start until the benchmark passes again**, and attribution is absent meanwhile.
Check `systemctl status sudo-secretspec-backup-observer` after updates; `doctor`
and `backup status` do not report observer health.

**Debian and Ubuntu.** After backup setup:

```sh
# Only if the observer service already exists:
sudo systemctl stop sudo-secretspec-backup-observer
sudo /usr/bin/python3 -I /usr/libexec/sudo-secretspec-backup/benchmark.py
```

If it passes, repeat the backup setup command with `--enable-observer`. A failed
activation removes the observer service; backups keep running.

**NixOS.** Set
`services.sudo-secretspec.backup.observer.installBenchmark = true`, rebuild, run
`sudo sudo-secretspec-observer-benchmark`, then set
`services.sudo-secretspec.backup.observer.enable = true` and rebuild. After an
update, run the benchmark again (stop the service first), then start the service.

Health is in `/var/lib/sudo-secretspec-backup/observer/health.json` and records
are in `incidents.jsonl` beside it, both readable by root only. The benchmark adds its fixture records to the same file. Their paths contain `sudo-secretspec-attribution-`. Lost events and
observer failures are reported there and leave an `observer_gap` entry. Nothing
is recorded while the observer is stopped.

### Protected capture memory

The privileged helper opens live SQLite sources with the vault service identity,
materializes one in-memory SQLite image at a time, then writes it to root-only
staging. The default per-database limit (database plus WAL) is 512 MiB. Exceeding
it raises `DATABASE_EXCEEDS_MEMORY_SNAPSHOT_LIMIT` and retains the last good
backup. An operator can raise `snapshot_memory_limit_bytes` in the protected
backup JSON configuration after checking available RAM. Archives are compressed
before encryption. No history is pruned to meet a resource limit.


### Compress closed observer logs (0.21.1-sudo.12+)

On macOS, run the following command as the host operator. On Debian or Ubuntu
use the installed observer helper under `/usr/libexec/sudo-secretspec-backup`.
For NixOS use the observer helper from the configured backup package and pass
the service's observer state directory with `--state`.

```sh
sudo /usr/bin/python3 -I /usr/local/libexec/sudo-secretspec-backup/observer.py compress-incidents --max-files 4
```

The observer checks for closed rotations on startup and hourly when idle. It
compresses one at a time in the background, spacing backlog work by at least
one minute. A storage error appears as `incident_archive_error` in
`health.json` and in the service log. Failed rotations retain their input
and a small `*.archive-error.json` marker. After five minutes the observer
resumes with other rotations and retries marked files in turn. The command above handles
up to four closed JSON-lines files with XZ at preset 1. It
checks the decompressed bytes against the original and syncs the archive before
removing the uncompressed rotation. The observer can keep writing its current
log. The command reports file and byte counts. Use `xz -dc` to read an
individual rotation in a protected operator session. Repeating the command
continues the backlog.
