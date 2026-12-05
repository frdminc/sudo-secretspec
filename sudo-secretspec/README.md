# sudo-secretspec (downstream companion)

Privilege-separated SecretSpec companion for this fork
(`frdminc/sudo-secretspec`).

Upstream SecretSpec remains the declaration/provider engine. This companion adds
a single mediated control plane for autonomous local AI/operator use on macOS
and on Linux (Debian and other non-NixOS systems through the imperative
installer; NixOS through `services.sudo-secretspec`).

## Independent backups

The macOS service ships from 0.21.1-sudo.6. Integrated Linux capture, status and isolated restore require 0.21.1-sudo.10 or later.

The opt-in backup service encrypts complete vault snapshots before committing
them to a dedicated local Git repository and replicating to an SSH mirror.
Hourly and change-triggered captures retain history indefinitely, independently
of the live vault. Missing or stale protection appears as advisory `doctor`
findings and does not disable credential use. The
`sudo-secretspec backup status`, `backup run`, and `backup restore` interface
requires 0.21.1-sudo.6+. See [explicit setup and isolated recovery](BACKUPS.md).
Package installation never configures this privileged service automatically.

## Quick start (short forms)

An operator sets up the broker once and uses the same package-specific
entry point to activate a staged upgrade.

| Package | Broker setup |
| --- | --- |
| [Homebrew](../packaging/README.md#keep-one-installed-fork-version) | Run `"$(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec" install` from your operator account. |
| [Debian or Ubuntu package](../packaging/README.md#debian-packages-0211-sudo10) | Run `sudo /usr/lib/sudo-secretspec/installer/libexec/sudo-secretspec install --declarations /path/to/secretspec.toml` with your reviewed declarations. |
| Linux release tarball | From the extracted directory, run `sudo ./libexec/sudo-secretspec install --declarations /path/to/secretspec.toml`. |
| [NixOS](../nix/module.nix) | Configure `services.sudo-secretspec` and activate the system configuration. |

If backups are configured, run `sudo-secretspec backup status` before and after
changing the broker. Pause on a nonzero exit and inspect `capture_error` and
`mirror_error`. [Backup status and recovery](BACKUPS.md)

Once the operator has granted access, use the installed client:

```bash
sudo-secretspec check --reason "smoke"
sudo-secretspec run --reason "start gateway" -- your-command
```

On 0.21.1-sudo.8+, use `run --scope NAME` to give a consumer a subset of
the selected profile. The scope must be declared in the protected manifest.
For example, `[scopes.gateway]` with `secrets = ["GATEWAY_TOKEN"]` makes
`sudo-secretspec run --scope gateway --reason "start gateway" -- your-command`
resolve the gateway token and remove other manifest-declared names from the
child's inherited environment. A missing required member or unknown scope
prevents the child from starting. Omitting `--scope` keeps whole-profile
resolution. Named value and history operations work while unrelated required
keys are missing.

Starting with `0.21.1-sudo.14`, brokered commands require the installed
client and broker to identify the same release. `doctor` shows both
versions on supported platforms. If an upgrade leaves a mixed pair, run
`install` from the new package media to replace both copies.

`install` auto-detects common declaration paths and existing vaults, and
prompts on a TTY when needed. Since `0.19.1-sudo.17` it adopts the vault the
installed config names without `--adopt-existing`, announcing it on
stderr. Use the package entry point from the table for each upgrade. `--adopt-existing`
is still required for a vault found only by scanning well-known paths, which
includes the retired wrapper's store that migration leaves in place. Use flags
only to override defaults. For example, with Homebrew:

```bash
"$(brew --prefix)/opt/sudo-secretspec/libexec/sudo-secretspec" install \
  --declarations /path/to/secretspec.toml.example \
  --vault /var/db/stayturgid-secrets \
  --service-user _secretspec \
  --service-group staff \
  --operator "$USER" \
  --adopt-existing
```

### Composing with a team SOPS share

A developer who also uses a repository-owned SOPS share (SecretSpec's encrypted
SOPS provider) can run both in one launch. Run the personal broker first, then
have SecretSpec load the team share immediately before the application starts.
From the team checkout, substitute the share's identity path, profile and SOPS
provider alias:

```sh
sudo-secretspec run --scope gateway --reason "start gateway with team credentials" -- \
  env SOPS_AGE_KEY_FILE="$HOME/.config/sops/age/team.keys" \
  secretspec run --file "$PWD/secretspec.toml" --profile dev --provider team_sops -- \
  ./gateway
```

Order matters because the broker filters the environment it inherits. Suppose
the broker declares `GATEWAY_TOKEN` and `DEPLOY_TOKEN`, but its `gateway` scope
selects only `GATEWAY_TOKEN`. If you load the share first, the broker can
replace an inherited `GATEWAY_TOKEN` with its own value and remove an inherited
`DEPLOY_TOKEN` before `./gateway` starts.

Use disjoint names for the two sources. If that is uncertain, compare the
declared names before launch and stop on any overlap until you have chosen
which source should supply it. This check needs names only, never values.

The team keeps its own encrypted file and recipient list, and
`SOPS_AGE_KEY_FILE` points to the developer's local identity for that share.
Consuming a team share needs no import, no broker setup and no broker storage
change. See the [SOPS provider guide](../docs/src/content/docs/providers/sops.mdx).

## Operator-managed credential pools (0.21.1-sudo.8+)

Omit `--pool` or pass `--pool default` to use the existing service user,
vault, manifest, audit ledger and sudoers rules. A named pool selects its own
non-root service UID, runtime manifest, SQLite store and audit chain. For
example, `sudo-secretspec --pool blue run --scope gateway --reason "start gateway" -- your-command`
reads the scope from the blue vault. An operator needs a sudoers grant for the
selected service account. Each grant permits the listed operations across
that pool. Use distinct operators when access rights differ.

The imperative installer provisions the default pool. To provision a named pool
on Debian, an administrator prepares the following before granting access.

1. Create a dedicated non-login service account and group with a UID distinct
   from every existing pool. Create a private vault directly under `/var/lib`,
   owned by that account with mode `0700`. Install its reviewed, value-free
   runtime `secretspec.toml` as that account with mode `0600`. Use mediated
   `set` to populate its store. Keep extended ACLs off the vault and its files.
2. Install reviewed root-owned copies of the shared broker (mode `0755`),
   routing file (mode `0444`), and every configured declaration template
   (mode `0444`), including the default pool's template. Their ancestors must
   be root-owned, free of extended ACLs and protected against group and world
   writes. For legacy service-owned installations, replace the files from
   trusted bytes in protected directories. Changing ownership in place leaves
   previously opened writable descriptors valid.
3. Preserve the existing top-level fields in `/etc/sudo-secretspec.toml` and
   add one table per pool. The paths below are for Debian.

   ```toml
   [pools.blue]
   service_user = "ss-blue"
   service_group = "ss-blue"
   vault = "/var/lib/ss-blue"
   vault_realpath = "/var/lib/ss-blue"
   profile = "default"
   declarations = "/usr/share/sudo-secretspec/blue.toml"
   ```

   `profile` defaults to `default`. Omitting `declarations` leaves the pool
   without a tracked template. Its runtime manifest is still required.
4. Generate the per-pool sudoers fragment using
   `sudo-secretspec --pool blue print-sudoers --operator alice --service-user ss-blue`.
   Check the fragment with `visudo -cf`, install it as root with mode `0440`
   under `/etc/sudoers.d`, then check the combined policy with `visudo -c`.
   Preserve the default policy and its per-verb authentication rules.
5. The installer pins the entire routing file in
   `/usr/share/sudo-secretspec/MANIFEST.sha256`. Build a reviewed copy of the
   pin file, retain every other artifact pin, and replace its single config
   row with the SHA-256 of the approved routing bytes and the absolute config
   path (two spaces between digest and path). Install the resulting file
   atomically as root, mode `0444`. Keep this baseline under administrator
   control and check against it on every change. `sudo-secretspec doctor`
   reports a stale or missing registry pin. It checks the shared installation
   and default vault. Run `sudo-secretspec --pool blue audit-verify` separately
   for each named ledger, retaining its tip independently if required.

On macOS, use a dedicated underscore-prefixed service account, `/var/db/NAME`
for the vault and `/private/var/db/NAME` for its real path. The registry is
`/usr/local/etc/sudo-secretspec.toml`, installed assets are under
`/usr/local/share/sudo-secretspec`, and sudoers fragments are under
`/private/etc/sudoers.d`. The same privilege and hash checks apply. Named-pool
provisioning is manual. Homebrew and the backup service do not provision or
back up additional vaults. The NixOS module provisions the default pool only.

For an imperative upgrade, rollback or uninstall, revoke the named sudoers
fragments first, remove their registry entries, and restore the reviewed
single-pool configuration, template and baseline with their original ownership.
The lifecycle commands refuse a registry containing named pools. Manage the
named vaults, backups and service accounts separately.

### Reading a pool with stock SecretSpec (0.21.1-sudo.8+)

The standalone, read-only provider lets a stock SecretSpec installation read
from an existing pool. Each registration fixes a client path and pool. The
companion uses its existing sudoers grant and records the read in that pool's
audit ledger. Consumer declarations use `encoding = "base64"` so binary values
can cross the provider protocol's text field. The endpoint is built and
registered separately. See the [endpoint build and registration instructions](../privileged-endpoint-proto/README.md).

## What gets installed

| Path | Role |
|---|---|
| `/usr/local/bin/sudo-secretspec` | public client |
| `/usr/local/libexec/sudo-secretspec` | privileged broker (same binary) |
| `/usr/local/etc/sudo-secretspec.toml` | protected config |
| `/etc/sudoers.d/sudo-secretspec` | NOPASSWD broker policy for operator |
| `/usr/local/share/sudo-secretspec/` | declarations pin, guidance, manifest |
| vault (e.g. `/var/db/stayturgid-secrets`) | `_secretspec`-owned runtime store |

Privileged boundary creation always requires an explicit `sudo-secretspec
install` (Touch ID/sudo); see [`../packaging/README.md`](../packaging/README.md)
for the Homebrew safety boundary.

## Linux

Which Linux you are on decides how the boundary is managed, and it is decided
from the running system (`/run/current-system` or `/etc/NIXOS`), not from how the binary was
built:

| System | How the boundary is managed |
|---|---|
| NixOS | Declaratively by `services.sudo-secretspec` (`nixosModules.default`). `install`, `uninstall`, `rollback` and `doctor` refuse and point there; a rebuild is the only way the boundary changes. |
| Debian and other Linux | Run the bootstrap shipped in the package or extracted release media, as shown in [Quick start](#quick-start-short-forms). |

Linux works with sudo or, from 0.21.1-sudo.13+, with sudo-rs 0.2.13 or newer.
The installer refuses an older sudo-rs, which cannot read the whole policy; on
Ubuntu 25.10, select the classic sudo first
(`sudo update-alternatives --set sudo /usr/bin/sudo.ws`). On NixOS, enable
`security.sudo` or `security.sudo-rs`.

sudo-rs still records an authentication when `timestamp_timeout=0` is set, so a
later `sudo` in the same terminal may not ask again. The client avoids this by
running `sudo -k` when it asks for your password itself. When you type `sudo` in
front of a boundary command, type `sudo -k` for the same result.

If using the Linux x86_64 release tarball on Debian, install from the extracted artifact (see
[`../packaging/README.md`](../packaging/README.md)); the media is the directory
tree you extracted, not an installed copy:

```bash
sudo ./libexec/sudo-secretspec install --declarations /path/to/secretspec.toml
sudo-secretspec doctor
```

| Path | Role |
|---|---|
| `/usr/bin/sudo-secretspec` | public client (on `PATH`) |
| `/usr/libexec/sudo-secretspec` | privileged broker (a separate copy of the binary) |
| `/etc/sudo-secretspec.toml` | protected config |
| `/etc/sudoers.d/sudo-secretspec` | NOPASSWD broker policy for the operator |
| `/usr/share/sudo-secretspec/` | declarations pin, guidance, manifest |
| `/var/lib/sudo-secretspec` | 0700 vault owned by the `sudo-secretspec` system user |

The sudoers file is validated with `visudo` before it can take effect.
NOPASSWD covers only the broker path and the mediated broker verbs: never
`install`, `uninstall`, `rollback` or `doctor` (they ask for the operator's
password every time, because the client carries `timestamp_timeout=0`), and
never `ALL`. `uninstall` removes the service user and group only when they are
the default dedicated service identity. Purging on Linux also requires the
default vault path; adopted vaults must be removed by hand.

## Removing it

```bash
sudo-secretspec uninstall --dry-run   # print the plan, change nothing
sudo-secretspec uninstall
```

Removes exactly the paths in the table above, sudo policy first. The vault and
the service identity are left alone: `--purge-vault` deletes the vault and every
secret in it, and `--remove-service-user` deletes the service user and group.
Each prompts for its own confirmation, and `--remove-service-user` refuses an
identity this installer did not create — an adopted account such as
`_secretspec` has other consumers.

The sudo policy is checked against the install manifest before it is unlinked.
If its bytes do not match, it is left in place with a warning: the path is
predictable and other vendors keep drop-ins in the same directory, so a file
sitting there is not proof this installer wrote it.

### Rolling back from 0.21.1-sudo.8 to 0.21.1-sudo.7

Before upgrading, retain the verified .7 installer media, the original
declarations, and the operator name. Rehearse with a disposable vault.
Use the single-pool lifecycle procedure above if you have named pools.

1. Run `sudo sudo-secretspec rollback "$snapshot"` using the exact snapshot
   path printed by the .8 installer. It restores the .7 files and preserves the
   runtime vault. The restored broker and routing file initially belong to root.
2. Run the bootstrap **from the verified .7 media** with the same declarations
   and operator, for example
   `sudo "$OLD_MEDIA/libexec/sudo-secretspec" install --declarations "$DECLARATIONS" --operator "$OPERATOR"`.
   This adopts the existing vault and restores the single-pool ownership that
   .7 expects. The routing file may now record `adopted_vault = true`.
3. Confirm the installed client reports .7. Run `sudo-secretspec doctor` and
   `sudo-secretspec audit-verify`, then check that a consumer can use a known
   value. Keep the previous installer available until rollback has been verified.

## Security model

- Singular mediated path for credential CRUD/use
- Fail-closed value-free SQLite audit (`broker-audit.sqlite3`)
- No caller-selected manifests/providers/profiles
- Ownership, mode, and the resolved vault path are enforced before every
  operation, not only by `doctor`
- Doctor/drift is metadata-only and never repairs; advisory findings are
  reported without failing the check
- The passwordless sudo policy covers mediated broker operations. macOS also
  grants `doctor`. On Debian and Ubuntu an administrator runs `doctor`. NixOS
  manages the boundary through its module.
- Rollback snapshots restore installed artifacts, not vault secret values, and
  are verified against the snapshot manifest before anything is written

See `AI-GUIDANCE.md` for AI/automation rules.

## Develop

Workspace member: `sudo-secretspec-cli`. Build/test commands and macOS build
caveats are in [`../FORK-AI.md`](../FORK-AI.md); the downstream version scheme
is in [`../CLAUDE.md`](../CLAUDE.md). All downstream work commits directly to
`sudo-main`; `main` is the upstream mirror only.
