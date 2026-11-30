# frdminc/sudo-secretspec

Downstream fork of [cachix/secretspec](https://github.com/cachix/secretspec)
with an optional privilege-separated companion for autonomous local AI/operator
use on macOS and Linux (Debian and other non-NixOS systems through the
imperative installer, NixOS through the `services.sudo-secretspec` module).

## Install or upgrade on an Apple Silicon Mac

Starting with 0.21.1-sudo.12, from a reviewed checkout, run `./packaging/homebrew/install-or-upgrade.sh` as your usual user. It verifies both the SecretSpec client and broker installer before cleaning up older versions of the fork. Installing the client and activating the privileged broker are separate steps. [Broker setup](sudo-secretspec/README.md#quick-start-short-forms)

## Upstream SecretSpec

See [`secretspec/README.md`](secretspec/README.md) for the upstream product,
providers, and quick start.

## Downstream companion: `sudo-secretspec`

This fork adds **`sudo-secretspec`**: a single Rust binary that mediates all
credential CRUD/use through a privilege-separated broker, fail-closed value-free audit,
and metadata-only doctor checks.

After an operator completes [broker setup](sudo-secretspec/README.md#quick-start-short-forms), run an application through the installed client.

```bash
sudo-secretspec run --reason "start app" -- your-command
```

## Vault backup and recovery

Opt-in encrypted Git snapshots preserve the whole vault and its internal
history outside the live store, with an SSH mirror and indefinite retention.
Use `sudo-secretspec backup status` to check health, `backup run` to capture a
snapshot, and `backup restore` to recover it in a separate directory. These
commands ship on macOS from 0.21.1-sudo.6 and on systemd Linux, including
NixOS, from 0.21.1-sudo.10. On imperative installations, `doctor` also reports
backup advisories. On NixOS, configure backups through `services.sudo-secretspec.backup`
and check them with `sudo-secretspec backup status`. Backup setup is opt-in on
every platform. See the [backup and recovery guide](sudo-secretspec/BACKUPS.md).

## Where things are documented

| Topic | File |
|---|---|
| Companion install, usage, installed paths, security model | [`sudo-secretspec/README.md`](sudo-secretspec/README.md) |
| AI/automation policy contract | [`sudo-secretspec/AI-GUIDANCE.md`](sudo-secretspec/AI-GUIDANCE.md) |
| Distributable AI skill, `/secretspec` (0.21.1-sudo.10+) | [`skills/secretspec/SKILL.md`](skills/secretspec/SKILL.md); [`/sudo-secretspec`](skills/sudo-secretspec/SKILL.md) is its compatibility entry |
| Fork development notes, build lessons | [`FORK-AI.md`](FORK-AI.md) |
| Signed Debian/Ubuntu repository and release packages (0.21.1-sudo.10+) | [APT installation and publication](packaging/APT.md) |
| Release process and Homebrew packaging | [`packaging/README.md`](packaging/README.md) |
| Downstream version scheme | [`CLAUDE.md`](CLAUDE.md) |

All downstream work lives on `sudo-main`. `main` is the upstream mirror only.
