# secretspec-peer

Out-of-process `peer://` shared-secret store for SecretSpec (≥0.21): signed,
end-to-end-encrypted causal multi-value op log in system SQLite, synced through
dumb `dir:` / `git:` relays.

Spec: [`docs/design/peer-provider-v1.md`](../docs/design/peer-provider-v1.md).

This workspace is separate from the main SecretSpec workspace (same pattern as
`privileged-endpoint-proto/`).

## Phase 2 (`0.21.1-sudo.13+`)

- Binary `secretspec-peer` with: `setup`, `init`, `join`, `approve`, `members`,
  `policy`, `sync`, `status`, `conflicts`, `resolve`, `log`, `revoke`,
  `ci-identity`, `ci-bootstrap` (`0.21.1-sudo.14+`), `provider` (`0.21.1-sudo.13+`)
- IPC endpoint `secretspec-peer provider` (`secretspec.provider/1`) (`0.21.1-sudo.13+`)
- User claim `peer.secretspec.json` via explicit `setup` (absolute `executable`);
  claim environment includes `SECRETSPEC_PEER_IDENTITY`, `SECRETSPEC_PEER_STORE`,
  and `SECRETSPEC_PEER_RELAY` (`0.21.1-sudo.14+`)
- CI on a fresh runner: mint with `ci-identity`, then either
  `ci-bootstrap <store> --relay dir:…|git:…` or rely on lazy provider bootstrap
  when `SECRETSPEC_PEER_IDENTITY` + `SECRETSPEC_PEER_RELAY` are set and
  `replica.db` is missing (`0.21.1-sudo.14+`)
- Relays: complete `dir:` pull/push; `git:` via system `git` (ops only, never
  `replica.db`); session pull on first provider op when stale (`0.21.1-sudo.13+`)
- Packaging: Homebrew formula sketch under `packaging/homebrew/secretspec-peer.rb`;
  Linux builds use `cargo build -p`-style install of this crate (companion
  tarball path can attach the binary in a later release stamp)
- E2E gate: `scripts/e2e-phase2.sh` / `cargo test --test e2e_phase2_gate`;
  CI bootstrap gate: `cargo test --test ci_bootstrap_gate` (`0.21.1-sudo.14+`)

## Build and test

```bash
cargo test --manifest-path secretspec-peer/Cargo.toml
cargo build --manifest-path secretspec-peer/Cargo.toml
./secretspec-peer/scripts/e2e-phase2.sh
```

Requires system SQLite development headers (`libsqlite3-dev` / Homebrew `sqlite`).
No `rusqlite` `bundled` feature.

## Quick start (`0.21.1-sudo.13+`)

```bash
# Local / synced directory relay:
secretspec-peer init myteam --relay dir:/path/to/relay
secretspec-peer setup --executable "$(command -v secretspec-peer)"
# collaborators:
secretspec-peer join myteam --relay dir:/path/to/relay --as member:alice
secretspec-peer approve myteam member:alice   # admin

# Git relay (explicit git: prefix, or a safe bare remote normalized to git:<uri>):
secretspec-peer init myteam --relay git:git@github.com:org/myteam-secrets.git
secretspec-peer join myteam --relay git@github.com:org/myteam-secrets.git --as member:alice
# everyday reads/writes stay on secretspec against peer://myteam
```

## Relay URIs

`--relay` and `SECRETSPEC_PEER_RELAY` accept:

- `dir:<path>` — directory relay (ops and `store.json` only; never `replica.db`).
- `git:<url-or-path>` — explicit Git relay via the system `git` binary (supports
  remote URLs such as `git:git@github.com:org/repo.git` and local paths such as
  `git:/path/to/local/clone`).
- Safe bare Git remotes — normalized and stored as `git:<uri>`:
  - `git@<host>:<path>` (e.g. `git@github.com:org/repo.git` → `git:git@github.com:org/repo.git`)
  - `ssh://[<user>@]<host>[:<port>]/<path>`
  - `https://<host>[:<port>]/<path>` (no embedded `userinfo@`)
  - `http://<host>[:<port>]/<path>` (no embedded `userinfo@`)

Rejected forms:

- Bare inputs with shell metacharacters (only `[A-Za-z0-9._-/+]` in paths;
  rejects `` ` ``, `$`, `;`, `|`, `&`, `<`, `>`, `(`, `)`, `{`, `}`, `[`, `]`,
  `!`, `\`, `'`, `"`, `*`, `?`, `#`, `~`, `=`, `%`, etc.).
- Leading `-` option injection (e.g. `-u...`, `--upload-pack=...`, or leading
  `-` on host/user/path).
- Control characters and whitespace in bare remotes (newlines, carriage returns,
  tabs, spaces, NUL, Unicode whitespace/controls).
- Unsupported bare schemes (`iroh:`, `file:`, `git://`, `ext::`, `fd::`,
  `ftp://`, bare local paths without `dir:`/`git:`), empty path segments, or
  `.` / `..` path traversal segments.
- Explicit `git:` allows only `https://`, `http://`, `ssh://`, `file:///...`,
  absolute local paths, or `[user@]host:path` SCP remotes (pinning
  `GIT_ALLOW_PROTOCOL=file:ssh:https:http`), and rejects empty values,
  `git://` / `git:git://`, leading `-` (including on `user`, `host`, or `path`),
  control characters, `<transport>::` remote-helper syntax (e.g. `ext::`,
  `fd::`, `my_helper::`), disallowed URL schemes (e.g. `hg://`, `ftp://`), and
  shell command/quote injection characters (`` ` ``, `$`, `;`, `|`, `<`, `>`,
  `\`, `'`, `"`).
- Non-`git` SCP usernames (e.g. `alice@host:org/repo.git`) are not normalized as
  bare remotes; use `ssh://alice@host/org/repo.git` or explicit `git:`.

Note: `dir:` paths are preserved verbatim as long as non-empty and free of
control characters.

## Phase 4 (harden / upstream prep)

Design docs on `sudo-main` (not a format freeze):

- Format **1.0 freeze criteria** and remaining backlog:
  [`docs/design/peer-provider-v1.md`](../docs/design/peer-provider-v1.md) §15–§16
- Upstream proposal drafts (texts ready; opening cachix/secretspec issues may
  need interactive org auth):
  - [`docs/design/upstream-provider-diagnostics.md`](../docs/design/upstream-provider-diagnostics.md)
  - [`docs/design/upstream-fail-closed-routes.md`](../docs/design/upstream-fail-closed-routes.md)

Still out of scope until separate PRs: hardware-backed identities, admin
checkpoints/compaction, SSH then iroh direct transport (not Holepunch), Windows
packaging that may bundle SQLite, and claiming format 1.0 without external
review **and** a completed human pilot.
