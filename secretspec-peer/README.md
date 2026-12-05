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
secretspec-peer init myteam --relay dir:/path/to/relay
secretspec-peer setup --executable "$(command -v secretspec-peer)"
# collaborators:
secretspec-peer join myteam --relay dir:/path/to/relay --as member:alice
secretspec-peer approve myteam member:alice   # admin
# everyday reads/writes stay on secretspec against peer://myteam
```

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
