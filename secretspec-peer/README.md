# secretspec-peer (Phase 1 core)

Library crate for the shared `peer://` secret store described in
[`docs/design/peer-provider-v1.md`](../docs/design/peer-provider-v1.md).

This workspace is intentionally separate from the main SecretSpec workspace
(same pattern as `privileged-endpoint-proto/`).

## Phase 1 scope

- System SQLite replica (no `rusqlite` `bundled` feature)
- Draft format-0 envelope: age encrypt-then-Ed25519-sign
- `op_id = H(preimage)` with preimage **excluding** `op_id` and `signature`;
  signature covers `preimage ‖ op_id`
- Causal multi-value registers with **visible conflicts** (not silent LWW)
- Store-wide `frontier` for cross-DAG revoke classification
- Content-addressed directory relay helpers (`ops/<prefix>/<op_id>.op`)
- Unit, integration, property tests; decoder fuzz target under `fuzz/`

## Out of scope (Phase 2+)

CLI (`secretspec-peer` binary), IPC `provider` endpoint, `providers.d` claim
installation (`executable` must be an absolute path), git relay transport,
packaging.

## Build and test

```bash
cargo test --manifest-path secretspec-peer/Cargo.toml
# optional:
cargo +nightly fuzz run envelope_decode --fuzz-dir secretspec-peer/fuzz
```

Requires system SQLite development headers (`libsqlite3-dev` / Homebrew `sqlite`).
