# Peer SQLite (`peersqlite://`) — first vertical slice

Status: shipped as a library provider + tests (vertical slice toward
`sudo-main`). Complements the Project research report
`docs/universal-db-adapter-research.md` in the agent store.

## Decisions locked in

- Private instances stay on plain `sqlite://` (system SQLite).
- Shared instances use **peer CRDT** (`peersqlite://`), not Vault/1Password.
- Composition is ordinary SecretSpec aliases / per-secret `providers = […]`.
- Encrypt-then-sync for change bundles that cross a trust boundary (age
  passphrase via `seal_passphrase`).

## What this slice proves

Two offline replicas can write different keys (Plektra-shaped
`OPENAI_API_KEY` / `OPENROUTER_API_KEY`), exchange ops, and converge.
Same-key concurrent edits converge deterministically. Local writes use a
hybrid wall clock advanced past any observed op (saturating at `i64::MAX`,
then winning on counter) so a rotation after syncing an ahead peer still
wins. Import advances `next_counter` past same-site ops; local writes error
on `op_id` collision. Deletes are idempotent when already absent. Auto site
ids are UUID v4; `uri()` encodes `site` with `ProviderUrl::encode_query`.
Replica metadata init is one immediate transaction (and heals a missing
counter from the op log). Sealed bundles omit plaintext. Private
`sqlite://` and shared `peersqlite://` compose as aliases.

## What remains

- CLI verbs for sync (`secretspec peer sync` / sealed file exchange).
- Optional native cr-sqlite extension backend behind the same URI shape.
- Multi-value conflict surfacing instead of silent LWW for same-key races.
- Companion broker wiring for mediated shared replicas (out of scope for
  the first library slice).
- Transport (USB, git bundle, gossip) — intentionally out of band; the
  provider exchanges opaque change blobs.

## Plektra fit

Plektra maintainers and CI hosts share speech/API keys across people and
machines while keeping machine-local tokens private. Alias topology:

```toml
[providers]
private = "sqlite:./private.db"
shared  = "peersqlite:./team.db?site=<host>"

[profiles.ci]
OPENAI_API_KEY     = { providers = ["shared"] }
OPENROUTER_API_KEY = { providers = ["shared"] }
PERSONAL_TOKEN     = { providers = ["private"] }
```
