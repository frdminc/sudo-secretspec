# Peer provider v1 specification

**Status:** Phase 0–2 implemented in-tree (`secretspec-peer/`). Phase 3
Plektra wiring landed on the pilot repo; human pilot drill remains a separate
gate. Phase 4 harden/upstream prep: design proposals and backlog below;
**format 1.0 is not frozen**.
**Date:** 2026-12-04
**Scope:** Shared, multi-writer secrets for this fork and for any SecretSpec
≥0.21 client that can load an external provider. Upstream product docs and
protocol extensions are proposed in Phase 4 design notes, not claimed as
shipped upstream behavior.
**Decision source:** long-term CRDT path consult (Project store
`docs/long-term-crdt-path-consult.md`). Maintainer accepted the verdict.
**Supersedes:** in-tree `peersqlite://` prototype
([PR #34](https://github.com/frdminc/sudo-secretspec/pull/34), closed; branch
`cursor/peersqlite-crdt-0150` kept as reference only).

This document is the Phase 0 gate: envelope, merge rules, membership and
policy (including revoke races), crypto composition, relay layout, IPC
mapping, CLI UX, threat model, test-vector plan, and fixed names. Draft
implementations write envelope format **0**. Format **1.0** freezes only when
the criteria in [§15](#15-format-10-freeze-criteria-phase-4) are all met;
until then do **not** claim a 1.0 freeze, rewrite foreign ops, or bump the
revision prefix to `peer1:`.

Private, single-writer secrets stay on the in-tree `sqlite:` provider. This
spec covers the shared store only.

---

## 1. Fixed names

| Role | Name | Notes |
|---|---|---|
| URI scheme | `peer` | External registration via `providers.d`. Never ship an in-tree `peer` or `peersqlite` scheme under this design. |
| Binary / package | `secretspec-peer` | Separate from `secretspec` and `sudo-secretspec`. |
| IPC claim file | `peer.secretspec.json` | Written by `secretspec-peer setup` into the user `providers.d`. |
| Environment (CI) | `SECRETSPEC_PEER_IDENTITY` | Opaque identity bundle; listed in the claim's `environment` allowlist. |
| Credential (interactive) | `seal_passphrase` or device unlock via `client.credential` | Exact credential name fixed in Phase 2 claim; unlocks a local device key, never a shared store passphrase. |
| Revision prefix | `peer0:` (draft) → `peer1:` (frozen 1.0) | Followed by the winning op id. Opaque; never a secret digest. |
| Op file extension | `.op` | Content-addressed relay object. |

Do not reuse `peersqlite` as a scheme, crate, or catalog name for the shipped
product.

---

## 2. Product shape

```toml
[providers]
private = "sqlite:~/.local/share/secretspec/plektra-private.db?history=true"
team    = "peer://plektra"

[profiles.dev]
OPENAI_API_KEY = { description = "…", providers = ["team"] }
```

- `peer://<store-id>[?on_conflict=fail|newest]`
  - `<store-id>` is a short, stable label chosen at `init` (for example
    `plektra`). It is not a filesystem path.
  - `on_conflict` defaults to `fail` (protocol `conflict` error when an item
    has more than one head). `newest` is an explicit availability trade-off
    for non-critical keys; it must never be the documented default for shared
    rotation keys.
- Shared secrets use **single-provider routes** (`providers = ["team"]`).
  SecretSpec chains warn and continue on provider errors; a conflict must fail
  closed rather than fall through to a private copy. Phase 4 drafts an
  upstream route option
  ([`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md)).

`secretspec-peer` owns storage, encryption, membership, and synchronization.
`secretspec` talks to it only over `secretspec.provider/1` (JSON-RPC 2.0 over
stdio), matching the existing external-provider architecture.

---

## 3. Replica model

Each device keeps one local replica per store: a system-SQLite file (no
`rusqlite` `bundled` feature on macOS; no loadable extensions). Suggested
layout (exact paths fixed in Phase 2 packaging):

```text
~/.local/share/secretspec-peer/<store-id>/replica.db
```

Logical tables (names illustrative; Phase 1 owns the schema migration):

| Table | Purpose |
|---|---|
| `ops` | Every integrity-verified op envelope (clear metadata + ciphertext + verification status). |
| `op_parents` | Parent edges for each op (from clear metadata). |
| `heads` | Current head op id(s) per item address. |
| `members` | Materialized *current* membership from the admin DAG. |
| `device_keys` | Historical verifying keys from every accepted `member_add` (retained after remove; see §4.6). |
| `policy` | Materialized reader/writer grants per project/profile pattern. |
| `values` | Materialized plaintext (or tombstone) for items the local identity can decrypt, when heads are unique. |
| `quarantine` | Ops held pending membership/policy clarification (see §6.4). |
| `local_meta` | Store id, local device key id, sync cursors, freshness timestamps. |

Unix hygiene, carried from the parked prototype and the in-tree `sqlite:`
provider: create parent dirs `0700`, database file `0600`,
`PRAGMA secure_delete=ON`, `foreign_keys=ON`, `synchronous=FULL`,
`trusted_schema=OFF`, `STRICT` tables, `journal_mode=DELETE` (or WAL only if
Phase 1 proves multi-process local access needs it without widening the
threat model).

The replica is **never** the sync unit. Relays exchange individual op files
(§7). Committing or copying `replica.db` into a relay is out of spec and a
bug if any CLI path does it.

---

## 4. Op envelope

### 4.1 Versioning

Every op begins with a format version integer. Draft implementations write
`0`. Format `1` is frozen only after Phase 4 review. A replica MUST reject
ops with an unknown major version and MUST NOT rewrite foreign ops.

### 4.2 Envelope layers

Every op is one signed envelope with three conceptual parts. **Causal and
authorization metadata MUST NOT live only inside age ciphertext**: every
enforcing replica must classify ops (including revoke races) without being a
recipient of the secret value.

| Layer | Visibility | Contents |
|---|---|---|
| **Clear signed metadata** | Readable by every replica that verifies the signature; covered by `op_id` and `signature` | Identity, kind, item address, `parents`, `frontier`, admin payloads, clocks |
| **Encrypted payload** | Age recipients only | Secret `value` bytes for `put` (and optional non-causal hints) |
| **Signature** | Public | Ed25519 over clear metadata + ciphertext digest + `op_id` |

Item path strings in clear metadata are a deliberate metadata trade-off (see
§10); they are not secret values. Secret material is only the `put` value.

### 4.3 Clear signed metadata

Fields (conceptual; encoding is CBOR or a length-prefixed binary form chosen
in Phase 1 and locked by golden vectors):

| Field | Meaning |
|---|---|
| `format` | Envelope version. |
| `store_id` | Store this op belongs to. |
| `op_id` | Content id of this op (see §4.5). |
| `author_key_id` | Fingerprint of the Ed25519 device key that signs. |
| `kind_class` | Coarse class: `item` or `admin` (routing without full parse). |
| `kind` | `put` \| `delete` \| `member_add` \| `member_remove` \| `policy_set` \| `checkpoint` (checkpoint is Phase 4). |
| `item` | For item ops: `{project}/{profile}/{key}` (same convention as `sqlite:`). For admin ops: `_admin/members/<member_id>` or `_admin/policy/…`. |
| `parents` | Ordered list of parent `op_id`s: the writer's local heads for **this same item** at write time. Empty only for the first op on an item. Same-item causality only. |
| `frontier` | Authenticated **store-wide** causal context: the set of current head `op_id`s across **all** item addresses (including `_admin/…`) that this writer had accepted when creating the op. Used for cross-DAG happened-before (§6.4). May be empty only on the store's absolute genesis op. |
| `hlc` | Hybrid logical clock `(wall_ms, counter, author_key_id)` for **display and optional tie-break only**. Not authority for conflict detection. |
| `recipients_epoch` | Identifier of the recipient set / policy generation used to seal the encrypted payload (diagnose "revoked" vs "corrupt"). |
| `admin_body` | For admin kinds only: cleartext membership/policy payload (member id, device key ids, role, reader/writer group updates). Not secret values; required so every replica can apply the admin DAG. |
| `ciphertext` | Age ciphertext of §4.4; may be empty for admin ops and `delete` that carry no encrypted payload. |
| `ciphertext_digest` | Digest of `ciphertext` (digest of empty when ciphertext is empty). |
| `signature` | Ed25519 over a domain-separated canonical encoding of the clear fields **including** `op_id` and **excluding** `signature` itself. |

Construction order (normative; avoids a digest fixed point):

1. Assemble the unsigned clear fields **except** `op_id` and `signature`
   (everything in the table above except those two).
2. Compute `op_id` = content address of that preimage (§4.5).
3. Sign the canonical encoding of those fields **plus** `op_id`.
4. Attach `signature`.

### 4.4 Encrypted payload

Age-encrypted to the recipient set for that item's readers (and writers who
must decrypt values to continue work). **Does not carry `parents`,
`frontier`, `kind`, or `item`.** Those are clear and signed (§4.3).

| Field | Meaning |
|---|---|
| `value` | Present for `put`: raw secret bytes. Absent when ciphertext is empty. |
| `author_key_id` | MUST equal the outer signer (binding check after decrypt). |

Admin ops and `delete` MAY use empty ciphertext. Admin semantics are entirely
in clear `admin_body` so replicas that are not value-recipients still enforce
membership and policy.

### 4.5 Op identity

`op_id` is a content address of the **unsigned clear body**, not a digest of a
structure that already contains `op_id`.

Normative preimage (Phase 1 locks the exact canonical encoding in golden
vectors):

- Include: all clear signed fields from §4.3 except `op_id` and `signature`
  (including `parents`, `frontier`, `kind`, `item`, `admin_body`,
  `ciphertext`, `ciphertext_digest`).
- **Exclude:** `op_id` and `signature`.

Then:

1. `op_id = H(preimage)`.
2. `signature = Sign(canonical(preimage ‖ op_id))` under the device Ed25519 key.

Rules:

- Same clear body and ciphertext ⇒ same `op_id` on every replica.
- `op_id` contains no secret digest derived from `value`.
- Relay paths use `op_id` only (§7).
- Implementations MUST NOT define `op_id` as a hash of a payload that embeds
  `op_id` (that would require a digest fixed point).

### 4.6 Verification and author-key history

Verification before any merge (signature / integrity only — not yet
authorization):

1. `store_id` matches the local store.
2. Recompute `op_id` from the preimage that excludes `op_id` and
   `signature`; reject if it does not equal the stored `op_id`.
3. `author_key_id` is present in the replica's **historical device-key
   registry** (see below)—not merely among *current* members.
4. Signature verifies under that key over the encoding that includes `op_id`.
5. `ciphertext_digest` matches `ciphertext`.
6. After decrypt (when the local identity is a recipient and ciphertext is
   non-empty), the inner `author_key_id` equals the outer `author_key_id`.

**Historical device-key registry.** When a verified `member_add` introduces
device keys, the replica retains those verifying keys permanently (or until
an explicit Phase-4 key-destruction checkpoint). `member_remove` ends
*authorization* to write new post-revoke ops; it MUST NOT erase the keys
needed to verify signatures on ops that still arrive later. A pre-revoke
item op that is delivered after `member_remove` MUST still pass steps 1–5
and then be classified under §6.4 (materialize, quarantine, or reject)—it
MUST NOT be dropped solely because the author is no longer a current member.

Unknown key (never added by any accepted `member_add`, except the bootstrap
initiator) → drop as unverifiable. Failed integrity → drop (or quarantine
with a clear status reason); never materialize a value from a bad envelope.

---

## 5. Crypto composition

Primitives only: **age** (X25519 recipients; scrypt only for local identity
wrapping, never as the shared-store seal) and **Ed25519** signatures. No
novel ciphers.

### 5.1 Sign clear causal metadata; encrypt values only

1. Build clear signed metadata (§4.3): `kind`, `item`, same-item `parents`,
   store-wide `frontier`, `hlc`, `recipients_epoch`, and `admin_body` when
   applicable.
2. For `put`, encrypt only the value payload (§4.4) with age to the
   recipient set required by policy (default: readers of that profile).
   Admin and `delete` ops typically use empty ciphertext.
3. Assemble the unsigned clear body including ciphertext fields (**without**
   `op_id` / `signature`), compute `op_id = H(preimage)`, then sign the
   encoding that includes `op_id` (§4.3, §4.5).
4. Bind: store id, kind, item, parents, frontier, author key id, `op_id`, and
   ciphertext digest are covered by the signature so every verifying replica
   can enforce causality without decrypting; when ciphertext is present,
   inner author must match outer author after decrypt.

### 5.2 Device identity

Each device holds:

- An age X25519 identity (decrypt).
- An Ed25519 signing key (author).

Stored in the OS keychain / platform secret store when available; otherwise
an age-scrypt wrapped file under the peer state directory with `0600`.
Passphrase unlock goes through SecretSpec `client.credential` when the
endpoint runs under `secretspec`, or through the CLI for `secretspec-peer`
management commands.

CI uses `SECRETSPEC_PEER_IDENTITY`: a single opaque bundle (age identity +
signing key + membership attestation metadata) injected as one secret. CI
identities are read-only members (§6).

Hardware-backed identities (`age-plugin-se`, `age-plugin-yubikey`) are Phase
4; the envelope must not assume software keys beyond "age identity + Ed25519
key id".

### 5.3 No shared store passphrase

A single passphrase that can forge ops under any site id (the parked
`peersqlite` seal) is forbidden. Compromise of one device compromises that
device's keys only; recovery is revoke + rotate (§6.5).

### 5.4 What encryption does not do

Encryption does not claw back values a former member already read. Revoke
prints rotation debt (§6.5). Git relays retain ciphertext forever unless the
relay itself is rewritten out of band; treat relay contents as durable.

---

## 6. Merge rules and membership

### 6.1 Causal multi-value register (item ops)

Per item address:

1. Import is **grow-only** and **idempotent**: known `op_id`s are no-ops.
2. An op is applicable when every parent is present (or the parent set is
   empty for a genesis write). Ops with missing parents wait in a buffer;
   they are not heads.
3. **Heads** = ops with no child yet among accepted ops for that item.
4. Exactly one head ⇒ the register has that value (or tombstone).
5. Two or more heads ⇒ **conflict**. All concurrent values are retained.
   Default read behavior: fail (`conflict`). With `?on_conflict=newest`,
   pick the head with the greatest `(hlc.wall_ms, hlc.counter, author_key_id)`
   for availability only; `status` still reports the conflict.
6. A new `put` or `delete` lists **all current local heads** as parents,
   which resolves the conflict (graph join). `secretspec-peer resolve`
   creates such an op without retyping a value when `--keep` names an
   existing head's author or op id.
7. Delivery order must not matter: after the same set of ops, every replica
   computes the same heads and the same conflict set.

### 6.2 Tombstones

- `delete` is a first-class op with parents, not a physical row removal in
  the op log.
- A `delete` concurrent with a `put` yields a conflict (both heads retained),
  never a silent resurrection rule or silent deletion win.
- Idempotent delete: deleting an already-absent item (single tombstone head)
  may no-op at the API layer without appending a redundant op, or append a
  tombstone whose parent is the existing tombstone—Phase 1 picks one and
  locks it with vectors. Cross-replica sync must still converge.

### 6.3 Membership and policy (admin DAG)

Admin ops form their **own** causal graphs (separate item addresses under
`_admin/…`). Only devices in the **admin** role may author admin ops.
Bootstrap: `init` creates the first admin member op with empty parents.

v1 roles:

| Role | Powers |
|---|---|
| Admin | Member add/remove, policy set, revoke, approve joins. |
| Member | Read/write according to policy. |
| CI member | Read-only; `check_writable` / `set` / `delete` always deny. |

**Shipped (draft format 0):** `PolicyRule` maps a profile name (or `*`)
directly to literal enrolled `member_id` lists in `readers` and `writers`.
There is no signed group-definition op kind (`OpKind`), no `_admin/groups/…`
namespace, and no group-expansion CLI in format 0. Active admins are always
included as recipients and writers on item ops. `set_policy` rejects newly
added or modified rules that reference unknown member ids (never enrolled in
`members`) so placeholder group names such as `maintainers` cannot silently
match no one; inactive (revoked) member ids produce warnings and receive no
keys or write access. Existing/imported historical `policy_set` ops containing
unknown names remain verifiable and materialized for backwards compatibility
and are flagged by `secretspec-peer policy` and `secretspec-peer status`.
Policy updates do not re-seal existing items; operators must re-`set` lagging
items (reported by `policy` and `status`) so newly added recipients can
decrypt them.

**Future (not implemented):** Named groups (sets of member ids, with devices
inheriting their person's membership) require a reviewed wire-format /
admin-DAG design (for example, signed `_admin/groups/<group_id>` ops or a
versioned policy schema with fail-closed semantics on older replicas) before
shipping. Adding an unversioned `groups` field to draft format-0
`StorePolicy` JSON is unsafe because older replicas ignore unknown JSON
fields and would silently diverge on writer authorization and ciphertext
recipients.

Join flow (CLI §9):

1. Applicant creates a device identity and a join request (signed).
2. Optional: request carries a GitHub username; approver fetches
   `https://github.com/<user>.keys` and checks the request signature against
   those keys (TOFU / pin at approve time).
3. Admin issues `member_add` (and updates policy rules with the new member id
   where grants are required; named groups are future work — see above).
4. Subsequent item ops sealed after that policy epoch include the new
   recipient where grants require it. Existing items are not re-sealed
   automatically; re-`set` them so the new recipient receives a key.

### 6.4 Cross-DAG causality, revoke races, and quarantine

Same-item `parents` alone cannot order a `member_remove` against that
member's item writes: those ops live on separate addresses and graphs
(§6.3). The authenticated cleartext `frontier` field (§4.3) supplies the
missing cross-DAG context. Because `parents` and `frontier` are in the
signed clear layer, **every replica that can verify signatures can compute
→**, including replicas that cannot decrypt the item's age payload.

**Happened-before across the store.** For integrity-verified ops A and B,
write A → B (A happened before B) when either:

1. **Same item:** A is a proper ancestor of B by following `parents` within
   that item's graph, or
2. **Cross-DAG:** A equals some id in B.`frontier`, or A is a same-item
   ancestor of some id in B.`frontier`.

Delivery order must not change the relation once both ops are present.

**Import pipeline (order-independent):**

1. Integrity-verify the envelope (§4.6), using the historical device-key
   registry—even if the author was later removed.
2. Buffer until same-item parents are present (ordinary causal buffering).
3. Against each relevant `member_remove` R of the author, classify with →
   below. Do **not** skip step 1 just because the author is not a current
   member.

**Classifying an item op O authored by (former) member M against a
`member_remove` R of M:**

| Relation | Meaning | Required behavior |
|---|---|---|
| O → R | Admin had accepted O (or an O-descendant head) when issuing remove | Treat O as **pre-revoke**: materialize under ordinary item merge rules if otherwise valid (decrypt when local identity is a recipient). |
| R → O | Writer had accepted the remove before writing O | Treat O as **post-revoke**: reject authorization; do not materialize (O should not have been authored by an honest member). |
| neither | Incomparable under → | Treat as **concurrent with revoke**: **quarantine** O; show in `status`; do not materialize into `values` until an admin accepts or rejects. |

`recipients_epoch` still diagnoses decrypt failures; it is **not** a
substitute for `frontier` when deciding pre-revoke vs concurrent.

Other cases:

| Situation | Required behavior |
|---|---|
| Item `put` sealed to recipients that omit a still-authorized reader because the writer had a stale policy epoch | Accept the op for causality, but `status` flags recipient lag; writers should re-sync policy and re-seal on next write. |
| Two concurrent `policy_set` heads | Admin conflict: fail closed for authorization decisions that disagree; `status` lists both; resolve by a new `policy_set` parenting both heads (and carrying a frontier that joins both). |
| `member_remove` after M already read a value | Op applies; rotation debt lists items M could decrypt under any policy epoch while authorized. |

Quarantine is visible and actionable. It is never a silent drop (that would
reintroduce lost rotations) and never a silent accept (that would ignore
revoke). Phase 1 property tests MUST generate member_remove ∥ put pairs,
including **remove-before-put-delivery** (R imported first, then O), and
assert classification matches the → relation above—pre-revoke ops still
materialize—independent of import order.

### 6.5 Rotation debt

`secretspec-peer revoke` must:

1. Append `member_remove` (and device removals).
2. Print every item address whose ciphertext epochs included the revoked
   member as recipient, with guidance to rotate at the vendor and
   `secretspec set` again.
3. Not claim the former member cannot still possess old plaintext.

---

## 7. Relay layout

Relays are **dumb, append-oriented object stores**. They never interpret merge
semantics and never receive the SQLite replica.

### 7.1 Object path

```text
ops/<prefix>/<op_id>.op
```

- `<op_id>` is the content address (§4.5).
- `<prefix>` is the first two hex characters of `op_id` (or an equivalent
  stable shard) to keep directories shallow.
- File body is the exact op envelope bytes.

**Atomic publish (normative for `dir:`; git stages complete blobs):**

1. Write the full envelope to a temporary file in the same directory
   (for example `ops/<prefix>/<op_id>.op.tmp.<random>` or
   `…/<op_id>.op.partial`).
2. `fsync` the temp file (and, where required for durability, its directory).
3. `rename` the temp file to `ops/<prefix>/<op_id>.op` (atomic replace on
   the same filesystem).

Readers MUST ignore `*.tmp.*` / `*.partial` names. Never publish by
truncating or streaming directly into the final `.op` path.

**Idempotent and corrupt recovery:**

| Existing final `.op` | Action |
|---|---|
| Absent | Atomic publish as above. |
| Present, verifies, `op_id` matches body | Treat as already published; no-op. |
| Present but truncated, unreadable, or fails integrity / `op_id` check | Replace via the same temp + `fsync` + `rename` sequence with the correct full body. |
| Present, verifies, but canonical body disagrees with the local envelope for that `op_id` | Hard error (content-address collision or bit flip after verify); do not silently overwrite a different valid body. |

Optional sidecar (not required for v1 correctness): `tips/<store-id>.txt`
listing recently advertised op ids for faster pull. Tips are advisory;
replicas still enumerate or fetch by known sets.

### 7.2 `dir:` relay

A filesystem directory (USB drive, Syncthing folder, shared volume):

```text
dir:/path/to/relay
```

Pull = read new `ops/**/*.op` files (skip temp/partial names). Push = atomic
publish of local not-yet-uploaded ops (§7.1). No SQLite file is placed in
this tree.

### 7.3 `git:` relay

A git repository URL or path:

```text
git:git@github.com:org/plektra-secrets.git
git:/path/to/local/clone
```

- Transport: system `git` binary only (not libgit2), non-interactive:
  `GIT_TERMINAL_PROMPT=0`, SSH `BatchMode=yes`.
- Layout inside the repo is the same `ops/<prefix>/<op_id>.op` tree.
- Each push adds new blobs/files only. Because paths are content-addressed,
  two writers pushing different ops do not produce git merge conflicts on
  those paths. Concurrent tip updates may need a pull/rebase or merge of
  **tree metadata only**; never merge file contents of an `.op`.
- **Forbidden:** committing `replica.db`, identity files, or plaintext
  exports.

### 7.4 Sync behavior

1. On the first provider operation of a session, if the local replica is
   older than a freshness window, pull within the caller's deadline.
2. If pull fails (offline, auth, timeout), continue with the local replica
   when the operation can still succeed; surface staleness in `status`.
3. After a successful local write, push new ops (best effort within deadline;
   unpushed ops remain listed in `status`).
4. `secretspec-peer sync` forces pull + push.

---

## 8. IPC mapping (`secretspec.provider/1`)

Claim (user `providers.d` document `peer.secretspec.json`). Matches the
existing `ProviderClaim` shape in `secretspec/src/provider/external.rs`:
absolute `executable` only; SecretSpec appends the fixed `provider` argument
itself and must not take launch argv from the claim:

```json
{
  "executable": "/opt/homebrew/bin/secretspec-peer",
  "environment": ["SECRETSPEC_PEER_IDENTITY"]
}
```

`executable` MUST be absolute (Homebrew, `/usr/local`, or another install
prefix). Scheme comes from the claim filename (`peer.secretspec.json`), not
from a field in the JSON. `secretspec-peer` with argv `provider` is the
stdio endpoint. Capabilities and handlers:

| Protocol method | Behavior |
|---|---|
| `initialize` / lifecycle | Standard; honor deadlines and cancellation. |
| `resolve_address` | Map SecretSpec address parts to `{project}/{profile}/{key}`. Honor `ref.item` as a full item key when present (same idea as `sqlite:`). |
| `get` / `get_many` / `exists` | Decrypt if authorized. One head → found value. Multiple heads → `conflict` unless `on_conflict=newest`. Missing → not found. |
| `set` | Policy preflight; append `put` with parents = current heads; push best effort. |
| `delete` | Idempotent tombstone append when authorized. |
| `check_writable` / `check_deletable` | Policy + membership preflight without writing. |
| `describe_write_target` | Human-readable store id and scope only—no relay URL, no paths, no credentials. |
| `revision` on found results | `peer0:<op_id>` (draft) of the winning head. Stable across replicas. No secret bytes in the token. |

Errors (protocol kinds only; no backend remediation text in error messages):

| Condition | Kind |
|---|---|
| Unresolved multi-head item | `conflict` |
| Caller lacks grant | `permission_denied` |
| Device identity locked / needs unlock | `interaction_required` |
| Unknown store / misconfiguration | `invalid_request` or `unavailable` as appropriate |

`client.credential` may unlock a passphrase-protected local identity when the
client advertises that capability.

Known UX limit: endpoints must not embed backend detail in errors, so
`secretspec run` can only say "conflict". Authors use `secretspec-peer
status` for sibling authors and clocks. Phase 4 drafts an additive upstream
diagnostic capability
([`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md)).

---

## 9. CLI UX

Binary: `secretspec-peer`. Subcommands (names fixed for v1; flags may grow):

| Command | Purpose |
|---|---|
| `setup` | Install/update the user `providers.d` claim. Explicit; packages must not silently write claims or edit sudoers/users/vaults. |
| `init <store>` | Create store, local replica, first admin identity, choose default relay. |
| `join <store>` | Create device identity + join request; optional `--as github:<user>`. |
| `approve <store> <member>` | Admin accepts join; optional GitHub SSH key verification. |
| `members <store>` | List members, devices, roles. |
| `policy <store>` | Show or set reader/writer groups per profile pattern. |
| `sync <store>` | Pull + push now. |
| `status <store>` | Freshness, unpushed ops, conflicts, quarantine, recipient lag. |
| `conflicts` / `resolve` | List conflicts; resolve by keeping an existing head or prompting a new value. |
| `log <store>` | Who changed which item when (metadata only; never values). |
| `revoke <store> <member>` | Remove member; print rotation debt. |
| `ci-identity <store> <name>` | Mint a read-only CI bundle for given profile grants. |
| `ci-bootstrap <store>` | Create a local replica for a pre-minted CI identity from `--relay` (fresh runner; no join/approve) (`0.21.1-sudo.14+`). |
| `provider` | Stdio Secret Provider Protocol endpoint (not for humans). |

Everyday secret read/write remains `secretspec get|set|run|check` against
`peer://…` aliases. Operators should not need `secretspec-peer` except for
membership, sync problems, and conflicts.

---

## 10. Threat model

### 10.1 Assets

- Secret plaintext values.
- Membership and policy integrity (who can read/write).
- Authorship integrity (who wrote an op).
- Availability of the shared store for a small team and CI.

### 10.2 Trust boundaries

| Actor | Trust |
|---|---|
| Local device OS user running `secretspec-peer` | Trusted for that device's keys and replica. |
| SecretSpec parent process | Trusted to speak the protocol; not trusted with raw device keys when unlock is separate. |
| Relay operator (GitHub, folder host, Syncthing peer) | **Untrusted** for confidentiality and integrity of semantics. Sees clear metadata (item paths, parents, frontiers, admin bodies), ciphertext, op ids, and approximate volume/timing. Cannot forge ops without a member signing key. Can delete or withhold ops (availability). |
| Former member | May retain old plaintext; must not decrypt new epochs or author accepted ops after remove + replicas sync. |
| Stolen device | Full compromise of that device identity until revoke propagates. |
| Malicious current member | Can write values within their writer grants, withhold pushing, or seal to a stale recipient set; cannot forge another member's signature; cannot escalate to admin without admin key. |
| Network eavesdropper | Same as relay observer if TLS/SSH is broken; otherwise sees only transport metadata. |

### 10.3 Threats and mitigations

| Threat | Mitigation |
|---|---|
| Relay tampers with op bytes | Signature verification fails; op dropped. |
| Relay drops ops | Availability issue; `status` shows missing parents / staleness; out-of-band re-copy. |
| Silent last-writer-wins on concurrent rotation | Forbidden by §6.1; conflicts retained and surfaced. |
| Shared passphrase forgery | Forbidden by §5.3. |
| Timestamp / clock poisoning changes served value | HLC is not authority for conflict detection; causality is parent graphs. |
| Revoke race applies a removed member's write | Quarantine (§6.4). |
| Chain fall-through hides `conflict` | Single-provider routes; docs; Phase 4 upstream fail-closed proposal. |
| Companion root broker loads peer code from Homebrew prefix | Peer stays out of process; broker does not dlopen peer; no privileged install edits by default. |
| Git history retains ciphertext after revoke | Expected; rotation debt; prefer private relays. |
| Item paths / frontiers visible on the relay | Accepted in v1 so every replica can enforce causality without decrypting (§4.2). A later revision may replace clear `item` with a keyed commitment if metadata privacy requires it; `parents` / `frontier` remain clear. |
| Crash mid-publish leaves a truncated `.op` | Atomic temp + fsync + rename; replace-if-corrupt for the same `op_id` (§7.1). |
| Malicious member exfiltrates all readable secrets | Within grant by definition; detect via `log`; revoke + rotate. |

### 10.4 Non-goals (v1)

- Confidentiality against the local OS admin on the same device.
- Anonymous/metadata-hiding relays (traffic analysis resistance).
- Consensus between mutually distrusting organizations (use hosted providers
  via aliases instead).
- Clawback of plaintext already read.

---

## 11. Test-vector and property-test plan

Phase 1 locks behavior with checked-in vectors and property tests before any
network code.

### 11.1 Golden vectors

Under a path such as `secretspec-peer/vectors/` (exact crate layout in Phase
1):

1. **Envelope round-trip** — encode/decode draft format `0`; reject unknown
   version; reject bad signature; reject inner/outer author mismatch;
   reject stored `op_id` that does not equal `H(preimage)` (§4.5);
   assert `parents` / `frontier` / `kind` / `item` are outside age
   ciphertext.
2. **Age seal** — fixed recipient keys; ciphertext decrypts to expected
   value; wrong identity fails; empty ciphertext for admin/`delete`.
3. **Op id stability** — same unsigned clear body ⇒ same `op_id` on all
   platforms; preimage excludes `op_id` and `signature`.
4. **Merge graphs** — tabulated cases:
   - linear put/put/delete
   - concurrent put/put → two heads
   - resolve join → one head
   - concurrent put/delete → two heads
   - idempotent re-import
   - shuffled delivery orders → identical heads
5. **Admin / frontier / key history** — member_add then put by new member;
   member_remove with O → R (pre-revoke apply) **including when R is
   imported before O**; member_remove ∥ put → quarantine; R → O → reject;
   verifying O after remove still uses retained device keys (§4.6);
   fixtures assert the same classification under every import permutation
   without decrypting admin ops.
6. **Revision tokens** — `peer0:<op_id>` for single-head reads.
7. **Relay publish** — crash after partial temp write leaves no final `.op`;
   retry succeeds; corrupt final `.op` is replaced; divergent valid body
   for same `op_id` errors.

Vectors use **fake secrets** only (`test-value-a`, etc.). No production
key material.

### 11.2 Property tests

Over N replicas and random op interleavings:

1. **Convergence** — same accepted op set ⇒ same heads per item.
2. **No lost values** — every concurrent put remains reachable as a head
   until explicitly joined.
3. **Concurrency detection** — multi-head iff two ops are incomparable under
   the parent partial order.
4. **Idempotent import** — re-importing any subset does not change state.
5. **Order independence** — all permutations of a valid arrival sequence
   that respects parent buffering converge.
6. **Revoke race** — generator includes member_remove with controlled
   frontiers vs puts by the removed member; assert pre-revoke apply,
   concurrent quarantine, and post-revoke reject per §6.4, never silent
   materialize of concurrent or post-revoke writes.

### 11.3 Harvest from PR #34

Port scenarios from `cursor/peersqlite-crdt-0150` with **updated
expectations** (conflicts where the old tests accepted either value). Reuse
SQLite hygiene assertions (`0600`/`0700`, etc.). Do not port wall-clock LWW
ordering, shared-passphrase seal, or unversioned JSON export.

### 11.4 Fuzzing

Fuzz the envelope decoder and import path (`fuzz/` integration in Phase 1).
Invalid inputs must not panic; they must not be accepted as verified ops.

### 11.5 Later phases

- Phase 2: `conformance/ipc` cases for the peer endpoint; scripted two-device
  + CI end-to-end gate from the consult.
- Phase 3: Plektra pilot drills (real rotation + conflict).
- Phase 4: external crypto review before format `1` freeze; see §15–§16.

---

## 12. Packaging constraints (normative for later phases)

- System / Homebrew SQLite linkage; no `bundled` on macOS.
- No loadable SQLite extensions.
- Pure-Rust crypto + system `git`.
- Homebrew formula must not silently edit sudoers, users, vaults, or home
  directory claims; `setup` is explicit.
- Companion broker stays on private `sqlite:` unless a future, separate
  decision introduces a root-owned peer claim for a concrete use case.
- Windows: IPC already supports Windows; the no-`bundled` rule is macOS-
  oriented, so a Windows package MAY link a bundled SQLite for
  `secretspec-peer` when system SQLite is unavailable (Phase 4 backlog,
  §16). Document the choice in the Windows install path when it ships.

---

## 13. Phase 0 exit criteria

- [x] Decision recorded and accepted.
- [x] PR #34 closed/parked; reference branch retained.
- [x] This specification landed in-repo.
- [x] Maintainer sign-off (Phases 1–2 shipped on `sudo-main`).
- [ ] A reviewer other than the author reads §4.2–§4.6 (clear causal
      metadata + key history), §5 (crypto composition), §6.4 (revoke races),
      and §7.1 (atomic relay publish) — still required before format 1.0
      (rolled into §15).

---

## 14. References

- Consult (Project store): `docs/long-term-crdt-path-consult.md`
- Parked prototype: https://github.com/frdminc/sudo-secretspec/pull/34
- IPC architecture / protocol (published docs): `docs/src/content/docs/reference/ipc-architecture.mdx`, `provider-protocol.mdx`
- In-tree private store: `docs/src/content/docs/providers/sqlite.mdx`
- Endpoint precedent: `privileged-endpoint-proto/`
- Revision contract notes: `secret-revisions.md`
- Fork packaging rules: `FORK-AI.md`, `AGENTS.md`
- Phase 4 upstream drafts: [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md), [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md)

---

## 15. Format 1.0 freeze criteria (Phase 4)

Envelope major version **1** and revision prefix `peer1:` are frozen only
when **all** of the following are true. Meeting a subset is not a freeze.

| # | Criterion | Notes |
|---|---|---|
| 1 | **External crypto / threat review** of §4–§5 and §10 by someone other than the primary implementer | Written findings retained; blocking issues fixed or explicitly accepted. |
| 2 | **Human pilot complete** for the shared store (real rotations by ≥2 people, one conflict drill, CI consuming the store) | Phase 3 gate; tracked separately from this harden-docs PR. |
| 3 | **Golden vectors and property tests** green on the format-0 implementation that will become 1 | Including revoke-race and concurrent put/put cases from §11. |
| 4 | **No open format-breaking TODOs** in envelope, merge, or membership that the freeze would have to revise | Checkpoints (§16) may land after 1.0 only if they are additive under the versioning rules in §4.1. |

**Explicit non-claims until then:**

- Do not advertise "peer format 1.0" in release notes, Homebrew caveats, or
  upstream issues.
- Do not rewrite or re-sign foreign ops to bump `format`.
- Draft ops continue to use `format = 0` and `peer0:` revisions.
- Opening or merging upstream protocol issues is **not** a freeze by itself.

Phase 4 "done" for the harden/upstream-prep workstream means: this section is
in-repo, upstream proposal texts are ready, and remaining engineering backlog
is listed in §16. External review completion and actual upstream PR creation
may remain checklist items for a human with org auth.

---

## 16. Phase 4 backlog (post-prep engineering)

Tracked here so harden work does not silently expand into implementation in
the prep PR. Prefer separate PRs per item.

| Item | Intent | Out of scope for prep |
|---|---|---|
| **Hardware-backed identities** | age plugins such as `age-plugin-se` / `age-plugin-yubikey` (already out of process) for device seal keys; keep Ed25519 authorship keys policy-compatible with hardware where practical | No plugin wiring in the prep PR |
| **Admin-signed checkpoints / compaction** | `checkpoint` op kind (§4.3) so replicas can truncate verified prefix history without weakening membership or conflict detection | No compaction implementation until format review allows it |
| **Optional direct transport** | SSH first (batch-mode, non-interactive) for op exchange between reachable hosts; **iroh later** as a byte pipe / rendezvous only — never as a store-and-forward substitute for `dir:`/`git:`, and not Holepunch/Keet for v1 | No iroh or Holepunch code in Phase 4 prep |
| **Windows packaging note** | Document and, when demanded, ship a Windows `secretspec-peer` build that may `bundled` SQLite; IPC claim paths already defined upstream | No Windows CI job required solely by the prep docs |
| **Upstream proposals** | Land texts: diagnostics + fail-closed routes; open cachix/secretspec issues/PRs when interactive auth allows | Prep ships docs only |
| **Companion / broker** | Keep root broker on private `sqlite:`; reconsider a root-owned peer claim only for a concrete use case | No broker integration in prep |

v1 relays remain dumb `dir:` and `git:` object stores of signed ciphertext.
Direct transports, if added, carry the same `.op` envelopes and never replace
causal merge in the local replica.
