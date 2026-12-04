# Upstream proposal: value-free provider diagnostics

**Status:** Draft for upstream (cachix/secretspec). Not opened as an upstream
issue/PR yet — this fork keeps the text ready for interactive GitHub auth.
**Date:** 2026-12-04
**Target:** Secret Provider Protocol (`secretspec.provider/1`) and CLI/SDK
surfaces that already show structured errors.
**Motivation in this fork:** `peer://` / `secretspec-peer` can return
`conflict` (and other stable kinds) but must not put backend remediation text
in IPC errors. Today `secretspec run` can only say "conflict"; authors need
sibling device labels and clocks from `secretspec-peer status`. An additive
protocol capability would let the host print a short, value-free hint without
breaking redaction rules.
**Related:** [`peer-provider-v1.md`](./peer-provider-v1.md) §8; consult §3.4 /
§5 "run can only say conflict".

---

## Problem

The wire and provider protocols already require that errors are non-secret:

- `message` is a short stable summary.
- Machine handling uses `data.kind`.
- Endpoints MUST NOT copy backend text into `message`, `data`, stdout, or
  stderr (`provider-protocol` "Errors and redaction"; `ipc-wire` "Errors").

That redaction is correct for secrets. It also strips operator-useful detail
that is **not** secret: concurrent author key fingerprints, conflict head
counts, store ids, quarantine reasons, "identity locked" hints that name no
path or passphrase.

Hosts therefore fall back to scheme-local product prose ("provider reported a
conflict") or ask the operator to run a second tool. External providers that
own membership, sync, and multi-value registers cannot surface a safe
one-liner through the same channel that already carries `conflict`.

## Non-goals

- Embedding secret values, ciphertext, credentials, full provider URIs, file
  paths, executable paths, or raw backend exception text.
- Replacing provider-specific CLIs (`secretspec-peer status`, vault UIs).
- A new error `kind` for every domain condition (conflict already exists).
- Changing default fall-through behavior of provider chains (see
  [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md)).

## Proposal (additive)

### 1. Optional capability `provider.diagnostics`

Advertise a boolean capability (name illustrative; final name bikeshedable):

```json
"capabilities": {
  "provider.diagnostics": true
}
```

Hosts that do not understand the capability ignore it (existing forward
compatibility). Endpoints that do not advertise it never send diagnostic
fields.

### 2. Optional `data.diagnostics` on structured errors

When the capability is negotiated, an error MAY include:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "error": {
    "code": -32007,
    "message": "conflict",
    "data": {
      "kind": "conflict",
      "retryable": false,
      "diagnostics": {
        "code": "peer.conflict.multi_head",
        "summary": "2 concurrent values; resolve with secretspec-peer resolve",
        "fields": {
          "head_count": 2,
          "store_id": "plektra",
          "item_present": true
        }
      }
    }
  }
}
```

Rules:

| Rule | Requirement |
|---|---|
| Opt-in | Only when both sides negotiated `provider.diagnostics`. |
| Value-free | `summary` and `fields` MUST obey the same redaction rules as `message` / `data` today. No secret names unless the host already treats names as non-secret in that product surface; prefer presence booleans and opaque ids. |
| Stable codes | `diagnostics.code` is a dotted, provider-namespaced string (`<scheme>.<area>.<case>`). Schemes MUST NOT invent codes under another scheme's prefix. |
| Bounded size | Implementations SHOULD keep `summary` ≤ 200 Unicode scalars and `fields` to a small flat map of strings, ints, and booleans (no nested objects, no arrays of secrets). Exact limits can match frame budgets. |
| Kind remains authoritative | Receivers MUST continue to branch on `data.kind`, not on `diagnostics.code`. Unknown codes are display-only. |
| No new secret channel | Diagnostics MUST NOT travel on stderr/stdout outside the framed JSON-RPC error; logging stays kind + request id only unless a separately protected local diagnostic channel already exists. |

### 3. Host presentation

Suggested CLI behavior when diagnostics are present:

```text
error: OPENAI_API_KEY: provider "team" reported a conflict
  peer.conflict.multi_head: 2 concurrent values; resolve with secretspec-peer resolve
```

`check --json` / SDK error types MAY expose `diagnostics` as an optional
structured field so automation can show the summary without scraping prose.

### 4. Optional follow-up method (later revision)

If one-shot error payloads prove too tight, a later additive method
`provider.explain_error` could accept an opaque correlation id returned in
`diagnostics` and return a longer value-free explanation. That method is
**not** required for the first landing; peer:// can ship useful conflict
hints with the error-attached form alone.

## Why this belongs upstream

- Any multi-writer or policy-aware external provider hits the same wall.
- The redaction contract stays in one place instead of each host inventing
  unsafe exception string forwarding.
- Capability + optional field is the protocol's existing extension style
  (strict inbound params, tolerant unknown capabilities/fields).

## Compatibility

| Client | Endpoint with diagnostics | Endpoint without |
|---|---|---|
| Old host | Ignores unknown capability and unknown `data` fields; behavior unchanged. | Unchanged. |
| New host | Renders `summary` when present. | Unchanged. |

No protocol major version bump. Document under SecretSpec **0.22+** (or
whichever release lands it) with the usual version notice.

## Implementation sketch (upstream)

1. Docs: `provider-protocol.mdx` + `ipc-wire.mdx` error/`data` section;
   conformance case that a diagnostic payload without secrets is accepted
   and one with a forbidden field shape is rejected by the host renderer
   (or simply ignored).
2. Rust: extend the shared error `data` type with optional `diagnostics`;
   gate serialization on negotiated capability if the endpoint library
   helps with that.
3. CLI: print the summary line for `run` / `get` / `check` human output;
   include the object in `--json` error reports.
4. No change to in-tree providers required for the first release; they may
   adopt codes later (`keyring.*`, `sqlite.*`).

## Fork staging

Until upstream lands this:

- `secretspec-peer` keeps conflict detail in `status` / `conflicts`.
- Shared secrets stay on single-provider routes so `conflict` fails the
  operation instead of falling through.
- This document is the text to paste into an upstream issue when opening
  one is convenient (interactive org auth may be required).

## Open questions for upstream maintainers

1. Prefer `provider.diagnostics` capability vs always allowing a tightly
   schema-validated `data.diagnostics` without a capability bit?
2. Are secret **names** allowed inside `fields` when the host already prints
   the name on the same error line?
3. Should `summary` be English-only stable text, or should hosts own all
   human strings and endpoints send only `code` + typed `fields`?
