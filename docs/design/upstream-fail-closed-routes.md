# Upstream proposal: fail-closed provider routes

**Status:** Draft for upstream (cachix/secretspec). Not opened as an upstream
issue/PR yet — this fork keeps the text ready for interactive GitHub auth.
**Date:** 2026-12-04
**Target:** Configuration + resolver behavior for ordered `providers` lists
(project `secretspec.toml`, profile defaults, SDK builder APIs).
**Motivation in this fork:** Shared `peer://` secrets must fail closed on
`conflict` (and similar provider errors). Today's chain walks **warn and
continue** on read errors, so a multi-provider route like
`providers = ["team", "private"]` can hide a peer conflict behind an older
private copy. Docs already recommend single-provider routes for shared keys;
an explicit route option makes the fail-closed intent enforceable.
**Related:** [`peer-provider-v1.md`](./peer-provider-v1.md) §2;
[`concepts/providers/fallback`](../src/content/docs/concepts/providers/fallback.md);
consult §3.2 / §5 "chain fall-through".

---

## Problem

SecretSpec resolves each secret along an ordered provider route. Reads stop at
the first **value**. When a reached provider cannot be resolved, constructed,
or read, the implementation **warns and continues** to the next link
(`read_fallback_chain` in `secrets.rs`; documented in fallback concepts).

That behavior is useful for migration and soft HA ("try vault, then local
cache"). It is dangerous when an earlier provider returns a **semantic**
failure that means "do not serve another copy":

| Example | Why fall-through hurts |
|---|---|
| `conflict` from a multi-writer peer store | Operator should resolve concurrent rotations, not silently use a stale private dotenv/sqlite value. |
| `permission_denied` from the intended shared store | Falling through may leak a personal copy into a team `run`. |
| `interaction_required` (locked identity) | Continuing may skip unlock and use the wrong store. |

Workaround today: declare `providers = ["team"]` only. That works, but:

1. It is easy to misconfigure during a migration (`["team", "private"]`).
2. There is no machine-checkable signal that the route must fail closed.
3. Profile-wide defaults that append a local fallback reintroduce the hazard
   for every secret that inherits them.

## Non-goals

- Changing the default for existing routes (warn-and-continue stays the
  default for compatibility).
- Moving routing into the provider protocol (routing remains a host concern;
  endpoints still see one bound URI).
- Replacing `on_conflict` on `peer://` URIs (that chooses among peer heads;
  this proposal chooses among **providers** in a SecretSpec route).

## Proposal (additive)

### 1. Per-secret / defaults route policy

Add an optional field next to `providers` (names illustrative):

```toml
[profiles.production]
OPENAI_API_KEY = {
  description = "Speech key",
  providers = ["team", "private"],
  on_provider_error = "fail",   # new; default "continue"
}
```

Allowed values:

| Value | Behavior on provider resolve/build/read **error** |
|---|---|
| `continue` (default) | Today's behavior: warn, try the next provider. Healthy "not found" still advances. |
| `fail` | Stop the route immediately and return that provider error to the caller. Do not read later providers. |

Healthy misses (`Ok(None)` / not found) always continue regardless of the
policy — absence is not an error. Only errors (including `conflict`,
`permission_denied`, `interaction_required`, `unavailable`, construction
failures, and unknown-alias failures) are affected.

### 2. Inheritance

Same inheritance rules as `providers`:

1. Secret field wins.
2. Else `[profiles.<name>.defaults].on_provider_error` if set.
3. Else `[defaults].on_provider_error` if set (project, then user config if
   that surface already mirrors other defaults).
4. Else `continue`.

SDK builders get a matching setter (e.g. `SecretBuilder::on_provider_error`).

### 3. Optional profile-wide sugar (nice-to-have)

A profile default is enough for Plektra-style shared profiles:

```toml
[profiles.dev.defaults]
providers = ["team"]
on_provider_error = "fail"
```

No new top-level syntax required for v1 of this proposal.

### 4. CLI / reports

- Human errors already surface the provider failure when the chain ends in
  errors-only; with `fail`, they surface on the **first** error.
- `check --json` / `--explain` SHOULD record which policy applied and which
  provider error stopped the walk (value-free).
- Document the interaction with `--provider` / `SECRETSPEC_PROVIDER`
  overrides: a forced single provider already fails closed; the new field
  matters for configured multi-provider routes.

## Compatibility

| Config | Behavior |
|---|---|
| Field omitted | Identical to today (`continue`). |
| `on_provider_error = "fail"` | New; opt-in fail-closed. |
| Old SecretSpec reading new manifests | Unknown field: follow existing config policy (reject unknown keys vs ignore). Prefer documenting as **0.22+** and rejecting unknown keys if that is already project-config practice. |

No provider-protocol change. External providers such as `peer://` benefit as
soon as hosts implement the route policy.

## Why not only documentation?

Single-provider routes remain the recommended pattern for shared secrets even
after this lands. The config knob is for:

- migrations that temporarily list two providers but must not mask conflicts;
- organizational policy ("shared profiles never fall through");
- CI that should fail loudly when the peer identity is locked rather than
  picking up a leftover dotenv.

## Implementation sketch (upstream)

1. Config schema + docs (`configuration.mdx`, `fallback.md`, changelog).
2. Thread the policy into `read_fallback_chain` (and any parallel report/check
   walks) so `fail` returns immediately after `warn_provider_failure` would
   have fired — or skip the "continuing" warning and error instead.
3. Tests: conflict/error on first link with a populated second link must
   return the first error when `fail`, and today's continue behavior when
   omitted.
4. Derive/macro: allow the field on generated config if secretspec-derive
   mirrors secret tables.

## Fork staging

Until upstream lands this:

- Peer design docs and Plektra pilot configs keep **single-provider** routes
  for shared keys.
- Operators who need a temporary private fallback accept the risk explicitly
  in review; there is no fork-only config field that would diverge the
  manifest dialect.
- This document is the text for an upstream issue/PR when auth allows.

## Open questions for upstream maintainers

1. Name: `on_provider_error` vs `route_errors` vs `fallback = "never"`?
2. Should `fail` apply only to selected kinds (e.g. `conflict` /
   `permission_denied`) with `continue` still default for `unavailable`?
   Recommendation: one policy for all errors keeps the mental model small;
   availability-sensitive apps keep `continue` or shorten the route.
3. Does user-global `~/.config/secretspec/config.toml` need the same default
   key, or only project manifests?
