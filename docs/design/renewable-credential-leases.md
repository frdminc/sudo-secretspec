# Renewable credential leases and short-lived peer/CI identities

**Status:** Design note and go/no-go assessment (no implementation in this PR).
**Date:** 2026-12-19
**Baseline:** `origin/sudo-main` at `a13d2efe22a2b255f69d1642fa40add87f33cc35`
**Tracking issue:** [frdminc/sudo-secretspec#44](https://github.com/frdminc/sudo-secretspec/issues/44)
**Related:** [frdminc/sudo-secretspec#40](https://github.com/frdminc/sudo-secretspec/issues/40), [frdminc/sudo-secretspec#41](https://github.com/frdminc/sudo-secretspec/issues/41), [frdminc/sudo-secretspec#42](https://github.com/frdminc/sudo-secretspec/issues/42), [`peer-provider-v1.md`](./peer-provider-v1.md), [`upstream-ipc-v1-and-the-fork.md`](./upstream-ipc-v1-and-the-fork.md), [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md), [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md)

> **Format-freeze note:** Per [`peer-provider-v1.md`](./peer-provider-v1.md) §15, `secretspec-peer` envelope format **1.0 is not frozen**. All peer wire/schema proposals below target a pre-freeze draft format bump (or opt-in additive evolution) and do not rewrite foreign ops or bump the revision prefix to `peer1:`.

---

## 1. Context and problem statement

During the Plektra `peer://` pilot drill, two credentials ended up effectively never-expiring to avoid recurring manual rotation:

1. **Git relay read token (`git:` relay in CI):** a GitHub fine-grained Personal Access Token (PAT) with `Contents: Read-only` on the private relay repo, set to never expire so a human does not have to re-mint and update the GitHub Actions secret on a schedule.
2. **`SECRETSPEC_PEER_IDENTITY` CI bundle:** a base64-encoded JSON blob (`secretspec-peer/src/identity_store.rs`, `IdentityBundle`) containing an age X25519 private key and an Ed25519 signing seed, with no expiration timestamp, no signed lifetime in the admin DAG, and no `renew` workflow.

Issue [#44](https://github.com/frdminc/sudo-secretspec/issues/44) asks whether SecretSpec should adopt a **Kerberos-TGT-style** model: keep only a protected renewer credential (or workload identity), mint short-lived credentials on demand, renew/reissue them before expiry, and fail closed when expired.

### Existing baseline in this repository

Before proposing new protocol surface, note what already exists on `sudo-main`:

| Layer | File & symbol | Current capability | Gap for #44 |
|---|---|---|---|
| Provider wire protocol (`secretspec.provider/1`) | `secretspec-ipc/src/protocol.rs` (`GetResult::Found`, `SetExpiringParams`) | Returns `expires_at_unix_ms: Option<u64>` and `revision: Option<Revision>`. Already defines `provider.set_expiring`. | No `lease_id`, `renewable`, `renewable_until_unix_ms`, or `provider.renew` RPC. |
| Endpoint author API | `secretspec-ipc/src/provider.rs` (`ProvidedSecret`, `ProviderHandler`) | Carries `value: SecretValue` (`Zeroizing<String>`), `expires_at_unix_ms`, `revision`. | No lease metadata or `renew` handler method. |
| Resolver protocol (`secretspec.resolver/1`) | `secretspec-ipc/src/protocol.rs` (`ResolvedValueResult`, `ResolvedPathResult`) | Already exposes `expires_at_unix_ms`, `refresh_at_unix_ms`, and `path_lease_id`. Line 776 explicitly notes `path_lease_id` releases the temp file and is *"unrelated"* to a provider credential lease. | No `lease` metadata or `resolver.renew` RPC; `path_lease_id` must stay distinct. |
| External provider adapter | `secretspec/src/provider/external.rs` (`ExternalBackend`, `ProviderClaim`, `BASE_ENDPOINT_ENVIRONMENT`, `ExternalCredentialResponder`, `ProviderCredentialBroker`) | Propagates `expires_at_unix_ms` into `ProviderValue`. `ExternalCredentialResponder` allows repeated `client.credential` callbacks specifically for token refresh (line 871–872), capped at 64 distinct `(scope, name)` identities. | No `renew` dispatch or pre-`exec` lease check. |
| Core value & cache | `secretspec/src/provider/traits.rs` (`ProviderValue`), `secretspec/src/cache.rs`, `secretspec/src/secrets.rs` (`Secrets::run`, `run_command_with_config_env`) | `cache.rs` treats entries as expired when `now >= expires_at` or `now * 1000 >= secret_expires_at_unix_ms` (line 335). `secrets.rs` copies `expires_at_unix_ms` into `validated.secret_expiries` (line 1716) and `refresh_at_unix_ms` into `validated.refreshes` (line 7514). | `run_command_with_config_env` resolves secrets once, builds `env_vars`, and spawns the child with no expiry check or refresh loop. |
| Fallback routing | `secretspec/src/secrets.rs` (`read_fallback_chain`, line 5556) | Walks ordered `providers`; warns and **continues** on resolve/build/read errors. | No `on_provider_error = "fail"` enforcement yet (drafted in [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md)). |
| Vault/OpenBao prior art in-tree | `secretspec/src/provider/vault_common.rs` (lines 1038–1070) | Parses `auth.lease_duration`, subtracts safety margin `min(5s, ttl / 10)` to compute `usable_until`, and exchanges GitHub/Forgejo Actions OIDC JWTs via `ACTIONS_ID_TOKEN_REQUEST_URL` (line 1079). | Scoped to Vault/OpenBao login tokens only; not exposed as a generic provider lease contract. |
| Error kinds | `secretspec-ipc/src/error.rs` (`ErrorKind`), `secretspec/src/error.rs` (`SecretSpecError`) | Structured kinds `-32000..-32010` including `Unavailable`, `PermissionDenied`, `InteractionRequired`, `Conflict`, `OperationFailed`. | No `LeaseExpired` kind or `provider.diagnostics` payload yet (drafted in [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md)). |
| Peer identity & admin DAG | `secretspec-peer/src/types.rs` (`OpKind`, `AdminBody`), `identity.rs` (`DeviceIdentity`), `identity_store.rs` (`IdentityBundle`), `replica.rs` (`members`, `device_keys`, `member_key_bindings`, `op_recipients`, `add_member`, `remove_member`, `rotation_debt`, `recipient_key_ids_for_item`), `main.rs` (`cmd_ci_identity`, `cmd_ci_bootstrap`, `cmd_revoke`) | `IdentityBundle` stores `format`, `key_id`, `age_secret`, `signing_key_hex`, `member_id`, `role`, `store_id`. `OpKind` has `Put`, `Delete`, `MemberAdd`, `MemberRemove`, `PolicySet`. `recipient_key_ids_for_item` seals to active admins + listed readers/writers. | No expiry (`not_after_unix_ms`) in `AdminBody` or `members`; no `ci-identity renew`; policy/member updates do not re-seal existing items ([#42](https://github.com/frdminc/sudo-secretspec/issues/42)). |
| Peer relay transport | `secretspec-peer/src/git_relay.rs` (`git_command`), `sync.rs` (`RelayUri`) | Shells out to system `git` with `GIT_TERMINAL_PROMPT=0` and `GIT_SSH_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new"`. | Accepts `dir:` and `git:` only ([#41](https://github.com/frdminc/sudo-secretspec/issues/41)); no GitHub App token minter or `GIT_ASKPASS` / credential helper hook. |

Also note [#40](https://github.com/frdminc/sudo-secretspec/issues/40): `secretspec-peer setup` currently writes `~/.config/secretspec/providers.d/peer.secretspec.json` on macOS instead of `~/Library/Application Support/SecretSpec/providers.d/` (where `secretspec/src/provider/external.rs` `platform_directories()` looks). Any helper provider claiming a scheme must reuse `platform_directories()` conventions.

---

## 2. Executive summary and go/no-go matrix

| # | Work item (from #44) | Recommendation | Rationale |
|---|---|---|---|
| **1a** | `secretspec.provider/1` optional `lease` metadata + `provider.renew` capability | **GO (additive, upstream, Phase 2)** | Small, forward-compatible extension alongside existing `expires_at_unix_ms`. Only needed once a provider issues true renewable leases (Vault dynamic secrets, STS-style helpers, GitHub App token minter). Keep `path_lease_id` strictly separate. |
| **1b** | Pre-`exec` expiry check + renew/re-fetch in `secretspec run` and SDKs | **GO (small, upstream, Phase 2)** | Prevents spawning a child with an already-expired or nearly-expired token. Uses `min(5s, ttl / 10)` safety margin matching `vault_common.rs`. |
| **1c** | Mutating env vars of an already-running child after `execve` | **NO-GO (impossible portably)** | POSIX `environ` is copied into the child address space at `exec`. Long-running processes that outlive a TTL must reload a file (`as_path` / `path_lease_id`), query `secretspec.resolver/1`, or invoke a `git` credential helper. |
| **2a** | GitHub relay auth in GitHub Actions via **OIDC** (native GitHub App workload federation or `octo-sts/app`) | **GO (preferred, Phase 1)** | Zero long-lived secret stored in Actions for GitHub-hosted runners. Tokens expire in 1 hour and are repo-scoped to `contents: read`. |
| **2b** | GitHub App installation token minter (external helper / `git` credential helper / small provider) for non-OIDC hosts | **GO (optional, Phase 3)** | Needed for laptops or non-OIDC runners where storing a long-lived App private key inside the protected `sudo-secretspec` vault is strictly better than a never-expiring PAT on disk. Note: GitHub installation tokens are **re-minted**, not extended in place. |
| **2c** | Read-only SSH deploy key on the relay repo | **CONDITIONAL GO (pragmatic fallback)** | Simple, repo-scoped, read-only, works anywhere with SSH — but **never expires**, so it does not satisfy #44's expiry goal and requires manual revocation on compromise. Acceptable only as a temporary stopgap while #44 Phase 1 rolls out. |
| **2d** | Scripted fine-grained PAT rotation | **NO-GO** | Requires storing a privileged rotation credential anyway while still leaving PATs tied to a user account with longer lifetimes and custom rotation bugs. |
| **3** | Expiry (`not_after_unix_ms`) in `secretspec-peer` admin DAG + `ci-identity renew` | **GO (fork, Phase 2, pre-1.0 draft)** | Directly eliminates immortal `SECRETSPEC_PEER_IDENTITY` bundles. Expiry MUST live in the signed clear `AdminBody` (enforced by replicas on read authorization, never erasing historical `device_keys`), paired with re-sealing current items ([#42](https://github.com/frdminc/sudo-secretspec/issues/42)). |
| **4** | Renewer credential custody: `sudo-secretspec` vault (local/self-hosted) + OIDC (GitHub Actions) + hardware-backed keys (Phase 4) | **GO** | Keeps the root broker strictly on private `sqlite:` ([`peer-provider-v1.md`](./peer-provider-v1.md) §12); store only the App private key (or admin identity) as a secret value, never load `secretspec-peer` in-process as root. |
| **5** | Fail-closed on expired lease / unrenewable token / revoked CI identity | **GO (hard prerequisite)** | Depends on [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md) (`on_provider_error = "fail"`), single-provider routes for `peer://` today, and checking `expires_at_unix_ms` on cache reads and pre-`exec`. |

---

## 3. Public prior art and design lessons

Each mechanism below was verified against current primary documentation on 2026-12-19:

### 3.1 Kerberos V5 renewable tickets (RFC 4120)

- **Source:** [RFC 4120 — The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/info/rfc4120/) (§1.6, §2.3).
- **Key mechanism:** Renewable tickets carry **two** bounds: `endtime` (expiry of the current instance) and `renew-till` (absolute maximum lifetime across all renewals, e.g., 10 h ticket / 7 d `renew-till`). Renewing (`KRB_TGS_REQ` with `RENEW`) issues a fresh ticket with a new session key and later `endtime` without touching the client's long-term key. At each renewal, the KDC may consult a **hot-list** to refuse stolen/revoked tickets. Once `renew-till` passes, re-authentication against the long-term credential is mandatory. Clock skew tolerance is typically 5 minutes (§1.6).
- **Lesson for SecretSpec:** Adopting **both** `expires_at_unix_ms` (`endtime`) and `renewable_until_unix_ms` (`renew-till`) cleanly separates "must refresh soon" from "must re-authenticate / re-mint from root credential". The hot-list check maps to checking revocation in `members` (peer) or GitHub App installation suspension.

### 3.2 HashiCorp Vault dynamic leases

- **Source:** [HashiCorp Vault — Lease, Renew, and Revoke](https://developer.hashicorp.com/vault/docs/concepts/lease).
- **Key mechanism:** Every dynamic secret and service token carries `lease_id`, `lease_duration` (TTL in seconds), and `renewable`. Renewal requests an advisory `increment` measured **from now** (not added onto the existing expiry), allowing consumers to shorten remaining lifetime when less time is needed; the server may cap it and callers MUST inspect the returned duration. Revocation supports exact IDs and **prefix-based revocation** (e.g., `aws/`) during incident response. Vault Agent renews renewable leases at roughly 2/3 of elapsed lease duration.
- **Lesson for SecretSpec:** Treat renewal responses as authoritative for the new `expires_at_unix_ms` (never assume the requested TTL was granted). `vault_common.rs` already models safety-margin subtraction (`min(5s, ttl / 10)`); reuse that logic instead of inventing a second convention. Distinguish **renewable in place** (Vault lease) from **re-issuable by minting a new value** (GitHub App token, STS session, peer CI key rotation).

### 3.3 SPIFFE / SPIRE SVIDs and Workload API

- **Source:** [SPIFFE Workload API specification](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/) and [SPIRE Server Configuration Reference](https://spiffe.io/docs/latest/deploying/spire_server/).
- **Key mechanism:** Short-lived X.509-SVIDs (default TTL 1 h in SPIRE) and JWT-SVIDs are fetched without a stored static secret using out-of-band workload attestation. Streaming API responses (`FetchX509SVID`) always send the **full current set** — omitting a previously sent SVID or bundle signals redaction/revocation, avoiding anti-entropy bugs. JWT-SVIDs are bearer tokens replayable until expiry, so SPIFFE recommends X.509-SVIDs where possible and very short TTLs for bearer tokens.
- **Lesson for SecretSpec:** Plaintext env vars and GitHub tokens behave like JWT-SVIDs (bearer tokens): once handed to a child or leaked, they remain replayable until expiry. Short TTLs + automatic rotation limit blast radius; they do **not** provide sender-constraining. Full-state revocation (re-checking active `members` on every sync) mirrors SPIFFE's full-set model.

### 3.4 AWS STS temporary credentials

- **Source:** [AWS STS `AssumeRole` API Reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
- **Key mechanism:** Temporary credentials (`AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`) are minted on demand rather than renewed in place — callers re-call `AssumeRole` (or `AssumeRoleWithWebIdentity` for OIDC) before `Expiration`. Default session duration is 1 hour (configurable up to the role's maximum, e.g., 12 h for `AssumeRole`).
- **Lesson for SecretSpec:** A `renew` RPC must cover both "extend this `lease_id`" (Vault) and "re-mint a fresh short-lived value under the same address" (STS / GitHub App), returning a new value + updated `expires_at_unix_ms` (and optionally a new `revision` / `lease_id`).

### 3.5 GitHub App installation tokens, workload federation, Octo STS, and deploy keys

- **Sources:**
  - [GitHub Docs — Generating an installation access token for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
  - [GitHub Docs — OpenID Connect in GitHub Actions](https://docs.github.com/en/actions/concepts/security/openid-connect)
  - [GitHub Docs — REST API endpoints for deploy keys](https://docs.github.com/en/rest/deploy-keys/deploy-keys)
  - [octo-sts/app — STS for the GitHub API](https://github.com/octo-sts/app)
- **Verified facts (as of 2026-12-19):**
  1. GitHub App installation access tokens are created via `POST /app/installations/{INSTALLATION_ID}/access_tokens`, scoped via `repositories` / `repository_ids` and `permissions` (e.g., `contents: read`), and **expire after 1 hour**. They are replaced by minting a new token, not extended in place.
  2. **Important format change:** Starting April 27, 2026, GitHub began a staged rollout of a stateless installation token format (`ghs_APPID_JWT`). Code handling these tokens **must not** assume a fixed 40-character length.
  3. **Workload federation for GitHub Apps (OIDC, public preview):** GitHub Docs confirms workflows can present a GitHub Actions OIDC token directly to `POST /app/installations/{INSTALLATION_ID}/access_tokens?client_id=YOUR_CLIENT_ID` without storing a GitHub App private key. (`client_id` is required for OIDC tokens, and `GET /app/installations` is not supported under OIDC.)
  4. **Octo STS (`octo-sts/app`, Apache-2.0):** Exchanges OIDC tokens for ~1-hour scoped GitHub App tokens governed by checked-in `.github/chainguard/{name}.sts.yaml` trust policies. Repositories created, renamed, or transferred after **July 15, 2026** emit immutable OIDC `sub` claims embedding owner and repo IDs (`repo:<owner>@<owner-id>/<repo>@<repo-id>:...`), blocking repo-rename takeover. Hosted `octo-sts.dev` does **not** support GitHub org IP allow lists (self-host with static egress IP if needed).
  5. **Deploy keys:** SSH public keys attached directly to a single repository (read-only unless write is explicitly checked). No expiration; organization policy may disable them. If created using a PAT or OAuth token, deleting/revoking that token also deletes the deploy key.

### 3.6 Epoch key rotation and MLS (RFC 9420)

- **Source:** [RFC 9420 — The Messaging Layer Security (MLS) Protocol](https://www.rfc-editor.org/info/rfc9420/).
- **Key mechanism:** Group state evolves in numbered **epochs** with a binary ratchet tree over device leaves. Removing a member or updating a leaf key advances the epoch and deletes old secrets, providing **forward secrecy (FS)** (future compromise does not reveal past epochs) and **post-compromise security (PCS)** (updating a compromised leaf restores security for future epochs). Concurrent Commits must be serialized so everyone accepts the same single Commit per epoch.
- **Mapping to `secretspec-peer`:**
  - *What transfers cleanly:* treating each device (and CI bundle) as an independent keypair leaf; rotating by minting a **new keypair** and sealing subsequent writes to the new recipient set (`recipients_epoch`, already a field in `OuterOp` at `secretspec-peer/src/types.rs:138`!).
  - *What does NOT transfer:* MLS requires a strongly consistent ordering/delivery service to pick a winning Commit per epoch, and interactive key-package exchanges. `secretspec-peer` deliberately uses dumb, eventually consistent `dir:`/`git:` relays and age X25519 recipients ([`peer-provider-v1.md`](./peer-provider-v1.md) §5, §7). Therefore, `secretspec-peer` should use **coarse admin-signed epoch transitions** (new `member_add` / key rotation + re-seal) rather than adopting MLS itself. Furthermore, because `git:` relays retain historical ciphertext forever, epoch rotation delivers PCS for **new** secret values only — never clawback of old plaintext.

---

## 4. Question 1 — `secretspec.provider/1` lease contract and runtime behavior

### 4.1 Should `secretspec.provider/1` grow a lease concept?

**Yes, additively and optionally**, gated behind a new protocol capability **`"provider.renew"`**.

Do **not** overload `ResolvedPathResult::path_lease_id` (`secretspec-ipc/src/protocol.rs:779`): that identifier releases a local temp file owned by `secretspec broker --stdio`, not an upstream credential.

### 4.2 Proposed wire extension (JSON-RPC 2.0 sketch)

#### (a) Optional `lease` field on `GetResult::Found` (and `NamedGetResult`)

Neither `GetResult` (`secretspec-ipc/src/protocol.rs:1337`) nor `NamedGetResult`'s inner `Found` struct (`protocol.rs:1413`) carries `#[serde(deny_unknown_fields)]`, so adding an optional `lease` object is backward-compatible with older hosts that deserialize `GetResult::Found`. Still, endpoints SHOULD emit `lease` only when negotiated (via capability `"provider.renew"` or host opt-in) and keep all fields optional with `skip_serializing_if = "Option::is_none"`:

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "status": "found",
    "value": "<redacted>",
    "expires_at_unix_ms": 1797714000000,
    "revision": "ghapp:inst-42:1797710400",
    "lease": {
      "lease_id": "ls_01JFK7Q8M2V9...",
      "renewable": true,
      "renewable_until_unix_ms": 1797796800000,
      "issued_at_unix_ms": 1797710400000,
      "mode": "mint"
    }
  }
}
```

Field semantics:

| Field | Type | Required | Semantics |
|---|---|---|---|
| `lease_id` | string (opaque, ≤ 256 bytes, no secret material) | yes (when `lease` present) | Identifies this lease instance inside the provider session/store. Safe to log for correlation (like `InteractionReference::id`). Never contains a secret or token prefix. |
| `renewable` | bool | yes | `true` if `provider.renew` may extend or re-mint before `renewable_until_unix_ms`; `false` if a fresh `provider.get` or human re-auth is required. |
| `renewable_until_unix_ms` | `Option<u64>` | no | Kerberos `renew-till` analog: hard absolute ceiling beyond which `provider.renew` MUST fail closed (`permission_denied`). `None` means no provider-declared ceiling beyond the underlying renewer credential. |
| `issued_at_unix_ms` | `Option<u64>` | no | Issue time used to compute elapsed fraction (e.g., Vault Agent's 2/3 rule) even across host clock adjustments. |
| `mode` | `"extend" \| "mint"` | yes | `"extend"`: extends the existing credential's validity (value unchanged, e.g., Vault lease). `"mint"`: returns a **new** credential value (e.g., GitHub App installation token, AWS STS). |

Keep `expires_at_unix_ms` as the single authoritative expiry of the returned secret value — **do not** duplicate it inside `lease`.

#### (b) Optional method `provider.renew`

Advertised via `capabilities: [..., "provider.renew"]`. Request and response:

```json
// Request
{
  "jsonrpc": "2.0",
  "id": 9,
  "method": "provider.renew",
  "params": {
    "address": {
      "kind": "convention",
      "project": "plektra",
      "profile": "ci",
      "key": "GITHUB_RELAY_TOKEN"
    },
    "lease_id": "ls_01JFK7Q8M2V9...",
    "requested_ttl_ms": 3600000
  }
}

// Response (reuses GetResult::Found shape plus optional lease; value MAY be
// omitted only when mode == "extend" and unchanged, or always returned for simplicity)
{
  "jsonrpc": "2.0",
  "id": 9,
  "result": {
    "status": "found",
    "value": "<redacted>",
    "expires_at_unix_ms": 1797717600000,
    "revision": "ghapp:inst-42:1797714000",
    "lease": {
      "lease_id": "ls_01JFK7Q8M2V9...",
      "renewable": true,
      "renewable_until_unix_ms": 1797796800000,
      "issued_at_unix_ms": 1797714000000,
      "mode": "mint"
    }
  }
}
```

Normative rules:
- `requested_ttl_ms` is **advisory**, measured from the provider's current time (Vault convention), never added onto the old expiry. Callers MUST inspect the returned `expires_at_unix_ms`.
- If the lease is revoked, past `renewable_until_unix_ms`, or the underlying renewer credential is missing/locked:
  - Return `permission_denied` (`-32005`) for expired-past-ceiling / revoked (with `diagnostics.code = "<scheme>.lease.expired"` or `"<scheme>.lease.revoked"` once [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md) lands).
  - Return `interaction_required` (`-32006`) if the renewer credential requires unlock/re-auth (e.g., locked keyring or hardware touch).
  - Return `unavailable` (`-32004`, retryable) only for transient upstream outage (network timeout, HTTP 5xx, rate limit).
- Do **not** add a `provider.revoke` method in the first iteration: short TTLs limit blast radius, and revocation stays an out-of-band vendor/admin operation until a concrete provider demands programmatic revoke-on-exit.
- Re-authentication of the provider itself during renewal can reuse the existing `client.credential` callback — `ExternalCredentialResponder` (`secretspec/src/provider/external.rs:871–872`) already permits repeated lookups for the same `(scope, name)` pair for token refresh.

### 4.3 `secretspec run`, SDKs, and long-running children

Because POSIX `execve` copies `environ` into the child process at spawn time, **SecretSpec cannot update an environment variable inside an already-running child**. Treat consumers in three classes:

| Consumer class | Behavior under leases | Mechanism |
|---|---|---|
| **Short-lived `secretspec run -- <cmd>`** (builds, CI steps, CLI tools < TTL) | Check each resolved secret's `expires_at_unix_ms` right before spawning (inside `run_command_with_config_env`). If `now + safety_margin >= expires_at_unix_ms` where `safety_margin = min(5s, ttl / 10)` (or configurable minimum remaining lifetime, e.g., `--min-ttl`), call `provider.renew` (if `renewable`) or re-`get` once; if still expired/unrenewable, **fail before spawning**. Optionally warn on stderr when `expires_at_unix_ms` is shorter than an advisory threshold. | Zero changes to child processes. |
| **SDK / `secretspec.resolver/1` callers** (services, agents, long-running orchestrators) | Host computes `refresh_at_unix_ms` (already present on `ResolvedValueResult` and `ResolvedPathResult` in `secretspec-ipc/src/protocol.rs:768,789`) using `issued_at + 2/3 * (expires_at - issued_at)` (capped by `expires_at - safety_margin`). Callers re-request before `refresh_at_unix_ms`; the resolver calls `provider.renew` or re-fetches transparently. | Requires additive SDK helper (`resolve_fresh`) or resolver-side refresh. |
| **Long-running env-injected children** (daemons, `git` running over > 1 h) | Env vars go stale at `expires_at_unix_ms` — **unavoidable**. Supported mitigations: (1) file-backed delivery (`as_path` / `ResolvedPathResult`) with atomic temp+rename refresh (SPIFFE Filesystem Delivery / Vault Agent template pattern) for children that reload files; (2) subprocess credential helper (`git -c credential.helper=...` or `GIT_ASKPASS`) that fetches a fresh token on each clone/fetch; (3) process supervisor restart on lease expiry (Vault / Kubernetes pod rotation pattern). | Explicitly document that `env` injection does not auto-refresh post-`exec`. |

**Cache interaction:** `secretspec/src/cache.rs:335` already rejects a cached entry when `now * 1000 >= secret_expires_at_unix_ms`. When a lease is renewable and approaches expiry (inside the safety margin), cache reads MUST bypass and trigger renewal/re-fetch rather than handing out a token with 2 seconds left.

---

## 5. Question 2 — Short-lived GitHub relay tokens

### 5.1 Option comparison for the private `git:` relay

| Option | Stored secret in CI | Token lifetime | Scope | Works on GitHub-hosted CI | Works on laptops / non-OIDC hosts | Maintenance & operational risk | Verdict |
|---|---|---|---|---|---|---|---|
| **A. GitHub Actions OIDC → GitHub App workload federation** (public preview) | None (only non-secret `app` / `client_id` / `installation_id` vars) | **1 hour** (non-renewable; re-mint per job) | Single repo, `contents: read` | **Yes** (native `token.actions.githubusercontent.com`) | No | Public preview API; `GET /app/installations` unsupported with OIDC; requires `client_id` query param. | **Primary target (Phase 1)** once preview stability is verified |
| **B. GitHub Actions OIDC → Octo STS** (`octo-sts/app`) | None (checked-in `.sts.yaml` trust policy) | **~1 hour** | Single repo, `contents: read`, pinned by immutable `sub` claim | **Yes** | Partially (any OIDC issuer) | Extra trust dependency on hosted `octo-sts.dev` (cannot use with org IP allow list without self-hosting); easy to audit in-repo. | **Recommended alternative (Phase 1)** |
| **C. GitHub App installation token minter** (small provider / `git` credential helper using App private key) | App private key (PEM) in protected `sudo-secretspec` vault or Actions secret | **1 hour** (re-minted on demand) | Single repo, `contents: read` | Yes (moves secret from PAT to App key) | **Yes** | Eliminates never-expiring relay PAT on disk; App private key still needs annual rotation and vault protection. Must handle stateless `ghs_APPID_JWT` format. | **Go for local/self-hosted (Phase 3)** |
| **D. Read-only SSH Deploy Key** | SSH private key (Actions secret / local key) | **Never expires** | Single repo, read-only | Yes | Yes | Simplest setup; zero token minting. Fails #44 expiry requirement. Deleted if created via a PAT/OAuth token that is later revoked. Org may forbid deploy keys. | **Fallback only** (not target end state) |
| **E. Scripted fine-grained PAT rotation** | PAT + privileged rotation token | Days–months | Single repo, `contents: read` | Yes | Yes | Highest complexity for worst trust root (user-account-bound rotation token). | **NO-GO** |

### 5.2 Helper vs provider shape for Option C

For `secretspec-peer` pulling a `git:` relay via `secretspec-peer/src/git_relay.rs`, two integration shapes are possible:

1. **Recommended — `git` credential helper (`secretspec-github-app-helper` or `secretspec-peer` external helper, no new `secretspec` core code):**
   - `git_relay.rs` stays focused on dumb `git` transport (`GIT_TERMINAL_PROMPT=0`), invoking `git -c credential.helper=<configured-helper>` when configured.
   - On `git clone`/`fetch`, `git` asks the helper for credentials; the helper mints a 1-hour installation token (using OIDC when `ACTIONS_ID_TOKEN_REQUEST_URL` is set, or reading the App PEM via `client.credential` / `sudo-secretspec` vault on laptops), caches it in memory / `0600` ephemeral cache until `expires_at - 5 min`, and never writes a PAT to disk or remote URL.
   - Token format safety: do **not** validate or parse installation tokens assuming length 40 (handle `ghs_APPID_JWT` per GitHub's April 2026 rollout).
2. **Optional — External `secretspec.provider/1` endpoint (`ghapp://`):**
   - Useful only if *other* tools (not just `secretspec-peer`'s `git:` relay) also want `secretspec run` to inject a 1-hour `GH_TOKEN`.
   - Declares `providers.d/ghapp.secretspec.json` (respecting OS paths per [#40](https://github.com/frdminc/sudo-secretspec/issues/40)) and advertises `provider.renew` with `mode: "mint"`.
   - Keep this **separate** from `secretspec-peer` so the peer binary does not absorb GitHub-specific REST/JWT logic.

---

## 6. Question 3 — `SECRETSPEC_PEER_IDENTITY` expiry, renewal, and revocation

### 6.1 Current state gap

In `secretspec-peer/src/identity_store.rs`, `IdentityBundle` contains only:
`format`, `key_id`, `age_secret`, `signing_key_hex`, `member_id`, `role`, `store_id`.

In `secretspec-peer/src/types.rs`, `AdminBody` contains only:
`member_id`, `member_role`, `age_recipient`, `verifying_key`, `policy_blob`.

In `secretspec-peer/src/replica.rs`:
- `members` has no `not_after_unix_ms` (or `not_before_unix_ms`) column.
- `cmd_ci_identity` (`main.rs:819–889`) creates a `ci:<name>` member with `MemberRole::Ci`, grants exact-profile read policy, pushes ops, and prints the base64 bundle with **no expiration**.
- `cmd_revoke` (`main.rs:794–817`) emits `member_remove` and prints `rotation_debt`.
- **Policy/member lag bug ([#42](https://github.com/frdminc/sudo-secretspec/issues/42)):** `recipient_key_ids_for_item` only runs on **new `put` writes**. Adding or rotating a member's key does **not** re-seal existing items — a fresh CI bundle cannot decrypt old values until each item in its granted profiles is re-sealed.

### 6.2 Authoritative expiry in the signed admin DAG

Putting `expires_at` only inside `IdentityBundle` is **insufficient**: a holder with the bundle JSON could delete or edit the field. Expiry MUST live in the **admin-signed clear metadata**:

1. **Extend `AdminBody` (pre-1.0 draft schema change, `format = 0` or coordinated `format = 1` gate):**
   - `not_before_unix_ms: Option<u64>` (optional activation bound)
   - `not_after_unix_ms: Option<u64>` (mandatory for `MemberRole::Ci` when `--ttl` is set; optional for human devices)
   - `supersedes_key_id: Option<String>` (links a rotated key to the prior key it replaces so overlap grace and audit history remain traceable)
2. **Extend `members` table in `replica.rs`:** add `not_before_unix_ms INTEGER` and `not_after_unix_ms INTEGER` (plus `supersedes_key_id TEXT`).
   - Also mirror `not_after_unix_ms` inside `IdentityBundle` purely as an **advisory** local hint (so `ci-bootstrap` and `status` can print remaining lifetime even offline before reading the admin DAG). Replicas ALWAYS treat the admin DAG as authoritative.
3. **Preserve historical `device_keys` invariant ([`peer-provider-v1.md`](./peer-provider-v1.md) §4.6):**
   - Expiry ends **future authorization**, just like `member_remove`. Never delete expired keys from `device_keys`.
   - Note: `MemberRole::Ci` is read-only and never authors item ops; for human devices with an optional `not_after_unix_ms`, classify pre-expiry vs concurrent vs post-expiry writes using the same `frontier` happened-before machinery as §6.4 (`O → expiry` vs clock check with explicit skew tolerance — note wall-clock expiry cannot rely purely on `hlc.wall_ms` because a malicious writer controls their own clock! Therefore, **for write authorization on non-CI devices**, an admin-issued `member_remove` remains authoritative; `not_after_unix_ms` on CI identities is strictly enforced against the **local reader's clock** and the **writer's recipient-selection check**!).
4. **Enforce expiry in two places:**
   - **Writer side (`recipient_key_ids_for_item` in `replica.rs`):** exclude any member whose `not_after_unix_ms <= now_unix_ms` when sealing new `put` values. Writers stop encrypting future rotations to expired CI bundles automatically, even before an admin runs `revoke`.
   - **CI reader side (`PeerProvider::get`, `get_many`, `exists`, and `ci-bootstrap`):** reject reads with `PermissionDenied` (`peer.identity.expired` diagnostic once available) when the local replica's admin DAG shows `active == 0` **or** `not_after_unix_ms <= now_unix_ms` (allowing a bounded clock-skew leeway documented clearly — e.g., fail closed with **zero** positive grace past `not_after_unix_ms`, relying on NTP/Chrony + 5-minute skew guidance in setup, and overlapping old/new keys during rotation instead).
   - **Caveat (honest threat model):** a compromised CI runner holding an expired `age_secret` can still **locally bypass** its own `secretspec-peer` binary and decrypt old ciphertext blobs already present on the relay. Expiry stops **honest** clients immediately and stops **writers** from sealing *new* secret values to the expired key; true confidentiality after compromise still requires vendor rotation (`rotation_debt`) and revoking relay access.

### 6.3 `secretspec-peer ci-identity` and `ci-identity renew`

Proposed CLI contract (all flags additive; existing invocations unchanged):

- `secretspec-peer ci-identity <store> <name> --profile <p>... [--ttl 30d]`
  - Creates `ci:<name>` with `not_after_unix_ms = now + ttl` (recommend a default TTL once format freezes, e.g., `90d`, with `--no-expiry` rejected or requiring explicit acknowledgement).
- `secretspec-peer ci-identity renew <store> <name> [--ttl 30d] [--grace 24h] [--reseal]`
  1. Verifies caller is an active admin.
  2. Mints a **brand-new** Ed25519 + age X25519 keypair (true PCS — never re-signs the old `age_secret` with a later expiry!).
  3. Appends `member_add` for a new key (or a versioned member id / key binding, e.g., `ci:<name>@<gen>` or extending `members` primary key from `(member_id)` to `(member_id, key_id)` — **note:** today `members.member_id` is `PRIMARY KEY` in `replica.rs:257`, so dual-key overlap requires either `(member_id, key_id)` PK or `ci:<name>` + `ci:<name>:g<N>` with policy rule update!).
  4. **Re-sealing (solves [#42](https://github.com/frdminc/sudo-secretspec/issues/42) for renewal):** for every live single-head item in profiles granted to this CI identity, appends a `put` re-sealed to the updated recipient set (`--reseal` default true on `renew`, skipping items in conflict and failing/warning loudly).
  5. Schedules/records old key expiry at `min(old_not_after, now + grace)` so running CI jobs do not fail mid-flight during secret update, then pushes ops to the relay.
  6. Prints the new base64 `IdentityBundle` (and reminds operator to update `SECRETSPEC_PEER_IDENTITY` — or pipe straight into an authorized updater — then revoke the old key once verified).
  7. Prints `rotation_debt` note: the old key can still decrypt historical epochs until values are rotated at vendors.
- `secretspec-peer status <store>` surfaces upcoming CI expirations (e.g., warn `< 14d`, error `<= 0d`) so expiry never surprises an operator silently.

---

## 7. Question 4 — Bootstrap, trust, and blast radius

Where does the **renewer credential** live?

| Renewer custody option | Fits which credential | Blast radius if compromised | Notes / compatibility with fork rules |
|---|---|---|---|
| **GitHub Actions OIDC (`token.actions.githubusercontent.com`)** | GitHub relay read token (Phase 1) | **Single workflow/job/ref/environment** matching trust policy; expires when job finishes (~15 m–1 h). Zero static secret to steal. | Use immutable `sub` claims (`repo:<owner>@<owner-id>/<repo>@<repo-id>:...`) for repos created/renamed/transferred after July 15, 2026. |
| **Privileged `sudo-secretspec` vault (`sqlite:` + broker audit)** | Local/self-hosted GitHub App PEM; optionally an admin renewal key on a dedicated host | Root/service-user compromise on that host exposes the App PEM (scoped to `contents: read` on the relay repo only) — **not** a user-wide PAT. Every use is logged in `broker-audit.sqlite3` (value-free, hash-chained). | Keeps broker strictly on private `sqlite:` ([`peer-provider-v1.md`](./peer-provider-v1.md) §12). Never load `secretspec-peer` into the root broker. |
| **Hardware-backed identity (`age-plugin-se`, `age-plugin-yubikey`)** | Admin key used to run `ci-identity renew` | Attacker needs physical token + PIN/touch; offline theft of disk gives nothing. | Deferred Phase 4 in [`peer-provider-v1.md`](./peer-provider-v1.md) §5.2, §16. Ideal for human-approved `ci-identity renew`. |
| **GitHub Actions Secret (static)** | Today's PAT and `SECRETSPEC_PEER_IDENTITY` | Repo secret theft (bad workflow, malicious PR trigger, compromised dependency) yields permanent relay read access + permanent decryption of all historical CI-profile epochs. | **Baseline to retire** for the relay PAT; for `SECRETSPEC_PEER_IDENTITY`, moving to bounded TTL + `renew` cuts forward exposure while vendor rotation remains necessary after any confirmed leak. |

**Comparison against today's never-expiring token:**
- **Relay PAT leak today:** attacker reads the relay repo indefinitely, across every future secret rotation, until a human notices and revokes the PAT.
- **OIDC / GitHub App installation token leak:** attacker gets at most **1 hour** of `contents: read` on that single relay repo (and under OIDC, there is no long-lived relay credential at all).
- **App private key leak (from Option C):** attacker can mint 1-hour tokens until the App private key is rotated/deleted in GitHub App settings — still **strictly narrower** than a personal PAT because it is scoped to one App installation and one repo, not a human account, and is audited in `sudo-secretspec` if stored in the vault.
- **Bounded `SECRETSPEC_PEER_IDENTITY` leak:** attacker cannot read **new** secret rotations sealed after `not_after_unix_ms` (even if an admin forgets to run `revoke`), and honest replicas refuse reads immediately upon expiry. (Historical ciphertext in Git remains readable until rotated at vendors — same fundamental limit as [`peer-provider-v1.md`](./peer-provider-v1.md) §5.4.)

**Important circularity check (bootstrap):**
- The CI runner **cannot** fetch its own `SECRETSPEC_PEER_IDENTITY` renewal from the `peer://` store it has lost access to, nor can an expired GitHub App PEM mint its own replacement.
- Therefore, **CI `SECRETSPEC_PEER_IDENTITY` renewal remains human/admin-initiated** (from a workstation with a hardware-backed or keychain admin key), *unless* a dedicated OIDC-authenticated renewal service holding an admin key is built later (explicitly **not** recommended for small teams — high blast radius!).

---

## 8. Question 5 — Fail-closed behavior

An expired lease or expired/revoked CI identity MUST fail closed — never silently degrade to a stale cache, fallback provider, or default value:

1. **Multi-provider route protection:** Today, `secretspec/src/secrets.rs::read_fallback_chain` warns and **continues** on every read error. Until [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md) (`on_provider_error = "fail"`) ships upstream:
   - Keep `peer://` and any lease-backed provider on **single-provider routes** (`providers = ["team"]`), never `["team", "private"]`.
   - Once `on_provider_error = "fail"` lands, enforce it at `[profiles.<name>.defaults]` for all leased/shared profiles.
2. **Error mapping:**
   - Expired lease (non-renewable or past `renewable_until_unix_ms`) → `ErrorKind::PermissionDenied` (with `diagnostics.code = "<scheme>.lease.expired"`, once [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md) ships) — **never** `GetResult::Missing` (returning `Missing` would silently fall through to later providers or configured defaults!).
   - Revoked or expired CI identity (`secretspec-peer`) → `PeerError::PermissionDenied` → `ErrorKind::PermissionDenied`.
   - Locked renewer credential → `ErrorKind::InteractionRequired`.
   - Transient network/HTTP outage during renewal → `ErrorKind::Unavailable` (retryable within caller deadline, **still** fails closed if retries exhaust and `on_provider_error = "fail"`).
3. **Cache bypass / fail-closed:** `secretspec/src/cache.rs:335` already refuses expired `secret_expires_at_unix_ms`. Extend the check to refuse cached values within the pre-`exec` safety margin unless successfully renewed.
4. **No secret leakage in expiry errors:** diagnostics name only the secret key, provider alias, `lease_id` (opaque), and expiry timestamp — never token fragments, App PEMs, or relay URLs containing credentials.

---

## 9. Threat model and failure modes

### 9.1 Failure mode matrix

| Failure mode | Detection | Required behavior | Operator remediation |
|---|---|---|---|
| System clock jumps backward on CI/laptop | NTS / Chrony check; `issued_at_unix_ms > now` | Treat unreasonable negative skew (e.g., `now + 5m < issued_at_unix_ms`) as suspicious; warn or fail closed. | Fix NTP/Chrony sync. |
| System clock jumps forward past `not_after_unix_ms` | `status` shows expired immediately | Fail closed (`PermissionDenied`). Prefer false denial over accepting expired creds. | Fix clock; retry. |
| Transient GitHub API 5xx / rate limit during token mint | HTTP 5xx / 429 | Retry with bounded backoff inside deadline; if exhausted, fail closed (`Unavailable`). Never fall back to a cached expired token. | Re-run job or check GitHub status. |
| GitHub App installation suspended or removed | HTTP 403/404 from `access_tokens` | Fail closed (`PermissionDenied`); surface clear diagnostic. | Re-authorize App installation. |
| `SECRETSPEC_PEER_IDENTITY` expires without renewal | `secretspec-peer status` warning (<14 d) → `ci-bootstrap` / `get` error | Fail closed (`PermissionDenied`); writers already stopped sealing new puts to old key. | Admin runs `ci-identity renew`, updates Actions secret, verifies CI. |
| Renewal updates key but forgets to re-seal existing items ([#42](https://github.com/frdminc/sudo-secretspec/issues/42)) | Fresh CI read returns decrypt failure / missing | `ci-identity renew` runs `--reseal` by default and fails loudly on conflicts or missing plaintext. | Resolve conflict, re-run `--reseal` or `secretspec set`. |
| Unprivileged fallback chain masks expiry error | Code review / `check --explain` | Single-provider route today; `on_provider_error = "fail"` once upstream ships. | Remove fallback link or set `on_provider_error = "fail"`. |
| Long-running child outlives 1-hour GitHub App token | Vendor returns HTTP 401 mid-run | Expected for env-injected tokens (POSIX limit). | Use `git` credential helper, `as_path` reload, or split job < TTL. |
| Compromise of `git:` relay history after CI key expires | Out-of-band / `rotation_debt` | Expiry does **not** claw back old ciphertext already readable by the old `age_secret`. | Rotate exposed vendor secrets and re-`set`; consider relay rewrite if required. |

### 9.2 Rejected alternatives

1. **Silent in-place expiry extension of the same `SECRETSPEC_PEER_IDENTITY` keypair:** Rejected — violates PCS; a previously stolen `age_secret` would keep decrypting future secret epochs indefinitely. Renewal MUST mint a fresh keypair.
2. **Client-side-only expiry in `IdentityBundle` (unsigned by admin):** Rejected — holder can edit the JSON and strip `not_after_unix_ms`.
3. **Auto-reusing `path_lease_id` for provider credential leases:** Rejected — conflates local temp-file lifetime with upstream secret lifetime (`secretspec-ipc/src/protocol.rs:776–778`).
4. **In-process root broker loading `secretspec-peer` or GitHub App REST code:** Rejected — violates [`peer-provider-v1.md`](./peer-provider-v1.md) §12 (root broker stays minimal on private `sqlite:`).
5. **Running a 24/7 central token-minting service for a small team's `peer://` CI renewal:** Rejected for v1 — adds a high-value always-on admin-key target when manual quarterly `ci-identity renew` is simpler and safer. (Revisit only at large org scale.)
6. **Adopting full MLS (RFC 9420) for `secretspec-peer`:** Rejected — requires ordered Commit delivery incompatible with dumb `dir:`/`git:` relays.
7. **Mutating child process environment via `ptrace` / debugger injection:** Rejected — unsafe, non-portable, platform-blocked (SIP/Yama), and breaks process isolation.

---

## 10. Phased upstream-vs-fork implementation plan

| Phase | Venue | Scope | Dependencies / exit gate |
|---|---|---|---|
| **Phase 0 (now)** | Docs (`frdminc/sudo-secretspec`) | This design note (#44). | Review and maintainer go/no-go. |
| **Phase 1 — Retire never-expiring relay PAT** | Pilot repo / CI config (no SecretSpec code!) | Configure GitHub Actions OIDC via **Octo STS** (or native GitHub App workload federation once GA/verified) for `contents: read` on the private relay repo; delete the never-expiring fine-grained PAT. Add assertion that code handles `ghs_APPID_JWT` tokens. | Pilot CI clones relay with zero static PAT secret. |
| **Phase 2a — Fail-closed routes & diagnostics** | Upstream `cachix/secretspec` | Land [`upstream-fail-closed-routes.md`](./upstream-fail-closed-routes.md) (`on_provider_error = "fail"`) and [`upstream-provider-diagnostics.md`](./upstream-provider-diagnostics.md) (`data.diagnostics`). | Prerequisite for safe multi-provider leased routes and clear expiry UX. |
| **Phase 2b — `secretspec.provider/1` lease extension** | Upstream `cachix/secretspec` | Additive `lease` field on `GetResult::Found`, `"provider.renew"` capability + `provider.renew` RPC, pre-`exec` expiry check in `secretspec/src/secrets.rs::run_command_with_config_env`, cache margin check in `cache.rs`, conformance test cases. | Backward-compatible with existing endpoints/hosts; `provider-lifecycle` + new lease conformance tests pass. |
| **Phase 2c — Peer CI expiry & `ci-identity renew`** | Fork `frdminc/sudo-secretspec` (`secretspec-peer`) | Fix [#40](https://github.com/frdminc/sudo-secretspec/issues/40) (macOS claim path) and [#42](https://github.com/frdminc/sudo-secretspec/issues/42) (group/member-id validation & re-seal helper); add `not_before_unix_ms` / `not_after_unix_ms` / `supersedes_key_id` to `AdminBody` and `members` schema (supporting dual-key overlap); enforce expiry in `recipient_key_ids_for_item` and CI reads; implement `ci-identity --ttl` and `ci-identity renew --reseal`; surface warnings in `status`. | Golden vectors + property tests for expired CI exclusion, dual-key overlap, and re-seal; coordinate with [`peer-provider-v1.md`](./peer-provider-v1.md) §15 format 1.0 freeze review. |
| **Phase 3 — Local/self-hosted GitHub App helper** | Separate small binary / optional provider | `git` credential helper (`secretspec-github-app-helper`) minting 1-hour installation tokens from a `sudo-secretspec`-vault-stored App PEM (or OIDC). Wire optional `credential.helper` config in `git_relay.rs`. Optionally wrap as `ghapp://` provider implementing `provider.renew`. | Zero long-lived relay PATs on laptops or self-hosted runners. |
| **Phase 4 — Hardware-backed renewer keys** | Fork `secretspec-peer` | Support `age-plugin-se` / `age-plugin-yubikey` for admin renewal keys (per [`peer-provider-v1.md`](./peer-provider-v1.md) §16). | External crypto/threat review complete. |

---

## 11. Open questions

1. **GitHub App workload federation GA timeline:** Does GitHub's native OIDC-for-GitHub-Apps preview satisfy Plektra's reliability bar today, or should Phase 1 start on `octo-sts/app`?
2. **Default CI bundle TTL:** Is `90d` (warn at `14d`) the right balance between quarterly human rotation burden and exposure window, or `30d`?
3. **`members` primary key for dual-key overlap:** Should `secretspec-peer` change `members` PK from `(member_id)` to `(member_id, key_id)` (cleaner single identity, wider schema diff) or use generation-suffixed member IDs (`ci:<name>:g2`) with policy rewrite during overlap?
4. **Pre-`exec` `min_ttl` flag:** Should `secretspec run` expose `--min-ttl <duration>` so callers expecting a 20-minute build fail/renew if only 10 minutes remain on a lease, instead of relying only on the 5-second transit margin?
5. **Re-seal on `ci-identity renew`:** Should `renew` automatically skip items in conflict (warning) or abort until conflicts are resolved? (Recommendation: abort by default unless `--skip-conflicts` is passed, so CI never silently misses a secret.)

---

## 12. Verified references

### Repository paths and symbols (verified at `a13d2efe22a2b255f69d1642fa40add87f33cc35`)

- `docs/design/peer-provider-v1.md` (§1, §4.2–§4.6, §5.2–§5.4, §6.4–§6.5, §7, §12, §15, §16)
- `docs/design/upstream-ipc-v1-and-the-fork.md`
- `docs/design/upstream-fail-closed-routes.md`
- `docs/design/upstream-provider-diagnostics.md`
- `secretspec/src/provider/external.rs` (`ProviderClaim`, `BASE_ENDPOINT_ENVIRONMENT`, `platform_directories`, `ProviderCredentialBroker`, `ExternalCredentialResponder`, `ExternalBackend`, `AsyncProvider`)
- `secretspec/src/provider/traits.rs` (`ProviderValue`)
- `secretspec/src/provider/vault_common.rs` (`lease_duration`, `usable_until`, `resolve_jwt`, `ACTIONS_ID_TOKEN_REQUEST_URL`)
- `secretspec/src/cache.rs` (`secret_expires_at_unix_ms`, `refresh_at_unix_ms`)
- `secretspec/src/secrets.rs` (`read_fallback_chain`, `Secrets::run`, `run_command_with_config_env`)
- `secretspec/src/error.rs` (`SecretSpecError`)
- `secretspec-ipc/src/protocol.rs` (`ResolvedValueResult`, `ResolvedPathResult`, `path_lease_id`, `GetResult::Found`, `SetExpiringParams`)
- `secretspec-ipc/src/provider.rs` (`SecretValue`, `ProvidedSecret`, `ProviderHandler`)
- `secretspec-ipc/src/error.rs` (`ErrorKind`)
- `secretspec-peer/src/types.rs` (`OpKind`, `AdminBody`, `OuterOp`, `MemberRole`)
- `secretspec-peer/src/identity.rs` (`DeviceIdentity`, `DevicePublic`)
- `secretspec-peer/src/identity_store.rs` (`IdentityBundle`, `CI_IDENTITY_ENV`, `CI_RELAY_ENV`, `CI_STORE_ENV`)
- `secretspec-peer/src/replica.rs` (`members`, `device_keys`, `member_key_bindings`, `op_recipients`, `recipient_key_ids_for_item`, `add_member`, `remove_member`, `rotation_debt`)
- `secretspec-peer/src/bootstrap.rs` (`bootstrap_ci_replica`, `open_or_bootstrap_ci`)
- `secretspec-peer/src/git_relay.rs` (`git_command`, `prepare_worktree`, `pull_ops`, `push_ops`)
- `secretspec-peer/src/sync.rs` (`RelayUri`, `pull_into`)
- `secretspec-peer/src/main.rs` (`Commands`, `cmd_revoke`, `cmd_ci_identity`, `cmd_ci_bootstrap`)

### External documentation (verified 2026-12-19)

- GitHub App installation access tokens (1 h expiry, stateless `ghs_APPID_JWT` rollout, OIDC `client_id` parameter): https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
- GitHub Actions OpenID Connect (including GitHub App workload federation preview & July 15, 2026 immutable subject claims): https://docs.github.com/en/actions/concepts/security/openid-connect
- GitHub REST API — deploy keys: https://docs.github.com/en/rest/deploy-keys/deploy-keys
- Octo STS (`octo-sts/app`, Apache-2.0): https://github.com/octo-sts/app
- HashiCorp Vault — Lease, Renew, and Revoke: https://developer.hashicorp.com/vault/docs/concepts/lease
- SPIFFE Workload API specification: https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/
- SPIRE Server configuration reference (1 h default X.509-SVID TTL): https://spiffe.io/docs/latest/deploying/spire_server/
- AWS STS `AssumeRole` API Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
- RFC 4120 — Kerberos V5 (`endtime`, `renew-till`, renewable tickets, clock skew): https://www.rfc-editor.org/info/rfc4120/
- RFC 9420 — Messaging Layer Security (MLS) Protocol (epochs, FS, PCS): https://www.rfc-editor.org/info/rfc9420/
