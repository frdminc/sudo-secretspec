# Audit log shipping, B18 delivery contract, and broker tip pinning

**Status:** Design specification (no implementation in this PR).
**Date:** 2026-12-19
**Baseline:** `origin/sudo-main` at `a13d2efe22a2b255f69d1642fa40add87f33cc35` (includes PR [#69](https://github.com/frdminc/sudo-secretspec/pull/69), `audit-rotate` `0.21.1-sudo.18+`)
**Tracking issues:**
- [frdminc/sudo-secretspec#16](https://github.com/frdminc/sudo-secretspec/issues/16) — Ship the local JSONL audit log to an append-only host (upstream-facing; successor to `djbclark/secretspec-sqlite#2`)
- [frdminc/sudo-secretspec#14](https://github.com/frdminc/sudo-secretspec/issues/14) — Pin the broker `broker-audit.sqlite3` tip to the append-only sink (fork-specific)
- [frdminc/djbclark-ade#1013](https://github.com/frdminc/djbclark-ade/issues/1013) — Shared sink contract and `nixncus` storage layout (Slice 1 landed in [PR #1628](https://github.com/frdminc/djbclark-ade/pull/1628), `docs/audit-sink.md`)
- [frdminc/tendcf#119](https://github.com/frdminc/tendcf/issues/119) — Sibling client witness (always fail-open; closed after Slice 1)

---

## 1. Scope and separation of concerns

Two distinct audit logs exist in this repository, with different durability models and different upstream targets. This specification defines **both** cleanly without collapsing them or re-implementing the upstream shipper inside the fork:

| Track | Source log | Target repo | Core guarantee | Local failure mode |
|---|---|---|---|---|
| **#16 — JSONL shipping** | `~/.local/state/secretspec/audit.log` (or `[audit] path`) | Upstream `cachix/secretspec` | Ship every local JSONL event through a durable spool to an append-only sink **before** the 1 MiB in-place truncate discards it; keep `reason` by default (`reason_mode = "keep" \| "hash" \| "drop"`). | Fail-open (matches `secretspec/src/audit.rs`) |
| **#14 — Broker tip pinning** | `<vault>/broker-audit.sqlite3` (hash-chained SQLite ledger) | Fork `frdminc/sudo-secretspec` | Reuse the broker's native `sequence` / `previous_hash` / `event_hash` chain; pin the sink-acknowledged tip so tail truncation, full deletion, or rollback fails `audit-verify --expected-tip` — while explicitly distinguishing **intentional `sudo-secretspec audit-rotate`** genesis transitions. | Fail-closed (matches `sudo-secretspec-cli/src/audit.rs`) |

Both tracks share the **`ade-audit-event-v1` sink contract** and the **`nixncus`** append-only target established in [djbclark-ade#1013](https://github.com/frdminc/djbclark-ade/issues/1013) (decided `2026-11-28`, client Slice 1 in `djbclark-ade` PR #1628), plus the **B18 JSONL delivery contract** defined normatively in §4 below.

**Out of scope:**
- Re-implementing the `#16` shipper inside `sudo-secretspec` (fork `#14` consumes/composes with `#16` and the shared sink contract).
- Provisioning the `nixncus` VM itself (tracked in `djbclark-ade#1013`).
- Defending against an attacker who simultaneously compromises both the audited host and the sink host (narrowed in Tier 3 by signed checkpoint anchoring to a second pull-only host).
- Secret confidentiality on the sink (values **never** enter either log or cross the wire).

---

## 2. Verified current state (`sudo-main` at `a13d2efe`)

### 2.1 Upstream JSONL log (`secretspec`)

| Path / symbol | Verified behavior |
|---|---|
| `secretspec/src/config.rs` (`AuditConfig`, lines 1346–1421) | User-global `[audit]` table only: `enabled: bool` (default `true`), `path: Option<PathBuf>` (must be absolute after `~` expansion; default `~/.local/state/secretspec/audit.log` on Linux and macOS), `max_size_bytes: u64` (default `1_048_576`). |
| `secretspec/src/audit.rs` (`SCHEMA_VERSION = 1`, `AuditEvent`, `AuditAction`, `AuditOutcome`, `Actor`, `AuditContext`, `AuditPurpose`, `AuditSink`, `JsonlSink`, `AuditLogger`) | Fields: `v`, `id` (UUID v4), `ts` (RFC 3339), `session_id`, `seq` (per-session counter starting at 0), `action` (`get`, `set`, `delete`, `check`, `run`, `import`, `export`, `cache_clear`, `cache_refresh`), `project`, `profile`, `scope`, `key`, `keys`, `command` (`argv[0]` only), `provider` (via `redact_uri`), `ref`, `outcome` (`found`, `missing`, `default`, `written`, `deleted`, `started`, `error`), `error_kind`, `interaction`, `reason`, `caller`, `purpose`, `actor` (`user`, `agent`, `is_agent`), `version`. File created `0600` inside `0700` dir. |
| `secretspec/src/audit.rs` (`JsonlSink::write_line`, lines 317–343) | **In-place truncation at cap:** when `size > 0 && size + projected > max_size_bytes`, calls `file.set_len(0)` on Unix (separate write+truncate handle on Windows) on the **same path and inode**, then writes the new line. Assumes a single writer at a time (lines 21–25). Fails open with stderr `warning:`. |
| `secretspec/src/cli/mod.rs` (`filter_audit_entries`, lines 2078–2100) | Reads `~/.local/state/secretspec/audit.log`, silently drops lines that fail `serde_json::from_str` (e.g., torn writes). |
| `docs/src/content/docs/concepts/audit.md` | Documents the log as a size-bounded recent record, recommends forwarding for long-term retention, and states *"Auditing never blocks secret access"*. |

### 2.2 Broker SQLite ledger (`sudo-secretspec-cli`)

| Path / symbol | Verified behavior |
|---|---|
| `sudo-secretspec-cli/src/audit.rs` (`DB_NAME = "broker-audit.sqlite3"`, `ZERO_HASH`, `ensure_schema`) | `STRICT` rollback-journal (`DELETE`) SQLite DB (`0600` inside `0700` vault, `O_NOFOLLOW`/dev+ino check, `synchronous=FULL`, `foreign_keys=ON`, `secure_delete=ON`, `trusted_schema=OFF`). `WRITE_BUSY_TIMEOUT = 30s`, `READ_BUSY_TIMEOUT = 5s`. |
| `events` table columns (lines 670–684) | Exactly **13 columns**: `sequence` (`INTEGER PRIMARY KEY AUTOINCREMENT`), `timestamp_ns`, `transaction_id`, `phase` (`attempt` \| `success` \| `failure` \| `unknown`), `operation`, `actor`, `client` (`hermes` \| `claude` \| `codex` \| `opencode` \| `cursor` \| `agy` \| `fixed-consumer` \| `unknown`), `reason_sha256` (lowercase 64-hex SHA-256 — **never plaintext `--reason`**), `command_basename`, `names_json`, `result_code`, `previous_hash`, `event_hash` (`UNIQUE`). |
| `head` table columns (lines 685–689) | Exactly **3 columns**: `singleton` (`CHECK (singleton = 1)`), `sequence`, `event_hash`. Updated in the same `BEGIN IMMEDIATE` transaction as `events`. |
| Hash definition (`canonical_event_json`, `compute_event_hash`, lines 705–769) | `event_hash = SHA-256(previous_hash + "\n" + canonical_json)` using `BTreeMap` serialized by `serde_json::to_string` (compact, sorted keys, **binds both `sequence` and `timestamp_ns`**; UTF-8 raw rather than ASCII `\uXXXX` escaping — see §5.1). |
| `sudo-secretspec-cli/src/broker.rs` (`run_audit_verify`, line 976; `check_argv_shape`, line 195) | Prints `audit-verify: <count> events, tip <hash>`. `check_argv_shape` rejects **any** argument to `audit-verify` other than optional `--pool <name>`. Calls `set_state_home(&cfg.vault)` (line 1145), so the engine also writes `<vault>/.state/secretspec/audit.log` inside the vault! |
| `sudo-secretspec-cli/src/install.rs` (`grant_lines`, lines 1285–1300) | `audit-verify` has **wildcard-free** exact NOPASSWD sudoers rules (`__broker audit-verify[ --pool P][ --client-version V]`). |
| `sudo-secretspec-cli/src/inflight.rs` | `.inflight/<tx-uuid>` flock markers settle dead-broker attempts as `unknown` (result code `125`); `SIGTERM`/`SIGHUP`/`SIGINT` settle as `128 + sig`. |
| `sudo-secretspec-cli/src/drift.rs` (`ADVISORY_CODES`, lines 123–137; line 1444) | Runs `audit::verify_read_only`; emits non-advisory `AUDIT_VERIFY_FAILED` and `LEDGER_LOCK_HELD`, advisory `INFLIGHT_STALE`, and backup advisories (`BACKUP_NOT_CONFIGURED`, `BACKUP_UNHEALTHY`, `BACKUP_STALE`, `BACKUP_REPLICATION_STALE`, `BACKUP_HISTORICAL_UNRESOLVED`). |
| `sudo-secretspec-cli/src/audit_rotate.rs` (PR [#69](https://github.com/frdminc/sudo-secretspec/pull/69), `0.21.1-sudo.18+`) | Root-only authenticated `sudo` command (excluded from `__broker` and all NOPASSWD sudoers). Refuses if backup config sets `audit_anchor` (`backup::check_no_audit_anchor_at`), pending declaration-amendment journal, held vault `flock`, held SQLite lock, or held `.inflight` marker. Stages and verifies a fresh empty ledger (`count = 0`, `new_tip = ZERO_HASH`), archives old ledger/sidecars/unlocked `.inflight` markers into root-only `0700` dir (or `--discard`), atomically `rename()`s + `fsync()`s vault dir, reports `RotateReport { vault, archive_dir, rotated_files, rotated_inflight_markers, new_tip, protected_files_verified }`, surfaces `RotateError::PostSwapFailure` if a post-swap step fails. **NixOS caveat:** broker skips `declarations::boundary_guard` on NixOS, so operators must run `audit-rotate` when no broker calls are launching. |
| `sudo-secretspec/BACKUPS.md` | Encrypted `age` vault snapshots (original or compact archive, optional `audit_batch_seconds` 0–300 s, `audit_anchor` for pre-`.13` unfinished attempts, `audit-verified.json` cache). Explicitly **not** a per-event tamper-evident feed. |

> **Schema discrepancy caught vs. [#14](https://github.com/frdminc/sudo-secretspec/issues/14):** Issue #14's prose lists *"secret name and profile, client-family label, uid, pid and parent pid"* as existing ledger fields. On `sudo-main`, `broker-audit.sqlite3`'s `events` table stores `actor` (username/string), `client`, `names_json`, `reason_sha256`, `command_basename`, and `result_code` — it does **not** currently have `profile`, `uid`, `pid`, or `ppid` columns. Adding those requires an explicit schema migration (see Phase 4 of §10); #14's initial shipper MUST NOT assume columns that do not exist today.

> **Residual risk documented in `sudo-secretspec/AI-GUIDANCE.md:100`:** Because `head` lives in the same SQLite database as `events`, anyone who can write the vault (root or service user) can truncate the last N events and update `head`, or delete `broker-audit.sqlite3` entirely, and `audit-verify` will still pass.

---

## 3. Architecture overview

```text
  Track A: #16 (upstream secretspec)             Track B: #14 (sudo-secretspec broker)
  ──────────────────────────────────             ─────────────────────────────────────
  secretspec get/set/run/...                     sudo-secretspec __broker <verb>
    │  (fail-open local JSONL;                     │  (fail-closed SQLite tx;
    │   pre-truncate spool hook)                   │   native sequence/prev/event_hash)
    ▼                                              ▼
  ~/.local/state/secretspec/audit.log            <vault>/broker-audit.sqlite3
    │                                              │  (read-only tailer or post-commit
    ▼                                              │   spool append + audit-rotate hook)
  Per-(host, source) spool (0700/0600)             ▼
    spool.jsonl + state.json +                   <spool-root>/streams/<host>/sudo-secretspec/
    spool.lock + ship.lock                         spool.jsonl + state.json + locks
    │                                              │
    └──────────────────┬───────────────────────────┘
                       │  SSH BatchMode=yes, write-only Ed25519 key
                       │  restrict,command="audit-append <host> <src>"
                       ▼
              nixncus (NixOS Incus VM, Chrony + NTS)
              ext4 + chattr +a: /srv/audit/<host>/<src>/[epochs/<E>/]YYYY-MM-DD.jsonl
              host ZFS read-only snapshots (+ optional zfs send offsite)
                       │
                       ▼ (single-line JSON ack: {acked_seq, acked_hash, epoch, sink_ts})
              state.json (atomic os.replace) ◄─── audit-verify --expected-tip <hash>
```

Note on `<vault>/.state/secretspec/audit.log`: the broker invokes `secretspec` with `set_state_home(&cfg.vault)` (`broker.rs:1145`), which writes the engine's JSONL log inside the vault. Keep `sudo-secretspec` broker deployments shipping from **`broker-audit.sqlite3`** (source `sudo-secretspec`) as the authoritative boundary record; engine JSONL shipping (`source = "secretspec"`) should stay disabled under the broker service account (`HOME=/var/empty`) unless explicitly opted in for correlation.

---

## 4. B18 JSONL delivery contract (normative)

The B18 delivery contract specifies exact durability, restart, deduplication, rotation, and torn-write semantics for shipping append-only JSONL streams (`#16` local `audit.log` → spool → sink, and reusable by `#14`'s outbox spool). It aligns directly with `djbclark-ade` PR #1628 (`docs/audit-sink.md` + `bin/ade_audit.py`).

### 4.1 Local spool layout and locking

```text
<spool-dir>/streams/<host>/<source>/
  spool.jsonl   # active unshipped tail (0600); compacted to 0 bytes when drained
  state.json    # durable watermarks, source cursor, health counters (0600)
  spool.lock    # per-stream flock (0600): LOCK_EX on append/compact, LOCK_SH on status/verify
  ship.lock     # per-stream flock (0600): serializes shippers WITHOUT blocking writers
```

- Directory mode `0700`; file mode `0600`; all opens enforce `O_NOFOLLOW` symlink refusal.
- `host` and `source` match `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` (no `/`, `..`, or NUL).
- Producers sharing one `<spool-dir>` maintain independent chains starting at `seq = 1`, `prev_hash = "0" * 64` (never cross-link).
- **Concurrency rule:** `ship` holds `ship.lock` across the entire cycle, acquires `spool.lock` **only** to snapshot a batch and again after exit `0` to compact, and **releases `spool.lock` during network I/O** so `get`/`set`/`run` never block on SSH latency or outages.

### 4.2 `state.json` schema and checkpoint advancement

```json
{
  "schema": "b18-spool-state-v1",
  "host": "laptop",
  "source": "secretspec",
  "epoch": 0,
  "checkpoint_seq": 140,
  "checkpoint_hash": "<64-hex>",
  "shipped_seq": 140,
  "shipped_hash": "<64-hex>",
  "pending_checkpoint_seq": null,
  "pending_checkpoint_hash": null,
  "last_seq": 143,
  "last_hash": "<64-hex>",
  "source_cursor": {
    "path": "/home/alice/.local/state/secretspec/audit.log",
    "dev": 66306,
    "ino": 9182734,
    "offset_bytes": 48120,
    "last_event_id": "386987e6-291f-4e8f-a08b-73db9d80897b",
    "last_line_sha256": "<64-hex>"
  },
  "health": {
    "consecutive_failures": 0,
    "first_failure_ts": null,
    "last_ship_ok_ts": "2026-12-19T20:00:00Z",
    "last_heartbeat_ts": "2026-12-19T20:00:00Z",
    "oldest_unshipped_ts": "2026-12-19T20:01:12Z"
  }
}
```

**Crash-safe 3-step compaction (normative):**
1. Send contiguous batch `[shipped_seq + 1 .. batch_end_seq]` over the transport. **Do not** advance any watermark on partial write, timeout, or non-zero exit.
2. Only after the sink returns **exit `0`** and a verified ack matching `(epoch, batch_end_seq, batch_end_hash)`:
   - **Step 1 (persist ack):** atomically replace `state.json` (temp file + `fsync` + `rename` + dir `fsync`) setting `shipped_seq = batch_end_seq`, `shipped_hash = batch_end_hash`, and `pending_checkpoint_seq/hash = batch_end_seq/batch_end_hash`.
   - **Step 2 (compact spool):** while holding `spool.lock`, re-validate `spool.jsonl`, filter strictly to lines with `seq > shipped_seq` (preserving any events appended concurrently during SSH!), write temp file, `fsync`, atomic `rename` over `spool.jsonl`, `fsync` dir. (0 bytes when fully drained.)
   - **Step 3 (finalize checkpoint):** atomically replace `state.json` setting `checkpoint_seq = pending_checkpoint_seq`, `checkpoint_hash = pending_checkpoint_hash`, and clearing `pending_checkpoint_* = null`.
3. Next appended event anchors at `seq = last_seq + 1` and `prev_hash = last_hash` (which equals `checkpoint_hash` when the spool is empty).

### 4.3 Restart behavior

- On shipper startup: acquire `ship.lock`, then `spool.lock`; inspect `state.json`.
- If `pending_checkpoint_seq != null`: finish Step 2 (drop any lines `<= pending_checkpoint_seq` still sitting in `spool.jsonl`) and Step 3 (`checkpoint_* = pending_checkpoint_*`, clear pending). Idempotent across repeated crashes.
- For tailing `~/.local/state/secretspec/audit.log`, read from `source_cursor.offset_bytes` **only if** `(dev, ino)` matches and `file_len >= offset_bytes` and the bytes ending at `offset_bytes` still match `last_line_sha256` (or `last_event_id` is found at the previous line boundary). Otherwise execute the rotation/truncation logic in §4.5.
- Never silently reset `state.json` to `seq = 1` when `spool.jsonl` is missing while `last_seq > 0` or `checkpoint_seq > 0`: **fail closed** with `spool_deleted` / `local_truncated`.

### 4.4 Duplicate delivery and idempotency

- **Wire delivery is at-least-once.** Crashes between sink `fsync` and client Step 1 cause the client to re-send `[shipped_seq + 1 .. batch_end_seq]`.
- **Sink deduplication rule (normative):** for each incoming record `(host, source, epoch, seq, prev_hash, entry_hash)`:
  - `seq == sink_tip_seq + 1` and `prev_hash == sink_tip_hash`: validate schema & hash, append, `fsync`, advance tip.
  - `seq <= sink_tip_seq`: look up stored record hash for `(epoch, seq)` (via compact index or tail scan of active/recent window):
    - **Exact `entry_hash` match:** idempotent duplicate — **do not** append a second copy, **do not** quarantine, still return `ack` covering the matching tip.
    - **Different `entry_hash`:** equivocation / fork detected — write the conflicting record to the separate **quarantine** file, emit an alert marker, and exit **non-zero** (client keeps spool intact and alerts).
  - `seq > sink_tip_seq + 1`: sequence gap — write to **quarantine**, exit **non-zero**. Never silently accept or fill gaps.
- **Local `#16` ingestion deduplication:** before appending a tailed `audit.log` line to `spool.jsonl`, check `event.id` (UUID v4) against `source_cursor.last_event_id` (and bounded recent-ID set / active unshipped spool) so re-scanning across an overlap boundary after a crash never double-enqueues an event.

### 4.5 Log rotation and `JsonlSink`'s 1 MiB in-place truncate

`secretspec/src/audit.rs::JsonlSink::write_line` (lines 327–337) calls `file.set_len(0)` **in place** when `size + projected > max_size_bytes` (default `1_048_576`). **The inode does NOT change.**

Required handling (two layers):
1. **Primary — pre-truncate synchronous spool hook (`#16` req. 2):** inside `JsonlSink::write_line`, when shipping is enabled, **enqueue the pending/unspooled lines into `spool.jsonl` (local disk only, under `spool.lock`, no SSH!) *before* calling `truncate(&guard)`**. Because `spool.jsonl` has no 1 MiB cap reset (it compacts only on sink ack), no line can ever be discarded by the cap before reaching the durable spool.
2. **Secondary — external tailer rotation detection (for decoupled tailing / third-party `logrotate`):**
   - **In-place truncate:** `(dev, ino)` unchanged **and** `file_len < source_cursor.offset_bytes` → reset read offset to `0`, record `audit.source_truncated` (or `audit.source_rotated` with `reason = "in_place_truncate"`), ingest from byte 0 deduplicating by `event.id`.
   - **Rename + create rotation:** `(dev, ino)` changed → drain any unread tail from the previous file path **if** its `(dev, ino)` matches a known rotated sibling (`audit.log.1`, optional), emit `audit.source_rotated` (`reason = "inode_changed"`), then read the new file from byte 0.
   - **Wrapped-while-asleep overwrite:** `(dev, ino)` unchanged and `file_len >= offset_bytes` **but** `last_line_sha256` before `offset_bytes` no longer matches → the file wrapped past our old offset while offline; emit `audit.gap_possible` (honest uncertainty, never silently claim completeness!), scan from byte 0 deduplicating by `event.id`.
3. **Concurrent-writer caveat:** `secretspec/src/audit.rs:21–25` warns that multiple `secretspec` processes writing the same `audit.log` concurrently can interleave around `set_len(0)`. With the in-process spool hook, each writer locks `spool.lock` around its own `record()` append to `spool.jsonl`, eliminating loss at the spool even when `audit.log` truncates concurrently!

### 4.6 Incomplete final lines (torn writes and zero-filled tails)

Handle both the **input log (`audit.log`)** and the **durable spool (`spool.jsonl`)** explicitly:

- **Input `audit.log`:**
  - Read strictly up to the **last `\n` byte**. Bytes after the last `\n` (a concurrent write in progress or a crashed partial line) stay unconsumed — do **not** advance `source_cursor.offset_bytes` past the last `\n`.
  - If the incomplete tail persists across a bounded grace period (or after the file's `mtime` stops moving and no writer holds it / a subsequent newline never arrives because a later writer wrote past it — note: a subsequent line containing corrupt prefix + `\n` is handled as a malformed line: quarantine/record `audit.source_malformed_line` with `dropped_bytes` and SHA-256 of the raw bytes, never drop silently and never crash `secretspec`).
- **Durable `spool.jsonl` (strict B18 rule matching `djbclark-ade` PR #1628):**
  - Writers append via `O_APPEND | O_NOFOLLOW` + `fsync`, rolling back partial writes with `ftruncate(orig_len)` on `OSError`/`ENOSPC`.
  - On read/validate, if `spool.jsonl` ends with bytes **without a trailing `\n`** (including ext4 zero-filled `\x00` tail bytes after power loss) that fail to parse **AND** every complete line before the last `\n` verifies cleanly and ends exactly at `state.last_seq` / `state.last_hash` (proving the torn fragment is an unpinned `last_seq + 1` write): atomically truncate `spool.jsonl` back to the last `\n` and append a chained **`audit.torn_tail`** event recording `meta.dropped_bytes` (never the raw dropped bytes, in case a crash tore mid-escape).
  - **Fail closed** if: (a) a corrupt line ends with `\n`, (b) corruption occurs anywhere before `state.last_seq`, or (c) `spool.jsonl` ends shorter than `state.last_seq` or `state.shipped_seq`.

### 4.7 Synthetic conformance fixture table (B18)

Implement these exact deterministic fixtures in unit/integration tests before wiring any production daemon:

| ID | Initial state (`state.json` / `spool.jsonl` / `sink`) | Fault / event injected | Expected shipper / writer action | Expected `state.json` after | Expected sink state | Exit / health |
|---|---|---|---|---|---|---|
| **B18-01** | `checkpoint=0`, `shipped=0`, `last=0`, sink empty | Emit 3 events (`seq 1..3`), `ship` | Sends `[1,2,3]`; acks `(3, h3)`; runs 3-step compaction | `checkpoint=3, shipped=3, last=3, pending=null`; `spool.jsonl` = 0 B | Contains `[1,2,3]` | `0` / `ok` |
| **B18-02** | `checkpoint=3, shipped=3, last=3`, `spool=0 B` | `ship` (no new events) | No SSH spawn (or optional heartbeat only) | Unchanged | Unchanged `[1,2,3]` | `0` / `ok` |
| **B18-03** | `checkpoint=3, shipped=3, last=5`, spool=`[4,5]` | Sink appends `[4,5]` & `fsync`s, then TCP drops before client sees exit `0` | First `ship` fails; retry re-sends `[4,5]`; sink deduplicates matching hashes & acks `(5, h5)` | First: `consecutive_failures=1`, `shipped=3`. Retry: `checkpoint=5, shipped=5, failures=0` | Contains `[1..5]` (zero duplicates!) | Retry1: nonzero/`warn`; Retry2: `0`/`ok` |
| **B18-04** | `checkpoint=3, shipped=3, last=5`, spool=`[4,5]` | Crash after Step 1 (`shipped=5, pending=5` persisted; spool still `[4,5]`) | Restart finishes Step 2 (compacts spool to 0 B) & Step 3 (`checkpoint=5, pending=null`) | `checkpoint=5, shipped=5, last=5, pending=null` | Contains `[1..5]` | `0` / `ok` |
| **B18-05** | `checkpoint=3, shipped=5, pending=5`, spool=`0 B` (Step 2 finished) | Crash before Step 3 | Restart sees `pending=5`, spool already clean, completes Step 3 | `checkpoint=5, shipped=5, last=5, pending=null` | Contains `[1..5]` | `0` / `ok` |
| **B18-06** | `checkpoint=3, shipped=3, last=5`, spool=`[4,5]` | Concurrent `emit(seq=6)` appends while `ship([4,5])` is in SSH flight | On ack `(5, h5)`, Step 2 re-acquires `spool.lock`, keeps `[6]`, drops `[4,5]` | `checkpoint=5, shipped=5, last=6`; spool=`[6]` | Contains `[1..5]` | `0` / `ok` |
| **B18-07** | Sink already holds `(seq=4, h4)` | Re-sent `seq=4` with **different** `entry_hash = h4_evil` | Sink quarantines conflicting entry; exits non-zero; client preserves spool | `shipped` unchanged (`3`); `consecutive_failures += 1` | `[1..4(h4)]` + quarantine file | non-zero / `warn` (alert!) |
| **B18-08** | Sink holds `[1..3]` | Client sends `seq=5` (gap: missing `seq=4`) | Sink quarantines `seq=5`; exits non-zero | `shipped` unchanged (`3`) | `[1..3]` + quarantine file | non-zero / `warn` |
| **B18-09** | `audit.log` at 1,048,400 B (near 1 MiB cap); 2 unshipped lines at tail | Next `JsonlSink::write_line` triggers `set_len(0)` | Pre-truncate hook flushes tail to `spool.jsonl` **before** `set_len(0)`; new line appends at offset `0` | `last_seq` advances monotonically; no line lost | Next `ship` delivers all pre- and post-truncate events | `0` / `ok` |
| **B18-10** | External tailer cursor at `dev=D, ino=I, offset=48120` | `audit.log` truncated externally (`len=240`, same `dev/ino`) | Detects `len < offset`; resets offset to `0`, emits `audit.source_truncated`, dedups by `event.id` | Updated `offset=240`, `last_event_id` updated | Contains `audit.source_truncated` + new line | `0` / `ok` |
| **B18-11** | External tailer cursor at `dev=D, ino=I, offset=48120` | `audit.log` renamed to `audit.log.1`, new file created (`ino=J`) | Drains unread tail of `audit.log.1` (if same `ino=I`), emits `audit.source_rotated`, reads new inode from `0` | `ino=J`, updated `offset` | Contains drained tail + rotation marker + new lines | `0` / `ok` |
| **B18-12** | `audit.log` has `"valid1\n{\"v\":1,\"id\":\"par"` (no trailing `\n`) | Poll #1, then writer completes line + `\n` before Poll #2 | Poll #1 consumes `"valid1\n"` only (stops at last `\n`). Poll #2 consumes completed line cleanly. | Poll #1 cursor stops at `len("valid1\n")`; Poll #2 advances | Both lines delivered intact | `0` / `ok` |
| **B18-13** | `spool.jsonl` valid up to `last_seq=5`, followed by 19 bytes `{"schema":"ade-aud` (no `\n`) | `emit` or `ship` runs | Provable unpinned torn tail (`seq=6` never pinned): truncates to last `\n`, appends chained `audit.torn_tail` (`dropped_bytes=19`) as `seq=6` | `last_seq=6` pointing to `audit.torn_tail` | Receives `audit.torn_tail` on next `ship` | `0` / `ok` |
| **B18-14** | `spool.jsonl` valid up to `last_seq=5`, followed by 64 NUL bytes (`\x00 * 64`, ext4 crash tail) | `emit` or `ship` runs | Same as B18-13: truncates NUL bytes, appends `audit.torn_tail` (`dropped_bytes=64`) | `last_seq=6` | Receives `audit.torn_tail` | `0` / `ok` |
| **B18-15** | `spool.jsonl` has corrupt line **ending in `\n`**, OR torn tail at `seq=4` while `state.last_seq=5` | `emit` or `ship` runs | **Must NOT auto-truncate.** Fails closed with tamper/corrupt error | Unchanged | Unchanged | `1` / `error` |
| **B18-16** | `state.json` says `checkpoint=10, shipped=10, last=12`; `spool.jsonl` deleted or truncated to 1 line | `emit`, `ship`, `status`, or `verify` | **Must NOT reset to `seq=1`.** Fails closed (`spool_deleted` / `local_truncated`) | Unchanged | Unchanged | `1` / `error` |
| **B18-17** | `spool.jsonl` has 120 unshipped lines; sink unreachable (SSH exit 255 / timeout) | `secretspec get` runs (default config vs opt-in refusal) | Default: `get` succeeds, stderr warns, `status` reports `warn` (`backlog >= 100`). Opt-in `--refuse-backlog 100`: `status` exits `3` (`refuse`). | `consecutive_failures` incremented; `spool.jsonl` intact | Unchanged | Default: `0`/`warn`; Opt-in: `3`/`refuse` |

---

## 5. Value-free wire format and envelope mapping

### 5.1 Canonical `ade-audit-event-v1` envelope

From `djbclark-ade` PR #1628 (`docs/audit-sink.md`), every record on the wire is one UTF-8 JSON line:

- Fields: `schema` (`"ade-audit-event-v1"`), `seq` (positive int), `ts` (UTC RFC 3339 `Z`), `host`, `source`, `event`, `boot_id`, `mono_ns` (int), `epoch` (**proposed additive integer, default `0`**, for `#14` `audit-rotate` transitions — see §7.2!), `prev_hash` (64-hex, `"0"*64` at `seq=1`), `meta` (object), `entry_hash`.
- Hash: `entry_hash = SHA-256(prev_hash + "\n" + canonical_json(entry_without_entry_hash))`, where `canonical_json` uses **integer-only numbers** (reject floats/`NaN`/`Infinity`), sorted keys, compact separators `(",", ":")`, and **ASCII escaping (`ensure_ascii=True`)**.

> **Canonicalization warning (Rust vs Python):** `sudo-secretspec-cli/src/audit.rs::canonical_event_json` calls `serde_json::to_string(&BTreeMap)`, which emits **raw UTF-8** rather than `\uXXXX` ASCII escapes. Because `#14` **reuses** the broker's native `event_hash` verbatim instead of recomputing it with Python's `ensure_ascii=True`, the sink MUST verify `#14` payloads using **UTF-8 JSON serialization matching `serde_json`** (or wrap the native broker record verbatim inside the outer `ade-audit-event-v1` envelope so the sink checks the outer `entry_hash` in ASCII-escaped JSON while storing/pinning `meta.broker_event_hash` verbatim). Wrapping or declaring a dedicated `hash_profile: "serde-utf8-v1"` prevents subtle verification failures if `actor` ever contains non-ASCII UTF-8!

### 5.2 Upstream `#16` mapping (`source = "secretspec"`)

- Maps `secretspec/src/audit.rs::AuditEvent` fields into `meta`: `action`, `project`, `profile`, `scope`, `key`/`keys`, `command` (`argv[0]` only), `provider` (already `redact_uri`'d), `ref`, `outcome`, `error_kind`, `interaction`, `caller`, `purpose`, `actor`, `session_id`, `source_seq`, `source_event_id`, `version`, and **`reason`**.
- **`reason` handling (decided `2026-11-28` in `#16`):** shipped copies **keep `reason` by default** (`reason_mode = "keep"`). Operators configure `[audit.shipping] reason_mode = "keep" | "hash" | "drop"` in user-global `~/.config/secretspec/config.toml` only (`"hash"` emits `reason_sha256` only; `"drop"` omits both).
- **Project config isolation:** shipping settings live strictly in user-global `[audit]` (`AuditConfig` in `secretspec/src/config.rs`). A repository's `secretspec.toml` **MUST NOT** disable, weaken, or redirect shipping.
- **Never logged:** secret values, provider credentials, `run` child environment, full `argv`, materialized file contents.

### 5.3 Broker `#14` mapping (`source = "sudo-secretspec"`)

- Carries the broker's exact 13 `events` columns (`sequence`, `timestamp_ns`, `transaction_id`, `phase`, `operation`, `actor`, `client`, `reason_sha256`, `command_basename`, `names_json`, `result_code`, `previous_hash`, `event_hash`) — **zero re-hashing**, **no plaintext `--reason`** (ledger stores `reason_sha256` only).
- **Epoch field:** includes `epoch` (monotonic integer starting at `0`, bumped only by root-only `audit-rotate`).
- **Additional `#14` fork events / tripwires:**
  - Lifecycle events: `broker.install`, `broker.rollback`, `broker.uninstall`, `audit.ledger_rotated`, `doctor.finding` (finding codes only), `backup.status` (success/failure summary, never recovery keys).
  - Tripwire hashes: periodic SHA-256 + `(mode, uid, gid, dev, ino)` of sudoers drop-in, broker binary, install manifest, and vault files (`secrets.db`, `secretspec.toml`, `broker-audit.sqlite3`, `broker-history.sqlite3`).
  - **Decoy secret names:** optional configured allowlist of canary names (e.g., `CANARY_AUDIT_TRIPWIRE`) in protected config; any `attempt` naming a decoy emits a high-priority alert event (`tripwire.decoy_requested`) and triggers sink-side alerting without exposing any real secret.

---

## 6. Fail-open vs. fail-closed, outbox buffering, and latency

| Dimension | `#16` (`secretspec` JSONL) | `#14` (`sudo-secretspec` broker) | `tendcf#119` (sibling ref) |
|---|---|---|---|
| **Local audit write** | Fail-open (stderr warning) | **Fail-closed** (retries on `Busy` once per `AI-GUIDANCE.md:11`) | Fail-open |
| **Remote shipping default** | **Warn by default** (`ok` / `warn`, exit `0`) | **Warn by default** (`doctor` advisories) | Always fail-open |
| **Remote shipping refusal** | **Opt-in** (`[audit.shipping] refuse_*`) | **Opt-in** (protected broker config `refuse_*`) | Never |
| **Critical-path I/O** | Local `spool.jsonl` append only (no SSH) | Local SQLite commit + local spool append only (no SSH) | Local spool only |
| **Shipper execution** | Background worker / user launchd / systemd timer | Root/service-user launchd / systemd timer (`nix/module.nix`), separate from broker | Root systemd timer / launchd |

**Default warning thresholds** (matching `djbclark-ade` PR #1628 `docs/audit-sink.md`):
- `consecutive_failures >= 1` (`SINK_BEHIND` / unreachable)
- `backlog >= 100` unshipped events (`SINK_BEHIND`)
- `oldest_unshipped_age_s >= 300` (`SINK_BEHIND` / spool stuck)
- `outage_s >= 300` (`SINK_SILENT`)
- Spool unwritable / permission drift (`SINK_SPOOL_UNWRITABLE`)
- Missed heartbeats beyond configured interval (`SINK_SILENT`)

**Opt-in refusal thresholds** (off by default so offline laptops keep working; configured only in user-global `[audit.shipping]` for `#16` or root-owned broker config for `#14`):
- `refuse_backlog = N`
- `refuse_oldest_age_s = S`
- `refuse_outage_s = S`
- `refuse_missed_heartbeats = K`
When breached, `#16` refuses `get`/`set`/`run` (exit `3`) and `#14` refuses mediated reads/writes before touching secrets (leaving `audit-verify` and `doctor` runnable!).

**Outbox buffering and latency budget:**
- Local spool writes take sub-millisecond (`O(1)` append + `fsync`, bounded by `spool_max_bytes` configurable — on disk full, `#16` warns and stays fail-open unless `refuse_*` is set; `#14` fails closed locally on broker ledger error and warns on spool-full unless opt-in refusal is set).
- `ship` batches up to `max_batch` lines (e.g., `256`) per SSH session with a bounded timeout (e.g., `30s`), exponential backoff on outage (`5s` → `60s` → `5m`, matching `BACKUPS.md` mirror backoff philosophy).

---

## 7. `audit-verify --expected-tip` and intentional `audit-rotate` genesis transitions

### 7.1 `sudo-secretspec audit-verify --expected-tip`

Currently:
- `sudo-secretspec-cli/src/broker.rs:205` (`check_argv_shape`) enforces `audit-verify` accepts **only** optional `--pool <name>`.
- `sudo-secretspec-cli/src/install.rs:1292–1298` keeps `audit-verify` **wildcard-free** in sudoers.
- `broker.rs:987` prints `audit-verify: <count> events, tip <hash>`.

**Design recommendation: implement `--expected-tip` (and `--expected-epoch` / `--tip-pin-file`) client-side in `sudo-secretspec-cli/src/main.rs::audit_verify`:**
- Zero sudoers widening (NOPASSWD policy stays wildcard-free and identical!).
- Compatible with older brokers that print `audit-verify: <count> events, tip <hash>`.
- CLI flags:
  - `sudo-secretspec [--pool NAME] audit-verify [--expected-tip <64-hex>] [--expected-seq <N>] [--expected-epoch <E>] [--pin-file <PATH>] [--json]`
- When `--expected-tip` is supplied without `--expected-seq` (backwards-simple form), require `actual_tip == expected_tip` (exact match).
- When comparing against the **sink-acknowledged tip** (from the local pin file or `--pin-file`, storing `{epoch, acked_seq, acked_hash}`):
  - Same `epoch`:
    - `actual_seq < acked_seq` → **FAIL** (`AUDIT_TIP_TRUNCATED` — tail truncation!)
    - `actual_seq == acked_seq && actual_tip != acked_hash` → **FAIL** (`AUDIT_TIP_MISMATCH` — rewrite!)
    - `actual_seq == acked_seq && actual_tip == acked_hash` → **PASS** (`ok`)
    - `actual_seq > acked_seq` → **PASS** *only if* event at `acked_seq` in the local ledger equals `acked_hash` (otherwise **FAIL**: `AUDIT_TIP_DIVERGED` — rewrite + re-append!). This requires either a broker helper or verifying the prefix locally/via sink sync (note: unprivileged client cannot open `0600` `broker-audit.sqlite3`, so Phase 2 adds a fixed read-only `__broker audit-verify --pool P` optional output extension or lets the root shipper confirm prefix continuity against the sink and write a root-owned signed/0644 verification summary!).
- Exit code `1` on any mismatch or truncation; never silently downgrade to advisory in `audit-verify`.

### 7.2 Handling intentional `sudo-secretspec audit-rotate` (PR #69) genesis transitions

**The core problem:** Today `sudo-secretspec-cli/src/audit_rotate.rs` swaps in an empty ledger (`count = 0`, `new_tip = ZERO_HASH`), resetting `sequence` back to `1` on the next broker write. Without an explicit epoch record, an intentional `audit-rotate` looks **identical** to an attacker deleting `broker-audit.sqlite3` and recreating it!

**Required protocol (monotone epoch + chained rotation attestation):**

1. **Monotone `epoch` metadata:**
   - Add a single-row table `meta(singleton INTEGER PRIMARY KEY CHECK (singleton = 1), epoch INTEGER NOT NULL, prev_epoch_final_seq INTEGER, prev_epoch_final_hash TEXT)` inside `broker-audit.sqlite3` (absent legacy DBs implicitly have `epoch = 0`).
   - Do **not** alter `events` row hashes for existing `epoch = 0` ledgers.
2. **Pre-swap attestation inside `audit_rotate::rotate_checked` (under the exclusive vault lock & `BEGIN EXCLUSIVE`):**
   - Read old ledger's `(old_epoch, old_final_seq, old_final_hash)` before swapping.
   - Stage fresh ledger with `epoch = old_epoch + 1`, `prev_epoch_final_seq = old_final_seq`, `prev_epoch_final_hash = old_final_hash`, verified empty (`count = 0`, `hash = ZERO_HASH`).
   - **Before releasing locks**, append an `audit.ledger_rotated` control record to the `#14` outbox spool (under `spool.lock`) carrying:
     `old_epoch`, `old_final_seq`, `old_final_hash`, `new_epoch = old_epoch + 1`, `new_genesis_hash = ZERO_HASH`, `archive_mode` (`"archive"` | `"discard"`), `archive_sha256` (SHA-256 of archived `broker-audit.sqlite3` when not discarded), `operator_uid`, `ts`, `boot_id`, `mono_ns`.
   - Record the transition in a **root-only** local rotation journal so `RotateError::PostSwapFailure` stays recoverable and the next shipper run delivers the **remaining tail of `old_epoch` first**, then `audit.ledger_rotated`, then begins shipping `new_epoch` at `seq = 1`!
3. **Sink layout with epochs:**
   - Epoch `0` writes `/srv/audit/<host>/sudo-secretspec/YYYY-MM-DD.jsonl` (unchanged).
   - Epoch `E >= 1` writes `/srv/audit/<host>/sudo-secretspec/epochs/<E>/YYYY-MM-DD.jsonl` (and sink validates `audit.ledger_rotated` linking `(E - 1, old_final_seq, old_final_hash)` → `(E, 0, ZERO_HASH)` before accepting `E`).
4. **Truth table for `audit-verify` against pinned sink tip `(pinned_epoch, pinned_seq, pinned_hash)`:**

| Scenario | Observed local `(epoch, seq, tip)` | Sink state | Verdict |
|---|---|---|---|
| Normal linear growth | `(E, N + k, h)` with prefix `(E, N) == pinned_hash` | `(E, N, pinned_hash)` | **PASS** |
| Tail truncation attack | `(E, N - k, h)` | `(E, N, pinned_hash)` | **FAIL** (`AUDIT_TIP_TRUNCATED`) |
| Mid-chain rewrite + re-append | `(E, N + k, h')` where `(E, N) != pinned_hash` | `(E, N, pinned_hash)` | **FAIL** (`AUDIT_TIP_DIVERGED`) |
| Delete-and-recreate attack (no `audit-rotate`) | `(0, 0, ZERO_HASH)` or `(0, 2, h)` | `(E, N, pinned_hash)` | **FAIL** (`AUDIT_EPOCH_OR_GENESIS_MISMATCH`) |
| Intentional `audit-rotate` (shipped) | `(E + 1, M, h)` with `meta.prev_epoch_final == (E, N, pinned_hash)` | Has `audit.ledger_rotated(E → E+1)` matching `(E, N, pinned_hash)` | **PASS** (prints `epoch transition E → E+1 attested`; advances pin to `E+1`) |
| Intentional `audit-rotate` (offline, not yet shipped) | `(E + 1, M, h)` with `meta.prev_epoch_final == (E, N, pinned_hash)` | Still at `(E, N, pinned_hash)` | **WARN / FAIL-STRICT**: requires explicit `--allow-unshipped-rotation` or running the shipper; never auto-bypasses silently! |
| Archive rollback attack | `(E - 1, ...)` (old archive copied back) | At epoch `E` | **FAIL** (`AUDIT_EPOCH_REGRESSION`) |

5. **Interaction with `audit_anchor` and NixOS:**
   - Keep `backup::check_no_audit_anchor_at` unchanged: `audit-rotate` still refuses while `audit_anchor` is set in backup config.
   - Note `audit_rotate.rs:20–25` NixOS caveat: because the broker skips `declarations::boundary_guard` on NixOS, operators run `audit-rotate` during a quiet window; `BEGIN EXCLUSIVE` + spool flush still prevents split-sequence writes if idle.

---

## 8. Minimal sink options (ranked comparison)

| Option | Transport & auth | Append-only enforcement | Ack / tip-pin support | macOS / Linux / Android | Ops complexity | Threat coverage | Recommendation |
|---|---|---|---|---|---|---|---|
| **1. SSH append-only forced command** (Tier 1) | `ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -T -i <key> -- audit-append@nixncus` | `restrict,command="audit-append <host> <src>"`; system user with no shell; guest ext4 + `chattr +a`; **host ZFS read-only snapshots** (`djbclark-ade#1013`, 2026-11-28) | Forced command prints one JSON line `{"epoch":E,"acked_seq":N,"acked_hash":"...","sink_ts":"..."}` on stdout and exits `0` (still zero read/list/delete of arbitrary history) | **Yes** (Linux, macOS, Termux; reuses `BACKUPS.md` SSH pattern) | **Low** — no new server daemon, declarative NixOS module | Protects against compromised audited host + casual guest tampering (`chattr +a`) + guest `root` rewrite (host ZFS snapshots) | **Default / ship first** |
| **2. Minimal HTTPS collector** (Tier 2) | TLS (mTLS client cert or scoped bearer write-only token per `(host, source)`) `POST /v1/audit/<host>/<src>/append` | Collector exposes **append endpoint only** (no GET/LIST/DELETE for writer creds); backed by same ext4+`chattr +a` + ZFS snapshots | HTTP `200` JSON body `{epoch, acked_seq, acked_hash, sink_ts}` | Yes (behind TLS/firewall) | **Medium** — requires running + patching an HTTP daemon and TLS certs | Comparable to Option 1; slightly wider parser/attack surface. Also note Nixpkgs builds `systemd-journal-remote` without GnuTLS, so it needs a TLS terminator in front. Compare rsyslog RELP / RFC 5425 TLS. | **Optional later** (for hosts unable to use outbound SSH) |
| **3. Sigstore / transparency log checkpoint anchoring** (Tier 3/5) | Periodically publish **signed root/tip digest only** (never event metadata!) to Rekor ([docs](https://docs.sigstore.dev/logging/overview/)), Sigsum, or Tessera / `tlog-tiles` | Public Merkle transparency log (split-view resistant) | Returns inclusion proof / signed tree head | Any HTTPS client | **Medium–High** (Rekor public log is permanent; self-hosted log is heavy) | Narrowed against a **compromised sink admin** deleting/rewriting the sink itself | **Checkpoint-only follow-on** (after Tier 1 + hourly pull-only witness host; never send raw `meta` or secret names to a public log!) |

**Explicitly rejected:** plain UDP syslog (no ack, no integrity, silent drops), local-only logs (defeated by host compromise), and S3-compatible stores lacking Object Lock compliance mode (e.g., Garage).

---

## 9. Threat model and residual risks

| Actor / threat | Mitigation | Residual risk |
|---|---|---|
| Local user / agent without root/service UID (or root-capable agent deleting local logs) | Pre-truncate spooling (`#16`), broker hash chain (`#14`), off-host append-only SSH sink (`nixncus`). | Events generated **after** takeover before compromise is noticed are untrusted ([Schneier & Kelsey](https://dl.acm.org/doi/10.1145/317087.317089)). |
| Stolen write-only SSH client key | Forced command grants **zero** read, list, rename, truncate, or delete. | Attacker can still append forged valid-format lines or provoke quarantines until key is removed from `authorized_keys`. Rotate per `djbclark-ade` `docs/audit-sink.md` runbook. |
| Compromised guest `root` on `nixncus` | Guest `chattr +a` stops casual/non-root edits; **host ZFS read-only snapshots** sit outside the guest VM and cannot be altered by guest `root`. | Window between last ZFS snapshot and takeover; mitigate with frequent snapshots + optional `zfs send` offsite + hourly pull-only signed checkpoint witness. |
| Clock manipulation / skew on client | Chrony with NTS (RFC 8915) on sink and clients; `boot_id` + `mono_ns` detect intra-boot jumps; sink stamps authoritative receipt `sink_ts`. | Client `ts` is untrusted past last sink receipt. |
| Sensitive data accidentally passed to `--reason` or `argv` | `#14` stores `reason_sha256` and `command_basename` only. `#16` stores `argv[0]` only and offers `reason_mode = "hash" \| "drop"` (default `"keep"` per 2026-11-28 decision). | In `#16` with `reason_mode = "keep"`, a user who manually pastes a secret into `--reason` ships that secret; document prominently and recommend `"hash"` for shared/less-trusted sinks. |
| Attacker substitutes `audit-rotate` to hide tampering | `audit-rotate` requires authenticated `sudo` (never NOPASSWD), writes `audit.ledger_rotated` linking old final tip, and bumps monotone `epoch`. Without that attested link, `audit-verify --expected-tip` **fails**. | An attacker with **full root** *and* ability to invoke `audit-rotate` can start a new epoch — **but cannot erase** the prior epoch already shipped to `nixncus`! |

---

## 10. Phased PR breakdown

Keep upstream (`cachix/secretspec`) and fork (`frdminc/sudo-secretspec`) slices cleanly separated:

| Phase / PR | Repo | Scope | Exit gate |
|---|---|---|---|
| **PR 0 (now)** | `frdminc/sudo-secretspec` | This design spec (`docs/design/audit-sink-and-tip-pinning.md`). | Maintainer review & sign-off. |
| **PR 1 — B18 fixtures & spool core** | Upstream `cachix/secretspec` (`#16`) | Pure library module (`audit_spool.rs`): `state.json`, `spool.lock` / `ship.lock`, 3-step compaction, torn-tail recovery, deduplication, and all **17 fixtures (B18-01..B18-17)** using a fake in-memory/temp sink. | All B18 fixtures green on Linux and macOS (zero network deps). |
| **PR 2 — Pre-truncate hook + user-global `[audit.shipping]`** | Upstream `cachix/secretspec` (`#16`) | Wire `JsonlSink::write_line` pre-truncate enqueue, `reason_mode = "keep" \| "hash" \| "drop"`, warn-by-default / opt-in `refuse_*`, SSH `BatchMode=yes` shipper command + `secretspec audit ship/status/verify`. Update `concepts/audit.md`, `configuration.mdx`, `SECURITY.md`. | Repo-local `secretspec.toml` cannot disable/redirect; redaction & truncate tests green; fail-open default verified. |
| **PR 3 — `audit-verify --expected-tip` & `audit-rotate` epoch** | Fork `frdminc/sudo-secretspec` (`#14`) | Add `meta(epoch, prev_epoch_final_seq, prev_epoch_final_hash)` to `broker-audit.sqlite3`; emit `audit.ledger_rotated` in `audit_rotate.rs`; client-side `--expected-tip` / `--expected-epoch` / `--pin-file` in `main.rs::audit_verify` (sudoers untouched!). | Truncation, delete, rollback, and intentional rotation tests all match §7.2 truth table; `install.rs` sudoers tests unchanged. |
| **PR 4 — Broker shipper, `doctor`, `install`/`uninstall`, tripwires** | Fork `frdminc/sudo-secretspec` (`#14`) | Reuse PR 1/2 shipper contract for `source = "sudo-secretspec"` (no re-implementation of B18!). Service-user/root systemd+launchd+`nix/module.nix` unit with dedicated write-only SSH key (reusing `BACKUPS.md` pattern); `doctor` advisories (`SINK_BEHIND`, `SINK_SILENT`, `SINK_SPOOL_UNWRITABLE`); tripwire hashes & decoy secret names; update `AI-GUIDANCE.md` and `BACKUPS.md`. Optionally migrate `profile`/`uid`/`pid`/`ppid` columns into `events` if desired (separate schema PR). | End-to-end test against forced-command stub proving append-only (no read/list/rename/delete), offline catch-up, decoy alert, zero secret/reason leakage. |
| **PR 5 — Checkpoint anchoring (optional)** | Infra / `djbclark-ade` | Hourly sink-signed tips pulled by independent witness host; optional Sigstore/Sigsum/Rekor anchor of **tip hash only**. | Split-view / wiped-sink test passes. |

---

## 11. Open questions

1. **Non-ASCII `actor` canonicalization in `#14`:** Should `#14` wrap broker rows verbatim inside `ade-audit-event-v1` `meta` (cleanest, zero hash-profile branching!) or register a `serde-utf8-v1` hash profile on the sink? (Recommendation: wrap verbatim in `meta` and let outer `entry_hash` use strict ASCII-escaped canonical JSON.)
2. **Adding `profile`/`uid`/`pid`/`ppid` to `broker-audit.sqlite3`:** `#14` assumed those fields exist, though `sudo-main` does not store them. Confirm whether to defer schema expansion to a follow-up PR so Phase 3/4 ship with the current 13 columns.
3. **Unshipped `audit-rotate` verification UX:** Should `audit-verify --expected-tip` treat an unshipped local rotation (with valid `meta.prev_epoch_final`) as exit `1` unless `--allow-unshipped-rotation` is passed (safest), or print a distinct exit code (e.g., `4`)?
4. **Prefix check for `actual_seq > acked_seq`:** Since unprivileged `sudo-secretspec audit-verify` cannot read `0600` `broker-audit.sqlite3` directly, should `__broker audit-verify` stay flagless and delegate prefix checking to the root shipper (writing a `0644` health/pin summary like `backup status`), or gain a fixed `--check-tip <seq> <hash>` sudoers grant? (Recommendation: root shipper writes the `0644` verified summary — keeps sudoers wildcard-free.)
5. **Default `max_batch` and heartbeat cadence:** Confirm whether hourly signed heartbeats (matching `BACKUPS.md` hourly check) and `max_batch = 256` suit `nixncus` latency and snapshot cadence.

---

## 12. Verified references

### Repository paths and symbols (verified at `a13d2efe22a2b255f69d1642fa40add87f33cc35`)

- `sudo-secretspec/AI-GUIDANCE.md` (lines 11, 59, 100 — `Busy` retry, `audit-rotate`, residual tail-truncation risk)
- `sudo-secretspec/BACKUPS.md` (`audit_anchor`, `AUDIT_NEW_UNFINISHED_OPERATION`, `audit_batch_seconds`, `compact_archive`, SSH mirror pattern)
- `sudo-secretspec-cli/src/audit.rs` (`DB_NAME`, `ZERO_HASH`, `events` 13 cols, `head` 3 cols, `canonical_event_json`, `compute_event_hash`, `verify`, `verify_read_only`, `init_fresh_ledger`, `append_event`, `write_lock_holder`, `WRITE_BUSY_TIMEOUT`, `READ_BUSY_TIMEOUT`)
- `sudo-secretspec-cli/src/audit_rotate.rs` (PR #69: `RotateOptions`, `RotateReport`, `RotateError`, `run_installed`, `run_with_config`, `rotate`, NixOS `boundary_guard` caveat)
- `sudo-secretspec-cli/src/broker.rs` (`check_argv_shape`, `run_audit_verify`, `set_state_home`)
- `sudo-secretspec-cli/src/main.rs` (`Cmd::AuditVerify`, `Cmd::AuditRotate`, `audit_verify`, `run_audit_rotate`)
- `sudo-secretspec-cli/src/install.rs` (`BROKER_VERBS`, `grant_lines` wildcard-free `audit-verify` grants)
- `sudo-secretspec-cli/src/drift.rs` (`ADVISORY_CODES`, `INFLIGHT_STALE`, `LEDGER_LOCK_HELD`, `AUDIT_VERIFY_FAILED`)
- `sudo-secretspec-cli/src/backup.rs` (`check_no_audit_anchor_at`)
- `sudo-secretspec-cli/src/inflight.rs` (`.inflight/<tx-uuid>` flock markers)
- `secretspec/src/audit.rs` (`SCHEMA_VERSION`, `AuditAction`, `AuditOutcome`, `Actor`, `AuditContext`, `AuditPurpose`, `AuditEvent`, `AuditSink`, `JsonlSink`, `DEFAULT_MAX_SIZE_BYTES`, `redact_uri`, `redact_uri_strict`)
- `secretspec/src/config.rs` (`AuditConfig`, `resolved_path`, `has_relative_path`, `default_audit_path`)
- `secretspec/src/cli/mod.rs` (`filter_audit_entries`)
- `docs/src/content/docs/concepts/audit.md`

### Related issues and external references

- `frdminc/sudo-secretspec#14`: https://github.com/frdminc/sudo-secretspec/issues/14
- `frdminc/sudo-secretspec#16`: https://github.com/frdminc/sudo-secretspec/issues/16
- `frdminc/sudo-secretspec` PR #69 (`audit-rotate`): https://github.com/frdminc/sudo-secretspec/pull/69
- `frdminc/djbclark-ade#1013` & PR #1628 (`docs/audit-sink.md`, `ade-audit-event-v1`, `nixncus` ZFS + ext4 `chattr +a`): https://github.com/frdminc/djbclark-ade/issues/1013 · https://github.com/frdminc/djbclark-ade/pull/1628
- `frdminc/tendcf#119`: https://github.com/frdminc/tendcf/issues/119
- Schneier & Kelsey, *"Secure audit logs to support computer forensics"* (cited in `#16`): https://dl.acm.org/doi/10.1145/317087.317089
- Sigstore Rekor transparency log overview: https://docs.sigstore.dev/logging/overview/
- RFC 8915 — Network Time Security (NTS) for NTP (cited in `#16` / `#1013`): https://www.rfc-editor.org/rfc/rfc8915.html
- OpenSSH `sshd(8)` forced-command restrictions (cited in `#1013`): https://man.openbsd.org/sshd.8
- Linux `chattr(1)` (cited in `#1013`): https://man7.org/linux/man-pages/man1/chattr.1.html
