# Managed vault value replication

This proposal adds opt-in replication to sudo-secretspec. An enrolled broker
can receive updates to explicitly enrolled local SQLite credentials. Once all
eligible updates reach every participating host, the brokers agree on the
current value, its absence, or the need for conflict resolution. Normal
credential access remains local.

Start with a single writer for a dedicated managed pool. Followers can read
from their local replicas and must refuse local changes to the enrolled
slots. The first multi-writer milestone adds independent writing and explicit
resolution. This ordering lets the project qualify durable local commits
before two hosts can independently create conflicting updates.

The library implements signed enrollment, authenticated envelopes, bounded
checkpoints, a directory mailbox, and SQLite capture and application with
pending audit receipts. Host
provisioning, the broker's audit and recovery entry points, and relay
integration are separate implementation steps before an operator can enable
replication.

## Trust boundary

- A participant can decrypt the credentials shared with it. Its administrators
  and the integrity of its operating system are part of the vault's trust
  boundary. Enroll each installation explicitly and pin its identity.
- Keep the backup recovery key and backup mirror independent. Replication
  publishes neither historical snapshots nor audit databases. Backups may
  retain values after a replicated deletion.
- Treat the relay as untrusted for confidentiality and integrity. It may
  withhold updates, present stale views or refuse service. Convergence requires
  eventual delivery. A disconnected broker cannot establish global freshness.
- Bind enrollment to a single pool and to explicitly selected local SQLite
  slots. The local declarations and their policy determine which slots may
  be applied. Transport input cannot change scopes, declarations, providers,
  the roster, executable paths or local configuration.

## Local transactions

First serialize each complete local mutation, including rollback and audit
completion, on the private vault directory. A write transaction cannot prevent
another broker from restoring an earlier database file. Readers take shared
locks so they see the vault on one side of the mutation. Take the existing
installation lock before acquiring any vault lock when changing artifacts.
Collect caller input before entering the critical section, and buffer output
until after leaving it. The local audit policy continues to gate access to
stored values.

Record local changes and imported receipts in the same SQLite transaction as
the corresponding live value and its local history. A broker crash may leave
an uncertain audit outcome, so recovery must identify the committed operation
before retrying. Keep the audit chains host-local and capture a value-free
receipt for remote operations. Audit an attempt before decrypting or accessing
values. Publish an outbound envelope only after the operation's audit and
durability conditions have been established.

Use a durable receipt keyed by the local audit transaction and the stable
request or incoming event identity. If the SQLite commit and audit terminal
event are interrupted, determine which commit occurred from the receipt.
Finish or reconcile the audit before allowing new work and never rewrite an
existing terminal entry. Distinguish receipt, local application and peer
acknowledgement in status. A prior unknown audit outcome cannot prove that
the data rolled back.

Cover local set, delete, restore and destroy entry points explicitly. A
filesystem rollback, imported backup or older broker must not silently
rewind replication state or resume operation under a stale writer identity.
Enroll a fresh writer when recovering from a restored vault and reconcile its
known state before enabling writes.

## Membership and transport

Use a group enrollment document signed with an offline operator key. Pin the
group key through a trusted channel and bind each epoch to its predecessor,
writer incarnation, per-host signing and encryption keys, exact approved
slot set and recipients. Both sender and recipient must approve that set
before the sender encrypts any value. Enrollment verifies possession of the
recipient key using a challenge with no vault content. Start followers from a signed checkpoint
with explicit absences and the stream position. Reconcile existing values
explicitly before importing a checkpoint.

Use age encryption with per-host recipient wrapping and independently sign
the envelope. An age recipient can decrypt a message, so decryption alone
does not authenticate the sender. Sign the version, group, epoch, stream
position, previous commitment and ciphertext. Put credential names and
values inside the encrypted body. Verify framing and limits, signature,
policy and the contiguous stream prefix before applying. Deduplicate identical retries,
defer gaps and freeze on inconsistent writer commitments. A broker cannot
learn of a fork or withheld update from an indefinitely partitioned relay.
Retain verified writer tips across restarts. An offline signed roster can
pin the last trusted stream commitment for each retiring writer. Reject
writes outside that cut, and reconcile any already-applied descendants
before resuming a new epoch.

References for these choices are the [age format](https://c2sp.org/age), the
[TUF specification](https://theupdateframework.github.io/specification/latest/)
for signed membership versioning and rollback defense, and
[SUNDR](https://www.usenix.org/conference/osdi-04/secure-untrusted-data-repository-sundr)
for the limits of an untrusted relay.

Start with explicit sealed envelope transfer. A later client-side transport
may exchange opaque envelopes without vault privileges. Keep network I/O
outside the broker's vault lock and database transaction.

## Conflicts and deletion

Sort neither writes nor deletes by wall clock. Establish causality from
authenticated operations and preserve concurrent candidates. A conflicted
slot cannot silently supply any of the candidates or fall through to an
unrelated source. A resolution is an explicit update that observes all
current candidates. Require authenticated operator approval for conflict
resolution, and compare against the exact displayed frontier when applying it.
Identify causal parents by authenticated commitments so a forked sequence
cannot stand in for a different operation at the same position.

Keep tombstones so delayed updates and old replicas cannot restore a deleted
value. In the multi-writer phase, a delete wins over concurrent updates.
Recreation requires an explicit update that observes the delete, and the
delete fence survives recreation so it still suppresses delayed stale
branches. Distinguish a logical delete from destruction of retained copies.
An offline participant, backup, old ciphertext or an administrator's copy
can still contain earlier values. The broker must not claim fleet-wide
erasure. Recovery and member retirement procedures must document when
credentials need rotation. A later fleet purge uses a distinct authorization
and signed cutoff and reports each member as confirmed, pending or retired
without confirmation.

## Acceptance

Exercise the actual packaged broker boundary in disposable CI environments.
Prove that independent writes converge after reordering and duplication.
Exercise concurrent write and delete, conflicts, operation replay, signature
and group mismatch, stale membership, interruption at each commit boundary,
partial delivery, malformed bounded input and restoration to a new identity.
Assert that plaintext never crosses the broker transport boundary or appears
in diagnostics. Compare the synthetic end state and verify both local audit
chains. Existing unconfigured installations must retain their current
behavior.
