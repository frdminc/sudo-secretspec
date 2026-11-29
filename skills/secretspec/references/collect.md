# Collecting values from a person (managed broker)

[`scripts/secrets-collect.py`](../scripts/secrets-collect.py) takes values from
a person and stores them with `sudo-secretspec set` on standard input. It prints
names and statuses, never values or their lengths. It stores only through the
managed broker.

Requires Python 3.9 or newer (standard library only) and `sudo-secretspec` on
`PATH`. Clipboard mode also needs `pbpaste` and `pbcopy` (macOS); elsewhere, use
typed input.

Set `S` to the script's absolute path inside this skill's directory, then:

```sh
python3 -I "$S" --secret 'SERVICE_API_KEY=the API key'                # one value, typed
python3 -I "$S" --secret 'SERVICE_ID=client ID:LEN' \
  --secret 'SERVICE_API_KEY=client secret'                             # several
python3 -I "$S" --secret 'SERVICE_URL=API endpoint' --literal          # not a key
python3 -I "$S" --secret 'SERVICE_API_KEY=the API key' --declare       # declare if needed
python3 -I "$S" --secret 'SERVICE_API_KEY=the API key' --dry-run       # store nothing
python3 -I "$S" --secret 'SERVICE_API_KEY=the API key:LEN' --clipboard --yes
```

Replace `LEN` with the character count the issuer documents for that credential.
Take it from the issuer's documentation, not from a value.

## Behaviour

1. Typed input is hidden. It needs the person's own terminal; never pipe a value
   into typed mode.
2. Nothing is stored until every value is collected, checked and (without
   `--yes`) confirmed. Storing several values is not atomic: a partial failure
   prints `stored=[...] not_stored=[...]` (and `unknown=[...]`). Nothing is rolled
   back. Re-run only for the names not stored.
3. By default a value may hold only letters, digits, `_` and `-`, which catches
   masked renderings and copied labels. `--literal` removes that check and is for
   endpoints and URLs. A key whose alphabet includes `/`, `+` or `=` also needs
   `--literal`; give its documented `LEN` too.
4. `--declare` runs `add --optional` for names not yet declared. It creates
   runtime drift on hosts with tracked declarations (see
   [broker.md](broker.md#declaration-lifecycle)).
5. `--reason` sets the audit reason.
6. `--notify-to ROLE` sends the stored names to another party. It needs
   `SECRETS_COLLECT_NOTIFIER` set to an executable that takes the role as its one
   argument and reads the message on standard input.

## Without a terminal: `--clipboard --yes`

1. Run it only after the person says the value is copied. It reads and then
   overwrites the clipboard, including under `--dry-run`.
2. One secret per run, run in sequence, each after a fresh copy. Never in
   parallel. A per-user lock makes a second run wait briefly and then fail.
3. The expected `LEN` is required; it is the freshness check, and a mismatch
   stores nothing. A stale clipboard with the same shape and length cannot be
   detected.
4. After reading, the script replaces the clipboard with a marker naming the run
   that consumed the copy. If a run for another name reports that marker and the
   person copied a value for this name before the stated time, the named run may
   hold it: collect **both** names again, one at a time. If nothing had been
   copied yet, only ask for a new copy. If unsure, collect both again.

| Exit | Meaning and next step |
| --- | --- |
| 0 | Stored (or dry run passed), clipboard cleared. |
| 1 | Refused or failed; read the message. |
| 2 | Invalid call; the clipboard was not read. Fix the call. |
| 3 | Done, but the clipboard was **not** cleared. Overwrite it now. |
| 130 | Interrupted; read what was stored. |

Overwrite the clipboard yourself (`printf cleared | pbcopy`) only after exit 3,
a `NOT cleared` warning, or a run that was killed before reporting. Doing it
after a normal run erases the marker.

Then verify presence as described in
[broker.md](broker.md#verifying-presence-without-values).
