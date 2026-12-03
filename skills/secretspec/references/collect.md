# Collecting values from a person

[`scripts/secrets-collect.py`](../scripts/secrets-collect.py) takes values from
a person and stores them on the store command's standard input. It prints names
and statuses, never values or their lengths. It stores to one destination: the
managed broker, or (0.21.1-sudo.12+) a project or SOPS/age target the user chose.

Requires Python 3.9 or newer (standard library only), on macOS or Linux, and the
destination's client on `PATH`: `sudo-secretspec`, or `secretspec` (plus `sops`
and `age` for a share). Clipboard mode also needs a
[clipboard tool](#clipboard-tools): `pbpaste` and `pbcopy` (macOS), or
(0.21.1-sudo.12+) a Linux desktop session with wl-clipboard or `xclip`.
Without one, including on a headless host, use typed input in the person's
terminal.

The person chooses every value: they type it, or copy it for the one name you
asked for and then say so. Never watch or poll the clipboard, never read it for
any other purpose, and never run clipboard mode before they confirm.

## Destinations (0.21.1-sudo.12+)

`python3 -I "$S" --help` lists `--destination` when the helper has it. An older
helper stores to the managed broker only; do not use it for any other target.

| Destination | Flags | Preflight, without values |
| --- | --- | --- |
| Managed broker | `--destination managed` | `sudo-secretspec schema` lists each name (or `--declare` is given). |
| Project | `--destination project --manifest FILE --profile P --provider ALIAS` | `secretspec check --json` answers for that profile and declares each name. |
| SOPS/age share | `--destination sops` and the same three flags | As project, and the alias is a `sops://` store. |

`FILE` is an absolute path and `ALIAS` a provider alias or name, never a URI.
Always pass `--destination`. Omitting it stores to the managed broker (the
behaviour of earlier releases), which is never a substitute for another target.
A failed preflight or store stops there; no other destination is tried.

### Guarded SOPS writes (0.21.1-sudo.13+, unreleased)

Use guarded mode when you have independently authenticated the full public
recipient list for one existing SOPS JSON file. Put one recipient on each line
of an approvals file outside the share and every enclosing checkout, including
outer checkouts around nested repositories or submodules. Keep the identity and
SOPS executable outside those checkouts too. Use the installed
collector, a private file containing one native age identity, and a trusted
static SOPS 3.13.3 binary for unprivileged x86-64 or arm64 Linux. Independently
verify the binary’s SHA-256 before passing it to the collector. Guarded inputs
must be regular files that other users cannot write or replace.

For a neutral example, `/absolute/share/secretspec.toml` contains:

```toml
[project]
name = "example"
revision = "1.0"

[providers]
archive = "sops://encrypted/{project}.{profile}.json?sops_config=.sops.yaml"

[profiles.staging]
API_TOKEN = { description = "Service API token", providers = ["archive"] }
```

The share’s `.sops.yaml` contains one exact rule whose `age` entry is a
single-quoted, comma-separated list of the full approved public recipients:

```yaml
creation_rules:
  - path_regex: '^encrypted/example\.staging\.json$'
    age: 'REPLACE_WITH_THE_APPROVED_PUBLIC_RECIPIENTS'
```

Bootstrap the encrypted file separately. With the file in place, run the
collector from the operator’s terminal:

```sh
SOPS_AGE_KEY_FILE=/absolute/private/identity.txt \
  python3 -I "$S" --destination sops --manifest /absolute/share/secretspec.toml \
  --profile staging --provider archive --approved-recipients /absolute/private/approved.txt \
  --sops-binary /absolute/tools/sops --sops-sha256 "$VERIFIED_SOPS_SHA256" \
  --secret 'API_TOKEN=Service API token' --receipt /absolute/private/result.json
```

Add `--preflight` with a fresh receipt path to check without taking any input.
Guarded mode accepts native X25519 and native hybrid post-quantum age, including
mixed reader sets. It refuses plugins, SSH recipients, non-age key types,
custom plaintext selectors, identity commands, filesystem aliases and other
SOPS/age or loader environment overrides. Use direct profile declarations,
one provider alias, and top-level credential names. Guarded clipboard,
notification, macOS and dynamically linked SOPS are unavailable in this
version. The regular collector retains its existing behavior.

Each write checks the confirmed manifest, rule, approvals and ciphertext,
rotates the data key in private staging, and sends the new value to SOPS on
stdin. The collector checks freshly encrypted data and readers before
atomically replacing the file. A concurrent guarded writer may be refused,
and a stale confirmation requires a new collection. Serialize other edits
to the share with collection. If a later credential fails, receipts still
report earlier, fully published credentials individually.

Put guarded receipts in a trusted, non-symlinked directory you own. The
collector pins that directory for the run. If the receipt cannot be updated
safely, collection stops and reports the last trusted per-secret statuses.

Every manifest, extended manifest, user configuration, broker settings file,
SOPS rules file and existing encrypted file that the preflight consults must be
read completely (at most 4,000,000 bytes of UTF-8) and, for configuration,
parsed as TOML 1.1 by the parser bundled in `scripts/_vendor`. Otherwise nothing
is collected (`unreadable_configuration`). A store address or setting whose
meaning the helper cannot determine is refused the same way
(`ambiguous_configuration`).

A project or SOPS destination is refused when its manifest, what that extends, a
path it or your user configuration mentions, or the provider it resolves to
reaches the broker's storage, declarations or settings, symlinks included. This
is a static guard, not proof (it cannot see hard links or paths a provider
builds itself): never point these destinations at broker files.

A destination whose manifest, extended manifests or user configuration declare
any provider `cache` is refused (`cached_provider`): the engine would also copy
values into the cache store, even under `--provider`.

Preflight prints the store the engine resolved. For a share it also prints the
encrypted file, the age recipients written in an existing file, the SOPS rules
file and the candidate age recipients written in it (comments included,
whichever rule applies), and any key setting from the provider address or
environment that can override the rules. Other key types are not listed. A new
file is refused (`ambiguous_configuration`) unless the rules file or a key
setting names a key (0.21.1-sudo.13+): an age or SSH recipient, or a value for
another SOPS key type. Empty rules and values, age or SSH placeholders (an age
recipient must have a valid checksum) and recipients that appear only in comments
do not count. The helper does not check which rule
applies or that a key works. Confirm what is shown with the person. The helper
repeats the check just before writing and stores nothing if the store or its
configuration changed (`destination_changed`).

Recipients listed in SOPS rules are only candidates. Only the resulting
encrypted file identifies the recipients actually used: after the store, read the
recipient entries in its `sops` metadata.

The preflight reads the destination but cannot prove a write will succeed, and
for a share whose profile file does not exist yet it cannot test the identity.
Verify presence afterwards with the same profile and alias.

## Request, collect, resume (0.21.1-sudo.12+)

1. Confirm with the person the destination, profile and names.
2. Make a private directory for receipts: `mktemp -d`. Each run needs a new file
   name; an existing one is refused.
3. Preflight. Nothing is read, so no value needs to exist yet:

   ```sh
   python3 -I "$S" --destination sops --manifest /abs/secretspec.toml \
     --profile dev --provider team --reason "enroll dev credentials" \
     --secret 'SERVICE_ID=client ID' --secret 'SERVICE_API_KEY=client secret' \
     --preflight --receipt /private/dir/preflight.json
   ```

4. Collect with one of the two workflows below, with a new `--receipt` path.
5. Read the receipt. Report names and statuses, then verify presence.

### In the person's terminal (any supported platform)

Give them the whole command, without `--preflight` and `--clipboard`. It asks for
each name in order at a hidden prompt and stores only after a final confirmation.

### Fresh-copy handshake (macOS or Linux desktop), run by you

Run a successful `--preflight` first, so the person is not asked to copy a value
for a run that will be refused. Then one name at a time: name the credential; the
person copies it from the issuer and says it is copied; run the command for that name only; report its status; then
ask for the next.

```sh
python3 -I "$S" --destination sops --manifest /abs/secretspec.toml \
  --profile dev --provider team --reason "enroll dev credentials" \
  --secret 'SERVICE_API_KEY=client secret:LEN' --clipboard --yes \
  --receipt /private/dir/SERVICE_API_KEY.json
```

`LEN` is required: see [below](#without-a-terminal---clipboard---yes). With
`--destination`, `--clipboard` without `--yes` is refused, since it would leave
the value on the clipboard. Clearing replaces the current clipboard only; a
clipboard manager or a synced clipboard may keep its own copy, so ask the person
to remove it there.

## Receipt (0.21.1-sudo.12+)

`--receipt FILE` writes a JSON file readable only by its owner, in a directory
only they can write, and updates it as the run proceeds. It holds the
destination (including the manifest path), names and statuses, never a value or
a length.

| Field | Values |
| --- | --- |
| `outcome` | `preflight_ok`, `preflight_failed`, `stored`, `partial`, `unknown`, `nothing_stored`, `dry_run_ok`, `in_progress` |
| `secrets[].status` | `pending`, `stored`, `not_stored`, `unknown`, `not_declared` |
| `reason` | `null`, or `cancelled`, `validation_failed`, `input_failed`, `declare_failed`, `store_failed`, `client_missing`, `destination_check_failed`, `wrong_destination`, `not_declared`, `broker_storage`, `cached_provider`, `unreadable_configuration`, `ambiguous_configuration`, `destination_changed`, `receipt_failed` |
| `store_warnings` | Present only when the engine warned after writing those names: verify them |
| `clipboard` | `not_used`, `unchanged`, `cleared`, `not_cleared`, `may_hold_value` |
| `notification` | `not_requested`, `sent`, `failed`, `skipped`, `unknown` |
| `phase`, `exit_code`, `schema` | `preflight` or `collect`; the exit status (`null` while running); `secrets-collect-receipt/1` |

- No receipt file: the run was refused or never started, and nothing was read or
  stored. Read the terminal message.
- `stored`: verify presence, then continue.
- `not_stored`: collect that name again after fixing the reason.
- `unknown`: the value may or may not be stored. Verify presence; an older value
  also counts as present, so collect it again when you cannot tell.
- `in_progress` and no helper still running: it was killed. Treat names as
  listed (`pending` was not attempted), and overwrite the clipboard yourself if
  it says `may_hold_value`.
- `clipboard` `not_cleared`: overwrite it now. This includes a run that ended
  before reading: the value the person copied may still be there.
- A name is stored only after the receipt already says `unknown`; if that update
  fails, nothing more is written.

## Managed broker without a receipt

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
4. `--declare` (managed only) runs `add --optional` for names not yet declared. It
   creates runtime drift on hosts with tracked declarations (see
   [broker.md](broker.md#declaration-lifecycle)).
5. `--reason` sets the audit reason. Keep it free of values.
6. `--notify-to ROLE` sends names to another party: the stored names, or
   (0.21.1-sudo.12+) every name with its status when a store fails. It needs
   `SECRETS_COLLECT_NOTIFIER` set to an executable that takes the role as its one
   argument and reads the message on standard input. Without a notifier, use a
   receipt.
7. A store command's error text is withheld when it repeats part of a value, and
   always for a project or share, where it can quote stored data.

## Clipboard tools

| System | The helper uses | Overwrite it yourself with |
| --- | --- | --- |
| macOS | `pbpaste` and `pbcopy` | `printf cleared \| pbcopy` |
| Linux (0.21.1-sudo.12+) with `WAYLAND_DISPLAY` set | `wl-paste` and `wl-copy` ([wl-clipboard](https://github.com/bugaevc/wl-clipboard)) | `printf cleared \| wl-copy >/dev/null 2>&1` |
| Linux (0.21.1-sudo.12+), else with `DISPLAY` set | [`xclip`](https://github.com/astrand/xclip) | `printf cleared \| xclip -selection clipboard >/dev/null 2>&1` |

From 0.21.1-sudo.12, `pbpaste` and `pbcopy` are used on macOS only; commands
with those names elsewhere are ignored.

On Linux (0.21.1-sudo.12+):

- Anything else is refused before anything is read: a headless host, a service or
  SSH shell with neither variable, or a missing tool. With `WAYLAND_DISPLAY` set,
  wl-clipboard is required; `xclip` is not used instead.
- `xsel` is not supported. It cannot list what the clipboard offers or label what
  it writes, so checking a clear would mean reading the content again. Install
  `xclip`, or type the value.
- Run it in the desktop session where the person copies. Over SSH with X
  forwarding, `DISPLAY` reaches the clipboard of the computer they connected from.
- Only the clipboard that Copy fills is read and overwritten. The primary
  selection (text highlighted with the mouse, pasted with a middle click) is never
  read or cleared and may still hold a value they highlighted: have them highlight
  something else afterwards.
- A `--clipboard --yes` run asks for the content at most once. It first lists the types on
  offer. The helper writes its marker under a type of its own
  (`text/x-secrets-collect-marker;...`, naming the run and time), so a later run
  recognises a marker from that list without reading it.
- `cleared` is reported only after that exact type appears in the list; the
  content is not read to check. Otherwise the run prints `NOT cleared` and exits
  3. That includes a clear that happened but could not be confirmed, for example
  because the check timed out or another program replaced the marker at once.
- After `cleared`, a paste does not give the value. On Wayland it gives the marker
  text. On X11 many applications (a GTK one and `xsel` were tried) paste nothing,
  because the marker is offered only under its own type; `xclip -o` shows it.
- A `wl-copy` or `xclip` process stays running after the helper exits to serve the
  marker until something else is copied. If it is ended, the clipboard is empty or
  the desktop keeps the marker text, which the next run reads once and refuses.
- A clipboard that cannot be listed or read is left as it is: nothing is stored
  and the `NOT cleared` warning is printed. An empty clipboard counts as this, and
  with `wl-paste` so does a non-text one.
- On X11 the list comes from the application that owns the clipboard. One that
  broke the protocol by answering that request with its content would hand the
  content to the helper, which does not print or keep it. On Wayland the list
  comes from the desktop.
- Tested only in virtual sessions on Ubuntu 24.04 arm64: X11 on Xvfb under
  Openbox and under Mutter 46, and Wayland on headless Sway 1.9 and headless
  Mutter 46 (with a virtual keyboard; without a keyboard the clipboard could not
  be read). No physical desktop, KDE or clipboard manager was tested.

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
| 0 | Stored (or preflight or dry run passed), clipboard cleared if it was read. |
| 1 | Refused or failed; read the message and the receipt. |
| 2 | Invalid call; the clipboard was not read. Fix the call. |
| 3 | Done, but the clipboard was **not** cleared, or on Linux (0.21.1-sudo.12+) the clear could not be confirmed. Overwrite it now. |
| 4 | Done, but the receipt could not be finalised; rely on the terminal output. |
| 130 | Interrupted; read what was stored. |

Overwrite the clipboard yourself, with the command the message prints (see
[clipboard tools](#clipboard-tools)), only after exit 3, a `NOT cleared` warning
(also printed when a `--clipboard` run is refused, interrupted or fails
preflight), or a run that was killed before reporting. Doing it after a normal run
erases the marker.

A broker client older than 0.21.1-sudo.12 exits 1 when its broker is killed, so
verify presence after any failed managed store.

Then verify presence: for the broker as described in
[broker.md](broker.md#verifying-presence-without-values). For a project or share:

```sh
secretspec check --json --file /abs/secretspec.toml --profile dev \
  --provider team --scope "" --reason "verify enrollment" </dev/null 2>/dev/null
```

`resolved` alone does not prove a value was stored: it can come from a default,
a composed value, a generator or a cache. Count a name only when its
`source_provider` is the selected store and neither `default_applied` nor
`generated` is true; otherwise report it as inconclusive. An older value in the
same store also counts as present.
