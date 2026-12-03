#!/usr/bin/env python3
"""Collect several secret values interactively, validate each, store them in one pass.

Any agent, any provider. The operator runs it; the agent reads the result from the store.

    # one secret, typed at a hidden prompt
    secrets-collect.py --secret 'SERVICE_API_KEY=the API key'

    # several, with expected lengths (a mismatch warns rather than blocks)
    secrets-collect.py --secret 'SERVICE_ID=client ID:LEN' --secret 'SERVICE_API_KEY=client secret'

    # a non-secret constant stored alongside (e.g. an endpoint)
    secrets-collect.py --secret 'SERVICE_URL=API endpoint' --literal

    secrets-collect.py ... --dry-run      # validate only; store nothing, notify nobody
    secrets-collect.py ... --clipboard    # read each value from the clipboard instead of typing
    secrets-collect.py ... --declare      # declare names not yet declared (--optional) first
    secrets-collect.py ... --notify-to ROLE   # needs SECRETS_COLLECT_NOTIFIER (an executable)

Destinations (0.21.1-sudo.12+). Without --destination the store is the managed broker, as before.

    secrets-collect.py --destination managed ... --receipt /private/dir/r.json
    secrets-collect.py --destination project --manifest /abs/secretspec.toml --profile P \\
        --provider ALIAS ...
    secrets-collect.py --destination sops ...   # as project, and ALIAS must be a sops:// store

    --preflight      check the destination and the names; read no value and no clipboard
    --receipt FILE   write names and statuses (never values) to a new private JSON file;
                     exit 4 means that file could not be finalised

An explicit destination is checked before any value is requested, and no failure falls back to
another destination.

    # no terminal (an agent): ONE secret per run, no prompts, LEN REQUIRED. Run it only after the
    # operator says the value is copied, and never two at once (a lock makes a second one fail)
    # (keys with `/+=` in the alphabet: add --literal, :LEN still required)
    secrets-collect.py --secret 'NAME=desc:LEN' --clipboard --yes

Clipboard tools: pbpaste and pbcopy, on macOS only. Elsewhere (0.21.1-sudo.12+) a Linux desktop:
wl-paste and wl-copy when WAYLAND_DISPLAY is set, else xclip when DISPLAY is set (the CLIPBOARD
selection; PRIMARY is never read or cleared). xsel is not used: it can neither list what the
clipboard offers nor set a private type, so only reading the content again could check a clear.
With no desktop session or tool, --clipboard is refused before anything is read: type the value.

Why this exists: an agent that needs values from a human must never ask the human to paste them
into a chat. That puts the value in a transcript.
This script is the safe path: the human types into a hidden prompt, the value goes straight to
the secret store, and the agent is told only the NAMES.

Properties, each deliberate:
  1. Input is hidden (getpass) — not echoed, so not in the scrollback, and not in shell history.
  2. Nothing is stored until every value is collected and checked (and, without --yes, confirmed),
     so an abort (Ctrl-C, closed stdin) before that leaves the store exactly as it was. Once the
     store loop starts it is NOT atomic: a failure or Ctrl-C mid-loop prints
     `stored=[...] not_stored=[...]` (and `unknown=[...]` for the one in flight), exit non-zero.
     Nothing is rolled back, because an overwritten old value is gone.
  3. Values reach the store command on stdin, never in argv (so not in the process table).
  4. A value, its characters and its length are never printed. A format error reports only that validation failed; the only length shown is the expected one from the spec.
  5. The notification message and the receipt carry names, statuses and the destination only
     (the receipt includes the manifest path; the notification does not).
     Error text from a store command is withheld if it repeats part of a submitted value; for a
     project or SOPS destination it is always withheld, since it can quote stored data.
  6. EOF is treated as "no", never a crash.
  7. --clipboard --yes (tty or not) cannot tell a fresh copy from a stale clipboard by looking
     at it, so it (a) requires an expected LEN in the spec (a regex does not count) and aborts on
     a mismatch without prompting, (b) refuses the sentinels `cleared` and anything starting
     CLEARED_PREFIX, (c) overwrites the clipboard with a sentinel naming this run's NAME, in a
     `finally` right after the read (stored, rejected, or an exception or SIGINT/SIGTERM/SIGHUP
     during the read or later; those three signals are blocked during the overwrite, so one that
     arrives then is delivered after the clear), and (d) holds an exclusive per-user lock
     (~/Library/Caches/secrets-collect.lock on macOS, ~/.cache/secrets-collect.lock on Linux;
     not under TMPDIR) from before the read until after that overwrite. A second run waits
     about 10 s, then exits 1; one that gets in after the clear reads the sentinel (it carries
     the date, time and zone; the error adds the age) and fails, naming the run that consumed the
     copy. The age never proves that run is unrelated: a copy made after the stamp would have
     replaced it, so if the operator copied the value for this name at all, that run may have
     taken it and BOTH names must be re-collected, one at a time; only if the operator had not
     copied yet: copy the value again; unsure: both. A same-name sentinel only needs a new copy.
     A SIGKILL or power loss between the read and the clear leaves the value on the clipboard.
     A failing overwrite prints a WARNING and the run (still storing and notifying, also under
     --dry-run) exits 3 instead of 0, its last line saying the clipboard was NOT cleared; a run
     that fails otherwise keeps its own code (1, 2, 130). With a Linux tool the sentinel is
     written under a private type naming the run (MARKER_TYPE), and the overwrite counts only
     once the clipboard's type list shows that exact type; otherwise it is reported the same way
     (exit 3). The check never asks for the content, and a later run knows the sentinel from
     that list without reading it. The tool leaves a process serving it until something else is
     copied. A clipboard that was stale before the FIRST run and happens to have the same shape
     and length is not detectable; --dry-run reads and clears too, so it consumes the operator's
     copy.
     --clipboard with a non-tty stdin and no --yes is refused: piped answers are not the operator.
  8. A clipboard value identical to one already collected in the same run is refused (the
     clipboard did not change between secrets), so a pty cannot read one value into N names.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import warnings
from typing import NamedTuple

_CANCEL_SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}

CLEARED_PREFIX = "secrets-collect: clipboard cleared"  # every sentinel this script ever wrote
CLEARED_WORD = "cleared"
MARKER_TYPE = "text/x-secrets-collect-marker"  # Linux: no copy a person makes offers this type
_MARKER = re.compile(re.escape(MARKER_TYPE) + r";name=([A-Z][A-Z0-9_]*);"
                     r"at=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4})")
PLATFORM = sys.platform  # the tests' own wrapper replaces this; no setting or variable does
LOCK_WAIT = 10.0  # seconds a second run waits for the clipboard lock before giving up
CLIPBOARD_TIMEOUT = 15  # seconds for an overwrite, and for each Linux tool call
CONFIRM_WAIT = 3.0  # seconds for a Linux overwrite to show in the clipboard's type list
AGE_IN_MINUTES_FROM = 60  # seconds: the age is shown as "N s ago" below this, "N min ago" from it
_CONSUMER = re.compile(r"cleared by the run for (\S+) at "
                       r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}|\d\d:\d\d:\d\d)")  # 2nd: old form
_clear_failed = False  # set by clear_clipboard on a failed overwrite; main() resets it, exits 3
_clear_done = False  # set by clear_clipboard on a successful overwrite; reported in the receipt

RECEIPT_SCHEMA = "secrets-collect-receipt/1"
PREFLIGHT_TIMEOUT = 120
STORE_TIMEOUT = 180  # project and SOPS only; the managed client may wait for a person
# 125: a failed broker change could not be rolled back, or its process was killed.
# 126: the broker ran but could not record what happened.
BROKER_UNKNOWN = (125, 126)
# The engine reads these as defaults. Every selection is passed as a flag, so drop them.
_SECRETSPEC_ENV = ("SECRETSPEC_FILE", "SECRETSPEC_PROVIDER", "SECRETSPEC_PROFILE",
                   "SECRETSPEC_SCOPE", "SECRETSPEC_REASON")
_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")  # a profile or provider alias, not a URI


def is_sentinel(value: str) -> bool:
    return value == CLEARED_WORD or value.startswith(CLEARED_PREFIX)


def sentinel_text(name: str, at: str) -> str:
    return f"{CLEARED_PREFIX} by the run for {name} at {at}, copy the value again"


def _sentinel_age(at: str) -> float | None:
    """Seconds since the sentinel's stamp, or None when it has no date (the old HH:MM:SS form),
    cannot be parsed or lies in the future."""
    try:
        age = time.time() - datetime.datetime.strptime(at, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except ValueError:
        return None
    return age if age >= 0 else None


def sentinel_error(value: str, name: str) -> str:
    """Why a sentinel was read. Another name's sentinel is ALWAYS conditional, whatever its age:
    the run that consumed the copy may have taken a copy meant for THIS name, and the age cannot
    say whether the operator copied for this name before that run read the clipboard."""
    m = _CONSUMER.search(value)
    if not m:
        return ("the clipboard holds a cleared-clipboard sentinel: no fresh copy was made since "
                "the last clear")
    who, at = m.groups()
    age = _sentinel_age(at)
    ago = ""
    if age is not None:
        ago = (f" ({int(age)} s ago)" if age < AGE_IN_MINUTES_FROM
               else f" ({int(age // 60)} min ago)")
    if who == name:
        return (f"the clipboard holds a cleared-clipboard sentinel: an earlier run for {name} "
                f"consumed the copy at {at}{ago}; copy the value again")
    return (f"the clipboard holds a cleared-clipboard sentinel: the run for {who} consumed a copy "
            f"at {at}{ago}; if the operator copied the value for {name} before {at}, {who} now "
            f"holds it: re-collect {who} too; if nothing was copied since, only copy again")


class StoreError(Exception):
    def __init__(self, message: str, unknown: bool = False) -> None:
        super().__init__(message)
        self.unknown = unknown  # the value may or may not have been written


class PreflightError(Exception):
    def __init__(self, message: str, code: str, missing: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.code = code
        self.missing = missing


# The managed broker's storage, declarations and settings. A project or SOPS destination must never
# reach them. A custom vault or declarations path is learned from the broker's settings file.
BROKER_ROOTS = ("/var/db/sudo-secretspec", "/private/var/db/sudo-secretspec",
                "/var/lib/sudo-secretspec", "/usr/local/share/sudo-secretspec/secretspec.toml",
                "/opt/sudo-secretspec-test")
BROKER_CONFIGS = ("/etc/sudo-secretspec.toml", "/usr/local/etc/sudo-secretspec.toml")
_URI_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:(?://(?:localhost(?=/))?)?")
_PROVIDER_DEFAULTS = (".env", "secrets.enc.yaml")  # the files bare dotenv:// and sops:// mean


SETTINGS_LIMIT = 4_000_000  # bytes; a longer settings or share file is refused, never truncated


def _incomplete(path: str, why: str) -> PreflightError:
    return PreflightError(f"cannot check {path} completely ({why}); nothing was stored",
                          "unreadable_configuration")


def _ambiguous(why: str) -> PreflightError:
    return PreflightError(f"{why}; nothing was stored", "ambiguous_configuration")


def _read_settings(path: str) -> "str | None":
    """The whole content of a settings or share file, or None when nothing exists there.
    Anything present that cannot be read completely and exactly is refused."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise _incomplete(path, type(e).__name__) from None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # never wait on a pipe
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise _incomplete(path, "not a regular file")
            with open(fd, "rb", closefd=False) as f:
                data = f.read(SETTINGS_LIMIT + 1)
        finally:
            os.close(fd)
        if len(data) > SETTINGS_LIMIT:
            raise _incomplete(path, f"longer than {SETTINGS_LIMIT} bytes")
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise _incomplete(path, type(e).__name__) from None


def _toml_loads():
    """The TOML 1.1 parser shipped beside this script. The engine reads TOML 1.1, and Python
    before 3.15 has no standard-library parser that does."""
    name = "secrets_collect_tomli"
    if name not in sys.modules:
        directory = os.path.join(os.path.dirname(os.path.realpath(__file__)), "_vendor", "tomli")
        spec = importlib.util.spec_from_file_location(
            name, os.path.join(directory, "__init__.py"), submodule_search_locations=[directory])
        wrote, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # leave the skill unchanged
        try:
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
        except Exception as e:
            sys.modules.pop(name, None)
            raise _incomplete(directory, f"TOML parser unavailable: {type(e).__name__}; "
                              "reinstall the whole skill") from None
        finally:
            sys.dont_write_bytecode = wrote
    return sys.modules[name].loads


def _parse_toml(path: str, text: str) -> dict:
    loads = _toml_loads()
    try:
        return loads(text)
    except Exception as e:  # the parser's message is not relayed: it can quote the file
        raise _incomplete(path, f"not TOML this helper can parse: {type(e).__name__}") from None


def _tables(node):
    """Every table in a parsed document."""
    if isinstance(node, dict):
        yield node
    if isinstance(node, (dict, list)):
        for child in node.values() if isinstance(node, dict) else node:
            yield from _tables(child)


def _strings(node):
    """Every string value in a parsed document."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, (dict, list)):
        for child in node.values() if isinstance(node, dict) else node:
            yield from _strings(child)


def _forms(path: str) -> tuple[str, str]:
    """A path as written and as its symlinks resolve; case-folded because macOS ignores case."""
    return os.path.normpath(path).casefold(), os.path.realpath(path).casefold()


def is_broker_path(path: str) -> bool:
    """Whether a path, or what its symlinks resolve to, is or lies under broker material."""
    protected = [*BROKER_ROOTS, *BROKER_CONFIGS]
    for config in BROKER_CONFIGS:
        text = _read_settings(config)
        for table in _tables(_parse_toml(config, text) if text is not None else {}):
            protected += [value for key, value in table.items()
                          if key in ("vault", "vault_realpath", "declarations")
                          and isinstance(value, str) and os.path.isabs(value)]
    given = _forms(path)
    return any(form == root or form.startswith(root + os.sep)
               for item in protected for root in _forms(item) for form in given)


def _named_paths(text: str, fill: dict[str, str]) -> list[str]:
    """The local paths a string could name, as a path or a provider URI and its query values."""
    prefix = _URI_PREFIX.match(text)
    main, _, query = text[prefix.end() if prefix else 0:].partition("?")
    parts = [urllib.parse.unquote(main.split("#")[0])]
    parts += [value for _, value in urllib.parse.parse_qsl(query)]
    found = []
    for part in parts:
        for key, value in fill.items():
            part = part.replace("{" + key + "}", value)
        part = os.path.expanduser(part.split("{")[0])  # an unfilled placeholder: check the prefix
        if part and "\0" not in part and len(part) < 65536:
            found.append(part)
    return found


_AGE_RECIPIENT = re.compile(r"\bage1[0-9a-z]{20,}")
# Settings that choose who a new SOPS file is encrypted to: provider URI name, environment name.
_KEY_SETTINGS = (("age_recipients", "SOPS_AGE_RECIPIENTS"), ("kms_arn", "SOPS_KMS_ARN"),
                 ("pgp_fp", "SOPS_PGP_FP"), ("gcp_kms_ids", "SOPS_GCP_KMS_IDS"),
                 ("azure_keyvault_urls", "SOPS_AZURE_KEYVAULT_URLS"),
                 ("huawei_kms_ids", "SOPS_HUAWEICLOUD_KMS_IDS"), ("", "SOPS_VAULT_URIS"))
# Candidates for a recipient SOPS could encrypt to: age (native or plugin) and SSH.
_AGE_TOKEN = re.compile(r"\bage1[0-9a-z+._-]{20,}")
_SSH_RECIPIENT = re.compile(r"\bssh-(?:ed25519|rsa) AAAA[A-Za-z0-9+/]{40}")
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# The other key types a SOPS rule can name, as a YAML or JSON mapping key.
_RULE_KEY = re.compile(
    r"""(?:^[ \t-]*|[{,][ \t]*)(?P<key>["']?(?:kms|pgp|gcp_kms|azure_keyvault|hc_vault|"""
    r"""hc_vault_transit_uri|hckms)["']?[ \t]*:)""")
# Values that open something written on the following lines.
_CONTINUED = ("", "[", "|", "|-", "|+", ">", ">-", ">+")
# How much of one value is read: enough to tell whether there is one.
_VALUE_LIMIT = 200


def _age_checksum_holds(token: str) -> bool:
    """Whether an age1... token has a valid Bech32 checksum, so is not a placeholder."""
    prefix, _, data = token.rpartition("1")
    if len(token) > 5000 or len(data) < 6 or any(c not in _BECH32 for c in data):
        return False
    check = 1
    for value in ([ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
                  + [_BECH32.index(c) for c in data]):
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA,
                                         0x3D4233DD, 0x2A1462B3)):
            if top >> bit & 1:
                check ^= generator
    return check == 1


def _names_a_recipient(text: str) -> bool:
    return bool(_SSH_RECIPIENT.search(text)) or any(
        _age_checksum_holds(found.group().rstrip("+._-")) for found in _AGE_TOKEN.finditer(text))


def _says_something(value: str) -> bool:
    """Whether a YAML or JSON value is more than punctuation, tags and null."""
    bare = re.sub(r"!\S*", "", value).strip(" \t[]{}'\"|>+-~,")
    return bare not in ("", "null", "Null", "NULL")


def _flow_mapping_says_something(rest: str) -> bool:
    """Whether `{...}` or `[{...}` opening a value gives any entry a value."""
    opened = re.match(r"[\[ \t]*\{([^{}]*)", rest)
    return bool(opened) and any(_says_something(entry.partition(":")[2])
                                for entry in opened.group(1).split(","))


def _block_line_says_something(line: str) -> bool:
    """Whether a line under a key gives a value; `name: ''` does not."""
    text = line.lstrip()[:_VALUE_LIMIT]
    _, colon, rest = text.partition(":")
    return _says_something(rest if colon and rest.strip() else text)


def _rules_name_a_key(text: str) -> bool:
    """Whether a SOPS rules file names any key a new file could be encrypted to.

    A shallow reading, not a YAML parser: it neither picks the rule that applies
    nor checks that a key works. Its time grows linearly with the file.
    """
    lines = [line for line in (re.sub(r"(^|[ \t])#.*", "", raw).rstrip()
                               for raw in text.splitlines()) if line]
    # For each line, whether the next one that is more than an opening bracket or
    # dash gives a value. Worked out in one backward pass.
    values, ahead = [], False
    for line in reversed(lines):
        values.append(ahead)
        if line.strip(" \t{[-"):
            ahead = _block_line_says_something(line)
    for line, following, nested_says in zip(lines, [*lines[1:], ""], reversed(values)):
        if _names_a_recipient(line):
            return True
        # Worked out once per line, however many keys the line holds.
        nested = following.lstrip()
        indent = len(following) - len(nested)
        for match in _RULE_KEY.finditer(line):
            rest = line[match.end():match.end() + _VALUE_LIMIT].lstrip()
            value = re.match(r"[^,{}]*", rest).group().rstrip()
            if _says_something(value) or _flow_mapping_says_something(rest):
                return True
            if re.sub(r"!\S*|[ \t]", "", value) not in _CONTINUED:
                continue
            # A block value: indented further, or a list at the key's own column.
            depth = indent - match.start("key")
            if nested_says and (depth > 0 or depth == 0 and nested.startswith("-")):
                return True
    return False


def _declares_cache(document: dict) -> bool:
    """Whether any provider alias in a parsed document has a cache policy."""
    return any(isinstance(alias, dict) and "cache" in alias
               for table in _tables(document) if isinstance(table.get("providers"), dict)
               for alias in table["providers"].values())


def _extended(source: str, document: dict) -> list[str]:
    """The manifests `source` extends, resolved exactly as the engine resolves them."""
    project = document.get("project")
    items = project.get("extends") if isinstance(project, dict) else None
    if items is None:
        return []
    if not isinstance(items, list) or not all(isinstance(i, str) and "\0" not in i
                                              for i in items):
        raise _ambiguous(f"`extends` in {source} is not a list of paths")
    here = os.path.dirname(source)  # relative to the file as named, not to a symlink's target
    return [os.path.join(here, i if i.endswith(".toml") else os.path.join(i, "secretspec.toml"))
            for i in items]


def inspect_configuration(dest: Destination) -> "tuple[str, str]":
    """A static check made before the engine opens anything: the manifest, what it extends, every
    path it or the user configuration mentions, and the engine's default file names. Refuses
    broker storage, any cache policy, and any document it cannot read and parse completely.
    Returns a fingerprint of the documents and the project name."""
    refused = PreflightError(
        "the destination reaches the managed broker's storage or declarations; use "
        "--destination managed for those", "broker_storage")

    def allow(path: str) -> str:
        if is_broker_path(path):
            raise refused
        return path

    leaf = os.path.dirname(dest.manifest)  # the engine resolves relative provider paths here
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    user_configs = [
        os.path.join(xdg if os.path.isabs(xdg) else os.path.expanduser("~/.config"),
                     "secretspec", "config.toml"),
        os.path.expanduser("~/Library/Application Support/secretspec/config.toml")]
    # (path, must exist, may extend); the manifest is taken first
    pending = [*((path, False, False) for path in user_configs), (dest.manifest, True, True)]
    seen: set = set()
    documents = []
    digest = hashlib.sha256()
    project = ""
    while pending:
        source, required, manifest = pending.pop()
        allow(source)
        text = _read_settings(source)
        if text is None:
            if required:
                raise _incomplete(source, "no such file")
            digest.update(repr((source, None)).encode("utf-8", "replace"))
            continue
        key = (os.path.realpath(source), os.path.realpath(os.path.dirname(source)), manifest)
        if key in seen:
            continue
        seen.add(key)
        digest.update(repr((source, key[0], text)).encode("utf-8", "replace"))
        document = _parse_toml(source, text)
        if _declares_cache(document):
            # The engine keeps an alias's cache route under --provider and reports only the
            # authoritative store, so `set` would also write somewhere nobody confirmed.
            raise PreflightError(
                f"{source} declares a provider cache, which would copy values to a second "
                "store; use a configuration without a cache policy", "cached_provider")
        if source == dest.manifest and not project:
            table = document.get("project")
            name = table.get("name") if isinstance(table, dict) else None
            project = name if isinstance(name, str) else ""
        documents.append((source, document))
        if manifest:
            pending += [(path, True, True) for path in _extended(source, document)]

    fill = {"profile": dest.profile, **({"project": project} if project else {})}
    for source, document in documents:
        for item in [*_strings(document), *_PROVIDER_DEFAULTS]:
            for part in _named_paths(item, fill):
                for base in {leaf, os.path.dirname(source)}:
                    allow(os.path.join(base, part))
    return digest.hexdigest(), project


def _broker_refused(what: str) -> PreflightError:
    return PreflightError(f"{what} reaches the managed broker's storage", "broker_storage")


class Route(NamedTuple):
    """Where a project or SOPS write will go, as established without any value."""
    uri: str
    fingerprint: str
    rules: str = ""  # the SOPS configuration file the engine would use
    recipients: tuple[str, ...] = ()  # candidates: age recipients written in it
    existing: tuple[str, ...] = ()  # age recipients written in an existing encrypted file
    target: str = ""  # the encrypted file
    exists: bool = False
    overrides: tuple[str, ...] = ()  # key settings from the provider URI or environment

    def lines(self) -> list[str]:
        public = re.sub(r"(?<=//)[^/@]*@", "", self.uri.split("?")[0].split("#")[0])
        shown = [f"Store: {public}"]
        if self.target:
            if self.exists:
                shown.append(
                    f"Existing encrypted file, which keeps its own recipients: {self.target}; "
                    f"age recipients written in it: {', '.join(self.existing) or 'none'}")
            else:
                shown.append(f"New encrypted file: {self.target}")
        if self.rules:
            shown.append(f"Encryption rules: {self.rules}; candidate age recipients written in it "
                         f"(comments included): {', '.join(self.recipients) or 'none'}")
        if self.overrides:
            shown.append("Key settings from the provider URI or environment, which SOPS can use "
                         f"for a new file instead of the rules: {'; '.join(self.overrides)}")
        if self.target:
            shown.append("Only age recipients are listed; other key types are not.")
        return shown


def _sops_rules(leaf: str, setting: "str | None") -> "tuple[str, str]":
    """The rules file the engine would hand to SOPS and its content, or two empty strings."""
    if setting:
        path = os.path.join(leaf, setting)
    else:
        directory = leaf
        while True:
            path = os.path.join(directory, ".sops.yaml")
            text = _read_settings(path)
            if text is not None:
                return path, text
            if os.path.dirname(directory) == directory:
                break
            directory = os.path.dirname(directory)
        path = os.environ.get("SOPS_CONFIG", "")
        if not path:
            return "", ""
        path = os.path.abspath(path)
    if is_broker_path(path):
        raise _broker_refused("the SOPS configuration")
    text = _read_settings(path)
    if text is None:
        raise _incomplete(path, "the named SOPS configuration does not exist")
    return path, text


def _route(dest: Destination, uri: str, fingerprint: str, project: str) -> Route:
    if dest.kind != "sops":
        return Route(uri, fingerprint)
    leaf = os.path.dirname(dest.manifest)
    path, _, query = uri[len("sops:"):].partition("?")
    path = path[2:] if path.startswith("//") else path
    path = re.sub(r"^[^/@]*@", "", path)  # the engine ignores user information
    path = path[len("localhost/"):] if path.startswith("localhost/") else path
    path = (path or "secrets.enc.yaml").replace("{profile}", dest.profile)
    if project:
        path = path.replace("{project}", project)
    if any(c in path for c in "{}%#\0") or path.startswith("~"):
        raise _ambiguous("the encrypted file's path cannot be determined from the store address")
    try:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, strict_parsing=bool(query))
    except ValueError:
        raise _ambiguous("the store address has settings this helper cannot read") from None
    params = dict(pairs)
    if len(params) != len(pairs):
        raise _ambiguous("the store address repeats a setting")

    overrides, hidden = [], []
    for setting, variable in _KEY_SETTINGS:
        value = params.get(setting) if setting else None
        value = os.environ.get(variable) if value is None else value
        if value:
            found = _AGE_RECIPIENT.findall(value) if variable == "SOPS_AGE_RECIPIENTS" else []
            overrides.append(f"{variable}={', '.join(found)}" if found else f"{variable} (set)")
            hidden.append((variable, value))

    target = os.path.join(leaf, path)
    if is_broker_path(target):
        raise _broker_refused("the encrypted file")
    content = _read_settings(target)
    rules, text = _sops_rules(leaf, params.get("sops_config"))
    if content is None and not (_rules_name_a_key(text) or any(
            _names_a_recipient(value) if variable == "SOPS_AGE_RECIPIENTS" else value.strip()
            for variable, value in hidden)):
        raise _ambiguous("no .sops.yaml rule or key setting names a key for a new encrypted file, "
                         "so nothing says who could read it")
    digest = hashlib.sha256(repr(
        (fingerprint, rules, os.path.realpath(rules) if rules else "", text, target,
         os.path.realpath(target), hidden)).encode("utf-8", "replace")).hexdigest()
    return Route(uri, digest, rules, tuple(sorted(set(_AGE_RECIPIENT.findall(text)))),
                 tuple(sorted(set(_AGE_RECIPIENT.findall(content or "")))), target,
                 content is not None, tuple(overrides))


class Destination(NamedTuple):
    kind: str = "managed"  # managed | project | sops
    manifest: str = ""
    profile: str = ""
    provider: str = ""
    explicit: bool = False

    def describe(self, local_path: bool = True) -> str:
        if self.kind == "managed":
            return "sudo-secretspec"
        what = "the SOPS/age share" if self.kind == "sops" else "the project store"
        where = f"manifest {self.manifest}, " if local_path else ""
        return f"{what} ({where}profile {self.profile}, provider {self.provider})"

    def as_dict(self) -> dict[str, str]:
        d = {"kind": self.kind}
        if self.kind != "managed":
            d.update(manifest=self.manifest, profile=self.profile, provider=self.provider)
        return d


def _guard_refused(message, code="guarded_sops_unverified"):
    return PreflightError(message, code)


def _guard_directory(path):
    """Check replacement permissions up to the root, including on sticky directories."""
    if path.resolve(strict=True) != path:
        raise _guard_refused("Guarded paths must be absolute and cannot traverse symlinks.")
    private = False
    for directory in reversed((path, *path.parents)):
        info = directory.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or (not private and info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
            raise _guard_refused("A guarded path has a directory another user can replace.")
        if info.st_uid == os.geteuid() and not info.st_mode & 0o077:
            private = True


def _guard_read(path, label, *, private=False, limit=SETTINGS_LIMIT):
    try:
        _guard_directory(path.parent)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise _guard_refused(f"The guarded {label} does not exist.") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022
                or (private and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise _guard_refused(f"The {label} is not a trusted regular file.")
        content = stream.read(limit + 1)
    if len(content) > limit:
        raise _guard_refused(f"The {label} exceeds the guarded size limit.")
    return content


def _guard_static_elf(binary):
    """Qualify only native 64-bit ELF without a dynamic linker or dependency table."""
    architectures = {"x86_64": 62, "aarch64": 183}
    try:
        header = struct.unpack_from("<16sHHIQQQIHHHHHH", binary)
        offset, width, count = header[5], header[9], header[10]
        return (binary.startswith(b"\x7fELF\x02\x01\x01") and header[1] == 2
                and header[2] == architectures.get(os.uname().machine)
                and width == 56 and 0 < count < 128 and offset >= 64
                and offset + width * count <= len(binary)
                and all(struct.unpack_from("<I", binary, pos)[0] not in (2, 3)
                        for pos in range(offset, offset + width * count, width)))
    except struct.error:
        return False


def _guard_recipients(entries):
    for entry in entries:
        if not isinstance(entry, str):
            raise _guard_refused("Expected native X25519 or native hybrid age recipients.")
        prefix, _, data = entry.rpartition("1")
        length, padding = {"age": (58, 4), "age1pq": (1952, 2)}.get(prefix, (0, 0))
        if (not length or len(data) != length or not _age_checksum_holds(entry)
                or _BECH32.index(data[-7]) & ((1 << padding) - 1)):
            raise _guard_refused("Expected native X25519 or native hybrid age recipients.")
    if not entries or len(set(entries)) != len(entries):
        raise _guard_refused("Expected a nonempty list of distinct approved recipients.")
    return frozenset(entries)


def _guard_json(source):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise _guard_refused("Guarded SOPS JSON has a duplicate field.")
        return result

    return json.loads(source, object_pairs_hook=unique)


def _guard_envelope(content):
    document = _guard_json(content)
    meta = document.get("sops") if isinstance(document, dict) else None
    if not isinstance(meta, dict) or not isinstance(meta.get("age"), list):
        raise _guard_refused("Expected an existing SOPS JSON envelope with age recipients.")
    for field, value in meta.items():
        if field in {"age", "mac", "lastmodified", "version"}:
            continue
        if field == "unencrypted_suffix" and value == "_unencrypted":
            continue
        if field in {"kms", "gcp_kms", "azure_kv", "hc_vault", "pgp"} and value == []:
            continue
        raise _guard_refused("Guarded SOPS does not support extra key types, key groups or selectors.")
    entries = meta["age"]
    if any(not isinstance(entry, dict) or set(entry) != {"recipient", "enc"}
           or not isinstance(entry["enc"], str) or not entry["enc"] for entry in entries):
        raise _guard_refused("Expected complete SOPS age wraps.")
    return _guard_recipients([entry["recipient"] for entry in entries]), document


def _guard_manifest(dest, manifest, names):
    document = _parse_toml(dest.manifest, manifest.decode("utf-8"))
    project = document.get("project")
    if (set(document) != {"project", "providers", "profiles"} or not isinstance(project, dict)
            or set(project) - {"name", "revision", "description"}
            or not isinstance(project.get("name"), str) or not _PLAIN_NAME.fullmatch(project["name"])):
        raise _guard_refused("Guarded SOPS requires a named project without extensions or overrides.")
    providers, profiles = document["providers"], document["profiles"]
    if not isinstance(providers, dict) or set(providers) != {dest.provider}:
        raise _guard_refused("Guarded SOPS needs one direct provider alias.")
    uri = providers[dest.provider]
    if not isinstance(uri, str):
        raise _guard_refused("Guarded SOPS needs a direct SOPS URI without cache or alias settings.")
    path, _, query = uri.partition("?")
    expanded = path.replace("{project}", project["name"]).replace("{profile}", dest.profile)
    if (not re.fullmatch(r"sops://(?:[A-Za-z0-9_][A-Za-z0-9_-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.json", expanded)
            or query not in {"sops_config=.sops.yaml", "sops_config=.sops.yaml&format=json",
                              "format=json&sops_config=.sops.yaml"}):
        raise _guard_refused("Guarded SOPS needs a relative JSON URI with sops_config=.sops.yaml.")
    selected = profiles.get(dest.profile) if isinstance(profiles, dict) else None
    if not isinstance(selected, dict):
        raise _guard_refused("Guarded SOPS needs the requested profile declared in the manifest.")
    missing = []
    for name in names:
        if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
                or name == "sops" or name.endswith("_unencrypted")):
            raise _guard_refused("Guarded SOPS needs top-level encrypted credential names.")
        secret = selected.get(name)
        if (not isinstance(secret, dict) or set(secret) - {"description", "required", "providers"}
                or secret.get("providers") != [dest.provider]):
            missing.append(name)
    if missing:
        raise PreflightError("Requested names are not declared directly for the guarded alias: "
                             + ", ".join(missing), "not_declared", tuple(missing))
    return project["name"], uri, expanded.removeprefix("sops://")


class _GuardedFiles(NamedTuple):
    route: Route
    manifest: bytes
    rules: bytes
    approvals: bytes
    ciphertext: bytes
    parent: tuple[int, int]


def _guard_independent_paths(share, paths):
    share = share.resolve(strict=True)
    checkouts = (share, *(parent for parent in share.parents if os.path.lexists(parent / ".git")))
    for path in paths:
        resolved = path.resolve(strict=True) if path.is_absolute() else path
        if (not path.is_absolute()
                or any(resolved.is_relative_to(root) or path.is_relative_to(root) for root in checkouts)
                or is_broker_path(str(path))):
            raise _guard_refused("Keep the approvals, identity and SOPS binary at absolute paths "
                                 "outside the share and all enclosing checkouts.")


class GuardedSops:
    """One existing age-only SOPS JSON file and a confirmed input snapshot."""

    def __init__(self, dest, args, names, resources):
        self.dest = dest
        self.names = names
        self.manifest = Path(dest.manifest)
        self.share = self.manifest.parent
        self.approval = Path(args.approved_recipients)
        identity = Path(os.environ.get("SOPS_AGE_KEY_FILE", ""))
        binary = Path(args.sops_binary)
        if sys.platform != "linux" or os.geteuid() == 0:
            raise _guard_refused("Guarded SOPS currently needs an unprivileged Linux process.")
        if any((key.startswith("SOPS_") and key != "SOPS_AGE_KEY_FILE")
               or key.startswith(("LD_", "DYLD_", "AGE_")) or key == "AGEDEBUG"
               for key in os.environ):
            raise _guard_refused("Clear SOPS, age and loader overrides except SOPS_AGE_KEY_FILE.")
        _guard_independent_paths(self.share, (self.approval, identity, binary))
        _guard_directory(Path("/tmp"))
        private = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="secrets-collect-", dir="/tmp")))
        key = _guard_read(identity, "age identity", private=True).decode("ascii")
        records = [line for line in key.splitlines() if line and not line.startswith("#")]
        if (len(records) != 1 or not re.fullmatch(r"AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+", records[0])
                or not _age_checksum_holds(records[0].lower())):
            raise _guard_refused("Guarded SOPS needs a private file with one native age identity.")
        key_copy = private / "identity"
        key_copy.touch(mode=0o600)
        key_copy.write_text(records[0] + "\n", encoding="ascii")
        raw = _guard_read(binary, "SOPS executable", limit=128 * 1024 * 1024)
        if (hashlib.sha256(raw).hexdigest() != args.sops_sha256 or not _guard_static_elf(raw)):
            raise _guard_refused("The SOPS executable digest or native static Linux format did not match.")
        self.binary = private / "sops"
        self.binary.write_bytes(raw)
        self.binary.chmod(0o700)
        self.env = {"HOME": str(private), "XDG_CONFIG_HOME": str(private), "PATH": str(private),
                    "TMPDIR": str(private), "LC_ALL": "C", "SOPS_AGE_KEY_FILE": str(key_copy)}
        version = self._sops("version", "--version", directory=private)
        if version.splitlines()[:1] != [b"sops 3.13.3"]:
            raise _guard_refused("Guarded mode is qualified for SOPS 3.13.3.")
        self.expected = self._read()
        with tempfile.TemporaryDirectory(dir=private) as temp:
            stage, relative = self._stage(Path(temp), self.expected)
            self._sops("decrypt", "--config", ".sops.yaml", "decrypt", relative, directory=stage, output=False)
        self.recheck()

    def _sops(self, operation, *args, directory, value=None, output=True):
        proc = subprocess.run([self.binary, "--disable-version-check", *args], cwd=directory,
                              env=self.env, input=value if value is not None else b"",
                              stdout=subprocess.PIPE if output else subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30)
        if proc.returncode:
            raise _guard_refused(f"Guarded SOPS {operation} failed (exit {proc.returncode}).")
        return proc.stdout

    def _read(self):
        if is_broker_path(str(self.manifest)):
            raise _guard_refused("The guarded manifest reaches managed broker storage.", "broker_storage")
        manifest = _guard_read(self.manifest, "manifest")
        project, uri, relative = _guard_manifest(self.dest, manifest, self.names)
        target, rules = self.share / relative, self.share / ".sops.yaml"
        for path in (target, rules):
            if is_broker_path(str(path)):
                raise _guard_refused("The guarded route reaches managed broker storage.", "broker_storage")
        approvals = _guard_read(self.approval, "approval list")
        approved = _guard_recipients(approvals.decode("ascii").splitlines())
        rule = _guard_read(rules, "exact-path rules")
        lines = [line for line in rule.decode("ascii").splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        exact = relative.replace(".", r"\.")
        if (len(lines) != 3 or lines[:2] != ["creation_rules:", f"  - path_regex: '^{exact}$'"]):
            raise _guard_refused("Guarded SOPS needs one exact-path age-only creation rule.")
        age = re.fullmatch(r"    age: '([^']+)'", lines[2])
        if not age or _guard_recipients([key.strip(" ") for key in age[1].split(",")]) != approved:
            raise _guard_refused("The creation rule readers differ from the approved readers.")
        ciphertext = _guard_read(target, "encrypted target")
        readers, _ = _guard_envelope(ciphertext)
        if readers != approved:
            raise _guard_refused("The encrypted file readers differ from the approved readers.")
        route = _route(self.dest, uri, hashlib.sha256(manifest).hexdigest(), project)
        if route.target != str(target) or route.rules != str(rules) or not route.exists or route.overrides:
            raise _guard_refused("The collector resolved a different or unsupported SOPS route.")
        verified = tuple(sorted(approved))
        route = route._replace(recipients=verified, existing=verified)
        parent = target.parent.stat()
        return _GuardedFiles(route, manifest, rule, approvals, ciphertext, (parent.st_dev, parent.st_ino))

    def _stage(self, stage, snapshot):
        relative = Path(snapshot.route.target).relative_to(self.share)
        target = stage / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.touch(mode=0o600, exist_ok=False)
        target.write_bytes(snapshot.ciphertext)
        exact = relative.as_posix().replace(".", r"\.")
        readers = ",".join(snapshot.approvals.decode("ascii").splitlines())
        (stage / ".sops.yaml").write_text(f"creation_rules:\n  - path_regex: '^{exact}$'\n"
                                         f"    age: '{readers}'\n", encoding="ascii")
        return stage, relative

    def recheck(self):
        if self._read() != self.expected:
            raise _guard_refused("The confirmed guarded inputs changed. Recheck them and start again.",
                                 "guarded_sops_changed")
        return self.expected.route

    def lines(self):
        route = self.expected.route
        readers = self.expected.approvals.splitlines()
        pq = sum(key.startswith(b"age1pq1") for key in readers)
        return [f"Guarded encrypted file: {route.target}", f"Exact-path rule: {route.rules}",
                f"Approved readers: {len(readers) - pq} X25519, {pq} native hybrid PQ."]

    def store(self, name, value, receipt=None):
        target = Path(self.expected.route.target)
        published = False
        try:
            fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise _guard_refused("Another guarded writer holds the target lock.") from None
                info = os.fstat(fd)
                if (info.st_dev, info.st_ino) != self.expected.parent:
                    raise _guard_refused("The guarded target directory changed.")
                self.recheck()
                approved = _guard_recipients(self.expected.approvals.decode("ascii").splitlines())
                with tempfile.TemporaryDirectory(prefix=".secrets-collect-", dir=target.parent) as temp:
                    stage, relative = self._stage(Path(temp), self.expected)
                    staged = stage / relative
                    # Rotate in private staging before handing the value to SOPS.
                    # The replacement wraps use the approved age recipient strings.
                    self._sops("rotation", "--config", ".sops.yaml", "rotate", "--in-place", relative,
                               directory=stage, output=False)
                    rotated, rotated_doc = _guard_envelope(_guard_read(staged, "rotated file"))
                    old_wraps = {entry["enc"] for entry in _guard_json(self.expected.ciphertext)["sops"]["age"]}
                    new_wraps = {entry["enc"] for entry in rotated_doc["sops"]["age"]}
                    if rotated != approved or old_wraps & new_wraps:
                        raise _guard_refused("Rotation did not replace all wraps for the approved readers.")
                    self._sops("write", "--config", ".sops.yaml", "set", "--value-stdin", relative,
                               f'["{name}"]', directory=stage, value=json.dumps(value).encode("utf-8"), output=False)
                    content = _guard_read(staged, "staged write")
                    readers, document = _guard_envelope(content)
                    encrypted = document.get(name)
                    if (readers != approved or document["sops"]["age"] != rotated_doc["sops"]["age"]
                            or not isinstance(encrypted, str) or not encrypted.startswith("ENC[")):
                        raise _guard_refused("The staged write failed its encryption or reader check.")
                    clear = self._sops("staged recheck", "--config", ".sops.yaml", "decrypt", relative, directory=stage)
                    decoded = _guard_json(clear)
                    if not isinstance(decoded, dict) or decoded.get(name) != value:
                        raise _guard_refused("The staged write did not verify.")
                    staged.chmod(0o600)
                    with staged.open("rb") as stream:
                        os.fsync(stream.fileno())
                    self.recheck()
                    if receipt:
                        receipt.check_directory()
                    os.replace(staged, target.name, dst_dir_fd=fd)
                    published = True
                    os.fsync(fd)
                    self.expected = self.expected._replace(ciphertext=content)
            finally:
                os.close(fd)
        except (PreflightError, OSError, ValueError, subprocess.TimeoutExpired) as error:
            detail = str(error) if isinstance(error, PreflightError) else "Guarded SOPS could not finish the write."
            raise StoreError(detail, unknown=published) from None
        return False


class Receipt:
    """A private JSON record of names and statuses for the requester. Never holds a value."""

    def __init__(self, path: str, data: dict) -> None:
        self.path = path
        self.data = data
        self.failed = False  # an update could not be written; the file on disk is stale

    @classmethod
    def create(cls, path: str, data: dict) -> "Receipt":
        """Create a NEW file in a directory only this user can write; raise ValueError otherwise.
        Refusing an existing path means a receipt is never a stale one from an earlier request."""
        if not os.path.isabs(path):
            raise ValueError("--receipt needs an absolute path")
        parent = os.path.dirname(path)
        try:
            st = os.stat(parent)
        except OSError:
            raise ValueError("the receipt's directory does not exist") from None
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError("the receipt's directory must be yours and not writable by others "
                             "(make one with `mktemp -d`)")
        receipt = cls(path, data)
        try:
            tmp = receipt._temp()
            try:
                os.link(tmp, path)  # atomic, and fails if anything is already there
            finally:
                os.unlink(tmp)
        except FileExistsError:
            raise ValueError("the receipt file already exists; use a new path") from None
        except OSError as e:
            raise ValueError(f"cannot create the receipt: {type(e).__name__}") from None
        return receipt

    def _temp(self) -> str:
        fd, tmp = tempfile.mkstemp(prefix=".receipt-", dir=os.path.dirname(self.path))  # 0600
        try:
            self._write_temp(fd)
        except BaseException:
            os.unlink(tmp)
            raise
        return tmp

    def _write_temp(self, fd):
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())

    def save(self) -> bool:
        """Replace the file durably; False (after a warning) when that could not be done."""
        try:
            tmp = self._temp()
            try:
                os.replace(tmp, self.path)
            except BaseException:
                os.unlink(tmp)
                raise
            directory = os.open(os.path.dirname(self.path), os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as e:
            self.failed = True
            print(f"  WARNING: could not update the receipt ({type(e).__name__})", file=sys.stderr)
        else:
            self.failed = False
        return not self.failed


class GuardedReceipt(Receipt):
    """Durable updates are relative to the originally verified directory."""

    def __init__(self, path, data, directory):
        super().__init__(path, data)
        self.parent = Path(os.path.dirname(path))
        self.name = os.path.basename(path)
        self.directory = directory
        self.last_trusted = []

    @classmethod
    def create(cls, path, data, resources):
        if not os.path.isabs(path) or os.path.basename(path) in {"", ".", ".."}:
            raise ValueError("--receipt needs an absolute path to a new file")
        try:
            parent = Path(os.path.dirname(path))
            _guard_directory(parent)
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            resources.callback(os.close, directory)
            receipt = cls(path, data, directory)
            receipt._commit(create=True)
        except FileExistsError:
            raise ValueError("the receipt file already exists; use a new path") from None
        except (OSError, PreflightError):
            raise ValueError("cannot pin a private, trusted guarded receipt directory") from None
        return receipt

    def check_directory(self):
        if self.failed:
            raise OSError("The guarded receipt directory is no longer trusted.")
        try:
            _guard_directory(self.parent)
            pinned = os.fstat(self.directory)
            current = self.parent.lstat()
            if (pinned.st_uid == os.geteuid() and not pinned.st_mode & 0o022
                    and (pinned.st_dev, pinned.st_ino) == (current.st_dev, current.st_ino)):
                return
        except (OSError, PreflightError):
            pass
        if self.last_trusted:
            self._failed_update()
        raise OSError("The guarded receipt directory is no longer trusted.")

    def _commit(self, *, create=False):
        self.check_directory()
        temp = f".receipt-{secrets.token_hex(16)}"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self.directory)
        try:
            self._write_temp(fd)
            self.check_directory()
            if create:
                os.link(temp, self.name, src_dir_fd=self.directory, dst_dir_fd=self.directory,
                        follow_symlinks=False)
            else:
                os.replace(temp, self.name, src_dir_fd=self.directory, dst_dir_fd=self.directory)
                temp = None
        finally:
            if temp:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(temp, dir_fd=self.directory)
        os.fsync(self.directory)
        self.check_directory()
        self.last_trusted = [(entry["name"], entry["status"]) for entry in self.data["secrets"]]

    def _failed_update(self):
        if not self.failed:
            self.failed = True
            statuses = ", ".join(f"{name}={status}" for name, status in self.last_trusted)
            print("  WARNING: the guarded receipt could not be safely updated. "
                  f"Last trusted receipt statuses: {statuses}.", file=sys.stderr)

    def save(self):
        if not self.failed:
            try:
                self._commit()
            except OSError:
                self._failed_update()
        return not self.failed


class Progress:
    """What happened to each name. Mirrored into the receipt, when there is one, as it changes."""

    def __init__(self, names: list[str], dest: Destination) -> None:
        self.status = dict.fromkeys(names, "pending")
        self.dest = dest
        self.phase = "preflight"
        self.outcome = "in_progress"
        self.reason: str | None = None
        self.exit_code: int | None = None
        self.clipboard = "not_used"
        self.notification = "not_requested"
        self.receipt: Receipt | None = None
        self.warned: list[str] = []  # stored, but the engine printed a warning

    def as_dict(self) -> dict:
        return {
            "schema": RECEIPT_SCHEMA,
            "destination": self.dest.as_dict(),
            "phase": self.phase,
            "outcome": self.outcome,
            "reason": self.reason,
            "exit_code": self.exit_code,
            "clipboard": self.clipboard,
            "notification": self.notification,
            "secrets": [{"name": n, "status": s} for n, s in self.status.items()],
            **({"store_warnings": list(self.warned)} if self.warned else {}),
        }

    def save(self) -> bool:
        if not self.receipt:
            return True
        self.receipt.data = self.as_dict()
        return self.receipt.save()

    def finish(self, rc: int) -> None:
        """Settle the final outcome from the per-name statuses."""
        self.exit_code = rc
        if self.outcome != "preflight_ok":
            for name, status in self.status.items():
                if status == "pending":
                    self.status[name] = "not_stored"
        states = set(self.status.values())
        if self.outcome == "in_progress":
            if "unknown" in states:
                self.outcome = "unknown"
            elif states == {"stored"}:
                self.outcome = "stored"
            elif "stored" in states:
                self.outcome = "partial"
            else:
                self.outcome = "nothing_stored"
        if _clear_failed:
            self.clipboard = "not_cleared"
        elif _clear_done:
            self.clipboard = "cleared"
        elif self.clipboard == "may_hold_value":
            self.clipboard = "unchanged"


def ask(prompt: str, default: bool = False) -> bool:
    """A y/N prompt that treats EOF (piped input, closed stdin) as 'no' rather than crashing."""
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        print("  (no input available — taking that as 'no')")
        return default


def parse_spec(spec: str) -> tuple[str, str, int | None, str | None]:
    """'NAME=description[:length|:regex]' -> (name, description, length, regex)."""
    if "=" not in spec:
        raise SystemExit(f"bad --secret {spec!r}: expected NAME=description[:length]")
    name, rest = spec.split("=", 1)
    name = name.strip()
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        raise SystemExit(f"bad secret name {name!r}: use UPPER_SNAKE_CASE")
    length: int | None = None
    pattern: str | None = None
    desc = rest
    if ":" in rest:
        desc, tail = rest.rsplit(":", 1)
        tail = tail.strip()
        if tail.isdigit():
            length = int(tail)
        elif tail:
            pattern = tail
    if pattern:
        try:
            re.compile(pattern)
        except re.error as e:
            raise SystemExit(f"bad regex in --secret {name!r}: {e}") from None
    return name, desc.strip() or name, length, pattern


def _pb_env() -> dict[str, str]:
    """pbcopy and pbpaste both need this: an agent shell's LC_CTYPE=C mangles non-ASCII text."""
    return dict(os.environ, LC_CTYPE="UTF-8")


class Clipboard(NamedTuple):
    """The commands of one desktop's clipboard."""
    read: "tuple[str, ...]"
    write: "tuple[str, ...]"
    overwrite: str  # what a person runs to overwrite it; redirected so a captured shell returns
    # Linux: lists the types on offer, never the content. `write` then ends with the option that
    # takes the marker's type.
    types: "tuple[str, ...]" = ()


PASTEBOARD = Clipboard(("pbpaste",), ("pbcopy",), "printf cleared | pbcopy")
WAYLAND = Clipboard(("wl-paste", "--no-newline", "--type", "text"), ("wl-copy", "--type"),
                    "printf cleared | wl-copy >/dev/null 2>&1", ("wl-paste", "--list-types"))
XCLIP = Clipboard(("xclip", "-selection", "clipboard", "-out"),
                  ("xclip", "-selection", "clipboard", "-in", "-target"),
                  "printf cleared | xclip -selection clipboard >/dev/null 2>&1",
                  ("xclip", "-selection", "clipboard", "-out", "-target", "TARGETS"))


def clipboard_tool() -> "Clipboard | None":
    """pbpaste and pbcopy on macOS, and only there. Elsewhere the desktop session's own tool:
    wl-clipboard when WAYLAND_DISPLAY is set, else xclip when DISPLAY is set."""
    if PLATFORM == "darwin":
        tool = PASTEBOARD
    elif os.environ.get("WAYLAND_DISPLAY"):
        tool = WAYLAND
    elif os.environ.get("DISPLAY"):
        tool = XCLIP
    else:
        return None
    return tool if shutil.which(tool.read[0]) and shutil.which(tool.write[0]) else None


def overwrite_hint() -> str:
    tool = clipboard_tool()
    return f"`{tool.overwrite}`" if tool else "copy something harmless over it"


def _offered_types(tool: Clipboard) -> "list[str]":
    """Linux: the types the clipboard offers. This asks its owner for no content."""
    listing = subprocess.run(list(tool.types), stdin=subprocess.DEVNULL, capture_output=True,
                             check=True, timeout=CLIPBOARD_TIMEOUT, start_new_session=True)
    return listing.stdout.decode("utf-8", "replace").splitlines()


def read_clipboard(tool: Clipboard) -> bytes:
    """The clipboard's text, asked for at most once. On Linux the types are listed first: a
    sentinel this script left is known from its type name, so its content is not asked for."""
    mac = tool == PASTEBOARD
    if tool.types:
        for kind in _offered_types(tool):
            left = _MARKER.fullmatch(kind)
            if left:
                return sentinel_text(*left.groups()).encode("utf-8")
    return subprocess.run(list(tool.read), capture_output=True, check=True,
                          env=_pb_env() if mac else None,
                          timeout=None if mac else CLIPBOARD_TIMEOUT).stdout


class ClearUnverified(Exception):
    """The overwrite reported success, but the clipboard does not offer the sentinel's type."""


def _killable() -> None:
    """In the child only: the process a Linux tool leaves behind must not inherit blocked signals."""
    signal.pthread_sigmask(signal.SIG_UNBLOCK, _CANCEL_SIGNALS)


def _overwrite_selection(tool: Clipboard, name: str, at: str) -> None:
    """Linux. wl-copy and xclip leave a process behind that serves the selection. It can keep the
    caller's standard streams, so a pipe would never close: it gets none. It runs in its own
    session, so ending this run's process group leaves it. An exit status of 0 does not prove the
    selection changed owner (xclip can exit first), so the clipboard must offer the private type
    written here. Only the type list is read: if the overwrite did not happen, the value is still
    there, and it is not asked for again."""
    kind = f"{MARKER_TYPE};name={name};at={at}"
    subprocess.run([*tool.write, kind], input=sentinel_text(name, at).encode("utf-8"),
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
                   timeout=CLIPBOARD_TIMEOUT, start_new_session=True, preexec_fn=_killable)
    deadline = time.monotonic() + CONFIRM_WAIT
    while True:
        time.sleep(0.05)
        try:
            if kind in _offered_types(tool):
                return
        except subprocess.CalledProcessError:
            pass  # nothing is on offer, perhaps not yet
        if time.monotonic() >= deadline:
            raise ClearUnverified


def _ignore_cancel_signals() -> None:
    """SIG_IGN for SIGINT/SIGTERM/SIGHUP. A signal that already arrived is still tripped and
    would raise inside this very loop, so retry: once all three are ignored it is dropped."""
    for sig in sorted(_CANCEL_SIGNALS):
        while True:
            try:
                signal.signal(sig, signal.SIG_IGN)
                break
            except KeyboardInterrupt:
                continue


def _not_cleared(e: BaseException) -> None:
    global _clear_failed
    _clear_failed = True
    print(f"  WARNING: the clipboard was NOT cleared ({type(e).__name__}); "
          f"overwrite it yourself: {overwrite_hint()}", file=sys.stderr)


def clear_clipboard(name: str, tool: Clipboard) -> None:
    """Overwrite the clipboard with a sentinel naming the run that consumed the copy, so a later
    run cannot read this secret again and a loser of a lock race can say whom to re-collect."""
    global _clear_done
    at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    try:
        # A clipboard command implemented through a shell can reset its signal
        # mask. Keep the bounded overwrite outside the caller's process group.
        if tool == PASTEBOARD:
            subprocess.run(list(tool.write), input=sentinel_text(name, at), text=True,
                           check=True, capture_output=True, env=_pb_env(),
                           timeout=CLIPBOARD_TIMEOUT, start_new_session=True)
        else:
            _overwrite_selection(tool, name, at)
        _clear_done = True
    except Exception as e:  # noqa: BLE001
        _not_cleared(e)
    except BaseException as e:  # an interrupt that got through: still say so, then let it go on
        _not_cleared(e)
        raise


def lock_path() -> str:
    """Per user, not per TMPDIR: the clipboard is shared by every process of the login session,
    so two harnesses with different TMPDIRs must still meet at one lock. SECRETS_COLLECT_LOCK_DIR
    exists for the tests; nothing else sets it."""
    cache = ("Library", "Caches") if PLATFORM == "darwin" else (".cache",)
    d = os.environ.get("SECRETS_COLLECT_LOCK_DIR") or os.path.join(
        pwd.getpwuid(os.getuid()).pw_dir, *cache)
    os.makedirs(d, mode=0o700, exist_ok=True)
    return os.path.join(d, "secrets-collect.lock")


@contextlib.contextmanager
def clipboard_lock():
    """Per-user exclusive lock held from before the read until after the clear, so two parallel
    no-terminal runs cannot both read the same copy. Taken with LOCK_NB and retried for LOCK_WAIT
    seconds; a second run that cannot get it exits 1 rather than block without a word."""
    path = "(unknown)"
    try:
        path = lock_path()
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        print(f"  could not open the lock file {path}: {type(e).__name__}", file=sys.stderr)
        raise SystemExit(1)
    try:
        deadline = time.monotonic() + LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    print("  another secrets-collect run holds the clipboard lock; "
                          "wait for it to finish and run this one again", file=sys.stderr)
                    raise SystemExit(1)
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)  # closing releases the flock


def read_and_clear(name: str, tool: Clipboard) -> bytes:
    """Read once, then overwrite the clipboard in a finally, so an interrupt right after the read
    still clears. A read that failed or timed out returned nothing, and a sentinel holds nothing
    secret (and names the run that really consumed the copy), so both leave the clipboard alone.
    SIGINT, SIGTERM and SIGHUP are blocked while the overwrite runs (and it has its own session,
    so a group signal cannot reach it); a signal that arrived meanwhile is delivered right after."""
    leave = False
    try:
        data = read_clipboard(tool)
        leave = is_sentinel(data.decode("utf-8", "replace").strip())
        return data
    except (subprocess.SubprocessError, OSError):
        leave = True
        raise
    finally:
        if not leave:
            old = signal.pthread_sigmask(signal.SIG_BLOCK, _CANCEL_SIGNALS)
            try:
                clear_clipboard(name, tool)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old)


def read_value(label: str, from_clipboard: bool, no_wait: bool = False, name: str = "?") -> str:
    """One value, hidden if from the terminal. Retries on an empty read.

    no_wait (clipboard, no terminal): read the clipboard once, no Enter wait, no retry -- the
    clipboard cannot change, so an empty read or a retry would only loop forever -- and
    overwrite the clipboard at once. Error text never carries clipboard bytes."""
    while True:
        if from_clipboard:
            try:
                tool = clipboard_tool()
                if no_wait:
                    print(f"  Reading {label} from the clipboard (no terminal, no wait).")
                    with clipboard_lock():
                        data = read_and_clear(name, tool)
                else:
                    print(f"  Copy {label} to the clipboard, then press Enter.")
                    input("  [Enter when copied] ")
                    data = read_clipboard(tool)
                try:
                    raw = data.decode("utf-8")
                except UnicodeDecodeError:
                    print("  the clipboard is not valid UTF-8 text", file=sys.stderr)
                    if no_wait:
                        raise SystemExit(1)
                    continue
            except EOFError:
                print("  no input available — aborting rather than guessing", file=sys.stderr)
                raise SystemExit(1)
            except Exception as e:  # noqa: BLE001
                print(f"  could not read the clipboard: {type(e).__name__}", file=sys.stderr)
                if no_wait:
                    raise SystemExit(1)
                continue
        else:
            try:
                raw = getpass.getpass(f"  {label}: ")
            except EOFError:
                print("  no input available — aborting rather than guessing", file=sys.stderr)
                raise SystemExit(1)
        value = raw.strip()
        if value:
            return value
        if no_wait:
            print("  the clipboard is empty — aborting, nothing stored", file=sys.stderr)
            raise SystemExit(1)
        print("  empty — try again (Ctrl-C to abort)")


def check(value: str, length: int | None, pattern: str | None, literal: bool,
          no_wait: bool = False) -> str | None:
    """Return an error string, or None if acceptable.

    A length mismatch warns (asks) interactively; with no_wait there is nobody to ask and the
    length is the freshness check, so it blocks."""
    if pattern and not re.fullmatch(pattern, value):
        return f"does not match the required pattern {pattern!r}"
    if not literal:
        # API keys are alphanumeric (plus - and _); punctuation is the signature of a mis-copied
        # UI rendering — a masked box or a copied label — which passes a length check and is not a key.
        if not re.fullmatch(r"[A-Za-z0-9_\-]+", value):
            return "does not match the expected token format; check the input source"
    if length is not None and len(value) != length:
        if no_wait:
            return f"the value's length differs; the expected length is {length} (stale clipboard?)"
        print(f"  ⚠ the value's length differs; the expected length is {length}.")
        print("    Not necessarily wrong, but check you copied the whole value.")
        if not ask("    Use it anyway? [y/N] "):
            return "not confirmed by the operator"
    return None


def safe_detail(text: str, values: list[str]) -> str:
    """A child's error text, withheld whole if it repeats any 8-character run of a submitted
    value (all of a shorter one). It cannot catch a re-encoded value."""
    for value in values:
        width = min(len(value), 8)
        if width and any(value[i:i + width] in text for i in range(len(value) - width + 1)):
            return "(error text withheld: it repeated part of a submitted value)"
    return text


def _engine_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SECRETSPEC_ENV}


def _engine_args(dest: Destination, reason: str) -> list[str]:
    return ["--file", dest.manifest, "--profile", dest.profile, "--provider", dest.provider,
            "--reason", reason]


def _query(argv: list[str], env: dict[str, str] | None) -> "subprocess.CompletedProcess[str]":
    """A value-free preflight command: no input, bounded, output captured."""
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                              encoding="utf-8", errors="replace", timeout=PREFLIGHT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PreflightError(f"could not run {argv[0]}: {type(e).__name__}",
                             "destination_check_failed") from None


def preflight(dest: Destination, names: list[str], reason: str,
              declaring: bool) -> "Route | None":
    """Check, without any value, that the destination answers and declares every name."""
    client = "sudo-secretspec" if dest.kind == "managed" else "secretspec"
    if not shutil.which(client):
        raise PreflightError(f"{client} is not on PATH", "client_missing")
    if dest.kind == "managed":
        proc = _query([client, "schema", "--reason", reason], None)
        try:
            if proc.returncode != 0:
                raise ValueError
            declared = set(json.loads(proc.stdout)["properties"])
        except (ValueError, KeyError, TypeError):
            raise PreflightError(
                f"the broker did not report its declared names (exit {proc.returncode}): "
                f"{proc.stderr.strip()[:500]}", "destination_check_failed") from None
    else:
        fingerprint, project = inspect_configuration(dest)
        proc = _query([client, "check", "--json", *_engine_args(dest, reason)], _engine_env())
        # Exit 1 with a report only means a required secret is missing.
        try:
            report = json.loads(proc.stdout)
            declared = {entry["name"] for entry in report["secrets"]}
            profile, uri = report["profile"], report["provider"]
        except (ValueError, KeyError, TypeError):
            # Standard error is not relayed: it can quote a line of a stored file.
            raise PreflightError(
                f"the destination check failed (exit {proc.returncode}). Check the manifest, "
                "profile, provider alias and identity; run `secretspec check --json` with the "
                "same flags in your own terminal for the reason",
                "destination_check_failed") from None
        if profile != dest.profile:
            raise PreflightError("the engine reported a different profile", "wrong_destination")
        fill = {"profile": dest.profile, **({"project": project} if project else {})}
        if any(is_broker_path(os.path.join(os.path.dirname(dest.manifest), part))
               for part in _named_paths(str(uri), fill)):
            raise PreflightError("the provider resolves to the managed broker's storage",
                                 "broker_storage")
        if dest.kind == "sops" and not str(uri).startswith("sops:"):
            raise PreflightError(f"provider {dest.provider} is not a sops:// store",
                                 "wrong_destination")
    missing = tuple(n for n in names if n not in declared)
    if missing and not declaring:
        raise PreflightError(f"not declared in the destination: {', '.join(missing)}",
                             "not_declared", missing)
    return None if dest.kind == "managed" else _route(dest, str(uri), fingerprint, project)


def store(name: str, value: str, reason: str, dest: Destination = Destination()) -> bool:
    """Store one value on stdin, never argv. True when a successful write came with a warning."""
    managed = dest.kind == "managed"
    argv = (["sudo-secretspec", "set", name, "--reason", reason] if managed
            else ["secretspec", "set", name, *_engine_args(dest, reason)])
    try:
        proc = subprocess.run(
            argv, input=value.encode("utf-8"), capture_output=True,
            env=None if managed else _engine_env(),
            timeout=None if managed else STORE_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        raise StoreError(f"UNKNOWN whether {name} was stored: the store command timed out",
                         unknown=True) from None
    except (OSError, UnicodeError) as e:
        raise StoreError(f"FAILED to store {name}: {type(e).__name__}") from None
    err = proc.stderr.decode("utf-8", "replace")
    if not managed:
        for line in err.splitlines():  # the engine's destination preview: a path and a selector
            if line.startswith("  target: "):
                print(safe_detail(line, [value]))
    if proc.returncode == 0:
        return not managed and any(re.search(r"(?i)\bwarning\b|\u26a0", line)
                                   for line in err.splitlines()
                                   if not line.startswith("  target: "))
    unknown = proc.returncode < 0 or (managed and proc.returncode in BROKER_UNKNOWN)
    head = (f"UNKNOWN whether {name} was stored" if unknown else f"FAILED to store {name}")
    if not managed:
        raise StoreError(f"{head} (exit {proc.returncode}); the error text is withheld because it "
                         "can quote stored data", unknown=unknown)
    msg = err.strip()
    hint = ""
    if "not defined in profile" in msg:
        hint = (" — declare the name first (`sudo-secretspec add NAME --optional "
                "--reason R`) or re-run with --declare")
    raise StoreError(f"{head}: {safe_detail(msg, [value])}{hint}", unknown=unknown)


def declare(name: str, desc: str, reason: str) -> bool:
    """Declare a name in the runtime manifest unless it is already declared.

    'already declared' is not an error here: the script is told to make the
    names exist, not to know whether an agent (or an earlier run) declared them
    already. Declares --optional so `check` stays green on hosts that never set
    the value. Returns True when it added a declaration, False when the name was
    already declared. `add` takes no value, so stdin is DEVNULL, never the value.
    """
    try:
        proc = subprocess.run(
            ["sudo-secretspec", "add", name, "--description", desc,
             "--optional", "--reason", reason],
            text=True, capture_output=True, stdin=subprocess.DEVNULL,
        )
    except OSError as e:
        raise StoreError(f"FAILED to declare {name}: {type(e).__name__}") from None
    if proc.returncode != 0:
        if "already declared" in proc.stderr:
            return False
        raise StoreError(f"FAILED to declare {name}: {proc.stderr.strip()}")
    return True


def report_partial(stored: list[str], rest: list[str], unknown: str | None = None) -> None:
    """The store loop is not atomic; say exactly what was and was not stored."""
    msg = f"stored=[{', '.join(stored)}] not_stored=[{', '.join(rest)}]"
    if unknown:
        msg += f" unknown=[{unknown}] (in flight)"
    print(f"PARTIAL STORE: {msg}" if stored or unknown else f"nothing was stored: {msg}",
          file=sys.stderr)


def notify(command: str, role: str, progress: Progress, reason: str) -> bool:
    """Tell another party names and statuses. Best-effort: a failure here changes no store."""
    dest = progress.dest
    stored = [n for n, s in progress.status.items() if s == "stored"]
    client = "sudo-secretspec" if dest.kind == "managed" else "secretspec"
    if len(stored) == len(progress.status):
        body = [f"Values stored in {dest.describe(local_path=False)} ({reason}).", "",
                f"Names only — use them with `{client} run`, never `get`:", ""]
        body += [f"  {n}" for n in stored]
    else:
        body = [f"INCOMPLETE store in {dest.describe(local_path=False)} ({reason}).", "",
                "Names and statuses only. Re-collect a name that is not stored; verify an "
                "unknown one first:", ""]
        body += [f"  {n} {'not_stored' if s == 'pending' else s}"
                 for n, s in progress.status.items()]
    try:
        proc = subprocess.run([command, role], input="\n".join(body) + "\n", text=True,
                              encoding="utf-8", errors="replace", capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        why = type(e).__name__
    else:
        if proc.returncode == 0:
            print(f"  notified {role}")
            return True
        why = f"exit {proc.returncode}"
    print(f"  could NOT notify {role} ({why})", file=sys.stderr)
    print("  Notification failed; give the requester the names and statuses above or the "
          "receipt.", file=sys.stderr)
    if len(stored) == len(progress.status):
        print("  The values ARE stored.", file=sys.stderr)
    return False


def send_notice(command: str, role: str, progress: Progress, reason: str) -> None:
    progress.notification = "unknown"
    progress.save()
    progress.notification = "sent" if notify(command, role, progress, reason) else "failed"


def refusal(a: argparse.Namespace, tty: bool) -> str | None:
    """Why the destination options are unusable, or None. Nothing has been read yet."""
    guard_flags = (a.approved_recipients, a.sops_binary, a.sops_sha256)
    if any(flag is not None for flag in guard_flags):
        if not all(guard_flags) or a.destination != "sops":
            return ("--approved-recipients, --sops-binary and --sops-sha256 must be used together "
                    "with --destination sops")
        if a.clipboard or a.notify_to or a.declare:
            return "guarded SOPS supports hidden terminal input without clipboard, notification or declaration"
    extras = [flag for flag, given in (("--manifest", a.manifest), ("--profile", a.profile),
                                       ("--provider", a.provider), ("--preflight", a.preflight),
                                       ("--receipt", a.receipt)) if given is not None
              and given is not False]
    if a.destination is None:
        if extras:
            return (f"{', '.join(extras)} needs an explicit --destination "
                    "(managed, project or sops)")
        return None
    selectors = (a.manifest, a.profile, a.provider)
    if a.destination == "managed":
        if any(v is not None for v in selectors):
            return "--destination managed takes no --manifest, --profile or --provider"
    else:
        if not all(selectors):
            return f"--destination {a.destination} needs --manifest, --profile and --provider"
        if not os.path.isabs(a.manifest) or not os.path.isfile(a.manifest):
            return "--manifest must be the absolute path of an existing secretspec.toml"
        if not (_PLAIN_NAME.fullmatch(a.profile) and _PLAIN_NAME.fullmatch(a.provider)):
            return "--profile and --provider take names (a provider alias, not a URI)"
        if a.declare:
            return ("--declare is for the managed broker; declare project names in the manifest "
                    "through its own review")
    if a.preflight:
        return None
    if a.clipboard and not a.yes:
        return ("with --destination, --clipboard needs --yes: that mode takes one fresh copy and "
                "clears the clipboard")
    if not a.clipboard and not tty:
        return ("typed input needs the person's own terminal; use --clipboard --yes after they "
                "say the value is copied")
    return None


def main() -> int:
    global _clear_failed, _clear_done
    _clear_failed = _clear_done = False  # in-process callers (tests) run main more than once
    ap = argparse.ArgumentParser(description="Collect and store secret values (see the module docstring).")
    ap.add_argument("--secret", action="append", required=True, metavar="NAME=DESC[:LEN]",
                    help="repeatable; LEN is the expected character count (warns on mismatch; "
                         "REQUIRED, with a mismatch aborting, under --clipboard --yes)")
    ap.add_argument("--reason", default="store values supplied by the operator",
                    help="the reason recorded in the audit ledger")
    ap.add_argument("--notify-to", metavar="ROLE",
                    help="send the stored names to ROLE through the executable named by "
                         "SECRETS_COLLECT_NOTIFIER")
    ap.add_argument("--literal", action="store_true",
                    help="values are not API keys (no alphanumeric check) — endpoints, URLs only; "
                         "an agent must not use it for a key, except one whose alphabet includes "
                         "/+=, with :LEN still required")
    ap.add_argument("--dry-run", action="store_true",
                    help="validate but store nothing and notify nobody")
    ap.add_argument("--declare", action="store_true",
                    help="declare each name not already in the runtime manifest "
                         "(sudo-secretspec add --optional) before storing; a name "
                         "already declared is left as-is")
    ap.add_argument("--clipboard", action="store_true",
                    help="read each value from the clipboard instead of typing it (macOS, or a "
                         "Linux desktop with wl-clipboard or xclip)")
    ap.add_argument("--yes", action="store_true",
                    help="skip the final 'Store these?' prompt. With --clipboard it also skips the "
                         "Enter wait (tty or not): ONE secret per run, LEN required, the clipboard is "
                         "cleared after the read, and a lock stops two runs at once. A run that "
                         "finds another name's sentinel prints its date, time, zone and age: compare "
                         "the stamp with when the value for your name was copied (before it: "
                         "re-collect both names one at a time; nothing copied since: copy again). "
                         "Exit 3 = done, but the clipboard could not be cleared: overwrite it "
                         "yourself. Needed for any --clipboard run with a non-tty stdin. Without "
                         "--clipboard it needs a terminal (hidden prompt)")
    ap.add_argument("--destination", choices=("managed", "project", "sops"),
                    help="where values go; checked before any value is requested. Default: the "
                         "managed broker")
    ap.add_argument("--manifest", metavar="FILE",
                    help="project or sops: absolute path of secretspec.toml")
    ap.add_argument("--profile", help="project or sops: the profile to write")
    ap.add_argument("--provider", help="project or sops: the provider alias to write through")
    ap.add_argument("--preflight", action="store_true",
                    help="check the destination and names only; read no value or clipboard")
    ap.add_argument("--approved-recipients", metavar="FILE",
                    help="opt in to guarding an existing SOPS file with an independently verified "
                         "public age recipient list outside the share")
    ap.add_argument("--sops-binary", metavar="FILE",
                    help="absolute path of the trusted static Linux SOPS executable for guarded mode")
    ap.add_argument("--sops-sha256", metavar="HEX",
                    help="independently verified SHA-256 of the guarded SOPS executable")
    ap.add_argument("--receipt", metavar="FILE",
                    help="write names and statuses to this new file (absolute path, in a "
                         "directory only you can write)")
    a = ap.parse_args()

    state: list[Progress] = []
    rc = 1
    resources = contextlib.ExitStack()
    try:
        rc = _run(a, state, resources)
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else 1
        if state and state[0].reason is None:
            state[0].reason = "input_failed"
        if not isinstance(e.code, int) or not state:
            raise
    except KeyboardInterrupt:  # outside the collection loop's own handler
        _ignore_cancel_signals()
        rc = 130
        if state:
            state[0].reason = "cancelled"
        print("\nInterrupted.", file=sys.stderr)
    finally:
        with resources:
            # A person may already have copied the value when a run ends before reading it.
            if (a.clipboard and rc != 0 and not (_clear_done or _clear_failed)
                    and not (state and state[0].reason == "validation_failed")):
                if state:
                    state[0].clipboard = "not_cleared"
                print("The clipboard was NOT cleared and may still hold the copied value. If one was "
                      f"copied, overwrite it now ({overwrite_hint()}).", file=sys.stderr)
            if state:
                progress = state[0]
                old = signal.pthread_sigmask(signal.SIG_BLOCK, _CANCEL_SIGNALS)
                try:
                    final = 3 if rc == 0 and _clear_failed else rc
                    progress.finish(final)
                    progress.save()
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, old)
    if rc == 0 and _clear_failed:
        what = "dry run, nothing stored" if a.dry_run else "stored"
        print(f"{what}, but the clipboard was NOT cleared: overwrite it yourself, exit 3",
              flush=True)
        rc = 3
    if state and state[0].receipt and state[0].receipt.failed:
        print("the receipt could NOT be finalised; rely on the output above", file=sys.stderr)
        rc = rc or 4
    return rc


def _run(a: argparse.Namespace, state: list[Progress], resources: contextlib.ExitStack) -> int:
    tty = sys.stdin.isatty()
    why = refusal(a, tty)
    if why:
        print(f"refusing: {why}", file=sys.stderr)
        return 2
    if a.preflight:
        tty, a.yes = True, a.yes or a.clipboard  # nothing is read, so no terminal is needed
    if a.yes and not a.clipboard and not tty:
        print("refusing: --yes without --clipboard needs a terminal; a value piped on stdin "
              "went through the caller's command line", file=sys.stderr)
        return 2
    if a.clipboard and not a.yes and not tty:
        print("refusing: a non-tty stdin is not the operator; use --yes (with LEN) for "
              "--clipboard without a terminal", file=sys.stderr)
        return 2
    no_wait = a.clipboard and a.yes
    if a.clipboard and (no_wait or not tty) and len(a.secret) > 1 and not a.preflight:
        print("refusing: --clipboard --yes (or a non-tty stdin) takes ONE --secret per run "
              "(the clipboard cannot change between secrets)", file=sys.stderr)
        return 2
    notifier = os.environ.get("SECRETS_COLLECT_NOTIFIER", "")
    if a.notify_to and not notifier:
        print("refusing: --notify-to needs SECRETS_COLLECT_NOTIFIER set to an executable",
              file=sys.stderr)
        return 2

    specs = [parse_spec(s) for s in a.secret]
    if no_wait and any(length is None for _, _, length, _ in specs):
        print("refusing: --clipboard --yes needs an expected length in the spec "
              "(--secret 'NAME=desc:32'; a regex does not count, the spec cannot carry both) — "
              "the length is the check that the clipboard is fresh", file=sys.stderr)
        return 2
    names = [name for name, _, _, _ in specs]
    if a.destination and len(set(names)) != len(names):
        print("refusing: each name may appear once", file=sys.stderr)
        return 2
    if a.clipboard and not clipboard_tool():
        print("refusing: --clipboard needs pbpaste and pbcopy (macOS), or a Linux desktop session "
              "with wl-clipboard (WAYLAND_DISPLAY) or xclip (DISPLAY); nothing was read. "
              "Type the value at the hidden prompt in your own terminal instead", file=sys.stderr)
        return 2

    def _cancel(signum, frame):  # a harness cancel (SIGTERM/SIGHUP) gets the same report as Ctrl-C
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _cancel)
    signal.signal(signal.SIGHUP, _cancel)

    dest = Destination(a.destination or "managed", a.manifest or "", a.profile or "",
                       a.provider or "", a.destination is not None)
    progress = Progress(names, dest)
    if a.receipt:
        try:
            if a.approved_recipients:
                progress.receipt = GuardedReceipt.create(a.receipt, progress.as_dict(), resources)
            else:
                progress.receipt = Receipt.create(a.receipt, progress.as_dict())
        except ValueError as e:
            print(f"refusing: {e}", file=sys.stderr)
            return 2
    state.append(progress)
    if a.clipboard:
        progress.clipboard = "unchanged"
    if a.notify_to:
        progress.notification = "skipped"

    route: "Route | None" = None
    guarded = None
    if dest.explicit:
        print(f"Destination: {dest.describe()}")
        print(f"Names: {', '.join(names)}")
        try:
            if a.approved_recipients:
                try:
                    guarded = GuardedSops(dest, a, names, resources)
                    route = guarded.expected.route
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    raise _guard_refused("Could not verify the guarded files, identity or SOPS executable.") from None
            else:
                route = preflight(dest, names, a.reason, a.declare)
        except KeyboardInterrupt:
            progress.outcome, progress.reason = "preflight_failed", "cancelled"
            print("\nAborted — nothing was read or stored.", file=sys.stderr)
            return 130
        except PreflightError as e:
            progress.outcome, progress.reason = "preflight_failed", e.code
            for name in e.missing:
                progress.status[name] = "not_declared"
            print(f"PREFLIGHT FAILED: {e}\nNothing was read or stored.", file=sys.stderr)
            return 1
        for line in guarded.lines() if guarded else route.lines() if route else []:
            print(line)
        print("Preflight passed.")
        if a.preflight:
            progress.outcome = "preflight_ok"
            return 0
    progress.phase = "collect"
    if not progress.save() and guarded:
        progress.reason = "receipt_failed"
        return 1

    print(f"{len(specs)} value(s) to collect, stored in {dest.describe()}")
    if a.yes:
        print("Input is hidden; nothing is echoed. --yes: there is no final confirmation; every "
              "check still applies before anything is stored.")
    else:
        print("Input is hidden; nothing is echoed. Nothing is stored until you confirm at the end.")
    if a.dry_run:
        print("\n*** DRY RUN — nothing will be stored and nobody will be notified ***")
    print()

    collected: list[tuple[str, str]] = []
    stored: list[str] = []
    inflight: str | None = None
    storing = False
    notifying = False
    try:
        for i, (name, desc, length, pattern) in enumerate(specs, 1):
            print(f"[{i}/{len(specs)}] {name}")
            while True:
                if no_wait:
                    progress.clipboard = "may_hold_value"
                    progress.save()
                with warnings.catch_warnings():
                    if dest.explicit:  # never fall back to an echoing prompt
                        warnings.simplefilter("error", getpass.GetPassWarning)
                    value = read_value(desc, a.clipboard, no_wait, name)
                err = None
                if a.clipboard and is_sentinel(value):
                    err = sentinel_error(value, name)
                elif a.clipboard and any(value == v for _, v in collected):
                    err = "identical to a value already collected — the clipboard did not change"
                else:
                    err = check(value, length, pattern, a.literal, no_wait)
                if err is None:
                    break
                print(f"  ✗ {err}")
                if no_wait:
                    print("Aborted — nothing was stored.", file=sys.stderr)
                    progress.reason = "validation_failed"
                    return 1
            collected.append((name, value))
            print(f"  ✓ {name} accepted\n")

        print(f"Ready to store in {dest.describe()}:")
        for line in guarded.lines() if guarded else route.lines() if route else []:
            print(f"  {line}")
        for name, _ in collected:
            print(f"  {name}")
        if not a.yes and not ask("\nStore these? [y/N] "):
            print("Aborted — nothing was stored.")
            progress.reason = "cancelled"
            return 1

        if a.dry_run:
            print("\nDRY RUN: skipping the store and the notification.")
            progress.outcome = "dry_run_ok"
            return 0

        if a.declare:
            try:
                declared = [n for n, d, _, _ in specs if declare(n, d, a.reason)]
            except StoreError as e:
                print(safe_detail(str(e), [v for _, v in collected]), file=sys.stderr)
                progress.reason = "declare_failed"
                return 1
            if declared:
                print("  declared: " + ", ".join(declared))

        if route is not None:  # the configuration may have changed while values were entered
            try:
                if guarded:
                    try:
                        again = guarded.recheck()
                    except (OSError, ValueError):
                        raise _guard_refused("Could not recheck the guarded inputs.") from None
                else:
                    again = preflight(dest, names, a.reason, a.declare)
            except PreflightError as e:
                progress.reason = e.code
                print(f"PREFLIGHT FAILED before storing: {e}\nNothing was stored.",
                      file=sys.stderr)
                return 1
            if again != route:
                progress.reason = "destination_changed"
                print("The destination or its configuration changed after it was shown. Nothing "
                      "was stored; run again and confirm the new destination.", file=sys.stderr)
                return 1

        storing = True
        for name, value in collected:
            inflight = name
            progress.status[name] = "unknown"  # on disk before the write: a hard kill stays honest
            if not progress.save():
                progress.status[name] = "not_stored"
                progress.reason = "receipt_failed"
                print(f"NOT storing {name}: the receipt could not be updated before the write",
                      file=sys.stderr)
                report_partial(stored, [n for n, _ in collected if n not in stored])
                if a.notify_to and stored:
                    notifying = True
                    send_notice(notifier, a.notify_to, progress, a.reason)
                return 1
            try:
                warning = (guarded.store(name, value, progress.receipt) if guarded
                           else store(name, value, a.reason, dest))
                if warning:
                    progress.warned.append(name)
                    print(f"  WARNING: the engine reported a warning after writing {name}; its "
                          "text is withheld. Verify the destination.", file=sys.stderr)
            except StoreError as e:
                print(str(e), file=sys.stderr)
                progress.status[name] = "unknown" if e.unknown else "not_stored"
                progress.reason = "store_failed"
                unknown = name if e.unknown else None
                report_partial(stored, [n for n, _ in collected
                                        if n not in stored and n != unknown], unknown)
                if a.notify_to:
                    notifying = True
                    send_notice(notifier, a.notify_to, progress, a.reason)
                return 1
            stored.append(name)
            progress.status[name] = "stored"
            saved = progress.save()
            inflight = None
            print(f"  stored {name}")
            if guarded and not saved:
                progress.reason = "receipt_failed"
                report_partial(stored, [n for n, _ in collected if n not in stored])
                return 1

        notifying = True
        if a.notify_to:
            send_notice(notifier, a.notify_to, progress, a.reason)
        print("\nDone.")
        return 0
    except getpass.GetPassWarning:
        progress.reason = "input_failed"
        print("refusing: this terminal cannot hide input; nothing was stored", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        # a second signal, or a SIGHUP whose terminal is gone, must not cut the report short
        _ignore_cancel_signals()
        progress.reason = "cancelled"
        try:
            if notifying and len(stored) == len(collected):
                print("\nInterrupted while notifying; every value IS stored.", file=sys.stderr)
            elif notifying:
                print("\nInterrupted while notifying of an incomplete store.", file=sys.stderr)
            elif storing:
                print("\nInterrupted while storing.", file=sys.stderr)
                report_partial(stored,
                               [n for n, _ in collected if n not in stored and n != inflight],
                               inflight)
            else:
                print("\nAborted — nothing was stored.", file=sys.stderr)
        except OSError:
            pass
        return 130


if __name__ == "__main__":
    sys.exit(main())
