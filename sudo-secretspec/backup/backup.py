#!/usr/bin/python3
"""Independent, encrypted, append-only vault backups. No secret output."""
from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import ctypes
import datetime
import errno
import fcntl
import gzip
import hashlib
import json
import lzma
import marshal
import mmap
import os
from pathlib import Path, PurePosixPath
import re
import resource
import select
import shutil
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import syslog
import tarfile
import tempfile
import time
import uuid
import zlib

DATABASES = ('secrets.db', 'broker-audit.sqlite3', 'broker-history.sqlite3')
INFLIGHT_DIR = '.inflight'  # sudo_secretspec_cli::inflight::DIR_NAME
REQUIRED = ('secretspec.toml', 'secrets.db', 'broker-audit.sqlite3')
AUDIT_CACHE = 'audit-verified.json'
AUDIT_CACHE_LIMIT = 16 * 1024 * 1024
AUDIT_BLOCK_ROWS = 4096
# Capture errors which a retry inside the same capture cannot change: the audit
# ledger itself (a broken chain or head, an unusable recovery anchor) or the
# vault's shape. Repeating the capture only burns CPU, so these end it at once.
# A change seen while a capture is running (VAULT_CHANGED_DURING_CAPTURE,
# AUDIT_SNAPSHOT_MISMATCH) is not here: the next try can succeed.
PERSISTENT_CAPTURE_ERRORS = frozenset((
    'VAULT_MISSING', 'VAULT_INCOMPLETE', 'COMPACT_PUBLISH_FAILED',
    'COMPACT_MIGRATION_STALE', 'COMPACT_MIGRATION_REQUIRED',
    'AUDIT_CHAIN_INVALID', 'AUDIT_HEAD_INVALID'))
# An unfinished attempt may only be a broker operation still running when the
# capture started, so one retry a second later is kept. If the ledger still
# holds the unfinished attempt then, the capture ends.
IN_FLIGHT_CAPTURE_ERRORS = frozenset((
    'AUDIT_UNFINISHED_OPERATION', 'AUDIT_NEW_UNFINISHED_OPERATION'))
# A watcher which sees the same audit ledger error again waits before the next
# change-triggered capture: nothing after the first failure, then 60 s, doubling
# to 30 min. Only the ledger's own conditions wait: they need an operator and stay
# the same however often the capture is tried. The hourly capture is unaffected;
# a success, a different error or a replaced anchor file starts over.
CAPTURE_BACKOFF_SECONDS = 60
CAPTURE_BACKOFF_CAP_SECONDS = 1800
# An unfinished attempt may be an operation waiting on a person (a prompt), so its
# failures back off only after they have lasted this long.
IN_FLIGHT_GRACE_SECONDS = 900


def persistent_capture_error(code):
    return code in PERSISTENT_CAPTURE_ERRORS or code.startswith('AUDIT_ANCHOR_')


def ledger_capture_error(code):
    """An audit ledger condition which repeating the capture cannot clear."""
    return (code in IN_FLIGHT_CAPTURE_ERRORS or code in ('AUDIT_CHAIN_INVALID', 'AUDIT_HEAD_INVALID')
            or code.startswith('AUDIT_ANCHOR_'))


def anchor_stamp(cfg):
    """Identity of the configured anchor file, to notice that an operator replaced it."""
    path = cfg.get('audit_anchor')
    if not path:
        return None
    try:
        info = os.stat(path)
    except (OSError, TypeError, ValueError):
        return None
    return info.st_ino, info.st_mtime_ns, info.st_size


def capture_backoff(streak):
    """Seconds to hold off change-triggered captures after streak identical failures."""
    if streak < 2:
        return 0
    return min(CAPTURE_BACKOFF_SECONDS * 2 ** min(streak - 2, 16), CAPTURE_BACKOFF_CAP_SECONDS)


LINUX = sys.platform.startswith('linux')
DEFAULT_CONFIG = ('/etc/sudo-secretspec-backup.json' if LINUX
                  else '/usr/local/etc/sudo-secretspec-backup.json')
DEFAULT_AGE = ('/usr/libexec/sudo-secretspec-backup/age' if LINUX
               else '/usr/local/libexec/sudo-secretspec-backup/age')


class BackupError(Exception):
    pass


SOURCE_ID_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,63}')


def validate_source_id(value):
    if (not isinstance(value, str) or '..' in value or value.endswith('.')
            or not SOURCE_ID_RE.fullmatch(value)):
        raise BackupError('INVALID_SOURCE_ID')
    return value


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def atomic_json(path, value):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w') as out:
            json.dump(value, out, sort_keys=True)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# The backup CLI runs one external command at a time. A stop can arrive while
# Popen is starting it, before the new process group is available to the parent.
_active_group = None
_stop_signal = None


def terminate_command_group(pgid):
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    # Give Git a chance to release its lockfiles. A helper can ignore TERM
    # or outlive the Git parent, so always address the entire group again.
    time.sleep(0.5)
    with contextlib.suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGKILL)


def request_stop(signum, frame):
    global _stop_signal
    _stop_signal = signum
    if _active_group is not None:
        check_stop()


def check_stop():
    if _stop_signal is not None:
        raise SystemExit(128 + _stop_signal)


def run(argv, *, cwd=None, input=None, timeout=120, env=None, output=None):
    # Command errors can contain secret material (age, SQLite, restore input).
    # Return only the command basename and exit code; never raw subprocess output.
    global _active_group
    check_stop()
    with subprocess.Popen(argv, cwd=cwd, env=env, start_new_session=True,
                          stdin=subprocess.PIPE if input is not None else None,
                          stdout=subprocess.PIPE if output is None else output,
                          stderr=subprocess.PIPE) as child:
        completed = False
        try:
            _active_group = child.pid
            check_stop()
            stdout, _ = child.communicate(input, timeout=timeout)
            check_stop()
            completed = True
        except subprocess.TimeoutExpired:
            raise BackupError('command timed out: ' + Path(argv[0]).name) from None
        finally:
            _active_group = None
            if not completed:
                terminate_command_group(child.pid)
        if child.returncode:
            raise BackupError('command failed: %s (exit %s)' %
                              (Path(argv[0]).name, child.returncode))
        return stdout


class PipeReader:
    """A command's output, read piece by piece under one deadline."""
    def __init__(self, pipe, name, timeout):
        self.fd = pipe.fileno()
        self.name = name
        self.deadline = time.monotonic() + timeout

    def read(self, size):
        check_stop()
        remaining = self.deadline - time.monotonic()
        if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
            raise BackupError('command timed out: ' + self.name)
        return os.read(self.fd, size)


@contextlib.contextmanager
def streamed(argv, source, timeout=600):
    """Run one command on an open file and hand over its output as it arrives.

    The caller must read to the end. Nothing it derived from the output is
    final until this exits without an error.
    """
    global _active_group
    check_stop()
    name = Path(argv[0]).name
    with subprocess.Popen(argv, start_new_session=True, stdin=source,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        completed = False
        try:
            _active_group = child.pid
            check_stop()
            output = PipeReader(child.stdout, name, timeout)
            try:
                yield output
                if output.read(1):
                    raise BackupError('command output not consumed: ' + name)
                try:
                    child.wait(timeout=max(1, output.deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    raise BackupError('command timed out: ' + name) from None
            except BackupError:
                # A command which failed explains whatever was made of its output.
                child.stdout.close()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    if child.wait(timeout=5) > 0:
                        raise BackupError('command failed: %s (exit %s)' %
                                          (name, child.returncode)) from None
                raise
            check_stop()
            completed = True
        finally:
            _active_group = None
            if not completed:
                with contextlib.suppress(PermissionError):
                    terminate_command_group(child.pid)
        if child.returncode:
            raise BackupError('command failed: %s (exit %s)' % (name, child.returncode))


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


SOURCE_DIGEST = digest(__file__)  # of the code as loaded, not as later replaced


def secure_dir(path):
    path = Path(path)
    if not path.exists():
        path.mkdir(mode=0o700, parents=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise BackupError('backup state must be an owner-only directory owned by the executing user')


def inventory(vault):
    """Capture metadata without following symlinks; reject special files."""
    vault = Path(vault)
    if not vault.exists():
        raise BackupError('VAULT_MISSING')
    root = vault.lstat()
    if not stat.S_ISDIR(root.st_mode) or root.st_mode & 0o077:
        raise BackupError('VAULT_METADATA_INVALID')
    result = {'.': metadata(root)}
    for directory, dirs, files in os.walk(vault, followlinks=False):
        # In-flight markers are runtime state of the brokers that are running
        # right now: they appear and vanish with every broker call, would make
        # each one look like a vault change, and mean nothing in a restored
        # vault (a marker only proves anything while its process lives).
        if Path(directory) == vault and INFLIGHT_DIR in dirs:
            dirs.remove(INFLIGHT_DIR)
        for name in sorted(dirs + files):
            path = Path(directory) / name
            info = path.lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise BackupError('VAULT_SPECIAL_FILE')
            result[str(path.relative_to(vault))] = metadata(info)
    if 'backup-manifest.json' in result:
        raise BackupError('RESERVED_BACKUP_METADATA_NAME')
    for name in REQUIRED:
        if name not in result or result[name]['kind'] != 'file':
            raise BackupError('VAULT_INCOMPLETE')
    return result


def metadata(s):
    return dict(uid=s.st_uid, gid=s.st_gid, mode=stat.S_IMODE(s.st_mode),
                size=s.st_size, mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns,
                inode=s.st_ino, device=s.st_dev, kind='dir' if stat.S_ISDIR(s.st_mode) else 'file')


@contextlib.contextmanager
def source_access(credentials):
    """Temporarily drop privilege for source access in this single-threaded helper.

    Outputs stay root-only, opened before this scope. Never launch subprocesses
    or execute callbacks supplied by configuration while privileges are lowered.
    """
    if credentials is None:
        yield
        return
    uid, gid = credentials
    old_uid, old_gid = os.geteuid(), os.getegid()
    try:
        os.setgroups([])
        os.setegid(gid)
        os.seteuid(uid)
        yield
    finally:
        os.seteuid(old_uid)
        os.setegid(old_gid)
        # getgroups() on macOS includes dynamically resolved memberships and
        # cannot be round-tripped through setgroups(). This dedicated root
        # helper deliberately retains no supplementary groups.
        os.setgroups([])


def open_db(path):
    # mode=ro honors WAL/journals. Never immutable=1 on a live SQLite database.
    conn = sqlite3.connect(Path(path).absolute().as_uri() + '?mode=ro', uri=True, timeout=2)
    conn.execute('PRAGMA query_only=ON')
    return conn


def audit_state(path, credentials=None):
    with source_access(credentials), contextlib.closing(open_db(path)) as db:
        # Head and pending identities must describe one SQLite read snapshot.
        db.execute('BEGIN')
        heads = db.execute('SELECT sequence, event_hash FROM head').fetchall()
        if len(heads) > 1:
            raise BackupError('AUDIT_HEAD_INVALID')
        head = heads[0] if heads else None
        # Group once: deployed ledgers do not necessarily index transaction_id.
        # IN materializes the pending set instead of running a correlated scan
        # for each attempt (which was quadratic on large historical ledgers).
        rows = db.execute("SELECT sequence, transaction_id, event_hash FROM events "
                          "WHERE phase = 'attempt' AND transaction_id IN ("
                          "SELECT transaction_id FROM events GROUP BY transaction_id "
                          "HAVING max(phase = 'attempt') = 1 "
                          "AND max(phase IN ('success','failure','unknown')) = 0) "
                          "ORDER BY sequence").fetchall()
        return {'head': list(head) if head else None, 'pending': len(rows),
                'pending_attempts': [list(row) for row in rows]}


def anchor_identities(anchor):
    """Validate external recovery metadata; never derive exceptions from age."""
    def hash_ok(value):
        return isinstance(value, str) and len(value) == 64 and all(
            c in '0123456789abcdef' for c in value)

    if not isinstance(anchor, dict) or type(anchor.get('format')) is not int or anchor['format'] != 1:
        raise BackupError('AUDIT_ANCHOR_INVALID')
    head, pending = anchor.get('head'), anchor.get('pending')
    if (not isinstance(head, list) or len(head) != 2 or type(head[0]) is not int
            or head[0] < 0 or not hash_ok(head[1]) or not isinstance(pending, list)):
        raise BackupError('AUDIT_ANCHOR_INVALID')
    if head[0] == 0 and (head[1] != '0' * 64 or pending):
        raise BackupError('AUDIT_ANCHOR_INVALID')
    identities = set()
    sequences = set()
    for event in pending:
        if (not isinstance(event, list) or len(event) != 3 or type(event[0]) is not int
                or not 0 < event[0] <= head[0] or not isinstance(event[1], str)
                or not hash_ok(event[2])):
            raise BackupError('AUDIT_ANCHOR_INVALID')
        try:
            if str(uuid.UUID(event[1])) != event[1]:
                raise ValueError('noncanonical UUID')
        except ValueError:
            raise BackupError('AUDIT_ANCHOR_INVALID') from None
        if event[0] in sequences:
            raise BackupError('AUDIT_ANCHOR_INVALID')
        sequences.add(event[0])
        identities.add(tuple(event))
    return identities


def check_historical_pending(path, state, anchor=None, credentials=None):
    """Only exact offline-acknowledged attempts may remain unterminated.

    A matching anchor row alone is not proof of an intact prefix: callers must
    ALSO run verify_audit on the captured image before accepting it.
    """
    if anchor is None:
        if state['pending']:
            raise BackupError('AUDIT_UNFINISHED_OPERATION')
        return
    allowed = anchor_identities(anchor)
    sequence, expected_hash = anchor['head']
    if sequence:
        with source_access(credentials), contextlib.closing(open_db(path)) as db:
            row = db.execute('SELECT event_hash FROM events WHERE sequence = ?', (sequence,)).fetchone()
        if row != (expected_hash,):
            raise BackupError('AUDIT_ANCHOR_PREFIX_MISMATCH')
    if not set(map(tuple, state['pending_attempts'])).issubset(allowed):
        raise BackupError('AUDIT_NEW_UNFINISHED_OPERATION')


def build_offline_anchor(vault):
    """Explicit recovery utility, ONLY for a protected offline recovery image.

    Never called by live capture. This records honest incomplete audit history;
    it does not reconcile outcomes or modify a single audit byte.
    """
    path = Path(vault) / 'broker-audit.sqlite3'
    before = audit_state(path)
    verify_audit(path)
    after = audit_state(path)
    if before != after:
        raise BackupError('AUDIT_CHANGED_DURING_ANCHOR')
    anchor = {'format': 1, 'head': before['head'] or [0, '0' * 64],
              'pending': before['pending_attempts']}
    anchor_identities(anchor)
    return anchor


def load_audit_anchor(path):
    """Read only root-controlled, bounded recovery metadata outside the vault."""
    path = Path(path)
    if not path.is_absolute():
        raise BackupError('AUDIT_ANCHOR_PATH_INVALID')
    # Resolve conventional /var aliases, then reject writable/non-root parents.
    parent = path.parent.resolve(strict=True)
    for directory in (parent, *parent.parents):
        info = directory.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise BackupError('AUDIT_ANCHOR_PARENT_UNPROTECTED')
    fd = os.open(parent / path.name, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 16 * 1024 * 1024):
            raise BackupError('AUDIT_ANCHOR_METADATA_INVALID')
        data = source.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise BackupError('AUDIT_ANCHOR_TOO_LARGE')
    try:
        anchor = json.loads(data)
    except (ValueError, UnicodeError):
        raise BackupError('AUDIT_ANCHOR_INVALID') from None
    anchor_identities(anchor)
    return anchor


def rows_digest(blocks, remainder):
    result = blocks.copy()
    if remainder:
        result.update(marshal.dumps(remainder, 2))
    return result.hexdigest()


def walk_audit(path, verified=None):
    """One pass over the chain. None means the rows in verified did not match."""
    previous, count, remainder = '0' * 64, 0, []
    with contextlib.closing(open_db(path)) as db:
        db.execute('BEGIN')
        cursor = db.execute('SELECT * FROM events ORDER BY sequence')
        columns = [column[0] for column in cursor.description]
        # marshal version 2 encodes only types and values, never object identity.
        blocks = hashlib.sha256(marshal.dumps(columns, 2))
        if verified is not None:
            while count < verified['rows']:
                rows = cursor.fetchmany(min(AUDIT_BLOCK_ROWS, verified['rows'] - count))
                if not rows:
                    return None
                count += len(rows)
                last = rows[-1]
                if len(rows) == AUDIT_BLOCK_ROWS:
                    blocks.update(marshal.dumps(rows, 2))
                else:
                    remainder = rows
            if rows_digest(blocks, remainder) != verified['digest']:
                return None
            if count:
                previous = dict(zip(columns, last))['event_hash']
        for row in cursor:
            r = dict(zip(columns, row))
            if r['previous_hash'] != previous or r['sequence'] != count + 1:
                raise BackupError('AUDIT_CHAIN_INVALID')
            try:
                event = {k: r[k] for k in ('actor', 'client', 'command_basename', 'operation',
                         'phase', 'previous_hash', 'reason_sha256', 'result_code', 'sequence',
                         'timestamp_ns')}
                event['names'] = json.loads(r['names_json'])
                event['transaction'] = str(uuid.UUID(r['transaction_id']))
                canonical = json.dumps(event, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
            except TypeError:  # a value of a type the broker never writes
                raise BackupError('AUDIT_CHAIN_INVALID') from None
            expected = hashlib.sha256((previous + '\n' + canonical).encode()).hexdigest()
            if expected != r['event_hash']:
                raise BackupError('AUDIT_CHAIN_INVALID')
            previous, count = expected, count + 1
            remainder.append(row)
            if len(remainder) == AUDIT_BLOCK_ROWS:
                blocks.update(marshal.dumps(remainder, 2))
                remainder = []
        heads = db.execute('SELECT sequence, event_hash FROM head').fetchall()
    head = list(heads[0]) if heads else None
    if len(heads) > 1 or head != ([count, previous] if count else None):
        raise BackupError('AUDIT_HEAD_INVALID')
    return {'rows': count, 'digest': rows_digest(blocks, remainder)}


def verify_audit(path, verified=None):
    """Verify the audit chain and head; return a record of the rows verified.

    verified is the record of an earlier successful call. Re-deriving the hashes
    of its rows is skipped only when the same query returns exactly those rows,
    with the same types and bytes, before any new ones. A matching head alone
    proves nothing about them. Otherwise every row is verified again.
    """
    if verified is not None:
        record = walk_audit(path, verified)
        if record is not None:
            return record
    return walk_audit(path)


def verification_key():
    # A different verifier, interpreter or SQLite starts over.
    return [SOURCE_DIGEST, sys.version, sqlite3.sqlite_version]


def record_checksum(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()


def load_verification(path):
    """The last successful capture verification, or None for anything doubtful."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_size > AUDIT_CACHE_LIMIT):
                return None
            with os.fdopen(fd, 'rb', closefd=False) as source:
                record = json.loads(source.read(AUDIT_CACHE_LIMIT))
        finally:
            os.close(fd)
        if (record.pop('check') != record_checksum(record) or record['key'] != verification_key()
                or type(record['rows']) is not int or record['rows'] < 0
                or not {'file', 'state', 'digest'} <= record.keys()):
            return None
        return record
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def save_verification(path, record):
    record = dict(record, key=verification_key())
    # Failing to remember a result only costs the next capture its time.
    with contextlib.suppress(OSError):
        atomic_json(path, dict(record, check=record_checksum(record)))


def sqlite_copy(source, destination, deadline, credentials=None, memory_limit=512 * 1024 * 1024):
    page_size = 0
    def progress(status, remaining, total):
        if time.monotonic() > deadline:
            raise BackupError('SNAPSHOT_TIMEOUT')
        if credentials is not None and total * page_size > memory_limit:
            raise BackupError('DATABASE_EXCEEDS_MEMORY_SNAPSHOT_LIMIT')
    # SQLite may reopen its destination while backing up. A service-UID source
    # cannot back up directly into a root-only path, even with preopened FDs.
    # Materialize one bounded in-memory image as that UID, then write the image
    # as root. No plaintext scratch is ever exposed outside root-only staging.
    if credentials is not None:
        size = Path(source).stat().st_size
        wal = Path(str(source) + '-wal')
        if wal.exists():
            size += wal.stat().st_size
        if size > memory_limit:
            raise BackupError('DATABASE_EXCEEDS_MEMORY_SNAPSHOT_LIMIT')
        with contextlib.closing(sqlite3.connect(':memory:')) as image:
            with source_access(credentials), contextlib.closing(open_db(source)) as src:
                page_size = src.execute('PRAGMA page_size').fetchone()[0]
                progress(0, 0, src.execute('PRAGMA page_count').fetchone()[0])
                src.backup(image, pages=256, progress=progress, sleep=0.05)
            with contextlib.closing(sqlite3.connect(str(destination))) as dst:
                image.backup(dst, pages=256, progress=progress, sleep=0.05)
                dst.execute('PRAGMA journal_mode=DELETE')
                if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise BackupError('DATABASE_INTEGRITY_FAILED')
        return
    with contextlib.closing(sqlite3.connect(str(destination))) as dst:
        dst.execute('PRAGMA journal_mode=OFF')
        with source_access(credentials), contextlib.closing(open_db(source)) as src:
            src.backup(dst, pages=256, progress=progress, sleep=0.05)
        dst.execute('PRAGMA journal_mode=DELETE')
        if dst.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise BackupError('DATABASE_INTEGRITY_FAILED')


def capture(vault, destination, credentials=None, memory_limit=512 * 1024 * 1024, historical_anchor=None,
            verification=None):
    """Stable capture across all DBs and files; interrupted operations fail closed.

    verification names the private file remembering the last verified audit
    database. Without it every capture verifies every audit row.
    """
    vault, destination = Path(vault), Path(destination)
    before = inventory(vault)
    audit_before = audit_state(vault / 'broker-audit.sqlite3', credentials)
    check_historical_pending(vault / 'broker-audit.sqlite3', audit_before, historical_anchor, credentials)
    deadline = time.monotonic() + 20
    records = {}
    for name, info in before.items():
        if name == '.':
            continue
        if info['mode'] > 0o777:  # restore refuses special permission bits
            raise BackupError('VAULT_METADATA_INVALID')
        path = destination / name
        if info['kind'] == 'dir':
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            records[name] = info
            continue
        # SQLite sidecars belong to the live connection, not to a standalone
        # backup. They are folded into the DB by SQLite's backup API.
        if any(name == db + suffix for db in DATABASES for suffix in ('-wal', '-shm', '-journal')):
            continue
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if name in DATABASES:
            sqlite_copy(vault / name, path, deadline, credentials, memory_limit)
        else:
            with source_access(credentials):
                fd = os.open(vault / name, os.O_RDONLY | os.O_NOFOLLOW)
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info['device'], info['inode']):
                os.close(fd)
                raise BackupError('SOURCE_REPLACED')
            with os.fdopen(fd, 'rb') as src, open(path, 'xb') as dst:
                shutil.copyfileobj(src, dst)
        os.chmod(path, 0o600)
        records[name] = dict(info, sha256=digest(path))
    after = inventory(vault)
    audit_after = audit_state(vault / 'broker-audit.sqlite3', credentials)
    if before != after or audit_before != audit_after:
        raise BackupError('VAULT_CHANGED_DURING_CAPTURE')
    # SQLite backup image must carry the same audit tip as the live stable view.
    staged = records['broker-audit.sqlite3']['sha256']
    known = load_verification(verification) if verification else None
    verified = None
    # Identical bytes verify identically, including their audit state.
    if not known or known['file'] != staged or known['state'] != audit_before:
        if audit_state(destination / 'broker-audit.sqlite3') != audit_before:
            raise BackupError('AUDIT_SNAPSHOT_MISMATCH')
        verified = dict(verify_audit(destination / 'broker-audit.sqlite3', known),
                        file=staged, state=audit_before)
    check_historical_pending(destination / 'broker-audit.sqlite3', audit_before, historical_anchor)
    stable = {name: {k: v for k, v in info.items()
                     if k in ('uid', 'gid', 'mode', 'kind', 'sha256')}
              for name, info in records.items()}
    stable['.'] = {key: before['.'][key] for key in ('uid', 'gid', 'mode', 'kind')}
    if historical_anchor is not None:
        stable['historical_anchor'] = historical_anchor
    fingerprint = hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()
    manifest = dict(format=1, captured_at=utc(), root=before['.'], files=records,
                    audit=audit_before, fingerprint=fingerprint)
    if historical_anchor is not None:
        manifest['historical_anchor'] = historical_anchor
    atomic_json(destination / 'backup-manifest.json', manifest)
    if verification and verified:
        save_verification(verification, verified)
    manifest['_source_inventory'] = before
    return manifest


def restricted_capture(cfg, image):
    credentials = None
    if os.geteuid() == 0:
        # A sudo-launched process can inherit more directory-service groups
        # than macOS setgroups permits restoring. This dedicated helper needs
        # none of them; discard them before entering temporary source scopes.
        os.setgroups([])
        uid, gid = cfg['vault_uid'], cfg['vault_gid']
        try:
            root = Path(cfg['vault']).lstat()
        except FileNotFoundError:
            raise BackupError('VAULT_MISSING') from None
        if root.st_uid != uid or root.st_gid != gid or uid == 0:
            raise BackupError('VAULT_OWNER_MISMATCH')
        credentials = (uid, gid)
    anchor = load_audit_anchor(cfg['audit_anchor']) if cfg.get('audit_anchor') else None
    return capture(cfg['vault'], image, credentials,
                   cfg.get('snapshot_memory_limit_bytes', 512 * 1024 * 1024), historical_anchor=anchor,
                   verification=Path(cfg['state']) / AUDIT_CACHE)


def git_environment(cfg):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_TERMINAL_PROMPT='0')
    for key in list(env):
        if key.startswith('GIT_') and key not in ('GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_TERMINAL_PROMPT'):
            del env[key]
    if cfg.get('ssh_command'):
        env['GIT_SSH_COMMAND'] = cfg['ssh_command']
    return env


class Backup:
    # Set by once(), read by watch(); see once().
    capture_attempted = False
    capture_failure = None
    capture_replicated = True

    def __init__(self, cfg):
        self.cfg = cfg
        self.source_id = validate_source_id(cfg['source_id']) if 'source_id' in cfg else None
        self.state = Path(cfg['state'])
        secure_dir(self.state)
        self.compact = None
        self.repo = self.state / 'history'
        if cfg.get('compact_archive'):
            path = Path(cfg['compact_archive'])
            resolved = path.resolve()
            state = self.state.resolve()
            if (not path.is_absolute() or resolved == state or resolved in state.parents
                    or overlaps(resolved, state / 'history')
                    or overlaps(resolved, Path(cfg['vault']).resolve())):
                raise BackupError('COMPACT_DESTINATION_NOT_DEDICATED')
            # A new archive never shares the original history's mirror.
            if cfg.get('compact_remote') and cfg['compact_remote'] == cfg.get('remote'):
                raise BackupError('REMOTE_CONFIG_MISMATCH')
            self.compact = CompactArchive(cfg, resolved)
            self.repo = self.compact.repo
        self.status_path = self.state / 'status.json'
        self.load_status()
        self.capture_inventory = None
        self.mirror_retry_at = 0.0
        self.mirror_interval = 300
        self.git = cfg.get('git', '/usr/bin/git')
        self.age = cfg.get('age', DEFAULT_AGE)
        self.git_env = git_environment(cfg)

    @property
    def remote(self):
        return self.cfg.get('compact_remote' if self.compact else 'remote')

    def load_status(self):
        status = (json.loads(self.status_path.read_text())
                  if self.status_path.exists() else {'format': 1})
        active = 'compact' if self.compact else None
        if status.get('archive_format') != active:
            # Commit ids and freshness belong to the archive which produced them.
            for key in ('commit', 'fingerprint', 'mirrored_commit', 'last_mirror_at',
                        'last_snapshot_at', 'last_check_at', 'mirror_error', 'archive_format',
                        'last_scrub_at', 'last_scrub_epoch', 'scrub_error', 'checkpoint_needed'):
                status.pop(key, None)
            if active:
                status['archive_format'] = active
        self.status = status

    def git_run(self, *args, timeout=120, input=None):
        if args[0] == 'push':
            # All payloads are independent ciphertext. Limit mapped pack
            # windows too: disabling delta search alone can still retain
            # mappings for the entire backlog in the sender's working set.
            args = ('-c', 'core.bigFileThreshold=1m', '-c', 'core.packedGitWindowSize=8m',
                    '-c', 'core.packedGitLimit=32m', '-c', 'pack.compression=0',
                    '-c', 'pack.window=0', '-c', 'pack.threads=1', *args)
        # Never let Git discover some enclosing repository around a bare one.
        location = ['--git-dir', str(self.repo)] if self.compact else []
        return run([self.git, '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false',
                    '-c', 'gc.auto=0', '-c', 'maintenance.auto=false', '-c', 'core.compression=0',
                    *location, *args], cwd=self.repo, env=self.git_env, timeout=timeout, input=input)

    def save_status(self, **fields):
        self.status.update(fields, updated_at=utc())
        atomic_json(self.status_path, self.status)
        # Public health contains no hashes of plaintext, names, or credentials.
        if self.cfg.get('health_file'):
            public = {k: v for k, v in self.status.items() if k != 'fingerprint'}
            atomic_json(self.cfg['health_file'], public)
            os.chmod(self.cfg['health_file'], 0o644)

    def event(self, code):
        record = {'at': utc(), 'code': code}
        with open(self.state / 'incidents.jsonl', 'a') as out:
            out.write(json.dumps(record) + '\n')
        print(json.dumps(record), flush=True)
        syslog.syslog(syslog.LOG_ERR, 'sudo-secretspec backup: ' + code)
        notify = self.cfg.get('notify_argv')
        if notify:
            try:
                run(notify + ['sudo-secretspec backup: ' + code], timeout=15)
            except (BackupError, OSError):
                print(json.dumps({'at': utc(), 'code': 'ALERT_DELIVERY_FAILED'}), flush=True)

    def init_repo(self):
        if self.compact:
            if not (self.compact.repo / 'config').is_file() and self.status.get('commit'):
                raise BackupError('REPOSITORY_MISSING_OR_INCOMPLETE')
            with self.compact.locked():
                self.repo = self.compact.repo
                self.init_mirror()
            return
        if not self.repo.exists():
            self.repo.mkdir(mode=0o700)
        if not (self.repo / '.git').exists():
            if any(self.repo.iterdir()) or self.status.get('commit'):
                raise BackupError('REPOSITORY_MISSING_OR_INCOMPLETE')
            self.git_run('init', '--initial-branch=main')
        if Path(self.git_run('rev-parse', '--show-toplevel').decode().strip()).resolve() != self.repo.resolve():
            raise BackupError('REPOSITORY_LOCATION_MISMATCH')
        self.git_run('config', 'user.name', 'sudo-secretspec backup')
        self.git_run('config', 'user.email', 'backup@localhost')
        self.init_mirror()

    def init_mirror(self):
        if self.remote:
            existing = self.git_run('remote').decode().splitlines()
            if 'mirror' not in existing:
                self.git_run('remote', 'add', 'mirror', self.remote)
            elif self.git_run('remote', 'get-url', 'mirror').decode().strip() != self.remote:
                raise BackupError('REMOTE_CONFIG_MISMATCH')

    def replicate(self):
        with open(self.state / 'backup.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            self.load_status()
            self._replicate_locked(force=True)

    def mirror_head(self):
        refs = self.git_run('ls-remote', 'mirror', 'refs/heads/main', timeout=30).split()
        if not refs:
            return None
        if (len(refs) != 2 or refs[1] != b'refs/heads/main' or
                len(refs[0]) not in (40, 64) or any(c not in b'0123456789abcdef' for c in refs[0])):
            raise BackupError('MIRROR_HEAD_MISMATCH')
        return refs[0].decode('ascii')

    def _replicate_locked(self, *, force=False):
        if not force and time.monotonic() < self.mirror_retry_at:
            return
        if not self.status.get('commit') or not self.remote:
            return
        try:
            if self.compact:
                # Only what the writer published, intact, may reach the mirror.
                with self.compact.locked():
                    current = self.compact.verified_head(self.status['commit'])
            else:
                current = self.git_run('rev-parse', 'HEAD').decode().strip()
            if current != self.status['commit']:
                self.save_status(commit=current, fingerprint=None)
            remote = self.mirror_head()
            target = current
            if remote != current:
                # The backup history is a linear chain.
                # Resume at the actual remote ref even if a prior push succeeded
                # but its acknowledgement was lost. Never force an update.
                revision_range = current
                if remote:
                    self.git_run('merge-base', '--is-ancestor', remote, current)
                    revision_range = remote + '..' + current
                target = self.push_target(current, revision_range)
                timeout = 60
                if self.compact:  # a full checkpoint is pushed alone and is large
                    timeout += int(self.git_run('cat-file', '-s', target + ':' + COMPACT_BLOB)) // (256 * 1024)
                self.git_run('push', 'mirror', target + ':refs/heads/main', timeout=timeout)
                if self.mirror_head() != target:
                    raise BackupError('MIRROR_HEAD_MISMATCH')
            self.mirror_retry_at = 0.0
            self.mirror_interval = 5 if target != current else 300
            self.save_status(last_mirror_at=utc(), mirrored_commit=target, mirror_error=None)
        except (BackupError, OSError, ValueError) as exc:
            code = str(exc) if str(exc).startswith('COMPACT_') else 'MIRROR_FAILED'
            self.mirror_interval = 300
            self.mirror_retry_at = time.monotonic() + self.mirror_interval
            if self.status.get('mirror_error') != code:
                self.event(code)
            self.save_status(mirror_error=code)

    def append_snapshot(self, stage, image):
        archive = stage / 'vault.tar'
        with tarfile.open(archive, 'w:gz') as tar:
            tar.add(image, arcname='vault')
        encrypted = stage / 'vault.tar.age'
        run([self.age, '-r', self.cfg['recipient'], '-o', str(encrypted), str(archive)])
        os.replace(encrypted, self.repo / 'vault.tar.age')
        self.git_run('add', '--', 'vault.tar.age')
        self.git_run('commit', '-m', 'Vault snapshot ' + utc())
        return self.git_run('rev-parse', 'HEAD').decode().strip()

    def append_compact(self, image):
        commit, incidents = self.compact.capture(
            image, self.status.get('commit'), bool(self.status.get('checkpoint_needed')))
        for code in incidents:
            self.event(code)
        self.status.pop('checkpoint_needed', None)
        return commit

    def needs_point(self):
        """An unchanged vault still needs a point if the stored one is damaged."""
        if not self.compact:
            return False
        if self.status.get('checkpoint_needed'):
            return True
        try:
            with self.compact.locked():
                self.compact.verified_head(self.status.get('commit'))
        except BackupError as exc:
            if str(exc) != 'COMPACT_HEAD_DAMAGED':
                raise
            return True
        return False

    def scrub_if_due(self):
        interval = self.cfg.get('compact_scrub_interval_seconds', COMPACT_SCRUB_SECONDS)
        if (not self.compact or not interval
                or 0 <= time.time() - self.status.get('last_scrub_epoch', 0) < interval):
            return
        try:
            self.compact.scrub()
            error = None
        except BackupError:
            error = 'COMPACT_SCRUB_FAILED'
        if error and not self.status.get('scrub_error'):
            self.event(error)
            # One new self-contained point; the next capture writes it.
            self.status['checkpoint_needed'] = True
        self.save_status(last_scrub_at=utc(), last_scrub_epoch=time.time(), scrub_error=error)

    def push_target(self, current, revision_range):
        """One original snapshot, or a size-bounded group of compact segments."""
        count = int(self.git_run('rev-list', '--first-parent', '--count', revision_range))
        if count <= 1:
            return current
        if not self.compact:
            return self.git_run('rev-parse', current + '~' + str(count - 1)).decode().strip()
        first = max(0, count - COMPACT_PUSH_COMMITS)
        commits = self.git_run('rev-list', '--first-parent', '--skip=' + str(first),
                               revision_range).decode().split()[::-1]
        sizes = self.git_run('cat-file', '--batch-check=%(objectsize)', input=''.join(
            commit + ':' + COMPACT_BLOB + '\n' for commit in commits).encode()).splitlines()
        if len(sizes) != len(commits) or not all(size.isdigit() for size in sizes):
            raise BackupError('COMPACT_SEGMENT_MISSING')
        total, target = 0, commits[0]
        for commit, size in zip(commits, sizes):
            total += int(size)
            if total > self.cfg.get('compact_push_batch_bytes', COMPACT_PUSH_BYTES):
                break
            target = commit
        return target

    def once(self):
        # The watcher reads these to back off from a failure which keeps repeating.
        # Nothing was attempted if another process holds the lock.
        self.capture_attempted = False
        self.capture_failure = None
        self.capture_replicated = True
        lock = open(self.state / 'backup.lock', 'a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
            return False
        try:
            self.capture_attempted = True
            self.load_status()
            # Only this lock holder can capture; stale private staging from a
            # killed predecessor must not accumulate plaintext indefinitely.
            # Clean before the archive is touched, so its errors cannot postpone it.
            for abandoned in self.state.glob('.capture-*'):
                info = abandoned.lstat()
                if stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid():
                    shutil.rmtree(abandoned)
            for path in sweep_staging(self.cfg):
                self.event('STAGING_REMOVED')
            self.init_repo()
            volumes = [self.state] + ([self.compact.path] if self.compact else [])
            if any(shutil.disk_usage(path).free < self.cfg.get('min_free_bytes', 1024 ** 3)
                   for path in volumes):
                raise BackupError('LOW_DISK_SPACE')
            last_error = None
            for delay in (0, 1, 3):
                if delay:
                    time.sleep(delay)
                try:
                    with tempfile.TemporaryDirectory(prefix='.capture-', dir=self.state) as tmp:
                        stage = Path(tmp)
                        image = stage / 'vault'
                        image.mkdir(mode=0o700)
                        manifest = restricted_capture(self.cfg, image)
                        self.capture_inventory = manifest.pop('_source_inventory')
                        expected = set(self.status.get('established_databases', self.cfg.get('expected_databases', [])))
                        present = set(manifest['files']).intersection(DATABASES)
                        if not expected.issubset(present):
                            raise BackupError('ESTABLISHED_DATABASE_MISSING')
                        if (manifest['fingerprint'] != self.status.get('fingerprint')
                                or self.needs_point()):
                            commit = (self.append_compact(image) if self.compact
                                      else self.append_snapshot(stage, image))
                            self.save_status(commit=commit, fingerprint=manifest['fingerprint'],
                                             last_snapshot_at=manifest['captured_at'])
                        self.save_status(last_check_at=utc(), capture_error=None,
                                         established_databases=sorted(present),
                                         historical_pending_count=manifest['audit']['pending'])
                        last_error = None
                        break
                except (BackupError, sqlite3.Error, OSError) as exc:
                    last_error = exc
                    if isinstance(exc, BackupError) and (
                            persistent_capture_error(str(exc))
                            or (delay and str(exc) in IN_FLIGHT_CAPTURE_ERRORS)):
                        break
            if last_error:
                raise last_error
            self._replicate_locked()
            self.scrub_if_due()
            return True
        except (BackupError, sqlite3.Error, OSError, ValueError, MemoryError) as exc:
            code = ('OUT_OF_MEMORY' if isinstance(exc, MemoryError)
                    else str(exc) if isinstance(exc, BackupError) else type(exc).__name__)
            self.capture_failure = code
            if self.status.get('capture_error') != code:
                self.event(code)
            self.save_status(last_check_at=utc(), capture_error=code)
            # Nothing new was captured. Reach the mirror only to deliver a snapshot
            # it lacks; the watcher's own five-minute check keeps its health fresh.
            # Checking it here cost a git and ssh process on every failed capture.
            if self.status.get('commit') != self.status.get('mirrored_commit'):
                self._replicate_locked()
            else:
                self.capture_replicated = False
            return False
        finally:
            lock.close()


def vault_identity(vault):
    try:
        info = Path(vault).lstat()
        return info.st_dev, info.st_ino
    except FileNotFoundError:
        return None


class VnodeWatch:
    """Watch file content as well as directory entries, and retain parent watch."""
    def __init__(self, vault):
        self.vault = Path(vault)
        self.queue = select.kqueue()
        self.fds = []
        self.parent_fd = None
        self.identity = None
        self.refresh()

    def vault_identity(self):
        return vault_identity(self.vault)

    def refresh(self):
        for fd in self.fds:
            os.close(fd)
        self.fds = []
        self.parent_fd = None
        self.identity = self.vault_identity()
        paths = [self.vault.parent]
        if self.vault.is_dir() and not self.vault.is_symlink():
            paths += [self.vault] + list(self.vault.rglob('*'))
        for path in paths:
            try:
                fd = os.open(path, getattr(os, 'O_EVTONLY', os.O_RDONLY) | os.O_NOFOLLOW)
                self.queue.control([select.kevent(fd, filter=select.KQ_FILTER_VNODE,
                    flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                    fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME |
                           select.KQ_NOTE_ATTRIB | select.KQ_NOTE_EXTEND | select.KQ_NOTE_REVOKE)], 0)
                self.fds.append(fd)
                if path == self.vault.parent:
                    self.parent_fd = fd
            except FileNotFoundError:
                pass

    def poll(self, timeout):
        events = self.queue.control(None, max(1, len(self.fds)), timeout)
        # /var/db is busy. Parent changes matter only if our vault's identity
        # changed; file/directory events inside the vault always trigger.
        return any(e.ident != self.parent_fd for e in events) or (
            bool(events) and self.vault_identity() != self.identity)

    def close(self):
        for fd in self.fds:
            os.close(fd)
        self.queue.close()


# <sys/inotify.h>; identical on every Linux architecture.
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_UNMOUNT = 0x00002000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_DONT_FOLLOW = 0x02000000
# Never subscribe to access, open or close: capture itself opens every vault
# file, so those events would make each capture schedule the next one.
INOTIFY_MASK = (IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE |
                IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)
INOTIFY_EVENT = struct.Struct('iIII')  # wd, mask, cookie, name length
# One poll drains at most this many buffers, so a continuous writer cannot hold
# the scheduler inside poll(); anything left is reported by the next poll.
INOTIFY_READ_BYTES = 64 * 1024
INOTIFY_MAX_READS = 16


class InotifyWatch:
    """Linux counterpart of VnodeWatch, with the same refresh/poll contract."""
    def __init__(self, vault):
        self.vault = Path(vault)
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            self._init = libc.inotify_init1
            self._add = libc.inotify_add_watch
        except (OSError, AttributeError):
            raise BackupError('CHANGE_WATCH_UNAVAILABLE') from None
        self._init.argtypes = [ctypes.c_int]
        self._add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.fd = None
        self.parent_wd = None
        self.identity = None
        self.refresh()

    def vault_identity(self):
        return vault_identity(self.vault)

    def tree(self):
        """Yield the vault parent, the vault, then entries, directories before listing."""
        yield self.vault.parent
        if not self.vault.is_dir() or self.vault.is_symlink():
            return
        yield self.vault

        def failed(error):
            if error.errno not in (errno.ENOENT, errno.ENOTDIR):
                raise error
        for directory, dirs, files in os.walk(self.vault, onerror=failed, followlinks=False):
            for name in dirs + files:
                yield Path(directory) / name

    def refresh(self):
        # IN_NONBLOCK and IN_CLOEXEC share their values with the open flags.
        fd = self._init(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            raise BackupError('CHANGE_WATCH_FAILED')
        try:
            identity = self.vault_identity()
            parent_wd = None
            for path in self.tree():
                wd = self._add(fd, os.fsencode(path), INOTIFY_MASK | IN_DONT_FOLLOW)
                if wd < 0:
                    # A path that vanished is a change the parent watch or the
                    # post-capture inventory reports. Anything else, notably an
                    # exhausted watch limit, would leave silent blind spots.
                    if ctypes.get_errno() in (errno.ENOENT, errno.ENOTDIR):
                        continue
                    raise BackupError('CHANGE_WATCH_FAILED')
                if path == self.vault.parent:
                    parent_wd = wd
        except BaseException:
            os.close(fd)
            raise
        self.close()
        self.fd, self.parent_wd, self.identity = fd, parent_wd, identity

    def poll(self, timeout):
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        if not poller.poll(int(timeout * 1000)):
            return False
        changed = parent_changed = False
        for _ in range(INOTIFY_MAX_READS):
            try:
                data = os.read(self.fd, INOTIFY_READ_BYTES)
            except BlockingIOError:
                break
            offset = 0
            while offset < len(data):
                wd, mask, _cookie, length = INOTIFY_EVENT.unpack_from(data, offset)
                offset += INOTIFY_EVENT.size + length
                if mask & (IN_Q_OVERFLOW | IN_UNMOUNT):
                    changed = True  # events were lost, or the filesystem left
                elif wd == self.parent_wd:
                    parent_changed = True
                elif not mask & IN_IGNORED:  # bookkeeping after a removed watch
                    changed = True
        # /var/lib is busy. Parent changes matter only if our vault's identity
        # changed; file/directory events inside the vault always trigger.
        return changed or (parent_changed and self.vault_identity() != self.identity)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def change_watcher(vault):
    if hasattr(select, 'kqueue'):
        return VnodeWatch(vault)
    if sys.platform.startswith('linux'):
        return InotifyWatch(vault)
    raise BackupError('VNODE_WATCH_UNAVAILABLE')


def small_secret_db_digest(cfg, info):
    """Prove a legacy provider's chmod-only event without hashing unbounded files."""
    if not info or info['kind'] != 'file' or info['size'] > 1024 * 1024:
        return None
    credentials = None
    if os.geteuid() == 0:
        credentials = cfg['vault_uid'], cfg['vault_gid']
        if not credentials[0] or info['uid'] != credentials[0]:
            return None
    try:
        with source_access(credentials):
            fd = os.open(Path(cfg['vault']) / 'secrets.db',
                         os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as stream:
                if metadata(os.fstat(fd)) != info:
                    return None
                data = stream.read(info['size'] + 1)
                if len(data) == info['size'] and metadata(os.fstat(fd)) == info:
                    return hashlib.sha256(data).digest()
    except OSError:
        pass
    return None


def only_audit_changed(previous, current, *, cfg=None, secret_digest=None):
    """Recognize broker audit activity against the last successful capture."""
    if not previous:
        return False
    audit = 'broker-audit.sqlite3'
    sidecars = {audit + suffix for suffix in ('-wal', '-shm', '-journal')}
    stable = ('kind', 'device', 'inode', 'uid', 'gid', 'mode')
    for name in ('.', audit):
        if name not in previous or name not in current:
            return False
        if any(previous[name][key] != current[name][key] for key in stable):
            return False
    changed = {name for name in previous.keys() | current.keys()
               if previous.get(name) != current.get(name)}
    audit_files = sidecars | {audit}
    log = '.state/secretspec/audit.log'
    if log in changed and log in previous and log in current:
        old, new = previous[log], current[log]
        if (new['kind'] == 'file' and new['size'] > old['size']
                and all(old[k] == new[k] for k in stable)):
            audit_files.add(log)
    if not changed & audit_files or changed - audit_files - {'.', 'secrets.db'}:
        return False
    if 'secrets.db' not in changed:
        return True
    # Older engines chmod even an already-private database on each read.
    # A restored mtime can hide an actual edit. Check bytes before deferring.
    old, new = previous.get('secrets.db'), current.get('secrets.db')
    return (secret_digest is not None and old is not None and new is not None
            and all(old[k] == new[k] for k in (*stable, 'size', 'mtime_ns'))
            and small_secret_db_digest(cfg, new) == secret_digest)


def watch(backup):
    audit_window = backup.cfg.get('audit_batch_seconds', 0)
    if type(audit_window) is not int or not 0 <= audit_window <= 300:
        raise BackupError('INVALID_AUDIT_BATCH_SECONDS')
    if audit_window and backup.cfg.get('min_change_interval_seconds', 0):
        raise BackupError('CONFLICTING_CAPTURE_INTERVALS')
    watcher = change_watcher(backup.cfg['vault'])
    global _stop_signal
    running = True
    def stop(signum, frame):
        nonlocal running
        running = False
        request_stop(signum, frame)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGHUP, stop)
    next_hour = 0.0
    next_mirror = 0.0
    next_change = 0.0
    failure_code, failure_streak, failure_since = None, 0, 0.0
    anchor_seen = anchor_stamp(backup.cfg)
    first_event = last_event = None
    urgent_since = None
    next_classification = 0.0
    baseline = secret_digest = None
    classify_pending = False
    try:
        while running:
            now = time.monotonic()
            # An optional minimum spacing groups frequent small writes into one point.
            due = (first_event is not None and now >= next_change
                   and (now - last_event >= 2 or now - first_event >= 30))
            # A failed capture leaves no trusted inventory to classify against.
            # Use the ordinary quiet/30-second schedule until a capture succeeds.
            if first_event is not None and audit_window and baseline is not None:
                if classify_pending and urgent_since is None and now >= next_classification:
                    try:
                        audit_only = only_audit_changed(baseline, inventory(backup.cfg['vault']),
                                                       cfg=backup.cfg, secret_digest=secret_digest)
                    except (BackupError, OSError):
                        audit_only = False
                    if not audit_only:
                        urgent_since = now
                    classify_pending = False
                    next_classification = now + 1
                due = (now >= next_change
                       and (now >= first_event + audit_window
                            or (urgent_since is not None and now >= urgent_since + 2)))
            if failure_streak and anchor_stamp(backup.cfg) != anchor_seen:
                failure_code, failure_streak = None, 0
                next_change = 0.0
                if first_event is None:
                    first_event = last_event = now
            if now >= next_hour or due:
                anchor_seen = anchor_stamp(backup.cfg)  # replaced during or after: wait ends
                success = backup.once()
                # The same capture error again and again is a condition, not a
                # transient: hold off further change-triggered captures, longer
                # each time. Success or a different error starts over.
                if backup.capture_attempted:
                    code = backup.capture_failure
                    if code is None or not ledger_capture_error(code):
                        failure_code, failure_streak = None, 0
                    elif code == failure_code:
                        failure_streak += 1
                    else:
                        failure_code, failure_streak, failure_since = code, 1, time.monotonic()
                baseline = backup.capture_inventory if success and audit_window else None
                secret_digest = (small_secret_db_digest(backup.cfg, baseline.get('secrets.db'))
                                 if baseline else None)
                urgent_since = None
                next_classification = 0.0
                dirty = watcher.poll(0)
                watcher.refresh()
                if success:
                    try:
                        dirty = dirty or inventory(backup.cfg['vault']) != backup.capture_inventory
                    except (BackupError, OSError):
                        dirty = True
                next_hour = time.monotonic() + 3600
                wait = capture_backoff(failure_streak)
                if (failure_code in IN_FLIGHT_CAPTURE_ERRORS
                        and time.monotonic() - failure_since < IN_FLIGHT_GRACE_SECONDS):
                    wait = 0
                next_change = time.monotonic() + max(
                    backup.cfg.get('min_change_interval_seconds', 0), wait)
                if backup.capture_replicated or not next_mirror:
                    next_mirror = time.monotonic() + backup.mirror_interval
                classify_pending = dirty
                first_event = last_event = time.monotonic() if dirty else None
            elif now >= next_mirror:
                backup.replicate()
                next_mirror = time.monotonic() + backup.mirror_interval
            if watcher.poll(1):
                classify_pending = True
                last_event = time.monotonic()
                if first_event is None:
                    first_event = last_event
    finally:
        watcher.close()
        _stop_signal = None


def overlaps(first, second):
    return first == second or first in second.parents or second in first.parents


def restore_destination(cfg, destination, extra=()):
    """Accept only a NEW directory away from the vault, backups and identity."""
    destination = Path(destination)
    if destination.exists() or destination.is_symlink():
        raise BackupError('RESTORE_DESTINATION_EXISTS')
    resolved = destination.resolve()
    protected = [Path(cfg['vault']).resolve(), Path(cfg['state']).resolve(),
                 Path(cfg['identity']).resolve().parent]
    if cfg.get('compact_archive'):
        protected.append(Path(cfg['compact_archive']).resolve())
    protected += [Path(p).resolve() for p in extra]
    if not destination.is_absolute() or any(overlaps(resolved, p) for p in protected):
        raise BackupError('RESTORE_REQUIRES_ISOLATED_ABSOLUTE_DESTINATION')
    return resolved


def protected_ancestors(path):
    """No other user may replace any directory on the way to path."""
    for directory in Path(path).resolve().parents:
        info = directory.stat()
        # A root-owned sticky directory does not let others rename our entries.
        if (info.st_uid not in (0, os.geteuid())
                or (info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
            return False
    return True


def require_protected_parent(parent):
    info = parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not protected_ancestors(parent):
        raise BackupError('RESTORE_PARENT_NOT_PROTECTED')


STAGING_PREFIXES = ('.restore-', '.verify-')


@contextlib.contextmanager
def staging_registry(cfg):
    state = Path(cfg['state'])
    secure_dir(state)
    registry = state / 'staging'
    secure_dir(registry)
    with open(state / 'staging.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield registry


@contextlib.contextmanager
def private_staging(cfg, parent, prefix):
    """A plaintext directory which a later run removes if this one is killed."""
    require_protected_parent(parent)
    path = parent / (prefix + uuid.uuid4().hex)
    with staging_registry(cfg) as registry:
        marker = open(registry / path.name, 'x')
        fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker.write(str(path))
        marker.flush()
        os.fsync(marker.fileno())
        sync_directory(registry)
    with marker:
        try:
            path.mkdir(mode=0o700)
            yield path
        finally:
            if path.exists():
                shutil.rmtree(path)
            os.unlink(marker.name)


def sweep_staging(cfg):
    """Remove staging left by killed restores and verifications."""
    removed = []
    if not (Path(cfg['state']) / 'staging').is_dir():
        return removed
    with staging_registry(cfg) as registry:
        for entry in registry.iterdir():
            with open(entry) as marker:
                try:
                    fcntl.flock(marker, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue  # in use
                path = Path(marker.read())
            if path.name == entry.name and path.name.startswith(STAGING_PREFIXES):
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    info = None
                if info:
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                        continue  # keep the record for an operator
                    shutil.rmtree(path)
                    removed.append(path)
            entry.unlink()
    return removed


def validate_image(image):
    """Check an extracted image against its manifest, databases and audit chain."""
    manifest = json.loads((image / 'backup-manifest.json').read_text())
    if manifest.get('format') != 1:
        raise BackupError('UNKNOWN_BACKUP_FORMAT')
    names = set(manifest['files'])
    actual = {str(p.relative_to(image)) for p in image.rglob('*')}
    if not set(REQUIRED).issubset(names) or names | {'backup-manifest.json'} != actual:
        raise BackupError('RESTORE_INVENTORY_MISMATCH')
    if 'backup-manifest.json' in names:
        raise BackupError('RESERVED_BACKUP_METADATA_NAME')
    for name, info in manifest['files'].items():
        p = Path(name)
        if p.is_absolute() or '..' in p.parts:
            raise BackupError('UNSAFE_MANIFEST_PATH')
        path = image / name
        if info['kind'] not in ('file', 'dir') or (info['kind'] == 'dir') != path.is_dir():
            raise BackupError('RESTORE_KIND_INVALID')
        if any(type(info[k]) is not int or info[k] < 0 for k in ('uid', 'gid', 'mode')) or info['mode'] > 0o777:
            raise BackupError('RESTORE_METADATA_INVALID')
        if info['kind'] == 'file' and digest(path) != info['sha256']:
            raise BackupError('RESTORE_CHECKSUM_FAILED')
        if name in DATABASES:
            with contextlib.closing(open_db(path)) as db:
                if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                    raise BackupError('RESTORE_DATABASE_INVALID')
    restored_audit = audit_state(image / 'broker-audit.sqlite3')
    # Backups made before anchor support contain only head and pending.
    if any(restored_audit.get(k) != v for k, v in manifest['audit'].items()):
        raise BackupError('RESTORE_AUDIT_MISMATCH')
    verify_audit(image / 'broker-audit.sqlite3')
    check_historical_pending(image / 'broker-audit.sqlite3', restored_audit,
                             manifest.get('historical_anchor'))
    return manifest


def publish_restore(image, resolved):
    manifest = validate_image(image)
    names = set(manifest['files'])
    (image / 'backup-manifest.json').unlink()
    # All validation precedes ownership changes; directories are applied
    # deepest first while staging remains hidden by its protected parent.
    for name in sorted(names, key=lambda n: len(Path(n).parts), reverse=True):
        info = manifest['files'][name]
        os.chmod(image / name, info['mode'])
        if os.geteuid() == 0:
            os.chown(image / name, info['uid'], info['gid'])
    os.chmod(image, manifest['root']['mode'])
    if os.geteuid() == 0:
        os.chown(image, manifest['root']['uid'], manifest['root']['gid'])
    # Destination must be on the same filesystem: no partial cross-device copy.
    require_protected_parent(resolved.parent)
    # mkdir is exclusive. Never replace a directory created by another
    # process since the initial check; this reserved target is ours only.
    resolved.mkdir(mode=0o700)
    try:
        os.rename(image, resolved)
    except BaseException:
        resolved.rmdir()
        raise


def restore(cfg, revision, destination, *, repo=None):
    """Restore to a NEW isolated directory only, never overwrite the live vault."""
    resolved = restore_destination(cfg, destination)
    if not revision or any(c not in '0123456789abcdef' for c in revision) or len(revision) != 40:
        raise BackupError('RESTORE_REQUIRES_FULL_COMMIT_SHA')
    state = Path(cfg['state'])
    secure_dir(state)
    with private_staging(cfg, state, '.restore-') as tmp:
        tmp = Path(tmp)
        encrypted = tmp / 'vault.tar.age'
        # Binary ciphertext goes to a file, never console output.
        encrypted.write_bytes(run([cfg.get('git', '/usr/bin/git'), '-C', str(repo or state / 'history'),
                                   'show', revision + ':vault.tar.age']))
        archive = tmp / 'vault.tar'
        run([cfg.get('age', DEFAULT_AGE), '-d',
             '-i', cfg['identity'], '-o', str(archive), str(encrypted)])
        extracted = tmp / 'extracted'
        extracted.mkdir(mode=0o700)
        with tarfile.open(archive, 'r:*') as tar:
            members = tar.getmembers()
            for member in members:
                p = Path(member.name)
                if p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0] != 'vault':
                    raise BackupError('UNSAFE_ARCHIVE_PATH')
                if not (member.isfile() or member.isdir()):
                    raise BackupError('UNSAFE_ARCHIVE_MEMBER')
            # All members are regular files/directories rooted at vault.
            for member in members:
                target = extracted / member.name
                if member.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with tar.extractfile(member) as src, open(target, 'xb') as dst:
                        shutil.copyfileobj(src, dst)
        publish_restore(extracted / 'vault', resolved)
    return {'restored': True, 'commit': revision, 'destination': str(resolved)}


# ---------------------------------------------------------------------------
# Compact archive. One Git commit per recovery point holds one immutable
# segment: the point's file list and metadata plus its changed 4 KiB pages,
# compressed as a single xz stream and then encrypted to the age recipient.
# Appending needs only the recipient and a private index of keyed page digests;
# reading a segment needs the recovery identity.

COMPACT_FORMAT = 'sudo-secretspec-compact'
COMPACT_MAGIC = b'SSCOMPACT1\n'
COMPACT_BLOB = 'segment.age'
COMPACT_PAGE = 4096
COMPACT_BLOCK = 64 * COMPACT_PAGE
COMPACT_DIGEST = 20
COMPACT_LENGTH = struct.Struct('>I')
COMPACT_FRAME = struct.Struct('>IQI')  # entry index, file offset, length
COMPACT_PRESET = 4
COMPACT_DECODER_MEMORY = 64 * 1024 * 1024
COMPACT_CHUNK = 1024 * 1024
COMPACT_MAPPED = 1024 * 1024  # larger file contents get their own mapping
COMPACT_MEMORY_LIMIT = 1024 * 1024 * 1024
COMPACT_MAX_ENTRIES = 65535
COMPACT_PUSH_BYTES = 4 * 1024 * 1024
COMPACT_PUSH_COMMITS = 64
COMPACT_REPACK_EVERY = 256
COMPACT_CHECKPOINT_POINTS = 1024
COMPACT_CHECKPOINT_BYTES = 256 * 1024 * 1024
COMPACT_SCRUB_SECONDS = 86400

# data is None for a directory. Names are the original tar member names.
Member = collections.namedtuple('Member', 'name data mode uid gid mtime')
Point = collections.namedtuple('Point', 'number commit full origin archive bytes', defaults=(None,))


def is_hex(value, *lengths):
    return (isinstance(value, str) and len(value) in lengths
            and all(c in '0123456789abcdef' for c in value))


def memory_limit(cfg):
    return cfg.get('compact_memory_limit_bytes', COMPACT_MEMORY_LIMIT)


def file_buffer(size):
    """Writable zeroed bytes for one file's contents.

    A large file gets a private anonymous mapping, returned to the system as
    soon as it is dropped. macOS keeps a freed heap block resident when the
    next request is slightly larger, as it is for each point of a growing
    database, so the process would grow by one database per point.
    """
    if size < COMPACT_MAPPED:
        return bytearray(size)
    try:
        return mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANON)
    except OSError:
        raise MemoryError from None


def file_contents(path, size):
    """Read one privately staged file of a known size into a file_buffer."""
    data, at = file_buffer(size), 0
    with open(path, 'rb', buffering=0) as source, memoryview(data) as view:
        while at < size:
            count = source.readinto(view[at:])
            if not count:
                break
            at += count
        if at != size or source.read(1):
            raise BackupError('CAPTURE_IMAGE_CHANGED')
    return data


def check_member_name(name, seen_directories):
    if name == 'vault' and not seen_directories:
        return
    path = PurePosixPath(name)
    if (not name.startswith('vault/') or path.as_posix() != name or '..' in path.parts
            or '\0' in name or path.parent.as_posix() not in seen_directories):
        raise BackupError('UNSAFE_ARCHIVE_PATH')


def check_manifest(data, digests):
    """The original manifest must describe exactly these members.

    digests maps each member name to its SHA-256, or None for a directory.
    """
    try:
        manifest = json.loads(bytes(data))
        files = manifest['files']
        if manifest['format'] != 1:
            raise BackupError('UNKNOWN_BACKUP_FORMAT')
        actual = {name[len('vault/'):] for name in digests
                  if name not in ('vault', 'vault/backup-manifest.json')}
        if set(files) != actual or not set(REQUIRED).issubset(actual):
            raise BackupError('RESTORE_INVENTORY_MISMATCH')
        for name, info in files.items():
            found = digests['vault/' + name]
            if info['kind'] != ('dir' if found is None else 'file'):
                raise BackupError('RESTORE_KIND_INVALID')
            if found is not None and info['sha256'] != found:
                raise BackupError('RESTORE_CHECKSUM_FAILED')
    except (KeyError, TypeError, ValueError, AttributeError):
        raise BackupError('RESTORE_MANIFEST_INVALID') from None


def page_digests(data, key, old=None, old_data=None):
    """Return concatenated page digests and the offsets that differ from old."""
    old_digests = old[2] if old else b''
    digests, changed = bytearray(), []
    for start in range(0, len(data), COMPACT_BLOCK):
        block = data[start:start + COMPACT_BLOCK]
        # With the previous bytes at hand, skip hashing identical blocks.
        if old and old_data is not None and old_data[start:start + COMPACT_BLOCK] == block:
            first = start // COMPACT_PAGE * COMPACT_DIGEST
            count = (len(block) + COMPACT_PAGE - 1) // COMPACT_PAGE
            digests += old_digests[first:first + count * COMPACT_DIGEST]
            continue
        for offset in range(0, len(block), COMPACT_PAGE):
            value = hashlib.blake2b(block[offset:offset + COMPACT_PAGE], key=key,
                                    digest_size=COMPACT_DIGEST).digest()
            at = (start + offset) // COMPACT_PAGE * COMPACT_DIGEST
            if old_digests[at:at + COMPACT_DIGEST] != value:
                changed.append(start + offset)
            digests += value
    return bytes(digests), changed


def decoded_bound(limit):
    return limit + limit // 128 + 32 * 1024 * 1024


def check_entries(entries, limit):
    """Every structural bound on a segment's file list, for writer and reader.

    Returns each file's (length, SHA-256) and the total length.
    """
    if not 0 < len(entries) <= COMPACT_MAX_ENTRIES or list(entries[0][:2]) != ['vault', -1]:
        raise BackupError('COMPACT_SEGMENT_INVALID')
    directories, wanted, total = set(), {}, 0
    for name, length, sha, mode, uid, gid, mtime in entries:
        check_member_name(name, directories)
        if name in wanted or name in directories or any(
                type(v) is not int or v < 0 for v in (mode, uid, gid)):
            raise BackupError('COMPACT_SEGMENT_INVALID')
        if length == -1 and sha is None:
            directories.add(name)
        elif type(length) is int and length >= 0 and is_hex(sha, 64):
            wanted[name] = (length, sha)
            total += length
        else:
            raise BackupError('COMPACT_SEGMENT_INVALID')
    if total > limit:
        raise BackupError('COMPACT_MEMORY_LIMIT')
    return wanted, total


def compact_encode(members, fields, previous, key, previous_data=None, limit=COMPACT_MEMORY_LIMIT):
    """Build one compressed segment and the page index which follows it."""
    entries, pages, changes, directories = [], {}, [], set()
    for number, member in enumerate(members):
        check_member_name(member.name, directories)
        if member.data is None:
            directories.add(member.name)
            entries.append([member.name, -1, None, member.mode, member.uid, member.gid, member.mtime])
            continue
        sha = hashlib.sha256(member.data).hexdigest()
        entries.append([member.name, len(member.data), sha, member.mode,
                        member.uid, member.gid, member.mtime])
        old = previous.get(member.name)
        if old and old[:2] == (len(member.data), sha):
            pages[member.name] = old
            continue
        digests, changed = page_digests(
            member.data, key, old, (previous_data or {}).get(member.name))
        pages[member.name] = (len(member.data), sha, digests)
        changes.extend((number, offset) for offset in changed)
    # Never publish a point which a restore with this limit would refuse.
    check_entries(entries, limit)
    header = json.dumps(dict(fields, format=COMPACT_FORMAT, version=1, entries=entries),
                        sort_keys=True, separators=(',', ':')).encode()
    raw = len(COMPACT_MAGIC) + COMPACT_LENGTH.size + len(header) + sum(
        COMPACT_FRAME.size + min(COMPACT_PAGE, len(members[n].data) - at) for n, at in changes)
    if raw > decoded_bound(limit):
        raise BackupError('COMPACT_MEMORY_LIMIT')
    compressor = lzma.LZMACompressor(format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                                     preset=COMPACT_PRESET)
    output = [compressor.compress(COMPACT_MAGIC + COMPACT_LENGTH.pack(len(header)) + header)]
    for number, offset in changes:
        piece = members[number].data[offset:offset + COMPACT_PAGE]
        output.append(compressor.compress(
            COMPACT_FRAME.pack(number, offset, len(piece)) + bytes(piece)))
    output.append(compressor.flush())
    return b''.join(output), pages


class SegmentReader:
    """Decompress one segment as it arrives, bounding dictionary and output."""
    def __init__(self, source, limit):
        self.source = source
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,
                                             memlimit=COMPACT_DECODER_MEMORY)
        self.bound = decoded_bound(limit)
        self.buffer = bytearray()
        self.produced = 0

    def read(self, size):
        """Return size bytes, or fewer only where the segment ends."""
        while len(self.buffer) < size and not self.decoder.eof:
            data = b''
            if self.decoder.needs_input:
                data = self.source.read(COMPACT_CHUNK)
                if not data:
                    raise BackupError('COMPACT_SEGMENT_INVALID')
            try:
                block = self.decoder.decompress(data, max_length=COMPACT_CHUNK)
            except (lzma.LZMAError, EOFError):
                raise BackupError('COMPACT_SEGMENT_INVALID') from None
            self.produced += len(block)
            if self.produced > self.bound:
                raise BackupError('COMPACT_SEGMENT_INVALID')
            self.buffer += block
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result

    def finish(self):
        """Require that nothing follows what has been read."""
        if self.read(1) or self.decoder.unused_data or self.source.read(1):
            raise BackupError('COMPACT_SEGMENT_INVALID')


def check_origin(origin, previous, first):
    """Bind preserved original commit metadata to its commit id and ancestry."""
    commit = origin['commit']
    body = base64.b64decode(origin['object'], validate=True)
    algorithm = hashlib.sha1 if len(commit) == 40 else hashlib.sha256
    if not is_hex(commit, 40, 64) or algorithm(b'commit %d\0' % len(body) + body).hexdigest() != commit:
        raise BackupError('COMPACT_ORIGIN_INVALID')
    parents = [line[7:].decode('ascii') for line in body.split(b'\n\n')[0].split(b'\n')
               if line.startswith(b'parent ')]
    if (first and parents) or (previous and parents != [previous]):
        raise BackupError('COMPACT_ORIGIN_ORDER_INVALID')
    return commit


class CompactReplay:
    """Apply consecutive segments in memory, refusing gaps and substitutions."""
    def __init__(self, cfg, start=0, parent=None):
        self.cfg = cfg
        self.start = start
        self.predecessor_verified = True
        self.next = start
        self.parent = parent
        self.files = {}
        self.digests = {}
        self.entries = []
        self.origin = None

    def apply(self, ciphertext, point, verify='changed'):
        """verify: 'changed' hashes touched files, 'all' every file, None neither.

        The segment is applied while it is still being decrypted, so a replay
        which raised holds partial data and must be discarded.
        """
        with tempfile.TemporaryFile() as source:  # ciphertext only
            source.write(ciphertext)
            source.seek(0)
            with streamed([self.cfg.get('age', DEFAULT_AGE), '-d', '-i', self.cfg['identity']],
                          source) as plain:
                reader = SegmentReader(plain, memory_limit(self.cfg))
                try:
                    self._apply(reader, point, verify)
                except (KeyError, TypeError, ValueError, IndexError, struct.error,
                        UnicodeError):
                    raise BackupError('COMPACT_SEGMENT_INVALID') from None
                reader.finish()
        self.parent = hashlib.sha256(ciphertext).hexdigest()
        self.next += 1

    def _apply(self, reader, point, verify):
        if reader.read(len(COMPACT_MAGIC)) != COMPACT_MAGIC:
            raise BackupError('COMPACT_SEGMENT_INVALID')
        size = COMPACT_LENGTH.unpack(reader.read(COMPACT_LENGTH.size))[0]
        header = json.loads(reader.read(size))
        if header['format'] != COMPACT_FORMAT or header['version'] != 1:
            raise BackupError('COMPACT_FORMAT_UNKNOWN')
        if header['parent'] != self.parent and self.next == self.start > 0 and point.full:
            # A full checkpoint stands alone; its damaged predecessor is reported.
            self.predecessor_verified = False
        elif header['parent'] != self.parent:
            raise BackupError('COMPACT_CHAIN_INVALID')
        if (header['point'] != self.next or point.number != self.next
                or header['archive'] != point.archive
                or header['full'] is not point.full or (self.next == 0 and not point.full)):
            raise BackupError('COMPACT_CHAIN_INVALID')
        origin = header['origin']
        commit = check_origin(origin, self.origin, self.next == 0) if origin else None
        if commit != point.origin:
            raise BackupError('COMPACT_CHAIN_INVALID')
        self.origin = commit
        entries = header['entries']
        wanted = check_entries(entries, memory_limit(self.cfg))[0]
        if point.full:
            # Start from zeros in the buffers already held: new, slightly larger
            # ones would leave the old ones resident on macOS.
            self.digests = {}
            for buffer in self.files.values():
                for at in range(0, len(buffer), COMPACT_CHUNK):
                    buffer[at:at + COMPACT_CHUNK] = bytes(min(COMPACT_CHUNK, len(buffer) - at))
        for name in set(self.files) - set(wanted):
            del self.files[name]
        touched = set()
        for name, (length, sha) in wanted.items():
            buffer = self.files.get(name)
            if buffer is None:
                buffer = self.files[name] = bytearray(length)
            if len(buffer) != length or self.digests.get(name) != sha:
                touched.add(name)
            del buffer[length:]
            while len(buffer) < length:
                buffer += bytes(min(COMPACT_CHUNK, length - len(buffer)))
        last = (-1, -1)
        while True:
            frame = reader.read(COMPACT_FRAME.size)
            if not frame:
                break
            number, start, count = COMPACT_FRAME.unpack(frame)
            name, length = entries[number][:2]
            if ((number, start) <= last or name not in wanted or start % COMPACT_PAGE
                    or not 0 < count <= COMPACT_PAGE or start + count > length):
                raise BackupError('COMPACT_SEGMENT_INVALID')
            piece = reader.read(count)
            if len(piece) != count:
                raise BackupError('COMPACT_SEGMENT_INVALID')
            self.files[name][start:start + count] = piece
            touched.add(name)
            last = (number, start)
        for name in (wanted if verify == 'all' else touched if verify else ()):
            if hashlib.sha256(self.files[name]).hexdigest() != wanted[name][1]:
                raise BackupError('COMPACT_FILE_HASH_MISMATCH')
        self.digests = {name: sha for name, (_, sha) in wanted.items()}
        self.entries = entries

    def check_manifest(self):
        digests = {entry[0]: entry[2] for entry in self.entries}
        check_manifest(self.files.get('vault/backup-manifest.json', b''), digests)

    def write_image(self, directory):
        """Materialize the current point below an existing private directory."""
        for name, length, *_ in self.entries:
            if length < 0:
                (directory / name).mkdir(mode=0o700)
            else:
                with open(directory / name, 'xb') as out:
                    out.write(self.files[name])
        return directory / 'vault'


class CompactArchive:
    def __init__(self, cfg, path):
        self.cfg = cfg
        self.path = Path(path)
        # A recovered mirror is itself the bare repository.
        self.repo = self.path / 'repo.git'
        if not self.repo.exists() and (self.path / 'HEAD').is_file():
            self.repo = self.path
        self.index_path = self.path / 'writer-state.json'
        self.pending_path = self.path / 'writer-state.pending.json'
        self.migration_path = self.path / 'migration.json'

    def git(self, *args, input=None, timeout=120):
        return run([self.cfg.get('git', '/usr/bin/git'), '-c', 'core.hooksPath=/dev/null',
                    '-c', 'commit.gpgsign=false', '-c', 'gc.auto=0', '-c', 'maintenance.auto=false',
                    '-c', 'core.compression=0', '-c', 'core.fsync=all', '--git-dir', str(self.repo),
                    *args], input=input, env=git_environment(self.cfg), timeout=timeout)

    @contextlib.contextmanager
    def locked(self):
        parent = self.path.parent
        if not self.path.is_absolute() or not parent.is_dir():
            raise BackupError('COMPACT_DESTINATION_INVALID')
        info = parent.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not protected_ancestors(parent):
            raise BackupError('COMPACT_PARENT_NOT_PROTECTED')
        if not self.path.exists():
            self.path.mkdir(mode=0o700)
        secure_dir(self.path)
        # Never adopt a directory which holds anything else, such as old history.
        marker = self.path / 'archive.json'
        if not marker.exists() and any(
                p.name != 'writer.lock' and not p.name.startswith('.archive.json')
                for p in self.path.iterdir()):
            raise BackupError('COMPACT_DESTINATION_NOT_DEDICATED')
        with open(self.path / 'writer.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise BackupError('COMPACT_ARCHIVE_BUSY') from None
            if not marker.exists():
                atomic_json(marker, {'format': COMPACT_FORMAT, 'version': 1,
                                     'archive': uuid.uuid4().hex})
            self.initialize()
            yield self

    def archive_id(self):
        marker = json.loads((self.path / 'archive.json').read_text())
        if marker.get('format') != COMPACT_FORMAT or marker.get('version') != 1:
            raise BackupError('COMPACT_FORMAT_UNKNOWN')
        return marker['archive']

    def initialize(self):
        self.archive_id()
        if not (self.repo / 'config').is_file():
            if self.index_path.exists():
                raise BackupError('REPOSITORY_MISSING_OR_INCOMPLETE')
            self.git('init', '--bare', '--initial-branch=main')
        self.git('config', 'user.name', 'sudo-secretspec backup')
        self.git('config', 'user.email', 'backup@localhost')

    def head(self):
        return self.git('for-each-ref', '--format=%(objectname)', 'refs/heads/main').decode().strip() or None

    def points(self, tip=None):
        tip = tip or self.head()
        if tip is None:
            return []
        if not is_hex(tip, 40, 64):
            raise BackupError('COMPACT_TIP_INVALID')
        log = self.git('log', '--first-parent', '--reverse', '--no-show-signature',
                       '--format=%x01%H%x00%P%x00%B', tip, '--').decode()
        points, previous = [], ''
        for number, record in enumerate(log.split('\x01')[1:]):
            commit, parents, message = record.split('\0', 2)
            fields = dict(line.split(': ', 1) for line in message.splitlines() if ': ' in line)
            if (parents != previous or fields.get('point') != str(number)
                    or fields.get('base') not in ('full', 'delta') or 'origin' not in fields
                    or 'archive' not in fields):
                raise BackupError('COMPACT_CHAIN_INVALID')
            origin = None if fields['origin'] == '-' else fields['origin']
            size = fields.get('bytes', '')
            points.append(Point(number, commit, fields['base'] == 'full', origin, fields['archive'],
                                int(size) if size.isdigit() else None))
            previous = commit
        if (len({p.archive for p in points}) > 1
                or len({p.origin for p in points if p.origin}) != sum(bool(p.origin) for p in points)):
            raise BackupError('COMPACT_CHAIN_INVALID')
        return points

    def blob(self, commit):
        return self.git('cat-file', 'blob', commit + ':' + COMPACT_BLOB)

    def create_commit(self, ciphertext, point, previous):
        blob = self.git('hash-object', '-w', '--stdin', input=ciphertext).strip()
        tree = self.git('mktree', input=b'100644 blob %s\t%s\n' %
                        (blob, COMPACT_BLOB.encode())).decode().strip()
        message = ('Compact recovery point %d\n\npoint: %d\nbase: %s\norigin: %s\narchive: %s\n' %
                   (point.number, point.number, 'full' if point.full else 'delta',
                    point.origin or '-', point.archive))
        if point.bytes is not None:
            message += 'bytes: %d\n' % point.bytes
        parent = ['-p', previous] if previous else []
        return self.git('commit-tree', tree, *parent, '-m', message).decode().strip()

    def publish(self, commit, previous):
        # Compare-and-swap: a competing writer or rewritten ref is never replaced.
        self.git('update-ref', 'refs/heads/main', commit, previous or '0' * len(commit))

    def seal(self, members, point, parent, previous, key, origin=None, previous_data=None):
        fields = dict(archive=point.archive, point=point.number, parent=parent,
                      full=point.full, origin=origin)
        compressed, pages = compact_encode(members, fields, previous, key, previous_data,
                                           memory_limit(self.cfg))
        ciphertext = run([self.cfg.get('age', DEFAULT_AGE), '-r', self.cfg['recipient']],
                         input=compressed, timeout=600)
        return ciphertext, pages

    def index_value(self, commit, ciphertext_sha, number, pages, key):
        return {'format': 1, 'commit': commit, 'segment': ciphertext_sha, 'point': number,
                'key': base64.b64encode(key).decode(),
                'pages': {name: [size, sha, base64.b64encode(digests).decode()]
                          for name, (size, sha, digests) in pages.items()}}

    def load_index(self, head):
        """Return the usable writer index, finishing an interrupted publication."""
        def load(path):
            try:
                value = json.loads(path.read_text())
                if value['format'] != 1:
                    return None
                value['key'] = base64.b64decode(value['key'], validate=True)
                value['pages'] = {name: (size, sha, base64.b64decode(digests, validate=True))
                                  for name, (size, sha, digests) in value['pages'].items()}
                value['commit'], value['segment'], value['point']
                return value
            except (OSError, ValueError, KeyError, TypeError):
                return None
        if self.pending_path.exists():
            pending = load(self.pending_path)
            if pending and pending['commit'] == head:
                os.replace(self.pending_path, self.index_path)
            else:
                self.pending_path.unlink()
        return load(self.index_path)

    def check(self, head, index):
        """The head must be exactly, and intact, what the writer last published."""
        if index['commit'] != head:
            raise BackupError('COMPACT_ARCHIVE_DIVERGED')
        try:
            intact = (int(self.git('rev-list', '--count', head)) == index['point'] + 1
                      and hashlib.sha256(self.blob(head)).hexdigest() == index['segment'])
        except (BackupError, ValueError):
            intact = False
        if not intact:
            raise BackupError('COMPACT_HEAD_DAMAGED')

    def verified_head(self, expected):
        """Head matching the writer index, else the last recorded commit. Lock held."""
        head = self.head()
        index = self.load_index(head)
        if index:
            self.check(head, index)
        elif head != expected:
            raise BackupError('COMPACT_ARCHIVE_DIVERGED')
        return head

    def check_handoff(self, head):
        """Before the first point of its own, an archive must hold all full history."""
        history = Path(self.cfg['state']) / 'history'
        if not (history / '.git').exists():
            return
        origin = None
        if head:
            body = self.git('cat-file', 'commit', head).decode()
            origin = next((line[8:] for line in body.splitlines() if line.startswith('origin: ')), None)
            if origin == '-':
                return
        source = LegacyHistory(self.cfg, history)
        newest = source.git('for-each-ref', '--format=%(objectname)', '--count=1',
                            '--sort=-committerdate', 'refs/heads').strip()
        if not newest:
            return
        if not head:
            raise BackupError('COMPACT_MIGRATION_REQUIRED')
        if source.git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip() != origin:
            raise BackupError('COMPACT_MIGRATION_STALE')

    def tidy(self):
        """Remove what failed or killed writes left behind. Lock held."""
        for pattern in ('objects/pack/tmp_*', 'objects/pack/.tmp-*', 'objects/??/tmp_obj_*'):
            for path in self.repo.glob(pattern):
                with contextlib.suppress(OSError):
                    path.unlink()
        with contextlib.suppress(BackupError):
            self.git('prune', '--expire=now', timeout=600)

    def scrub(self):
        """Check every stored object against its id. Needs no identity."""
        with self.locked():
            self.tidy()
            self.git('fsck', '--full', '--no-dangling', '--no-progress', timeout=1800)

    def capture(self, image, expected=None, full=False):
        """Append one already validated capture image. Needs no identity.

        expected is the last commit recorded in status; full asks for a
        checkpoint. Returns (commit, incident codes).
        """
        with self.locked():
            if self.migration_path.exists() and not json.loads(
                    self.migration_path.read_text()).get('complete'):
                raise BackupError('COMPACT_MIGRATION_INCOMPLETE')
            head = self.head()
            self.check_handoff(head)
            incidents = []
            try:
                self.verified_head(expected)
            except BackupError as exc:
                if str(exc) != 'COMPACT_HEAD_DAMAGED':
                    raise
                incidents.append(str(exc))
            index = self.load_index(head)
            members = image_members(image, memory_limit(self.cfg))
            if index:
                number, parent = index['point'] + 1, index['segment']
            else:
                number = int(self.git('rev-list', '--count', head)) if head else 0
                parent = hashlib.sha256(self.blob(head)).hexdigest() if head else None
            if head and (index is None or incidents):
                incidents.append('COMPACT_FULL_CHECKPOINT')
            if index and not incidents:
                points = self.cfg.get('compact_checkpoint_points', COMPACT_CHECKPOINT_POINTS)
                size = self.cfg.get('compact_checkpoint_bytes', COMPACT_CHECKPOINT_BYTES)
                full = full or bool(
                    (points and number - index.get('full_point', 0) >= points)
                    or (size and index.get('delta_bytes', 0) >= size))
            full = full or index is None or bool(incidents)
            previous, key = (({}, os.urandom(32)) if full
                             else (index['pages'], index['key']))
            total = sum(len(m.data) for m in members if m.data is not None)
            point = Point(number, None, full, None, self.archive_id(), total)
            ciphertext, pages = self.seal(members, point, parent, previous, key)
            try:
                commit = self.create_commit(ciphertext, point, head)
                check_stop()
                counters = {'full_point': number if full else index.get('full_point', 0),
                            'delta_bytes': 0 if full else index.get('delta_bytes', 0) + len(ciphertext)}
                atomic_json(self.pending_path, dict(self.index_value(
                    commit, hashlib.sha256(ciphertext).hexdigest(), number, pages, key), **counters))
                sync_directory(self.path)
                self.publish(commit, head)
            except (BackupError, OSError):
                self.tidy()
                raise BackupError('COMPACT_PUBLISH_FAILED') from None
            os.replace(self.pending_path, self.index_path)
            if number % COMPACT_REPACK_EVERY == COMPACT_REPACK_EVERY - 1:
                # Packing only saves space; the point is already published.
                try:
                    self.repack('-d')
                except BackupError:
                    self.tidy()
                    incidents.append('COMPACT_REPACK_FAILED')
            return commit, incidents

    def repack(self, *args):
        self.git('-c', 'pack.window=0', '-c', 'pack.threads=1', '-c', 'pack.compression=0',
                 '-c', 'core.bigFileThreshold=1m', 'repack', '-q', *args, timeout=1800)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def image_members(image, limit):
    """Read a private capture image in the order the original format archives it."""
    members, total = [], 0

    def visit(path, name):
        nonlocal total
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            data = None
        elif stat.S_ISREG(info.st_mode):
            total += info.st_size
            if total > limit:
                raise BackupError('COMPACT_MEMORY_LIMIT')
            data = file_contents(path, info.st_size)
        else:
            raise BackupError('VAULT_SPECIAL_FILE')
        members.append(Member(name, data, stat.S_IMODE(info.st_mode), info.st_uid,
                              info.st_gid, int(info.st_mtime)))
        if data is None:
            for child in sorted(os.listdir(path)):
                visit(path / child, name + '/' + child)

    visit(Path(image), 'vault')
    return members


class LegacyHistory:
    """Read-only access to the original one-archive-per-commit history."""
    def __init__(self, cfg, repo):
        self.cfg = cfg
        self.repo = Path(repo)

    def git(self, *args, output=None):
        return run([self.cfg.get('git', '/usr/bin/git'), '-c', 'core.hooksPath=/dev/null',
                    '-C', str(self.repo), *args], output=output,
                   env=dict(git_environment(self.cfg), GIT_OPTIONAL_LOCKS='0'))

    def revisions(self, tip=None):
        if tip is not None and not is_hex(tip, 40, 64):
            raise BackupError('RESTORE_REQUIRES_FULL_COMMIT_SHA')
        tip = tip or self.git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip()
        revisions = self.git('rev-list', '--first-parent', '--reverse', tip, '--').decode().split()
        if len(revisions) != int(self.git('rev-list', '--count', tip, '--')):
            raise BackupError('MIGRATION_SOURCE_NOT_LINEAR')
        return revisions

    def snapshot(self, revision, keep=True):
        """Check one original snapshot as it is decrypted; no plaintext reaches disk.

        Returns its members and each file's SHA-256. Without keep, contents are
        only hashed a block at a time and no members are returned.
        """
        limit = memory_limit(self.cfg)
        members, digests, directories, total, count, manifest = [], {}, set(), 0, 0, b''
        with tempfile.TemporaryFile() as source:  # ciphertext only
            self.git('cat-file', 'blob', revision + ':vault.tar.age', output=source)
            source.seek(0)
            with streamed([self.cfg.get('age', DEFAULT_AGE), '-d', '-i', self.cfg['identity']],
                          source) as plain:
                try:
                    stream = gzip.GzipFile(fileobj=plain)
                    with tarfile.open(fileobj=stream, mode='r|') as archive:
                        for member in archive:
                            if not (member.isfile() or member.isdir()) or member.size < 0:
                                raise BackupError('UNSAFE_ARCHIVE_MEMBER')
                            check_member_name(member.name, directories)
                            total += member.size
                            count += 1
                            if total > limit or count > COMPACT_MAX_ENTRIES:
                                raise BackupError('COMPACT_MEMORY_LIMIT')
                            data = sha = None
                            if member.isdir():
                                directories.add(member.name)
                            else:
                                named = member.name == 'vault/backup-manifest.json'
                                if keep or named:
                                    data = file_buffer(member.size)
                                sha = self.read_member(archive.extractfile(member),
                                                       member.size, data)
                                if named:
                                    manifest = data
                            digests[member.name] = sha
                            if keep:
                                members.append(Member(member.name, data, member.mode,
                                                      member.uid, member.gid, member.mtime))
                    tail = 0
                    while True:  # reaching the end makes gzip check its trailer
                        block = stream.read(COMPACT_CHUNK)
                        if not block:
                            break
                        tail += len(block)
                        if tail > COMPACT_CHUNK:
                            raise BackupError('UNSAFE_ARCHIVE_MEMBER')
                except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile):
                    raise BackupError('ORIGINAL_ARCHIVE_INVALID') from None
        if len(digests) != count:
            raise BackupError('UNSAFE_ARCHIVE_MEMBER')
        check_manifest(manifest, digests)
        return members, digests

    @staticmethod
    def read_member(handle, size, data):
        """Hash one file's contents, filling data (preallocated) when given."""
        hasher, at = hashlib.sha256(), 0
        while at < size:
            block = handle.read(min(COMPACT_CHUNK, size - at))
            if not block:
                raise BackupError('ORIGINAL_ARCHIVE_INVALID')
            hasher.update(block)
            if data is not None:
                data[at:at + len(block)] = block
            at += len(block)
        return hasher.hexdigest()


def disk_allocated(path):
    return sum(p.lstat().st_blocks * 512 for p in (path, *path.rglob('*')))


def emit_line(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def compact_migrate(cfg, destination, *, repo=None, tip=None, emit=emit_line):
    """Copy every original recovery point into a new archive. Safe to repeat."""
    destination = Path(destination)
    state = Path(cfg['state']).resolve()
    source = LegacyHistory(cfg, repo or state / 'history')
    resolved = destination.resolve()
    if (not destination.is_absolute() or resolved == state or resolved in state.parents or any(
            overlaps(resolved, Path(p).resolve()) for p in (
                cfg['vault'], source.repo, state / 'history', Path(cfg['identity']).parent))):
        raise BackupError('COMPACT_DESTINATION_NOT_DEDICATED')
    revisions = source.revisions(tip)
    archive = CompactArchive(cfg, resolved)
    with archive.locked():
        head = archive.head()
        points = archive.points(head)
        if any(p.origin != revision for p, revision in zip(points, revisions)):
            raise BackupError('MIGRATION_SOURCE_MISMATCH')
        # A tip older than what was migrated, or than an unfinished request,
        # must not replace the record of it. Later captures have no origin.
        recorded = (json.loads(archive.migration_path.read_text())['source_tip']
                    if archive.migration_path.exists() else None)
        if (any(p.origin is not None for p in points[len(revisions):])
                or (recorded is not None and recorded not in revisions)):
            raise BackupError('MIGRATION_SOURCE_OLDER')
        archive_id = archive.archive_id()
        # Resuming re-verifies everything already written before extending it.
        replay = CompactReplay(cfg)
        for point in points:
            check_stop()
            replay.apply(archive.blob(point.commit), point)
        resumed = len(points)
        if resumed < len(revisions):
            atomic_json(archive.migration_path, {'complete': False, 'source_tip': revisions[-1]})
        key = os.urandom(32)

        def current_pages():
            return {name: (len(data), replay.digests[name], page_digests(data, key)[0])
                    for name, data in replay.files.items()}

        previous = current_pages()
        payload, started = 0, time.monotonic()
        for number in range(resumed, len(revisions)):
            check_stop()
            if shutil.disk_usage(archive.path).free < cfg.get('min_free_bytes', 1024 ** 3):
                raise BackupError('LOW_DISK_SPACE')
            revision = revisions[number]
            members, digests = source.snapshot(revision)
            origin = {'commit': revision, 'object': base64.b64encode(
                source.git('cat-file', 'commit', revision)).decode()}
            point = Point(number, None, number == 0, revision, archive_id)
            ciphertext, previous = archive.seal(members, point, replay.parent, previous, key,
                                                origin, replay.files)
            del members  # never hold two points' originals at once
            # Read back before publishing: decrypt, replay and compare originals.
            replay.apply(ciphertext, point)
            if replay.digests != {n: d for n, d in digests.items() if d is not None}:
                raise BackupError('COMPACT_FILE_HASH_MISMATCH')
            commit = archive.create_commit(ciphertext, point, head)
            check_stop()
            archive.publish(commit, head)
            head = commit
            if archive.blob(commit) != ciphertext:
                raise BackupError('COMPACT_SEGMENT_INVALID')
            payload += len(ciphertext)
            if (number + 1) % 50 == 0 or number + 1 == len(revisions):
                emit({'event': 'migrated', 'completed': number + 1, 'points': len(revisions),
                      'new_payload_bytes': payload,
                      'elapsed_seconds': round(time.monotonic() - started, 1)})
        total = max(resumed, len(revisions))
        # Hand over to capture only while the archive ends with migrated points.
        if head and replay.origin is not None:
            archive.load_index(head)
            atomic_json(archive.index_path, archive.index_value(
                head, replay.parent, total - 1, previous, key))
        archive.repack('-a', '-d')
        atomic_json(archive.migration_path, {'complete': True, 'source_tip': revisions[-1]})
        return {'migrated': True, 'source_tip': revisions[-1], 'archive_tip': head,
                'points': total, 'added': max(0, len(revisions) - resumed),
                'allocated_bytes': disk_allocated(archive.path)}


def compact_verify(cfg, path, *, tip=None, source_repo=None, source_tip=None,
                   workdir=None, check_every=0, emit=emit_line):
    """Replay every point. Optionally compare originals and run restore checks."""
    archive = CompactArchive(cfg, path)
    points = archive.points(tip)
    if not points:
        raise BackupError('COMPACT_ARCHIVE_EMPTY')
    source, revisions = None, []
    if source_repo:
        source = LegacyHistory(cfg, source_repo)
        revisions = source.revisions(source_tip)
        if [p.origin for p in points[:len(revisions)]] != revisions:
            raise BackupError('COMPACT_SOURCE_NOT_COVERED')
    if check_every and not workdir:
        raise BackupError('COMPACT_WORKDIR_REQUIRED')
    if workdir:
        private = Path(workdir).resolve()
        others = [cfg['vault'], Path(cfg['identity']).parent, archive.path]
        others += [source_repo] if source_repo else []
        if not Path(workdir).is_absolute() or any(
                overlaps(private, Path(p).resolve()) for p in others):
            raise BackupError('COMPACT_WORKDIR_NOT_ISOLATED')
        require_protected_parent(private)
    replay = CompactReplay(cfg)
    hashes = compared = restored = 0
    for point in points:
        check_stop()
        replay.apply(archive.blob(point.commit), point)
        replay.check_manifest()
        hashes += len(replay.digests)
        if point.number < len(revisions):
            original = source.snapshot(point.origin, keep=False)[1]
            if replay.digests != {n: d for n, d in original.items() if d is not None}:
                raise BackupError('COMPACT_FILE_HASH_MISMATCH')
            compared += len(replay.digests)
        if workdir and (point is points[-1] or (check_every and point.number % check_every == 0)):
            with private_staging(cfg, private, '.verify-') as tmp:
                validate_image(replay.write_image(tmp))
            restored += 1
        if (point.number + 1) % 100 == 0:
            emit({'event': 'verified', 'completed': point.number + 1, 'points': len(points)})
    return {'verified': True, 'archive_tip': points[-1].commit, 'points': len(points),
            'file_hashes': hashes, 'original_file_hashes': compared,
            'database_and_audit_checks': restored}


def compact_restore(cfg, revision, destination, *, archive, tip=None):
    """Rebuild one point, named by its original or compact commit id."""
    if not is_hex(revision, 40):
        raise BackupError('RESTORE_REQUIRES_FULL_COMMIT_SHA')
    archive = CompactArchive(cfg, archive)
    resolved = restore_destination(cfg, destination, [archive.path])
    points = archive.points(tip)
    matches = [p for p in points if revision in (p.commit, p.origin)]
    if len(matches) != 1:
        raise BackupError('RESTORE_REVISION_NOT_FOUND')
    target = matches[0]
    full = [p.number for p in points[:target.number + 1] if p.full]
    if not full:
        raise BackupError('COMPACT_CHAIN_INVALID')
    start = full[-1]
    parent = None
    if start:
        with contextlib.suppress(BackupError):
            parent = hashlib.sha256(archive.blob(points[start - 1].commit)).hexdigest()
    replay = CompactReplay(cfg, start, parent)
    # Plaintext is only ever written inside the authorized destination's parent.
    require_protected_parent(resolved.parent)
    for point in points[start:target.number + 1]:
        check_stop()
        replay.apply(archive.blob(point.commit), point,
                     'all' if point.number == target.number else None)
    with private_staging(cfg, resolved.parent, '.restore-') as tmp:
        publish_restore(replay.write_image(tmp), resolved)
    result = {'restored': True, 'commit': revision, 'destination': str(resolved),
              'point': target.number}
    if not replay.predecessor_verified:
        result['damaged_before_point'] = start
    return result


def is_compact_repository(cfg, path):
    path = Path(path)
    if (path / 'repo.git').is_dir():
        return True
    if not (path / 'HEAD').is_file():
        return False  # not bare, so not a recovered compact mirror
    try:
        names = run([cfg.get('git', '/usr/bin/git'), '--git-dir', str(path), 'ls-tree',
                     '--name-only', 'refs/heads/main'], env=git_environment(cfg))
    except BackupError:
        return False
    return names.split() == [COMPACT_BLOB.encode()]


def restore_revision(cfg, revision, destination, *, repo=None, archive=None, tip=None):
    """Restore from whichever history holds the requested commit id."""
    if archive is None and repo is not None and is_compact_repository(cfg, repo):
        archive, repo = repo, None
    if archive is not None:
        return compact_restore(cfg, revision, destination, archive=archive, tip=tip)
    if repo is None and cfg.get('compact_archive'):
        history = Path(cfg['state']) / 'history'
        if tip is not None or (Path(cfg['compact_archive']) / 'repo.git').is_dir():
            try:
                return compact_restore(cfg, revision, destination,
                                       archive=cfg['compact_archive'], tip=tip)
            except BackupError as exc:
                # The original history is an independent copy of its own points.
                if tip is not None or not history.is_dir():
                    raise
                try:
                    result = restore(cfg, revision, destination)
                except BackupError:
                    raise exc from None
                return dict(result, source='original_history', compact_error=str(exc))
    if tip is not None:
        raise BackupError('COMPACT_TIP_REQUIRES_COMPACT_ARCHIVE')
    return restore(cfg, revision, destination, repo=repo)


def main():
    os.umask(0o077)
    # Plaintext passes through this process; never leave it in a core file.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('once')
    sub.add_parser('watch')
    sub.add_parser('status')
    p = sub.add_parser('restore')
    p.add_argument('revision')
    p.add_argument('destination')
    p.add_argument('--repo')
    p.add_argument('--archive', help='compact archive directory or recovered bare mirror')
    p.add_argument('--tip', help='trusted compact archive commit to restore from')
    p = sub.add_parser('compact-migrate')
    p.add_argument('destination')
    p.add_argument('--repo', help='original history (default: the configured local one)')
    p.add_argument('--tip', help='original commit to migrate up to')
    p = sub.add_parser('compact-verify')
    p.add_argument('--archive')
    p.add_argument('--tip')
    p.add_argument('--source-repo', help='compare every file with the original history')
    p.add_argument('--source-tip')
    p.add_argument('--workdir', help='private directory for database and audit checks')
    p.add_argument('--check-every', type=int, default=0)
    p = sub.add_parser('compact-list')
    p.add_argument('--archive')
    p.add_argument('--tip')
    args = parser.parse_args()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, request_stop)
    try:
        cfg = json.loads(Path(args.config).read_text())
        if 'source_id' in cfg:
            validate_source_id(cfg['source_id'])
        if args.command == 'restore':
            print(json.dumps(restore_revision(cfg, args.revision, args.destination, repo=args.repo,
                                              archive=args.archive, tip=args.tip)))
            return 0
        if args.command == 'compact-migrate':
            emit_line(compact_migrate(cfg, args.destination, repo=args.repo, tip=args.tip))
            return 0
        if args.command in ('compact-verify', 'compact-list'):
            archive = args.archive or cfg.get('compact_archive')
            if not archive:
                raise BackupError('COMPACT_ARCHIVE_NOT_CONFIGURED')
            if args.command == 'compact-list':
                for point in CompactArchive(cfg, archive).points(args.tip):
                    emit_line({'point': point.number, 'commit': point.commit,
                               'origin': point.origin, 'full': point.full, 'bytes': point.bytes})
                return 0
            emit_line(compact_verify(
                cfg, archive, tip=args.tip, source_repo=args.source_repo,
                source_tip=args.source_tip, workdir=args.workdir, check_every=args.check_every))
            return 0
        backup = Backup(cfg)
        if args.command == 'status':
            print(json.dumps({k: v for k, v in backup.status.items() if k != 'fingerprint'}, sort_keys=True))
        elif args.command == 'watch':
            watch(backup)
        else:
            return 0 if backup.once() else 1
    except (BackupError, sqlite3.Error, OSError, ValueError, MemoryError) as exc:
        print(str(exc) if isinstance(exc, BackupError) else type(exc).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
