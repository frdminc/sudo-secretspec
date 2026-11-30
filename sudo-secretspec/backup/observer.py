#!/usr/bin/env python3
"""Best-effort deletion attribution, independent of vault backups.

macOS uses Endpoint Security through /usr/bin/eslogger and requires root and
Full Disk Access. Linux (0.21.1-sudo.10+) uses the kernel backend in
observer_linux.py, requires root, and observes only after benchmark.py has
passed for this kernel, these helpers and these tools. Neither event source is
a stable API: unknown schemas, event loss and startup failures are explicit
health failures. Raw events, stderr, argv and environments are never persisted.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

DEFAULT_STATE = Path('/var/db/sudo-secretspec-backup/observer')
DEFAULT_VAULT = '/var/db/sudo-secretspec'
LINUX_STATE = Path('/var/lib/sudo-secretspec-backup/observer')
LINUX_VAULT = '/var/lib/sudo-secretspec'
LINUX_BACKEND = 'observer_linux.py'
LINUX_HELPERS = ('observer.py', LINUX_BACKEND, 'benchmark.py')
LINUX_TOOL_DIR = '/usr/bin'
STARTUP_TIMEOUT = 90
MIN_BENCHMARK_SECONDS = 600
MAX_CPU_PERCENT = 1.0
MAX_RSS_BYTES = 100 * 1024 * 1024
# Exit status for "not qualified on this host": the service must not retry it.
EXIT_UNQUALIFIED = 2
ROOT_UID = 0
MAX_LINE = 2 * 1024 * 1024
ROTATE_BYTES = 4 * 1024 * 1024
EVENTS = ('unlink', 'rename')  # macOS eslogger exposes directory removal as unlink.
SUPPORTED_SCHEMAS = {1}
# EndpointSecurity/ESTypes.h es_event_type_t ABI values. Current eslogger
# emits numeric enums; older fixtures/tools may use their symbolic spelling.
NUMERIC_EVENT_TYPES = {25: 'rename', 32: 'unlink'}


class ObserverError(Exception):
    pass


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def secure_directory(path: Path) -> None:
    """Never follow a planted state-dir symlink, including an ancestor."""
    absolute = path.absolute()
    for parent in reversed((absolute, *absolute.parents)):
        if parent.exists() or parent.is_symlink():
            if stat.S_ISLNK(parent.lstat().st_mode):
                if parent == Path('/var') and os.path.realpath(parent) == '/private/var':
                    continue  # The standard macOS /var alias, never an arbitrary symlink.
                raise ObserverError('state_path_symlink')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid():
        raise ObserverError('state_directory_owner')
    if stat.S_IMODE(meta.st_mode) != 0o700:
        raise ObserverError('state_directory_permissions')


def atomic_json(path: Path, value: dict) -> None:
    tmp = path.with_name('.' + path.name + '.' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def normal_path(value: object) -> str:
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value:
        raise ObserverError('event_path_invalid')
    return os.path.normpath(value)


class EventFilter:
    def __init__(self, vault: str):
        self.vaults = {normal_path(vault), os.path.realpath(vault)}
        self.ancestors = {str(p) for v in self.vaults for p in Path(v).parents}
        self.sequences: dict[str, int] = {}
        self.global_sequence: int | None = None
        self.events_seen = 0
        self.event_loss = 0

    def relevant(self, path: str) -> bool:
        return path in self.ancestors or any(
            path == v or path.startswith(v + '/') for v in self.vaults)

    def parse(self, value: dict) -> dict | None:
        if not isinstance(value, dict) or type(value.get('schema_version')) is not int or value.get('schema_version') not in SUPPORTED_SCHEMAS:
            raise ObserverError('unsupported_schema')
        raw_type = value.get('event_type')
        if type(raw_type) is int:
            event_type = NUMERIC_EVENT_TYPES.get(raw_type)
        elif isinstance(raw_type, str):
            event_type = raw_type.lower().removeprefix('es_event_type_').removeprefix('notify_')
        else:
            raise ObserverError('event_type_missing')
        if event_type not in EVENTS:
            raise ObserverError('unexpected_event_type')
        seq = value.get('seq_num')
        if type(seq) is not int or seq < 0:
            raise ObserverError('event_sequence_missing')
        previous = self.sequences.get(event_type)
        if previous is not None and seq != previous + 1:
            self.event_loss += max(1, seq - previous - 1)
        self.sequences[event_type] = seq
        # global_seq_num is not emitted on every supported macOS release.
        global_seq = value.get('global_seq_num')
        if global_seq is not None:
            if type(global_seq) is not int or global_seq < 0:
                raise ObserverError('event_sequence_invalid')
            if self.global_sequence is not None and global_seq != self.global_sequence + 1:
                self.event_loss += max(1, global_seq - self.global_sequence - 1)
            self.global_sequence = global_seq
        event = value.get('event', {}).get(event_type)
        if not isinstance(event, dict):
            raise ObserverError('event_payload_missing')
        if event_type == 'unlink':
            paths = [normal_path(event.get('target', {}).get('path'))]
        else:
            paths = [normal_path(event.get('source', {}).get('path'))]
            destination = event.get('destination')
            if not isinstance(destination, dict):
                raise ObserverError('rename_destination_missing')
            if 'existing_file' in destination:
                paths.append(normal_path(destination['existing_file'].get('path')))
            elif 'new_path' in destination:
                new = destination['new_path']
                directory = normal_path(new.get('dir', {}).get('path'))
                filename = new.get('filename')
                if not isinstance(filename, str) or not filename or '/' in filename or filename in ('.', '..'):
                    raise ObserverError('rename_filename_invalid')
                paths.append(normal_path(directory + '/' + filename))
            else:
                raise ObserverError('rename_destination_unsupported')
        self.events_seen += 1
        if not any(self.relevant(p) for p in paths):
            return None
        process = value.get('process')
        if not isinstance(process, dict):
            raise ObserverError('process_missing')
        token = process.get('audit_token', {})
        pid, uid = token.get('pid'), token.get('euid')
        if type(pid) is not int or type(uid) is not int:
            raise ObserverError('process_identity_missing')
        executable = normal_path(process.get('executable', {}).get('path'))
        record = {'observed_at': utc_now(), 'event': event_type,
                  'paths': paths, 'pid': pid, 'uid': uid, 'executable': executable}
        # Copy only a strict whitelist, never the raw process object or event.
        if isinstance(value.get('time'), str):
            record['event_time'] = value['time'][:128]
        for name in ('signing_id', 'team_id', 'cdhash'):
            if isinstance(process.get(name), str):
                record[name] = process[name][:512]
        return record


def append_incident(state: Path, record: dict, limit: int = ROTATE_BYTES) -> None:
    path = state / 'incidents.jsonl'
    if path.exists() or path.is_symlink():
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600:
            raise ObserverError('incident_file_permissions')
        if meta.st_size >= limit:
            # Retain archives forever; only the current writable file rotates.
            path.rename(state / ('incidents.' + str(time.time_ns()) + '.' + uuid.uuid4().hex + '.jsonl'))
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as stream:
        stream.write(json.dumps(record, sort_keys=True) + '\n')
        stream.flush()
        os.fsync(stream.fileno())



ROTATED_LOG = re.compile(r'incidents\.[0-9]+\.[0-9a-f]{32}\.jsonl')


def open_incident(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600:
        os.close(fd)
        raise ObserverError('incident_file_permissions')
    return os.fdopen(fd, 'rb')


def verify_archive(source, archive):
    source.seek(0)
    archive.seek(0)
    with lzma.open(archive, mode='rb') as recovered:
        while True:
            block = source.read(65536)
            if recovered.read(len(block) or 1) != block:
                raise ObserverError('incident_archive_mismatch')
            if not block:
                return


def archive_rotation(raw: Path, marker: Path, scratch: Path, dir_fd: int) -> tuple[int, int]:
    dest = raw.with_suffix('.jsonl.xz')
    with open_incident(raw) as src:
        start = os.fstat(src.fileno())
        if not os.path.lexists(dest):
            fd = os.open(scratch, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, 'w+b') as tmp:
                    with lzma.open(tmp, mode='wb', format=lzma.FORMAT_XZ, preset=1) as compressed:
                        shutil.copyfileobj(src, compressed, length=65536)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                    verify_archive(src, tmp)
                    os.link(scratch, dest)
            finally:
                scratch.unlink(missing_ok=True)
        else:
            with open_incident(dest) as archive:
                verify_archive(src, archive)
        os.fsync(dir_fd)
        end = raw.lstat()
        if (start.st_dev, start.st_ino, start.st_size, start.st_ctime_ns) != (
                end.st_dev, end.st_ino, end.st_size, end.st_ctime_ns):
            raise ObserverError('rotated_incident_changed')
        marker.unlink(missing_ok=True)
        raw.unlink()
        os.fsync(dir_fd)
        return start.st_size, dest.lstat().st_size


def compress_incidents(state: Path, limit: int) -> dict:
    """Process at most limit closed rotations, including failed attempts."""
    if limit < 1 or not state.is_dir():
        raise ObserverError('invalid_incident_archive_request')
    secure_directory(state)
    dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    count = before = after = 0
    first_error = None
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # One compressor, one private scratch name. Reclaim a killed writer's partial output.
        scratch = state / '.incident-xz.partial'
        if os.path.lexists(scratch):
            with open_incident(scratch):
                scratch.unlink()
        candidates = []
        for raw in state.glob('incidents.*.jsonl'):
            if ROTATED_LOG.fullmatch(raw.name):
                marker = raw.with_suffix('.archive-error.json')
                try:
                    priority = marker.lstat().st_mtime_ns
                except FileNotFoundError:
                    priority = -1
                candidates.append((priority, raw, marker))
        # Untouched files first. Among failures, retry the least recently attempted.
        for _, raw, marker in sorted(candidates)[:limit]:
            try:
                original, compressed = archive_rotation(raw, marker, scratch, dir_fd)
            except (ObserverError, OSError, EOFError, lzma.LZMAError) as exc:
                code = str(exc) if isinstance(exc, ObserverError) else type(exc).__name__
                atomic_json(marker, {'error': code})
                if first_error is None:
                    first_error = exc
                continue
            count += 1
            before += original
            after += compressed
        if first_error is not None:
            raise first_error
        failed = sum(1 for _ in state.glob('incidents.*.archive-error.json'))
    finally:
        os.close(dir_fd)
    return {'rotations': count, 'original_bytes': before, 'compressed_bytes': after,
            'failed_rotations': failed}


class IncidentMaintenance:
    """Compress one closed log at a time without stalling the event reader."""

    def __init__(self, state, health):
        self.state = state
        self.health = health
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.pending = None
        self.next_check = 0.0

    def collect(self, now):
        try:
            result = self.pending.result()
        except BlockingIOError:
            # An explicit maintenance command already owns the directory lock.
            self.next_check = now + 60
        except (ObserverError, OSError, EOFError, lzma.LZMAError) as exc:
            code = str(exc) if isinstance(exc, ObserverError) else type(exc).__name__
            if self.health.get('incident_archive_error') != code:
                print('observer: incident archive: ' + code, file=sys.stderr, flush=True)
            self.health['incident_archive_error'] = code
            self.next_check = now + 300
        else:
            if result.get('failed_rotations'):
                self.health.setdefault('incident_archive_error', 'unresolved_rotation')
            else:
                self.health.pop('incident_archive_error', None)
            # Drain an existing backlog gradually; check an idle directory hourly.
            self.next_check = now + (60 if result['rotations'] else 3600)
        self.pending = None

    def tick(self, now):
        if self.pending is not None and self.pending.done():
            self.collect(now)
        if self.pending is None and now >= self.next_check:
            self.pending = self.executor.submit(compress_incidents, self.state, 1)

    def close(self):
        self.executor.shutdown(wait=True)
        if self.pending is not None:
            self.collect(time.monotonic())


def cpu_seconds(value: str) -> float:
    parts = value.split(':')
    result = 0.0
    for part in parts:
        result = result * 60 + float(part)
    return result


def process_tree_metrics(root_pid: int, own_pid: int) -> tuple[float, int]:
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,ppid=,time=,rss='],
                            capture_output=True, text=True, timeout=5, check=True)
    rows = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) == 4:
            rows[int(fields[0])] = (int(fields[1]), cpu_seconds(fields[2]), int(fields[3]) * 1024)
    if root_pid not in rows or own_pid not in rows:
        raise ObserverError('metrics_process_missing')
    pids = {root_pid}
    changed = True
    while changed:
        new = {pid for pid, (parent, _, _) in rows.items() if parent in pids}
        changed = bool(new - pids)
        pids |= new
    return (sum(rows[p][1] for p in pids if p in rows),
            sum(rows[p][2] for p in pids | {own_pid} if p in rows))


def load_backend():
    """Load the sibling backend by path: ``python -I`` omits the script directory."""
    path = Path(__file__).resolve().with_name(LINUX_BACKEND)
    spec = importlib.util.spec_from_file_location('observer_linux', path)
    if spec is None or not path.is_file():
        raise ObserverError('backend_missing')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def resolve_tools(names, overrides: dict | None = None,
                  directory: str = LINUX_TOOL_DIR) -> dict:
    """Absolute program paths without any PATH lookup."""
    overrides = overrides or {}
    tools = {}
    for name in names:
        path = overrides.get(name, directory + '/' + name)
        if not os.path.isabs(path) or not os.path.isfile(path):
            raise ObserverError('tool_missing:' + name)
        tools[name] = path
    return tools


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def backend_tools(backend, overrides: dict | None = None) -> dict:
    """The backend's own programs are installed beside this file."""
    return resolve_tools(backend.REQUIRED_PROGRAMS, overrides,
                         str(Path(__file__).resolve().parent))


def fingerprint(tools: dict) -> dict:
    """What a benchmark result is valid for. Any change requires a new run."""
    here = Path(__file__).resolve().parent
    uname = os.uname()
    return {'kernel': uname.release, 'machine': uname.machine,
            'helpers': {name: file_digest(here / name) for name in LINUX_HELPERS},
            'tools': {name: file_digest(Path(path)) for name, path in sorted(tools.items())}}


def benchmark_problem(state: Path, current: dict) -> str | None:
    """Why the saved benchmark does not authorize observation, or None."""
    path = state / 'benchmark.json'
    try:
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                or stat.S_IMODE(meta.st_mode) & 0o077):
            return 'benchmark_report_unprotected'
        report = json.loads(path.read_text())
        proof = report.get('attribution_proof')
        if report.get('fingerprint') != current:
            return 'benchmark_stale_for_this_host'
        if not (report.get('passed') is True and report.get('coverage_verified') is True
                and report.get('errors') == [] and report.get('event_loss') == 0):
            return 'benchmark_failed'
        if not (isinstance(proof, dict) and proof.get('passed') is True):
            return 'benchmark_attribution_unproven'
        if not (report.get('duration_seconds', 0) >= MIN_BENCHMARK_SECONDS
                and report.get('cpu_percent_one_core', 100) <= MAX_CPU_PERCENT
                and report.get('max_rss_bytes', 2**63) <= MAX_RSS_BYTES):
            return 'benchmark_limits_not_met'
    except FileNotFoundError:
        return 'benchmark_missing'
    except (OSError, ValueError, TypeError, AttributeError):
        return 'benchmark_report_invalid'
    return None


def linux_tree_metrics(root_pid: int, own_pid: int, proc: Path = Path('/proc')) -> tuple[float, int]:
    """CPU seconds of the child tree (including reaped descendants) and the
    summed peak resident size of that tree and this process."""
    ticks = os.sysconf('SC_CLK_TCK')
    rows = {}
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / 'stat').read_text(errors='replace').rsplit(')', 1)[1].split()
            rows[int(entry.name)] = (int(fields[1]), sum(int(v) for v in fields[11:15]) / ticks)
        except (OSError, IndexError, ValueError):
            continue  # Exited while being read.
    if root_pid not in rows or own_pid not in rows:
        raise ObserverError('metrics_process_missing')
    pids = {root_pid}
    while True:
        new = {pid for pid, (parent, _) in rows.items() if parent in pids} - pids
        if not new:
            break
        pids |= new
    rss = 0
    for pid in pids | {own_pid}:
        try:
            status = (proc / str(pid) / 'status').read_text(errors='replace')
        except OSError:
            if pid in (root_pid, own_pid):
                raise ObserverError('metrics_process_missing') from None
            continue
        values = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
        peak = values.get('VmHWM', values.get('VmRSS'))
        if peak is not None:
            rss += int(peak.split()[0]) * 1024
        elif pid == own_pid:
            raise ObserverError('metrics_memory_missing')
    return sum(rows[p][1] for p in pids), rss


def checked_record(record: object) -> dict:
    """Persist only attributed events, and only these fields of them."""
    if not isinstance(record, dict) or record.get('event') not in EVENTS:
        raise ObserverError('event_record_invalid')
    pid, uid, paths = record.get('pid'), record.get('uid'), record.get('paths')
    if type(pid) is not int or pid <= 0 or type(uid) is not int or uid < 0:
        raise ObserverError('process_identity_missing')
    if not isinstance(paths, list) or not paths:
        raise ObserverError('event_path_invalid')
    clean = {'observed_at': utc_now(), 'event': record['event'],
             'paths': [normal_path(p) for p in paths], 'pid': pid, 'uid': uid,
             'executable': normal_path(record.get('executable'))}
    for name in ('observed_at', 'event_time'):
        if isinstance(record.get(name), str):
            clean[name] = record[name][:128]
    return clean


class EndpointSecuritySource:
    """The macOS eslogger event source."""
    exited_error = 'eslogger_exited'
    exit_field = 'eslogger_exit'
    launch_error = 'eslogger_launch_failed'
    errors = ()
    stale_after = None

    def __init__(self, vault: str):
        self.argv = ['/usr/bin/eslogger', *EVENTS]
        self.filter = EventFilter(vault)
        self.ready = True

    @property
    def events_seen(self):
        return self.filter.events_seen

    @property
    def event_loss(self):
        return self.filter.event_loss

    def feed(self, line: bytes) -> list:
        if not line.strip():
            return []
        try:
            record = self.filter.parse(json.loads(line))
        except (ValueError, AttributeError, TypeError, KeyError):
            raise ObserverError('event_schema_invalid') from None
        return [] if record is None else [record]

    def classify_stderr(self, data: bytes) -> str:
        # eslogger errors may include paths; keep only a classification.
        lowered = data.lower()
        return ('permission_or_full_disk_access' if any(
            x in lowered for x in (b'permission', b'not permitted', b'not_permitted', b'not_entitled', b'not authorized', b'full disk', b'failed to create'))
            else 'eslogger_stderr')

    def metrics(self, child_pid: int) -> tuple[float, int]:
        return process_tree_metrics(child_pid, os.getpid())


class LinuxSource:
    """Adapter for the kernel backend in observer_linux.py."""
    exited_error = 'backend_exited'
    exit_field = 'backend_exit'
    launch_error = 'backend_launch_failed'

    def __init__(self, backend, vault: str, tools: dict, bpf_stats: bool = False):
        # Kernel run-time accounting costs a little itself: benchmarks only.
        self.argv = backend.command(vault, tools, bpf_stats=bpf_stats)
        self.parser = backend.Parser(vault)
        self.errors = (backend.BackendError,)
        self.classify_stderr = backend.classify_stderr
        # Seconds without any backend output that mean it stopped delivering.
        self.stale_after = getattr(backend, 'HEARTBEAT_TIMEOUT_SECONDS', None)

    @property
    def ready(self):
        return self.parser.ready

    @property
    def bpf_run_time_ns(self):
        return getattr(self.parser, 'bpf_run_time_ns', None)

    @property
    def bpf_map_bytes(self):
        return getattr(self.parser, 'bpf_map_bytes', None)

    @property
    def events_seen(self):
        return self.parser.events_seen

    @property
    def event_loss(self):
        return self.parser.event_loss

    def feed(self, line: bytes) -> list:
        if not line.strip():
            return []
        return [checked_record(r) for r in self.parser.feed(line)]

    def metrics(self, child_pid: int) -> tuple[float, int]:
        return linux_tree_metrics(child_pid, os.getpid())


def lock_state(state: Path) -> int:
    """One observer per state directory: a benchmark must not share it with the service."""
    fd = os.open(state / 'observer.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ObserverError('observer_already_running') from None
    return fd


def run_observer(state: Path, vault: str, benchmark_seconds: float | None = None,
                 tool_overrides: dict | None = None) -> int:
    secure_directory(state)
    linux = sys.platform.startswith('linux')
    lock = lock_state(state) if linux else None
    try:
        return observe(state, vault, benchmark_seconds, tool_overrides, linux)
    finally:
        if lock is not None:
            os.close(lock)


def observe(state: Path, vault: str, benchmark_seconds: float | None,
            tool_overrides: dict | None, linux: bool) -> int:
    if benchmark_seconds is not None:
        # An interrupted run must never leave an earlier pass behind.
        (state / 'benchmark.json').unlink(missing_ok=True)
    started = time.monotonic()
    start_cpu = time.process_time()
    health = {'schema': 1, 'started_at': utc_now(), 'status': 'starting',
              'coverage_verified': False, 'events_seen': 0, 'matching_events': 0,
              'event_loss': 0, 'errors': []}
    stop = False
    def stopping(_signum, _frame):
        nonlocal stop
        stop = True
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stopping)
    atomic_json(state / 'health.json', health)

    def refuse(reason: str, status: int = 1) -> int:
        health.update(status='unavailable', errors=[reason], updated_at=utc_now())
        atomic_json(state / 'health.json', health)
        if benchmark_seconds is not None:
            report = {'schema': 1, 'passed': False, 'duration_seconds': 0,
                      'requested_seconds': benchmark_seconds, 'coverage_verified': False,
                      'errors': health['errors'], 'measured_at': utc_now()}
            atomic_json(state / 'benchmark.json', report)
            print(json.dumps(report, sort_keys=True))
        return status

    if not linux and sys.platform != 'darwin':
        return refuse('unsupported_platform')
    if os.geteuid() != ROOT_UID:
        return refuse('requires_linux_root' if linux
                      else 'requires_macos_root_and_full_disk_access')
    measured = None
    if linux:
        try:
            backend = load_backend()
            tools = backend_tools(backend, tool_overrides)
            measured = fingerprint(tools)
            if benchmark_seconds is None:
                problem = benchmark_problem(state, measured)
                if problem:
                    return refuse(problem, EXIT_UNQUALIFIED)
            source = LinuxSource(backend, vault, tools,
                                 bpf_stats=benchmark_seconds is not None)
        except ObserverError as exc:
            return refuse(str(exc))
        except Exception as exc:  # Backend code; report its class, never its text.
            return refuse('backend_setup_failed:' + type(exc).__name__)
    else:
        source = EndpointSecuritySource(vault)
    try:
        child = subprocess.Popen(source.argv, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
    except OSError:
        health.update(status='failed', errors=[source.launch_error], updated_at=utc_now())
        atomic_json(state / 'health.json', health)
        return 1
    selector = selectors.DefaultSelector()
    for stream, name in ((child.stdout, 'stdout'), (child.stderr, 'stderr')):
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ, name)
    buffer = b''
    next_sample = started
    last_output = started
    published_ready = False
    max_rss, child_cpu = 0, 0.0
    metrics_samples = 0
    fatal = False

    maintenance = IncidentMaintenance(state, health)

    def consume(data: bytes) -> None:
        nonlocal buffer
        buffer += data
        if len(buffer) > MAX_LINE and b'\n' not in buffer:
            raise ObserverError('event_line_too_large')
        while b'\n' in buffer:
            line, buffer = buffer.split(b'\n', 1)
            if len(line) > MAX_LINE:
                raise ObserverError('event_line_too_large')
            for record in source.feed(line):
                append_incident(state, record)
                health['matching_events'] += 1
                health['coverage_verified'] = True

    def sample_loss() -> None:
        health.update(updated_at=utc_now(), events_seen=source.events_seen,
                      event_loss=source.event_loss)
        if source.event_loss and 'event_loss' not in health['errors']:
            health['errors'].append('event_loss')
            if linux:  # health.json is replaced on restart; keep the gap on record.
                append_incident(state, {'observed_at': utc_now(), 'event': 'observer_gap',
                                        'reason': 'event_loss'})

    try:
        while not stop:
            now = time.monotonic()
            if benchmark_seconds is not None and now - started >= benchmark_seconds:
                break
            for key, _ in selector.select(timeout=0.5):
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == 'stderr':
                    reason = source.classify_stderr(data)
                    if reason is None:
                        continue
                    if reason not in health['errors']:
                        health['errors'].append(reason)
                    fatal = True
                    break
                last_output = now
                consume(data)
            if fatal:
                break
            if not source.ready and now - started >= STARTUP_TIMEOUT:
                raise ObserverError('backend_startup_timeout')
            if source.stale_after and source.ready and now - last_output > source.stale_after:
                raise ObserverError('backend_stale')
            # Publish readiness at once: callers wait for it before testing coverage.
            if now >= next_sample or (source.ready and not published_ready):
                cpu, rss = source.metrics(child.pid)
                child_cpu = max(child_cpu, cpu)
                max_rss = max(max_rss, rss)
                metrics_samples += 1
                maintenance.tick(now)
                sample_loss()
                health.update(max_rss_bytes=max_rss, status=(
                    'degraded' if source.event_loss else 'starting' if not source.ready
                    else 'observing' if source.events_seen else 'waiting_for_events'))
                published_ready = source.ready
                atomic_json(state / 'health.json', health)
                next_sample = now + 10
            if child.poll() is not None:
                if linux and stop:
                    break
                health['errors'].append(source.exited_error)
                health[source.exit_field] = child.returncode
                fatal = True
                break
    except (ObserverError, OSError, subprocess.SubprocessError, *source.errors) as exc:
        # OSError messages may contain sensitive unrelated paths; use class only.
        coded = isinstance(exc, (ObserverError, *source.errors))
        health['errors'].append(str(exc) if coded else type(exc).__name__)
        fatal = True
    finally:
        if child.poll() is None:
            try:
                cpu, rss = source.metrics(child.pid)
                child_cpu = max(child_cpu, cpu)
                max_rss = max(max_rss, rss)
            except (ObserverError, OSError, subprocess.SubprocessError, ValueError):
                health['errors'].append('final_metrics_unavailable')
            child.send_signal(signal.SIGINT if linux else signal.SIGTERM)
            if linux and not fatal:
                # The kernel tracer reports buffered events and loss while exiting.
                try:
                    out, err = child.communicate(timeout=10)
                    consume(out or b'')
                    if err:
                        reason = source.classify_stderr(err)
                        if reason is not None:
                            health['errors'].append(reason)
                            fatal = True
                except subprocess.TimeoutExpired:
                    health['errors'].append('backend_stop_timeout')
                    fatal = True
                    child.kill()
                    child.wait(timeout=5)
                except (ObserverError, OSError, *source.errors) as exc:
                    health['errors'].append(str(exc) if isinstance(exc, (ObserverError, *source.errors))
                                            else type(exc).__name__)
                    fatal = True
                    child.kill()
                    child.wait(timeout=5)
            else:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
        selector.close()
        child.stdout.close()
        child.stderr.close()
        maintenance.close()
    elapsed = time.monotonic() - started
    # Without its closing totals a clean stop could be hiding lost events.
    if linux and not fatal and getattr(source.parser, 'final', True) is False:
        health['errors'].append('backend_final_stats_missing')
        fatal = True
    sample_loss()
    health.update(status='failed' if fatal else 'stopped')
    atomic_json(state / 'health.json', health)
    if linux and fatal:
        append_incident(state, {'observed_at': utc_now(), 'event': 'observer_gap',
                                'reason': health['errors'][-1] if health['errors'] else 'failed'})
    if benchmark_seconds is not None:
        cpu_percent = 100 * (time.process_time() - start_cpu + child_cpu) / max(elapsed, 0.001)
        measured_cpu = {}
        if linux:
            # In-kernel probe time is charged to the tasks that unlink or
            # rename, so userspace accounting alone would miss it.
            run_ns = source.bpf_run_time_ns
            if type(run_ns) is int and run_ns > 0:
                bpf_percent = 100 * run_ns / 1e9 / max(elapsed, 0.001)
                measured_cpu = {'userspace_cpu_percent_one_core': cpu_percent,
                                'bpf_cpu_percent_one_core': bpf_percent,
                                'bpf_map_bytes': source.bpf_map_bytes}
                cpu_percent += bpf_percent
            else:
                health['errors'].append('bpf_stats_unavailable')
        if benchmark_seconds < MIN_BENCHMARK_SECONDS:
            health['errors'].append('benchmark_too_short_for_acceptance')
        passed = (not fatal and not stop and not health['errors'] and source.ready and
                  elapsed >= benchmark_seconds and metrics_samples >= 2 and
                  source.events_seen > 0 and cpu_percent <= MAX_CPU_PERCENT and
                  max_rss <= MAX_RSS_BYTES)
        report = {'schema': 1, 'passed': passed, 'duration_seconds': elapsed,
                  'requested_seconds': benchmark_seconds, 'cpu_percent_one_core': cpu_percent,
                  'max_rss_bytes': max_rss, 'events_seen': source.events_seen,
                  'matching_events': health['matching_events'],
                  'coverage_verified': health['coverage_verified'], 'errors': health['errors'],
                  'measured_at': utc_now()}
        if linux:
            report.update(measured_cpu, event_loss=source.event_loss, fingerprint=measured,
                          metrics_scope='CPU: observer process tree and BPF program run time; '
                                        'memory: process tree, kernel maps listed separately')
        atomic_json(state / 'benchmark.json', report)
        print(json.dumps(report, sort_keys=True))
        return 0 if passed else 1
    return 1 if fatal or health['errors'] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    linux = sys.platform.startswith('linux')
    parser.add_argument('mode', choices=['observe', 'benchmark', 'gate', 'compress-incidents'],
                        help='gate (Linux): report whether the saved benchmark authorizes observation')
    parser.add_argument('--state', type=Path, default=LINUX_STATE if linux else DEFAULT_STATE)
    parser.add_argument('--vault', default=LINUX_VAULT if linux else DEFAULT_VAULT)
    parser.add_argument('--seconds', type=float, default=600,
                        help='benchmark duration; production acceptance requires at least 600 seconds')
    parser.add_argument('--tool', action='append', default=[], metavar='NAME=PATH',
                        help='Linux: absolute path of a backend program (default: beside this file)')
    parser.add_argument('--max-files', type=int, default=1,
                        help='maximum number of closed rotations to compress per maintenance run')
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error('--seconds must be positive')
    tools = {}
    for item in args.tool:
        name, sep, path = item.partition('=')
        if not (sep and name and os.path.isabs(path)):
            parser.error('--tool must be NAME=/absolute/path')
        tools[name] = path
    os.umask(0o077)
    try:
        if args.mode == 'compress-incidents':
            print(json.dumps(compress_incidents(args.state, args.max_files), sort_keys=True))
            return 0
        if args.mode == 'gate':
            if not linux:
                parser.error('gate is Linux only')
            current = fingerprint(backend_tools(load_backend(), tools))
            problem = benchmark_problem(args.state, current)
            print(json.dumps({'qualified': problem is None, 'reason': problem}))
            return EXIT_UNQUALIFIED if problem else 0
        return run_observer(args.state, args.vault,
                            args.seconds if args.mode == 'benchmark' else None, tools)
    except (ObserverError, OSError, EOFError, lzma.LZMAError) as exc:
        print('observer: ' + (str(exc) if isinstance(exc, ObserverError) else type(exc).__name__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
