"""Linux attribution backend: parser for the `sudo-secretspec-fsobserve` helper.

The helper attaches kernel (BPF) programs that identify the acting process at
the moment of a successful unlink, rmdir or rename touching the vault, and
writes one JSON object per line. This module turns those lines into incident
records. It is stdlib-only, imports on any platform and never sees command
lines, environments or file contents.

Needs root, kernel BTF, and Linux 5.19 or later. Kernels that cannot attach
fentry programs (arm64 before 6.4) use kprobes instead, selected by the helper.
Unknown messages, lost events and unattributable vault events are explicit.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re

HELPER = 'sudo-secretspec-fsobserve'
REQUIRED_PROGRAMS = (HELPER,)
# The helper writes a "stats" heartbeat every five seconds.
HEARTBEAT_TIMEOUT_SECONDS = 20
MAX_LINE = 256 * 1024
EVENT_NAMES = {'unlink': 'unlink', 'rmdir': 'unlink', 'rename': 'rename'}
LOSS_FIELDS = ('ring_drops', 'pending_failures', 'unconfirmed', 'recursion_misses')
COUNTER_FIELDS = LOSS_FIELDS + ('seen', 'canary_seen', 'bpf_run_time_ns',
                                'bpf_run_count', 'bpf_map_bytes')
_CODE = re.compile(r'[a-z][a-z0-9_]{0,63}\Z')


class BackendError(Exception):
    """The helper can no longer vouch for attribution; the argument is a code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def command(vault: str, tools: dict[str, str], bpf_stats: bool = False) -> list[str]:
    """Return the helper's argv. `tools` maps program names to absolute paths."""
    helper = tools.get(HELPER)
    if not helper or not os.path.isabs(helper):
        raise BackendError('helper_path_invalid')
    if not os.path.isabs(vault):
        raise BackendError('vault_path_invalid')
    argv = [helper, '--vault', vault]
    # Kernel run-time accounting costs a little itself, so only on request.
    return argv + (['--bpf-stats'] if bpf_stats else [])


def classify_stderr(data: bytes) -> str | None:
    """The helper writes nothing to stderr, so any output is a failure.

    Only a fixed code is returned: the text may name unrelated paths.
    """
    if not data.strip():
        return None
    if b'error while loading shared libraries' in data:
        return 'helper_library_missing'
    return 'helper_stderr'


def _absolute(value: object) -> str | None:
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value:
        return None
    # POSIX keeps a leading "//"; kernel paths here never need it.
    return '/' + os.path.normpath(value).lstrip('/')


class Parser:
    """Feed one line (without its newline) at a time.

    `events_seen` counts successful unlink, rmdir and rename operations the
    kernel programs saw anywhere on the host, excluding the helper's own
    self-test. `event_loss` counts operations that may be missing from the
    records, including vault events that could not be attributed.
    `bpf_run_time_ns` (None until a heartbeat) is nonzero only with
    `bpf_stats`; it is CPU charged to the acting processes, not to the helper.
    """

    def __init__(self, vault: str):
        normal = _absolute(vault)
        if normal is None:
            raise BackendError('vault_path_invalid')
        self.vault = normal
        self.ready = False
        self.final = False
        self.probe: str | None = None
        self.events_seen = 0
        self.unattributed = 0
        self.kernel_loss = 0
        self.bpf_run_time_ns: int | None = None
        self.bpf_map_bytes: int | None = None

    @property
    def event_loss(self) -> int:
        return self.kernel_loss + self.unattributed

    def feed(self, line: bytes) -> list[dict]:
        if len(line) > MAX_LINE:
            raise BackendError('event_line_too_large')
        try:
            value = json.loads(line)
        except (ValueError, RecursionError):
            raise BackendError('event_schema_invalid') from None
        if not isinstance(value, dict) or type(value.get('v')) is not int or value['v'] != 1:
            raise BackendError('unsupported_schema')
        kind = value.get('type')
        if kind == 'event':
            record = self._event(value)
            return [] if record is None else [record]
        if kind == 'stats':
            self._stats(value)
        elif kind == 'ready':
            vault = _absolute(value.get('vault'))
            if vault is None or value.get('probe') not in ('fentry', 'kprobe'):
                raise BackendError('event_schema_invalid')
            # The helper resolves symlinks; report paths under what it watches.
            self.vault, self.probe, self.ready = vault, value['probe'], True
        elif kind == 'error':
            code = value.get('code')
            if not isinstance(code, str) or not _CODE.match(code):
                raise BackendError('event_schema_invalid')
            raise BackendError(code)
        else:
            raise BackendError('unknown_message')
        return []

    def _stats(self, value: dict) -> None:
        if any(type(value.get(k)) is not int or value[k] < 0 for k in COUNTER_FIELDS) \
                or type(value.get('final')) is not bool:
            raise BackendError('event_schema_invalid')
        self.events_seen = max(0, value['seen'] - value['canary_seen'])
        # Counters are cumulative; never let a later line hide an earlier loss.
        self.kernel_loss = max(self.kernel_loss, sum(value[k] for k in LOSS_FIELDS))
        self.bpf_run_time_ns = value['bpf_run_time_ns']
        self.bpf_map_bytes = value['bpf_map_bytes']
        self.final = self.final or value['final']

    def _target(self, target: object) -> str | None:
        """Choose the most host-meaningful complete path of one operand."""
        if not isinstance(target, dict) or type(target.get('truncated')) is not bool:
            raise BackendError('event_schema_invalid')
        for name in ('watched', 'vault_relative', 'actor_path'):
            if name not in target or not isinstance(target[name], (str, type(None))):
                raise BackendError('event_schema_invalid')
        # The vault or an ancestor itself: the host path being watched.
        if target['watched'] is not None:
            return _absolute(target['watched'])
        relative = target['vault_relative']
        if relative is not None:
            if relative == '':
                return self.vault
            if any(part in ('', '.', '..') for part in relative.split('/')):
                raise BackendError('event_path_invalid')
            return _absolute(self.vault + '/' + relative)
        # Outside the vault: as the actor's mount namespace names it.
        if target['truncated'] or target.get('disconnected'):
            return None
        return _absolute(target['actor_path'])

    def _event(self, value: dict) -> dict | None:
        op = value.get('op')
        event = EVENT_NAMES.get(op) if isinstance(op, str) else None
        if event is None:
            raise BackendError('unexpected_event_type')
        targets = value.get('targets')
        if not isinstance(targets, list) or len(targets) != (2 if event == 'rename' else 1):
            raise BackendError('event_schema_invalid')
        pid, uid = value.get('pid'), value.get('uid')
        if type(pid) is not int or type(uid) is not int or pid <= 0 or uid < 0:
            raise BackendError('process_identity_missing')
        when = value.get('time')
        if not isinstance(when, str):
            raise BackendError('event_schema_invalid')
        paths = [self._target(t) for t in targets]
        executable = _absolute(value.get('executable'))
        if executable is None or any(path is None for path in paths):
            # Never guess a program or half a rename: count it as lost.
            self.unattributed += 1
            return None
        # A strict whitelist: nothing else from the helper is persisted.
        return {'observed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                'event': event, 'paths': paths, 'pid': pid, 'uid': uid,
                'executable': executable, 'event_time': when[:128]}
