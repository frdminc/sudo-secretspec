#!/usr/bin/python3
"""Measure attribution for ten minutes and prove it with disposable events.

Linux (0.21.1-sudo.10+) additionally requires that rename and unlink calls made
by short-lived processes under an unprivileged UID are each attributed to the
right PID, UID, executable and paths throughout the run.
"""
import argparse
import lzma
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

# Unprivileged identity for the synthetic actors ("nobody"): a backend that
# reports its own credentials instead of the actor's cannot pass.
ACTOR_ID = 65534
ACTORS = ('mv', 'rm', 'rmdir')
BURST = 100
FIXTURE_PARENT = '/var/lib'


def load_observer():
    path = Path(__file__).resolve().with_name('observer.py')
    spec = importlib.util.spec_from_file_location('observer', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stop_process(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


class Fixture:
    """A disposable stand-in vault plus a directory outside it."""

    def __init__(self, root: Path, actors: dict, actor_id=ACTOR_ID):
        self.root = root
        self.actors = actors
        self.actor_id = actor_id
        self.vault = root / 'vault'
        self.work = self.vault / 'work'
        self.outside = root / 'outside'
        self.protected = self.vault / 'protected'
        self.expected = []
        self.forbidden = []

    def own(self, path: Path):
        if self.actor_id is not None:
            os.chown(path, self.actor_id, self.actor_id)

    def prepare(self):
        # Traversable, never listable or writable by the actor.
        os.chmod(self.root, 0o711)
        for path in (self.vault, self.work, self.outside):
            path.mkdir()
        os.chmod(self.vault, 0o711)
        for path in (self.work, self.outside):
            os.chmod(path, 0o700)
            self.own(path)
        self.protected.write_text('synthetic only')

    def file(self, path: Path):
        path.write_text('synthetic only')
        self.own(path)

    def run(self, name: str, *args: str, succeed=True):
        """Run one short-lived actor with relative or absolute operands."""
        identity = {}
        if self.actor_id is not None:
            identity = dict(user=self.actor_id, group=self.actor_id, extra_groups=[])
        process = subprocess.Popen([self.actors[name], *args], cwd=self.work,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, **identity)
        code = process.wait(timeout=30)
        if (code == 0) != succeed:
            raise RuntimeError('synthetic actor %s behaved unexpectedly' % name)
        return process.pid

    def expect(self, label: str, event: str, pid: int, name: str, *paths: Path):
        uid = os.geteuid() if self.actor_id is None else self.actor_id
        self.expected.append({'label': label, 'event': event, 'pid': pid, 'uid': uid,
                              'executable': os.path.realpath(self.actors[name]),
                              'paths': [str(p) for p in paths]})

    def round(self, tag: str, burst: int = BURST):
        work, outside = self.work, self.outside
        a, b = work / (tag + '-a'), work / (tag + '-b')
        self.file(a)
        pid = self.run('mv', a.name, b.name)  # Relative paths.
        self.expect(tag + ':relative-rename', 'rename', pid, 'mv', a, b)
        pid = self.run('rm', '-f', b.name)
        self.expect(tag + ':relative-unlink', 'unlink', pid, 'rm', b)

        leaving, left = work / (tag + '-leaving'), outside / (tag + '-left')
        self.file(leaving)
        pid = self.run('mv', str(leaving), '../../outside/' + left.name)
        self.expect(tag + ':rename-out', 'rename', pid, 'mv', leaving, left)

        arriving, arrived = outside / (tag + '-arriving'), work / (tag + '-arrived')
        self.file(arriving)
        pid = self.run('mv', str(arriving), str(arrived))
        self.expect(tag + ':rename-in', 'rename', pid, 'mv', arriving, arrived)
        pid = self.run('rm', '-f', str(arrived))
        self.expect(tag + ':absolute-unlink', 'unlink', pid, 'rm', arrived)

        directory = work / (tag + '-dir')
        directory.mkdir()
        self.own(directory)
        pid = self.run('rmdir', directory.name)
        self.expect(tag + ':rmdir', 'unlink', pid, 'rmdir', directory)

        # A refused removal is not a deletion and must not be recorded as one.
        if self.actor_id is not None:
            self.forbidden.append(self.run('rm', '-f', str(self.protected), succeed=False))

        # Loss check: many processes that exit before userspace could inspect them.
        for index in range(burst):
            item = work / ('%s-burst-%d' % (tag, index))
            self.file(item)
            pid = self.run('rm', '-f', item.name)
            self.expect('%s:burst-%d' % (tag, index), 'unlink', pid, 'rm', item)


def read_incidents(state: Path):
    # Raw and verified compressed forms may coexist during an interrupted compaction.
    names = {p.name.removesuffix('.xz') for p in state.glob('incidents*.jsonl*')
             if p.name.endswith(('.jsonl', '.jsonl.xz'))}
    for name in sorted(names):
        try:
            stream = open(state / name)
        except FileNotFoundError:
            stream = lzma.open(state / (name + '.xz'), 'rt')
        with stream:
            for line in stream:
                yield json.loads(line)


def attribution(fixture: Fixture, records) -> dict:
    """Every expected operation exactly once; no record of a refused one."""
    root = str(fixture.root) + '/'
    seen = {}
    for record in records:
        paths = record.get('paths')
        if isinstance(paths, list) and any(str(p).startswith(root) for p in paths):
            key = (record.get('event'), record.get('pid'), record.get('uid'),
                   record.get('executable'), tuple(paths))
            seen[key] = seen.get(key, 0) + 1
    missing, duplicated = [], []
    for item in fixture.expected:
        count = seen.get((item['event'], item['pid'], item['uid'], item['executable'],
                          tuple(item['paths'])), 0)
        if count == 0:
            missing.append(item['label'])
        elif count > 1:
            duplicated.append(item['label'])
    forbidden = sorted({key[1] for key in seen} & set(fixture.forbidden))
    expected_pids = {item['pid'] for item in fixture.expected}
    # PIDs may be reused during a long run; only a PID with no valid operation counts.
    forbidden = [pid for pid in forbidden if pid not in expected_pids]
    return {'passed': bool(fixture.expected) and not (missing or duplicated or forbidden),
            'expected': len(fixture.expected), 'missing': missing[:20],
            'missing_count': len(missing), 'duplicated_count': len(duplicated),
            'refused_operations_recorded': len(forbidden), 'actor_uid': fixture.actor_id}


def wait_ready(state: Path, process, started: float, timeout: float):
    """Wait for this run's observer to report that its probes are attached."""
    health = state / 'health.json'
    while time.monotonic() - started < timeout:
        if process.poll() is not None:
            break
        try:
            if health.stat().st_mtime >= time.time() - (time.monotonic() - started) - 1:
                if json.loads(health.read_text()).get('status') in ('waiting_for_events', 'observing'):
                    return True
        except (OSError, ValueError):
            pass
        time.sleep(0.25)
    return False


def linux_benchmark(observer, state: Path, seconds: float, tool_arguments: list,
                    actors: dict, fixture_parent=FIXTURE_PARENT, actor_id=ACTOR_ID) -> int:
    observer.secure_directory(state)
    try:
        os.close(observer.lock_state(state))
    except observer.ObserverError:
        raise SystemExit('Stop the running observer service before benchmarking') from None
    root = Path(os.path.realpath(tempfile.mkdtemp(prefix='sudo-secretspec-attribution-',
                                                  dir=fixture_parent)))
    process = None
    try:
        fixture = Fixture(root, actors, actor_id)
        fixture.prepare()
        started = time.monotonic()
        argv = [sys.executable, '-I', str(Path(__file__).resolve().with_name('observer.py')),
                'benchmark', '--seconds', str(seconds), '--state', str(state),
                '--vault', str(fixture.vault)]
        for item in tool_arguments:
            argv += ['--tool', item]
        process = subprocess.Popen(argv, stdout=subprocess.DEVNULL)
        failure = None
        if wait_ready(state, process, started, observer.STARTUP_TIMEOUT + 10):
            # Start, middle and just before the end: coverage must not decay.
            schedule = (('start', 0.0), ('middle', seconds / 2),
                        ('end', seconds - max(30.0, seconds * 0.05)))
            try:
                for tag, offset in schedule:
                    delay = started + offset - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                    if process.poll() is not None:
                        failure = 'observer_exited_early'
                        break
                    fixture.round(tag)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                failure = 'synthetic_actor_failed'
        else:
            failure = 'observer_not_ready'
        try:
            result = process.wait(timeout=seconds + 120)
        except subprocess.TimeoutExpired:
            raise SystemExit('Attribution not qualified: observer did not finish') from None
        try:
            report = json.loads((state / 'benchmark.json').read_text())
        except (OSError, ValueError):
            raise SystemExit('Attribution not qualified: no benchmark report') from None
        proof = attribution(fixture, read_incidents(state))
        if failure:
            proof.update(passed=False, failure=failure)
        report['attribution_proof'] = proof
        report['passed'] = bool(result == 0 and report.get('passed') is True and proof['passed'])
        observer.atomic_json(state / 'benchmark.json', report)
        print(json.dumps(report, sort_keys=True))
        if not report['passed']:
            raise SystemExit('Attribution not qualified: benchmark limits or fixture proof failed')
        print('Attribution benchmark and short-lived actor proof passed')
        return 0
    finally:
        stop_process(process)
        shutil.rmtree(root)


def linux_main(argv=None):
    observer = load_observer()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=observer.LINUX_STATE)
    parser.add_argument('--seconds', type=float, default=observer.MIN_BENCHMARK_SECONDS,
                        help='less than 600 seconds never qualifies the host')
    parser.add_argument('--tool', action='append', default=[], metavar='NAME=PATH',
                        help='absolute path of an actor program (default /usr/bin/NAME) or of a '
                             'backend program (default: beside observer.py)')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit('Linux root required')
    if args.seconds < 60:
        parser.error('--seconds must be at least 60')
    overrides = dict(item.split('=', 1) for item in args.tool if '=' in item)
    if len(overrides) != len(args.tool):
        parser.error('--tool must be NAME=/absolute/path, once per name')
    actors = observer.resolve_tools(ACTORS, overrides)
    backend_tools = ['%s=%s' % (name, path) for name, path in overrides.items()
                     if name not in ACTORS]
    os.umask(0o077)
    return linux_benchmark(observer, args.state, args.seconds, backend_tools, actors)


def main():
    if sys.platform.startswith('linux'):
        return linux_main()
    if os.geteuid() != 0 or sys.platform != 'darwin':
        raise SystemExit('macOS or Linux root required')
    state = Path('/var/db/sudo-secretspec-backup/observer')
    fixture = Path(tempfile.mkdtemp(prefix='sudo-secretspec-attribution-', dir='/var/db'))
    process = None
    try:
        process = subprocess.Popen(['/usr/bin/python3', '-I', str(Path(__file__).with_name('observer.py')),
                    'benchmark', '--seconds', '600', '--state', str(state), '--vault', str(fixture)])
        time.sleep(3)
        if process.poll() is None:
            item = fixture / 'synthetic-event'
            item.write_text('synthetic only')
            item.rename(fixture / 'renamed-event')
            (fixture / 'renamed-event').unlink()
        result = process.wait(timeout=640)
        report = json.loads((state / 'benchmark.json').read_text())
        # A small CPU number without a known matching event is not coverage.
        if result or not report.get('passed') or not report.get('coverage_verified'):
            raise SystemExit('Attribution not enabled: benchmark or fixture coverage failed')
        print('Attribution benchmark and disposable-event coverage passed')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        shutil.rmtree(fixture)


if __name__ == '__main__':
    raise SystemExit(main())
