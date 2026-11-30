"""Synthetic events only; no Endpoint Security permission or real secret access."""
import importlib.util
import json
import lzma
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('observer', Path(__file__).with_name('observer.py'))
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)


def unlink(path='/private/var/db/sudo-secretspec/secrets.db', seq=0):
    return {
        'schema_version': 1, 'event_type': 'ES_EVENT_TYPE_NOTIFY_UNLINK',
        'seq_num': seq, 'global_seq_num': seq, 'time': '2026-11-12T12:00:00Z',
        'event': {'unlink': {'target': {'path': path}}},
        'process': {'audit_token': {'pid': 12, 'euid': 0},
                    'executable': {'path': '/bin/rm'}, 'signing_id': 'com.apple.rm',
                    'team_id': 'APPLE', 'cdhash': '012345',
                    'argv': ['secret argument'], 'env': ['SECRET=do not persist']},
    }


def rename(source, destination, seq=0):
    event = unlink(seq=seq)
    event['event_type'] = 'ES_EVENT_TYPE_NOTIFY_RENAME'
    event['event'] = {'rename': {'source': {'path': source}, 'destination': destination}}
    return event


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.filter = observer.EventFilter('/private/var/db/sudo-secretspec')

    def test_unlink_has_process_attribution_without_secrets(self):
        record = self.filter.parse(unlink())
        self.assertEqual(record['pid'], 12)
        self.assertEqual(record['uid'], 0)
        self.assertEqual(record['executable'], '/bin/rm')
        self.assertEqual(record['signing_id'], 'com.apple.rm')
        encoded = json.dumps(record)
        self.assertNotIn('secret argument', encoded)
        self.assertNotIn('SECRET=', encoded)
        self.assertNotIn('argv', encoded)
        self.assertNotIn('env', encoded)

    def test_live_numeric_unlink_schema(self):
        # Structural fixture from macOS eslogger: numeric enum, not a string.
        # Values are synthetic; no captured live paths/process data are stored.
        event = unlink()
        event['event_type'] = 32
        event['action_type'] = 1
        event['action'] = {'result': {'result_type': 0, 'result': {'auth': 0}}}
        event['process']['team_id'] = None
        record = self.filter.parse(event)
        self.assertEqual(record['event'], 'unlink')
        self.assertNotIn('team_id', record)

    def test_live_numeric_rename_schema(self):
        event = rename('/private/var/db/sudo-secretspec/secrets.db', {
            'existing_file': {'path': '/tmp/replaced', 'path_truncated': False}}, seq=0)
        event['event_type'] = 25
        event['event']['rename']['destination_type'] = 0
        record = self.filter.parse(event)
        self.assertEqual(record['event'], 'rename')

    def test_numeric_enum_and_payload_mismatch_fails_closed(self):
        event = unlink()
        event['event_type'] = 25
        with self.assertRaisesRegex(observer.ObserverError, 'event_payload_missing'):
            self.filter.parse(event)

    def test_unknown_numeric_enum_fails_closed(self):
        event = unlink()
        event['event_type'] = 99999
        with self.assertRaisesRegex(observer.ObserverError, 'unexpected_event_type'):
            self.filter.parse(event)

    def test_boolean_enum_fails_closed(self):
        event = unlink()
        event['event_type'] = True
        with self.assertRaisesRegex(observer.ObserverError, 'event_type_missing'):
            self.filter.parse(event)

    def test_outside_vault_and_similar_prefix_are_discarded(self):
        for seq, path in enumerate(['/tmp/unrelated', '/private/var/db/sudo-secretspec-copy/secrets.db']):
            self.assertIsNone(self.filter.parse(unlink(path, seq)))
        self.assertEqual(self.filter.events_seen, 2)

    def test_directory_and_ancestor_removals_are_attributed(self):
        for seq, path in enumerate(['/private/var/db/sudo-secretspec', '/private/var/db', '/private/var']):
            self.assertIsNotNone(self.filter.parse(unlink(path, seq)))

    def test_var_alias_matches_on_macos(self):
        with patch.object(observer.os.path, 'realpath', return_value='/private/var/db/sudo-secretspec'):
            filt = observer.EventFilter('/var/db/sudo-secretspec')
        self.assertIsNotNone(filt.parse(unlink('/var/db/sudo-secretspec/secrets.db')))
        self.assertIsNotNone(filt.parse(unlink('/private/var/db/sudo-secretspec/secrets.db', 1)))

    def test_rename_away_of_vault_matches(self):
        record = self.filter.parse(rename('/private/var/db/sudo-secretspec', {
            'new_path': {'dir': {'path': '/tmp'}, 'filename': 'moved'}}))
        self.assertEqual(record['paths'], ['/private/var/db/sudo-secretspec', '/tmp/moved'])

    def test_rename_over_vault_file_matches(self):
        record = self.filter.parse(rename('/tmp/new', {
            'existing_file': {'path': '/private/var/db/sudo-secretspec/secrets.db'}}))
        self.assertIsNotNone(record)

    def test_rename_filename_traversal_refused(self):
        with self.assertRaisesRegex(observer.ObserverError, 'rename_filename_invalid'):
            self.filter.parse(rename('/tmp/new', {
                'new_path': {'dir': {'path': '/tmp'}, 'filename': '../secret'}}))

    def test_unknown_schema_fails_closed(self):
        event = unlink()
        event['schema_version'] = 999
        with self.assertRaisesRegex(observer.ObserverError, 'unsupported_schema'):
            self.filter.parse(event)

    def test_missing_sequences_cannot_silently_disable_loss_detection(self):
        event = unlink()
        del event['seq_num']
        with self.assertRaisesRegex(observer.ObserverError, 'event_sequence_missing'):
            self.filter.parse(event)

    def test_sequence_gap_is_reported_even_on_unrelated_events(self):
        self.filter.parse(unlink('/tmp/unrelated', 2))
        self.filter.parse(unlink('/tmp/unrelated', 4))
        self.assertGreater(self.filter.event_loss, 0)

    def test_optional_global_sequence(self):
        event = unlink()
        del event['global_seq_num']
        self.assertIsNotNone(self.filter.parse(event))

    def test_per_event_sequences_are_independent(self):
        a = unlink(seq=0)
        b = rename('/tmp/new', {'existing_file': {'path': '/tmp/old'}}, seq=0)
        b['global_seq_num'] = 1
        self.filter.parse(a)
        self.filter.parse(b)
        self.assertEqual(self.filter.event_loss, 0)

    def test_missing_process_identity_is_not_an_attributed_event(self):
        event = unlink()
        del event['process']['audit_token']['pid']
        with self.assertRaisesRegex(observer.ObserverError, 'process_identity_missing'):
            self.filter.parse(event)

    def test_unknown_event_fails_closed(self):
        event = unlink()
        event['event_type'] = 'ES_EVENT_TYPE_NOTIFY_SOMETHING_NEW'
        with self.assertRaisesRegex(observer.ObserverError, 'unexpected_event_type'):
            self.filter.parse(event)


class StorageTests(unittest.TestCase):
    def test_rotation_retains_incidents_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            observer.append_incident(state, {'event': 'first'}, limit=1)
            observer.append_incident(state, {'event': 'second'}, limit=1)
            logs = list(state.glob('incidents*.jsonl'))
            self.assertEqual(len(logs), 2)
            self.assertEqual({json.loads(p.read_text())['event'] for p in logs}, {'first', 'second'})
            for p in logs:
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_compress_closed_rotations_with_byte_for_byte_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            for n in range(3):
                observer.append_incident(state, {'event': str(n)}, limit=1)
            originals = {p: p.read_bytes() for p in state.glob('incidents.*.jsonl')}
            current = (state / 'incidents.jsonl').read_bytes()
            self.assertEqual(observer.compress_incidents(state, 1)['rotations'], 1)
            self.assertEqual(observer.compress_incidents(state, 10)['rotations'], 1)
            self.assertEqual(observer.compress_incidents(state, 1)['rotations'], 0)
            for path, content in originals.items():
                dest = path.with_suffix('.jsonl.xz')
                self.assertFalse(path.exists())
                self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
                self.assertEqual(lzma.decompress(dest.read_bytes()), content)
            self.assertEqual((state / 'incidents.jsonl').read_bytes(), current)

    def test_maintenance_is_single_flight_and_spaces_work(self):
        entered, release = threading.Event(), threading.Event()
        def compact(state, limit):
            entered.set()
            self.assertTrue(release.wait(5))
            return {'rotations': 1}
        with patch.object(observer, 'compress_incidents', side_effect=compact) as run:
            maintenance = observer.IncidentMaintenance(Path('.'), {})
            try:
                maintenance.tick(0)
                self.assertTrue(entered.wait(5))
                maintenance.tick(600)
                self.assertEqual(run.call_count, 1)
                release.set()
                maintenance.pending.result(timeout=5)
                maintenance.tick(601)
                maintenance.tick(660)
                self.assertEqual(run.call_count, 1)
                maintenance.tick(661)
            finally:
                release.set()
                maintenance.close()
            self.assertEqual(run.call_count, 2)

    def test_maintenance_reports_failure_and_retries(self):
        health = {}
        with patch.object(observer, 'compress_incidents', side_effect=[
                observer.ObserverError('incident_archive_mismatch'), {'rotations': 0}]):
            maintenance = observer.IncidentMaintenance(Path('.'), health)
            try:
                maintenance.tick(0)
                with self.assertRaises(observer.ObserverError):
                    maintenance.pending.result(timeout=5)
                maintenance.tick(10)
                self.assertEqual(health['incident_archive_error'], 'incident_archive_mismatch')
                self.assertEqual(maintenance.next_check, 310)
                maintenance.tick(310)
                maintenance.pending.result(timeout=5)
                maintenance.tick(320)
                self.assertEqual(maintenance.next_check, 3920)
                self.assertNotIn('incident_archive_error', health)
            finally:
                maintenance.close()

    def test_existing_archive_must_match_before_raw_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            observer.append_incident(state, {'event': 'first'}, limit=1)
            observer.append_incident(state, {'event': 'second'}, limit=1)
            raw, = state.glob('incidents.*.jsonl')
            dest = raw.with_suffix('.jsonl.xz')
            dest.write_bytes(lzma.compress(b'different record'))
            dest.chmod(0o600)
            with self.assertRaisesRegex(observer.ObserverError, 'archive_mismatch'):
                observer.compress_incidents(state, 1)
            self.assertTrue(raw.exists())
            dest.write_bytes(lzma.compress(raw.read_bytes()))
            self.assertEqual(observer.compress_incidents(state, 1)['rotations'], 1)
            self.assertFalse(raw.exists())

    def test_one_bad_rotation_does_not_block_other_rotations_or_leave_partial_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            first = state / ('incidents.1.' + '0' * 32 + '.jsonl')
            second = state / ('incidents.2.' + '0' * 32 + '.jsonl')
            scratch = state / '.incident-xz.partial'
            damaged = first.with_suffix('.jsonl.xz')
            for path, data in [(first, b'first'), (second, b'second'),
                               (damaged, b'incomplete'), (scratch, b'abandoned')]:
                path.write_bytes(data)
                path.chmod(0o600)
            with self.assertRaises(lzma.LZMAError):
                observer.compress_incidents(state, 1)
            self.assertFalse(scratch.exists())
            report = observer.compress_incidents(state, 1)
            self.assertEqual(report['rotations'], 1)
            self.assertEqual(report['failed_rotations'], 1)
            self.assertEqual(first.read_bytes(), b'first')
            self.assertEqual(lzma.decompress(second.with_suffix('.jsonl.xz').read_bytes()), b'second')
            damaged.unlink()
            self.assertEqual(observer.compress_incidents(state, 1)['failed_rotations'], 0)

    def test_archive_refuses_symlinks_and_ignores_unrelated_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp).resolve()
            target = state / 'incidents.extra.jsonl'
            target.write_bytes(b'unrelated')
            target.chmod(0o600)
            raw = state / ('incidents.123.' + 'a' * 32 + '.jsonl')
            raw.symlink_to(target)
            with self.assertRaises(OSError):
                observer.compress_incidents(state, 1)
            raw.unlink()
            self.assertEqual(observer.compress_incidents(state, 1)['rotations'], 0)
            self.assertEqual(target.read_bytes(), b'unrelated')

    def test_symlink_log_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            target = state / 'elsewhere'
            target.write_text('unchanged')
            (state / 'incidents.jsonl').symlink_to(target)
            with self.assertRaisesRegex(observer.ObserverError, 'incident_file_permissions'):
                observer.append_incident(state, {'event': 'bad'})
            self.assertEqual(target.read_text(), 'unchanged')

    def test_insecure_existing_state_directory_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            state.mkdir(mode=0o755)
            state.chmod(0o755)
            with self.assertRaisesRegex(observer.ObserverError, 'state_directory_permissions'):
                observer.secure_directory(state)

    def test_symlink_state_directory_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            (parent / 'actual').mkdir()
            (parent / 'state').symlink_to(parent / 'actual')
            with self.assertRaisesRegex(observer.ObserverError, 'state_path_symlink'):
                observer.secure_directory(parent / 'state')

    def test_atomic_health_file_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'health.json'
            observer.atomic_json(path, {'status': 'waiting_for_events'})
            observer.atomic_json(path, {'status': 'failed'})
            self.assertEqual(json.loads(path.read_text())['status'], 'failed')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(list(Path(tmp).iterdir())), 1)

    def test_unprivileged_run_explicitly_reports_unavailable(self):
        for platform, reason in (('linux', 'requires_linux_root'),
                                 ('darwin', 'requires_macos_root_and_full_disk_access'),
                                 ('freebsd15', 'unsupported_platform')):
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as tmp:
                state = Path(tmp)
                # A non-root identity that still owns the temporary state.
                uid = os.getuid() or 4242
                with patch.object(observer.os, 'geteuid', return_value=uid), \
                        patch.object(observer.sys, 'platform', platform), \
                        patch.object(observer, 'secure_directory'):
                    self.assertEqual(observer.run_observer(state, '/tmp/fixture', 0.01), 1)
                health = json.loads((state / 'health.json').read_text())
                self.assertEqual(health['status'], 'unavailable')
                self.assertEqual(health['errors'], [reason])
                self.assertFalse(health['coverage_verified'])


class MetricsTests(unittest.TestCase):
    def test_cpu_time_parses_minutes_hours_and_fraction(self):
        self.assertEqual(observer.cpu_seconds('01:02.50'), 62.5)
        self.assertEqual(observer.cpu_seconds('02:01:02'), 7262)

    def test_resource_measurement_includes_descendants_and_observer(self):
        result = type('Result', (), {'stdout': '10 1 00:00.20 100\n20 10 00:01.00 200\n21 20 00:00.50 50\n30 1 00:10.00 900\n'})()
        with patch.object(observer.subprocess, 'run', return_value=result):
            cpu, rss = observer.process_tree_metrics(20, 10)
        self.assertEqual(cpu, 1.5)
        self.assertEqual(rss, 350 * 1024)

    def test_missing_measurement_process_fails_closed(self):
        result = type('Result', (), {'stdout': '10 1 00:00.20 100\n'})()
        with patch.object(observer.subprocess, 'run', return_value=result):
            with self.assertRaisesRegex(observer.ObserverError, 'metrics_process_missing'):
                observer.process_tree_metrics(20, 10)


FINGERPRINT = {'kernel': 'synthetic', 'helpers': {}, 'tools': {}}


def qualified_report(**changes):
    report = {'schema': 1, 'passed': True, 'coverage_verified': True, 'errors': [], 'event_loss': 0,
              'duration_seconds': 600.5, 'cpu_percent_one_core': 0.4, 'max_rss_bytes': 50 * 1024 ** 2,
              'attribution_proof': {'passed': True}, 'fingerprint': FINGERPRINT}
    report.update(changes)
    return report


class GateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)

    def problem(self, report, mode=0o600):
        path = self.state / 'benchmark.json'
        observer.atomic_json(path, report)
        path.chmod(mode)
        return observer.benchmark_problem(self.state, FINGERPRINT)

    def test_only_a_complete_current_proof_qualifies(self):
        self.assertIsNone(self.problem(qualified_report()))
        for change, reason in (
                ({'fingerprint': dict(FINGERPRINT, kernel='upgraded')}, 'benchmark_stale_for_this_host'),
                ({'passed': False}, 'benchmark_failed'),
                ({'event_loss': 1}, 'benchmark_failed'),
                ({'errors': ['event_loss']}, 'benchmark_failed'),
                ({'coverage_verified': False}, 'benchmark_failed'),
                ({'attribution_proof': None}, 'benchmark_attribution_unproven'),
                ({'attribution_proof': {'passed': False}}, 'benchmark_attribution_unproven'),
                ({'duration_seconds': 599}, 'benchmark_limits_not_met'),
                ({'cpu_percent_one_core': 1.01}, 'benchmark_limits_not_met'),
                ({'max_rss_bytes': 100 * 1024 ** 2 + 1}, 'benchmark_limits_not_met'),
                ({'duration_seconds': 'long'}, 'benchmark_report_invalid')):
            with self.subTest(change=change):
                self.assertEqual(self.problem(qualified_report(**change)), reason)

    def test_missing_exposed_or_linked_report_does_not_qualify(self):
        self.assertEqual(observer.benchmark_problem(self.state, FINGERPRINT), 'benchmark_missing')
        self.assertEqual(self.problem(qualified_report(), mode=0o644), 'benchmark_report_unprotected')
        (self.state / 'benchmark.json').rename(self.state / 'elsewhere')
        (self.state / 'elsewhere').chmod(0o600)
        (self.state / 'benchmark.json').symlink_to(self.state / 'elsewhere')
        self.assertEqual(observer.benchmark_problem(self.state, FINGERPRINT),
                         'benchmark_report_unprotected')

    def test_second_observer_on_one_state_is_refused(self):
        first = observer.lock_state(self.state)
        try:
            with self.assertRaisesRegex(observer.ObserverError, 'observer_already_running'):
                observer.lock_state(self.state)
        finally:
            os.close(first)
        os.close(observer.lock_state(self.state))


class LinuxContractTests(unittest.TestCase):
    RECORD = {'event': 'rename', 'paths': ['/var/lib/x/a', '/var/lib/x/b'], 'pid': 41, 'uid': 65534,
              'executable': '/usr/bin/mv', 'event_time': '2026-11-29T00:00:00Z'}

    def test_records_are_reduced_to_the_whitelist(self):
        record = observer.checked_record(dict(self.RECORD, argv=['SECRET'], env={'A': 'SECRET'},
                                              comm='mv'))
        self.assertNotIn('SECRET', json.dumps(record))
        self.assertEqual(set(record), {'observed_at', 'event', 'paths', 'pid', 'uid',
                                       'executable', 'event_time'})

    def test_unattributed_records_fail_closed(self):
        for change in ({'pid': None}, {'pid': 0}, {'uid': '0'}, {'uid': -1}, {'executable': 'mv'},
                       {'executable': None}, {'paths': []}, {'paths': ['relative']},
                       {'event': 'open'}):
            with self.subTest(change=change), self.assertRaises(observer.ObserverError):
                observer.checked_record(dict(self.RECORD, **change))

    def test_tools_never_use_path_lookup(self):
        with self.assertRaisesRegex(observer.ObserverError, 'tool_missing:tracer'):
            observer.resolve_tools(('tracer',), {'tracer': 'relative/tracer'})
        self.assertEqual(observer.resolve_tools(('python',), {'python': __file__}),
                         {'python': __file__})

    def test_proc_metrics_include_reaped_time_and_peak_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)

            def process(pid, parent, times, peak):
                (proc / str(pid)).mkdir()
                fields = ['S', str(parent)] + ['0'] * 9 + [str(t) for t in times] + ['0'] * 10
                (proc / str(pid) / 'stat').write_text('%d (a b) c) %s\n' % (pid, ' '.join(fields)))
                (proc / str(pid) / 'status').write_text(
                    'Name:\tx\nVmHWM:\t%d kB\nVmRSS:\t1 kB\n' % peak)

            process(10, 1, (900, 0, 0, 0), 100)
            process(20, 10, (10, 20, 30, 40), 200)
            process(21, 20, (100, 0, 0, 0), 50)
            process(30, 1, (500, 0, 0, 0), 900)
            with patch.object(observer.os, 'sysconf', return_value=100):
                cpu, rss = observer.linux_tree_metrics(20, 10, proc)
                with self.assertRaisesRegex(observer.ObserverError, 'metrics_process_missing'):
                    observer.linux_tree_metrics(99, 10, proc)
        self.assertEqual(cpu, 2.0)
        self.assertEqual(rss, 350 * 1024)


# A stand-in backend: the child prints one line per synthetic kernel event.
FAKE_BACKEND = '''
class BackendError(Exception):
    pass
REQUIRED_PROGRAMS = ()
class Parser:
    def __init__(self, vault):
        self.ready = False
        self.events_seen = 0
        self.event_loss = 0
        self.bpf_run_time_ns = 3000000
        self.bpf_map_bytes = 4096
    def feed(self, line):
        if line == b'ready':
            self.ready = True
        elif line == b'lost':
            self.event_loss += 1
        elif line == b'bad':
            raise BackendError('backend_schema_invalid')
        elif line == b'event':
            self.events_seen += 1
            return [{'event': 'unlink', 'paths': ['/synthetic/a'], 'pid': 7, 'uid': 0,
                     'executable': '/usr/bin/rm', 'argv': ['SECRET']}]
        return []
def classify_stderr(data):
    return None if data.startswith(b'warning') else 'backend_stderr'
def command(vault, tools, bpf_stats=False):
    assert bpf_stats  # Every run here is a benchmark.
    return [PYTHON, '-c', SCRIPT]
'''


class LinuxRunTests(unittest.TestCase):
    """The Linux consumer loop against a real child process and a fake backend."""

    def run_backend(self, script, seconds=1.0):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        state = Path(os.path.realpath(temporary.name))
        backend = type(observer)('fake_backend')
        backend.PYTHON, backend.SCRIPT = sys.executable, script
        exec(FAKE_BACKEND, backend.__dict__)
        with patch.object(observer, 'load_backend', return_value=backend), \
                patch.object(observer.sys, 'platform', 'linux'), \
                patch.object(observer, 'ROOT_UID', os.geteuid()), \
                patch.object(observer, 'fingerprint', return_value=FINGERPRINT), \
                patch.object(observer, 'linux_tree_metrics', return_value=(0.0, 1024)), \
                patch.object(observer, 'secure_directory'), \
                patch('builtins.print'):
            code = observer.run_observer(state, '/synthetic', seconds)
        report = json.loads((state / 'benchmark.json').read_text())
        return state, code, report

    def test_events_and_flushed_loss_are_both_accounted(self):
        script = ('import signal,sys,time\n'
                  'def stop(*_):\n print("lost", flush=True); sys.exit(0)\n'
                  'signal.signal(signal.SIGINT, stop)\n'
                  'sys.stderr.write("warning: harmless\\n"); sys.stderr.flush()\n'
                  'print("ready"); print("event", flush=True); time.sleep(60)\n')
        state, code, report = self.run_backend(script, seconds=3)
        self.assertEqual(code, 1)
        self.assertEqual(report['matching_events'], 1)
        self.assertEqual(report['event_loss'], 1)
        self.assertIn('event_loss', report['errors'])
        self.assertNotIn('bpf_stats_unavailable', report['errors'])
        self.assertAlmostEqual(report['cpu_percent_one_core'], report['bpf_cpu_percent_one_core']
                               + report['userspace_cpu_percent_one_core'])
        self.assertGreater(report['bpf_cpu_percent_one_core'], 0)
        self.assertFalse(report['passed'])
        incidents = (state / 'incidents.jsonl').read_text()
        self.assertIn('observer_gap', incidents)
        self.assertNotIn('SECRET', incidents)

    def test_dead_or_unreadable_backend_is_a_recorded_failure(self):
        for script, error in (('print("ready")', 'backend_exited'),
                              ('import time; print("ready"); print("bad", flush=True); time.sleep(60)',
                               'backend_schema_invalid'),
                              ('import sys,time; sys.stderr.write("boom"); sys.stderr.flush(); time.sleep(60)',
                               'backend_stderr')):
            with self.subTest(error=error):
                state, code, report = self.run_backend(script, seconds=30)
                self.assertEqual(code, 1)
                self.assertIn(error, report['errors'])
                self.assertIn('observer_gap', (state / 'incidents.jsonl').read_text())


if __name__ == '__main__':
    unittest.main()
