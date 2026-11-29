"""Synthetic helper messages only; no kernel programs, root or real secret access."""
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    'observer_linux', Path(__file__).with_name('observer_linux.py'))
backend = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backend)

VAULT = '/var/lib/sudo-secretspec'
RECORD_KEYS = {'observed_at', 'event', 'paths', 'pid', 'uid', 'executable', 'event_time'}


def target(vault_relative=None, actor_path=None, watched=None, truncated=False,
           disconnected=False):
    return {'watched': watched, 'vault_relative': vault_relative,
            'actor_path': actor_path, 'truncated': truncated,
            'disconnected': disconnected}


def event(op='unlink', targets=None, **extra):
    value = {'v': 1, 'type': 'event', 'time': '2026-11-29T12:00:00.000001+00:00',
             'op': op, 'pid': 42, 'tid': 43, 'uid': 65534, 'ruid': 1000,
             'mnt_ns': 4026531832, 'rename_flags': 0, 'executable': '/usr/bin/rm',
             'targets': targets or [target('secrets.db', VAULT + '/secrets.db')]}
    value.update(extra)
    return value


def stats(**extra):
    value = {'v': 1, 'type': 'stats', 'final': False}
    value.update({name: 0 for name in backend.COUNTER_FIELDS})
    value.update(extra)
    return value


def line(value):
    return json.dumps(value).encode()


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.parser = backend.Parser(VAULT)

    def one(self, value):
        records = self.parser.feed(line(value))
        self.assertEqual(len(records), 1)
        return records[0]

    def refused(self, value, code):
        with self.assertRaises(backend.BackendError) as caught:
            self.parser.feed(value if isinstance(value, bytes) else line(value))
        self.assertEqual(caught.exception.code, code)

    def test_record_is_a_strict_whitelist(self):
        record = self.one(event(argv=['secret argument'], env=['SECRET=no'], comm='x'))
        self.assertEqual(set(record), RECORD_KEYS)
        self.assertEqual((record['pid'], record['uid'], record['executable']),
                         (42, 65534, '/usr/bin/rm'))
        self.assertEqual(record['paths'], [VAULT + '/secrets.db'])
        self.assertNotIn('secret argument', json.dumps(record))
        self.assertNotIn('SECRET=', json.dumps(record))

    def test_rmdir_is_reported_as_unlink(self):
        self.assertEqual(self.one(event('rmdir'))['event'], 'unlink')

    def test_vault_relative_path_wins_over_namespace_spelling(self):
        record = self.one(event(targets=[target('a/b', '/mnt/alias/b')]))
        self.assertEqual(record['paths'], [VAULT + '/a/b'])

    def test_vault_itself_and_ancestor_use_watched_host_path(self):
        record = self.one(event('rename', [
            target(None, '/x', watched='/var/lib'), target(None, '/var/lib-moved')]))
        self.assertEqual(record['paths'], ['/var/lib', '/var/lib-moved'])
        self.assertEqual(self.one(event(targets=[target('')]))['paths'], [VAULT])

    def test_cross_boundary_rename_keeps_both_sides(self):
        record = self.one(event('rename', [target('db', VAULT + '/db'),
                                           target(None, '/tmp/stolen')]))
        self.assertEqual(record['paths'], [VAULT + '/db', '/tmp/stolen'])

    def test_resolved_vault_from_ready_line(self):
        self.parser.feed(line({'v': 1, 'type': 'ready', 'vault': '/srv/real', 'probe': 'kprobe'}))
        self.assertTrue(self.parser.ready)
        self.assertEqual(self.parser.probe, 'kprobe')
        self.assertEqual(self.one(event(targets=[target('f')]))['paths'], ['/srv/real/f'])

    def test_non_utf8_names_survive_as_surrogates(self):
        raw = line(event()).replace(b'"secrets.db"', b'"bad\\udcff"')
        self.assertEqual(self.parser.feed(raw)[0]['paths'], [VAULT + '/bad\udcff'])

    def test_missing_executable_is_loss_never_a_guess(self):
        self.assertEqual(self.parser.feed(line(event(executable=None))), [])
        self.assertEqual(self.parser.event_loss, 1)

    def test_incomplete_paths_are_loss(self):
        for bad in (target(None, None), target(None, '/a', truncated=True),
                    target(None, '/memfd', disconnected=True)):
            self.assertEqual(self.parser.feed(line(event(targets=[bad]))), [])
        self.assertEqual(self.parser.event_loss, 3)

    def test_missing_identity_fails_closed(self):
        for extra in ({'pid': None}, {'pid': 0}, {'pid': True}, {'uid': None}, {'uid': -1}):
            self.refused(event(**extra), 'process_identity_missing')

    def test_traversal_in_relative_path_is_refused(self):
        for relative in ('../x', 'a//b', '.', 'a/..'):
            self.refused(event(targets=[target(relative)]), 'event_path_invalid')

    def test_malformed_messages_fail_closed(self):
        self.refused(b'not json', 'event_schema_invalid')
        self.refused(b'[]', 'unsupported_schema')
        self.refused({'v': 2, 'type': 'event'}, 'unsupported_schema')
        self.refused({'v': True, 'type': 'event'}, 'unsupported_schema')
        self.refused({'v': 1, 'type': 'new'}, 'unknown_message')
        self.refused(event('truncate'), 'unexpected_event_type')
        self.refused(event('rename'), 'event_schema_invalid')
        self.refused(b' ' * (backend.MAX_LINE + 1), 'event_line_too_large')

    def test_helper_error_code_is_passed_through_only_if_a_code(self):
        self.refused({'v': 1, 'type': 'error', 'code': 'canary_missing'}, 'canary_missing')
        self.refused({'v': 1, 'type': 'error', 'code': '/home/x secret'}, 'event_schema_invalid')

    def test_heartbeat_counters(self):
        self.assertIsNone(self.parser.bpf_run_time_ns)
        self.parser.feed(line(stats(seen=10, canary_seen=6, bpf_run_time_ns=7)))
        self.assertEqual((self.parser.events_seen, self.parser.bpf_run_time_ns,
                          self.parser.event_loss, self.parser.final), (4, 7, 0, False))
        self.parser.feed(line(stats(final=True)))
        self.assertTrue(self.parser.final)

    def test_every_loss_source_counts_and_never_decreases(self):
        self.parser.feed(line(stats(**{name: 1 for name in backend.LOSS_FIELDS})))
        self.parser.feed(line(stats()))
        self.assertEqual(self.parser.event_loss, len(backend.LOSS_FIELDS))

    def test_invalid_counters_fail_closed(self):
        self.refused(stats(ring_drops=-1), 'event_schema_invalid')
        value = stats()
        del value['unconfirmed']
        self.refused(value, 'event_schema_invalid')


class CommandTests(unittest.TestCase):
    TOOLS = {'sudo-secretspec-fsobserve': '/usr/libexec/x/sudo-secretspec-fsobserve'}

    def test_argv_uses_only_the_supplied_absolute_helper(self):
        argv = backend.command(VAULT, self.TOOLS)
        self.assertEqual(argv, [self.TOOLS[backend.HELPER], '--vault', VAULT])
        self.assertIn('--bpf-stats', backend.command(VAULT, self.TOOLS, bpf_stats=True))

    def test_path_lookup_is_refused(self):
        for tools in ({}, {backend.HELPER: 'sudo-secretspec-fsobserve'}):
            with self.assertRaises(backend.BackendError):
                backend.command(VAULT, tools)

    def test_any_stderr_is_fatal_and_classified_without_text(self):
        self.assertIsNone(backend.classify_stderr(b'\n'))
        self.assertEqual(backend.classify_stderr(b'/secret/path broke'), 'helper_stderr')
        self.assertEqual(backend.classify_stderr(
            b'x: error while loading shared libraries: libbpf.so.1'), 'helper_library_missing')


class SourceTests(unittest.TestCase):
    """The kernel side must never gain a way to read arguments or environments."""

    def test_kernel_program_reads_no_arguments_environment_or_comm(self):
        source = Path(__file__).with_name('observer_linux.bpf.c').read_text()
        for forbidden in ('arg_start', 'env_start', 'bpf_probe_read_user',
                          'bpf_get_current_comm', 'proctitle'):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
