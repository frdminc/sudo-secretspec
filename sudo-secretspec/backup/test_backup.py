import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

import backup


class CommandCleanupTests(unittest.TestCase):
    # The direct child exits immediately. Its grandchild keeps the pipes open,
    # as an orphaned packer or SSH client can, and holds a lock while alive.
    def check_cleanup(self, stop):
        with tempfile.TemporaryDirectory() as tmp:
            ready = Path(tmp) / 'ready'
            lock = Path(tmp) / 'lock'
            grandchild = """
import fcntl, os, pathlib, signal, sys, time
# Record TERM but keep running to exercise the bounded KILL fallback.
signal.signal(signal.SIGTERM, lambda *_: pathlib.Path(sys.argv[2] + '.term').touch())
with open(sys.argv[1], 'a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    pathlib.Path(sys.argv[2]).write_text(str(os.getpgrp()))
    time.sleep(20)
"""
            child = """import os, subprocess, sys
subprocess.Popen([sys.executable, '-c', *sys.argv[1:]])
os._exit(0)
"""
            supervisor = """
import backup, signal, sys
signal.signal(signal.SIGTERM, backup.request_stop)
try:
    backup.run([sys.executable, '-c', *sys.argv[2:]], timeout=int(sys.argv[1]))
except backup.BackupError as exc:
    print(str(exc))
    sys.exit(3)
"""
            proc = subprocess.Popen([sys.executable, '-c', supervisor, '15' if stop else '2',
                                     child, grandchild, str(lock), str(ready)],
                                    cwd=Path(backup.__file__).parent, stdout=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not (ready.exists() and ready.stat().st_size):
                    self.assertLess(time.monotonic(), deadline, 'grandchild did not start')
                    time.sleep(0.02)
                if stop:
                    proc.terminate()
                output, _ = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 128 + signal.SIGTERM if stop else 3)
                if not stop:
                    self.assertIn(b'command timed out:', output)
                self.assertTrue(Path(str(ready) + '.term').exists())
                deadline = time.monotonic() + 2
                with lock.open('a') as handle:
                    while True:
                        try:
                            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            self.assertLess(time.monotonic(), deadline, 'orphan still running')
                            time.sleep(0.02)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                if ready.exists() and ready.stat().st_size:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(int(ready.read_text()), signal.SIGKILL)
                proc.stdout.close()

    def test_timeout_terminates_grandchild_after_parent_exit(self):
        self.check_cleanup(False)

    def test_service_stop_terminates_grandchild_after_parent_exit(self):
        self.check_cleanup(True)


def audit_fixture(path):
    with sqlite3.connect(path) as db:
        db.executescript('''CREATE TABLE events (
          sequence INTEGER PRIMARY KEY, timestamp_ns INTEGER, transaction_id TEXT,
          phase TEXT, operation TEXT, actor INTEGER, client TEXT, reason_sha256 TEXT,
          command_basename TEXT, names_json TEXT, result_code INTEGER,
          previous_hash TEXT, event_hash TEXT);
          CREATE TABLE head (sequence INTEGER, event_hash TEXT);''')


def append_event(path, phase, transaction):
    with sqlite3.connect(path) as db:
        row = db.execute('SELECT sequence,event_hash FROM head').fetchone()
        seq, previous = (row[0] + 1, row[1]) if row else (1, '0' * 64)
        event = dict(actor=os.getuid(), client='unknown', command_basename=None,
                     names=['SYNTHETIC'], operation='set', phase=phase,
                     previous_hash=previous, reason_sha256='1' * 64,
                     result_code=None if phase == 'attempt' else 0,
                     sequence=seq, timestamp_ns=seq, transaction=transaction)
        h = hashlib.sha256((previous + '\n' + json.dumps(event, sort_keys=True,
                     separators=(',', ':'), ensure_ascii=False)).encode()).hexdigest()
        db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                   (seq, seq, transaction, phase, 'set', os.getuid(), 'unknown', '1'*64,
                    None, '["SYNTHETIC"]', event['result_code'], previous, h))
        db.execute('DELETE FROM head')
        db.execute('INSERT INTO head VALUES (?,?)', (seq, h))


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.vault = self.root / 'vault'
        self.vault.mkdir(mode=0o700)
        (self.vault / 'secretspec.toml').write_text('[profiles.default]\nSYNTHETIC = {}\n')
        with sqlite3.connect(self.vault / 'secrets.db') as db:
            db.execute('CREATE TABLE secrets (name TEXT,value TEXT)')
            db.execute('INSERT INTO secrets VALUES (?,?)', ('SYNTHETIC', 'fixture-only-secret'))
        audit_fixture(self.vault / 'broker-audit.sqlite3')
        self.transaction = str(uuid.uuid4())
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', self.transaction)
        append_event(self.vault / 'broker-audit.sqlite3', 'success', self.transaction)
        self.image = self.root / 'image'
        self.image.mkdir(mode=0o700)

    def tearDown(self):
        if self.vault.is_dir():
            os.chmod(self.vault, 0o700)
        self.temp.cleanup()

    def test_vault_directory_metadata_changes_fingerprint(self):
        first = backup.capture(self.vault, self.image)
        os.chmod(self.vault, 0o500)
        second_image = self.root / 'second-image'
        second_image.mkdir()
        second = backup.capture(self.vault, second_image)
        self.assertNotEqual(first['fingerprint'], second['fingerprint'])

    def test_large_unindexed_audit_pending_scan_is_bounded(self):
        path = self.root / 'large-audit.db'
        audit_fixture(path)
        with sqlite3.connect(path) as db:
            rows = [(i * 2 + offset, str(i), phase) for i in range(10000)
                    for offset, phase in ((1, 'attempt'), (2, 'success'))]
            db.executemany('INSERT INTO events(sequence,transaction_id,phase) VALUES (?,?,?)', rows)
        original = backup.open_db
        steps = [0]
        def bounded_open(source):
            db = original(source)
            def progress():
                steps[0] += 1
                return steps[0] > 1000
            db.set_progress_handler(progress, 1000)
            return db
        with patch.object(backup, 'open_db', bounded_open):
            self.assertEqual(backup.audit_state(path)['pending'], 0)

    def test_capture_preserves_three_databases_and_files(self):
        with sqlite3.connect(self.vault / 'broker-history.sqlite3') as db:
            db.execute('CREATE TABLE history (manifest BLOB)')
        (self.vault / '.env.retired').write_text('fixture retained')
        result = backup.capture(self.vault, self.image)
        self.assertTrue(set(backup.DATABASES).issubset(result['files']))
        self.assertIn('.env.retired', result['files'])
        backup.verify_audit(self.image / 'broker-audit.sqlite3')

    def test_in_flight_markers_are_neither_inventoried_nor_captured(self):
        before = backup.inventory(self.vault)
        marker_dir = self.vault / '.inflight'
        marker_dir.mkdir(mode=0o700)
        (marker_dir / str(uuid.uuid4())).write_text('source-get claude pid=1')
        after = backup.inventory(self.vault)
        # Only the vault directory's own mtime may differ (the directory was
        # added to it); no marker or `.inflight` entry appears.
        self.assertEqual(set(before), set(after))
        self.assertFalse([name for name in after if name.startswith('.inflight')])
        result = backup.capture(self.vault, self.image)
        self.assertFalse([name for name in result['files'] if name.startswith('.inflight')])
        self.assertFalse((self.image / '.inflight').exists())

    def test_marker_churn_is_not_a_vault_change(self):
        marker_dir = self.vault / '.inflight'
        marker_dir.mkdir(mode=0o700)
        first = backup.inventory(self.vault)
        marker = marker_dir / str(uuid.uuid4())
        marker.write_text('x')
        marker.unlink()
        self.assertEqual(backup.inventory(self.vault), first)

    def test_missing_vault_does_not_create_it(self):
        missing = self.root / 'missing'
        with self.assertRaisesRegex(backup.BackupError, 'VAULT_MISSING'):
            backup.capture(missing, self.image)
        self.assertFalse(missing.exists())

    def test_missing_database_refused(self):
        (self.vault / 'secrets.db').unlink()
        with self.assertRaisesRegex(backup.BackupError, 'VAULT_INCOMPLETE'):
            backup.capture(self.vault, self.image)

    def test_unresolved_attempt_refused_without_fabricating_terminal(self):
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', str(uuid.uuid4()))
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_UNFINISHED_OPERATION'):
            backup.capture(self.vault, self.image)
        self.assertEqual(backup.audit_state(self.vault / 'broker-audit.sqlite3')['pending'], 1)

    def test_offline_anchor_accepts_exact_history_without_modifying_audit(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        original = backup.digest(ledger)
        anchor = backup.build_offline_anchor(self.vault)
        self.assertEqual(anchor['format'], 1)
        self.assertEqual(len(anchor['pending']), 1)
        result = backup.capture(self.vault, self.image, historical_anchor=anchor)
        self.assertEqual(result['historical_anchor'], anchor)
        self.assertEqual(result['audit']['pending'], 1)
        self.assertEqual(json.loads((self.image / 'backup-manifest.json').read_text())['historical_anchor'], anchor)
        self.assertEqual(backup.digest(ledger), original)
        backup.verify_audit(self.image / 'broker-audit.sqlite3')

    def test_historical_anchor_does_not_accept_new_pending(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_NEW_UNFINISHED_OPERATION'):
            backup.capture(self.vault, self.image, historical_anchor=anchor)
        self.assertEqual(backup.audit_state(ledger)['pending'], 2)

    def test_historical_anchor_rejects_reused_transaction_with_new_sequence(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        tx = str(uuid.uuid4())
        append_event(ledger, 'attempt', tx)
        anchor = backup.build_offline_anchor(self.vault)
        append_event(ledger, 'attempt', tx)
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_NEW_UNFINISHED_OPERATION'):
            backup.capture(self.vault, self.image, historical_anchor=anchor)

    def test_historical_anchor_rejects_rewritten_valid_prefix(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        with sqlite3.connect(ledger) as db:
            db.execute('DELETE FROM events')
            db.execute('DELETE FROM head')
        tx = str(uuid.uuid4())
        append_event(ledger, 'attempt', tx)
        append_event(ledger, 'success', tx)
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        backup.verify_audit(ledger)  # Internally valid, but a DIFFERENT prefix.
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_ANCHOR_PREFIX_MISMATCH'):
            backup.capture(self.vault, self.image, historical_anchor=anchor)

    def test_historical_anchor_still_checks_full_chain(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        with sqlite3.connect(ledger) as db:
            db.execute("UPDATE events SET client='tampered' WHERE sequence=1")
        # Stored anchor-row hash still matches; full-chain validation must fail.
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_CHAIN_INVALID'):
            backup.capture(self.vault, self.image, historical_anchor=anchor)

    def test_historical_anchor_allows_later_completed_attempt(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        tx = str(uuid.uuid4())
        append_event(ledger, 'attempt', tx)
        anchor = backup.build_offline_anchor(self.vault)
        append_event(ledger, 'unknown', tx)
        result = backup.capture(self.vault, self.image, historical_anchor=anchor)
        self.assertEqual(result['audit']['pending'], 0)
        self.assertEqual(result['historical_anchor'], anchor)

    def test_anchor_schema_rejects_duplicates_or_unanchored_event(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        for invalid in [dict(anchor, pending=anchor['pending'] * 2),
                        dict(anchor, head=[1, anchor['head'][1]]),
                        dict(anchor, format=True)]:
            with self.subTest(invalid=invalid), self.assertRaisesRegex(backup.BackupError, 'AUDIT_ANCHOR_INVALID'):
                backup.anchor_identities(invalid)

    def test_anchor_file_beneath_writable_parent_is_refused(self):
        path = self.root / 'anchor.json'
        path.write_text(json.dumps({'format': 1, 'head': [0, '0' * 64], 'pending': []}))
        os.chmod(path, 0o600)
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_ANCHOR_PARENT_UNPROTECTED'):
            backup.load_audit_anchor(path)

    def test_tampered_chain_rejected(self):
        with sqlite3.connect(self.vault / 'broker-audit.sqlite3') as db:
            db.execute("UPDATE events SET client='tampered' WHERE sequence=1")
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_CHAIN_INVALID'):
            backup.capture(self.vault, self.image)

    def test_symlink_rejected(self):
        (self.vault / 'escape').symlink_to('/etc/passwd')
        with self.assertRaisesRegex(backup.BackupError, 'VAULT_SPECIAL_FILE'):
            backup.capture(self.vault, self.image)

    def test_concurrent_atomic_replacement_rejected(self):
        real = backup.sqlite_copy
        def replace(*args):
            real(*args)
            temporary = self.vault / 'next'
            temporary.write_text('replacement')
            temporary.replace(self.vault / 'secretspec.toml')
        with patch.object(backup, 'sqlite_copy', replace):
            with self.assertRaisesRegex(backup.BackupError, 'VAULT_CHANGED_DURING_CAPTURE|SOURCE_REPLACED'):
                backup.capture(self.vault, self.image)

    def test_wal_committed_content_is_in_backup(self):
        db = sqlite3.connect(self.vault / 'secrets.db')
        try:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute("INSERT INTO secrets VALUES ('WAL','fixture-wal')")
            db.commit()
            # Prime read sidecars before measuring the stable capture.
            with contextlib.closing(backup.open_db(self.vault / 'secrets.db')) as read:
                read.execute('SELECT count(*) FROM secrets').fetchone()
            backup.capture(self.vault, self.image)
            with sqlite3.connect(self.image / 'secrets.db') as restored:
                self.assertEqual(restored.execute('SELECT count(*) FROM secrets').fetchone()[0], 2)
            self.assertFalse((self.image / 'secrets.db-wal').exists())
        finally:
            db.close()

    @unittest.skipUnless(hasattr(select, 'kqueue'), 'macOS vnode integration')
    def test_vnode_detects_file_replacement_and_vault_removal(self):
        watcher = backup.VnodeWatch(self.vault)
        try:
            (self.vault / 'new').write_text('change')
            self.assertTrue(watcher.poll(2))
            watcher.refresh()
            self.vault.rename(self.root / 'moved')
            self.assertTrue(watcher.poll(2))
            watcher.refresh()
            self.vault.mkdir(mode=0o700)
            self.assertTrue(watcher.poll(2))
        finally:
            watcher.close()


class CaptureFailurePolicyTests(unittest.TestCase):
    def test_audit_ledger_errors_are_persistent(self):
        for code in ('AUDIT_CHAIN_INVALID', 'AUDIT_HEAD_INVALID', 'AUDIT_ANCHOR_INVALID',
                     'AUDIT_ANCHOR_PREFIX_MISMATCH', 'AUDIT_ANCHOR_PARENT_UNPROTECTED',
                     'AUDIT_ANCHOR_TOO_LARGE', 'VAULT_MISSING', 'VAULT_INCOMPLETE'):
            self.assertTrue(backup.persistent_capture_error(code), code)

    def test_changes_during_a_capture_are_transient(self):
        for code in ('VAULT_CHANGED_DURING_CAPTURE', 'AUDIT_SNAPSHOT_MISMATCH',
                     'CAPTURE_IMAGE_CHANGED', 'OperationalError', 'OUT_OF_MEMORY',
                     'AUDIT_UNFINISHED_OPERATION', 'AUDIT_NEW_UNFINISHED_OPERATION'):
            self.assertFalse(backup.persistent_capture_error(code), code)

    def test_only_ledger_conditions_back_off(self):
        for code in ('AUDIT_UNFINISHED_OPERATION', 'AUDIT_NEW_UNFINISHED_OPERATION',
                     'AUDIT_CHAIN_INVALID', 'AUDIT_HEAD_INVALID', 'AUDIT_ANCHOR_INVALID'):
            self.assertTrue(backup.ledger_capture_error(code), code)
        for code in ('VAULT_CHANGED_DURING_CAPTURE', 'AUDIT_SNAPSHOT_MISMATCH', 'LOW_DISK_SPACE',
                     'VAULT_MISSING', 'OperationalError', 'OUT_OF_MEMORY'):
            self.assertFalse(backup.ledger_capture_error(code), code)

    def test_every_audit_code_raised_by_capture_is_classified_on_purpose(self):
        source = Path(backup.__file__).read_text()
        raised = set(re.findall(r"BackupError\('(AUDIT_[A-Z_]+)'", source))
        # Not raised by capture: a transient mismatch, and the offline recovery tool.
        other = {'AUDIT_SNAPSHOT_MISMATCH', 'AUDIT_CHANGED_DURING_ANCHOR'}
        for code in raised - other:
            self.assertTrue(backup.persistent_capture_error(code)
                            or code in backup.IN_FLIGHT_CAPTURE_ERRORS, code)

    def test_backoff_starts_at_the_second_identical_failure_and_is_capped(self):
        self.assertEqual([backup.capture_backoff(n) for n in range(0, 9)],
                         [0, 0, 60, 120, 240, 480, 960, 1800, 1800])
        self.assertEqual(backup.capture_backoff(10 ** 6), backup.CAPTURE_BACKOFF_CAP_SECONDS)

    def test_anchor_stamp_tolerates_a_missing_or_malformed_setting(self):
        for cfg in ({}, {'audit_anchor': None}, {'audit_anchor': ''}, {'audit_anchor': '/nonexistent/a'},
                    {'audit_anchor': 'a\0b'}, {'audit_anchor': 7}):
            self.assertIsNone(backup.anchor_stamp(cfg), cfg)


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'age executables required')
class EncryptionHistoryTests(CaptureTests):
    def setUp(self):
        super().setUp()
        keys = self.root / 'keys'
        keys.mkdir(mode=0o700)
        self.key = keys / 'key'
        subprocess.run(['age-keygen', '-o', str(self.key)], check=True, capture_output=True)
        recipient = subprocess.check_output(['age-keygen', '-y', str(self.key)]).decode().strip()
        self.remote = self.root / 'remote.git'
        subprocess.run(['git', 'init', '--bare', str(self.remote)], check=True, capture_output=True)
        self.cfg = dict(vault=str(self.vault), state=str(self.root / 'state'), identity=str(self.key),
                        recipient=recipient, age=shutil.which('age'), git=shutil.which('git'),
                        remote=str(self.remote), min_free_bytes=0)
        self.b = backup.Backup(self.cfg)

    def test_competing_capture_preserves_owner_staging(self):
        stage = self.b.state / '.capture-active'
        stage.mkdir()
        (stage / 'plaintext').write_text('synthetic')
        with open(self.b.state / 'backup.lock', 'a') as lock:
            backup.fcntl.flock(lock, backup.fcntl.LOCK_EX | backup.fcntl.LOCK_NB)
            with patch.object(self.b, 'init_repo') as initialize:
                self.assertFalse(self.b.once())
                initialize.assert_not_called()
            self.assertEqual((stage / 'plaintext').read_text(), 'synthetic')

    def test_encrypted_history_old_new_local_remote_restore(self):
        self.assertTrue(self.b.once())
        old = self.b.status['commit']
        self.assertTrue(self.b.once())
        self.assertEqual(old, self.b.status['commit'])
        with sqlite3.connect(self.vault / 'secrets.db') as db:
            db.execute("UPDATE secrets SET value='second-fixture'")
        self.assertTrue(self.b.once())
        new = self.b.status['commit']
        self.assertNotEqual(old, new)
        self.assertEqual(new, self.b.status['mirrored_commit'])
        self.assertNotIn(b'fixture-only-secret', (self.b.repo / 'vault.tar.age').read_bytes())
        for source in (self.b.repo, self.remote):
            for revision, expected in ((old, 'fixture-only-secret'), (new, 'second-fixture')):
                dest = self.root / ('restore-' + source.name + '-' + revision)
                backup.restore(self.cfg, revision, dest, repo=source)
                with sqlite3.connect(dest / 'secrets.db') as db:
                    self.assertEqual(db.execute('SELECT value FROM secrets').fetchone()[0], expected)

    def test_historical_anchor_is_encrypted_and_restores_from_both_repositories(self):
        ledger = self.vault / 'broker-audit.sqlite3'
        append_event(ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        self.cfg['audit_anchor'] = '/root-protected/anchor.json'
        self.cfg['health_file'] = str(self.root / 'health.json')
        with patch.object(backup, 'load_audit_anchor', return_value=anchor) as load:
            self.assertTrue(self.b.once())
            load.assert_called_once_with(self.cfg['audit_anchor'])
        public = json.loads((self.root / 'health.json').read_text())
        self.assertEqual(public['historical_pending_count'], 1)
        self.assertNotIn('pending_attempts', public)
        self.assertNotIn('historical_anchor', public)
        self.assertNotIn(anchor['pending'][0][1], json.dumps(public))
        for index, source in enumerate((self.b.repo, self.remote)):
            restored = self.root / ('historical-restore-' + str(index))
            backup.restore(self.cfg, self.b.status['commit'], restored, repo=source)
            self.assertEqual(backup.audit_state(restored / 'broker-audit.sqlite3')['pending'], 1)
            backup.verify_audit(restored / 'broker-audit.sqlite3')

    def test_remote_outage_keeps_local_snapshot_and_retries(self):
        self.b.cfg['remote'] = str(self.root / 'unavailable.git')
        self.assertTrue(self.b.once())
        self.assertEqual(self.b.status['mirror_error'], 'MIRROR_FAILED')
        self.assertTrue((self.b.repo / 'vault.tar.age').exists())
        subprocess.run(['git', 'init', '--bare', self.b.cfg['remote']], check=True, capture_output=True)
        self.b.replicate()
        self.assertIsNone(self.b.status['mirror_error'])

    def test_failed_mirror_does_not_push_on_every_capture(self):
        self.b.cfg['remote'] = str(self.root / 'offline.git')
        self.assertTrue(self.b.once())
        self.assertEqual(self.b.status['mirror_error'], 'MIRROR_FAILED')
        with patch.object(self.b, 'git_run', wraps=self.b.git_run) as git:
            self.assertTrue(self.b.once())
            self.assertFalse(any(call.args[0] in ('ls-remote', 'push') for call in git.call_args_list))
        subprocess.run(['git', 'init', '--bare', self.b.cfg['remote']], check=True, capture_output=True)
        with patch.object(backup.time, 'monotonic', return_value=self.b.mirror_retry_at + 1):
            self.assertTrue(self.b.once())
        self.assertEqual(self.b.status['mirrored_commit'], self.b.status['commit'])
        self.assertIsNone(self.b.status['mirror_error'])

    def test_backlog_resumes_from_actual_remote_one_snapshot_at_a_time(self):
        # Capture three distinct snapshots while the mirror has no commits.
        with patch.dict(self.cfg, remote=None):
            snapshots = []
            for sequence in range(3):
                (self.vault / 'secretspec.toml').write_text('generation = %d' % sequence)
                self.assertTrue(self.b.once())
                snapshots.append(self.b.status['commit'])
        self.b.init_repo()
        for sequence, target in enumerate(snapshots):
            # A stale status file must not roll back a previously accepted push.
            self.b.save_status(mirrored_commit=None)
            self.b.replicate()
            self.assertEqual(self.b.git_run('ls-remote', 'mirror', 'refs/heads/main').split()[0],
                             target.encode())
            self.assertEqual(self.b.status['mirrored_commit'], target)
            self.assertEqual(self.b.status['commit'], snapshots[-1])
            self.assertEqual(self.b.mirror_interval, 300 if sequence == 2 else 5)

    def test_divergent_mirror_is_preserved(self):
        self.assertTrue(self.b.once())
        local_head = self.b.status['commit']
        tree = self.b.git_run('rev-parse', 'HEAD^{tree}').decode().strip()
        remote_git = ['git', '-C', str(self.remote), '-c', 'user.name=fixture',
                      '-c', 'user.email=fixture@localhost']
        other_root = subprocess.check_output(remote_git + ['commit-tree', tree, '-m', 'fixture'],
                                             text=True).strip()
        subprocess.run(remote_git + ['update-ref', 'refs/heads/main', other_root, local_head], check=True)
        self.b.replicate()
        self.assertEqual(self.b.status['mirror_error'], 'MIRROR_FAILED')
        self.assertEqual(self.b.mirror_head(), other_root)
        self.assertEqual(self.b.status['commit'], local_head)

    def test_unfinished_audit_attempt_is_retried_once_within_a_capture(self):
        self.assertTrue(self.b.once())
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', str(uuid.uuid4()))
        with patch.object(backup, 'restricted_capture', wraps=backup.restricted_capture) as capture, \
                patch.object(backup.time, 'sleep') as sleep:
            self.assertFalse(self.b.once())
        self.assertEqual(capture.call_count, 2)
        sleep.assert_called_once_with(1)
        self.assertTrue(self.b.capture_attempted)
        self.assertEqual(self.b.capture_failure, 'AUDIT_UNFINISHED_OPERATION')
        self.assertEqual(self.b.status['capture_error'], 'AUDIT_UNFINISHED_OPERATION')

    def test_operation_finishing_during_the_retry_delay_is_not_a_failure(self):
        self.assertTrue(self.b.once())
        ledger = self.vault / 'broker-audit.sqlite3'
        in_flight = str(uuid.uuid4())
        append_event(ledger, 'attempt', in_flight)
        with patch.object(backup.time, 'sleep',
                          side_effect=lambda seconds: append_event(ledger, 'success', in_flight)):
            self.assertTrue(self.b.once())
        self.assertIsNone(self.b.capture_failure)
        self.assertIsNone(self.b.status['capture_error'])

    def test_change_during_capture_is_still_retried(self):
        error = backup.BackupError('VAULT_CHANGED_DURING_CAPTURE')
        with patch.object(backup, 'restricted_capture', side_effect=error) as capture, \
                patch.object(backup.time, 'sleep'):
            self.assertFalse(self.b.once())
        self.assertEqual(capture.call_count, 3)
        self.assertEqual(self.b.capture_failure, 'VAULT_CHANGED_DURING_CAPTURE')

    def test_success_and_busy_lock_report_no_failure(self):
        self.assertTrue(self.b.once())
        self.assertTrue(self.b.capture_attempted)
        self.assertIsNone(self.b.capture_failure)
        with open(self.b.state / 'backup.lock', 'a') as lock:
            backup.fcntl.flock(lock, backup.fcntl.LOCK_EX | backup.fcntl.LOCK_NB)
            self.assertFalse(self.b.once())
        self.assertFalse(self.b.capture_attempted)
        self.assertIsNone(self.b.capture_failure)

    def test_failed_capture_does_not_contact_a_current_mirror(self):
        self.assertTrue(self.b.once())
        self.assertEqual(self.b.status['mirrored_commit'], self.b.status['commit'])
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', str(uuid.uuid4()))
        with patch.object(self.b, 'git_run', wraps=self.b.git_run) as git:
            self.assertFalse(self.b.once())
        self.assertFalse(any(call.args[0] in ('ls-remote', 'push') for call in git.call_args_list))

    def test_failed_capture_still_delivers_a_snapshot_the_mirror_lacks(self):
        with patch.dict(self.cfg, remote=None):
            self.assertTrue(self.b.once())
        commit = self.b.status['commit']
        self.assertNotEqual(self.b.status.get('mirrored_commit'), commit)
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', str(uuid.uuid4()))
        self.b.cfg['remote'] = str(self.remote)
        self.b.init_repo()
        self.assertFalse(self.b.once())
        self.assertEqual(self.b.status['capture_error'], 'AUDIT_UNFINISHED_OPERATION')
        self.assertEqual(self.b.status['mirrored_commit'], commit)

    def test_missing_vault_preserves_last_good_history(self):
        self.assertTrue(self.b.once())
        old = self.b.status['commit']
        self.vault.rename(self.root / 'gone')
        self.assertFalse(self.b.once())
        self.assertEqual(old, self.b.status['commit'])
        self.assertEqual(self.b.status['capture_error'], 'VAULT_MISSING')

    def test_low_disk_never_commits(self):
        self.b.cfg['min_free_bytes'] = 2**63
        self.assertFalse(self.b.once())
        self.assertNotIn('commit', self.b.status)

    def test_restore_refuses_existing_destination_and_live_vault(self):
        with self.assertRaisesRegex(backup.BackupError, 'DESTINATION_EXISTS'):
            backup.restore(self.cfg, 'a'*40, self.vault)

    def test_interrupted_encryption_preserves_previous_commit(self):
        self.assertTrue(self.b.once())
        old = self.b.status['commit']
        (self.vault / 'secretspec.toml').write_text('changed')
        self.b.age = '/usr/bin/false'
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(self.b.once())
        self.assertEqual(old, self.b.status['commit'])

    def test_stale_instance_replication_reloads_committed_state(self):
        stale = backup.Backup(self.cfg)
        self.assertTrue(self.b.once())
        stale.replicate()
        self.assertEqual(stale.status['commit'], self.b.status['commit'])
        self.assertEqual(stale.status['mirrored_commit'], self.b.status['commit'])

    def test_empty_interrupted_repository_initialization_recovers(self):
        self.b.repo.mkdir(mode=0o700)
        self.assertTrue(self.b.once())

    def test_missing_established_history_is_not_accepted(self):
        self.b.cfg['expected_databases'] = list(backup.DATABASES)
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(self.b.once())
        self.assertEqual(self.b.status['capture_error'], 'ESTABLISHED_DATABASE_MISSING')

    def test_restore_rejects_live_path_through_parent_alias(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.vault.rename(self.root / 'moved')
        with self.assertRaisesRegex(backup.BackupError, 'ISOLATED'):
            backup.restore(self.cfg, 'a' * 40, alias / 'vault')


class SourceIdTests(unittest.TestCase):
    VALID = ('a', '0', 'source-a', 'host_1.prod', 'a' * 64)
    INVALID = ('', '.', '..', 'a..b', '.hidden', '-dash', '_under', 'trailing.',
               'Upper', 'a/b', 'a\\b', 'a b', 'a\nb', 'a:b', 'a@b', 'a' * 65,
               None, 123, True, ['source-a'])

    def test_validate_source_id_accepts_strict_slugs_and_refuses_invalid_values(self):
        for value in self.VALID:
            with self.subTest(valid=value):
                self.assertEqual(backup.validate_source_id(value), value)
        for value in self.INVALID:
            with (self.subTest(invalid=value),
                  self.assertRaisesRegex(backup.BackupError, 'INVALID_SOURCE_ID')):
                backup.validate_source_id(value)

    def test_backup_validates_optional_source_id_and_keeps_health_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            vault = root / 'vault'
            health = root / 'health.json'
            base = {'vault': str(vault), 'state': str(state), 'health_file': str(health)}
            instance = backup.Backup(base)
            self.assertIsNone(instance.source_id)
            named = backup.Backup({**base, 'source_id': 'host-a.prod_1'})
            self.assertEqual(named.source_id, 'host-a.prod_1')
            named.save_status(commit='a' * 40)
            public = json.loads(health.read_text())
            self.assertNotIn('source_id', public)
            for value in self.INVALID:
                with (self.subTest(invalid=value),
                      self.assertRaisesRegex(backup.BackupError, 'INVALID_SOURCE_ID')):
                    backup.Backup({**base, 'source_id': value})

    def test_cli_refuses_invalid_source_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'backup.json'
            cfg.write_text(json.dumps({'vault': tmp, 'state': tmp, 'source_id': '../escape'}))
            script = Path(backup.__file__)
            result = subprocess.run([sys.executable, '-I', str(script), '--config', str(cfg), 'status'],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn('INVALID_SOURCE_ID', result.stderr)


if __name__ == '__main__':
    unittest.main()
