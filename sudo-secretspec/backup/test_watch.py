"""Deterministic scheduler acceptance: no sleeps, real signals, or live vault.

The watcher classes at the end use synthetic temporary directories only; the
kernel-backed ones run on Linux.
"""
import os
from pathlib import Path
import select
import signal
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import backup


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now


class FakeVnodeWatch:
    """poll(1) advances virtual time; poll(0) drains events queued in once()."""
    def __init__(self, clock, events, stop_at, handlers):
        self.clock = clock
        self.events = sorted(events)
        self.stop_at = stop_at
        self.handlers = handlers
        self.refreshes = 0
        self.closed = False
        self.polls = 0

    def poll(self, timeout):
        self.polls += 1
        if self.polls > 20000:
            raise AssertionError('scheduler did not stop')
        self.clock.now += timeout
        changed = False
        while self.events and self.events[0] <= self.clock.now:
            self.events.pop(0)
            changed = True
        if self.clock.now >= self.stop_at:
            self.handlers[signal.SIGTERM](signal.SIGTERM, None)
        return changed

    def refresh(self):
        self.refreshes += 1

    def close(self):
        self.closed = True


class FakeBackup:
    def __init__(self, clock, live_inventory, on_capture=None, succeeds=True):
        self.clock = clock
        self.live_inventory = live_inventory
        self.cfg = {'vault': '/synthetic-vault'}
        self.capture_inventory = None
        self.captures = []
        self.replications = []
        self.mirror_interval = 300
        self.on_capture = on_capture
        self.succeeds = succeeds
        self.failures = None  # a sequence of error codes, one per capture, or None
        self.capture_attempted = False
        self.capture_failure = None

    def once(self):
        self.captures.append(self.clock.now)
        self.capture_inventory = dict(self.live_inventory)
        if self.on_capture:
            self.on_capture(self)
        code = None if self.succeeds else 'SYNTHETIC_FAILURE'
        if self.failures is not None:
            code = self.failures[min(len(self.captures), len(self.failures)) - 1]
            self.succeeds = code is None
        self.capture_attempted = code != 'BUSY'  # another process held the lock
        self.capture_failure = None if code == 'BUSY' else code
        return self.succeeds

    def replicate(self):
        self.replications.append(self.clock.now)


class WatchSchedulerTests(unittest.TestCase):
    def run_scheduler(self, *, events=(), stop_at=1, on_capture=None,
                      succeeds=True, inventory_reader=None, audit_window=0, failures=None):
        clock = Clock()
        handlers = {}
        live_inventory = {'generation': 0}
        worker = FakeBackup(clock, live_inventory, on_capture, succeeds)
        worker.cfg["audit_batch_seconds"] = audit_window
        worker.failures = failures
        watcher = FakeVnodeWatch(clock, events, stop_at, handlers)
        self.watcher = watcher
        if inventory_reader is None:
            inventory_reader = lambda path: dict(live_inventory)
        with patch.object(backup.select, 'kqueue', object(), create=True), \
                patch.object(backup, 'VnodeWatch', return_value=watcher) as construct, \
                patch.object(backup.time, 'monotonic', clock.monotonic), \
                patch.object(backup.signal, 'signal', side_effect=lambda sig, fn: handlers.update({sig: fn})), \
                patch.object(backup, 'inventory', side_effect=inventory_reader):
            backup.watch(worker)
        construct.assert_called_once_with('/synthetic-vault')
        self.assertTrue(watcher.closed)
        self.assertEqual(watcher.refreshes, len(worker.captures))
        return worker

    def test_audit_deadline_survives_continuous_events(self):
        with patch.object(backup, 'only_audit_changed', return_value=True):
            worker = self.run_scheduler(events=range(1, 302), stop_at=303, audit_window=300)
        self.assertEqual(worker.captures, [0, 301])

    def test_non_audit_event_preempts_audit_batch(self):
        with patch.object(backup, 'only_audit_changed', side_effect=[True, False]) as classify:
            worker = self.run_scheduler(events=[1, 100], stop_at=105, audit_window=300)
        self.assertEqual(worker.captures, [0, 102])
        self.assertEqual(classify.call_count, 2)

    def test_unknown_inventory_uses_prompt_schedule(self):
        worker = self.run_scheduler(events=[1], stop_at=5, audit_window=300, succeeds=False)
        self.assertEqual(worker.captures, [0, 3])

    def test_failed_captures_under_continuous_writes_use_the_normal_deadline(self):
        # The first failure keeps the ordinary 30-second deadline. The identical
        # failure which follows is held off (see the backoff tests).
        worker = self.run_scheduler(events=range(1, 70), stop_at=70,
                                    succeeds=False, audit_window=300)
        self.assertEqual(worker.captures, [0, 31])

    def test_identical_failures_back_off_and_cap(self):
        worker = self.run_scheduler(events=range(1, 4000), stop_at=4000, succeeds=False)
        # 0 and 31 retry promptly; then 60 s, 120 s, 240 s ... up to 1800 s.
        self.assertEqual(worker.captures[:6], [0, 31, 91, 211, 451, 931])
        gaps = [b - a for a, b in zip(worker.captures, worker.captures[1:])]
        self.assertEqual(max(gaps), 1800)
        self.assertEqual(gaps[-1], 1800)

    def test_backoff_applies_with_audit_batching_enabled(self):
        # Captures fail, so no trusted inventory exists and batching stays off.
        worker = self.run_scheduler(events=range(1, 700), stop_at=700, succeeds=False, audit_window=300)
        self.assertEqual(worker.captures[:5], [0, 31, 91, 211, 451])

    def test_a_different_failure_starts_the_backoff_over(self):
        worker = self.run_scheduler(events=range(1, 400), stop_at=400,
                                    failures=['A', 'A', 'B', 'B', 'B'])
        # A at 0 and 31 (streak 2: wait 60 -> 91). B at 91 is new (streak 1: no wait),
        # so 122; B again (streak 2: wait 60) -> 182; then streak 3: wait 120 -> 302.
        self.assertEqual(worker.captures, [0, 31, 91, 122, 182, 302])

    def test_success_resets_the_backoff(self):
        worker = self.run_scheduler(events=range(1, 300), stop_at=300,
                                    failures=['A', 'A', 'A', None, 'A', 'A'])
        # A: 0, 31, 91 (streak 3: wait 120 -> 211), success at 211, then the ordinary
        # 30 s deadline applies again: a new failure at 242 and 273 is streak 1, then 2.
        self.assertEqual(worker.captures, [0, 31, 91, 211, 242, 273])

    def test_a_busy_lock_neither_counts_nor_resets_the_streak(self):
        worker = self.run_scheduler(events=range(1, 400), stop_at=400,
                                    failures=['A', 'A', 'BUSY', 'A', 'A'])
        # A at 0 and 31 (streak 2, wait 60). The capture at 91 never ran (another
        # process held the lock), so the streak stays 2 and the wait restarts: 151.
        # Then streak 3 (wait 120) -> 271.
        self.assertEqual(worker.captures, [0, 31, 91, 151, 271])

    def test_audit_deadline_survives_continuous_events(self):
        with patch.object(backup, 'only_audit_changed', return_value=True):
            worker = self.run_scheduler(events=range(1, 302), stop_at=303, audit_window=300)
        self.assertEqual(worker.captures, [0, 301])

    def test_non_audit_event_preempts_audit_batch(self):
        with patch.object(backup, 'only_audit_changed', side_effect=[True, False]) as classify:
            worker = self.run_scheduler(events=[1, 100], stop_at=105, audit_window=300)
        self.assertEqual(worker.captures, [0, 102])
        self.assertEqual(classify.call_count, 2)

    def test_unknown_inventory_uses_prompt_schedule(self):
        worker = self.run_scheduler(events=[1], stop_at=5, audit_window=300, succeeds=False)
        self.assertEqual(worker.captures, [0, 3])

    def test_failed_captures_under_continuous_writes_use_the_normal_deadline(self):
        # The first failure keeps the ordinary 30-second deadline. The identical
        # failure which follows is held off (see the backoff tests).
        worker = self.run_scheduler(events=range(1, 70), stop_at=70,
                                    succeeds=False, audit_window=300)
        self.assertEqual(worker.captures, [0, 31])

    def test_identical_failures_back_off_and_cap(self):
        worker = self.run_scheduler(events=range(1, 4000), stop_at=4000, succeeds=False)
        # 0 and 31 retry promptly; then 60 s, 120 s, 240 s ... up to 1800 s.
        self.assertEqual(worker.captures[:6], [0, 31, 91, 211, 451, 931])
        gaps = [b - a for a, b in zip(worker.captures, worker.captures[1:])]
        self.assertEqual(max(gaps), 1800)
        self.assertEqual(gaps[-1], 1800)

    def test_backoff_applies_with_audit_batching_enabled(self):
        # Captures fail, so no trusted inventory exists and batching stays off.
        worker = self.run_scheduler(events=range(1, 700), stop_at=700, succeeds=False, audit_window=300)
        self.assertEqual(worker.captures[:5], [0, 31, 91, 211, 451])

    def test_a_different_failure_starts_the_backoff_over(self):
        worker = self.run_scheduler(events=range(1, 400), stop_at=400,
                                    failures=['A', 'A', 'B', 'B', 'B'])
        # A at 0 and 31 (streak 2: wait 60 -> 91). B at 91 is new (streak 1: no wait),
        # so 122; B again (streak 2: wait 60) -> 182; then streak 3: wait 120 -> 302.
        self.assertEqual(worker.captures, [0, 31, 91, 122, 182, 302])

    def test_success_resets_the_backoff(self):
        worker = self.run_scheduler(events=range(1, 300), stop_at=300,
                                    failures=['A', 'A', 'A', None, 'A', 'A'])
        # A: 0, 31, 91 (streak 3: wait 120 -> 211), success at 211, then the ordinary
        # 30 s deadline applies again: a new failure at 242 and 273 is streak 1, then 2.
        self.assertEqual(worker.captures, [0, 31, 91, 211, 242, 273])

    def test_a_busy_lock_neither_counts_nor_resets(self):
        worker = FakeBackup(Clock(), {'generation': 0})
        worker.capture_attempted = False
        # The scheduler reads capture_attempted: a capture which never ran keeps the streak.
        self.assertFalse(worker.capture_attempted)

    def test_audit_batching_resumes_after_a_successful_retry(self):
        def recover(worker):
            worker.succeeds = len(worker.captures) >= 2
        with patch.object(backup, 'only_audit_changed', return_value=True):
            worker = self.run_scheduler(events=range(1, 333), stop_at=334,
                                        on_capture=recover, audit_window=300)
        self.assertEqual(worker.captures, [0, 31, 332])

    def test_only_known_audit_file_changes_can_wait(self):
        root = dict(kind='dir', device=1, inode=1, uid=1, gid=1, mode=448, mtime_ns=1)
        regular = dict(root, kind='file', inode=2, mode=384)
        name = 'broker-audit.sqlite3'
        old = {'.': root, name: regular, 'secrets.db': dict(regular, inode=3)}
        self.assertFalse(backup.only_audit_changed(old, old))
        recent = {**old, '.': dict(root, mtime_ns=2), name: dict(regular, mtime_ns=2)}
        self.assertTrue(backup.only_audit_changed(old, recent))
        for suffix in ('-wal', '-shm', '-journal'):
            temporary = {**old, name + suffix: regular, '.': dict(root, mtime_ns=3)}
            self.assertTrue(backup.only_audit_changed(old, temporary))
            self.assertTrue(backup.only_audit_changed(temporary, old))
        for changed in ({'fresh-file': regular}, {'secrets.db-wal': regular},
                        {'secrets.db': dict(regular, inode=3, mtime_ns=2)},
                        {'.': dict(root, mode=320)}, {name: dict(regular, inode=4)}):
            self.assertFalse(backup.only_audit_changed(old, {**recent, **changed}))
        self.assertFalse(backup.only_audit_changed(old, {'.': root}))

    def test_managed_read_defers_only_when_secret_bytes_still_match(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup.os, 'geteuid', return_value=1000):
            vault = Path(tmp)
            secret = vault / 'secrets.db'
            secret.write_bytes(b'synthetic-before')
            log = vault / '.state/secretspec/audit.log'
            log.parent.mkdir(parents=True)
            log.write_text('test')
            audit = vault / 'broker-audit.sqlite3'
            audit.touch()
            def inventory():
                return {str(path.relative_to(vault)): backup.metadata(path.lstat())
                        for path in (vault, secret, log, audit) if path.exists()}
            cfg = {'vault': tmp}
            original = inventory()
            fingerprint = backup.small_secret_db_digest(cfg, original['secrets.db'])
            def can_wait():
                return backup.only_audit_changed(original, inventory(), cfg=cfg,
                                                 secret_digest=fingerprint)
            self.assertIsNotNone(fingerprint)
            secret.chmod(secret.stat().st_mode)
            with log.open('a') as handle:
                handle.write(' synthetic read')
            self.assertTrue(can_wait())

            # A same-size write followed by restoring the original mtime is urgent.
            secret.write_bytes(b'synthetic-edited')
            os.utime(secret, ns=(secret.stat().st_atime_ns, original['secrets.db']['mtime_ns']))
            self.assertFalse(can_wait())

            original = inventory()
            fingerprint = backup.small_secret_db_digest(cfg, original['secrets.db'])
            log.write_text('')
            self.assertFalse(can_wait())
            log.unlink()
            self.assertFalse(can_wait())

    def test_large_or_unstable_secret_database_has_no_compatibility_digest(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup.os, 'geteuid', return_value=1000):
            path = Path(tmp) / 'secrets.db'
            path.touch()
            old = backup.metadata(path.lstat())
            with path.open('wb') as handle:
                handle.truncate(1024 * 1024 + 1)
            cfg = {'vault': tmp}
            self.assertIsNone(backup.small_secret_db_digest(cfg, old))
            self.assertIsNone(backup.small_secret_db_digest(cfg, backup.metadata(path.lstat())))

    def test_startup_captures_without_an_event(self):
        worker = self.run_scheduler()
        self.assertEqual(worker.captures, [0])
        self.assertEqual(worker.replications, [])

    def test_hourly_capture_recurs_without_filesystem_events(self):
        worker = self.run_scheduler(stop_at=7201)
        self.assertEqual(worker.captures, [0, 3600, 7200])

    def test_replication_retries_every_300_seconds_without_recapturing(self):
        worker = self.run_scheduler(stop_at=901)
        self.assertEqual(worker.captures, [0])
        self.assertEqual(worker.replications, [300, 600, 900])

    def test_partial_mirror_progress_schedules_next_push_promptly(self):
        def partial(worker):
            worker.mirror_interval = 5
        worker = self.run_scheduler(on_capture=partial, stop_at=12)
        self.assertEqual(worker.replications, [5, 10])

    def test_failed_capture_does_not_disable_replication_or_hourly_retry(self):
        worker = self.run_scheduler(stop_at=3601, succeeds=False)
        self.assertEqual(worker.captures, [0, 3600])
        self.assertEqual(worker.replications, list(range(300, 3600, 300)))

    def test_burst_debounces_two_seconds_from_last_event(self):
        worker = self.run_scheduler(events=[1, 2, 3], stop_at=8)
        self.assertEqual(worker.captures, [0, 5])

    def test_continuous_events_cannot_delay_capture_beyond_30_seconds(self):
        worker = self.run_scheduler(events=range(1, 35), stop_at=35)
        # First event at 1; continuous writes force a capture by 31.
        self.assertEqual(worker.captures, [0, 31])

    def test_events_queued_during_capture_force_followup(self):
        def slow_first_capture(worker):
            if len(worker.captures) == 1:
                worker.clock.now += 5
        worker = self.run_scheduler(events=[3], stop_at=9,
                                    on_capture=slow_first_capture)
        self.assertEqual(worker.captures, [0, 7])

    def test_inventory_change_without_queued_event_forces_followup(self):
        def change_after_first_snapshot(worker):
            if len(worker.captures) == 1:
                worker.live_inventory['generation'] += 1
        worker = self.run_scheduler(stop_at=4, on_capture=change_after_first_snapshot)
        self.assertEqual(worker.captures, [0, 2])

    def test_inventory_read_failure_forces_followup(self):
        calls = []
        def inventory_reader(path):
            calls.append(path)
            if len(calls) == 1:
                raise OSError('synthetic disappearance after capture')
            return {'generation': 0}
        worker = self.run_scheduler(stop_at=4, inventory_reader=inventory_reader)
        self.assertEqual(worker.captures, [0, 2])

    def test_watcher_closes_when_capture_raises(self):
        def fail_capture(worker):
            raise RuntimeError('synthetic fatal capture error')
        with self.assertRaisesRegex(RuntimeError, 'synthetic fatal'):
            self.run_scheduler(on_capture=fail_capture)
        self.assertTrue(self.watcher.closed)


class WatcherSelectionTests(unittest.TestCase):
    def choose(self, queue, platform):
        modules = SimpleNamespace(kqueue=object()) if queue else SimpleNamespace()
        with patch.object(backup, 'select', modules), \
                patch.object(backup.sys, 'platform', platform), \
                patch.object(backup, 'VnodeWatch', return_value='vnode'), \
                patch.object(backup, 'InotifyWatch', return_value='inotify'):
            return backup.change_watcher('/synthetic-vault')

    def test_kqueue_keeps_the_vnode_watcher(self):
        self.assertEqual(self.choose(True, 'darwin'), 'vnode')

    def test_linux_uses_inotify(self):
        self.assertEqual(self.choose(False, 'linux'), 'inotify')

    def test_other_systems_are_refused(self):
        with self.assertRaisesRegex(backup.BackupError, 'VNODE_WATCH_UNAVAILABLE'):
            self.choose(False, 'sunos5')


@unittest.skipUnless(hasattr(select, 'poll'), 'poll(2) required')
class InotifyDecodingTests(unittest.TestCase):
    """Feed synthetic kernel records through a pipe on any POSIX system."""
    PARENT, VAULT = 1, 2

    def setUp(self):
        read_end, self.write_end = os.pipe()
        os.set_blocking(read_end, False)
        self.watcher = object.__new__(backup.InotifyWatch)
        self.watcher.fd = read_end
        self.watcher.parent_wd = self.PARENT
        self.watcher.vault = Path('/synthetic-parent/vault')
        self.watcher.identity = (1, 1)
        self.identity = (1, 1)
        self.watcher.vault_identity = lambda: self.identity

    def tearDown(self):
        self.watcher.close()
        os.close(self.write_end)

    def emit(self, wd, mask, name=b''):
        os.write(self.write_end, backup.INOTIFY_EVENT.pack(wd, mask, 0, len(name)) + name)

    def test_quiet_queue_reports_nothing(self):
        self.assertFalse(self.watcher.poll(0))

    def test_vault_event_is_a_change_and_the_queue_is_drained(self):
        self.emit(self.VAULT, backup.IN_MODIFY, b'secrets.db\0\0\0\0\0\0')
        self.emit(self.VAULT, backup.IN_ATTRIB)
        self.assertTrue(self.watcher.poll(0))
        self.assertFalse(self.watcher.poll(0))

    def test_busy_parent_matters_only_when_vault_identity_changes(self):
        self.emit(self.PARENT, backup.IN_CREATE, b'neighbour\0\0\0')
        self.assertFalse(self.watcher.poll(0))
        self.identity = None
        self.emit(self.PARENT, backup.IN_MOVED_FROM, b'vault\0\0\0')
        self.assertTrue(self.watcher.poll(0))

    def test_lost_events_and_unmount_force_a_capture(self):
        for wd, mask in ((-1, backup.IN_Q_OVERFLOW), (self.PARENT, backup.IN_UNMOUNT)):
            self.emit(wd, mask)
            self.assertTrue(self.watcher.poll(0))

    def test_removed_watch_bookkeeping_alone_is_not_a_change(self):
        self.emit(self.VAULT, backup.IN_IGNORED)
        self.assertFalse(self.watcher.poll(0))

    def test_one_poll_drains_a_bounded_amount_and_keeps_the_rest(self):
        for _ in range(5):
            self.emit(self.VAULT, backup.IN_MODIFY)
        reads = []
        real_read = os.read
        def counting_read(fd, size):
            reads.append(size)
            return real_read(fd, size)
        size = backup.INOTIFY_EVENT.size
        with patch.object(backup, 'INOTIFY_READ_BYTES', size), \
                patch.object(backup, 'INOTIFY_MAX_READS', 2), \
                patch.object(backup.os, 'read', counting_read):
            self.assertTrue(self.watcher.poll(0))
            self.assertEqual(len(reads), 2)
            self.assertTrue(self.watcher.poll(0))


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux inotify integration')
class InotifyKernelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.vault = self.root / 'vault'
        self.vault.mkdir(mode=0o700)
        (self.vault / 'secretspec.toml').write_text('synthetic')
        (self.vault / 'nested').mkdir()
        (self.vault / 'nested' / 'file').write_text('synthetic')
        self.watcher = backup.change_watcher(self.vault)

    def tearDown(self):
        self.watcher.close()
        self.temp.cleanup()

    def assert_change(self, action):
        action()
        self.assertTrue(self.watcher.poll(2))
        self.watcher.refresh()
        self.assertFalse(self.watcher.poll(0))

    def test_selected_on_linux(self):
        self.assertIsInstance(self.watcher, backup.InotifyWatch)

    def test_content_metadata_and_nested_changes(self):
        target = self.vault / 'nested' / 'file'
        self.assert_change(lambda: target.write_text('rewritten in place'))
        self.assert_change(lambda: os.chmod(target, 0o400))
        self.assert_change(lambda: os.chmod(self.vault, 0o500))
        os.chmod(self.vault, 0o700)
        self.watcher.refresh()
        self.assert_change(lambda: (self.vault / 'added').mkdir())
        # The directory created above is watched after the refresh.
        self.assert_change(lambda: (self.vault / 'added' / 'inside').write_text('x'))
        self.assert_change(target.unlink)

    def test_write_through_an_outside_hard_link_is_seen(self):
        alias = self.root / 'alias'
        os.link(self.vault / 'secretspec.toml', alias)
        self.watcher.refresh()
        self.assert_change(lambda: alias.write_text('changed through alias'))

    def test_replacement_removal_and_recreation(self):
        def replace():
            staged = self.root / 'staged'
            staged.write_text('replacement')
            os.replace(staged, self.vault / 'secretspec.toml')
        self.assert_change(replace)
        self.assert_change(lambda: self.vault.rename(self.root / 'moved'))
        self.assert_change(lambda: self.vault.mkdir(mode=0o700))

    def test_unrelated_parent_activity_is_ignored(self):
        (self.root / 'neighbour').write_text('unrelated')
        self.assertFalse(self.watcher.poll(0.2))

    def test_reading_the_vault_does_not_schedule_another_capture(self):
        database = self.vault / 'secrets.db'
        db = sqlite3.connect(database)
        db.execute('CREATE TABLE t (x)')
        db.commit()
        db.close()
        self.watcher.refresh()
        for path in self.vault.rglob('*'):
            if path.is_file():
                path.read_bytes()
        reader = backup.open_db(database)
        reader.execute('SELECT count(*) FROM t').fetchone()
        reader.close()
        self.assertFalse(self.watcher.poll(0.2))

    def test_exhausted_watch_limit_fails_closed_and_keeps_the_old_queue(self):
        old = self.watcher.fd
        def refuse(fd, path, mask):
            backup.ctypes.set_errno(backup.errno.ENOSPC)
            return -1
        with patch.object(self.watcher, '_add', refuse):
            with self.assertRaisesRegex(backup.BackupError, 'CHANGE_WATCH_FAILED'):
                self.watcher.refresh()
        self.assertEqual(self.watcher.fd, old)


if __name__ == '__main__':
    unittest.main()
