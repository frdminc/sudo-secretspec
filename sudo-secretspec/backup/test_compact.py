"""Compact archive tests. Every vault, key and repository here is synthetic."""
import contextlib
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest
from unittest.mock import patch
import uuid
import weakref

import backup
from test_backup import append_event, audit_fixture

SECRET = b'compact-fixture-only-secret'


@unittest.skipUnless(shutil.which('age') and shutil.which('age-keygen'), 'age executables required')
class CompactCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Every path below contains spaces.
        self.root = Path(self.temp.name).resolve() / 'work dir with spaces'
        self.root.mkdir(mode=0o700)
        self.vault = self.root / 'live vault'
        self.vault.mkdir(mode=0o700)
        (self.vault / 'secretspec.toml').write_text('[profiles.default]\nSYNTHETIC = {}\n')
        with contextlib.closing(sqlite3.connect(self.vault / 'secrets.db')) as db, db:
            db.execute('CREATE TABLE secrets (name TEXT, value BLOB)')
            db.execute('INSERT INTO secrets VALUES (?,?)', ('SYNTHETIC', SECRET))
        audit_fixture(self.vault / 'broker-audit.sqlite3')
        self.event()
        extra = self.vault / 'extra dir'
        extra.mkdir(mode=0o700)
        self.blob = bytearray(os.urandom(300 * 1024))
        (extra / 'large file.bin').write_bytes(self.blob)
        (extra / 'empty').write_bytes(b'')
        keys = self.root / 'keys'
        keys.mkdir(mode=0o700)
        self.key = keys / 'identity'
        subprocess.run(['age-keygen', '-o', str(self.key)], check=True, capture_output=True)
        recipient = subprocess.check_output(['age-keygen', '-y', str(self.key)]).decode().strip()
        self.archive = self.root / 'new compact archive'
        self.cfg = dict(vault=str(self.vault), state=str(self.root / 'backup state'),
                        identity=str(self.key), recipient=recipient, age=shutil.which('age'),
                        git=shutil.which('git'), min_free_bytes=0)
        quiet = patch.object(backup.syslog, 'syslog')
        quiet.start()
        self.addCleanup(quiet.stop)
        self.output = io.StringIO()
        redirect = contextlib.redirect_stdout(self.output)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def event(self):
        transaction = str(uuid.uuid4())
        for phase in ('attempt', 'success'):
            append_event(self.vault / 'broker-audit.sqlite3', phase, transaction)

    def mutate(self, step):
        """Change contents, lengths and the file inventory between points."""
        self.event()
        extra = self.vault / 'extra dir'
        offset = (step * 7 % 60) * 4096 + 11
        self.blob[offset:offset + 9] = b'change%03d' % step
        if step == 2:
            del self.blob[100 * 1024 + 5:]
            (extra / 'added later').write_bytes(b'added' * 3000)
        if step == 3:
            self.blob.extend(os.urandom(9000))
            (extra / 'empty').unlink()
        if step == 4:
            (extra / 'added later').unlink()
            (extra / 'added later').mkdir(mode=0o700)
            (extra / 'added later' / 'nested file').write_bytes(b'nested')
        (extra / 'large file.bin').write_bytes(self.blob)

    def capture(self, cfg=None):
        instance = backup.Backup(cfg or self.cfg)
        self.assertTrue(instance.once(), instance.status)
        return instance.status['commit']

    def legacy(self, count=5, first=0):
        commits = []
        for step in range(first, first + count):
            if step:
                self.mutate(step)
            commits.append(self.capture())
        return commits

    def compact_cfg(self, **fields):
        return dict(self.cfg, compact_archive=str(self.archive), **fields)

    def migrate(self, **options):
        return backup.compact_migrate(self.cfg, self.archive, emit=lambda _: None, **options)

    def tree(self, path):
        result = {'.': (path.lstat().st_mode, None)}
        for entry in sorted(path.rglob('*')):
            result[str(entry.relative_to(path))] = (
                entry.lstat().st_mode, None if entry.is_dir() else entry.read_bytes())
        return result

    def restore(self, revision, cfg=None, **options):
        destination = self.root / ('restored copy ' + uuid.uuid4().hex)
        backup.restore_revision(cfg or self.cfg, revision, destination, **options)
        return self.tree(destination)

    def points(self):
        return backup.CompactArchive(self.cfg, self.archive).points()

    def git(self, *args, input=None, repo=None):
        return subprocess.run(
            ['git', '--git-dir', str(repo or self.archive / 'repo.git'), '-c', 'user.name=fixture',
             '-c', 'user.email=fixture@localhost', *args], input=input, check=True,
            capture_output=True).stdout

    def assert_no_plaintext(self, *allowed):
        for path in self.root.rglob('*'):
            if any(p == path or p in path.parents for p in (self.vault, *allowed)):
                continue
            self.assertFalse(path.name.startswith(('.restore-', '.capture-', '.verify-')), path)
            if path.is_file():
                data = path.read_bytes()
                self.assertNotIn(SECRET, data, path)
                self.assertNotIn(bytes(self.blob[:64]), data, path)


class MigrationTests(CompactCase):
    def test_every_original_point_restores_identically(self):
        commits = self.legacy()
        history = self.root / 'backup state' / 'history'
        originals = {c: self.restore(c) for c in commits}
        tip = subprocess.check_output(['git', '-C', str(history), 'rev-parse', 'HEAD'])
        receipt = self.migrate()
        self.assertEqual((receipt['points'], receipt['added']), (5, 5))
        self.assertEqual(tip, subprocess.check_output(['git', '-C', str(history), 'rev-parse', 'HEAD']))
        self.assertEqual([p.origin for p in self.points()], commits)
        self.assertEqual([p.full for p in self.points()], [True, False, False, False, False])
        self.assert_no_plaintext(*self.root.glob('restored copy *'))
        # The original history is not needed to restore from the new archive.
        shutil.move(str(history), str(self.root / 'set aside'))
        for point in self.points():
            self.assertEqual(self.restore(point.origin, archive=self.archive), originals[point.origin])
            self.assertEqual(self.restore(point.commit, self.compact_cfg()), originals[point.origin])

    def test_delta_segments_hold_only_changes(self):
        self.legacy(2)
        self.migrate()
        sizes = [len(self.git('cat-file', 'blob', p.commit + ':segment.age')) for p in self.points()]
        self.assertGreater(sizes[0], 300 * 1024)
        self.assertLess(sizes[1], 20 * 1024)

    def test_historical_anchor_and_history_database_survive(self):
        with contextlib.closing(sqlite3.connect(self.vault / 'broker-history.sqlite3')) as db, db:
            db.execute('CREATE TABLE h (v)')
            db.execute("INSERT INTO h VALUES ('kept history')")
        append_event(self.vault / 'broker-audit.sqlite3', 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        self.cfg['audit_anchor'] = '/root-protected/anchor.json'
        with patch.object(backup, 'load_audit_anchor', return_value=anchor):
            commit = self.capture()
        self.migrate()
        replay = backup.CompactReplay(self.cfg)
        archive = backup.CompactArchive(self.cfg, self.archive)
        replay.apply(archive.blob(self.points()[0].commit), self.points()[0])
        manifest = json.loads(replay.files['vault/backup-manifest.json'])
        self.assertEqual(manifest['historical_anchor'], anchor)
        restored = self.restore(commit, archive=self.archive)
        self.assertEqual(restored, self.restore(commit))
        self.assertIn(b'kept history', restored['broker-history.sqlite3'][1])

    def test_interrupted_migration_resumes_and_blocks_capture(self):
        commits = self.legacy()
        real = backup.LegacyHistory.snapshot

        def interrupted(source, revision):
            if revision == commits[3]:
                raise SystemExit(143)
            return real(source, revision)

        with patch.object(backup.LegacyHistory, 'snapshot', interrupted):
            with self.assertRaises(SystemExit):
                self.migrate()
        written = [p.commit for p in self.points()]
        self.assertEqual(len(written), 3)
        self.assert_no_plaintext()
        blocked = backup.Backup(self.compact_cfg())
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(blocked.once())
        self.assertEqual(blocked.status['capture_error'], 'COMPACT_MIGRATION_INCOMPLETE')
        receipt = self.migrate()
        self.assertEqual((receipt['points'], receipt['added']), (5, 2))
        self.assertEqual([p.commit for p in self.points()][:3], written)
        again = self.migrate()
        self.assertEqual((again['added'], again['archive_tip']), (0, receipt['archive_tip']))
        for commit in commits:
            self.assertEqual(self.restore(commit, archive=self.archive), self.restore(commit))

    def test_incremental_migration_then_capture_continues_as_deltas(self):
        first = self.legacy(2)
        self.migrate()
        later = self.legacy(2, first=2)
        self.assertEqual(self.migrate()['added'], 2)
        self.assertEqual([p.origin for p in self.points()], first + later)
        self.mutate(4)
        cfg = self.compact_cfg()
        # Capture needs only the recipient.
        cfg['identity'] = str(self.root / 'keys' / 'absent')
        native = self.capture(cfg)
        point = self.points()[-1]
        self.assertEqual((point.commit, point.origin, point.full, point.number),
                         (native, None, False, 4))
        self.assertLess(len(self.git('cat-file', 'blob', native + ':segment.age')), 30 * 1024)
        restored = self.restore(native, self.compact_cfg())
        self.assertEqual(restored['extra dir/large file.bin'][1], bytes(self.blob))
        self.assertEqual(restored['extra dir/added later/nested file'][1], b'nested')
        # An original id which exists only in the old history still restores.
        self.assertTrue(self.restore(later[0], self.compact_cfg()))
        with self.assertRaisesRegex(backup.BackupError, 'MIGRATION_SOURCE_MISMATCH'):
            self.legacy(1, first=5)
            self.migrate()

    def test_destination_must_be_new_and_dedicated(self):
        self.legacy(1)
        state = self.root / 'backup state'
        occupied = self.root / 'occupied'
        occupied.mkdir(mode=0o700)
        (occupied / 'keep').write_text('untouched')
        for destination in (state, state / 'history', self.vault, self.root / 'keys',
                            occupied, self.root, Path('relative')):
            with self.assertRaises(backup.BackupError, msg=str(destination)):
                backup.compact_migrate(self.cfg, destination, emit=lambda _: None)
        self.assertEqual((occupied / 'keep').read_text(), 'untouched')
        self.assertEqual(sorted(p.name for p in occupied.iterdir()), ['keep'])
        shared = self.root / 'shared'
        shared.mkdir()
        shared.chmod(0o777)
        with self.assertRaisesRegex(backup.BackupError, 'PARENT_NOT_PROTECTED'):
            backup.compact_migrate(self.cfg, shared / 'archive', emit=lambda _: None)

    def test_original_failing_its_manifest_is_not_migrated(self):
        self.legacy(1)
        history = self.root / 'backup state' / 'history'
        source = backup.LegacyHistory(self.cfg, history)
        members, _ = source.snapshot(source.revisions()[0])
        stage = self.root / 'forged'
        stage.mkdir(mode=0o700)
        for member in members:
            if member.data is None:
                (stage / member.name).mkdir(mode=0o700)
            else:
                (stage / member.name).write_bytes(
                    b'altered' if member.name.endswith('secretspec.toml') else member.data)
        subprocess.run(['tar', '-czf', str(stage / 'a.tar.gz'), '-C', str(stage), 'vault'],
                       check=True, env=dict(os.environ, COPYFILE_DISABLE='1'))
        subprocess.run(['age', '-r', self.cfg['recipient'], '-o', str(history / 'vault.tar.age'),
                        str(stage / 'a.tar.gz')], check=True)
        subprocess.run(['git', '-C', str(history), 'commit', '-qam', 'forged'], check=True)
        with self.assertRaisesRegex(backup.BackupError, 'CHECKSUM'):
            self.migrate()
        self.assertEqual(len(self.points()), 1)

    def test_verify_compares_originals_and_runs_database_checks(self):
        commits = self.legacy(3)
        self.migrate()
        work = self.root / 'private work'
        work.mkdir(mode=0o700)
        history = self.root / 'backup state' / 'history'
        report = backup.compact_verify(self.cfg, self.archive, source_repo=history,
                                       workdir=work, check_every=1, emit=lambda _: None)
        self.assertEqual((report['points'], report['database_and_audit_checks']), (3, 3))
        self.assertEqual(report['file_hashes'], report['original_file_hashes'])
        for unsafe in (self.vault, self.archive, self.root / 'keys', history):
            with self.assertRaisesRegex(backup.BackupError, 'NOT_ISOLATED'):
                backup.compact_verify(self.cfg, self.archive, source_repo=history,
                                      workdir=unsafe, emit=lambda _: None)
        self.assertEqual(list(work.iterdir()), [])
        self.legacy(1, first=3)
        # The old tip pinned at migration still verifies; a newer one is not covered.
        backup.compact_verify(self.cfg, self.archive, source_repo=history,
                              source_tip=commits[-1], emit=lambda _: None)
        with self.assertRaisesRegex(backup.BackupError, 'SOURCE_NOT_COVERED'):
            backup.compact_verify(self.cfg, self.archive, source_repo=history,
                                  emit=lambda _: None)


class CaptureTests(CompactCase):
    def test_unchanged_vault_is_not_encoded_again(self):
        cfg = self.compact_cfg()
        first = self.capture(cfg)
        with patch.object(backup, 'compact_encode', side_effect=AssertionError('re-encoded')):
            self.assertEqual(self.capture(cfg), first)
        self.assertEqual(len(self.points()), 1)
        self.mutate(1)
        self.capture(cfg)
        self.assertEqual([p.full for p in self.points()], [True, False])
        self.assert_no_plaintext()

    def test_switching_format_leaves_original_history_and_resets_freshness(self):
        old = self.legacy(1)[0]
        history = self.root / 'backup state' / 'history'
        unmigrated = backup.Backup(self.compact_cfg())
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(unmigrated.once())
        self.assertEqual(unmigrated.status['capture_error'], 'COMPACT_MIGRATION_REQUIRED')
        self.migrate()
        self.mutate(1)
        new = self.capture(self.compact_cfg())
        self.assertNotEqual(old, new)
        self.assertEqual(subprocess.check_output(
            ['git', '-C', str(history), 'rev-parse', 'HEAD']).decode().strip(), old)
        # Reverting records a fresh original snapshot rather than trusting compact status.
        self.mutate(2)
        self.capture(self.compact_cfg())
        reverted = self.capture()
        self.assertNotIn(reverted, (old, new))

    def test_interrupted_publication_recovers_without_identity(self):
        cfg = self.compact_cfg()
        self.capture(cfg)
        self.mutate(1)
        # Stop before the ref moves: the prepared index is discarded.
        with patch.object(backup.CompactArchive, 'publish', side_effect=OSError), \
                patch.object(backup.time, 'sleep'):
            self.assertFalse(backup.Backup(cfg).once())
        self.assertEqual(len(self.points()), 1)
        self.capture(cfg)
        self.mutate(2)
        # Stop after the ref moved: the prepared index is adopted.
        real = backup.CompactArchive.publish

        def publish_then_die(archive, commit, previous):
            real(archive, commit, previous)
            raise SystemExit(137)

        with patch.object(backup.CompactArchive, 'publish', publish_then_die):
            with self.assertRaises(SystemExit):
                backup.Backup(cfg).once()
        self.assertTrue((self.archive / 'writer-state.pending.json').exists())
        self.mutate(3)
        last = self.capture(cfg)
        self.assertEqual([p.full for p in self.points()], [True, False, False, False])
        self.assertEqual(self.restore(last, cfg)['extra dir/large file.bin'][1], bytes(self.blob))
        self.assertNotIn('COMPACT_FULL_CHECKPOINT', self.output.getvalue())

    def test_lost_index_appends_a_checkpoint(self):
        cfg = self.compact_cfg()
        first = self.capture(cfg)
        original = self.restore(first, cfg)
        (self.archive / 'writer-state.json').write_text('{damaged')
        self.mutate(1)
        second = self.capture(cfg)
        self.assertIn('COMPACT_FULL_CHECKPOINT', self.output.getvalue())
        self.mutate(2)
        third = self.capture(cfg)
        self.assertEqual([p.full for p in self.points()], [True, True, False])
        self.assertEqual(self.restore(first, cfg), original)
        self.assertNotEqual(self.restore(second, cfg), self.restore(third, cfg))
        backup.compact_verify(self.cfg, self.archive, emit=lambda _: None)

    def test_rolled_back_archive_is_not_extended(self):
        cfg = self.compact_cfg()
        first = self.capture(cfg)
        self.mutate(1)
        self.capture(cfg)
        self.git('update-ref', 'refs/heads/main', first)
        self.mutate(2)
        instance = backup.Backup(cfg)
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(instance.once())
        self.assertEqual(instance.status['capture_error'], 'COMPACT_ARCHIVE_DIVERGED')
        self.assertEqual([p.commit for p in self.points()], [first])

    def test_missing_repository_is_not_recreated(self):
        cfg = self.compact_cfg()
        self.capture(cfg)
        shutil.rmtree(self.archive / 'repo.git')
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(backup.Backup(cfg).once())
        self.assertFalse((self.archive / 'repo.git').exists())

    def test_index_stays_private_and_holds_no_content(self):
        self.capture(self.compact_cfg())
        index = self.archive / 'writer-state.json'
        self.assertEqual(index.stat().st_mode & 0o077, 0)
        self.assertNotIn(SECRET, index.read_bytes())
        self.assertNotIn(hashlib.sha256(SECRET).hexdigest().encode(), index.read_bytes())

    def test_memory_limit_fails_closed(self):
        instance = backup.Backup(self.compact_cfg(compact_memory_limit_bytes=1024))
        with patch.object(backup.time, 'sleep'):
            self.assertFalse(instance.once())
        self.assertEqual(instance.status['capture_error'], 'COMPACT_MEMORY_LIMIT')
        self.assertEqual(self.points(), [])

    def test_original_restore_works_before_the_archive_exists(self):
        commit = self.legacy(1)[0]
        self.assertEqual(self.restore(commit, self.compact_cfg()), self.restore(commit))

    def test_minimum_interval_groups_rapid_changes(self):
        clock = [1000.0]
        captured = []

        class Done(Exception):
            pass

        class Busy:
            def poll(self, timeout):
                clock[0] += timeout or 0
                if clock[0] > 1400:
                    raise Done
                # Rapid writes separated by enough quiet to trigger the debounce.
                return bool(timeout) and int(clock[0]) % 10 == 0

            def refresh(self):
                pass

            def close(self):
                pass

        for interval, expected in ((0, 20), (100, 4)):
            clock[0], captured[:] = 1000.0, []
            instance = backup.Backup(self.compact_cfg(min_change_interval_seconds=interval))
            with patch.object(backup, 'change_watcher', return_value=Busy()), \
                    patch.object(backup.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(instance, 'once', side_effect=lambda: captured.append(clock[0])), \
                    patch.object(instance, 'replicate'), \
                    patch.object(backup.signal, 'signal'):
                with self.assertRaises(Done):
                    backup.watch(instance)
            if interval:
                self.assertLessEqual(len(captured), expected + 1)
                self.assertTrue(all(b - a >= interval for a, b in zip(captured, captured[1:])))
            else:
                self.assertGreaterEqual(len(captured), expected)

    def test_original_mirror_cannot_be_reused(self):
        with self.assertRaisesRegex(backup.BackupError, 'REMOTE_CONFIG_MISMATCH'):
            backup.Backup(self.compact_cfg(remote='same', compact_remote='same'))


class MirrorTests(CompactCase):
    def setUp(self):
        super().setUp()
        self.remote = self.root / 'compact mirror.git'
        subprocess.run(['git', 'init', '--bare', '--initial-branch=main', str(self.remote)],
                       check=True, capture_output=True)

    def remote_head(self):
        return self.git('rev-parse', 'main', repo=self.remote).decode().strip()

    def test_backlog_is_pushed_in_bounded_groups_and_restores(self):
        self.legacy(5)
        self.migrate()
        commits = [p.commit for p in self.points()]
        cfg = self.compact_cfg(compact_remote=str(self.remote))
        instance = backup.Backup(cfg)
        instance.init_repo()
        instance.save_status(commit=commits[-1])
        # The first segment alone exceeds the budget, then small ones share a push.
        cfg['compact_push_batch_bytes'] = 100 * 1024
        instance.replicate()
        self.assertEqual(self.remote_head(), commits[0])
        self.assertEqual(instance.mirror_interval, 5)
        instance.replicate()
        self.assertEqual(self.remote_head(), commits[-1])
        self.assertEqual(instance.status['mirrored_commit'], commits[-1])
        self.assertEqual(instance.mirror_interval, 300)
        self.assertEqual(self.restore(commits[2], repo=self.remote),
                         self.restore(commits[2], archive=self.archive))

    def test_long_backlog_advances_by_commit_cap(self):
        self.legacy(5)
        self.migrate()
        commits = [p.commit for p in self.points()]
        instance = backup.Backup(self.compact_cfg(compact_remote=str(self.remote)))
        instance.init_repo()
        instance.save_status(commit=commits[-1])
        with patch.object(backup, 'COMPACT_PUSH_COMMITS', 2):
            for expected in (commits[1], commits[3], commits[4]):
                instance.replicate()
                self.assertEqual(self.remote_head(), expected)

    def test_capture_replicates_each_point(self):
        cfg = self.compact_cfg(compact_remote=str(self.remote))
        self.capture(cfg)
        self.mutate(1)
        latest = self.capture(cfg)
        self.assertEqual(self.remote_head(), latest)
        self.assertEqual(self.restore(latest, repo=self.remote), self.restore(latest, cfg))


class TamperTests(CompactCase):
    def setUp(self):
        super().setUp()
        self.commits = self.legacy(4)
        self.migrate()
        self.original = self.points()

    def rewrite(self, order, replace=None, edit=None):
        """Rebuild the compact chain from chosen segments and messages."""
        previous = None
        for number, source in enumerate(order):
            point = self.original[source]
            data = (replace or {}).get(number) or self.git(
                'cat-file', 'blob', point.commit + ':segment.age')
            blob = self.git('hash-object', '-w', '--stdin', input=data).strip()
            tree = self.git('mktree', input=b'100644 blob ' + blob + b'\tsegment.age\n').strip()
            message = ('point: %d\nbase: %s\norigin: %s\narchive: %s\n' % (
                number, 'full' if point.full else 'delta', point.origin, point.archive))
            if edit:
                message = edit(number, message)
            parent = ['-p', previous] if previous else []
            previous = self.git('commit-tree', tree.decode(), *parent, '-m', message).decode().strip()
        self.git('update-ref', 'refs/heads/main', previous)

    def rejected(self, revision=None):
        destination = self.root / 'must not appear'
        with self.assertRaises(backup.BackupError) as caught:
            backup.restore_revision(self.cfg, revision or self.commits[-1], destination,
                                    archive=self.archive)
        self.assertFalse(destination.exists())
        with self.assertRaises(backup.BackupError):
            backup.compact_verify(self.cfg, self.archive, emit=lambda _: None)
        self.assertEqual(list(self.root.glob('.restore-*')), [])
        return str(caught.exception)

    def segment(self, number):
        return self.git('cat-file', 'blob', self.original[number].commit + ':segment.age')

    def test_unmodified_rewrite_is_accepted(self):
        self.rewrite([0, 1, 2, 3])
        self.assertTrue(self.restore(self.commits[-1], archive=self.archive))

    def test_flipped_ciphertext(self):
        data = bytearray(self.segment(2))
        data[-5] ^= 1
        self.rewrite([0, 1, 2, 3], replace={2: bytes(data)})
        self.rejected()

    def test_truncated_ciphertext(self):
        self.rewrite([0, 1, 2, 3], replace={3: self.segment(3)[:-40]})
        self.rejected()

    def test_missing_segment(self):
        self.rewrite([0, 2, 3])
        self.assertEqual(self.rejected(), 'COMPACT_CHAIN_INVALID')

    def test_missing_first_segment(self):
        self.rewrite([1, 2, 3])
        self.rejected()

    def test_reordered_segments(self):
        self.rewrite([0, 2, 1, 3])
        self.assertEqual(self.rejected(), 'COMPACT_CHAIN_INVALID')

    def test_repeated_segment(self):
        self.rewrite([0, 1, 1, 2, 3])
        self.rejected()

    def test_relabelled_origin(self):
        def edit(number, message):
            return message.replace(self.commits[2], 'f' * 40)

        self.rewrite([0, 1, 2, 3], edit=edit)
        self.assertEqual(self.rejected(), 'COMPACT_CHAIN_INVALID')

    def test_reencrypted_substitute_breaks_the_parent_chain(self):
        # Anyone holding the public recipient can encrypt; the chain still binds order.
        plain = subprocess.run(['age', '-d', '-i', str(self.key)], input=self.segment(1),
                               check=True, capture_output=True).stdout
        forged = subprocess.run(['age', '-r', self.cfg['recipient']], input=plain,
                                check=True, capture_output=True).stdout
        self.rewrite([0, 1, 2, 3], replace={1: forged})
        self.assertEqual(self.rejected(), 'COMPACT_CHAIN_INVALID')

    def test_deleted_object(self):
        blob = self.git('rev-parse', self.original[2].commit + ':segment.age').decode().strip()
        repo = self.archive / 'repo.git'
        for pack in (repo / 'objects' / 'pack').glob('*.pack'):
            moved = self.root / pack.name
            pack.rename(moved)
            for index in pack.parent.glob(pack.stem + '.*'):
                index.unlink()
            subprocess.run(['git', '--git-dir', str(repo), 'unpack-objects', '-q'],
                           input=moved.read_bytes(), check=True)
            moved.unlink()
        (repo / 'objects' / blob[:2] / blob[2:]).unlink()
        self.rejected()

    def test_pinned_tip_ignores_a_later_ref_rewrite(self):
        trusted = self.original[-1].commit
        expected = self.restore(self.commits[1], archive=self.archive)
        self.rewrite([0, 2])
        self.assertEqual(self.restore(self.commits[1], archive=self.archive, tip=trusted), expected)

    def test_refuses_existing_destination_and_archive(self):
        for destination in (self.vault, self.archive, self.archive / 'inside', self.root):
            with self.assertRaises(backup.BackupError):
                backup.restore_revision(self.cfg, self.commits[0], destination,
                                        archive=self.archive)

    def test_unprotected_parent_receives_no_plaintext(self):
        shared = self.root / 'shared'
        shared.mkdir()
        shared.chmod(0o777)
        with patch.object(backup.CompactReplay, 'write_image',
                          side_effect=AssertionError('plaintext written')):
            with self.assertRaisesRegex(backup.BackupError, 'PARENT_NOT_PROTECTED'):
                backup.restore_revision(self.cfg, self.commits[0], shared / 'out',
                                        archive=self.archive)

    def test_unknown_revision(self):
        with self.assertRaisesRegex(backup.BackupError, 'REVISION_NOT_FOUND'):
            backup.restore_revision(self.cfg, 'a' * 40, self.root / 'out', archive=self.archive)


class SegmentTests(unittest.TestCase):
    """Format bounds which need no age executable."""
    def test_names_cannot_escape(self):
        for name in ('vault/../x', '/etc/x', 'other', 'vault/a//b', 'vault/./a', 'vault/missing/a'):
            with self.assertRaises(backup.BackupError, msg=name):
                backup.check_member_name(name, {'vault'})

    def decode(self, data):
        reader = backup.SegmentReader(io.BytesIO(data), 1024)
        result = bytearray()
        for block in iter(lambda: reader.read(7), b''):
            result += block
        reader.finish()
        return bytes(result)

    def test_decoder_bounds_and_trailing_data(self):
        compressed = backup.lzma.compress(bytes(64))
        self.assertEqual(self.decode(compressed), bytes(64))
        for data in (compressed + b'x', compressed[:-3], b'not xz', b''):
            with self.assertRaisesRegex(backup.BackupError, 'SEGMENT_INVALID'):
                self.decode(data)
        with patch.object(backup, 'decoded_bound', lambda limit: 63):
            with self.assertRaisesRegex(backup.BackupError, 'SEGMENT_INVALID'):
                self.decode(compressed)
        with patch.object(backup, 'COMPACT_DECODER_MEMORY', 1024):
            with self.assertRaisesRegex(backup.BackupError, 'SEGMENT_INVALID'):
                self.decode(compressed)

    def test_page_index_finds_exact_changes(self):
        old = bytearray(os.urandom(3 * backup.COMPACT_BLOCK + 100))
        digests, changed = backup.page_digests(old, b'k' * 32)
        self.assertEqual(len(changed), 3 * 64 + 1)
        new = bytearray(old)
        new[backup.COMPACT_BLOCK + 5000] ^= 1
        new.extend(b'tail')
        previous = (len(old), None, digests)
        for old_data in (None, old):
            after, changed = backup.page_digests(new, b'k' * 32, previous, old_data)
            self.assertEqual(changed, [backup.COMPACT_BLOCK + 4096, 3 * backup.COMPACT_BLOCK])
            self.assertEqual(after, backup.page_digests(new, b'k' * 32)[0])


class CommandLineTests(CompactCase):
    def test_migrate_list_verify_and_restore(self):
        commits = self.legacy(2)
        config = self.root / 'config file.json'
        config.write_text(json.dumps(self.cfg))

        def cli(*args):
            result = subprocess.run(
                [sys.executable, '-I', str(Path(backup.__file__)), '--config', str(config),
                 *map(str, args)], capture_output=True, timeout=60)
            self.assertNotIn(SECRET, result.stdout + result.stderr)
            return result

        self.assertEqual(cli('compact-migrate', self.archive).returncode, 0)
        listing = cli('compact-list', '--archive', self.archive)
        self.assertEqual([json.loads(line)['origin'] for line in listing.stdout.splitlines()], commits)
        self.assertEqual(cli('compact-verify', '--archive', self.archive, '--source-repo',
                             self.root / 'backup state' / 'history').returncode, 0)
        out = self.root / 'cli restore'
        result = cli('restore', commits[0], out, '--archive', self.archive)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((out / 'secrets.db').exists())
        self.assertEqual(cli('restore', commits[0], out, '--archive', self.archive).returncode, 1)
        wrong = self.root / 'keys' / 'wrong'
        subprocess.run(['age-keygen', '-o', str(wrong)], check=True, capture_output=True)
        config.write_text(json.dumps(dict(self.cfg, identity=str(wrong))))
        failed = cli('restore', commits[0], self.root / 'no', '--archive', self.archive)
        self.assertEqual(failed.returncode, 1)
        self.assertNotIn(b'Traceback', failed.stderr)


class VerificationReuseTests(CompactCase):
    """Reusing an earlier verification must never accept what a full one refuses."""

    def setUp(self):
        super().setUp()
        for _ in range(5):
            self.event()
        self.ledger = self.vault / 'broker-audit.sqlite3'
        self.cache = self.root / 'backup state' / 'audit-verified.json'

    def sql(self, *statements):
        with contextlib.closing(sqlite3.connect(self.ledger)) as db, db:
            for statement in statements:
                db.execute(statement)

    def total(self):
        with contextlib.closing(sqlite3.connect(self.ledger)) as db:
            return db.execute('SELECT count(*) FROM events').fetchone()[0]

    def once(self, cfg=None):
        """One capture; returns success, error and the audit rows re-derived."""
        real, derived = uuid.UUID, []

        def count(*args, **kwargs):
            derived.append(1)
            return real(*args, **kwargs)

        instance = backup.Backup(cfg or self.cfg)
        with patch.object(backup.uuid, 'UUID', count), patch.object(backup.time, 'sleep'):
            success = instance.once()
        return success, instance.status.get('capture_error'), len(derived)

    def staged_states(self):
        real, seen = backup.audit_state, []

        def spy(path, credentials=None):
            if '.capture-' in str(path):
                seen.append(path)
            return real(path, credentials)

        return patch.object(backup, 'audit_state', spy), seen

    def test_cold_start_then_only_new_rows_are_derived(self):
        self.assertEqual(self.once(), (True, None, self.total()))
        self.assertEqual(self.cache.stat().st_mode & 0o777, 0o600)
        remembered = self.cache.read_bytes()
        spy, staged = self.staged_states()
        with spy:
            self.assertEqual(self.once(), (True, None, 0))  # unchanged
            (self.vault / 'extra dir' / 'empty').write_bytes(b'unrelated')
            self.assertEqual(self.once(), (True, None, 0))
        self.assertEqual(staged, [])
        self.assertEqual(self.cache.read_bytes(), remembered)
        self.event()
        spy, staged = self.staged_states()
        with spy:
            self.assertEqual(self.once(), (True, None, 2))
        self.assertEqual(len(staged), 1)
        self.assertEqual(json.loads(self.cache.read_text())['rows'], self.total())
        self.assertEqual(self.once(), (True, None, 0))

    def test_every_remembered_prefix_extends_like_a_full_verification(self):
        with patch.object(backup, 'AUDIT_BLOCK_ROWS', 4):
            records = [backup.verify_audit(self.ledger)]
            for _ in range(5):
                self.event()
                records.append(backup.verify_audit(self.ledger))
            full = records[-1]
            self.assertEqual(full['rows'], self.total())
            for record in records:
                with patch.object(backup.uuid, 'UUID', wraps=uuid.UUID) as derived:
                    self.assertEqual(backup.walk_audit(self.ledger, record), full)
                self.assertEqual(derived.call_count, full['rows'] - record['rows'])

    def test_old_row_changes_are_refused_despite_a_matching_head(self):
        self.assertTrue(self.once()[0])
        original, remembered = self.ledger.read_bytes(), self.cache.read_bytes()
        changes = {
            'text': ["UPDATE events SET operation='get' WHERE sequence=1"],
            'text after a NUL': ["UPDATE events SET client=client||char(0)||'x' WHERE sequence=1"],
            'value type': ['UPDATE events SET reason_sha256=CAST(reason_sha256 AS BLOB) WHERE sequence=2'],
            'null': ["UPDATE events SET command_basename='' WHERE sequence=2"],
            'number': ['UPDATE events SET timestamp_ns=timestamp_ns+1 WHERE sequence=3'],
            'stored hash': ["UPDATE events SET event_hash=replace(hex(zeroblob(32)),'0','a') WHERE sequence=3"],
            'removed row': ['DELETE FROM events WHERE sequence=3'],
            'duplicate row': ['CREATE TABLE copy AS SELECT * FROM events WHERE sequence=2',
                              'UPDATE copy SET sequence=0', 'INSERT INTO events SELECT * FROM copy'],
            'reordered rows': ['UPDATE events SET sequence=-1 WHERE sequence=3',
                               'UPDATE events SET sequence=3 WHERE sequence=4',
                               'UPDATE events SET sequence=4 WHERE sequence=-1'],
            'truncated, head kept': ['DELETE FROM events WHERE sequence > '
                                     '(SELECT max(sequence) FROM events) - 2'],
            'head only': ['UPDATE head SET sequence=sequence+1'],
            'second head': ['INSERT INTO head SELECT * FROM head'],
        }
        for appended in (False, True):
            for name, statements in changes.items():
                with self.subTest(name, appended=appended):
                    self.ledger.write_bytes(original)
                    self.cache.write_bytes(remembered)
                    if appended:
                        self.event()
                    self.sql(*statements)
                    success, error, _ = self.once()
                    self.assertFalse(success)
                    self.assertIn(error, ('AUDIT_CHAIN_INVALID', 'AUDIT_HEAD_INVALID', 'ValueError',
                                          'TypeError'))
                    self.assertEqual(self.cache.read_bytes(), remembered)
                    # The same answer as with nothing remembered.
                    self.cache.unlink()
                    self.assertEqual(self.once()[:2], (False, error))
                    self.assertFalse(self.cache.exists())
        self.ledger.write_bytes(original)
        self.assertEqual(self.once()[:2], (True, None))

    def test_changed_rows_or_columns_which_stay_valid_are_verified_in_full(self):
        self.assertTrue(self.once()[0])
        for name, statement in (
                ('equivalent bytes', 'UPDATE events SET names_json=\'[ "SYNTHETIC" ]\' WHERE sequence=1'),
                ('added column', "ALTER TABLE events ADD COLUMN extra TEXT DEFAULT 'x'"),
                ('renamed column', 'ALTER TABLE events RENAME COLUMN extra TO other')):
            with self.subTest(name):
                self.sql(statement)
                self.assertEqual(self.once(), (True, None, self.total()))
        # A rewound but consistent chain is internally valid, as before.
        self.sql('DELETE FROM events WHERE sequence > (SELECT max(sequence) FROM events) - 2',
                 'UPDATE head SET (sequence, event_hash) = (SELECT sequence, event_hash FROM events '
                 'ORDER BY sequence DESC LIMIT 1)')
        self.assertEqual(self.once(), (True, None, self.total()))

    def test_unusable_memory_means_full_verification(self):
        self.assertTrue(self.once()[0])
        good = self.cache.read_bytes()
        edited = json.loads(good)
        edited['rows'] -= 1
        elsewhere = self.root / 'planted'
        elsewhere.write_bytes(good)
        elsewhere.chmod(0o600)

        def symlink():
            self.cache.unlink()
            self.cache.symlink_to(elsewhere)

        spoilers = {
            'missing': self.cache.unlink,
            'not json': lambda: self.cache.write_bytes(b'\xff garbage'),
            'cut short': lambda: self.cache.write_bytes(good[:-40]),
            'wrong shape': lambda: self.cache.write_bytes(b'[1]'),
            'nested': lambda: self.cache.write_bytes(b'[' * 100000),
            'edited': lambda: self.cache.write_text(json.dumps(edited)),
            'readable by others': lambda: self.cache.chmod(0o644),
            'symlink': symlink,
            'fifo': lambda: (self.cache.unlink(), os.mkfifo(self.cache, 0o600)),
            'directory': lambda: (self.cache.unlink(), self.cache.mkdir()),
        }
        for name, spoil in spoilers.items():
            with self.subTest(name):
                spoil()
                self.assertEqual(self.once(), (True, None, self.total()))
                if name != 'directory':  # which also cannot be replaced
                    self.assertEqual(self.cache.read_bytes(), good)
        self.assertEqual(elsewhere.read_bytes(), good)
        self.cache.rmdir()
        self.assertTrue(self.once()[0])
        with patch.object(backup, 'SOURCE_DIGEST', 'another release'):
            self.assertEqual(self.once(), (True, None, self.total()))
        self.assertEqual(self.once(), (True, None, self.total()))

    def test_retry_after_publication_failure_reuses_the_verification(self):
        with patch.object(backup.Backup, 'append_snapshot', side_effect=OSError('synthetic')):
            success, error, derived = self.once()
        self.assertEqual((success, error), (False, 'OSError'))
        self.assertEqual(derived, self.total())  # three attempts, one verification
        self.assertEqual(self.once(), (True, None, 0))

    def test_unfinished_operations_are_checked_when_rows_are_reused(self):
        append_event(self.ledger, 'attempt', str(uuid.uuid4()))
        anchor = backup.build_offline_anchor(self.vault)
        for number in range(2):
            image = self.root / ('image %d' % number)
            image.mkdir(mode=0o700)
            result = backup.capture(self.vault, image, historical_anchor=anchor,
                                    verification=self.root / 'remembered')
            self.assertEqual(result['audit']['pending'], 1)
        image = self.root / 'unanchored image'
        image.mkdir(mode=0o700)
        with self.assertRaisesRegex(backup.BackupError, 'AUDIT_UNFINISHED_OPERATION'):
            backup.capture(self.vault, image, verification=self.root / 'remembered')

    def test_restore_migration_and_verification_never_read_it(self):
        commit = self.capture()
        forbidden = patch.object(backup, 'load_verification', side_effect=AssertionError('read'))
        with forbidden:
            with patch.object(backup.uuid, 'UUID', wraps=uuid.UUID) as derived:
                self.restore(commit)
            # Positional calls come from the verifier; uuid4 passes keywords.
            self.assertEqual(len([c for c in derived.call_args_list if c[0]]), self.total())
            self.migrate()
            work = self.root / 'verification work'
            work.mkdir(mode=0o700)
            backup.compact_verify(self.cfg, self.archive, workdir=work, emit=lambda _: None)
            self.restore(commit, archive=self.archive)


class MigrationResumeTests(CompactCase):
    def metadata(self):
        return ((self.archive / 'migration.json').read_bytes(),
                self.git('rev-parse', 'HEAD'))

    def refused(self, **options):
        before = self.metadata()
        with self.assertRaisesRegex(backup.BackupError, 'MIGRATION_SOURCE_OLDER'):
            self.migrate(**options)
        self.assertEqual(self.metadata(), before)

    def test_older_tip_leaves_a_completed_migration_intact(self):
        commits = self.legacy(4)
        self.migrate()
        self.refused(tip=commits[1])
        self.capture(self.compact_cfg())  # unchanged vault, no new point
        self.mutate(4)
        native = self.capture(self.compact_cfg())
        before = self.metadata()[0]
        self.assertEqual(self.migrate()['added'], 0)
        self.assertEqual(self.metadata(), (before, native.encode() + b'\n'))
        self.refused(tip=commits[2])

    def test_older_tip_cannot_complete_an_unfinished_migration(self):
        commits = self.legacy(4)
        real = backup.LegacyHistory.snapshot

        def interrupted(source, revision):
            if revision == commits[2]:
                raise SystemExit(143)
            return real(source, revision)

        with patch.object(backup.LegacyHistory, 'snapshot', interrupted):
            with self.assertRaises(SystemExit):
                self.migrate()
        self.refused(tip=commits[1])
        self.refused(tip=commits[2])
        self.assertEqual(self.migrate()['added'], 2)

    def test_one_point_of_originals_is_held_at_a_time(self):
        self.legacy(4)
        real = backup.LegacyHistory.snapshot

        class Members(list):
            pass

        earlier = []

        def watched(source, revision, keep=True):
            self.assertEqual([r for r in earlier if r() is not None], [])
            members, digests = real(source, revision, keep=keep)
            self.assertEqual(bool(members), keep)  # verification keeps no contents
            members = Members(members)
            earlier.append(weakref.ref(members))
            return members, digests

        with patch.object(backup.LegacyHistory, 'snapshot', watched):
            self.migrate()
            source = self.root / 'backup state' / 'history'
            backup.compact_verify(self.cfg, self.archive, source_repo=source, emit=lambda _: None)
        self.assertEqual(len(earlier), 8)



class BoundedMemoryTests(CompactCase):
    SIZE = 16 * 1024 * 1024
    ALLOWANCE = 10 * 1024 * 1024

    def peak(self, action):
        tracemalloc.start()
        try:
            action()
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_verify_and_restore_hold_one_copy_of_a_point(self):
        # tracemalloc cannot see mappings, so keep every buffer on the heap here.
        heap = patch.object(backup, 'COMPACT_MAPPED', 1 << 62)
        heap.start()
        self.addCleanup(heap.stop)
        (self.vault / 'large.bin').write_bytes(os.urandom(self.SIZE))
        commits = self.legacy(2)
        self.migrate()
        history = self.root / 'backup state' / 'history'
        verify = self.peak(lambda: backup.compact_verify(
            self.cfg, self.archive, source_repo=history, emit=lambda _: None))
        # One point's files, plus the compressed copy of a full segment.
        self.assertLess(verify, 2 * self.SIZE + self.ALLOWANCE)
        source = backup.LegacyHistory(self.cfg, history)
        hashed = self.peak(lambda: source.snapshot(commits[-1], keep=False))
        self.assertLess(hashed, self.ALLOWANCE)
        restored = self.peak(lambda: self.restore(commits[-1], archive=self.archive))
        self.assertLess(restored, 2 * self.SIZE + self.ALLOWANCE)


class MappedBufferTests(CompactCase):
    """Large file contents live in mappings, which a long process gives back."""
    def setUp(self):
        super().setUp()
        mapped = patch.object(backup, 'COMPACT_MAPPED', 8192)
        mapped.start()
        self.addCleanup(mapped.stop)

    def test_only_large_buffers_are_mapped(self):
        self.assertIsInstance(backup.file_buffer(8192), mmap.mmap)
        self.assertIsInstance(backup.file_buffer(8191), bytearray)
        self.assertIsInstance(backup.file_buffer(0), bytearray)
        with patch.object(backup.mmap, 'mmap', side_effect=OSError(12, 'no memory')):
            with self.assertRaises(MemoryError):
                backup.file_buffer(8192)

    def test_staged_file_of_another_size_is_refused(self):
        staged = self.root / 'staged'
        for size in (100, 20000):
            staged.write_bytes(b'x' * size)
            self.assertEqual(bytes(backup.file_contents(staged, size)), b'x' * size)
            for wrong in (size - 1, size + 1):
                with self.assertRaisesRegex(backup.BackupError, 'CAPTURE_IMAGE_CHANGED'):
                    backup.file_contents(staged, wrong)

    def test_a_checkpoint_reuses_the_replay_buffers_from_zeros(self):
        cfg = self.compact_cfg()
        first = self.capture(cfg)
        self.mutate(1)
        self.capture(dict(cfg, compact_checkpoint_points=1))
        points = backup.CompactArchive(cfg, self.archive).points()
        self.assertEqual([p.full for p in points], [True, True])
        replay = backup.CompactReplay(cfg)
        archive = backup.CompactArchive(cfg, self.archive)
        replay.apply(archive.blob(first), points[0])
        name = 'vault/extra dir/large file.bin'
        held = replay.files[name]
        held[:5] = b'stale'
        replay.apply(archive.blob(points[1].commit), points[1], 'all')
        self.assertIs(replay.files[name], held)
        self.assertEqual(bytes(held), bytes(self.blob))

    def test_points_of_changing_size_round_trip(self):
        commits = self.legacy(5)  # the large file shrinks, then grows
        self.migrate()
        work = self.root / 'work'
        work.mkdir(mode=0o700)
        backup.compact_verify(
            self.cfg, self.archive, source_repo=self.root / 'backup state' / 'history',
            workdir=work, check_every=1, emit=lambda _: None)
        for commit in commits:
            self.assertEqual(self.restore(commit, archive=self.archive), self.restore(commit))
        cfg = self.compact_cfg()
        large = self.vault / 'extra dir' / 'large file.bin'
        for step, size in enumerate((len(self.blob), len(self.blob) + 70000, 20000, 90000), 5):
            self.mutate(step)
            del self.blob[size:]
            self.blob.extend(os.urandom(size - len(self.blob)))
            large.write_bytes(self.blob)
            restored = self.restore(self.capture(cfg), cfg)
            self.assertEqual(restored['extra dir/large file.bin'][1], bytes(self.blob))
        backup.compact_verify(cfg, self.archive, emit=lambda _: None)


class StreamedCommandTests(unittest.TestCase):
    """No age executable needed."""
    def consume(self, argv, read=True, timeout=30):
        result = bytearray()
        with open(__file__, 'rb') as source:
            with backup.streamed(argv, source, timeout=timeout) as output:
                if read:
                    for block in iter(lambda: output.read(4096), b''):
                        result += block
        return bytes(result)

    def test_output_arrives_whole(self):
        self.assertEqual(self.consume(['/bin/cat']), Path(__file__).read_bytes())

    def test_failure_and_unread_output_are_errors(self):
        with self.assertRaisesRegex(backup.BackupError, r'command failed: sh \(exit 7\)'):
            self.consume(['/bin/sh', '-c', 'echo partial; exit 7'])
        with self.assertRaisesRegex(backup.BackupError, 'not consumed'):
            self.consume(['/bin/cat'], read=False)

    def test_failed_command_explains_the_readers_error(self):
        with open(__file__, 'rb') as source:
            with self.assertRaisesRegex(backup.BackupError, r'command failed: sh \(exit 3\)'):
                with backup.streamed(['/bin/sh', '-c', 'exit 3'], source) as output:
                    output.read(1)
                    raise backup.BackupError('COMPACT_SEGMENT_INVALID')

    def test_readers_error_survives_a_healthy_command(self):
        with open(os.devnull, 'rb') as source:
            with self.assertRaisesRegex(backup.BackupError, 'COMPACT_MEMORY_LIMIT'):
                with backup.streamed(['/bin/sh', '-c', 'exec cat /dev/zero'], source) as output:
                    output.read(1)
                    raise backup.BackupError('COMPACT_MEMORY_LIMIT')
        self.assertIsNone(backup._active_group)

    def test_silent_command_times_out(self):
        started = time.monotonic()
        with self.assertRaisesRegex(backup.BackupError, 'command timed out: sh'):
            self.consume(['/bin/sh', '-c', 'exec sleep 30'], timeout=0.3)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIsNone(backup._active_group)


class ReviewRegressionTests(CompactCase):
    """Points stay restorable, damage is reported and plaintext does not linger."""
    def native(self, cfg=None, change=True):
        if change:
            self.event()
        instance = backup.Backup(cfg or self.compact_cfg())
        self.assertTrue(instance.once(), instance.status)
        return instance

    def failed(self, cfg=None):
        instance = backup.Backup(cfg or self.compact_cfg())
        self.assertFalse(instance.once())
        return instance.status['capture_error']

    def codes(self):
        path = self.root / 'backup state' / 'incidents.jsonl'
        return [json.loads(line)['code'] for line in path.read_text().splitlines()]

    def full(self):
        return [point.full for point in self.points()]

    def damage(self, commit):
        blob = self.git('rev-parse', commit + ':segment.age').decode().strip()
        path = self.archive / 'repo.git' / 'objects' / blob[:2] / blob[2:]
        path.chmod(0o600)
        path.write_bytes(b'damaged')

    def test_writer_refuses_what_restore_would_refuse(self):
        head = self.native().status['commit']
        for name, value in (('COMPACT_MAX_ENTRIES', 3), ('decoded_bound', lambda limit: 64)):
            with self.subTest(name), patch.object(backup, name, value):
                self.event()
                self.assertRegex(self.failed(), 'COMPACT_(SEGMENT_INVALID|MEMORY_LIMIT)')
        (self.vault / 'secretspec.toml').chmod(0o4600)
        self.assertEqual(self.failed(), 'VAULT_METADATA_INVALID')
        self.assertEqual([p.commit for p in self.points()], [head])

    def test_damaged_head_gets_a_standalone_checkpoint(self):
        self.native()
        head = self.native().status['commit']
        self.damage(head)
        latest = self.native(change=False).status['commit']  # the vault did not change
        self.assertNotEqual(latest, head)
        self.assertEqual(self.full(), [True, False, True])
        self.assertIn('COMPACT_HEAD_DAMAGED', self.codes())
        self.assertIn('COMPACT_FULL_CHECKPOINT', self.codes())
        destination = self.root / 'after damage'
        result = backup.restore_revision(self.compact_cfg(), latest, destination)
        self.assertEqual(result['damaged_before_point'], 2)
        self.assertEqual((destination / 'extra dir' / 'large file.bin').read_bytes(), bytes(self.blob))

    def test_checkpoints_follow_the_point_and_byte_cadence(self):
        for _ in range(5):
            self.native(self.compact_cfg(compact_checkpoint_points=2))
        self.assertEqual(self.full(), [True, False, True, False, True])
        for _ in range(3):
            self.native(self.compact_cfg(compact_checkpoint_bytes=1))
        self.assertEqual(self.full()[5:], [False, True, False])

    def test_scrub_finds_old_damage_and_asks_for_a_checkpoint(self):
        cfg = self.compact_cfg(compact_scrub_interval_seconds=0.001)
        first = self.native(cfg).status['commit']
        self.native(cfg)
        self.damage(first)
        self.assertEqual(self.native(cfg).status['scrub_error'], 'COMPACT_SCRUB_FAILED')
        self.native(cfg, change=False)
        self.assertTrue(self.points()[-1].full)

    def test_sizes_are_recorded_for_each_point(self):
        self.native()
        self.assertGreater(self.points()[0].bytes, len(self.blob))

    def test_capture_refuses_unmigrated_and_newer_full_history(self):
        self.legacy(2)
        self.assertEqual(self.failed(), 'COMPACT_MIGRATION_REQUIRED')
        self.migrate()
        self.legacy(1, first=2)
        self.assertEqual(self.failed(), 'COMPACT_MIGRATION_STALE')
        self.assertEqual(len(self.points()), 2)
        self.migrate()
        self.native()
        self.assertEqual(len(self.points()), 4)

    def test_mirror_receives_only_what_the_writer_published(self):
        remote = self.root / 'review mirror.git'
        subprocess.run(['git', 'init', '--bare', '--initial-branch=main', str(remote)],
                       check=True, capture_output=True)
        cfg = self.compact_cfg(compact_remote=str(remote))
        instance = self.native(cfg)
        published = instance.status['commit']
        tree = self.git('rev-parse', published + '^{tree}').decode().strip()
        foreign = self.git('commit-tree', tree, '-p', published, '-m', 'foreign').decode().strip()
        self.git('update-ref', 'refs/heads/main', foreign)
        instance.replicate()
        self.assertEqual(instance.status['mirror_error'], 'COMPACT_ARCHIVE_DIVERGED')
        self.assertEqual(self.git('rev-parse', 'main', repo=remote).decode().strip(), published)
        self.assertEqual(instance.status['commit'], published)

    def test_default_restore_falls_back_to_the_original_history(self):
        commits = self.legacy(2)
        self.migrate()
        expected = self.restore(commits[-1])
        shutil.rmtree(self.archive / 'repo.git' / 'objects' / 'pack')  # migrated points are packed
        destination = self.root / 'fallback'
        result = backup.restore_revision(self.compact_cfg(), commits[-1], destination)
        self.assertEqual(result['source'], 'original_history')
        self.assertIn('compact_error', result)
        self.assertEqual(self.tree(destination), expected)

    def test_missing_backlog_segment_is_named(self):
        remote = self.root / 'review mirror.git'
        subprocess.run(['git', 'init', '--bare', '--initial-branch=main', str(remote)],
                       check=True, capture_output=True)
        first = self.native().status['commit']
        self.native()
        self.native()
        self.damage(first)
        blob = self.git('rev-parse', first + ':segment.age').decode().strip()
        (self.archive / 'repo.git' / 'objects' / blob[:2] / blob[2:]).unlink()
        instance = backup.Backup(self.compact_cfg(compact_remote=str(remote)))
        instance.init_repo()
        instance.replicate()
        self.assertEqual(instance.status['mirror_error'], 'COMPACT_SEGMENT_MISSING')

    def test_failed_publication_is_not_retried_and_leaves_nothing(self):
        head = self.native().status['commit']
        before = sorted((self.archive / 'repo.git' / 'objects').rglob('*'))
        self.event()
        with patch.object(backup.CompactArchive, 'publish',
                          side_effect=backup.BackupError('command failed: git (exit 128)')) as publish:
            self.assertEqual(self.failed(), 'COMPACT_PUBLISH_FAILED')
        self.assertEqual(publish.call_count, 1)
        after = sorted((self.archive / 'repo.git' / 'objects').rglob('*'))
        self.assertEqual([p for p in after if p.is_file()], [p for p in before if p.is_file()])
        self.assertEqual(self.points()[-1].commit, head)
        self.native()

    def test_running_out_of_memory_is_recorded(self):
        with patch.object(backup, 'image_members', side_effect=MemoryError):
            self.assertEqual(self.failed(), 'OUT_OF_MEMORY')
        self.assertIn('OUT_OF_MEMORY', self.codes())

    def test_staging_of_killed_runs_is_removed_and_live_staging_kept(self):
        parent = self.root / 'restore parent'
        parent.mkdir(mode=0o700)
        cfg = self.compact_cfg()
        self.native(cfg)
        state = self.root / 'backup state'
        abandoned = parent / '.restore-abandoned'
        abandoned.mkdir(mode=0o700)
        (abandoned / 'plaintext').write_bytes(SECRET)
        (state / 'staging').mkdir(mode=0o700, exist_ok=True)
        (state / 'staging' / abandoned.name).write_text(str(abandoned))
        (state / '.capture-abandoned').mkdir(mode=0o700)
        with backup.private_staging(cfg, parent, '.verify-') as live:
            self.native(cfg)
            self.assertTrue(live.is_dir())
        self.assertFalse(abandoned.exists())
        self.assertFalse((state / '.capture-abandoned').exists())
        self.assertIn('STAGING_REMOVED', self.codes())
        self.assertEqual(list((state / 'staging').iterdir()), [])

    def test_replaceable_ancestor_receives_no_plaintext(self):
        commit = self.native().status['commit']
        open_directory = self.root / 'open'
        (open_directory / 'inner').mkdir(parents=True, mode=0o700)
        open_directory.chmod(0o777)
        with self.assertRaisesRegex(backup.BackupError, 'PARENT_NOT_PROTECTED'):
            backup.restore_revision(self.compact_cfg(), commit, open_directory / 'inner' / 'out')
        self.assertEqual(list((open_directory / 'inner').iterdir()), [])

if __name__ == '__main__':
    unittest.main()
