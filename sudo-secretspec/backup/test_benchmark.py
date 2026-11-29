"""The attribution proof, with real short-lived processes but no kernel tracer."""
import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('benchmark', Path(__file__).with_name('benchmark.py'))
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


class ProofTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        actors = {name: shutil.which(name) for name in benchmark.ACTORS}
        self.fixture = benchmark.Fixture(Path(os.path.realpath(temporary.name)), actors, actor_id=None)
        self.fixture.prepare()
        self.fixture.round('start', burst=3)
        self.records = [{key: item[key] for key in ('event', 'pid', 'uid', 'executable', 'paths')}
                        for item in self.fixture.expected]

    def test_round_covers_relative_cross_boundary_directory_and_burst(self):
        labels = {item['label'].split(':')[1] for item in self.fixture.expected}
        self.assertEqual(labels, {'relative-rename', 'relative-unlink', 'rename-out', 'rename-in',
                                  'absolute-unlink', 'rmdir', 'burst-0', 'burst-1', 'burst-2'})
        for item in self.fixture.expected:
            for path in item['paths']:
                self.assertTrue(os.path.isabs(path) and os.path.normpath(path) == path, path)
        self.assertEqual(len({item['pid'] for item in self.fixture.expected}), 9)
        # The fixture's operations really happened.
        self.assertEqual([p.name for p in self.fixture.work.iterdir()], [])
        self.assertEqual([p.name for p in self.fixture.outside.iterdir()], ['start-left'])

    def test_complete_attribution_passes(self):
        unrelated = dict(self.records[0], paths=['/elsewhere/a', '/elsewhere/b'])
        self.assertTrue(benchmark.attribution(self.fixture, self.records + [unrelated])['passed'])

    def test_each_wrong_or_missing_attribute_fails(self):
        for change in ({'pid': 1}, {'uid': 12345}, {'executable': '/usr/bin/python3'},
                       {'event': 'unlink'}, {'paths': [str(self.fixture.work / 'other')]}):
            with self.subTest(change=change):
                records = [dict(self.records[0], **change)] + self.records[1:]
                proof = benchmark.attribution(self.fixture, records)
                self.assertFalse(proof['passed'])
                self.assertEqual(proof['missing'], ['start:relative-rename'])

    def test_duplicates_and_recorded_refusals_fail(self):
        proof = benchmark.attribution(self.fixture, self.records + self.records[:1])
        self.assertEqual((proof['passed'], proof['duplicated_count']), (False, 1))
        self.fixture.forbidden.append(999999999)
        refused = dict(self.records[1], pid=999999999, paths=[str(self.fixture.protected)])
        proof = benchmark.attribution(self.fixture, self.records + [refused])
        self.assertEqual((proof['passed'], proof['refused_operations_recorded']), (False, 1))

    def test_no_operations_is_not_proof(self):
        self.fixture.expected.clear()
        self.assertFalse(benchmark.attribution(self.fixture, [])['passed'])


if __name__ == '__main__':
    unittest.main()
