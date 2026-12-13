"""Exercise the retained snapshot clone against actual borrowed Git objects."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from agent_tools.tests import red_gate


FIXTURES = Path(__file__).with_name('fixtures') / 'recovered_snapshot_object_custody'
PROVENANCE_SHA256 = 'bff64b4b0aa3bf46617b5616f79dc5a7425e1f8d8638360b0c6eede36fa17763'
BEFORE = 'VPN_CONTROL_SNAPSHOT_OBJECTS_BEFORE'


def clone(source, destination, arm):
    raw = (FIXTURES / 'provenance.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROVENANCE_SHA256:
        raise ValueError('snapshot_object_provenance_changed')
    name = 'clone.' + arm + '.source'
    pin = json.loads(raw)['files'][name]
    code = (FIXTURES / name).read_bytes()
    if len(code) != pin['bytes'] or hashlib.sha256(code).hexdigest() != pin['sha256']:
        raise ValueError('snapshot_object_fixture_changed')
    namespace = {'subprocess': subprocess}
    exec(compile(code, '<retained-snapshot-clone>', 'exec'), namespace)
    namespace['clone_repository'](source, destination)


@unittest.skipUnless(shutil.which('git'), 'actual Git is required')
class RecoveredSnapshotObjectTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.original = self.root / 'original'
        self.borrowed = self.root / 'borrowed'
        self.snapshot = self.root / 'snapshot'
        self.git(self.root, 'init', '--initial-branch=dev', str(self.original))
        (self.original / 'file').write_text('original\n')
        self.git(self.original, 'add', 'file')
        self.git(self.original, '-c', 'user.name=Owned fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-m', 'owned original')
        self.head = self.git(self.original, 'rev-parse', 'HEAD').stdout.strip()
        self.git(self.root, 'clone', '--shared', str(self.original), str(self.borrowed))
        self.borrowed_alternates = self.borrowed / '.git/objects/info/alternates'
        self.assertTrue(self.borrowed_alternates.is_file())
        self.original_alternates = self.borrowed_alternates.read_bytes()

    def git(self, root, *args):
        return subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', *args], cwd=root,
                              capture_output=True, check=True)

    def selected(self):
        return 'before' if os.environ.get(BEFORE) == '1' else 'fixed'

    def test_merge_base_survives_source_objects_becoming_unavailable(self):
        clone(self.borrowed, self.snapshot, self.selected())
        source_objects = self.original / '.git/objects'
        hidden = self.original / '.git/objects-not-visible-in-worker'
        source_objects.rename(hidden)
        try:
            result = subprocess.run(['git', 'merge-base', 'origin/dev', 'HEAD'], cwd=self.snapshot,
                                    capture_output=True)
            self.assertEqual(0, result.returncode, result.stderr.decode())
            self.assertEqual(self.head, result.stdout.strip())
        finally:
            hidden.rename(source_objects)

    def test_snapshot_does_not_keep_an_external_object_store_dependency(self):
        clone(self.borrowed, self.snapshot, 'fixed')
        self.assertFalse((self.snapshot / '.git/objects/info/alternates').exists())
        self.git(self.snapshot, 'fsck', '--full')

    def test_materialization_preserves_the_original_borrowing_repository(self):
        clone(self.borrowed, self.snapshot, 'fixed')
        self.assertEqual(self.original_alternates, self.borrowed_alternates.read_bytes())
        self.assertEqual(self.head, self.git(self.borrowed, 'rev-parse', 'HEAD').stdout.strip())

    def qualify(self, root, expected_head=None):
        raw = (FIXTURES / 'qualify.fixed.source').read_bytes()
        pin = json.loads((FIXTURES / 'provenance.json').read_text())['files']['qualify.fixed.source']
        self.assertEqual(pin['sha256'], hashlib.sha256(raw).hexdigest())
        namespace = {'git': lambda path, *args: self.git(path, *args).stdout}
        exec(compile(raw, '<actual-snapshot-prelaunch-guard>', 'exec'), namespace)
        namespace['qualify_snapshot_repository'](root, expected_head or self.head.decode(), self.head.decode())

    def test_prelaunch_guard_refuses_live_external_store_and_changed_head(self):
        clone(self.borrowed, self.snapshot, 'before')
        with self.assertRaisesRegex(RuntimeError, 'snapshot_external_object_store'):
            self.qualify(self.snapshot)
        other = self.root / 'independent'
        clone(self.borrowed, other, 'fixed')
        self.qualify(other)
        with self.assertRaisesRegex(RuntimeError, 'snapshot_head_changed'):
            self.qualify(other, '0' * 40)

    def test_original_clone_fails_the_actual_git_oracle(self):
        if not red_gate.red_required(self, FIXTURES / 'clone.before.source'):
            return
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {BEFORE: '1'}):
            type(self)('test_merge_base_survives_source_objects_becoming_unavailable').run(result)
        self.assertEqual(1, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(1, len(result.failures))
        self.assertIn('object', result.failures[0][1])


if __name__ == '__main__':
    unittest.main()
