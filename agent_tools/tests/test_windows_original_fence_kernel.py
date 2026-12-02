"""Real staged receiver, exclusive original slot and unchanged loader."""
import ast
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import uuid4

from agent_tools.tests.test_windows_original_fence_capture import load_fixture

ROOT = Path(__file__).resolve().parents[2]


def sdk_programs():
    path = ROOT / 'agent_tools/ssh_automatic_program.py'
    values = {}

    def evaluate(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return evaluate(node.left) + evaluate(node.right)
        raise ValueError('unexpected_current_automatic_program_definition')

    for node in ast.parse(path.read_bytes()).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {'_COMMON', '_RECEIVER', '_LOADER'}:
                values[name] = evaluate(node.value)
    return values


def sdk_stage(correlation, program, env):
    result = subprocess.run([sys.executable, '-I', '-B', '-c', sdk_programs()['_RECEIVER'], correlation,
                             str(len(program)), hashlib.sha256(program).hexdigest()], input=program,
                            env=env, capture_output=True, timeout=5, check=True)
    return json.loads(result.stdout)


@contextmanager
def scene():
    with tempfile.TemporaryDirectory(prefix='routine-fence-owned-', dir=Path('/tmp').resolve()) as folder:
        root = Path(folder)
        old = os.environ.get('TMPDIR')
        os.environ['TMPDIR'] = str(root)
        try:
            env = dict(os.environ)
            program = b"import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'owned-inert')\n"
            bundle = sdk_stage(uuid4().hex, program, env)
            common = {}
            exec(compile(sdk_programs()['_COMMON'], '<current-automatic-common>', 'exec'), common)
            yield root, env, bundle, common
        finally:
            if old is None:
                os.environ.pop('TMPDIR', None)
            else:
                os.environ['TMPDIR'] = old
            tempfile.tempdir = None


def request():
    return {'operationId': str(uuid4()), 'recoveryId': 'a' * 64, 'attempt': 1, 'dispatchDigest': 'b' * 64}


def loader(env, bundle, marker):
    return subprocess.run([sys.executable, '-I', '-B', '-c', sdk_programs()['_LOADER'], json.dumps(bundle), str(marker)],
                          stdin=subprocess.DEVNULL, env=env, capture_output=True, timeout=5, check=False)


@unittest.skipUnless(sys.platform.startswith('linux') or sys.platform == 'darwin',
                     'Original automatic stage requires a Linux or macOS POSIX identity')
class KernelFenceRoutine(unittest.TestCase):
    def test_fresh_interpreter_parent_probe_red_then_explicit_parent_green(self):
        for variant in ('before', 'fixed'):
            with scene() as (base, env, stage, common):
                fence = load_fixture('fence-' + variant + '.source')
                fence.COMMON = common
                binding = request()
                scope = {'stage_parent': str(base)} if variant == 'fixed' else {}
                tempfile.tempdir = None
                initial = common['gen'](base.stat())
                proof = fence.fence(stage, binding, **scope)
                middle = common['gen'](base.stat())
                self.assertEqual('FENCED', proof['state'])
                tempfile.tempdir = None
                self.assertTrue(fence.status(stage, binding, proof, **scope)['lateOriginalLoaderPrevented'])
                final = common['gen'](base.stat())
                def unchanged_parent():
                    self.assertEqual((initial, initial), (middle, final), 'tempdir_probe_changed_parent_generation')
                if variant == 'before':
                    with self.assertRaisesRegex(AssertionError, 'tempdir_probe_changed_parent_generation'):
                        unchanged_parent()
                    self.assertNotEqual(middle, final)
                else:
                    unchanged_parent()

    def test_original_loader_and_fence_exclusive_winners(self):
        for winner in ('loader', 'fence'):
            with scene() as (base, env, stage, common):
                fence = load_fixture('fence-fixed.source')
                fence.COMMON = common
                binding = request()
                marker = base / 'inert-marker'
                if winner == 'loader':
                    self.assertIsNone(fence.status(stage, binding, None, stage_parent=str(base)))
                    run = loader(env, stage, marker)
                    self.assertEqual(0, run.returncode, run.stderr)
                    slot = Path(stage['directory']) / 'execution-intent.json'
                    original = slot.read_bytes(), common['gen'](slot.stat())
                    self.assertEqual('HOLD', fence.fence(stage, binding, stage_parent=str(base))['state'])
                    self.assertEqual(original, (slot.read_bytes(), common['gen'](slot.stat())))
                    self.assertTrue(marker.exists())
                else:
                    proof = fence.fence(stage, binding, stage_parent=str(base))
                    self.assertEqual('FENCED', proof['state'])
                    result = loader(env, stage, marker)
                    self.assertIn(b'FileExistsError', result.stderr)
                    self.assertFalse(marker.exists())
