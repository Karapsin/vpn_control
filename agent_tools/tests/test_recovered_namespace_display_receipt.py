"""Retained native display collector failure, without starting any display."""
import ast
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools.tests import red_gate


FIXTURES = Path(__file__).with_name('fixtures') / 'recovered_namespace_display_receipt'
PROVENANCE_SHA256 = '4ce7528096ec30a2be3e989f2400a8863b2bceadea5c466ae7a1de89d9b58164'
BEFORE = 'VPN_CONTROL_DISPLAY_RECEIPT_BEFORE'


def fixture(name):
    provenance = (FIXTURES / 'provenance.json').read_bytes()
    if hashlib.sha256(provenance).hexdigest() != PROVENANCE_SHA256:
        raise ValueError('display_receipt_provenance_changed')
    pin = json.loads(provenance)['files'][name]
    raw = (FIXTURES / name).read_bytes()
    if len(raw) != pin['bytes'] or hashlib.sha256(raw).hexdigest() != pin['sha256']:
        raise ValueError('display_receipt_fixture_changed')
    return raw.decode()


def serialize(source, path):
    """Execute the original result expression at its post-cleanup boundary."""
    tree = ast.parse(source)
    assignments = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'result'
                           for target in node.targets)]
    if len(assignments) != 1:
        raise ValueError('display_result_boundary_changed')
    namespace = {
        'proc': SimpleNamespace(pid=8), 'display': 0,
        'negative': SimpleNamespace(returncode=1), 'positive': SimpleNamespace(returncode=0),
        'peer': (8, 1000, 1000), 'peer_path': path,
    }
    exec(compile(ast.Module(body=assignments, type_ignores=[]), '<retained-native-display-result>', 'exec'), namespace)
    return json.dumps(namespace['result'])


class RecoveredDisplayReceiptTests(unittest.TestCase):
    def source(self):
        arm = 'before' if os.environ.get(BEFORE) == '1' else 'fixed'
        return fixture('display-worker.' + arm + '.source')

    def test_abstract_peer_path_is_json_serializable(self):
        value = json.loads(serialize(self.source(), b'\0/tmp/.X11-unix/X0'))
        self.assertEqual('\0/tmp/.X11-unix/X0', value['peerPath'])
        self.assertEqual([8, 1000, 1000], value['peer'])
        self.assertEqual((1, 0, False), (value['negativeExit'], value['positiveExit'], value['glxPresent']))

    def test_filesystem_peer_path_keeps_its_existing_text(self):
        self.assertEqual('/tmp/.X11-unix/X0', json.loads(serialize(self.source(), '/tmp/.X11-unix/X0'))['peerPath'])

    def test_invalid_utf8_is_refused_without_relabeling_the_native_peer(self):
        with self.assertRaises(UnicodeDecodeError):
            serialize(fixture('display-worker.fixed.source'), b'\xff')

    def test_exact_native_beforeimage_and_one_expression_fix_are_retained(self):
        before = fixture('display-worker.before.source')
        fixed = fixture('display-worker.fixed.source')
        self.assertTrue(before.startswith('LAUNCH_FRAGMENT='))
        self.assertEqual(before.split('\n', 1)[1], fixed.replace(
            "peer_path.decode('utf-8','strict') if isinstance(peer_path,bytes) else peer_path", 'peer_path'))
        original_error = fixture('original-stderr.txt')
        self.assertIn('TypeError: Object of type bytes is not JSON serializable', original_error)
        self.assertIn("when serializing dict item 'peerPath'", original_error)

    def test_preserved_producer_fails_the_positive_oracle(self):
        if not red_gate.red_required(self, FIXTURES / 'display-worker.before.source'):
            return
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, {BEFORE: '1'}):
            type(self)('test_abstract_peer_path_is_json_serializable').run(result)
        self.assertEqual(1, result.testsRun)
        self.assertEqual([], result.failures)
        self.assertEqual(1, len(result.errors))
        self.assertIn('TypeError: Object of type bytes is not JSON serializable', result.errors[0][1])


if __name__ == '__main__':
    unittest.main()
