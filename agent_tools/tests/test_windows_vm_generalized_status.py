"""Natural generalized shutdown is observed without inventing a host stop."""
import ast
import base64
import contextlib
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid

from agent_tools import windows_vm_instance as instance
from agent_tools import windows_vm_lifecycle as lifecycle
from agent_tools.tests import red_gate
from agent_tools.tests import test_windows_vm_deploy_release as release_fixture


FIXTURES = Path(__file__).with_name('fixtures') / 'windows_vm_generalized_status'
BEFORE = FIXTURES / 'before.py'


@unittest.skipUnless(sys.platform == 'linux', 'actual Linux process identities')
class GeneralizedStatusTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='vc-gs-', dir=Path('/tmp').resolve())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.machine = str(uuid.uuid4())
        self.boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.spec = {'root': str(self.root), 'deploymentId': self.machine,
                     'assets': {name: {'bytes': 1} for name in ('firmwareCode', 'installer', 'drivers')}}
        self.setup = {'user': 'ordinary', 'administrator': 'fixtureAdmin'}
        self.context = {'hostBootId': self.boot, 'pending': []}
        self.children = []
        self.addCleanup(self.close_children)
        self.primitives = {'os': os, 'json': json, 'hashlib': hashlib, 'stat': stat,
                           'root': self.root, 'CONTEXT': self.context}
        source = BEFORE.read_text()
        tree = ast.parse(source)
        for name in ('require', 'generation', 'private', 'save', 'read', 'birth', 'record', 'process'):
            node = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == name)
            exec(compile(ast.get_source_segment(source, node), 'actual receipt primitive', 'exec'), self.primitives)
        self.actors = {}
        for name in ('qemu', 'swtpm'):
            argv = [sys.executable, '-I', '-c', 'import sys;sys.stdin.buffer.read(1)']
            child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.children.append(child)
            descriptor = os.open(sys.executable, os.O_RDONLY)
            try:
                for _ in range(100):
                    try:
                        row = self.primitives['record'](child, argv, descriptor)
                        break
                    except (FileNotFoundError, ValueError):
                        time.sleep(.01)
                else:
                    self.fail('owned process identity did not settle')
            finally:
                os.close(descriptor)
            self.actors[name] = row
            self.write(name + '-started.json', row)
        info = self.root.stat()
        self.write('intent.json', {'schemaVersion': 1, 'spec': self.spec, 'setup': self.setup,
                   'hostBootId': self.boot, 'rootIdentity': [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid],
                   'assetIdentities': {name: {} for name in ('firmwareCode', 'installer', 'drivers')}})
        self.operation = str(uuid.uuid4())
        self.write('generalize-intent.json', {'operationId': self.operation, 'qualificationId': str(uuid.uuid4()),
                   'os': {'build': 'test'}, 'powerShellSha256': 'a' * 64, 'finalSha256': 'b' * 64})
        self.write('generalize-stopped.json', {'operationId': self.operation, 'observedAtUnixMs': 1,
                   **{name: {key: row[key] for key in ('pid', 'startTicks')} for name, row in self.actors.items()}})
        self.output = {'nonce': self.operation, 'sysprepPrincipal': 'builtin-administrator-interactive',
                       'finalSha256': 'b' * 64, 'finalScheduled': True, 'restartScheduled': True}
        self.terminal(self.output)

    def close_children(self):
        for child in self.children:
            if child.poll() is None:
                child.stdin.write(b'x')
                child.stdin.flush()
            child.wait(timeout=5)
            child.stdin.close()
        self.assertTrue(all(child.poll() is not None for child in self.children))

    def end(self, index):
        child = self.children[index]
        if child.poll() is None:
            child.stdin.write(b'x')
            child.stdin.flush()
        child.wait(timeout=5)

    def write(self, name, value):
        path = self.root / name
        if path.exists():
            path.unlink()
        self.primitives['save'](name, value)

    def terminal(self, output, exitcode=0):
        self.write('generalize.terminal.json', {'exited': True, 'exitcode': exitcode,
                   'out-data': base64.b64encode(json.dumps(output).encode()).decode()})

    def observe(self, source=None):
        source = inspect.getsource(instance._vm_main) if source is None else source
        namespace = {'SPEC': self.spec, 'SETUP': self.setup, 'CONTEXT': self.context, 'MODE': 'status',
                     '_resource_main': lambda: print(json.dumps({'hostBootId': self.boot})),
                     'resource_measurement': lambda value: {}, '_actor_absent': lifecycle._actor_absent,
                     '_closed_instance': lifecycle._closed_instance}
        exec(compile(source, 'complete actual instance observer', 'exec'), namespace)
        uid = os.getuid()
        calls = 0

        def effective_uid():
            nonlocal calls
            calls += 1
            return 0 if calls == 1 else uid

        before = {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        stdout = io.StringIO()
        with mock.patch.object(os, 'geteuid', effective_uid), mock.patch.object(os, 'initgroups'), \
                mock.patch.object(os, 'setgid'), mock.patch.object(os, 'setuid'), \
                mock.patch.dict(os.environ, {'SUDO_UID': str(uid)}), contextlib.redirect_stdout(stdout):
            namespace['_vm_main']()
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()})
        if 'stop-intent.json' not in before:
            self.assertFalse((self.root / 'stop-intent.json').exists())
        return json.loads(stdout.getvalue())

    def assert_closed(self, result):
        self.assertEqual('stopped-observed', result['state'])
        self.assertTrue(result['positiveAbsence'])
        self.assertFalse(result['replayAllowed'])
        for name in ('qemu', 'swtpm'):
            self.assertEqual({key: self.actors[name][key] for key in ('pid', 'startTicks')}, result[name])

    def test_original_unknown_fixed_natural_shutdown_and_repeat(self):
        self.end(0)
        self.end(1)
        if red_gate.red_required(self, BEFORE, FIXTURES / 'provenance.json'):
            raw = BEFORE.read_bytes()
            pin = json.loads((FIXTURES / 'provenance.json').read_text())['files']['before.py']
            self.assertEqual(pin['bytes'], len(raw))
            self.assertEqual(pin['sha256'], hashlib.sha256(raw).hexdigest())
            old = self.observe(raw.decode())
            self.assertEqual(('unknown', 'OSError'), (old['state'], old['failureClass']))
        self.assert_closed(self.observe())
        self.assert_closed(self.observe())

    def test_live_original_actor_is_not_reported_absent(self):
        self.end(1)
        result = self.observe()
        self.assertEqual(('unknown', 'instance_generalize_incomplete'), (result['state'], result['failureCheck']))
        self.assertIsNone(self.children[0].poll())

    def test_live_original_tpm_blocks_status_and_release_until_it_ends(self):
        self.end(0)
        blocked = self.observe()
        self.assertEqual(('unknown', 'instance_generalize_incomplete'),
                         (blocked['state'], blocked['failureCheck']))
        self.assertIsNone(self.children[1].poll())
        fixture = release_fixture.ReservationReleaseTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.assertEqual('booted-observed', fixture.start(self.machine)['state'])
        item = fixture.host.instances[self.machine]
        item['alive'] = False  # The QEMU census is empty; only the real TPM remains.
        for name in ('qemu', 'swtpm'):
            item[name] = {key: self.actors[name][key] for key in ('pid', 'startTicks')}
        path = fixture.root / '.runtime/windows-vm-credentials' / self.machine / 'boot-result.private.json'
        value = json.loads(path.read_text())
        value.update({name: item[name] for name in ('qemu', 'swtpm')})
        path.write_text(json.dumps(value))
        fixture.host.replies[(self.machine, 'status')] = blocked
        before = fixture.inventory()
        self.assertEqual('release_status_unknown', fixture.release(self.machine)['reason'])
        self.assertEqual(before, fixture.inventory())
        self.assertIsNone(self.children[1].poll())
        self.end(1)
        closed = self.observe()
        self.assert_closed(closed)
        fixture.host.replies[(self.machine, 'status')] = closed
        self.assertEqual('released', fixture.release(self.machine)['state'])

    def test_malformed_or_mismatched_closed_receipts_refuse(self):
        self.end(0)
        self.end(1)
        stopped = json.loads((self.root / 'generalize-stopped.json').read_text())
        for edit in ('operation', 'actor', 'schema', 'timestamp'):
            value = json.loads(json.dumps(stopped))
            if edit == 'operation': value['operationId'] = str(uuid.uuid4())
            if edit == 'actor': value['qemu']['startTicks'] += 1
            if edit == 'schema': value['unexpected'] = True
            if edit == 'timestamp': value['observedAtUnixMs'] = False
            self.write('generalize-stopped.json', value)
            self.assertEqual('unknown', self.observe()['state'])
        self.write('generalize-stopped.json', stopped)
        for edit in ('nonce', 'principal', 'hash', 'restart', 'failed'):
            value = dict(self.output)
            if edit == 'nonce': value['nonce'] = str(uuid.uuid4())
            if edit == 'principal': value['sysprepPrincipal'] = 'SYSTEM'
            if edit == 'hash': value['finalSha256'] = 'c' * 64
            if edit == 'restart': value['restartScheduled'] = False
            self.terminal(value, 1 if edit == 'failed' else 0)
            self.assertEqual('unknown', self.observe()['state'])
        self.terminal(self.output)
        self.write('generalize-failed.json', {'operationId': self.operation, 'failure': 'retained'})
        self.assertEqual('unknown', self.observe()['state'])

    def test_missing_marker_or_changed_start_intent_is_not_inferred_closed(self):
        self.end(0)
        self.end(1)
        (self.root / 'generalize-stopped.json').unlink()
        self.assertEqual('unknown', self.observe()['state'])
        self.write('generalize-stopped.json', {'operationId': self.operation, 'observedAtUnixMs': 1,
                   **{name: {key: row[key] for key in ('pid', 'startTicks')} for name, row in self.actors.items()}})
        value = json.loads((self.root / 'intent.json').read_text())
        value['hostBootId'] = str(uuid.uuid4())
        self.write('intent.json', value)
        self.assertEqual(('unknown', 'instance_intent'), (self.observe()['state'], self.observe()['failureCheck']))

    def test_host_stop_status_keeps_precedence(self):
        self.end(0)
        self.end(1)
        self.write('stop-intent.json', {'schemaVersion': 1, 'deploymentId': self.machine,
                   'hostBootId': self.boot, **self.actors, 'beforeObservation': {'ownedTest': True}})
        self.terminal(self.output, 1)
        self.write('generalize-failed.json', {'operationId': self.operation, 'failure': 'retained'})
        self.assert_closed(self.observe())

    def test_changed_original_actor_receipt_schema_refuses(self):
        self.end(0)
        self.end(1)
        original = self.actors['qemu']
        for field, value in [('pid', True), ('commandSha256', 'changed'), ('argv', []), ('executableGeneration', [])]:
            changed = dict(original)
            changed[field] = value
            self.write('qemu-started.json', changed)
            self.assertEqual('unknown', self.observe()['state'])
        self.write('qemu-started.json', original)
        self.assert_closed(self.observe())

    def test_real_release_accepts_only_fixed_status_and_matching_original_actors(self):
        self.end(0)
        self.end(1)
        fixture = release_fixture.ReservationReleaseTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.assertEqual('booted-observed', fixture.start(self.machine)['state'])
        item = fixture.host.instances[self.machine]
        item['alive'] = False
        for name in ('qemu', 'swtpm'):
            item[name] = {key: self.actors[name][key] for key in ('pid', 'startTicks')}
        path = fixture.root / '.runtime/windows-vm-credentials' / self.machine / 'boot-result.private.json'
        value = json.loads(path.read_text())
        value.update({name: item[name] for name in ('qemu', 'swtpm')})
        path.write_text(json.dumps(value))
        old = self.observe(BEFORE.read_text())
        fixture.host.replies[(self.machine, 'status')] = old
        self.assertEqual('release_status_unknown', fixture.release(self.machine)['reason'])
        current = self.observe()
        fixture.host.replies[(self.machine, 'status')] = current
        released = fixture.release(self.machine)
        self.assertEqual(('released', 'clean-absence-same-boot'), (released['state'], released['proof']))
        calls = len(fixture.host.calls)
        self.assertTrue(fixture.release(self.machine)['idempotent'])
        self.assertEqual(calls, len(fixture.host.calls))


if __name__ == '__main__':
    unittest.main()
