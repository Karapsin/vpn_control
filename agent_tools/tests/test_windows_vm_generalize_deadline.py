"""The real generalize collector must not start an RPC after polling expires."""
import base64
import copy
import hashlib
import inspect
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

from agent_tools import windows_vm_deploy_remote as remote
from agent_tools import windows_vm_image as image
from agent_tools.tests import red_gate


FIXTURES = Path(__file__).with_name('fixtures') / 'windows_vm_generalize_deadline'
BEFORE = FIXTURES / 'before.py'
SETUP = {'user': 'deadlineuser', 'administrator': 'deadlineadmin'}


class Clock:
    def __init__(self):
        self.value = 0.0
        self.lock = threading.Lock()

    def now(self):
        with self.lock:
            return self.value

    def set(self, value):
        with self.lock:
            self.value = value

    def sleep(self, seconds):
        with self.lock:
            self.value += seconds


class GuestEndpoint:
    """A real owned Unix socket; only the guest's fixed replies are simulated."""
    def __init__(self, root, clock, result, in_flight_timeout):
        self.path = root / 'qga.sock'
        self.clock = clock
        self.result = result
        self.in_flight_timeout = in_flight_timeout
        self.requests = []
        self.errors = []
        self.stopping = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        self.listener.listen(4)
        self.listener.settimeout(.1)
        self.worker = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stopping.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                with connection:
                    connection.settimeout(2)
                    with connection.makefile('rwb', buffering=0) as stream:
                        sync = json.loads(stream.readline().lstrip(b'\xff'))
                        if sync['execute'] != 'guest-sync-delimited':
                            raise AssertionError('expected actual RPC synchronization')
                        stream.write(b'\xff' + json.dumps({'return': sync['arguments']['id']}).encode() + b'\n')
                        request = json.loads(stream.readline())
                        self.requests.append(request['execute'])
                        if request['execute'] == 'guest-exec':
                            response = {'pid': 4242}
                        else:
                            count = self.requests.count('guest-exec-status')
                            if self.in_flight_timeout:
                                # The RPC's own 20-second cap expires while the
                                # overall collection budget still has time.
                                self.clock.set(20.1)
                                response = {'exited': False}
                            elif count <= 2:
                                self.clock.set(19.9 if count == 1 else 24.9)
                                response = {'exited': False}
                            else:
                                response = {'exited': True, 'exitcode': 0,
                                            'out-data': base64.b64encode(json.dumps(self.result).encode()).decode()}
                        stream.write(json.dumps({'return': response}).encode() + b'\n')
            except BaseException as error:
                self.errors.append(type(error).__name__)

    def close(self):
        self.stopping.set()
        self.worker.join(3)
        self.listener.close()
        if self.worker.is_alive():
            raise AssertionError('owned fake QGA worker did not exit')
        self.path.unlink()
        if self.path.exists():
            raise AssertionError('owned fake QGA socket remains')


@unittest.skipUnless(os.name == 'posix' and hasattr(socket, 'SO_PEERCRED'), 'Linux guest RPC transport')
class GeneralizeDeadlineTests(unittest.TestCase):
    def exercise(self, source, *, in_flight_timeout=False):
        operation = '28d9fe36-a3c0-4b88-a2f8-364b3129fabb'
        final_hash = hashlib.sha256(image.GENERALIZE_FINAL.encode()).hexdigest()
        result = {'nonce': operation, 'sysprepPrincipal': 'builtin-administrator-interactive',
                  'accountsRemoved': [SETUP['user'], SETUP['administrator']], 'sessionsSignedOut': True,
                  'fixtureAutomaticLogonRemoved': True, 'setupStateRemoved': True,
                  'setupCachesRemoved': True, 'finalSha256': final_hash,
                  'finalScheduled': True, 'restartScheduled': True,
                  'volumeDecryptionStarted': False, 'temporaryAccountsRemoved': [],
                  'temporaryAccountsDeferred': []}
        with tempfile.TemporaryDirectory(prefix='vc-gq-', dir=Path('/tmp').resolve()) as temporary:
            root = Path(temporary)
            records = {'qemu-started.json': {'pid': os.getpid(), 'startTicks': 1},
                       'swtpm-started.json': {'pid': os.getpid(), 'startTicks': 1}}
            clock = Clock()
            endpoint = GuestEndpoint(root, clock, result, in_flight_timeout)
            namespace = {}
            exec(compile(remote.guest_rpc_definitions(), 'actual owned guest RPC', 'exec'), namespace)
            namespace.update({'CONTEXT': {'hostBootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip()},
                              'GENERALIZE_SCRIPT': 'Write-Output proof', 'GENERALIZE_CHECK_SCRIPT': 'proof-check',
                              'GENERALIZE_FINAL': image.GENERALIZE_FINAL, 'GENERALIZE_FINAL_SHA256': final_hash,
                              'PRE_EFFECT_REFUSALS': image.PRE_EFFECT_REFUSALS,
                              'GENERALIZE_PROBE_TEMPLATE': 'proof-probe', 'PROBE_AFTER_SECONDS': 1080,
                              'IMAGE_ANSWER': 'proof-answer', '_actor_absent': lambda *args: False,
                              'qualify_instance': lambda *args: {'state': 'setup-observed', 'setupReady': True,
                                                                'result': {'os': {'build': 'proof'}}}})
            exec(compile(source, 'actual generalize collection', 'exec'), namespace)

            def read(name):
                if name not in records:
                    raise FileNotFoundError(name)
                return copy.deepcopy(records[name])

            def save(name, value):
                with (root / name).open('xb') as stream:
                    stream.write(value if isinstance(value, bytes) else json.dumps(value).encode())
                if not isinstance(value, bytes):
                    records[name] = copy.deepcopy(value)

            def invoke(status):
                return namespace['generalize_instance']({}, SETUP, operation, status, root, read, save,
                    lambda row: None, lambda *args: None, lambda: None, lambda: None,
                    lambda: {'guestAgentReady': False}, lambda pid: 1)

            observed = {}
            endpoint.worker.start()
            try:
                with mock.patch('time.monotonic', clock.now), mock.patch('time.sleep', clock.sleep):
                    try:
                        observed['first'] = invoke(False)['state']
                    except TimeoutError as error:
                        observed['error'] = str(error)
                        observed['clock'] = clock.now()
                    else:
                        self.assertNotIn('generalize.terminal.json', records)
                        original_ack = read('generalize.ack.json')
                        clock.set(100)
                        observed['second'] = invoke(True)['state']
                        self.assertEqual(original_ack, read('generalize.ack.json'))
            finally:
                endpoint.close()
            self.assertEqual([], endpoint.errors)
            self.assertFalse(endpoint.worker.is_alive())
            self.assertFalse(endpoint.path.exists())
            observed.update({'requests': endpoint.requests,
                             'ack': 'generalize.ack.json' in records,
                             'terminal': 'generalize.terminal.json' in records})
            return observed

    def current(self):
        return inspect.getsource(image.refusal_token) + '\n' + inspect.getsource(image.generalize_instance)

    def test_expired_backoff_returns_pending_and_status_resumes_original_ack(self):
        if red_gate.red_required(self, BEFORE, FIXTURES / 'provenance.json'):
            pin = json.loads((FIXTURES / 'provenance.json').read_text())['files']['before.py']
            raw = BEFORE.read_bytes()
            self.assertEqual(pin['bytes'], len(raw))
            self.assertEqual(pin['sha256'], hashlib.sha256(raw).hexdigest())
            before = self.exercise(raw.decode())
            self.assertEqual('collection-deadline', before['error'])
            self.assertAlmostEqual(25.1, before['clock'])
            self.assertTrue(before['ack'])
            self.assertFalse(before['terminal'])
            self.assertEqual(['guest-exec', 'guest-exec-status', 'guest-exec-status'], before['requests'])

        after = self.exercise(self.current())
        self.assertNotIn('error', after)
        self.assertEqual(('generalize-pending', 'generalize-running'), (after['first'], after['second']))
        self.assertTrue(after['ack'])
        self.assertTrue(after['terminal'])
        self.assertEqual(['guest-exec', 'guest-exec-status', 'guest-exec-status', 'guest-exec-status'], after['requests'])

    def test_in_flight_transport_timeout_is_not_swallowed_as_pending(self):
        observed = self.exercise(self.current(), in_flight_timeout=True)
        self.assertEqual('collection-deadline', observed['error'])
        self.assertAlmostEqual(20.1, observed['clock'])
        self.assertNotIn('first', observed)
        self.assertTrue(observed['ack'])
        self.assertFalse(observed['terminal'])
        self.assertEqual(['guest-exec', 'guest-exec-status'], observed['requests'])


if __name__ == '__main__':
    unittest.main()
