"""Real Unix listener lifetime around the original privileged carrier fixture."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest


@unittest.skipUnless(os.name == 'posix', 'Real Unix fixture listener required')
class ListenerLifetime(unittest.TestCase):
    def module(self):
        from agent_tools.tests import test_ssh_privileged_program
        return test_ssh_privileged_program

    def closed_listener(self, module):
        with tempfile.TemporaryDirectory(prefix='vc-listener-', dir='/tmp') as temporary:
            peer = module.SocketGuest(Path(temporary))
            # Keep one explicitly owned rescue handle so the unfixed RED can
            # unblock its old accept without leaving a thread in this runner.
            rescue = peer.listener.dup()
            survived = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    frame = sys._current_frames().get(peer.thread.ident)
                    while frame is not None:
                        if frame.f_code.co_name == 'accept' and frame.f_globals.get('__name__') == 'socket':
                            break
                        frame = frame.f_back
                    if frame is not None:
                        break
                    time.sleep(.001)
                else:
                    self.fail('owned listener never entered accept')
                peer.close()
                survived = peer.thread.is_alive()
            finally:
                peer.stop.set()
                try:
                    rescue.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                rescue.close()
                peer.listener.close()
                peer.thread.join(timeout=2)
                self.assertFalse(peer.thread.is_alive(), 'owned RED rescue did not close its listener')
            self.assertFalse(survived, 'listener thread survived close')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Observed Linux accept descriptor-reuse regression')
    def test_exact_beforeimage_close_leaks_then_current_close_joins(self):
        from agent_tools.tests.red_gate import red_required
        current = self.module()
        folder = Path(__file__).parent / 'fixtures/privileged_listener_lifetime'
        path = folder / 'test_ssh_privileged_program.py.before.source'
        raw = path.read_bytes()
        proof = json.loads((folder / 'provenance.json').read_bytes())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), proof['files'][path.name]['sha256'])
        if red_required(self, path, folder / 'provenance.json'):
            before = types.ModuleType('agent_tools.tests._privileged_listener_before')
            before.__file__ = current.__file__
            before.__package__ = 'agent_tools.tests'
            exec(compile(raw, str(path), 'exec', dont_inherit=True), before.__dict__)
            with self.assertRaisesRegex(AssertionError, 'listener thread survived close'):
                self.closed_listener(before)
        self.closed_listener(current)

    def test_successive_original_e2big_cases_keep_their_own_guest(self):
        module = self.module()
        name = 'test_actual_kernel_e2big_password_carrier_file_fallback'
        result = unittest.TestResult()
        unittest.TestSuite(module.PrivilegedCarrierTests(name) for _ in range(2)).run(result)
        self.assertEqual(result.testsRun, 2)
        self.assertEqual(result.failures + result.errors, [])

    def test_idle_listener_keeps_serving_after_accept_timeouts(self):
        module = self.module()
        with tempfile.TemporaryDirectory(prefix='vc-listener-', dir='/tmp') as temporary:
            peer = module.SocketGuest(Path(temporary))
            try:
                time.sleep(.25)
                result = subprocess.run([str(peer.base.binary), "python3 -I -B -c 'print(123)'"],
                                        input=b'', capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'123\n', b''))
                self.assertEqual(peer.failures, [])
            finally:
                peer.close()
