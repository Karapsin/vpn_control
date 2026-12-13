"""The actual ADB fixture listener must finish before its temporary root closes."""
import hashlib
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import types
import unittest

from agent_tools.tests import test_readiness_adb_jobs as fixture


BEFORE = Path(__file__).with_name('fixtures') / 'readiness_adb_fixture_lifetime' / 'before.source'
BEFORE_SHA256 = 'fb5557e8dd5fc1b6bc7ddd09117bb374359ccf5b2e3e8452dd2ed68b81be57b8'


def before_fixture():
    raw = BEFORE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != BEFORE_SHA256:
        raise AssertionError('readiness_adb_fixture_before_changed')
    module = types.ModuleType('agent_tools.tests._readiness_adb_fixture_before')
    module.__file__ = fixture.__file__
    module.__package__ = 'agent_tools.tests'
    exec(compile(raw, str(BEFORE), 'exec', dont_inherit=True), module.__dict__)
    return module.ControlledGuest


def listener_after_close(factory):
    """Return the real close result, then rescue only this owned listener."""
    with tempfile.TemporaryDirectory(prefix='vct-adb-listener-', dir='/tmp') as directory:
        root = Path(directory)
        root.chmod(0o700)
        guest = factory(root)
        listener = guest.listener
        rescue = listener.dup()
        thread = next((candidate for candidate in threading.enumerate()
                       if getattr(getattr(candidate, '_target', None), '__self__', None) is guest), None)
        try:
            if thread is None:
                raise AssertionError('owned_adb_listener_thread_missing')
            deadline = time.monotonic() + 2
            entered = False
            while time.monotonic() < deadline:
                frame = sys._current_frames().get(thread.ident)
                while frame is not None:
                    if frame.f_code.co_name == 'accept' and frame.f_locals.get('self') is listener:
                        entered = True
                        break
                    frame = frame.f_back
                if entered:
                    break
                time.sleep(.005)
            if not entered:
                raise AssertionError('owned_adb_listener_not_in_accept')
            guest.close()
            return thread.is_alive()
        finally:
            # The duplicate is owned solely for teardown of the preserved
            # broken fixture. It does not close or signal another actor.
            try:
                rescue.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            rescue.close()
            listener.close()
            if thread is not None:
                thread.join(timeout=2)
                if thread.is_alive():
                    raise AssertionError('owned_adb_listener_rescue_failed')


def require_closed(factory):
    if listener_after_close(factory):
        raise AssertionError('owned_adb_listener_survives_close')


@unittest.skipUnless(os.name == 'posix' and hasattr(socket, 'AF_UNIX'), 'POSIX owned Unix listener')
class AdbFixtureLifetimeTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux blocked-accept close beforeimage')
    def test_preserved_before_fails_same_listener_closure_oracle_and_is_rescued(self):
        with self.assertRaisesRegex(AssertionError, '^owned_adb_listener_survives_close$'):
            require_closed(before_fixture())

    def test_current_listener_closes_before_root_removal_and_repeats(self):
        for _ in range(3):
            require_closed(fixture.ControlledGuest)
