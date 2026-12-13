"""Bounded local snapshot-lifetime checks; no network or resource-limit changes."""
from contextlib import nullcontext
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from agent_tools import private_config_custody as private
from agent_tools import readiness
from agent_tools import readiness_transport as probe
from agent_tools import ssh_automatic_program as automatic
from agent_tools import ssh_dispatch_admission as dispatch
from agent_tools import ssh_program_execution as owner
from agent_tools import ssh_transport as transport
from agent_tools import source_module_loader as loader
from agent_tools import native_review_source_closure as closure
from agent_tools.tests import red_gate
from agent_tools.tests import test_source_saved_plan_lifecycle as lifecycle

FIXTURE = Path(__file__).parent / 'fixtures/inline_plan_lifetime'
PROVENANCE_SHA256 = 'fce499aaf9d2ceeb1cf9292adec2cfad93339e2ddb57d6e2c85183c1fb5c981f'


def historical_function(test, name, namespace):
    raw = (FIXTURE / 'provenance.json').read_bytes()
    test.assertEqual(PROVENANCE_SHA256, hashlib.sha256(raw).hexdigest())
    pin = json.loads(raw)['artifacts'][name]
    source = (FIXTURE / name).read_bytes()
    test.assertEqual(pin['sha256'], hashlib.sha256(source).hexdigest())
    test.assertEqual(pin['bytes'], len(source))
    scope = dict(namespace)
    exec(compile(source, str(FIXTURE / name), 'exec'), scope)
    return scope[pin['symbol']]


class OwnershipCases:
    before = False

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.host = 'local-fixture'
        self.operation = str(uuid.uuid4())
        self.context = SimpleNamespace(deadline=None)
        self.ready = object()
        self.route = dispatch.Admission(self.root, self.host, self.operation, self.context, self.ready)
        self.pairs = []
        self.probe = (historical_function(self, 'bounded.before.source', vars(probe))
                      if self.before else probe._bounded)
        self.observer = (historical_function(self, 'remote_json.before.source', vars(owner))
                         if self.before else owner._remote_json)

    def plan(self, command):
        snapshots = []
        for name in ('inventory', 'key'):
            path = self.root / (name + '-' + str(len(self.pairs)))
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as out:
                out.write(b'public local fixture data\n')
            snapshot = private.PrivateConfigCustody(path)
            self.addCleanup(snapshot.close)
            snapshots.append(snapshot)
        self.pairs.append(snapshots)
        plan = automatic.PlannedArgv(tuple(command), tuple(command), str(self.root), self.host, 10,
                                     'unused-local-fixture', 'unused-local-fixture', uuid.uuid4().hex,
                                     '0' * 64, (), '0' * 64, self.route, snapshots[0], False, None, snapshots[1])
        return transport.BoundInlineArgv(plan, dispatch_admission=self.route), snapshots

    def assert_closed(self, pair):
        for snapshot in pair:
            self.assertTrue(snapshot._closed, 'completed consumer retained a private fallback snapshot')
            self.assertEqual([], snapshot._fds)
            self.assertEqual(bytearray(), snapshot._raw)

    def test_readiness_completed_child_releases_only_its_fallback(self):
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'print("local-ready")'])
        bystander, other = self.plan([sys.executable, '-I', '-B', '-c', 'pass'])
        result = self.probe(argv, probe.time.monotonic() + 10)
        self.assertEqual((True, 0, b'local-ready\n', b''),
                         (result['complete'], result['returnCode'], result['stdout'], result['stderr']))
        self.assert_closed(pair)
        for snapshot in other:
            snapshot.check()
            self.assertFalse(snapshot._closed)

    def test_readiness_prelaunch_refusal_releases_unused_fallback(self):
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'pass'])
        error = FileNotFoundError(errno.ENOENT, 'controlled missing local executable')
        with mock.patch.object(probe.subprocess, 'Popen', side_effect=error):
            with self.assertRaises(FileNotFoundError) as observed:
                self.probe(argv, probe.time.monotonic() + 10)
        self.assertIs(error, observed.exception)
        self.assert_closed(pair)

    def test_readiness_pending_child_keeps_its_original_fallback_owner(self):
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'pass'])
        streams = []
        for _ in range(2):
            read_fd, write_fd = os.pipe(); os.close(write_fd)
            streams.append(os.fdopen(read_fd, 'rb'))
            self.addCleanup(streams[-1].close)
        process = SimpleNamespace(stdout=streams[0], stderr=streams[1],
                                  wait=mock.Mock(side_effect=subprocess.TimeoutExpired('local-fixture', 1)),
                                  poll=lambda: None)
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.get_map.return_value = {}
        with mock.patch.object(probe.subprocess, 'Popen', return_value=process), \
                mock.patch.object(probe.selectors, 'DefaultSelector', return_value=selector):
            result = self.probe(argv, probe.time.monotonic() + 10)
        self.assertFalse(result['complete'])
        for snapshot in pair:
            snapshot.check()
            self.assertFalse(snapshot._closed)

    def test_program_closed_local_observation_releases_its_inline_fallback(self):
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'print("{\\"bounded\\": true}")'])
        config = SimpleNamespace(root=self.root)
        def validate(context, ready):
            self.assertIs(self.context, context)
            self.assertIs(self.ready, ready)
        source = SimpleNamespace(guard=mock.Mock())
        held = closure._Held()
        try:
            with mock.patch.dict(self.observer.__globals__, {'_admitted': lambda *a, **k: nullcontext(self.route)}), \
                    mock.patch.object(owner.transport, 'build_ssh_argv', return_value=argv), \
                    mock.patch.object(readiness, 'revalidate', side_effect=validate):
                value, capture = self.observer(config, self.host, ('unused',), self.root, 0, source, held,
                                              operation=self.operation)
            self.assertEqual({'bounded': True}, value)
            self.assertTrue(capture['complete'])
            self.assertEqual({'stdout': True, 'stderr': True}, capture['eof'])
            self.assertEqual(0, capture['returnCode'])
            self.assert_closed(pair)
        finally:
            held.close()


    def test_raw_observer_sink_close_error_does_not_skip_terminal_disposal(self):
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'print("{}")'])
        failure = OSError('controlled raw sink close failure')
        close_raw = owner._Capture.close_raw

        def close_then_refuse(capture):
            close_raw(capture)
            raise failure

        held = closure._Held()
        try:
            with mock.patch.dict(self.observer.__globals__, {'_admitted': lambda *a, **k: nullcontext(self.route)}), \
                    mock.patch.object(owner.transport, 'build_ssh_argv', return_value=argv), \
                    mock.patch.object(readiness, 'revalidate'), \
                    mock.patch.object(owner._Capture, 'close_raw', close_then_refuse):
                with self.assertRaises(OSError) as observed:
                    self.observer(SimpleNamespace(root=self.root), self.host, ('unused',), self.root, 0,
                                  SimpleNamespace(guard=lambda: None), held, operation=self.operation)
            self.assertIs(failure, observed.exception)
            self.assert_closed(pair)
        finally:
            held.close()

    def test_raw_argv_cleanup_does_not_add_a_poll_after_successful_wait(self):
        streams = []
        for _ in range(2):
            read_fd, write_fd = os.pipe()
            os.close(write_fd)
            streams.append(os.fdopen(read_fd, 'rb'))
            self.addCleanup(streams[-1].close)
        process = SimpleNamespace(stdout=streams[0], stderr=streams[1], wait=mock.Mock(return_value=0),
                                  poll=mock.Mock(side_effect=AssertionError('unrequested poll')))
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.get_map.return_value = {}
        with mock.patch.object(probe.subprocess, 'Popen', return_value=process), \
                mock.patch.object(probe.selectors, 'DefaultSelector', return_value=selector):
            result = self.probe(['local-public-fixture'], probe.time.monotonic() + 10)
        self.assertTrue(result['complete'])
        self.assertEqual(0, result['returnCode'])
        process.wait.assert_called_once()
        process.poll.assert_not_called()

    def test_foreign_carrier_refusal_preserves_its_private_owner(self):
        admitted = self.route
        self.route = dispatch.Admission(self.root, self.host, str(uuid.uuid4()), self.context, self.ready)
        argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'pass'])
        self.route = admitted
        held = closure._Held()
        try:
            with mock.patch.dict(self.observer.__globals__, {'_admitted': lambda *a, **k: nullcontext(admitted)}), \
                    mock.patch.object(owner.transport, 'build_ssh_argv', return_value=argv), \
                    mock.patch.object(owner.transport, 'popen_ssh') as launch:
                with self.assertRaisesRegex(ValueError, '^program_transport_admission_mismatch$'):
                    self.observer(SimpleNamespace(root=self.root), self.host, ('unused',), self.root, 0,
                             SimpleNamespace(guard=lambda: None), held, operation=self.operation)
                launch.assert_not_called()
            for snapshot in pair:
                snapshot.check()
                self.assertFalse(snapshot._closed)
        finally:
            held.close()


@unittest.skipUnless(os.name == 'posix', 'POSIX private snapshot custody required')
class InlinePlanLifetimeTests(OwnershipCases, unittest.TestCase):
    def test_source_bound_probe_disposes_before_the_source_request_closes(self):
        source = loader.SourceSession(Path(__file__).resolve().parents[1], 'readiness_transport')
        try:
            bound_transport = source.load('ssh_transport')
            bound_automatic = source.load('ssh_automatic_program')
            argv, pair = self.plan([sys.executable, '-I', '-B', '-c', 'print("source-bound")'])
            plan = bound_automatic.PlannedArgv(
                tuple(argv), tuple(argv), str(self.root), self.host, 10,
                'unused-local-fixture', 'unused-local-fixture', uuid.uuid4().hex,
                '0' * 64, (), '0' * 64, None, pair[0], False, None, pair[1])
            bound_argv = bound_transport.BoundInlineArgv(plan)
            result = source.module._bounded(bound_argv, probe.time.monotonic() + 10)
            self.assertTrue(result['complete'])
            self.assertEqual(0, result['returnCode'])
            self.assertEqual(b'source-bound\n', result['stdout'])
            self.assert_closed(pair)
            source.guard()
        finally:
            source.close()

    def test_preserved_unfixed_consumers_fail_the_same_disposal_oracle(self):
        if not red_gate.red_required(self, FIXTURE / 'bounded.before.source',
                                     FIXTURE / 'remote_json.before.source', FIXTURE / 'provenance.json'):
            return

        class Before(OwnershipCases, unittest.TestCase):
            before = True

        result = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromTestCase(Before).run(result)
        self.assertEqual(7, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(4, len(result.failures), result.failures)
        for case, traceback in result.failures:
            self.assertIn('completed consumer retained a private fallback snapshot', traceback)


@unittest.skipUnless(os.name == 'posix', 'POSIX private snapshot custody required')
class RealBinderLifetimeTests(unittest.TestCase):
    def setUp(self):
        lifecycle._Fixture.setUpClass()
        self.addCleanup(lifecycle._Fixture.tearDownClass)
        self.root = lifecycle.F.ROOT

    def exercise(self, drift):
        source = lifecycle._Fixture.loader.SourceSession(self.root / 'agent_tools', 'ssh_transport')
        try:
            automatic = source.load('ssh_automatic_program')
            bound_transport = source.load('ssh_transport')
            config = bound_transport.load_config(self.root)
            plan = automatic.bind(config, 'inner', 10,
                                  ('python3', '-I', '-B', '-c', 'print("PUBLIC")'),
                                  'ssh', 'ssh', ['ssh', 'public'], force_file=True)
            carrier = bound_transport.BoundInlineArgv(plan)
            source.hold_result(carrier)
            owners = [row[0] for row in source._plan_resources]
            self.assertEqual(2, len(owners))
            held_fds = [fd for item in owners for fd in item._fds]
            self.assertTrue(held_fds)
            if drift:
                leaf = self.root / 'agent_tools/ssh_transport.py'
                leaf.write_bytes(leaf.read_bytes() + b'\n# owned source-drift control\n')
                with self.assertRaises(ValueError):
                    bound_transport.close_unused_inline_plan(carrier)
                self.assertTrue(all(not item._closed for item in owners))
            else:
                bound_transport.close_unused_inline_plan(carrier)
                self.assertTrue(all(item._closed for item in owners))
                source.guard()
        finally:
            source.close()
        self.assertTrue(source.closed)
        self.assertTrue(all(item._closed and not item._fds for item in owners))
        for fd in held_fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_actual_binder_releases_registered_snapshots_before_source_close(self):
        self.exercise(False)

    def test_source_drift_refuses_then_canonical_source_owner_disposes(self):
        self.exercise(True)


if __name__ == '__main__':
    unittest.main()
