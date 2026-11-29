"""Offline sibling-grant composition and survivor controls; no native acceptance or external effects."""
from __future__ import annotations

import copy
from pathlib import PureWindowsPath
import types
import unittest
from unittest import mock

from agent_tools import windows_ordinary_dedicated_driver as driver
from agent_tools import windows_runtime_branch_cases as branches
from agent_tools import windows_tun_stages as stages
from agent_tools.tests import test_windows_tun_grant as grant_tests
from agent_tools.tests import test_windows_tun_stages as stage_tests
from agent_tools.tests.test_windows_ordinary_task import DedicatedDispatchPeer, DedicatedParked, DedicatedPinPeer


class SiblingDriverTests(unittest.TestCase):
    OPERATION = grant_tests.DriverGrantTests.OPERATION
    EVIDENCE = grant_tests.DriverGrantTests.EVIDENCE
    grant = grant_tests.DriverGrantTests.grant
    stages = grant_tests.DriverGrantTests.stages
    events = grant_tests.DriverGrantTests.events

    def setUp(self):
        grant_tests.DriverGrantTests.setUp(self)
        patcher = mock.patch.object(driver, '__file__', str(DedicatedDispatchPeer.SOURCE_ROOT / 'windows_ordinary_dedicated_driver.py'))
        patcher.start(); self.addCleanup(patcher.stop)
        self.grant(variant='sibling-grant')
        owner = self.owner
        owner.raw_limit = 8 * 1024 * 1024
        inputs = owner.inputs
        path = owner.source('windows_runtime_branch_cases.py', 'agent_tools/windows_runtime_branch_cases.py')
        inputs['modules']['branches'] = path
        inputs['branch'] = {
            'schemaVersion': 1, 'fixtureRuntimeToolPath': str(owner.SOURCE_ROOT / 'sing-box.exe'),
            'runtimeSha256': 'b' * 64,
            'listenerScriptPath': owner.source('windows_runtime_tcp_listeners.ps1', 'agent_tools/windows_runtime_tcp_listeners.ps1'),
            'powerShellPath': r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
            'trafficWorkerPath': owner.source('windows_lifecycle_traffic_worker.py', 'agent_tools/windows_lifecycle_traffic_worker.py'),
            'trafficInputPath': str(owner.SOURCE_ROOT / 'traffic-input.json'),
            'installedAdmissionArtifactId': inputs['runtime']['installedAdmissionArtifactId'],
            'ordinaryContextArtifactId': inputs['runtime']['ordinaryContextArtifactId']}
        for key in ('fixtureRuntimeToolPath', 'powerShellPath', 'trafficInputPath'):
            value = inputs['branch'][key]
            owner.by_path[value.casefold()] = DedicatedPinPeer(value, b'inert native peer')
        owner.by_path[inputs['branch']['fixtureRuntimeToolPath'].casefold()].record['sha256'] = 'b' * 64
        serve = self.state['serve']; serve.terminal = None
        wait = serve.wait
        def wait_serve():
            serve.terminal = wait(); return serve.terminal
        serve.wait = wait_serve
        self.sibling = types.SimpleNamespace(label='owned-sibling-proxy-runtime', terminal=None)
        self.survivor_error = None
        def start(*args):
            owner.calls.append('sibling-start')
            sibling = {'child': self.sibling, 'stopAttempted': False}
            owner.runtime_case_sibling = sibling
            owner.children.append(self.sibling)
            return sibling
        def before(*args):
            owner.calls.append('sibling-before-off')
        def after(*args):
            owner.calls.append('sibling-after-off')
            if self.survivor_error:
                raise AssertionError(self.survivor_error)
        def close(*args):
            owner.calls.append('sibling-close')
            owner.runtime_case_sibling['stopAttempted'] = True
            self.sibling.terminal = {'exitCode': branches.SIBLING_EXIT, 'eof': {'stdout': True, 'stderr': True}}
        owner.modules[path] = types.SimpleNamespace(start_sibling=start, before_scoped_off=before, after_scoped_off=after,
            close_sibling=close, close_fixture_files_after_off=lambda *_: owner.calls.append('sibling-files-close'))
        owner.harness({'LIFECYCLE_INPUTS': inputs, 'SYSTEM_COLLECTOR_CLOSE_HOLD': self.hold_inputs})

    def test_sibling_lifetime_spans_the_baseline_and_exact_off_before_owned_cleanup(self):
        try:
            result = driver.run(self.owner, 'windows-proxy-lifecycle')
        except ValueError as error:
            self.fail('sibling branch refused: ' + str(error))
        self.assertEqual(0, result)
        order = ['sibling-start', 'arm', ('tun-begin', 'sibling-grant'), 'tun-traffic', 'sibling-before-off', 'tun-off',
                 'sibling-after-off', 'sibling-close', 'sibling-files-close', 'tun-closing', 'stop-fixture', 'wait-release']
        self.assertEqual(order, [call for call in self.owner.calls if call in order])
        self.assertEqual('released', self.owner.caller_collection_hold.state)
        self.assertEqual(branches.SIBLING_EXIT, self.sibling.terminal['exitCode'])

    def test_failed_survivor_proof_parks_with_the_original_collector_and_sibling_kept(self):
        self.survivor_error = 'scoped-off-replaced-owned-sibling-generation'
        with self.assertRaisesRegex(DedicatedParked, '^dedicated-tun-failure-with-original-collector-hold$'):
            driver.run(self.owner, 'windows-proxy-lifecycle')
        self.assertIn('tun-off', self.owner.calls)
        for forbidden in ('sibling-close', 'sibling-files-close', 'tun-closing', 'stop-fixture', 'wait-release'):
            self.assertNotIn(forbidden, self.owner.calls)
        self.assertFalse(self.owner.runtime_case_sibling['stopAttempted'])
        self.assertIsNone(self.sibling.terminal)
        self.assertIs(self.owner.caller_collection_hold, self.owner.parked['originalHold'])

    def test_cancelled_approval_cleans_the_owned_sibling_after_proxy_off_and_never_claims_survival(self):
        owner = self.owner
        owner.modules[owner.inputs['modules']['tun']] = self.stages(cancelled=True)
        self.assertEqual(1, driver.run(owner, 'windows-proxy-lifecycle'))
        self.assertIn('sibling-close', owner.calls)
        off = next(call for call in owner.calls if isinstance(call, tuple) and call[0] == 'off-actors')
        self.assertLess(owner.calls.index(off), owner.calls.index('sibling-close'))
        self.assertNotIn('sibling-before-off', owner.calls)
        self.assertNotIn('sibling-after-off', owner.calls)
        self.assertNotIn('wait-release', owner.calls)
        self.assertIsNone(owner.caller_collection_hold)

    def test_branch_inputs_are_required_and_remain_bound_to_the_same_runtime(self):
        for key in ('branch', 'installedAdmissionArtifactId', 'ordinaryContextArtifactId', 'runtimeSha256'):
            with self.subTest(key=key):
                value = copy.deepcopy(self.owner.inputs)
                if key == 'branch': value.pop(key)
                else: value['branch'][key] = 'foreign'
                with self.assertRaises(ValueError): driver.lifecycle_inputs(self.owner, value)
        self.assertNotIn('sibling-start', self.owner.calls)


class SiblingStageTests(stage_tests.StageWorld):
    def test_the_sibling_grant_is_a_sampled_restart_with_the_owned_sibling_in_its_baseline(self):
        lease = self.begin(self.inputs('sibling-grant'))
        self.assertEqual([88], lease['baseline']['runtimes'])
        self.assertEqual('Owned B', lease['inputs']['pendingLocation'])
        self.assertIn('sibling-grant', stages.GRANTS)
        self.assertIn('sibling-grant', stages.SAMPLED)
        self.assertTrue(self.owner.tun_operation_requested)
        self.assertTrue(any(args[:1] == ('--async',) for args in self.calls))


class SiblingSurvivorTests(unittest.TestCase):
    """Execute the real witness/oracle bodies against inert, explicit process and traffic observations."""
    def setUp(self):
        self.events = []
        self.owner = types.SimpleNamespace(event=lambda *row: self.events.append(row))
        self.actor = {'pid': 201, 'creationFileTime': 301, 'image': r'C:\owned\sing-box.exe',
                      'sha256': 'a' * 64, 'sid': 'ordinary-fixture', 'sessionId': 2}
        self.sibling = {'child': object(), 'stopAttempted': False, 'actor': dict(self.actor), 'port': 4141}
        self.owner.runtime_case_sibling = self.sibling
        self.state = {'workspace': 'owned-workspace', 'identity': 'owned-controller'}
        self.lease = {'state': self.state, 'inputs': {'variant': 'sibling-grant'}, 'finished': True,
                      'nativeReady': {'stage': 'ready'}, 'accepted': {'operationId': 'owned-operation'}}
        self.owner.tun_operation_leases = [self.lease]
        self.inputs = {'peer': 'held-nine-field-inputs'}
        self.runtime = types.SimpleNamespace(result=lambda *_: {'data': {'runtimeRunning': False}})
        self.actors = [dict(self.actor)] * 8
        self.trace = []
        def actor(*_):
            self.trace.append('actor')
            value = self.actors.pop(0)
            if isinstance(value, Exception): raise value
            return value
        def probe(*_):
            self.trace.append('traffic'); return [{'kind': 'sample'}] * 4 + [{'kind': 'terminal'}]
        for patcher in (mock.patch.object(branches, 'inputs_guard'), mock.patch.object(branches, 'actor_of_child', actor),
                        mock.patch.object(branches, 'probe', probe)):
            patcher.start(); self.addCleanup(patcher.stop)

    def before(self):
        return branches.before_scoped_off(self.owner, self.state, self.inputs, object(), self.sibling, self.lease)

    def after(self):
        return branches.after_scoped_off(self.owner, self.state, self.inputs, self.runtime, object(), self.sibling, self.lease)

    def off(self):
        self.lease.update(offRequested=True, offFinished=True, offRequestedFileTime=400)

    def test_live_same_generation_and_traffic_are_observed_after_the_exact_off(self):
        self.before(); self.off()
        self.assertEqual(self.actor, self.after())
        self.assertEqual(['actor', 'actor', 'traffic', 'actor'], self.trace)
        kind, value = self.events[-1]
        self.assertEqual('scoped-tun-exact-off-sibling-survives', kind)
        self.assertIs(True, value['siblingSurvivalObserved'])
        self.assertIs(True, value['originalSiblingCleanupStillRequired'])
        self.assertFalse(self.sibling['stopAttempted'])
        with self.assertRaisesRegex(AssertionError, 'scoped-off-sibling-original-witness'): self.after()

    def test_same_pid_replacement_or_sibling_exit_never_reaches_traffic_or_a_survival_claim(self):
        self.before(); self.off()
        for value in ({**self.actor, 'creationFileTime': 302}, AssertionError('original-sibling-not-live-or-ordinary')):
            with self.subTest(value=value):
                self.actors = [value]
                with self.assertRaises(AssertionError): self.after()
                self.assertFalse(self.lease['siblingOffWitness']['survivalObserved'])
        self.assertNotIn('traffic', self.trace)
        self.assertFalse(any(row[0] == 'scoped-tun-exact-off-sibling-survives' for row in self.events))

    def test_a_sibling_that_changes_during_the_traffic_window_fails_without_a_claim(self):
        self.before(); self.off()
        self.actors = [dict(self.actor), {**self.actor, 'pid': 202}]
        with self.assertRaisesRegex(AssertionError, 'scoped-off-sibling-changed-after-traffic'): self.after()
        self.assertIn('traffic', self.trace)
        self.assertFalse(self.lease['siblingOffWitness']['survivalObserved'])

    def test_no_exact_off_or_original_witness_means_no_survivor_observation(self):
        self.before()
        with self.assertRaisesRegex(AssertionError, 'scoped-off-sibling-original-witness'): self.after()
        self.off(); self.lease.pop('siblingOffWitness')
        with self.assertRaisesRegex(AssertionError, 'scoped-off-sibling-original-witness'): self.after()
        self.assertNotIn('traffic', self.trace)

    def test_an_equal_but_unowned_lease_never_proves_the_original_sibling(self):
        self.owner.tun_operation_leases = [dict(self.lease)]
        with self.assertRaisesRegex(AssertionError, 'scoped-off-original-sibling-window'): self.before()
        self.assertEqual([], self.trace)

    def test_other_grants_do_not_get_a_sibling_witness(self):
        self.lease['inputs']['variant'] = 'restart-grant'
        with self.assertRaisesRegex(AssertionError, 'scoped-off-original-sibling-window'): self.before()
        self.assertEqual([], self.trace)


if __name__ == '__main__':
    unittest.main()
