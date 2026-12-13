"""Actual public recovery dispatch survives the historical Windows setup fence.

Only source/admission and native effects are replaced. The complete current
public function bodies and the actual request validator execute unchanged.
"""
import ast
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

from agent_tools import native_workflow_policy, readiness, tool_action_policy
from agent_tools import windows_vm_epoch_recovery as recovery
from agent_tools import windows_vm_setup_policy as policy


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / 'fixtures/windows_epoch_setup_policy'
ACTION = 'windows-vm-epoch-recovery-start'
INPUTS = {
    'deploymentId': '11111111-1111-4111-8111-111111111111',
    'operationId': '22222222-2222-4222-8222-222222222222',
    'credentialFile': '/owned/runtime/fixture/credential',
}


def before_policy():
    raw = (FIXTURE / 'policy.before.source').read_bytes()
    proof = json.loads((FIXTURE / 'provenance.json').read_bytes())
    if (len(raw) != proof['sourceSize'] or
            hashlib.sha256(raw).hexdigest() != proof['sourceSha256']):
        raise AssertionError('Changed original setup policy')
    module = ModuleType('epoch_setup_policy_before')
    exec(compile(raw, str(FIXTURE / 'policy.before.source'), 'exec'), module.__dict__)
    return module


def public_route(setup_policy=policy, *, outcome=None, admission_error=None, native_error=None):
    path = ROOT / 'agent_tools/mcp_server.py'
    tree = ast.parse(path.read_bytes())
    names = {'vm_workflow', '_vm_workflow_impl', '_vm_workflow_dispatch',
             '_vm_invalid_before_recovery', '_native_fixed_dispatch'}
    nodes = []
    found = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            # Source-custody wrappers are tested by their own suites. This
            # isolated regression executes their exact public routing bodies.
            node.decorator_list = []
            nodes.append(node)
            found.add(node.name)
        elif (isinstance(node, ast.Assign) and
              any(isinstance(target, ast.Name) and target.id == '_WINDOWS_EPOCH_RECOVERY_ACTIONS'
                  for target in node.targets)):
            nodes.append(node)
            found.add('_WINDOWS_EPOCH_RECOVERY_ACTIONS')
    if found != names | {'_WINDOWS_EPOCH_RECOVERY_ACTIONS'} or len(nodes) != len(found):
        raise AssertionError('Incomplete actual public recovery route')
    admissions = []
    native = mock.Mock(side_effect=native_error)
    native.return_value = outcome if outcome is not None else {
        'state': 'vm-running-observed', **{key: INPUTS[key] for key in ('deploymentId', 'operationId')},
        'guestReady': False, 'replayAllowed': False,
    }
    owner = SimpleNamespace(PREFIX=recovery.PREFIX, validate_request=recovery.validate_request,
                            workflow=native, _session=object())

    @contextmanager
    def admit(root, action, inputs):
        admissions.append((root, action, inputs))
        if admission_error is not None:
            raise admission_error
        yield

    modules = {'windows_vm_epoch_recovery': owner, 'readiness': readiness,
               'tool_action_policy': tool_action_policy,
               'readiness_vm_dispatch': SimpleNamespace(admitted_dispatch=admit)}
    namespace = {
        'Any': object, 'REPO_ROOT': ROOT, 'subprocess': subprocess,
        '_agent_module': lambda name: modules[name],
        '_error': lambda tool, message: {'tool': tool, 'ok': False, 'error': message},
        '_native_response': lambda tool, action, result, inputs: result,
        'native_workflow_policy': native_workflow_policy,
        'windows_vm_setup_policy': setup_policy,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return SimpleNamespace(call=namespace['vm_workflow'], batch=namespace['_native_fixed_dispatch'],
                           native=native, owner=owner, admissions=admissions)


class EpochSetupPolicyTests(unittest.TestCase):
    def assert_start_dispatches(self, setup_policy):
        route = public_route(setup_policy)
        inputs = dict(INPUTS)
        result = route.call(ACTION, inputs)
        self.assertEqual('vm-running-observed', result['state'], result)
        self.assertTrue(result['ok'])
        self.assertFalse(result['guestReady'])
        self.assertFalse(result['replayAllowed'])
        self.assertFalse(result['productAction'])
        self.assertEqual('owned-windows-host-epoch-recovery', result['evidenceClass'])
        self.assertEqual([(ROOT, ACTION, inputs)], route.admissions)
        route.native.assert_called_once_with(ROOT, 'start', inputs, source_context=route.owner._session)

    def test_public_epoch_start_reaches_validated_dispatch(self):
        self.assert_start_dispatches(policy)

    def test_preserved_policy_causes_the_same_public_regression(self):
        before = before_policy()
        route = public_route(before)
        result = route.call(ACTION, dict(INPUTS))
        self.assertEqual('historical_windows_profile_retired', result['reason'])
        self.assertFalse(result['nativeActionAllowed'])
        self.assertFalse(result['replayAllowed'])
        self.assertEqual([], route.admissions)
        route.native.assert_not_called()
        with self.assertRaisesRegex(AssertionError, 'historical_windows_profile_retired'):
            self.assert_start_dispatches(before)

    def test_malformed_requests_never_reach_admission_or_native_effects(self):
        malformed = [
            {}, {key: value for key, value in INPUTS.items() if key != 'credentialFile'},
            {**INPUTS, 'operationId': INPUTS['deploymentId']},
            {**INPUTS, 'deploymentId': 'not-a-uuid'},
            {**INPUTS, 'credentialFile': 'invalid\nlocator'},
            *({**INPUTS, key: value} for key, value in (
                ('host', 'foreign'), ('actor', {}), ('program', 'untrusted'),
                ('fixtureRoot', '/foreign'), ('hostBoot', INPUTS['operationId']))),
        ]
        for inputs in malformed:
            with self.subTest(inputs=inputs):
                route = public_route()
                result = route.call(ACTION, inputs)
                self.assertEqual('epoch_recovery_invalid_request', result['reason'])
                self.assertFalse(result['nativeActionAllowed'])
                self.assertFalse(result['replayAllowed'])
                self.assertEqual([], route.admissions)
                route.native.assert_not_called()
        for inputs in (None, [], 'invalid'):
            with self.subTest(inputs=inputs):
                route = public_route()
                result = route.call(ACTION, inputs)
                self.assertFalse(result['ok'])
                self.assertEqual([], route.admissions)
                route.native.assert_not_called()

    def test_published_source_admission_remains_before_native_dispatch(self):
        route = public_route(admission_error=readiness.ReadinessBlocked(
            'unpublished_source', INPUTS['operationId']))
        result = route.call(ACTION, dict(INPUTS))
        self.assertEqual('unpublished_source', result['reason'])
        self.assertFalse(result['ok'])
        self.assertFalse(result['replayAllowed'])
        self.assertEqual(1, len(route.admissions))
        route.native.assert_not_called()

    def test_original_unknown_result_is_preserved_without_replay(self):
        original = {'state': 'unknown', 'reason': 'original_exists_use_status',
                    'operationId': INPUTS['operationId'], 'replayAllowed': False}
        route = public_route(outcome=original)
        result = route.call(ACTION, dict(INPUTS))
        self.assertEqual('original_exists_use_status', result['reason'])
        self.assertEqual(INPUTS['operationId'], result['operationId'])
        self.assertFalse(result['ok'])
        self.assertFalse(result['replayAllowed'])
        self.assertEqual(1, route.native.call_count)

    def test_native_exception_stays_unknown_without_retry(self):
        route = public_route(native_error=OSError('private native detail'))
        result = route.call(ACTION, dict(INPUTS))
        self.assertEqual('epoch_recovery_original_unproved', result['reason'])
        self.assertEqual('unknown', result['state'])
        self.assertFalse(result['replayAllowed'])
        self.assertNotIn('private native detail', str(result))
        self.assertEqual(1, route.native.call_count)

    def test_historical_and_forged_constructor_names_stay_retired(self):
        actions = sorted(policy.RETIRED_SETUP_ACTIONS | policy.RETIRED_UNBOUND_DISCOVERY) + [
            'windows-vm-epoch-recovery-other-start', 'windows-vm-epoch-recovery-start-start',
            'windows-vm-epoch-recovery-rebase', 'windows-msi-public-start',
            'windows-fixture-server-start', 'windows-cp117-source-campaign-start',
        ]
        for action in actions:
            with self.subTest(action=action):
                route = public_route()
                result = route.call(action, {})
                self.assertIn(result['reason'], {
                    'historical_windows_vm_setup_retired', 'historical_windows_profile_retired'})
                self.assertFalse(result['nativeActionAllowed'])
                self.assertFalse(result['replayAllowed'])
                self.assertEqual(result, route.batch('vm', action, {}))
                self.assertEqual([], route.admissions)
                route.native.assert_not_called()

    def test_historical_transfer_phases_remain_retired(self):
        for action, phases in policy.RETIRED_TRANSFER_PHASES.items():
            for phase in phases:
                with self.subTest(action=action, phase=phase):
                    route = public_route()
                    result = route.call(action, {'phase': phase})
                    self.assertEqual('historical_windows_profile_retired', result['reason'])
                    self.assertEqual([], route.admissions)
                    route.native.assert_not_called()

    def test_epoch_recovery_does_not_expand_the_generic_batch_allowlist(self):
        route = public_route()
        with self.assertRaisesRegex(ValueError, 'not allowlisted'):
            route.batch('vm', ACTION, dict(INPUTS))
        self.assertEqual([], route.admissions)
        route.native.assert_not_called()


if __name__ == '__main__':
    unittest.main()
