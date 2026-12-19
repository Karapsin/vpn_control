"""Actual UAC review/execute builders keep parent context and authenticated child input identities.

No guest/host/native action: the existing inert transport and synthetic credential
fixtures remain the only boundary. The original review failed before that transport.
"""
from contextlib import contextmanager
import ast
import copy
import re
import hashlib
import inspect
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock
import uuid

from agent_tools import windows_uac_decision as decision
from agent_tools import windows_active_tun_case as active
from agent_tools.tests import test_windows_active_tun_case as support
from agent_tools.tests import test_windows_uac_decision as world

SUBJECT = decision
FIXTURE = Path(__file__).with_name('fixtures') / 'windows_active_tun_uac_identity'


@contextmanager
def before_module():
    path = FIXTURE / 'windows_uac_decision.before.source'
    raw = path.read_bytes()
    provenance = json.loads((FIXTURE / 'provenance.json').read_text())
    if hashlib.sha256(raw).hexdigest() != provenance['sourceSha256'] or len(raw) != provenance['bytes']:
        raise ValueError('active_uac_beforeimage_changed')
    name = 'agent_tools._active_uac_before_' + uuid.uuid4().hex
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = 'agent_tools'
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
        yield module
    finally:
        sys.modules.pop(name, None)


class PhaseProgramIdentityTests(support.ActiveTunUacTests):
    def setUp(self):
        super().setUp()
        self.decision_module = SUBJECT

    def review_phase(self, phase, subject=None):
        module = SUBJECT if subject is None else subject
        if phase == 'find-best':
            self.seed_result()
        inputs = self.phase_inputs(phase)
        review = module.review_id(inputs['correlationId'])
        self.replies = [world.review_terminal(operationId=review)]
        with mock.patch.object(module, 'SecretFile', side_effect=AssertionError('review opens no credential')):
            result = module.review(self.root, inputs)
        self.assertEqual('review-frame-retained', result['state'], result)
        self.assertEqual(inputs['correlationId'], result['correlationId'])
        packet = self.packets[-1]['source']
        self.assertEqual(self.parent, world.packet_binding(packet, 'UAC_SCENARIO_OPERATION'))
        self.assertEqual(module.decision_id(inputs['correlationId']), world.packet_binding(packet, 'UAC_DECISION_ID'))
        self.assertEqual(world.CONTEXT, world.packet_binding(packet, 'UAC_CONTEXT'))
        expected = module._ACTIVE_TUN_PHASE_ROWS[phase]
        self.assertEqual(expected, world.packet_binding(packet, 'UAC_ROW'))
        self.assertEqual([], self.packets[-1]['options'].get('input') or [])
        self.assert_secret_nowhere()
        return result

    def test_only_exact_live_seed_broker_may_precede_replacement_consent(self):
        row = SUBJECT._ACTIVE_TUN_PHASE_ROWS['find-best']
        actor = dict(pid=123, birth="134368653080000000", sessionId=2, sid=world.ADMIN,
                     image=r"C:\fixture\vpn-control-vpn-broker.exe", sha256='b' * 64)
        event = dict(name='event-000220-active-tun-find-best-awaiting-input.json', operationId=self.parent,
                     value=row['value'], variant=row['value'], seed=actor, live=actor)
        scope = dict(UAC_CONTEXT=world.CONTEXT, UAC_ROW=row, UAC_SCENARIO_OPERATION=self.parent,
                     UAC_PROMPT_AGE=90, re=re)
        valid = world.census(events=[event], helpers=1)
        with before_module() as original, mock.patch.dict(vars(original), scope):
            with self.assertRaisesRegex(ValueError, 'instance_uac_helper_present'):
                original._uac_census(valid, world.FRESH)
        self.review_phase('find-best')
        packet = self.packets[-1]['source']
        guards = [n for n in ast.parse(packet).body if isinstance(n, ast.FunctionDef)
                  and n.name in {'_uac_census', '_uac_exact_seed'}]
        self.assertEqual(2, len(guards))
        exec(compile(ast.Module(body=guards, type_ignores=[]), 'replacement-census', 'exec'), scope)
        check = scope['_uac_census']
        self.assertEqual(check(valid, world.FRESH)['pid'], world.consent()['pid'])
        for key, wrong in [('pid', 124), ('birth', '134368653080000001'), ('sessionId', 3),
                           ('sid', world.SID), ('image', r'C:\other\vpn-control-vpn-broker.exe'), ('sha256', 'c' * 64)]:
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'instance_uac_helper_present'):
                check(world.census(events=[dict(event, live={**actor, key: wrong})], helpers=1), world.FRESH)
        for changes in (dict(helpers=0), dict(helpers=2), dict(helpers=True),
                        dict(events=[dict(event, seed=None)]), dict(events=[dict(event, live=None)])):
            with self.assertRaisesRegex(ValueError, 'instance_uac_helper_present'):
                check({**valid, **changes}, world.FRESH)

    def test_actual_seed_review_builder_uses_child_ids_and_parent_context(self):
        self.review_phase('seed')

    def test_actual_find_best_review_builder_uses_its_own_child_and_parent_context(self):
        self.review_phase('find-best')

    def test_original_beforeimage_reproduces_native_pre_send_review_refusal(self):
        with before_module() as original:
            inputs = self.phase_inputs('seed')
            with mock.patch.object(original, 'SecretFile', side_effect=AssertionError('no credential')):
                with self.assertRaisesRegex(ValueError, '^windows_uac_action$'):
                    original.review(self.root, inputs)
        self.assertEqual([], self.packets)
        self.assertFalse((self.root / SUBJECT._REVIEWS / SUBJECT.review_id(inputs['correlationId'])).exists())
        self.review_phase('seed')

    def test_actual_execute_builders_keep_both_child_owners_and_parent_native_event(self):
        for phase in active.PHASES:
            inputs = self.phase_inputs(phase)
            self.decision = SUBJECT.decision_id(inputs['correlationId'])
            self.replies = [self.ack()]
            result = SUBJECT.execute(self.root, inputs)
            self.assertEqual(('input-ack-only', inputs['correlationId'], self.decision),
                             (result['state'], result['correlationId'], result['decisionId']))
            packet = self.packets[-1]['source']
            self.assertEqual(self.parent, world.packet_binding(packet, 'UAC_SCENARIO_OPERATION'))
            self.assertEqual(world.CONTEXT, world.packet_binding(packet, 'UAC_CONTEXT'))
            self.assertEqual(SUBJECT._ACTIVE_TUN_PHASE_ROWS[phase], world.packet_binding(packet, 'UAC_ROW'))
        self.assertEqual(2, len(self.packets))
        self.assert_secret_nowhere()

    def test_renderer_refuses_wrong_unbound_or_cross_phase_child_and_parent_plan(self):
        inputs = self.phase_inputs('seed')
        reply, admitted = SUBJECT._gates(self.root, inputs, direct=False, review=True)
        self.assertIsNone(reply)
        options = {'binding': admitted.binding, 'mode': 'uac-review', 'decision': SUBJECT.review_id(inputs['correlationId']),
                   'attempt': 1, 'answer': 'approve', 'prompt': 'vpn-broker', 'row': admitted.row,
                   'context': world.CONTEXT, 'scenario_operation': self.parent,
                   'decision_operation': SUBJECT.decision_id(inputs['correlationId']),
                   'input_correlation': inputs['correlationId'], 'phase_binding': admitted.phase_binding,
                   'parent_plan': admitted.plan.as_dict()}
        wrong_plan = copy.deepcopy(options['parent_plan']);wrong_plan['artifactIds']['targetPackage'] = 'sha256-' + 'd'*64
        wrong_parent = copy.deepcopy(options['parent_plan']);wrong_parent['correlationId'] = str(uuid.UUID(int=9999))
        wrong_binding = copy.deepcopy(options['phase_binding']);wrong_binding['phase'] = 'find-best'
        mutations = [
            {'input_correlation': self.parent},
            {'input_correlation': active.phase_correlation(self.parent, 'find-best')},
            {'phase_binding': None, 'parent_plan': None},
            {'phase_binding': wrong_binding},
            {'parent_plan': wrong_plan},
            {'parent_plan': wrong_parent},
            {'row': SUBJECT._ACTIVE_TUN_PHASE_ROWS['find-best']},
            {'decision': SUBJECT.review_id(self.parent)},
            {'decision_operation': SUBJECT.decision_id(self.parent)},
        ]
        for change in mutations:
            with self.subTest(change=tuple(change)):
                with self.assertRaisesRegex(ValueError, '^windows_uac_action$'):
                    SUBJECT.program(**{**options, **change})
        for change in ({'decision': SUBJECT.decision_id(self.parent)},
                       {'decision': SUBJECT.decision_id(active.phase_correlation(self.parent, 'find-best'))}):
            with self.assertRaisesRegex(ValueError, '^windows_uac_action$'):
                SUBJECT.program(**{**options, 'mode': 'uac-decide', **change})
        self.assertEqual([], self.packets)

    def test_ordinary_review_and_decision_packet_bytes_remain_exact(self):
        common = {'binding': world.binding(), 'attempt': 1, 'answer': 'approve', 'prompt': 'vpn-broker',
                  'row': SUBJECT.ROWS[world.SCENARIO], 'context': world.CONTEXT, 'scenario_operation': self.parent}
        with before_module() as original:
            for mode, identity, extra in [
                ('uac-review', SUBJECT.review_id(self.parent), {'decision_operation': SUBJECT.decision_id(self.parent)}),
                ('uac-decide', SUBJECT.decision_id(self.parent), {'profile': world.profile_value(), 'profile_sha': 'a'*64}),
            ]:
                options = {**common, 'mode': mode, 'decision': identity, **extra}
                expected = original.program(**options)
                if mode == 'uac-review':
                    # Only the pinned consent redraw fix may differ from the archived packet.
                    before = inspect.getsource(original._uac_review_flow).encode()
                    after = inspect.getsource(SUBJECT._uac_review_flow).encode()
                    self.assertEqual('758cf4e536dc18d9775888d68677456531e7056541265b50c76c5a1781c8d568', hashlib.sha256(before).hexdigest())
                    self.assertEqual('c981750aeb2e2c25f84bca80da32b2293c1044ebbce399a182a850b01c307182', hashlib.sha256(after).hexdigest())
                    self.assertEqual(1, expected.count(before))
                    expected = expected.replace(before, after, 1)
                self.assertEqual(expected, SUBJECT.program(**options))
            for phase in active.PHASES:
                child = active.phase_correlation(self.parent, phase)
                options = {**common, 'mode': 'uac-decide', 'decision': SUBJECT.decision_id(child),
                           'row': SUBJECT._ACTIVE_TUN_PHASE_ROWS[phase], 'profile': world.profile_value(), 'profile_sha': 'a'*64}
                expected = original.program(**options)
                if phase == 'find-best':
                    # Restrict the change to the protected seed observation and the helper check.
                    old = world.packet_binding(expected, 'UAC_CENSUS_SCRIPT')
                    new = old.replace('[Console]::WriteLine(', SUBJECT._SEED_BROKER + '[Console]::WriteLine(')
                    expected = (inspect.getsource(SUBJECT._uac_exact_seed) + '\n').encode() + expected.replace(
                        repr(old).encode(), repr(new).encode()).replace(
                        b"need(value['helpers']==0,", b"need(_uac_exact_seed(value,fresh,administrator),")
                    with self.assertRaisesRegex(ValueError, '^windows_uac_action$'):
                        SUBJECT.program(**options)
                self.assertEqual(expected, SUBJECT.program(**options, input_correlation=child,
                                 phase_binding=self.aliases[phase], parent_plan=self.plan.as_dict()))
        self.assertEqual([], self.packets)


def load_tests(loader, tests, pattern):
    # Support's inherited tests are run in their own existing module, not duplicated here.
    return unittest.TestSuite(PhaseProgramIdentityTests(name) for name in sorted(PhaseProgramIdentityTests.__dict__) if name.startswith('test_'))


if __name__ == '__main__':
    unittest.main()
