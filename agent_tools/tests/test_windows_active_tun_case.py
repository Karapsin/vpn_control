"""Pure phase identity controls; no native or prompt authority is exercised."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from uuid import UUID
from agent_tools import windows_active_tun_case as case
from agent_tools.tests.test_windows_uac_decision import ExecuteBase

class PhaseIdentityTests(unittest.TestCase):
    def plan(self):
        return {'scenarioId':case.SCENARIO_ID,'correlationId':str(UUID(int=101)),
                'host':'archlinux','environment':str(UUID(int=202)),
                'bundleHash':'a'*64,'artifactIds':{'bundleManifest':'sha256-'+'a'*64,
                    'scenarioInput':'sha256-'+'b'*64,'targetPackage':'sha256-'+'c'*64}}
    def test_two_stable_distinct_child_correlations(self):
        plan=self.plan();a=case.phase_binding(plan,'seed');b=case.phase_binding(plan,'find-best')
        self.assertEqual(3,len({a['correlationId'],b['correlationId'],plan['correlationId']}))
        for row in (a,b):self.assertEqual(row,case.validate_phase_binding(row,plan,row['correlationId']))
        self.assertEqual(a,case.phase_binding(plan,'seed'))
    def test_phase_and_parent_binding_cannot_be_swapped_or_mutated(self):
        plan=self.plan();value=case.phase_binding(plan,'seed')
        for name,replacement in [('phase','find-best'),('host','other'),('environment',str(UUID(int=303))),
                                 ('parentPlanSha256','d'*64),('parentCorrelationId',str(UUID(int=404)))]:
            row=copy.deepcopy(value);row[name]=replacement
            with self.subTest(name=name):
                with self.assertRaises(ValueError):case.validate_phase_binding(row,plan,value['correlationId'])
        for name in ('host','bundleHash','artifactIds'):
            changed=copy.deepcopy(plan);changed[name]='changed' if name!='artifactIds'else{**plan[name],'targetPackage':'sha256-'+'d'*64}
            with self.subTest(parent=name):
                with self.assertRaises(ValueError):case.validate_phase_binding(value,changed,value['correlationId'])
    def test_foreign_extra_unknown_phase_and_noncanonical_inputs_refuse(self):
        plan=self.plan();value=case.phase_binding(plan,'seed')
        with self.assertRaises(ValueError):case.validate_phase_binding({**value,'extra':True},plan,value['correlationId'])
        with self.assertRaises(ValueError):case.phase_binding(plan,'other')
        with self.assertRaises(ValueError):case.validate_phase_binding(value,plan,case.phase_correlation(plan['correlationId'],'find-best'))
        for bad in ('0'*32,str(UUID(int=0)),plan['correlationId'].replace('-',''),None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):case.phase_correlation(bad,'seed')

@unittest.skipUnless(os.name=='posix','POSIX coordinator alias journal')
class PhaseFileTests(unittest.TestCase):
    plan=PhaseIdentityTests.plan
    def test_create_only_phase_files_repeat_and_conflicts(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp);plan=self.plan();values=case.create_phase_bindings(root,plan)
            self.assertEqual(values,case.create_phase_bindings(root,plan))
            for phase,row in values.items():
                self.assertEqual(row,case.read_phase_binding(root,row['correlationId']))
                self.assertEqual(0o600,(root/'.rag_index'/case._GROUP/(row['correlationId']+'.json')).stat().st_mode&0o777)
            path=root/'.rag_index'/case._GROUP/(values['seed']['correlationId']+'.json')
            path.write_text('{}')
            with self.assertRaises(ValueError):case.create_phase_bindings(root,plan)
    def test_absent_is_read_only_and_unsafe_files_refuse(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp);self.assertIsNone(case.read_phase_binding(root,str(UUID(int=901))))
            self.assertFalse((root/'.rag_index').exists())
            values=case.create_phase_bindings(root,self.plan());row=values['seed']
            path=root/'.rag_index'/case._GROUP/(row['correlationId']+'.json');path.chmod(0o644)
            with self.assertRaises(ValueError):case.read_phase_binding(root,row['correlationId'])
            path.chmod(0o600);path.unlink();path.symlink_to(root/'foreign')
            with self.assertRaises((OSError,ValueError)):case.read_phase_binding(root,row['correlationId'])




class ActiveTunUacTests(ExecuteBase):
    def setUp(self):
        super().setUp()
        from unittest import mock
        from agent_tools import native_scenario_execution as execution
        self.execution = execution
        from agent_tools import windows_uac_decision as decision
        self.decision_module = decision
        self.patch = mock.patch.object(execution, '_SCENARIOS', {*execution._SCENARIOS, case.SCENARIO_ID})
        self.patch.start(); self.addCleanup(self.patch.stop)
        self.root.joinpath('.rag_index').chmod(0o700)
        artifacts = {role: 'sha256-' + marker * 64 for role, marker in
                     (('bundleManifest','a'),('scenarioInput','b'),('targetPackage','c'))}
        self.journal(case.SCENARIO_ID, artifactIds=artifacts)
        from agent_tools.tests.test_windows_uac_decision import CORRELATION
        self.parent = CORRELATION
        self.plan = execution.ScenarioPlan.from_mapping(decision._scenario_record(self.root, self.parent)['plan'])
        self.aliases = case.create_phase_bindings(self.root, self.plan.as_dict())

    def phase_inputs(self, phase):
        return self.inputs(correlationId=case.phase_correlation(self.parent, phase))

    def gates(self, phase, review=False):
        return self.decision_module._gates(self.root, self.phase_inputs(phase), direct=False, review=review)

    def seed_result(self, state='input-ack-only', **changes):
        decision = self.decision_module
        correlation = case.phase_correlation(self.parent, 'seed')
        identity = decision.decision_id(correlation)
        directory = decision._journal_directory(self.root, identity)
        decision._retain_once(directory, 'attempt-0001.intent.json', {'decisionId': identity, 'attempt': 1})
        value = {'state': state, 'promptClosed': True, 'approvalSucceeded': False, 'productOutcomeProved': False,
                 'attempt': 1, 'decisionId': identity, 'correlationId': correlation,
                 'prompt': 'vpn-broker', 'decision': 'approve', 'replayAllowed': False, **changes}
        decision._retain_once(directory, 'attempt-0001.result.json', value)
        return directory

    def test_seed_and_find_best_have_separate_input_owners_and_exact_native_events(self):
        reply, seed = self.gates('seed')
        self.assertIsNone(reply)
        self.assertEqual(seed.correlation, self.parent)
        self.assertEqual(seed.row['value'], 'custom-grant')
        self.seed_result()
        reply, final = self.gates('find-best')
        self.assertIsNone(reply)
        self.assertEqual(final.correlation, self.parent)
        self.assertNotEqual(seed.decision, final.decision)
        self.assertNotEqual(seed.operation, final.operation)
        self.assertEqual(final.row['event'], 'active-tun-find-best-awaiting-input')
        self.assertEqual(final.row['value'], 'find-best-active-tun')
        self.assertEqual(self.packets, [])
        self.assertEqual(self.reads, [])

    def test_absent_seed_blocks_later_input_and_review_before_any_contact(self):
        for review in (False, True):
            with self.subTest(review=review):
                reply, admitted = self.gates('find-best', review)
                self.assertIsNone(admitted)
                self.assertEqual(reply['reason'], 'uac_phase_predecessor_unresolved')
        self.assertEqual(self.packets, [])
        self.assertEqual(self.reads, [])

    def test_unknown_open_and_mismatched_seed_outcomes_never_advance(self):
        changes = ({'state': 'input-outcome-unknown'}, {'promptClosed': False}, {'approvalSucceeded': True},
                   {'productOutcomeProved': True}, {'decisionId': '00000000-0000-4000-8000-000000000001'},
                   {'correlationId': self.parent}, {'replayAllowed': True})
        for change in changes:
            with self.subTest(change=change):
                directory = self.seed_result(**change)
                reply, admitted = self.gates('find-best')
                self.assertIsNone(admitted)
                self.assertEqual(reply['reason'], 'uac_phase_predecessor_unresolved')
                import shutil
                shutil.rmtree(directory)
        self.assertEqual(self.packets, [])
        self.assertEqual(self.reads, [])

    def test_missing_result_and_lost_reply_block_second_phase(self):
        directory = self.seed_result()
        directory.joinpath('attempt-0001.result.json').unlink()
        reply, admitted = self.gates('find-best')
        self.assertIsNone(admitted)
        self.assertEqual(reply['reason'], 'uac_phase_predecessor_unresolved')
        self.assertEqual(self.packets, [])
        self.assertEqual(self.reads, [])

    def test_parent_input_does_not_implicitly_choose_or_advance_a_phase(self):
        reply, admitted = self.decision_module._gates(self.root, self.inputs(), direct=False, review=False)
        self.assertIsNone(admitted)
        self.assertEqual(reply['reason'], 'uac_scenario_not_in_table')
        self.assertEqual(self.packets, [])

    def test_mutated_phase_binding_refuses_without_remote_contact(self):
        path = self.root / '.rag_index' / case._GROUP / (case.phase_correlation(self.parent, 'seed') + '.json')
        value = json.loads(path.read_text()); value['phase'] = 'find-best'; path.write_text(json.dumps(value))
        reply, admitted = self.gates('seed')
        self.assertIsNone(admitted)
        self.assertEqual(reply['reason'], 'uac_scenario_journal_invalid')
        self.assertEqual(self.packets, [])
        self.assertEqual(self.reads, [])

    def test_each_actual_packet_uses_parent_job_but_its_own_decision_identity(self):
        decision = self.decision_module
        identities=[]
        for phase in case.PHASES:
            inputs=self.phase_inputs(phase)
            self.decision=decision.decision_id(inputs['correlationId'])
            self.replies=[self.ack()]
            result=decision.execute(self.root, inputs)
            self.assertEqual(result['state'], 'input-ack-only')
            self.assertEqual(result['correlationId'], inputs['correlationId'])
            self.assertEqual(result['decisionId'], self.decision)
            packet=self.packets[-1]['source']
            self.assertIn(self.parent.encode(), packet)
            self.assertIn(self.decision.encode(), packet)
            identities.append(self.decision)
        self.assertNotEqual(*identities)
        self.assertEqual(len(self.packets), 2)
        self.assert_secret_nowhere()


if __name__ == "__main__":
    unittest.main()
