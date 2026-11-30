"""Static consumer checks against the separately qualified proposed Kotlin row API.

Whole real pre/post bodies execute over declared public/native peers, never a guest.
These checks neither implement that API on canonical source nor claim native proof.
"""
import copy
import hashlib
import importlib.machinery
import importlib.util
from pathlib import Path
import os
import subprocess
import sys
import json
import types
import unittest
from unittest import mock
from agent_tools import windows_autostart_reboot as auto
from agent_tools import windows_postboot_action as post
from agent_tools import windows_preboot_action as pre
from agent_tools import windows_postboot_source_roles as roles
from agent_tools.tests import test_windows_reboot_actions as world
from agent_tools.tests.test_windows_reboot_actions import WorldCase, Pin
from agent_tools.tests.workspace_reader_peer import entry, BASE_TICKS


class WholeOffConfigurationTests(WorldCase):
    def post(self, owner):
        return post.run_postboot(owner, owner.config, roles)

    def assert_refused(self, change):
        owner = self.after_reboot('explicit-off')
        change(owner)
        trace_start=len(owner.world.trace)
        with self.assertRaises((AssertionError, ValueError)):
            self.post(owner)
        self.assertFalse(any(kind == 'whole-postboot-action-ready-for-finish' for kind, _ in owner.events))
        # No public off may be used to conceal an incorrect remembered flag.
        calls = [tail for label,tail in owner.world.trace[trace_start:] if label == 'public-cli']
        self.assertEqual([], [tail for tail in calls if tail[-1:] == ('off',) and owner.children])
        return owner

    def test_lost_selected_location_refuses_the_actual_whole_post(self):
        self.assert_refused(lambda owner: setattr(owner.world,'selected_name',None))

    def test_wrong_selected_location_refuses_the_actual_whole_post(self):
        def change(owner):
            owner.world.locations.append({'id':'synthetic-other','name':'Other location'})
            owner.world.selected_name='Other location'
        self.assert_refused(change)

    def test_wrong_configured_mode_refuses_the_actual_whole_post(self):
        self.assert_refused(lambda owner: setattr(owner.world,'configured_mode','vpn'))

    def test_false_resume_with_persisted_running_true_refuses_the_actual_pre(self):
        owner=self.owner('explicit-off')
        persist=owner.world.persist
        def corrupted_write():
            persist()
            if owner.world.intent is False:
                current=owner.workspace_peer.files['primary']
                raw=json.loads(current['raw']);raw['persisted_state']['is_vpn_running']=True
                current['raw']=json.dumps(raw).encode()
        owner.world.persist=corrupted_write
        with self.assertRaises((AssertionError,ValueError)):
            pre.run_preboot(owner,owner.config,roles,post)

    def test_false_resume_with_persisted_running_true_refuses_the_actual_post(self):
        def change(owner):
            raw={'format':1,'resume_connection_on_launch':False,'persisted_state':{'is_vpn_running':True}}
            owner.workspace_peer.files['primary']=entry(json.dumps(raw).encode(),ticks=BASE_TICKS+1000000000,index=500)
        self.assert_refused(change)

    def test_false_resume_with_persisted_running_true_string_refuses(self):
        def change(owner):
            raw={'format':1,'resume_connection_on_launch':False,'persisted_state':{'is_vpn_running':'true'}}
            owner.workspace_peer.files['primary']=entry(json.dumps(raw).encode(),ticks=BASE_TICKS+1000000000,index=500)
        self.assert_refused(change)

    def test_ambiguous_persisted_running_scalar_refuses(self):
        def change(owner):
            raw={'format':1,'resume_connection_on_launch':False,'persisted_state':{'is_vpn_running':'unknown'}}
            owner.workspace_peer.files['primary']=entry(json.dumps(raw).encode(),ticks=BASE_TICKS+1000000000,index=500)
        self.assert_refused(change)

    def test_missing_persisted_running_uses_documented_false_default_metadata(self):
        owner=self.after_reboot('explicit-off')
        raw={'format':1,'resume_connection_on_launch':False,'persisted_state':{}}
        owner.workspace_peer.files['primary']=entry(json.dumps(raw).encode(),ticks=BASE_TICKS+1000000000,index=500)
        self.assertEqual(0,self.post(owner))
        observation=next(v for k,v in owner.events if k=='postboot-startup-off-intent-observed')
        self.assertEqual(2,observation['schemaVersion'])
        self.assertIs(False,observation['persistedIsVpnRunning'])
        self.assertEqual('missing-default',observation['selectedCandidate']['persistedIsVpnRunningSource'])

    def test_true_persisted_primary_intent_refuses_before_cleanup_off(self):
        def change(owner):
            owner.workspace_peer.files['primary']=entry(b'{"format":1,"resume_connection_on_launch":true}',ticks=BASE_TICKS+1000000000,index=500)
        self.assert_refused(change)

    def test_missing_persisted_flag_cannot_be_inferred_false(self):
        self.assert_refused(lambda owner: owner.workspace_peer.files.update(primary=entry(b'{"format":1}',ticks=BASE_TICKS+1000000000,index=500)))

    def test_newer_true_recovery_refuses_despite_false_primary(self):
        self.assert_refused(lambda owner: owner.workspace_peer.files.update(recovery=entry(b'{"format":1,"resume_connection_on_launch":true}',ticks=BASE_TICKS+1000000000,index=501)))

    def test_unused_conditional_field_shapes_cannot_create_false_fallback(self):
        roots=[{'format':1,'resume_connection_on_launch':True,'persisted_state':{'validation_settings':{'test_url':'https://fixture.invalid','secondary_url':[]}}},
               {'format':1,'resume_connection_on_launch':True,'persisted_state':{'dns_mode':'AUTOMATIC_SECURE','custom_dns':[]}},
               {'format':1,'resume_connection_on_launch':True,'locations':[{'auto_selectable':True,'is_valid':[]}]}]
        for latest in roots:
            with self.subTest(latest=latest):
                self.assert_refused(lambda owner: owner.workspace_peer.files.update(recovery=entry(json.dumps(latest).encode(),ticks=BASE_TICKS+1000000000,index=501)))

    def test_nested_stats_shape_cannot_mask_older_true_intent(self):
        for key,content in [('profile_traffic_totals_json','[{"profile_key":[]}]'),
                            ('latency_history_json','[{"detail":[]}]'),
                            ('connection_log_json','[{"message":[]}]')]:
            with self.subTest(key=key):
                def change(owner):
                    owner.workspace_peer.files['primary']=entry(b'{"format":1,"resume_connection_on_launch":true}',ticks=BASE_TICKS,index=500)
                    latest={'format':1,'resume_connection_on_launch':False,'persisted_state':{key:content}}
                    owner.workspace_peer.files['recovery']=entry(json.dumps(latest).encode(),ticks=BASE_TICKS+1000000000,index=501)
                self.assert_refused(change)

    def test_unknown_alternate_absence_never_counts_as_absent(self):
        self.assert_refused(lambda owner: owner.workspace_peer.open_errors.update(recovery=5))

    def test_newer_false_recovery_is_authoritative_over_true_primary(self):
        owner=self.after_reboot('explicit-off')
        owner.workspace_peer.files['primary']=entry(b'{"format":1,"resume_connection_on_launch":true}',ticks=BASE_TICKS,index=500)
        owner.workspace_peer.files['recovery']=entry(b'{"format":1,"resume_connection_on_launch":false}',ticks=BASE_TICKS+1000000000,index=501)
        self.assertEqual(0,self.post(owner))
        observation=next(v for k,v in owner.events if k=='postboot-startup-off-intent-observed')
        self.assertEqual('recovery',observation['selectedCandidate']['name'])

    def test_known_unreadable_newer_recovery_falls_back_to_readable_false_primary(self):
        owner=self.after_reboot('explicit-off')
        owner.workspace_peer.files['recovery']=entry(b'{"format":2,"resume_connection_on_launch":true}',ticks=BASE_TICKS+1000000000,index=501)
        self.assertEqual(0,self.post(owner))
        observation=next(v for k,v in owner.events if k=='postboot-startup-off-intent-observed')
        self.assertEqual('primary',observation['selectedCandidate']['name'])
        self.assertEqual('unreadable',observation['candidates'][1]['state'])

    def test_unchanged_off_selection_is_joined_across_salted_owner_ids(self):
        owner=self.after_reboot('explicit-off')
        checkpoint=json.loads(owner.by_path[owner.config['checkpointPath'].casefold()].raw)['value']
        self.assertEqual(4,checkpoint['schemaVersion'])
        prior=checkpoint['offConfiguration'];self.assertEqual('Owned Reboot',prior['selectedLocationName'])
        self.assertIsNone(checkpoint['activeLocationName']);self.assertIsNone(checkpoint['activeMode'])
        self.assertNotEqual(prior['selectedLocationId'],owner.world.status()['selectedLocationId'])
        self.assertEqual(0,self.post(owner))
        kinds=[k for k,_ in owner.events]
        self.assertLess(kinds.index('postboot-startup-off-intent-observed'),kinds.index('autostart-closing-off-observed'))
        observation=next(v for k,v in owner.events if k=='whole-postboot-startup-observed')
        self.assertEqual(4,observation['join']['schemaVersion'])
        self.assertEqual({},owner.world.processes)

    def test_schema1_intent_cannot_be_promoted_in_a_new_off_checkpoint(self):
        owner=self.after_reboot('explicit-off');path=owner.config['checkpointPath'];pin=owner.by_path[path.casefold()]
        record=json.loads(pin.raw);record['value']['offConfiguration']['persistedIntent']['schemaVersion']=1
        owner.by_path[path.casefold()]=Pin(path,json.dumps(record).encode())
        with self.assertRaisesRegex(AssertionError,'explicit-off-selected-mode-and-persisted-intent'):
            self.post(owner)

    def test_schema3_historical_off_checkpoint_cannot_claim_new_observations(self):
        owner=self.after_reboot('explicit-off');path=owner.config['checkpointPath'];pin=owner.by_path[path.casefold()]
        record=json.loads(pin.raw);record['value']['schemaVersion']=3;record['value'].pop('offConfiguration')
        owner.by_path[path.casefold()]=Pin(path,json.dumps(record).encode())
        with self.assertRaisesRegex(ValueError,'original-reboot-checkpoint-schema'):self.post(owner)


class SelectedReadbackTests(unittest.TestCase):
    def status(self, selected='old-salted-id', mode='proxy-only'):
        return {'code':'OK','final':True,'controllerId':'owner','configurationRevision':7,'restartRequired':False,
                'data':{'runtimeRunning':False,'runtimeId':None,'runtimeStartedAt':None,'activeLocationId':None,'activeMode':None,
                        'selectedLocationId':selected,'configuredMode':mode}}

    def read(self, *, rows=None, listed_change=None, closing_change=None, initial=None):
        initial=self.status() if initial is None else initial
        listed={'code':'OK','final':True,'controllerId':'owner','configurationRevision':7,'data':{'locations':rows if rows is not None else [{'index':1,'name':'Owned Reboot','id':'old-salted-id'}]}}
        closing=self.status()
        if listed_change:listed.update(listed_change)
        if closing_change:closing.update(closing_change)
        with mock.patch.object(auto,'public',side_effect=[listed,closing]):
            return auto.selected_configuration(types.SimpleNamespace(),{'workspace':r'C:\owned','identity':'owner'},initial)

    def test_reviewed_id_null_rows_join_only_the_unique_selected_id(self):
        rows=[{'index':1,'name':'Owned Reboot','id':None},{'index':2,'name':'Owned Reboot','id':'other-salt'},
              {'index':3,'name':'Owned Reboot','id':'old-salted-id'}]
        self.assertEqual('old-salted-id',self.read(rows=rows)['selectedLocationId'])

    def test_missing_null_foreign_and_ambiguous_selected_ids_refuse(self):
        cases=[[],[{'index':1,'name':'Owned Reboot'}],[{'index':1,'name':'Owned Reboot','id':None}],
               [{'index':1,'name':'Owned Reboot','id':'foreign'}],
               [{'index':1,'name':'A','id':'old-salted-id'},{'index':2,'name':'B','id':'old-salted-id'}]]
        for rows in cases:
            with self.subTest(rows=rows),self.assertRaisesRegex(AssertionError,'off-selected-unique-id-name'):self.read(rows=rows)

    def test_mixed_controller_and_revision_reads_refuse(self):
        for change in ({'controllerId':'other'},{'configurationRevision':8},{'configurationRevision':True}):
            with self.subTest(change=change),self.assertRaisesRegex(AssertionError,'off-selected-same-controller-revision'):
                self.read(listed_change=change)
        for change in ({'controllerId':'other'},{'configurationRevision':8},{'data':dict(self.status()['data'],runtimeRunning=True,activeMode='proxy-only')},{'data':{k:v for k,v in self.status()['data'].items() if k!='activeMode'}}):
            with self.subTest(closing=change),self.assertRaisesRegex(AssertionError,'off-selected-same-controller-revision'):
                self.read(closing_change=change)

    def test_lost_selection_and_noninteger_revision_refuse(self):
        for initial in (self.status(selected=None),dict(self.status(),configurationRevision=True)):
            with self.subTest(initial=initial),self.assertRaises(AssertionError):self.read(initial=initial)


_CAUSAL_NAMES = (
    'test_lost_selected_location_refuses_the_actual_whole_post',
    'test_wrong_selected_location_refuses_the_actual_whole_post',
    'test_wrong_configured_mode_refuses_the_actual_whole_post',
    'test_true_persisted_primary_intent_refuses_before_cleanup_off',
    'test_missing_persisted_flag_cannot_be_inferred_false',
    'test_newer_true_recovery_refuses_despite_false_primary',
    'test_unknown_alternate_absence_never_counts_as_absent',
)


def _beforeimage_red(or_semantics=False):
    """Run exactly the same seven desired refusals on complete original consumers."""
    fixture=Path(__file__).parent/'fixtures/windows_explicit_off_configuration'
    if or_semantics:fixture=fixture/'effective-or'
    metadata=json.loads((fixture/'provenance.json').read_text())['sources']
    modules={}
    for leaf,record in metadata.items():
        path=fixture/record['beforeimage'];raw=path.read_bytes()
        if len(raw)!=record['sizeBytes'] or hashlib.sha256(raw).hexdigest()!=record['sha256']:
            raise AssertionError('preserved original consumer bytes differ')
        name='preserved_explicit_off_'+leaf.removesuffix('.py')
        loader=importlib.machinery.SourceFileLoader(name,str(path))
        spec=importlib.util.spec_from_loader(name,loader)
        module=importlib.util.module_from_spec(spec);loader.exec_module(module);modules[leaf]=module
    old_auto,old_pre,old_post=[modules[leaf] for leaf in
        ('windows_autostart_reboot.py','windows_preboot_action.py','windows_postboot_action.py')]
    current=sys.modules[__name__]
    with mock.patch.object(world,'autostart',old_auto),mock.patch.object(world,'preboot',old_pre), \
         mock.patch.object(world,'postboot',old_post),mock.patch.object(current,'post',old_post),mock.patch.object(current,'pre',old_pre):
        names=('test_false_resume_with_persisted_running_true_refuses_the_actual_pre','test_false_resume_with_persisted_running_true_refuses_the_actual_post','test_false_resume_with_persisted_running_true_string_refuses','test_ambiguous_persisted_running_scalar_refuses') if or_semantics else _CAUSAL_NAMES
        suite=unittest.TestSuite(WholeOffConfigurationTests(name) for name in names)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),
                      'skips':len(result.skipped),'source':'complete preserved original consumers'}))
    return 1 if result.failures and not result.errors else 2


class CausalOriginalConsumerTests(unittest.TestCase):
    def test_flag_only_combined_observer_is_red_on_effective_launch_or(self):
        root=Path(__file__).resolve().parents[2]
        result=subprocess.run([sys.executable,'-B',str(Path(__file__)),'--before-or-red'],cwd=root,
            env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(root)),capture_output=True,text=True,timeout=30)
        self.assertEqual(1,result.returncode,result.stdout+result.stderr)
        self.assertEqual({'tests':4,'failures':4,'errors':0,'skips':0,'source':'complete preserved original consumers'},json.loads(result.stdout.splitlines()[-1]),result.stderr)

    def test_same_whole_action_oracles_are_red_on_preserved_consumers(self):
        root=Path(__file__).resolve().parents[2]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(root))
        result=subprocess.run([sys.executable,'-B',str(Path(__file__)),'--beforeimage-red'],cwd=root,env=env,
                              capture_output=True,text=True,timeout=30)
        self.assertEqual(1,result.returncode,result.stdout+result.stderr)
        summary=json.loads(result.stdout.splitlines()[-1])
        self.assertEqual({'tests':7,'failures':7,'errors':0,'skips':0,
                          'source':'complete preserved original consumers'},summary,result.stderr)
        self.assertEqual(7,result.stderr.count('not raised'),result.stderr)


if __name__=='__main__':
    if sys.argv[1:]==['--beforeimage-red']:raise SystemExit(_beforeimage_red())
    if sys.argv[1:]==['--before-or-red']:raise SystemExit(_beforeimage_red(True))
    unittest.main()
