"""Actual REVIEW route producer and closed reply consumer over public synthetic pixels.

The native refusal lost the route triple already returned by _uac_route. Its actual
key phase stays unknown. These tests cover both possible refusal frontiers; they do
not infer the native phase or replace the required fresh native review after delivery.
"""
import ast
import copy
import hashlib
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from agent_tools import windows_uac_decision as current
from agent_tools.tests import red_gate
from agent_tools.tests import test_windows_uac_decision as harness

FIXTURE=Path(__file__).parent/'fixtures/uac_review_route_diagnostics'
PROVENANCE_SHA='fe2deeee08a475664689a7aa5ee05b5273a87426d8af8eeb2fb7ec86e25fb9fb'
BEFORE_SHA='3e780284f9fbc716dfe42b8f82d0f41617d4cf67764cf052d7f44467f0106cee'

def before_bytes():
    # Capture/authenticate once; compile those same held bytes, never reread after validation.
    provenance=(FIXTURE/'provenance.json').read_bytes();raw=(FIXTURE/'windows_uac_decision.before.source').read_bytes()
    if len(provenance)!=574 or hashlib.sha256(provenance).hexdigest()!=PROVENANCE_SHA:raise ValueError('fixture_provenance_changed')
    value=json.loads(provenance)
    if(value['schemaVersion']!=1 or value['sourceCommit']!='e380758b95067653aa414dbdc7d319f0bfe3809d'
       or value['sourcePath']!='agent_tools/windows_uac_decision.py' or value['beforeSha256']!=BEFORE_SHA
       or type(value['beforeBytes'])is not int or value['beforeBytes']!=150213
       or len(raw)!=value['beforeBytes']or hashlib.sha256(raw).hexdigest()!=BEFORE_SHA):raise ValueError('fixture_source_changed')
    return raw

def original():
    raw=before_bytes();name='agent_tools._review_route_diagnostics_before'
    module=types.ModuleType(name);module.__file__=str(FIXTURE/'windows_uac_decision.before.source');module.__package__='agent_tools'
    sys.modules[name]=module
    try:exec(compile(raw,module.__file__,'exec',dont_inherit=True),module.__dict__)
    except BaseException:sys.modules.pop(name,None);raise
    return module

class RouteDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.decision=original()if os.environ.get('UAC_REVIEW_DIAGNOSTICS_BEFORE')=='1'else current
        self.patch=mock.patch.object(harness,'decision',self.decision);self.patch.start();self.addCleanup(self.patch.stop)
        self.flow=harness.SecondAdministratorRouteFlowTests('runTest');self.flow.setUp();self.addCleanup(self.flow.doCleanups)
        self.inputs={'host':'fixture','environment':harness.MACHINE,'correlationId':harness.CORRELATION,'prompt':'install-helper','decision':'approve'}
        self.route=[str(n)*64 for n in range(1,4)]

    def project(self,reply,route=None):
        return self.decision._project_review(reply,self.decision.review_id(harness.CORRELATION),self.flow.decision,
                                             self.inputs,submitted=True,route=self.route if route is None else route)

    def stopped(self,phase='step-change'):
        if phase=='step-change':del self.flow.transitions[('tiles','down')]
        else:self.flow.transitions[('link','ret')]='elsewhere'
        return self.flow.run_route_review(3)

    def test_actual_route_refusal_retains_exact_navigation_progress_and_public_frame(self):
        reply=self.stopped();public,raw=self.project(reply)
        self.assertEqual(('refused','instance_uac_route_unrecognized'),(public['state'],public.get('reason')))
        diagnostic=public.get('reviewRouteDiagnostic')
        self.assertIsNotNone(diagnostic,'REVIEW route refusal must preserve the actual route triple and public last frame')
        self.assertEqual((3,'down',3,'step-change',False,True),(diagnostic['routeStep'],diagnostic['key'],diagnostic['keysSent'],
                         diagnostic['phase'],diagnostic['promptAnswered'],diagnostic['diagnosticOnly']))
        self.assertEqual(harness.route_frame('tiles'),raw)
        self.assertEqual([['tab'],['ret'],['down']],self.flow.navigation())
        self.assertIsNone(self.flow.secret_from)
        self.assertEqual([],[n for n in self.flow.tree()if '/input.'in n or n.startswith('direct-guest')])
        self.assertFalse(public['replayAllowed']);self.assertTrue(public['diagnosticOnly'])

    def test_step_match_refusal_reports_only_already_sent_keys(self):
        public,raw=self.project(self.stopped('step-match'));d=public['reviewRouteDiagnostic']
        self.assertEqual((3,'down',2,'step-match'),(d['routeStep'],d['key'],d['keysSent'],d['phase']))
        self.assertEqual(harness.route_frame('elsewhere'),raw);self.assertEqual([['tab'],['ret']],self.flow.navigation());self.assertIsNone(self.flow.secret_from)

    def test_first_step_no_match_sends_no_key(self):
        self.flow.state='elsewhere';public,raw=self.project(self.flow.run_route_review(3))
        self.assertEqual((1,0,'step-match'),tuple(public['reviewRouteDiagnostic'][k]for k in ('routeStep','keysSent','phase')))
        self.assertEqual([],self.flow.keys);self.assertEqual(harness.route_frame('elsewhere'),raw)

    def test_diagnostic_status_reads_original_only_and_sends_no_key(self):
        reply=self.stopped();before=list(self.flow.monitor_calls)
        status=self.decision._uac_review_receipts(self.flow.root,self.decision.review_id(harness.CORRELATION))
        self.assertEqual(reply,status);self.assertEqual(before,self.flow.monitor_calls)
        public,raw=self.project(status);self.assertEqual('refused',public['state']);self.assertEqual(harness.route_frame('tiles'),raw)

    def test_diagnostic_never_becomes_a_retained_review_profile_authority(self):
        public,raw=self.project(self.stopped())
        directory=self.flow.root/self.decision._REVIEWS/self.decision.review_id(harness.CORRELATION);directory.mkdir(parents=True,mode=0o700)
        self.decision._retain_once(directory,'attempt-0001.intent.json',{'operationId':public['reviewId'],'attempt':1})
        settled=self.decision._settle_review(directory,1,public,raw)
        self.assertEqual('refused',settled['state']);self.assertIsNone(self.decision._review_known(directory))
        with self.assertRaisesRegex(ValueError,'windows_uac_review_frame_unavailable'):self.decision.retained_review_frame(self.flow.root,harness.CORRELATION)

    def test_closed_diagnostic_and_exact_frame_reject_all_malformed_or_secret_shapes(self):
        reply=self.stopped()
        changes=[{'routeStep':True},{'routeStep':0},{'routeStep':4},{'keysSent':True},{'keysSent':0},{'keysSent':4},
                 {'phase':'step-match'},{'key':'esc'},{'promptAnswered':True},{'diagnosticOnly':False},{'route':['a'*64]},
                 {'frameSha256':'0'*64},{'frameBytes':1},{'width':True},{'height':-1},{'schemaVersion':True},{'secret':'not allowed'}]
        for change in changes:
            with self.subTest(change=change):
                forged=copy.deepcopy(reply);forged['reviewRouteDiagnostic'].update(change)
                public,raw=self.project(forged);self.assertEqual(('unknown',None),(public['state'],raw))
        for change in [{'frame':'not base64'},{'state':'input-ack-only'},{'reason':'instance_uac_field_not_empty'},
                       {'promptAnswered':True},{'secret':'not allowed'},{'attempt':True},{'replayAllowed':True}]:
            with self.subTest(change=change):
                public,raw=self.project({**reply,**change});self.assertEqual(('unknown',None),(public['state'],raw))

    def test_legacy_refusal_remains_exact_and_has_no_frame(self):
        reply={'state':'review-refused','operationId':self.decision.review_id(harness.CORRELATION),'attempt':1,
               'reason':'instance_uac_route_unrecognized','pointerMoved':True,'replayAllowed':False}
        public,raw=self.project(reply);self.assertEqual(('refused',None),(public['state'],raw));self.assertNotIn('reviewRouteDiagnostic',public)

    def test_approve_and_after_first_secret_preserve_suppression(self):
        self.flow.test_the_route_reaches_the_second_administrator_and_types_its_secret_only_there()
        terminal=self.decision._uac_receipts(self.flow.root,self.flow.decision)
        self.assertEqual('input-ack-only',terminal['state']);self.assertNotIn('frame',terminal);self.assertNotIn('reviewRouteDiagnostic',terminal)
        self.assertEqual('input-ack-only',self.decision._project(terminal,self.flow.decision,self.inputs,submitted=True)['state'])
        forged={**terminal,'reviewRouteDiagnostic':{'phase':'after-secret'}}
        self.assertEqual('unknown',self.decision._project(forged,self.flow.decision,self.inputs,submitted=True)['state'])

    def test_decision_and_status_embedded_source_is_byte_identical_to_preserved_before(self):
        before=original()
        for group in ('_DECIDE_SOURCES','_STATUS_SOURCES'):
            self.assertEqual([n.__name__ for n in getattr(before,group)],[n.__name__ for n in getattr(current,group)])
            for old,new in zip(getattr(before,group),getattr(current,group)):
                self.assertEqual(inspect.getsource(old),inspect.getsource(new),new.__name__)
        self.assertEqual(inspect.getsource(before._uac_route),inspect.getsource(current._uac_route),'no input or matching gate change')

    def test_no_route_review_and_deny_keep_existing_no_secret_behavior(self):
        self.flow.test_a_review_whose_step_does_not_appear_refuses_and_a_review_with_no_steps_sends_nothing()
        other=harness.ReviewFlowTests('runTest');other.setUp()
        try:
            reply=other.run_review('deny',scenario=harness.DENY_ROW,frames=[harness.frame()],censuses=[harness.census(events=harness.DENY_EVENTS)])
            self.assertEqual('review-frame-retained',reply['state']);self.assertNotIn('reviewRouteDiagnostic',reply);self.assertEqual([],other.keys)
        finally:other.doCleanups()

class FixtureAndRedGateTests(unittest.TestCase):
    def test_preserved_bytes_survive_real_autocrlf_checkout(self):
        # A finite owned checkout, with actual conversion enabled for an unrelated control.
        env={k:v for k,v in os.environ.items()if not k.startswith('GIT_')}
        env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
        relative='agent_tools/tests/fixtures/uac_review_route_diagnostics'
        with tempfile.TemporaryDirectory()as temporary:
            root=Path(temporary);fixture=root/relative;fixture.mkdir(parents=True)
            (root/'.gitattributes').write_bytes((Path(__file__).parents[2]/'.gitattributes').read_bytes())
            for name in ('windows_uac_decision.before.source','provenance.json'):(fixture/name).write_bytes((FIXTURE/name).read_bytes())
            (root/'control.txt').write_bytes(b'public control\nsecond line\n')
            def git(*args):
                return subprocess.run(['git','-c','core.autocrlf=true','-c','core.safecrlf=false','-c','user.name=Fixture',
                                       '-c','user.email=fixture@example.invalid',*args],cwd=root,env=env,capture_output=True,check=True,timeout=20)
            git('init','--initial-branch=fixture');git('add','.');git('commit','-m','public inert checkout fixture')
            for name in ('windows_uac_decision.before.source','provenance.json'):(fixture/name).unlink()
            (root/'control.txt').unlink();git('checkout-index','--all','--force')
            with mock.patch(__name__+'.FIXTURE',fixture):self.assertEqual(BEFORE_SHA,hashlib.sha256(before_bytes()).hexdigest())
            self.assertEqual(b'public control\r\nsecond line\r\n',(root/'control.txt').read_bytes())

    def test_authenticated_original_and_provenance_refuse_changed_bytes_before_compile(self):
        self.assertEqual(BEFORE_SHA,hashlib.sha256(before_bytes()).hexdigest())
        original_read=Path.read_bytes
        for name in ('provenance.json','windows_uac_decision.before.source'):
            def changed(path):
                raw=original_read(path);return raw+b'\n'if path.name==name else raw
            with mock.patch.object(Path,'read_bytes',changed),self.assertRaisesRegex(ValueError,'fixture_'):before_bytes()

    def test_actual_before_same_positive_oracle_is_red_when_required(self):
        images=[FIXTURE/'windows_uac_decision.before.source',FIXTURE/'provenance.json']
        if not red_gate.red_required(self,*images):return
        env={**os.environ,'UAC_REVIEW_DIAGNOSTICS_BEFORE':'1'}
        done=subprocess.run([sys.executable,'-B','-m','unittest',__name__+'.RouteDiagnosticsTests.test_actual_route_refusal_retains_exact_navigation_progress_and_public_frame'],
                            cwd=Path(__file__).parents[2],env=env,capture_output=True,timeout=60)
        output=done.stdout+done.stderr
        self.assertEqual(1,done.returncode,output.decode());self.assertIn(b'REVIEW route refusal must preserve the actual route triple',output)
        self.assertIn(b'FAILED (failures=1)',output);self.assertNotIn(b'ERROR:',output)

if __name__=='__main__':unittest.main()
