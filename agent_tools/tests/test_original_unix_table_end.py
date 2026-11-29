"""Exact public capsule, real private files/FDs; declared Linux procfs seam only."""
import ast
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import types
import unittest
from unittest import mock

if os.name=='posix':
    from agent_tools import ssh_direct_nested_channel as direct
    from agent_tools import ssh_fresh_nested_channel as channel
    from agent_tools import readiness_nested_channel as nested
    from agent_tools.tests.test_current_unix_table_budget import original_remote,pin_historical_original
    ORIGINAL_REMOTE=original_remote()


@unittest.skipUnless(os.name=='posix','POSIX private descriptor and generated Linux procfs fixture')
class OriginalUnixTableEndTests(unittest.TestCase):
    def refusal(self,corr):
        return {'state':'unknown','correlationId':corr,'failurePhase':'remote_intent',
                'failureReason':'changed','exceptionClass':'ValueError','errno':None,'launchCapture':None}

    def capture(self,value,rc=0,**changes):
        return dict({'complete':True,'overflow':False,'returnCode':rc,'stderr':b'',
                     'stdout':json.dumps(value).encode()},**changes)

    def diagnostic(self,corr):
        self.assertEqual('26ffd7a94e160fc6f19b91456f4c8f284d702864ec9bc5db05872738c4d6b2c8',
                         hashlib.sha256(ORIGINAL_REMOTE.encode()).hexdigest())
        return direct.original_end_diagnostic(ORIGINAL_REMOTE,self.capture(self.refusal(corr),3),corr)

    def remote_fixture(self):
        from agent_tools.tests.test_ssh_fresh_nested_channel import FreshChannelTests
        case=FreshChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        namespace,table,header,_=case.remote_snapshot_fixture()
        namespace['_test_socket'].close();Path(namespace['control']).unlink()
        namespace['os'].path=types.SimpleNamespace(**{name:getattr(os.path,name)for name in dir(os.path)})
        namespace['os'].path.lexists=lambda path:os.path.lexists(str(case.root/'proc')+str(path)[5:] if str(path)=='/proc' or str(path).startswith('/proc/')else path)
        prior={'state':'ready','correlationId':case.corr,'controlPath':namespace['control'],
               'master':{'actor':{'pid':99999999},'gatewayBoot':namespace['boot']}}
        intent={'correlationId':case.corr,'gatewayBoot':namespace['boot'],'gatewayUid':os.getuid(),
                'sourceSha256':'a'*64,'configPin':namespace['config_pin'],'effectiveRoute':namespace['route_pin']}
        for leaf,value in (('intent.json',intent),('ready.json',prior)):
            path=Path(namespace['stage'])/leaf;path.write_text(json.dumps(value));path.chmod(0o600)
        namespace.update(corr=case.corr,action='status',request={},source_sha='a'*64,intent_value=intent,
                         phase='prepare_stage',launch=None)
        return case,namespace,table,header,prior

    def run_remote(self,source,namespace):
        tree=ast.parse(source)
        # Run the original generated functions and complete original action/error
        # block; fixture facade maps only Linux kernel paths to real TempFS FDs.
        pin=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='pin')
        refusals=next(n for n in tree.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='_REFUSALS'for t in n.targets))
        action=tree.body[-1];self.assertIsInstance(action,ast.Try)
        exec(compile(ast.Module(body=[pin,refusals],type_ignores=[]),'<original-read-functions>','exec'),namespace)
        stream=io.StringIO()
        with contextlib.redirect_stdout(stream):
            try:exec(compile(ast.Module(body=[action],type_ignores=[]),'<original-complete-status>','exec'),namespace)
            except SystemExit as end:rc=end.code
        return self.capture(json.loads(stream.getvalue()),rc)

    def large_table(self,header,rows=1800):
        return header+b''.join(('0000: 00000002 00000000 00000000 0001 03 '+str(900000+i)+'\n').encode()for i in range(rows))

    def test_original_generated_large_table_red_exact_end_only_green(self):
        case,namespace,table,header,prior=self.remote_fixture();table.write_bytes(self.large_table(header))
        self.assertGreater(table.stat().st_size,65536)
        before={p.name:p.read_bytes()for p in Path(namespace['stage']).iterdir()}
        red=self.run_remote(ORIGINAL_REMOTE,namespace)
        self.assertEqual(self.refusal(case.corr),json.loads(red['stdout']));self.assertEqual(3,red['returnCode'])
        green=self.run_remote(self.diagnostic(case.corr),namespace)
        self.assertEqual(0,green['returnCode'])
        self.assertEqual({'state':'ended','correlationId':case.corr,'prior':prior,'gatewayBoot':prior['master']['gatewayBoot']},json.loads(green['stdout']))
        self.assertEqual(before,{p.name:p.read_bytes()for p in Path(namespace['stage']).iterdir()})

    def test_exact_source_and_only_complete_original_changed_refusal_trigger(self):
        corr='a'*32;capture=self.capture(self.refusal(corr),3)
        self.assertIsNotNone(direct.original_end_diagnostic(ORIGINAL_REMOTE,capture,corr))
        self.assertIsNone(direct.original_end_diagnostic(ORIGINAL_REMOTE+'\n',capture,corr))
        if channel._REMOTE!=ORIGINAL_REMOTE:self.assertIsNone(direct.original_end_diagnostic(channel._REMOTE,capture,corr))
        for changes in ({'complete':False},{'overflow':True},{'returnCode':255},{'stderr':b'uncertain'},
                        {'stdout':b'invalid'},{'stdout':json.dumps({**self.refusal(corr),'extra':1}).encode()}):
            self.assertIsNone(direct.original_end_diagnostic(ORIGINAL_REMOTE,{**capture,**changes},corr))

    def test_malformed_oversize_listener_liveness_and_generation_never_end(self):
        for attack in ('malformed','overflow','listener','actor','generation','reads','deadline'):
            with self.subTest(attack=attack):
                case,namespace,table,header,prior=self.remote_fixture();table.write_bytes(self.large_table(header))
                if attack=='malformed':table.write_bytes(table.read_bytes()+b'invalid\n')
                if attack=='overflow':table.write_bytes(b'x'*1048577)
                if attack=='listener':table.write_bytes(table.read_bytes()+('0000: 00000002 00000000 00010000 0001 01 800000 '+namespace['control']+'\n').encode())
                if attack=='actor':
                    prior['master']['actor']['pid']=os.getpid();(Path(namespace['stage'])/'ready.json').write_text(json.dumps(prior))
                if attack=='generation':
                    real_read=namespace['os'].read
                    def read(fd,count):
                        body=real_read(fd,count);replacement=table.with_suffix('.replacement');replacement.write_bytes(table.read_bytes());replacement.replace(table);return body
                    namespace['os'].read=read
                if attack=='reads':
                    real_read=namespace['os'].read;namespace['os'].read=lambda fd,count:real_read(fd,min(count,1))
                if attack=='deadline':
                    ticks=iter((0,3));namespace['time']=types.SimpleNamespace(monotonic=lambda:next(ticks))
                actual=self.run_remote(self.diagnostic(case.corr),namespace)
                self.assertEqual(3,actual['returnCode']);self.assertEqual('unknown',json.loads(actual['stdout'])['state'])

    def test_diagnostic_never_reaches_ready_save_or_prepare_even_when_ready_disappears(self):
        for attack in ('missing_ready','live_socket','prepare'):
            with self.subTest(attack=attack):
                case,namespace,table,header,prior=self.remote_fixture();table.write_bytes(self.large_table(header))
                if attack=='missing_ready':
                    (Path(namespace['stage'])/'ready.json').unlink()
                    # A positive existing process makes pending_absent false;
                    # the old status would continue to snapshot/publication.
                    actor=case.root/'proc'/'7777777';actor.mkdir();(actor/'cmdline').write_bytes(namespace['control'].encode())
                if attack=='live_socket':Path(namespace['control']).write_bytes(b'owned liveness marker')
                if attack=='prepare':namespace.update(action='prepare',request={'passphrase':'must not consume'})
                namespace['save']=lambda *args: self.fail('diagnostic reached write')
                namespace['snapshot']=lambda: self.fail('diagnostic reached READY observation')
                before={p.name:p.read_bytes()for p in Path(namespace['stage']).iterdir()}
                actual=self.run_remote(self.diagnostic(case.corr),namespace)
                self.assertEqual(3,actual['returnCode']);self.assertEqual('unknown',json.loads(actual['stdout'])['state'])
                self.assertEqual(before,{p.name:p.read_bytes()for p in Path(namespace['stage']).iterdir()})

    def original_function(self,module,name):
        folder=Path(__file__).parent/'fixtures/original_unix_table_end_before'
        path=folder/(Path(module.__file__).stem+'.before.source');raw=path.read_bytes()
        provenance=json.loads((folder/'provenance.json').read_bytes())
        self.assertEqual(provenance['files'][path.name]['sha256'],hashlib.sha256(raw).hexdigest())
        node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name==name)
        namespace=dict(vars(module));exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),namespace)
        return namespace[name]

    def test_both_whole_before_observers_red_shared_diagnostic_green_and_terminal_guards(self):
        from agent_tools.tests.test_ssh_direct_nested_channel import DirectChannelTests
        case=DirectChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        ready=pin_historical_original(case,case.invoke());receipt=ready['receiptSha256'];prior=case.result
        ended={'state':'ended','correlationId':case.corr,'prior':prior,'gatewayBoot':prior['master']['gatewayBoot']}
        diagnostic=self.diagnostic(case.corr);calls=[]
        def collect(argv,payload,timeout):
            source=ast.literal_eval(ast.parse(shlex.split(argv[-1])[4],mode='eval').body.args[0]);calls.append(source)
            self.assertEqual(b'{}',payload);self.assertIn(source,(ORIGINAL_REMOTE,diagnostic))
            return self.capture(self.refusal(case.corr),3)if source==ORIGINAL_REMOTE else self.capture(ended)
        with mock.patch.object(channel,'_collect',side_effect=collect):
            with self.assertRaises(nested.NestedUnknown)as red:self.original_function(nested,'_original')(case.root,'archlinux',case.corr,receipt)
            self.assertNotIsInstance(red.exception,nested.NestedEnded);self.assertEqual(1,len(calls));calls.clear()
            with self.assertRaises(nested.NestedEnded):nested._original(case.root,'archlinux',case.corr,receipt)
            self.assertEqual([ORIGINAL_REMOTE,diagnostic],calls);calls.clear()
            self.assertEqual('unknown',self.original_function(direct,'reconcile_original')(case.root,'archlinux',case.corr)['state'])
            self.assertEqual(1,len(calls));calls.clear()
            self.assertEqual('ended',direct.reconcile_original(case.root,'archlinux',case.corr)['state'])
            self.assertEqual([ORIGINAL_REMOTE,diagnostic],calls)
        journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
        terminal=json.loads((journal/(case.corr+'.terminal.json')).read_bytes())
        self.assertEqual(receipt,terminal['receiptSha256']);self.assertEqual(prior['master']['gatewayBoot'],terminal['gatewayBoot'])
        # Existing close_ended history rejects an independently corrupted terminal.
        path=journal/(case.corr+'.terminal.json');path.write_text(json.dumps({**terminal,'intentSha256':'f'*64}));path.chmod(0o600)
        with mock.patch.object(channel,'_collect',side_effect=collect):
            self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr)['state'])

    def test_positive_end_validator_refuses_ready_foreign_prior_boot_and_uncertainty(self):
        from agent_tools.tests.test_ssh_fresh_nested_channel import FreshChannelTests
        case=FreshChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        prior=case.ready_fixture();corr=case.corr
        ended={'state':'ended','correlationId':corr,'prior':prior,'gatewayBoot':prior['master']['gatewayBoot']}
        self.assertTrue(direct.same_boot_original_end(self.capture(ended),corr,prior))
        for value in (prior,{**ended,'correlationId':'c'*32},{**ended,'prior':None},
                      {**ended,'gatewayBoot':'b'*36},{**ended,'extra':False}):
            self.assertFalse(direct.same_boot_original_end(self.capture(value),corr,prior))
        for attack in ('null_boot','upper_boot','missing_actor','wrong_ready','foreign_control','numeric_type'):
            invalid=copy.deepcopy(prior)
            if attack=='null_boot':invalid['master']['gatewayBoot']=None
            if attack=='upper_boot':invalid['master']['gatewayBoot']='AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'
            if attack=='missing_actor':invalid['master'].pop('actor')
            if attack=='wrong_ready':invalid['state']='ended'
            if attack=='foreign_control':invalid['controlPath']+='.foreign'
            if attack=='numeric_type':invalid['master']['actor']['pid']=True
            answer={**ended,'prior':invalid,'gatewayBoot':invalid['master'].get('gatewayBoot')}
            with self.subTest(attack=attack):self.assertFalse(direct.same_boot_original_end(self.capture(answer),corr,invalid))
        for changes in ({'complete':False},{'overflow':True},{'returnCode':3},{'stderr':b'error'},{'stdout':b'invalid'}):
            self.assertFalse(direct.same_boot_original_end({**self.capture(ended),**changes},corr,prior))


if __name__=='__main__':unittest.main()
