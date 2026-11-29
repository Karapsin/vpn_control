"""Legacy v2 original status, real source/authority FDs; gateway reply seam only."""
import ast
import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest import mock

from agent_tools.tests.test_ssh_direct_nested_channel import COORDINATOR_CAPABLE

if COORDINATOR_CAPABLE:
    from agent_tools import ssh_direct_nested_channel as direct,ssh_connection_session as session
    from agent_tools import ssh_fresh_nested_channel as channel

FIXTURE=Path(__file__).parent/'fixtures/legacy_original_trust_snapshot_before'


@unittest.skipUnless(COORDINATOR_CAPABLE,'POSIX source-qualified legacy SSH coordinator')
class LegacyOriginalTrustSnapshotTests(unittest.TestCase):
    def retained(self,leaf):
        raw=(FIXTURE/leaf).read_bytes();p=json.loads((FIXTURE/'provenance.json').read_bytes())
        self.assertEqual(p['files'][leaf],hashlib.sha256(raw).hexdigest());return raw

    def fixture(self):
        from agent_tools.tests.test_ssh_direct_nested_channel import DirectChannelTests
        from agent_tools.tests.test_ssh_gateway_reboot_ended import version2_records
        case=DirectChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        known=case.f.f.known;known.write_bytes(b'original complete trust line\n')
        remote=self.retained('original_ee4_remote.source').decode()
        self.assertEqual('6a67cbde6e7c34ce4745801fa58e666557225cc1f6dca803d2a1528d1f047139',hashlib.sha256(remote.encode()).hexdigest())
        receipt=version2_records(case.root,case.corr,remote,ready_result=case.result)
        raw,pin=session._bytes(known,private=False);parent=case.root/'snapshot';parent.mkdir(mode=0o700)
        path=parent/'known_hosts';path.write_bytes(raw);path.chmod(0o600)
        proof={'path':str(path),'sha256':hashlib.sha256(raw).hexdigest(),'fingerprint':pin}
        known.write_bytes(raw+b'additional ordinary trust line\n')
        return case,receipt,remote,proof,known

    def capture(self,value,rc=0,**changes):
        body=json.dumps(value).encode()
        return dict({'complete':True,'overflow':False,'returnCode':rc,'stderr':b'','stdout':body,
                     'timeout':False,'readError':False,'eof':{'stdout':True,'stderr':True},
                     'counts':{'stdout':len(body),'stderr':0}},**changes)

    def ended(self,case):
        return {'state':'ended','correlationId':case.corr,'prior':None,
                'gatewayBoot':'3f1d2c4b-5a69-4e78-9b8a-7c6d5e4f3a2b'}

    def before(self):
        raw=self.retained('ssh_direct_nested_channel.before.source')
        node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name=='_status_trust_snapshot')
        namespace=dict(vars(direct));exec(compile(ast.Module(body=[node],type_ignores=[]),str(FIXTURE/'ssh_direct_nested_channel.before.source'),'exec'),namespace)
        return namespace['_status_trust_snapshot']

    def kernel_fixture(self):
        from agent_tools.tests.test_original_unix_table_end import OriginalUnixTableEndTests
        owner=OriginalUnixTableEndTests('runTest');self.addCleanup(owner.doCleanups)
        case,namespace,table,header,prior=owner.remote_fixture()
        remote=self.retained('original_ee4_remote.source').decode()
        nodes=[n for n in ast.parse(remote).body if isinstance(n,ast.FunctionDef)]
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'<exact-legacy6a-functions>','exec'),namespace)
        namespace['config_pin']=namespace['file_pin'](namespace['config_file'],body=True)
        namespace['route_pin']=namespace['effective_route'](namespace['spec'])
        namespace['intent_value'].update(configPin=namespace['config_pin'],effectiveRoute=namespace['route_pin'])
        (Path(namespace['stage'])/'intent.json').write_text(json.dumps(namespace['intent_value']))
        table.write_bytes(owner.large_table(header))
        return owner,case,namespace,table,remote,prior

    def test_actual_legacy6a_kernel_overflow_red_bounded_status_only_end_green(self):
        owner,case,namespace,table,remote,prior=self.kernel_fixture()
        red=owner.run_remote(remote,namespace)
        self.assertEqual(3,red['returnCode']);self.assertEqual('changed',json.loads(red['stdout'])['failureReason'])
        diagnostic=direct.original_end_diagnostic(remote,red,case.corr)
        self.assertIsNotNone(diagnostic)
        green=owner.run_remote(diagnostic,namespace)
        self.assertEqual(0,green['returnCode'])
        self.assertEqual({'state':'ended','correlationId':case.corr,'prior':prior,
                          'gatewayBoot':prior['master']['gatewayBoot']},json.loads(green['stdout']))

    def test_legacy6a_diagnostic_preserves_actual_parent_and_control_generation_refusals(self):
        for change in ('parent','control'):
            with self.subTest(change=change):
                owner,case,namespace,table,remote,prior=self.kernel_fixture()
                refusal=owner.run_remote(remote,namespace);diagnostic=direct.original_end_diagnostic(remote,refusal,case.corr)
                self.assertIsNotNone(diagnostic)
                nodes=[n for n in ast.parse(diagnostic).body if isinstance(n,ast.FunctionDef)]
                exec(compile(ast.Module(body=nodes,type_ignores=[]),'<exact-legacy-diagnostic-functions>','exec'),namespace)
                original_read=namespace['os'].read;mutated=[]
                inode=Path(namespace['config_file']).stat().st_ino if change=='parent' else table.stat().st_ino
                def read(fd,count):
                    body=original_read(fd,count)
                    if not mutated and os.fstat(fd).st_ino==inode:
                        mutated.append(True)
                        if change=='parent':(case.root/'owned-parent-churn').mkdir(mode=0o700)
                        else:Path(namespace['control']).write_bytes(b'owned control reappeared')
                    return body
                namespace['os'].read=read
                if change=='parent':
                    with self.assertRaisesRegex(ValueError,'route_parent_changed'):
                        namespace['file_pin'](namespace['config_file'],body=True)
                else:self.assertFalse(namespace['pending_absent']())
                self.assertEqual([True],mutated)

    def test_legacy6a_diagnostic_rejects_prepare_requests_and_unmatched_sources(self):
        for action,request in (('prepare',{'passphrase':'inert must never launch'}),('status',{'passphrase':'inert must never launch'})):
            with self.subTest(action=action):
                owner,case,namespace,table,remote,prior=self.kernel_fixture()
                refusal=owner.run_remote(remote,namespace);diagnostic=direct.original_end_diagnostic(remote,refusal,case.corr)
                self.assertIsNotNone(diagnostic)
                calls=[]
                def forbidden(*args,**kwargs):calls.append(True);raise AssertionError('diagnostic effect')
                namespace.update(action=action,request=request,inner=forbidden,save=forbidden)
                result=owner.run_remote(diagnostic,namespace);self.assertEqual([],calls)
                self.assertEqual(3,result['returnCode']);body=json.loads(result['stdout']);self.assertEqual('unknown',body['state'])
                self.assertIsNone(body['launchCapture']);self.assertNotIn('inert must never launch',result['stdout'].decode())
        owner,case,namespace,table,remote,prior=self.kernel_fixture();refusal=owner.run_remote(remote,namespace)
        self.assertIsNone(direct.original_end_diagnostic(remote+'\n',refusal,case.corr))
        for changes in ({'complete':False},{'overflow':True},{'returnCode':255},{'stderr':b'uncertain'}):
            self.assertIsNone(direct.original_end_diagnostic(remote,{**refusal,**changes},case.corr))

    def test_actual_aaf5_gate_red_exact_original_legacy_status_green(self):
        case,receipt,remote,proof,known=self.fixture();calls=[]
        def collect(argv,payload,timeout):
            words=shlex.split(argv[-1]);self.assertEqual('status',words[6]);self.assertEqual(b'{}',payload)
            actual=ast.literal_eval(ast.parse(words[4],mode='eval').body.args[0]);self.assertEqual(remote,actual)
            options=[argv[i+1]for i,v in enumerate(argv[:-1])if v=='-o']
            self.assertEqual('UserKnownHostsFile='+proof['path'],next(v for v in options if v.startswith('UserKnownHostsFile=')))
            calls.append(words);return self.capture(self.ended(case))
        with mock.patch.object(channel,'_collect',side_effect=collect):
            with mock.patch.object(direct,'_status_trust_snapshot',self.before()):
                self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])
            self.assertEqual([],calls)
            result=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)
        self.assertEqual('ended',result['state']);self.assertEqual(1,len(calls))
        self.assertFalse(result['nativeActionAllowed']);self.assertFalse(result['replayAllowed'])
        journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
        terminal=json.loads((journal/(case.corr+'.terminal.json')).read_bytes())
        self.assertEqual(receipt,terminal['receiptSha256']);self.assertEqual(case.result['master']['gatewayBoot'],terminal['gatewayBoot'])

    def test_legacy_snapshot_changes_only_exact_outer_trust_row(self):
        case,receipt,remote,proof,known=self.fixture()
        journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
        intent=json.loads((journal/(case.corr+'.intent.json')).read_bytes());seen=[]
        original=direct.recorded_authority_continuity
        def continuity(module,record,candidate,*args):
            seen.append(copy.deepcopy(candidate));return original(module,record,candidate,*args)
        with direct.Guard(case.root,'archlinux',legacy=True)as guard,ExitStack()as stack:
            before=copy.deepcopy(guard.authority)
            with mock.patch.object(direct,'recorded_authority_continuity',side_effect=continuity):
                direct._status_trust_snapshot(stack,guard,intent,proof,None,case.root.stat().st_dev)
            after=seen[-1]
        changed=[i for i,(a,b)in enumerate(zip(before['files'],after['files']))if a!=b]
        self.assertEqual([i for i,r in enumerate(before['files'])if r['path']==str(known)],changed)
        self.assertEqual(before['files'][0],after['files'][0]);self.assertEqual(before['configFingerprint'],after['configFingerprint'])

    def test_key_route_marker_snapshot_and_unknown_legacy_refusals_never_submit(self):
        for attack in ('key','route','marker','snapshot','unknown','fingerprint'):
            with self.subTest(attack=attack):
                case,receipt,remote,proof,known=self.fixture()
                if attack=='key':case.f.f.key.write_bytes(b'changed private identity')
                if attack=='route':case.drift_metadata()
                if attack=='marker':known.write_bytes(known.read_bytes()+b'  @revoked host key\n')
                if attack=='snapshot':Path(proof['path']).write_bytes(b'changed snapshot\n')
                if attack=='unknown':
                    journal=channel._context_journal(case.root,'archlinux',case.corr,False,True);(journal/(case.corr+'.ready.json')).unlink()
                if attack=='fingerprint':proof['fingerprint'][1]+=1
                with mock.patch.object(channel,'_collect',side_effect=AssertionError('legacy guard weakened')):
                    self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)['state'])

    def test_legacy_ready_or_unqualified_refusal_never_replays_or_adopts(self):
        for state in ('ready','refusal','partial'):
            with self.subTest(state=state):
                case,receipt,remote,proof,known=self.fixture();reply=self.capture(case.result)
                if state=='refusal':reply=self.capture({'state':'unknown','correlationId':case.corr,'failurePhase':'launch','failureReason':'changed','exceptionClass':'ValueError','errno':None,'launchCapture':None},3)
                if state=='partial':reply=self.capture(self.ended(case),complete=False)
                captures=[]
                with mock.patch.object(channel,'_collect',return_value=reply)as collect:
                    result=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof,_private_capture=captures.append)
                self.assertEqual('unknown',result['state']);self.assertEqual(1,collect.call_count);self.assertEqual(1,len(captures))
                self.assertIsNone(direct.original_end_diagnostic(remote,reply,case.corr))
                journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
                self.assertFalse((journal/(case.corr+'.terminal.json')).exists())

    def test_legacy_original_refusal_is_retained_before_its_only_bounded_diagnostic(self):
        case,receipt,remote,proof,known=self.fixture();events=[]
        refusal=self.capture({'state':'unknown','correlationId':case.corr,'failurePhase':'remote_intent','failureReason':'changed','exceptionClass':'ValueError','errno':None,'launchCapture':None},3)
        diagnostic=direct.original_end_diagnostic(remote,refusal,case.corr);self.assertIsNotNone(diagnostic)
        def collect(argv,payload,timeout):
            words=shlex.split(argv[-1]);self.assertEqual('status',words[6]);self.assertEqual(b'{}',payload)
            source=ast.literal_eval(ast.parse(words[4],mode='eval').body.args[0])
            self.assertIn(source,(remote,diagnostic));events.append(('collect','original'if source==remote else 'diagnostic'))
            return refusal if source==remote else self.capture(self.ended(case))
        def retained(value):events.append(('retained',json.loads(value['stdout'])['state']))
        with mock.patch.object(channel,'_collect',side_effect=collect):
            result=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof,_private_capture=retained)
        self.assertEqual('ended',result['state'])
        self.assertEqual([('collect','original'),('retained','unknown'),('collect','diagnostic'),('retained','ended')],events)
