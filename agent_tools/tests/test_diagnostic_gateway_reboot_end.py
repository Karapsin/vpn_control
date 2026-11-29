"""Published whole-before readers RED, exact native-shaped diagnostic GREEN.

Only gateway collection is simulated; original private records, source capsules,
snapshot authentication, terminal/witness publication and source guards are real.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest import mock

from agent_tools.tests.test_ssh_direct_nested_channel import COORDINATOR_CAPABLE

if COORDINATOR_CAPABLE:
    from agent_tools import ssh_direct_nested_channel as direct
    from agent_tools import ssh_fresh_nested_channel as channel
    from agent_tools import readiness_nested_channel as nested

NEW_BOOT='470b4378-8def-4d26-8d16-7dc9e8375049'


@unittest.skipUnless(COORDINATOR_CAPABLE,'POSIX coordinator with protected descriptor ancestry')
class DiagnosticGatewayRebootTests(unittest.TestCase):
    def fixture(self,snapshot=False):
        if snapshot:
            from agent_tools.tests.test_original_trust_snapshot import OriginalTrustSnapshotTests
            owner=OriginalTrustSnapshotTests('runTest');self.addCleanup(owner.doCleanups)
            case,ready,proof,_=owner.fixture();return case,ready,proof
        from agent_tools.tests.test_ssh_direct_nested_channel import DirectChannelTests
        from agent_tools.tests.test_current_unix_table_budget import pin_historical_original
        case=DirectChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        return case,pin_historical_original(case,case.invoke()),None

    def capture(self,value,rc=0,**changes):
        body=json.dumps(value).encode()
        return dict({'complete':True,'overflow':False,'returnCode':rc,'stderr':b'','stdout':body,
                     'timeout':False,'readError':False,'eof':{'stdout':True,'stderr':True},
                     'counts':{'stdout':len(body),'stderr':0}},**changes)

    def ended(self,case):
        return {'state':'ended','correlationId':case.corr,'prior':None,'gatewayBoot':NEW_BOOT}

    def before(self,module,name):
        folder=Path(__file__).parent/'fixtures/diagnostic_gateway_reboot_before'
        leaf=Path(module.__file__).stem+'.before.source';raw=(folder/leaf).read_bytes()
        record=json.loads((folder/'provenance.json').read_bytes())
        self.assertEqual('ccf5d7849292bb6e2ee1d3a24d37d42d45f74bc0',record['sourceSha'])
        self.assertEqual(record['files'][leaf],hashlib.sha256(raw).hexdigest())
        node=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name==name)
        namespace=dict(vars(module));exec(compile(ast.Module(body=[node],type_ignores=[]),str(folder/leaf),'exec'),namespace)
        return namespace[name]

    def collector(self,case,second):
        calls=[]
        from agent_tools.tests.test_current_unix_table_budget import original_remote
        remote=original_remote()
        refusal={'state':'unknown','correlationId':case.corr,'failurePhase':'remote_intent',
                 'failureReason':'changed','exceptionClass':'ValueError','errno':None,'launchCapture':None}
        first=self.capture(refusal,3)
        diagnostic=direct.original_end_diagnostic(remote,first,case.corr)
        def collect(argv,payload,timeout):
            self.assertEqual(b'{}',payload);self.assertEqual('status',shlex.split(argv[-1])[6])
            source=ast.literal_eval(ast.parse(shlex.split(argv[-1])[4],mode='eval').body.args[0])
            self.assertIn(source,(remote,diagnostic));calls.append(source)
            return first if source==remote else second
        return calls,collect

    def test_published_snapshot_reader_red_exact_reboot_end_green_and_receipts(self):
        case,ready,proof=self.fixture(snapshot=True);calls,collect=self.collector(case,self.capture(self.ended(case)))
        journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
        with mock.patch.object(channel,'_collect',side_effect=collect):
            red=self.before(direct,'reconcile_original')(case.root,'archlinux',case.corr,trust_snapshot=proof)
            self.assertEqual('unknown',red['state']);self.assertEqual(2,len(calls))
            self.assertFalse((journal/(case.corr+'.terminal.json')).exists());calls.clear()
            green=direct.reconcile_original(case.root,'archlinux',case.corr,trust_snapshot=proof)
        self.assertEqual('ended',green['state']);self.assertFalse(green['nativeActionAllowed']);self.assertFalse(green['replayAllowed'])
        self.assertEqual(2,len(calls))
        terminal=json.loads((journal/(case.corr+'.terminal.json')).read_bytes())
        witness=json.loads((journal/(case.corr+'.gateway-reboot-end.json')).read_bytes())
        self.assertEqual(ready['receiptSha256'],terminal['receiptSha256'])
        self.assertEqual(case.result['master']['gatewayBoot'],terminal['gatewayBoot'])
        self.assertEqual(NEW_BOOT,witness['observedGatewayBoot'])

    def test_published_readiness_reader_red_existing_typed_reboot_proof_green(self):
        case,ready,_=self.fixture();calls,collect=self.collector(case,self.capture(self.ended(case)))
        with mock.patch.object(channel,'_collect',side_effect=collect):
            with self.assertRaises(nested.NestedUnknown)as red:
                self.before(nested,'_original')(case.root,'archlinux',case.corr,ready['receiptSha256'])
            self.assertNotIsInstance(red.exception,nested.NestedEndedAcrossGatewayReboot)
            self.assertEqual(2,len(calls));calls.clear()
            with self.assertRaises(nested.NestedEndedAcrossGatewayReboot)as green:
                nested._original(case.root,'archlinux',case.corr,ready['receiptSha256'])
        self.assertEqual(2,len(calls));proof=green.exception
        self.assertEqual(case.corr,proof.correlation);self.assertEqual(ready['receiptSha256'],proof.receipt)
        self.assertEqual(case.result['master']['gatewayBoot'],proof.evidence['readyGatewayBoot'])
        self.assertEqual(NEW_BOOT,proof.evidence['observedGatewayBoot'])
        self.assertRegex(proof.records_fingerprint,'^[0-9a-f]{64}$')

    def test_reboot_end_predicate_rejects_uncertain_foreign_same_boot_and_changed_prior(self):
        case,ready,_=self.fixture();valid=self.capture(self.ended(case))
        self.assertIsNotNone(direct.gateway_reboot_original_end(valid,case.corr,case.result))
        attacks=[{'complete':False},{'overflow':True},{'timeout':True},{'readError':True},
                 {'eof':{'stdout':False,'stderr':True}},{'eof':{'stdout':1,'stderr':True}},
                 {'eof':{'stdout':True}},{'returnCode':3},{'returnCode':False},{'stderr':b'uncertain'},
                 {'stdout':b'invalid'}]
        for actual in ({**self.ended(case),'gatewayBoot':case.result['master']['gatewayBoot']},
                       {**self.ended(case),'correlationId':'f'*32},
                       {**self.ended(case),'prior':case.result},
                       {**self.ended(case),'gatewayBoot':'invalid'},
                       {**self.ended(case),'extra':True},case.result):
            attacks.append({'stdout':json.dumps(actual).encode()})
        for changes in attacks:
            with self.subTest(changes=changes):
                self.assertIsNone(direct.gateway_reboot_original_end({**valid,**changes},case.corr,case.result))
        for prior in (None,{}, {**case.result,'correlationId':'f'*32}):
            self.assertIsNone(direct.gateway_reboot_original_end(valid,case.corr,prior))

    def test_both_readers_keep_same_boot_null_prior_foreign_and_partial_unknown(self):
        for kind in ('same_boot','foreign','partial'):
            with self.subTest(kind=kind):
                case,ready,_=self.fixture();value=self.ended(case);changes={}
                if kind=='same_boot':value['gatewayBoot']=case.result['master']['gatewayBoot']
                if kind=='foreign':value['correlationId']='f'*32
                if kind=='partial':changes['complete']=False;changes['eof']={'stdout':False,'stderr':True}
                calls,collect=self.collector(case,self.capture(value,**changes))
                with mock.patch.object(channel,'_collect',side_effect=collect):
                    self.assertEqual('unknown',direct.reconcile_original(case.root,'archlinux',case.corr)['state'])
                    with self.assertRaises(nested.NestedUnknown)as result:
                        nested._original(case.root,'archlinux',case.corr,ready['receiptSha256'])
                    self.assertNotIsInstance(result.exception,nested.NestedEnded)
                journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
                self.assertFalse((journal/(case.corr+'.terminal.json')).exists())
