"""Inert actual boundary/oracle checks for the new fixed native scenario."""
import ast
import base64
from contextlib import nullcontext
import copy
import hashlib
import json
from pathlib import Path
import socket
import tempfile
import zipfile
from types import SimpleNamespace
import unittest
from unittest import mock
from uuid import UUID, uuid5

from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as windows
from agent_tools import windows_active_tun_case as case
from agent_tools import windows_active_tun_network as network
from agent_tools import windows_scenario_proxy as proxy
from agent_tools import windows_scenario_host_job as host_job

OP=str(UUID(int=301))
DEPLOYMENT=str(UUID(int=302))


def endpoints():
    return {'schemaVersion':1,'operationId':OP,'guestHost':'10.0.2.2','hostBind':'127.0.0.1',
        'seedPort':31001,'aPort':31002,'bPort':31003,'httpsPort':31004,
        'trafficUrl':'https://localhost:31004/traffic/'+OP,'witnessPath':'/witness/'+OP,
        'caughtSha256':hashlib.sha256(network.token(OP,'seed')).hexdigest(),
        'directSha256':hashlib.sha256(network.token(OP,'direct')).hexdigest(),'aDelaySeconds':2.0}


class RowTests(unittest.TestCase):
    def test_one_new_product_row_has_two_collectors_and_explicit_prompt_phases(self):
        row=windows._row(case.SCENARIO_ID)
        self.assertEqual(row['artifactKeys'],('bundleManifest','scenarioInput','targetPackage'))
        self.assertEqual(row['tun']['collectorStages'],('tun-seed','tun'))
        self.assertEqual(row['tun']['finalStage'],'tun')
        self.assertEqual(row['uac']['events'],['scoped-tun-awaiting-current-input','active-tun-find-best-awaiting-input'])
        files={role:relative for relative,role,_ in row['guestFiles']}
        self.assertNotEqual(files['collector'],files['seedCollector'])
        self.assertEqual(files['activeTun'],'agent_tools/windows_active_tun_case.py')
        self.assertEqual(windows._mcp_adapter().SCENARIO_ARTIFACT_KEYS[case.SCENARIO_ID],frozenset(row['artifactKeys']))

    def test_new_harness_is_literal_and_binds_the_final_phase_and_same_network(self):
        row=windows._row(case.SCENARIO_ID)
        paths={'productWorkspace':r'C:\owned\workspace','operationRoot':r'C:\owned','installed':r'C:\installed'}
        for relative,role,_ in row['guestFiles']:
            paths['file:'+role]='C:\\owned\\'+relative.rsplit('/',1)[1]
        for role,leaf in (*row['generated'],*row['extracted']):paths['file:'+role]='C:\\owned\\'+leaf
        phase=case.phase_correlation(OP,'find-best')
        decision=str(uuid5(UUID(phase),'windows-uac-decision'))
        active={'network':endpoints(),'seedCollectorSourceSha256':'e'*64}
        data=proxy.harness('find-best-active-tun',operation=OP,paths=paths,runtime_sha256='a'*64,
            source_sha='b'*40,admissions={key:key for key in ('installed','context','material','fixture','source')},
            tun={'administratorSid':'S-1-5-21-1-2-3-1002','decisionId':decision,'collectorSourceSha256':'c'*64},
            hold={'fixed':'test-only-literal'},active_tun=active)
        tree=ast.parse(data)
        self.assertEqual(len(tree.body),3)
        value=ast.literal_eval(tree.body[1].value)
        self.assertEqual(value['activeTun'],active)
        self.assertEqual(value['tun']['uacDecisionId'],decision)
        self.assertEqual(value['modules']['activeTun'],paths['file:activeTun'])


class RouteTests(unittest.TestCase):
    def tables(self,index=12,route_index=12):
        address=bytearray(24);address[:4]=socket.inet_aton('172.19.250.1');address[4:8]=index.to_bytes(4,'little')
        route=bytearray(56);route[:4]=socket.inet_aton('10.0.2.2');route[4:8]=b'\xff'*4;route[16:20]=route_index.to_bytes(4,'little')
        return {'GetIpAddrTable':[bytes(address)],'GetIpForwardTable':[bytes(route)]}

    def test_real_table_decoder_requires_host_32_route_on_the_actual_tun_index(self):
        with mock.patch.object(case,'_ip_tables',return_value=self.tables()):
            result=case.route_witness()
            self.assertEqual(result['interfaceIndex'],12)
            self.assertEqual(result['destination'],'10.0.2.2/32')
        with mock.patch.object(case,'_ip_tables',return_value=self.tables(route_index=13)):
            with self.assertRaisesRegex(AssertionError,'specific-host-route-not-on-tun'):case.route_witness()
        tables=self.tables();tables['GetIpAddrTable']*=2
        with mock.patch.object(case,'_ip_tables',return_value=tables):
            with self.assertRaisesRegex(AssertionError,'one-real-tun-address'):case.route_witness()

    def test_off_does_not_close_until_exact_original_routes_are_restored(self):
        owner=SimpleNamespace(event=mock.Mock())
        before={'tunAddresses':[],'hostRoutes':[]}
        lease={'offFinished':True,'closed':True,'activeTunBeforeRoutes':before}
        with mock.patch.object(case,'route_snapshot',return_value=before):
            self.assertEqual(case.after_off(owner,lease),before)
        owner.event.reset_mock()
        with mock.patch.object(case,'route_snapshot',return_value={'tunAddresses':[],'hostRoutes':['leftover']}):
            with self.assertRaisesRegex(AssertionError,'owned-route-not-restored'):case.after_off(owner,lease)
        owner.event.assert_not_called()
        with mock.patch.object(case,'route_snapshot') as read:
            with self.assertRaisesRegex(AssertionError,'exact-off-before-route-closure'):
                case.after_off(owner,{**lease,'offFinished':False})
            read.assert_not_called()


class DecisionJoinTests(unittest.TestCase):
    def run_join(self, unknown=None, result='passed', phases=('seed','find-best'), refused=None):
        driver=windows.NativeScenarioWindowsDriver.__new__(windows.NativeScenarioWindowsDriver)
        driver.root=Path('/inert-fixture');driver._admitted=lambda *a:nullcontext()
        driver._active_tun_reached_phases=lambda *args:phases
        calls=[];retained=[]
        def send(_config,_host,_source,**options):
            phase='seed' if len(calls)==0 else 'find-best';calls.append(phase)
            decision=str(uuid5(UUID(case.phase_correlation(OP,phase)),'windows-uac-decision'))
            value={'state':'input-ack-only','operationId':decision,'attempt':1,'decision':'approve','prompt':'vpn-broker',
                'promptClosed':True,'approvalSucceeded':False,'productOutcomeProved':False,'replayAllowed':False}
            if refused==phase:return {'state':'refused','attempts':1,'reason':'instance_uac_event_not_pending'}
            return {'state':'unavailable'} if unknown==phase else {'state':'read','value':value}
        driver._send=send;driver._retain_collection_file=lambda *args:retained.append(args[1])
        plan=SimpleNamespace(scenario_id=case.SCENARIO_ID,correlation_id=OP,host='fixture')
        summary={'result':result,'windows':{}}
        with mock.patch.object(windows,'_binding',return_value={'spec':{'root':'/owned'}}):
            result=driver._decision_joined(None,plan,summary,{})
        return result,calls,retained,summary

    def test_two_distinct_real_read_paths_are_required_for_acknowledged_input(self):
        result,calls,retained,summary=self.run_join()
        self.assertTrue(result);self.assertEqual(calls,['seed','find-best'])
        self.assertEqual(retained,['uac-phase-seed.json','uac-phase-find-best.json'])
        self.assertEqual(summary['windows']['uacDecision'],'approve-acknowledged-prompt-closed')

    def test_either_unknown_original_input_prevents_native_acceptance(self):
        for phase in ('seed','find-best'):
            with self.subTest(phase=phase):
                result,calls,_,summary=self.run_join(phase)
                self.assertFalse(result)
                self.assertNotIn('uacDecision',summary['windows'])
                self.assertEqual(calls,['seed'] if phase=='seed' else ['seed','find-best'])

    def test_closed_failure_before_seed_or_between_phases_joins_only_reached_inputs(self):
        for phases in ((),('seed',)):
            with self.subTest(phases=phases):
                result,calls,_,summary=self.run_join(result='failed',phases=phases)
                self.assertTrue(result);self.assertEqual(calls,list(phases))
                self.assertEqual(summary['windows']['uacDecisionPhases'],list(phases))
                self.assertNotEqual(summary['windows']['uacDecision'],'approve-acknowledged-prompt-closed')
        result,_,_,summary=self.run_join(result='failed',phases=('seed',),refused='seed')
        self.assertTrue(result)
        self.assertEqual(summary['windows']['uacDecision'],'approve-refused:instance_uac_event_not_pending')

    def test_closed_failure_with_unknown_reached_input_stays_unsettled(self):
        for phases,unknown in ((('seed',),'seed'),(('seed','find-best'),'find-best')):
            with self.subTest(phases=phases):
                result,_,_,summary=self.run_join(result='failed',phases=phases,unknown=unknown)
                self.assertFalse(result);self.assertNotIn('uacDecision',summary['windows'])


class FailedEvidenceTests(unittest.TestCase):
    def test_failed_phase_reachability_comes_from_the_retained_original_event_zip(self):
        with tempfile.TemporaryDirectory() as temp:
            driver=windows.NativeScenarioWindowsDriver.__new__(windows.NativeScenarioWindowsDriver)
            driver.configuration_root=Path(temp)
            plan=SimpleNamespace(correlation_id=OP)
            self.assertEqual(driver._active_tun_reached_phases(plan,{'task':None}),())
            directory=Path(temp).joinpath(*windows._EVIDENCE_PARENT,OP);directory.mkdir(parents=True)
            target=directory/'evidence-1.zip'
            for names,expected in ((('scoped-tun-awaiting-current-input',),('seed',)),
                                   (('scoped-tun-awaiting-current-input','active-tun-find-best-awaiting-input'),('seed','find-best'))):
                with zipfile.ZipFile(target,'w') as archive:
                    for index,name in enumerate(names):
                        archive.writestr('event-%06d-%s.json'%(index,name),json.dumps(
                            {'operationId':OP,'kind':name,'value':{'variant':'custom-grant'}}))
                receipt={'task':{'state':'task-finished','taskDeleted':True},
                         'evidence':{'name':target.name,'sha256':hashlib.sha256(target.read_bytes()).hexdigest()}}
                self.assertEqual(driver._active_tun_reached_phases(plan,receipt),expected)
                receipt['evidence']['sha256']='f'*64
                with self.assertRaises(ValueError):driver._active_tun_reached_phases(plan,receipt)

    def test_malformed_reversed_or_orphan_phase_evidence_refuses(self):
        with tempfile.TemporaryDirectory() as temp:
            driver=windows.NativeScenarioWindowsDriver.__new__(windows.NativeScenarioWindowsDriver)
            driver.configuration_root=Path(temp);plan=SimpleNamespace(correlation_id=OP)
            directory=Path(temp).joinpath(*windows._EVIDENCE_PARENT,OP);directory.mkdir(parents=True)
            target=directory/'evidence-1.zip'
            for names in (None,('active-tun-find-best-awaiting-input',),
                          ('active-tun-find-best-awaiting-input','scoped-tun-awaiting-current-input')):
                if names is None:target.write_bytes(b'not an archive')
                else:
                    with zipfile.ZipFile(target,'w') as archive:
                        for index,name in enumerate(names):
                            archive.writestr('event-%06d-%s.json'%(index,name),json.dumps(
                                {'operationId':OP,'kind':name,'value':{'variant':'custom-grant'}}))
                receipt={'task':{'state':'task-finished','taskDeleted':True},
                         'evidence':{'name':target.name,'sha256':hashlib.sha256(target.read_bytes()).hexdigest()}}
                with self.subTest(names=names):
                    with self.assertRaises(ValueError):driver._active_tun_reached_phases(plan,receipt)

    def test_closed_failed_ledger_is_pulled_without_claiming_positive_witness(self):
        driver=windows.NativeScenarioWindowsDriver.__new__(windows.NativeScenarioWindowsDriver)
        driver._admitted=lambda *a:nullcontext();retained=[]
        driver._retain_collection_file=lambda *args:retained.append(args)
        raw=json.dumps([{'ordinal':1,'kind':'closed'}]).encode()
        driver._send=lambda *a,**kw:{'size':len(raw),'data':base64.b64encode(raw).decode()}
        plan=SimpleNamespace(host='fixture',correlation_id=OP)
        proof={'hostListenersClosed':True,'nativeWitnessValidated':False,'ledgerFile':'active-tun-host-ledger.json',
               'ledgerBytes':len(raw),'ledgerFileSha256':hashlib.sha256(raw).hexdigest()}
        driver._pull_active_tun(None,plan,'/owned',{'result':'failed','activeTun':proof})
        self.assertEqual(retained[0][1:],("active-tun-host-ledger.json",raw))
        with self.assertRaises(ValueError):
            driver._pull_active_tun(None,plan,'/owned',{'result':'passed','activeTun':proof})


class PhaseStatusTests(unittest.TestCase):
    def test_readonly_status_names_each_phase_input_without_reusing_the_seed_decision(self):
        with tempfile.TemporaryDirectory() as directory:
            job=host_job.Job.__new__(host_job.Job)
            job.data=Path(directory);job.workspace='owned';job.op=OP
            job.row={'proxy':{'variant':'find-best-active-tun'},
                     'uac':{'event':'scoped-tun-awaiting-current-input'}}
            job._load=lambda name:case
            seed=case.phase_correlation(OP,'seed')
            final=case.phase_correlation(OP,'find-best')
            calls=[]
            job._uac_decision=lambda correlation:calls.append(correlation) or (
                {'state':'input-ack-only'} if correlation==seed else None)
            job.update=None;job.document=None;job._tun_grant=lambda:False
            for names,expected in ((['scoped-tun-awaiting-current-input'],'seed'),
                                   (['scoped-tun-awaiting-current-input','active-tun-find-best-awaiting-input'],'find-best')):
                job.read_guest_file=lambda *args:json.dumps({'uacEvents':names,'parkedFiles':[]}).encode()
                job._on_status(serve=False)
                value=json.loads((job.data/'status.json').read_text())
                self.assertEqual(value['uacPhase'],expected)
                self.assertEqual(value['uacInputCorrelationId'],seed if expected=='seed' else final)
                self.assertEqual(set(value['uacDecisions']),{'seed','find-best'})
                self.assertEqual(value['uacDecision'],{'state':'input-ack-only'} if expected=='seed' else None)
            self.assertEqual(calls,[seed,final,seed,final])


class EvidenceTests(unittest.TestCase):
    def fixture(self):
        ready=endpoints()
        values=[('active-tun-direct-endpoint-baseline',{'host':'10.0.2.2','port':31003,'path':ready['witnessPath'],'bodySha256':ready['directSha256']}),
                ('active-tun-off-baseline',{}),
                ('active-tun-ordinary-request-caught',{'host':'10.0.2.2','port':31003,'path':ready['witnessPath'],'bodySha256':ready['caughtSha256']}),
                ('active-tun-direct-probe-witness',{}),
                ('active-tun-find-best-replaced-seed',{'baselineWinner':'owned-b','activeTunWinner':'owned-b','seedRetired':{'explicitOffProven':False}}),
                ('scoped-tun-exact-off-observed',{'exitedAfterOffRequest':True}),
                ('scoped-tun-closing-census',{'closing':{'brokers':[],'routes':[]}}),
                ('active-tun-exact-routes-restored',{'before':{'hostRoutes':[]},'after':{'hostRoutes':[]}}),
                ('dedicated-proxy-lifecycle-known-closed',{})]
        events=[('event-%06d-%s.json'%(i,kind),{'kind':kind,'operationId':OP,'value':value})
                for i,(kind,value) in enumerate(values)]
        ledger=[{'kind':'started'},
                {'kind':'socks-destination','role':'seed','host':'10.0.2.2','port':31003},
                {'kind':'caught-witness','role':'seed','bodySha256':ready['caughtSha256']},
                {'kind':'socks-destination','role':'a','host':'localhost','port':31004},
                {'kind':'socks-destination','role':'b','host':'localhost','port':31004},
                {'kind':'socks-destination','role':'b','host':'localhost','port':31004},
                {'kind':'closed'}]
        ledger=[dict(row,ordinal=i+1) for i,row in enumerate(ledger)]
        return ready,ledger,events

    def test_closed_distinct_positive_witness_and_final_off_are_all_required(self):
        ready,ledger,events=self.fixture()
        result=network.validate_evidence(OP,ready,ledger,events)
        self.assertTrue(result['positiveCaughtDirectWitness'])
        self.assertTrue(result['hostListenersClosed'])
        self.assertTrue(result['seedRetirementDistinctFromOff'])

    def test_loopback_only_uncaught_contaminated_or_unclosed_evidence_cannot_pass(self):
        for mutation in ('loopback','uncaught','contaminated','unclosed','route-left','wrong-winner'):
            ready,ledger,events=self.fixture()
            if mutation=='loopback':events[2][1]['value']['host']='127.0.0.1'
            elif mutation=='uncaught':ledger[2]['bodySha256']=ready['directSha256']
            elif mutation=='contaminated':ledger[4].update(role='seed',host='10.0.2.2',port=31003)
            elif mutation=='unclosed':ledger[-1]['kind']='open'
            elif mutation=='route-left':events[7][1]['value']['after']={'hostRoutes':['left']}
            else:events[4][1]['value']['activeTunWinner']='owned-a'
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):network.validate_evidence(OP,ready,ledger,events)


if __name__=='__main__':unittest.main()
