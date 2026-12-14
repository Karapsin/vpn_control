"""Run the actual active-TUN stage/closing code over finite boundaries and the retained native CANCELLED outcome.

No guest, VM, socket, public scenario, credential or live process is touched.
The final/unknown/collector guards remain production code. Native rerun is separate.
"""
import copy
from contextlib import contextmanager
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from agent_tools import windows_active_tun_case as case
from agent_tools import windows_active_tun_network as network
from agent_tools import windows_tun_stages as stages
from agent_tools import windows_ordinary_dedicated_driver as driver
from agent_tools.tests.test_windows_active_tun_integration import endpoints as endpoint_fixture

SUBJECT=case
FIXTURE=Path(__file__).with_name('fixtures')/'windows_active_tun_seed_cancel'


def cancelled_event():
    value=json.loads((FIXTURE/'native-cancelled-event.json').read_text())
    proof=json.loads((FIXTURE/'provenance.json').read_text())
    if (hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=proof['nativeEventCanonicalSha256']
            or value['ordinal']!=proof['nativeEventOrdinal'] or value['kind']!='scoped-tun-grant-cancelled-known'
            or value['value']['terminal']['code']!='CANCELLED'):
        raise ValueError('original_native_cancelled_event_changed')
    return value


@contextmanager
def before_module():
    raw=(FIXTURE/'windows_active_tun_case.before.source').read_bytes()
    proof=json.loads((FIXTURE/'provenance.json').read_text())
    if len(raw)!=proof['sourceBytes'] or hashlib.sha256(raw).hexdigest()!=proof['sourceSha256']:
        raise ValueError('actual_active_tun_beforeimage_changed')
    name='agent_tools._cancelled_seed_before_'+uuid.uuid4().hex
    module=__import__('types').ModuleType(name);module.__file__=str(FIXTURE/'windows_active_tun_case.before.source');module.__package__='agent_tools';sys.modules[name]=module
    try:
        exec(compile(raw,module.__file__,'exec',dont_inherit=True),module.__dict__);yield module
    finally:sys.modules.pop(name,None)


class StageWorld:
    """The existing fixed endpoint wire shape and a known native seed end, not a rewritten run_stages."""
    def __init__(self,subject,temporary,*,state='cancelled',collector=None):
        self.subject=subject;self.calls=[];self.events=[];self.mode=state
        native=cancelled_event();self.operation=native['operationId'];self.known=copy.deepcopy(native['value'])
        self.owner=SimpleNamespace(request={'operationId':self.operation},event=self.event,tun_operation_leases=[],tun_operation_requested=False)
        if collector:setattr(self.owner,collector,True)
        ready=endpoint_fixture();ready.update(operationId=self.operation,trafficUrl='https://localhost:31004/traffic/'+self.operation,
            witnessPath='/witness/'+self.operation,caughtSha256=hashlib.sha256(network.token(self.operation,'seed')).hexdigest(),
            directSha256=hashlib.sha256(network.token(self.operation,'direct')).hexdigest())
        self.inputs={'sourceSha':'baedcf00edf9e51c76e31eeb27e1fa0f0b170256',
            'activeTun':{'network':ready,'seedCollectorSourceSha256':'e'*64},
            'tun':{'runtimeConfigPath':str(temporary/'runtime.json'),'programData':str(temporary),
                   'variant':'find-best-active-tun','expectedApprovingAdminSid':'S-1-5-21-1-2-3-500'}}
        self.routes={'tunAddresses':[],'hostRoutes':[]}
        self.state={'workspace':temporary/'workspace','identity':self.known['status']['controllerId'],
            'serve':SimpleNamespace(ordinal=3),'inputs':{'runtimeImagePath':'owned-runtime','runtimeSha256':'a'*64}}
        self.status=copy.deepcopy(self.known['status']);self.a='owned-a';self.b=self.status['data']['activeLocationId']
        self.status['data'].update(activeLocationId=self.a,selectedLocationId=self.a,activeMode='proxy-only',configuredMode='proxy-only',restartRequired=False)
        self.status['restartRequired']=False
        self.runtime=SimpleNamespace(result=self.result,finish_operation=self.baseline_finished,capture_proxy_actors=self.actors)
        self.tun=SimpleNamespace(SAMPLER_FIELDS=stages.SAMPLER_FIELDS,decision_id=stages.decision_id,
            begin=self.begin,finish=self.finish,settled=stages.settled)
        self.seed=None
    def event(self,kind,value):self.events.append((kind,value))
    def result(self,_owner,_workspace,_identity,*tail,**options):
        if tail and tail[0]=='--if-revision':tail=tail[2:]
        self.calls.append(tuple(tail))
        if tail==('status',):return copy.deepcopy(self.status)
        if tail[:2]==('locations','select'):
            self.status['data']['selectedLocationId']=self.a if tail[2]=='Owned A'else self.b
        elif tail[:2]==('settings','set'):pass
        elif tail==('--async','find-best'):
            return {'code':'ACCEPTED','operationId':str(uuid.UUID(int=301)),'requestId':str(uuid.UUID(int=302)),'final':False}
        else:raise AssertionError('unexpected finite runtime command '+repr(tail))
        return {'code':'OK','final':True}
    def baseline_finished(self,*args,**kwargs):
        self.status['data'].update(activeLocationId=self.b,selectedLocationId=self.b)
        return {'code':'OK','final':True}
    def actors(self,*args):return {'owner':{'pid':101},'runtime':{'pid':102}}
    def begin(self,owner,state,inputs,*args,**kwargs):
        assert inputs['variant']=='custom-grant'
        assert inputs['uacDecisionId']==stages.decision_id(self.subject.phase_correlation(self.operation,'seed'))
        assert kwargs['active_seed']['correlationId']==self.subject.phase_correlation(self.operation,'seed')
        self.calls.append(('seed-begin',));owner.tun_operation_requested=True
        self.seed={'state':state,'inputs':inputs,'baseline':{'brokers':[],'runtimes':[],'stages':[],'routes':[]},'finished':False}
        owner.tun_operation_leases.append(self.seed);return self.seed
    def finish(self,owner,seed,*args,**kwargs):
        self.calls.append(('seed-finish',))
        terminal=copy.deepcopy(self.known['terminal']);status=copy.deepcopy(self.known['status'])
        if self.mode=='unknown':
            return {'terminal':{'code':'UNKNOWN','final':False},'status':status,'nativeRecord':None}
        seed.update(finished=True,knownEnd='CANCELLED')
        if self.mode=='nonfinal':terminal['final']=False
        if self.mode=='unsettled':seed['finished']=False
        if self.mode=='ready':seed['nativeReady']={'stage':'ready'}
        return {'terminal':terminal,'status':status,'nativeRecord':None,'cancelled':True}
    def run(self):
        with mock.patch.object(self.subject,'route_snapshot',return_value=copy.deepcopy(self.routes)), \
             mock.patch.object(self.subject,'caught_witness',return_value={'controlledNativeBoundary':True}) as witness, \
             mock.patch.object(self.subject,'_replace_seed',side_effect=AssertionError('cancelled seed never advances')):
            result=self.subject.run_stages(self.owner,self.state,self.inputs,self.runtime,None,SimpleNamespace(WindowsNative=lambda:object()),self.tun,None,None,None,None)
            assert witness.call_count==1 and witness.call_args.kwargs=={'expected':'direct'}
            return result
    def close_census(self,rows=(),routes=()):
        observer=SimpleNamespace(WindowsNative=lambda:SimpleNamespace(processes=lambda:list(rows)))
        with mock.patch.object(stages,'tun_routes',return_value=list(routes)):
            return stages.closing(self.owner,self.seed,observer)
    def close_routes(self):
        with mock.patch.object(self.subject,'route_snapshot',return_value=copy.deepcopy(self.routes)):
            return self.subject.after_off(self.owner,self.seed)


class DriverWorld(StageWorld):
    """Actual outer lifecycle/hold closure; only admission and finite native child boundaries are substituted."""
    def __init__(self,subject,temporary,**options):
        super().__init__(subject,temporary,**options)
        self.owner.operation=self.operation;self.owner.children=[]
        self.owner.park=lambda reason,*args:(_ for _ in ()).throw(RuntimeError('park:'+reason))
        self.inputs.update(variant='find-best-active-tun',runtime=self.state['inputs'],branch={},
            modules={name:name for name in ('runtime','observer','branches','activeTun','activeTunNetwork','tun')})
        self.state['serve'].wait=self.wait_serve
        self.runtime.validate_inputs=lambda *args:None
        self.runtime.start_runtime=lambda *args,**kwargs:self.state
        self.runtime.stop_fixture=lambda *args:self.calls.append(('stop-fixture',))
        self.tun.closing=stages.closing
        self.hold=SimpleNamespace(state='armed',
            driver_completed=mock.Mock(side_effect=AssertionError('cancelled case never completes collector')),
            wait_for_release=mock.Mock(side_effect=AssertionError('cancelled case never waits for collector')))
        def make_hold(owner,_inputs):
            owner.caller_collection_hold=self.hold;return self.hold
        self.observer=SimpleNamespace(WindowsNative=lambda:SimpleNamespace(processes=lambda:[]))
        self.branches=SimpleNamespace(close_fixture_files_after_off=lambda *args:self.calls.append(('close-fixture-files',)))
        modules={'runtime':self.runtime,'observer':self.observer,'branches':self.branches,
                 'activeTun':subject,'activeTunNetwork':network,'tun':self.tun,
                 'caller':SimpleNamespace(CallerCollectionHold=make_hold)}
        self.owner.module=lambda path,_alias:modules[path]
        self.cases=SimpleNamespace(off_proxy_and_disconnected_serve=self.off,read=self.quit)
        self.grant={'callerPath':'caller','inputs':{},'receipts':object()}
    def off(self,*args):
        self.calls.append(('public-off',));self.status['data']['runtimeRunning']=False
    def quit(self,*args):
        assert args[-1]=='quit';self.calls.append(('public-quit',));return {'code':'OK','final':True}
    def wait_serve(self):
        assert ('public-quit',)in self.calls
        self.calls.append(('serve-terminal-eof',))
        return {'exitCode':0,'eof':{'stdout':True,'stderr':True}}
    def run(self):
        harness=SimpleNamespace(LIFECYCLE_INPUTS=object(),SYSTEM_COLLECTOR_CLOSE_HOLD=object())
        # Source/input admission is independently covered. This oracle executes the unchanged driver's actual
        # return-tuple assignment, proxy off, real scoped census, after_off, original wait and close_hold logic.
        with mock.patch.object(driver,'lifecycle_inputs',return_value=self.inputs), \
             mock.patch.object(driver,'tun_hold',return_value=self.grant), \
             mock.patch.object(driver,'installed_version'), \
             mock.patch.object(stages,'tun_routes',return_value=[]), \
             mock.patch.object(self.subject,'route_snapshot',return_value=copy.deepcopy(self.routes)), \
             mock.patch.object(self.subject,'caught_witness',return_value={'controlledNativeBoundary':True}), \
             mock.patch.object(self.subject,'_replace_seed',side_effect=AssertionError('cancelled seed never advances')):
            return driver.run_lifecycle(self.owner,self.cases,harness)


class CancelledSeedTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.directory=Path(temporary.name)
    def world(self,**options):return StageWorld(SUBJECT,self.directory,**options)
    def test_known_native_cancelled_seed_returns_its_same_settled_lease_to_the_driver(self):
        world=self.world();lease,outcome=world.run()
        self.assertIs(world.seed,lease)
        self.assertEqual('CANCELLED',outcome['terminal']['code'])
        self.assertTrue(stages.settled(lease))
        self.assertEqual(world.routes,lease['activeTunBeforeRoutes'])
        self.assertIsNone(lease.get('nativeReady'))
        self.assertFalse(lease.get('offFinished',False))
        self.assertFalse(any(kind=='active-tun-find-best-replaced-seed'for kind,_ in world.events))
    def test_actual_outer_lifecycle_closes_cancelled_seed_as_failure_never_as_pass(self):
        world=DriverWorld(SUBJECT,self.directory)
        self.assertEqual(1,world.run())
        self.assertTrue(world.seed['closed'])
        self.assertFalse(world.status['data']['runtimeRunning'])
        self.assertLess(world.calls.index(('public-off',)),world.calls.index(('stop-fixture',)))
        self.assertLess(world.calls.index(('stop-fixture',)),world.calls.index(('public-quit',)))
        self.assertLess(world.calls.index(('public-quit',)),world.calls.index(('serve-terminal-eof',)))
        self.assertIsNone(world.owner.caller_collection_hold)
        self.assertIs(world.hold,world.owner.retired_collection_hold)
        closed=[value for kind,value in world.events if kind=='dedicated-proxy-lifecycle-known-closed']
        self.assertEqual(1,len(closed))
        self.assertEqual('cancelled',closed[0]['knownFailure'])
        self.assertIs(False,closed[0]['nativeAcceptanceComplete'])
        self.assertEqual(1,world.events[-1][1]['result'])
    def test_actual_outer_lifecycle_keeps_unknown_and_requested_collector_unclosed(self):
        for options in ({'state':'unknown'},{'collector':'tun_seed_collector_requested'},
                        {'collector':'tun_collector_requested'}):
            with self.subTest(options=options):
                world=DriverWorld(SUBJECT,self.directory,**options)
                with self.assertRaises(AssertionError):world.run()
                self.assertNotIn(('public-off',),world.calls)
                self.assertNotIn(('public-quit',),world.calls)
                self.assertIs(world.hold,world.owner.caller_collection_hold)
                self.assertFalse(world.seed.get('closed',False))
                self.assertFalse(any(kind=='dedicated-proxy-lifecycle-known-closed'for kind,_ in world.events))
    def test_original_native_beforeimage_raises_before_assigning_that_known_lease(self):
        with before_module()as original:
            world=StageWorld(original,self.directory)
            with self.assertRaisesRegex(AssertionError,'^active-tun-seed-not-ready$'):world.run()
            self.assertTrue(stages.settled(world.seed))
        self.assertEqual('CANCELLED',self.world().run()[1]['terminal']['code'])
    def test_known_no_tun_closes_only_after_actual_scoped_census_and_original_routes(self):
        world=self.world();world.run()
        with self.assertRaisesRegex(AssertionError,'exact-off-before-route-closure'):world.close_routes()
        self.assertEqual(world.seed['baseline'],world.close_census())
        self.assertEqual(world.routes,world.close_routes())
        self.assertEqual('active-tun-cancelled-seed-routes-restored',world.events[-1][0])
        # This is the driver's unchanged terminal boundary: an unrequested hold retires, never claims native success.
        hold=SimpleNamespace(state='armed',driver_completed=mock.Mock(side_effect=AssertionError('not requested')),
            wait_for_release=mock.Mock(side_effect=AssertionError('not requested')))
        world.owner.caller_collection_hold=hold
        self.assertEqual(1,driver.close_hold(world.owner,hold,1))
        self.assertIsNone(world.owner.caller_collection_hold)
        self.assertIs(hold,world.owner.retired_collection_hold)
    def test_beforeimage_route_closing_also_refuses_the_already_censused_known_seed(self):
        world=self.world();world.run();world.close_census()
        with before_module()as original:
            with mock.patch.object(original,'route_snapshot',return_value=copy.deepcopy(world.routes)):
                with self.assertRaisesRegex(AssertionError,'exact-off-before-route-closure'):
                    original.after_off(world.owner,world.seed)
        self.assertEqual(world.routes,world.close_routes())
    def test_unknown_unsettled_nonfinal_or_any_requested_collector_stays_unreturned(self):
        variants=[{'state':'unknown'},{'state':'unsettled'},{'state':'nonfinal'},{'state':'ready'},
                  {'collector':'tun_seed_collector_requested'},{'collector':'tun_collector_requested'}]
        for options in variants:
            with self.subTest(options=options):
                world=self.world(**options)
                with self.assertRaises(AssertionError):world.run()
                self.assertFalse(world.seed.get('activeTunSeedCancelledKnown',False))
                self.assertFalse(world.seed.get('closed',False))
    def test_live_broker_runtime_private_stage_or_route_cannot_bypass_closing(self):
        for kind in ('broker','runtime','stage','route'):
            with self.subTest(kind=kind):
                world=self.world();world.run();rows=[];routes=[];directory=None
                if kind=='broker':rows=[{'pid':81,'name':'vpn-control-vpn-broker.exe'}]
                elif kind=='runtime':rows=[{'pid':82,'name':'sing-box.exe'}]
                elif kind=='stage':directory=self.directory/'vpn-control-vpn-00000000-0000-4000-8000-000000000001';directory.mkdir()
                else:routes=[['GetIpForwardTable','172.19.250.2']]
                try:
                    with self.assertRaisesRegex(AssertionError,'scoped-state-left-behind'):world.close_census(rows,routes)
                    with self.assertRaisesRegex(AssertionError,'exact-off-before-route-closure'):world.close_routes()
                finally:
                    if directory:directory.rmdir()
    def test_late_collector_or_changed_route_is_still_unclosed(self):
        world=self.world();world.run();world.close_census()
        world.owner.tun_seed_collector_requested=True
        with self.assertRaisesRegex(AssertionError,'cancelled-seed-not-settled'):world.close_routes()
        world.owner.tun_seed_collector_requested=False
        with mock.patch.object(SUBJECT,'route_snapshot',return_value={'tunAddresses':[],'hostRoutes':['changed']}):
            with self.assertRaisesRegex(AssertionError,'owned-route-not-restored'):SUBJECT.after_off(world.owner,world.seed)
    def test_real_grant_still_requires_its_exact_off_record(self):
        owner=SimpleNamespace(event=mock.Mock());lease={'closed':True,'activeTunBeforeRoutes':{'tunAddresses':[],'hostRoutes':[]}}
        with mock.patch.object(SUBJECT,'route_snapshot')as snapshot:
            with self.assertRaisesRegex(AssertionError,'exact-off-before-route-closure'):SUBJECT.after_off(owner,lease)
            snapshot.assert_not_called()
        lease['offFinished']=True
        with mock.patch.object(SUBJECT,'route_snapshot',return_value=lease['activeTunBeforeRoutes']):self.assertEqual(lease['activeTunBeforeRoutes'],SUBJECT.after_off(owner,lease))


if __name__=='__main__':unittest.main()
