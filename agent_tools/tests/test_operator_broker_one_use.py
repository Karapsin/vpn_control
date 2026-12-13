"""Local physical-source controls. No ready observation/admission is manufactured.
Whole broker functions stop at actual WindowsBackend.observe entry; exact start
prefix reaches real ScenarioExecutor duplicate and real review-entry denial only.
"""
import ast
import concurrent.futures
import errno
import hashlib
import json
import os
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from agent_tools import native_review_source_closure as custody
from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as native
from agent_tools import readiness
from agent_tools import readiness_windows as windows
from agent_tools import ssh_transport as transport
from agent_tools import windows_uac_decision as uac
from agent_tools.tests.test_native_vm_spec import request as vm_request

FIXTURES = Path(__file__).with_name('fixtures') / 'operator_broker_one_use'
PROVENANCE_BYTES = 5235
PROVENANCE_SHA256 = '622f1a3c8a9cb1cf12a1dd04461efe336eb578ce6835f3524dc9f99a39d8f9da'
ORIGIN_SHA256 = {
    'before': '748a3701e8f2d5b6e167ed355f3e5fcf9fcea2bc7c66050f485fcd61b4c52ac5',
    'fixed': 'cfffefca16881452961076c08e4f5e71fa987eed2e02d3f8c0d656e9556a379e',
    'close-before': 'cfffefca16881452961076c08e4f5e71fa987eed2e02d3f8c0d656e9556a379e',
    'close-fixed': 'e422d504143ea9f19dc011f3745c70d40378607efc8762c27ca6afe5b9f3e998',
}
FRAGMENT_PINS = {
    # Raw length, raw SHA-256, whole-source origin, complete AST roles in source order.
    'helpers.source': (
        239, 'af4eebe5883ae57edf0172cc73162a587dd4a037d39da7059c29db79f4f30289',
        'before', (('FunctionDef', 'need'), ('FunctionDef', 'digest'), ('FunctionDef', 'generation')),
    ),
    'broker.before.source': (
        9343, '5a2277ef681452124f5c8722957c1a356aa0e41c9e310d2ad0dcf23e9d572ed7',
        'before', (('FunctionDef', 'broker_bootstrap'),),
    ),
    'broker.fixed.source': (
        9460, '73ba915bed7b9ae2bf5f4617c91fd9d6360f26888ad84569deb6cd748844b1e9',
        'fixed', (('FunctionDef', 'broker_bootstrap'),),
    ),
    'purpose.fixed.source': (
        6478, '79cf107c623a85857741e73755ea4478d28919b89d4e658152ee6d5623e9e982',
        'close-fixed', (('ClassDef', 'BrokerPurpose'),),
    ),
    'prepare.fixed.source': (
        632, 'ca1db9a00de705a4463b8de7c0d829ff667bdd80c39f4821d535a87640f95ba1',
        'fixed', (('FunctionDef', 'prepare_broker_purpose'),),
    ),
    'purpose.close-before.source': (
        5986, '8772ec3f6609eacbf77d5a87f667d3882bbdcc68f72367313b3c223f28b8dded',
        'close-before', (('ClassDef', 'BrokerPurpose'),),
    ),
}


def read_captured_bytes(path, expected_bytes, expected_sha):
    raw = path.read_bytes()
    if len(raw) != expected_bytes:
        raise ValueError(f'Captured broker byte length mismatch: {path.name}')
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError(f'Captured broker SHA-256 mismatch: {path.name}')
    return raw


def verify_projection(name, raw, records, roles):
    text = raw.decode('utf-8')
    nodes = ast.parse(text, filename=name).body
    actual_roles = tuple((type(node).__name__, getattr(node, 'name', None)) for node in nodes)
    if actual_roles != roles or len(records) != len(nodes):
        raise ValueError(f'Captured broker AST role mismatch: {name}')
    segments = []
    for node, record in zip(nodes, records):
        segment = ast.get_source_segment(text, node).encode('utf-8')
        if (
            record['kind'] != type(node).__name__
            or record['column'] != node.col_offset
            or record['endColumn'] != node.end_col_offset
            or record['endLine'] - record['line'] != node.end_lineno - node.lineno
            or record['sourceSha256'] != hashlib.sha256(segment).hexdigest()
        ):
            raise ValueError(f'Captured broker AST node mismatch: {name}')
        segments.append(segment)
    if b'\n\n'.join(segments) + b'\n' != raw:
        raise ValueError(f'Captured broker AST projection mismatch: {name}')


def load_captured_fragments(directory):
    raw_provenance = read_captured_bytes(directory / 'provenance.json', PROVENANCE_BYTES, PROVENANCE_SHA256)
    provenance = json.loads(raw_provenance)
    if provenance['schema'] != 'captured-operator-broker-ast/v1':
        raise ValueError('Captured broker provenance schema mismatch')
    rows = provenance['fragments']
    if [row['file'] for row in rows] != list(FRAGMENT_PINS):
        raise ValueError('Captured broker fragment inventory mismatch')

    fragments = {}
    for row in rows:
        name = row['file']
        length, sha, origin, _ = FRAGMENT_PINS[name]
        if (row['fragmentSha256'], row['origin'], row['wholeSourceSha256']) != (
            sha, origin, ORIGIN_SHA256[origin]
        ):
            raise ValueError(f'Captured broker provenance origin mismatch: {name}')
        fragments[name] = read_captured_bytes(directory / name, length, sha)
    for row in rows:
        name = row['file']
        verify_projection(name, fragments[name], row['nodes'], FRAGMENT_PINS[name][3])
    return raw_provenance, types.MappingProxyType(fragments)


CAPTURED_PROVENANCE, FRAGMENTS = load_captured_fragments(FIXTURES)

MACHINE='33333333-4444-4555-8666-777777777777'
OPERATION='44444444-5555-4666-8777-888888888888'
LEASE='55555555-6666-4777-8888-999999999999'
SID='S-1-5-21-1-2-3-1004'
BOOT='22222222-3333-4444-8555-666666666666'
REQUEST={'scenarioId':'windows-scoped-tun.restart-deny','host':'fixture','environment':MACHINE,'bundleHash':'a'*64,'artifactIds':{'bundleManifest':'sha256-'+'a'*64},'correlationId':OPERATION}
CFG={'deploymentId':MACHINE,'expectedActualSid':SID,'nativeOwnerBudgetSeconds':7200,'leaseTtlSeconds':10800,'operations':{'brokerBootstrap':OPERATION,'leaseAdmission':LEASE},'publishedSourceCommit':'a'*40,'source37Manifest':{'relativePath':'fixture-only.json','sha256':'b'*64},'expectedCallerSha256':'c'*64,'setupRequest':{'sha256':'d'*64}}
spec=vm_request();spec.update(deploymentId=MACHINE,host='fixture',root='/owned/broker-fixture')
BINDING={'provider':'raw-qemu-windows','spec':spec,'setup':{'imageName':'Windows 11 Pro','locale':'en-US','user':'fixture','administrator':'fixtureadmin'},'context':{'hostBootId':BOOT,'pending':[]},'uri':None,'domain':None,'xmlSha256':None}
POSIX_COORDINATOR=os.name=='posix'and execution.fcntl is not None and all(hasattr(os,name)for name in ('O_NOFOLLOW','O_DIRECTORY','getuid','geteuid'))
FD_CLOSE_CONTROLS=sys.implementation.name=='cpython'and all(hasattr(os,name)for name in ('open','close','fstat'))and hasattr(sys,'setprofile')
MODULES=(windows,readiness,execution,native,uac,custody,transport)
SDK_PINS={Path(m.__file__):hashlib.sha256(Path(m.__file__).read_bytes()).hexdigest()for m in MODULES}

def fragment(name):
    return FRAGMENTS[name]


def caller_code(variant, fragments=FRAGMENTS):
    broker = f'broker.{variant}.source'
    names = ('helpers.source', 'purpose.fixed.source', 'prepare.fixed.source', broker)
    body = b'\n'.join(fragments[name] for name in names)
    return compile(body, str(FIXTURES / broker), 'exec', dont_inherit=True)


def purpose_code(variant, fragments=FRAGMENTS):
    purpose = f'purpose.{variant}.source'
    body = fragments['helpers.source'] + b'\n' + fragments[purpose]
    return compile(body, str(FIXTURES / purpose), 'exec', dont_inherit=True)

def broker_node(variant):
    return next(n for n in ast.parse(fragment('broker.'+variant+'.source')).body if isinstance(n,ast.FunctionDef))

class NativeDenied(BaseException):pass

def guard_actual_private_sources():
    # Per-test imported SDK source integrity, never a guest/route admission proof.
    for path,sha in SDK_PINS.items():
        if hashlib.sha256(path.read_bytes()).hexdigest()!=sha:raise ValueError('actual_sdk_changed')
    for module in MODULES:
        code=getattr(module,'_EXECUTING_CODE',None)
        if code is not None and code!=compile(Path(module.__file__).read_bytes(),module.__file__,'exec',dont_inherit=True):raise ValueError('actual_sdk_not_physical_source')

def world(root,*,variant='fixed',on_claim=None):
    root.mkdir(mode=0o700,parents=True,exist_ok=True);(root/'.runtime').mkdir(mode=0o700,exist_ok=True)
    env={'ROOT':root,'MACHINE':MACHINE,'Path':Path,'os':os,'stat':stat,'json':json,'hashlib':hashlib,'errno':errno,'time':time,'sys':sys}
    exec(caller_code(variant),env)
    plan=execution.ScenarioPlan.from_mapping(REQUEST);driver=native.NativeScenarioWindowsDriver(root,lambda _plan:root,route='direct',clean_start=True);executor=execution.ScenarioExecutor(root/'.rag_index/native-scenario-executions',driver)
    logs={};lock=threading.Lock()
    def save(name,value):
        with lock:
            if name in logs:raise FileExistsError(name)
            logs[name]=value
        if name=='broker-purpose-claimed.private.json'and on_claim is not None:on_claim(executor,plan)
    ctx={'save':save,'guard':guard_actual_private_sources,'windows':windows,'readiness':readiness,'uac':uac,'driver':driver,'executor':executor,'plan':plan,'request':REQUEST,'row':native._row(plan.scenario_id),'binding':BINDING,'owners':[],'purposeGuards':[],'purposeClosures':[],'backendClosures':[]}
    return env,ctx,logs

def invoke(root,*,variant='fixed',on_claim=None):
    env,ctx,logs=world(root,variant=variant,on_claim=on_claim);reached=[];old=sys.gettrace()
    def deny(frame,event,arg):
        if event=='call'and frame.f_code is windows.WindowsBackend.observe.__code__:
            reached.append('actual WindowsBackend.observe');raise NativeDenied()
        if event=='call'and frame.f_code in {windows.WindowsBackend._run.__code__,windows.WindowsBackend._run_once.__code__,native.NativeScenarioWindowsDriver.submit.__code__,uac._send.__code__,transport.run_ssh.__code__}:raise AssertionError('Unexpected native dispatch boundary')
        return deny
    error=None
    try:
        if old is not None:raise ValueError('unexpected_prior_trace')
        sys.settrace(deny)
        try:env['broker_bootstrap'](CFG,ctx)
        except BaseException as caught:error=caught
    finally:
        sys.settrace(old)
        for label,owner in reversed(ctx['owners']):owner.close()
    return error,reached,ctx,logs

def create_original(executor,plan):
    # Genuine SDK durable INTENT, as a pre-submit crash leaves; no driver submit.
    assert executor._create_intent(executor._new_record(plan))

class NoNativeTestCase(unittest.TestCase):
    current_variant='fixed'
    def setUp(self):
        self.process_barrier=mock.patch('subprocess.Popen',side_effect=AssertionError('Native/remote process forbidden in caller unit test'))
        self.process_mock=self.process_barrier.start();self.addCleanup(self.process_barrier.stop)
        self.addCleanup(lambda:self.assertEqual(0,self.process_mock.call_count))


@unittest.skipUnless(POSIX_COORDINATOR,'actual private journal/dirfd fixture requires POSIX capabilities')
class WholeBrokerFenceTests(NoNativeTestCase):
    def setUp(self):
        super().setUp();self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
    def tearDown(self):self.tmp.cleanup()
    def assert_fenced(self,result,reason):
        error,reached,ctx,logs=result
        self.assertEqual([],reached,'whole caller reached actual native observation before refusing original purpose')
        self.assertIsInstance(error,ValueError);self.assertEqual(reason,str(error))
        self.assertTrue(all(x['closed']and not x['remainingOwnedFds']for x in ctx['purposeClosures']))
    def test_existing_real_canonical_intent_refuses(self):
        env,ctx,logs=world(self.root);create_original(ctx['executor'],ctx['plan'])
        self.assert_fenced(invoke(self.root,variant=self.current_variant),'broker_existing_canonical_purpose')
    def test_existing_driver_private_purpose_refuses(self):
        env,ctx,logs=world(self.root);ctx['driver']._local(ctx['plan']).mkdir(mode=0o700,parents=True)
        self.assert_fenced(invoke(self.root,variant=self.current_variant),'broker_existing_driver_purpose')
    def test_existing_lease_purpose_refuses(self):
        p=self.root/'.runtime/readiness-windows-leases'/CFG['operations']['leaseAdmission'];p.mkdir(mode=0o700,parents=True)
        self.assert_fenced(invoke(self.root,variant=self.current_variant),'broker_existing_lease_purpose')
    def test_crash_empty_purpose_directory_is_permanent(self):
        runtime = self.root / '.runtime'
        parent = runtime / 'ordinary-broker-bootstrap'
        purpose = parent / REQUEST['correlationId']
        # parents=True gives intermediate directories the process's default mode.
        for directory in (runtime, parent, purpose):
            directory.mkdir(mode=0o700)
        self.assert_fenced(invoke(self.root,variant=self.current_variant),'broker_purpose_already_consumed')
        self.assertEqual([], list(purpose.iterdir()))

    def test_unsafe_purpose_ancestors_refuse_without_consuming(self):
        for ancestor, mode in (('.runtime', 0o775), ('ordinary-broker-bootstrap', 0o755)):
            with self.subTest(ancestor=ancestor), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                runtime = root / '.runtime'
                parent = runtime / 'ordinary-broker-bootstrap'
                runtime.mkdir(mode=0o700)
                parent.mkdir(mode=0o700)
                invalid = runtime if ancestor == '.runtime' else parent
                invalid.chmod(mode)
                result = invoke(root, variant=self.current_variant)
                self.assert_fenced(result, 'broker_purpose_directory_metadata')
                self.assertFalse((parent / REQUEST['correlationId']).exists())
                self.assertEqual(mode, stat.S_IMODE(invalid.stat().st_mode))
    def test_fresh_whole_function_reaches_real_observe_and_closes_backend(self):
        error,reached,ctx,logs=invoke(self.root,variant=self.current_variant)
        self.assertIsInstance(error,NativeDenied);self.assertEqual(['actual WindowsBackend.observe'],reached)
        self.assertTrue(logs['owned-backend-close.private.json']['allClosed'])
        if self.current_variant=='fixed':
            intent=self.root/'.runtime/ordinary-broker-bootstrap'/REQUEST['correlationId']/'intent.json'
            row=json.loads(intent.read_text());self.assertEqual(row['request'],REQUEST);self.assertEqual(row['leaseOperationId'],CFG['operations']['leaseAdmission']);self.assertFalse(row['replayAllowed']);self.assertTrue(ctx['purposeClosures'][0]['closed'])
    def test_restart_after_denied_frontier_cannot_acquire_again(self):
        first=invoke(self.root,variant=self.current_variant);self.assertIsInstance(first[0],NativeDenied)
        self.assert_fenced(invoke(self.root,variant=self.current_variant),'broker_purpose_already_consumed')
    def test_two_racing_whole_callers_only_one_reaches_real_observe(self):
        barrier=threading.Barrier(2)
        def call():barrier.wait(timeout=10);return invoke(self.root,variant=self.current_variant)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2)as pool:
            futures=[pool.submit(call)for _ in range(2)];results=[f.result(timeout=60)for f in futures]
        self.assertEqual(1,sum(bool(x[1])for x in results),'atomic purpose must allow exactly one inert frontier')
        other=next(x for x in results if not x[1]);self.assert_fenced(other,'broker_purpose_already_consumed')
    def test_canonical_race_after_purpose_claim_refuses_before_observe(self):
        if self.current_variant=='before':self.skipTest('V1 has no claim callback; actual two-caller OS race is the shared causal race oracle')
        self.assert_fenced(invoke(self.root,variant=self.current_variant,on_claim=create_original),'broker_existing_canonical_purpose')

    def test_preserved_before_existing_and_restart_controls_reach_denied_observe(self):
        for kind in ('canonical','driver','lease','empty-purpose','restart'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory()as directory:
                root=Path(directory).resolve();env,ctx,logs=world(root,variant='before')
                if kind=='canonical':create_original(ctx['executor'],ctx['plan'])
                elif kind=='driver':ctx['driver']._local(ctx['plan']).mkdir(mode=0o700,parents=True)
                elif kind=='lease':(root/'.runtime/readiness-windows-leases'/LEASE).mkdir(mode=0o700,parents=True)
                elif kind=='empty-purpose':(root/'.runtime/ordinary-broker-bootstrap'/OPERATION).mkdir(mode=0o700,parents=True)
                elif kind=='restart':self.assertIsInstance(invoke(root,variant='before')[0],NativeDenied)
                error,reached,owners,evidence=invoke(root,variant='before')
                self.assertIsInstance(error,NativeDenied)
                self.assertEqual(['actual WindowsBackend.observe'],reached)
                self.assertTrue(evidence['owned-backend-close.private.json']['allClosed'])

    def test_preserved_before_racing_callers_both_reach_denied_observe(self):
        barrier=threading.Barrier(2)
        def call():barrier.wait(timeout=10);return invoke(self.root,variant='before')
        with concurrent.futures.ThreadPoolExecutor(max_workers=2)as pool:
            results=[f.result(timeout=60)for f in [pool.submit(call)for _ in range(2)]]
        self.assertEqual(2,sum(bool(result[1])for result in results))
        self.assertTrue(all(isinstance(result[0],NativeDenied)for result in results))


@unittest.skipUnless(POSIX_COORDINATOR,'actual private journal/dirfd fixture requires POSIX capabilities')
class ActualSdkDuplicateAndCleanupTests(NoNativeTestCase):
    def duplicate_prefix(self,variant):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d).resolve();env,ctx,logs=world(root,variant=variant);create_original(ctx['executor'],ctx['plan'])
            # Exact whole-function AST prefix, not a simulated start/duplicate result.
            rowwith=next(n for n in ast.walk(broker_node(variant))if isinstance(n,ast.With)and any(isinstance(i.context_expr,ast.Call)and isinstance(i.context_expr.func,ast.Attribute)and i.context_expr.func.attr=='row_admission'for i in n.items))
            prefix=[]
            for node in rowwith.body:
                if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='end'for t in node.targets):break
                prefix.append(node)
            scope=dict(env,executor=ctx['executor'],request=REQUEST,save=ctx['save'],guard=ctx['guard'])
            reached=[]
            def deny(frame,event,arg):
                if event=='call'and frame.f_code is uac.review.__code__:reached.append('real uac.review');raise NativeDenied()
                return deny
            caught=None;sys.settrace(deny)
            try:
                exec(compile(ast.Module(body=prefix,type_ignores=[]),str(FIXTURES/('broker.'+variant+'.source')),'exec',dont_inherit=True),scope)
                uac.review(root,{'host':'archlinux','environment':CFG['deploymentId'],'correlationId':REQUEST['correlationId'],'prompt':'vpn-broker','decision':'deny'},direct=True)
            except BaseException as error:caught=error
            finally:sys.settrace(None)
            return caught,reached,logs

    def test_exact_start_prefix_rejects_sdk_duplicate_before_actual_review_entry(self):
        caught,reached,logs=self.duplicate_prefix(self.current_variant)
        self.assertEqual([],reached,'duplicate SDK start must not reach public review again')
        self.assertIsInstance(caught,ValueError);self.assertEqual('broker_duplicate_start_refused',str(caught))
        self.assertTrue(logs['native-first-result.private.json']['duplicate'])

    def test_preserved_before_duplicate_start_reaches_denied_public_review(self):
        caught,reached,logs=self.duplicate_prefix('before')
        self.assertIsInstance(caught,NativeDenied);self.assertEqual(['real uac.review'],reached)
        self.assertTrue(logs['native-first-result.private.json']['duplicate'])

    def test_exact_finally_closes_both_actual_backend_owned_fds_on_primary_error(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d).resolve();env,ctx,logs=world(root,variant=self.current_variant);backends=[];fds=[]
            for i in range(2):
                p=root/('owned-'+str(i));p.write_bytes(b'own local FD only');os.chmod(p,0o600)
                held=custody._Held();held.read(str(p),hashlib.sha256(p.read_bytes()).hexdigest());fds+=list(held.fds)
                actual=windows.WindowsBackend(root,BINDING,CFG['expectedActualSid'],guard=guard_actual_private_sources)
                actual.reservation_proof=held  # Actual local close sink only; no ready/proof/admission is claimed.
                backends.append(actual)
            outer=next(n for n in broker_node(self.current_variant).body if isinstance(n,ast.Try))
            scope=dict(env,ctx=ctx,save=ctx['save'],lease=types.SimpleNamespace(backend=backends[0]),backend=backends[1],primary=NativeDenied(),close_records=[])
            exec(compile(ast.Module(body=outer.finalbody,type_ignores=[]),str(FIXTURES/('broker.'+self.current_variant+'.source')),'exec',dont_inherit=True),scope)
            self.assertEqual(2,len(ctx['backendClosures']));self.assertTrue(all(x['closed']for x in ctx['backendClosures']))
            for fd in fds:
                with self.assertRaises(OSError)as error:os.fstat(fd)
                self.assertEqual(errno.EBADF,error.exception.errno)


@unittest.skipUnless(FD_CLOSE_CONTROLS,'real descriptor close/profile capabilities unavailable')
class PurposeCloseAckTests(NoNativeTestCase):
    purpose_variant='fixed'
    def close_control(self,variant,*,reuse=False,failed=False,same_file=False):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();own=root/'own';other=root/'other'
            own.write_bytes(b'own generation');other.write_bytes(b'other owner')
            os.chmod(own,0o600);os.chmod(other,0o600)
            env={'Path':Path,'os':os,'stat':stat,'json':json,'hashlib':hashlib,'errno':errno}
            exec(purpose_code(variant),env)
            ctx={'purposeClosures':[]};purpose=env['BrokerPurpose'](root,CFG,ctx)
            held=os.open(own,os.O_RDONLY);purpose.fds.append(held)
            if failed:os.close(held)
            foreign=[];events=[];error=None;old_profile=sys.getprofile()
            self.assertIsNone(old_profile)
            def profile(frame,event,arg):
                if frame.f_code is purpose.close.__code__ and arg is os.close:
                    if event=='c_call':events.append('attempt')
                    if event=='c_return'and reuse and not foreign:
                        # Deterministic real OS reuse immediately after its real close ACK,
                        # before any Python post-close bookkeeping. No API is replaced.
                        foreign.append(os.open(own if same_file else other,os.O_RDONLY))
                        if foreign[-1]!=held:raise AssertionError('owned FD number was not reused by control')
            try:
                sys.setprofile(profile)
                try:purpose.close()
                except BaseException as caught:error=caught
                finally:sys.setprofile(old_profile)
                if failed:
                    foreign.append(os.open(other,os.O_RDONLY));self.assertEqual(held,foreign[-1])
                first_attempts=len(events);events.clear()
                sys.setprofile(profile)
                try:purpose.close()  # Any error remains final; never retry a possible other owner.
                finally:sys.setprofile(old_profile)
                second_attempts=len(events)
                foreign_open=bool(foreign)and all(os.fstat(fd).st_ino==(own if same_file else other).stat().st_ino for fd in foreign)
                if not foreign:
                    with self.assertRaises(OSError)as caught:os.fstat(held)
                    self.assertEqual(errno.EBADF,caught.exception.errno)
                return {'error':error,'closures':ctx['purposeClosures'],'firstAttempts':first_attempts,'secondAttempts':second_attempts,'foreignOpen':foreign_open}
            finally:
                sys.setprofile(old_profile)
                for fd in foreign:os.close(fd)

    def test_successful_close_ack_ends_generation_despite_real_numeric_reuse(self):
        result=self.close_control(self.purpose_variant,reuse=True)
        self.assertIsNone(result['error']);self.assertTrue(result['closures'][0]['closed'])
        self.assertTrue(result['foreignOpen']);self.assertEqual((1,0),(result['firstAttempts'],result['secondAttempts']))

    def test_successful_ack_also_survives_same_file_reopened_on_same_number(self):
        result=self.close_control(self.purpose_variant,reuse=True,same_file=True)
        self.assertIsNone(result['error']);self.assertTrue(result['closures'][0]['closed'])
        self.assertTrue(result['foreignOpen']);self.assertEqual((1,0),(result['firstAttempts'],result['secondAttempts']))

    def test_preserved_before_false_unknown_on_real_numeric_reuse(self):
        result=self.close_control('close-before',reuse=True)
        self.assertIsInstance(result['error'],ValueError);self.assertEqual('broker_purpose_close_failed',str(result['error']))
        self.assertFalse(result['closures'][0]['closed']);self.assertTrue(result['foreignOpen'])
        self.assertEqual((1,0),(result['firstAttempts'],result['secondAttempts']))

    def test_live_owned_fd_has_one_ack_and_no_retry(self):
        result=self.close_control(self.purpose_variant)
        self.assertIsNone(result['error']);self.assertTrue(result['closures'][0]['closed'])
        self.assertEqual((1,0),(result['firstAttempts'],result['secondAttempts']))

    def test_failed_close_stays_unknown_and_never_retries_reused_number(self):
        result=self.close_control(self.purpose_variant,failed=True)
        self.assertIsInstance(result['error'],ValueError);self.assertEqual('broker_purpose_close_failed',str(result['error']))
        self.assertFalse(result['closures'][0]['closed']);self.assertTrue(result['foreignOpen'])
        self.assertEqual((1,0),(result['firstAttempts'],result['secondAttempts']))



class PortableBrokerMetadataTests(NoNativeTestCase):
    def inert_original(self,ctx):
        executor=ctx['executor'];plan=ctx['plan']
        if POSIX_COORDINATOR:create_original(executor,plan)
        else:
            # Actual producer serialization only; never pretend Windows has flock/dirfd.
            record=executor._new_record(plan)
            path=executor.journal_directory/(plan.correlation_id+'.json')
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(json.dumps(record))

    def test_existing_purposes_refuse_before_posix_or_native_boundaries(self):
        for kind in ('canonical','driver','lease'):
            for variant in ('before','fixed'):
                with self.subTest(kind=kind,variant=variant),tempfile.TemporaryDirectory()as directory:
                    root=Path(directory).resolve();env,ctx,logs=world(root,variant=variant)
                    if kind=='canonical':self.inert_original(ctx)
                    elif kind=='driver':ctx['driver']._local(ctx['plan']).mkdir(mode=0o700,parents=True)
                    else:(root/'.runtime/readiness-windows-leases'/LEASE).mkdir(mode=0o700,parents=True)
                    error,reached,owners,evidence=invoke(root,variant=variant)
                    if variant=='before':
                        self.assertIsInstance(error,NativeDenied);self.assertEqual(['actual WindowsBackend.observe'],reached)
                    else:
                        self.assertIsInstance(error,ValueError);self.assertEqual('broker_existing_'+kind+'_purpose',str(error));self.assertEqual([],reached)

    def test_actual_purpose_serialization_binds_request_source_and_original_ids(self):
        cls=next(n for n in ast.parse(fragment('purpose.fixed.source')).body if isinstance(n,ast.ClassDef))
        acquire=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=='acquire')
        nodes=[n for n in acquire.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id in ('identity','raw')for t in n.targets)]
        self.assertEqual(2,len(nodes))
        scope={'cfg':CFG,'plan':execution.ScenarioPlan.from_mapping(REQUEST),'request':REQUEST,'MACHINE':MACHINE,'json':json}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-purpose-serialization','exec',dont_inherit=True),scope)
        record=json.loads(scope['raw']);self.assertEqual(scope['identity'],record)
        self.assertEqual(REQUEST,record['request']);self.assertEqual(OPERATION,record['correlationId']);self.assertEqual(LEASE,record['leaseOperationId'])
        self.assertEqual(CFG['source37Manifest'],record['source37Manifest']);self.assertEqual(CFG['publishedSourceCommit'],record['sourceCommit'])
        self.assertEqual(CFG['expectedCallerSha256'],record['callerSha256']);self.assertEqual(CFG['setupRequest']['sha256'],record['requestFileSha256']);self.assertIs(False,record['replayAllowed'])

    def test_actual_sdk_duplicate_projection_is_rejected_before_public_review(self):
        for variant in ('before','fixed'):
            with self.subTest(variant=variant),tempfile.TemporaryDirectory()as directory:
                root=Path(directory).resolve();env,ctx,logs=world(root,variant=variant)
                if POSIX_COORDINATOR:
                    create_original(ctx['executor'],ctx['plan']);reply=ctx['executor'].start(REQUEST)
                else:
                    # Genuine platform refusal remains intact; the existing serializer/
                    # projector is the honest portable seam, never a fake SDK response.
                    with self.assertRaises(execution.ScenarioExecutionError):ctx['executor'].start(REQUEST)
                    record=json.loads(json.dumps(ctx['executor']._new_record(ctx['plan'])))
                    reply=ctx['executor']._public(record,duplicate=True)
                self.assertTrue(reply['duplicate'])
                row=next(n for n in ast.walk(broker_node(variant))if isinstance(n,ast.With)and any(isinstance(i.context_expr,ast.Call)and isinstance(i.context_expr.func,ast.Attribute)and i.context_expr.func.attr=='row_admission'for i in n.items))
                prefix=[]
                for node in row.body:
                    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='end'for t in node.targets):break
                    if isinstance(node,ast.Expr):prefix.append(node)
                scope=dict(env,case_result=reply,save=ctx['save'],guard=ctx['guard']);reached=[];caught=None
                def deny(frame,event,arg):
                    if event=='call'and frame.f_code is uac.review.__code__:reached.append(True);raise NativeDenied()
                    return deny
                sys.settrace(deny)
                try:
                    exec(compile(ast.Module(body=prefix,type_ignores=[]),'actual-post-start-guard','exec',dont_inherit=True),scope)
                    uac.review(root,{'host':'fixture','environment':MACHINE,'correlationId':OPERATION,'prompt':'vpn-broker','decision':'deny'},direct=True)
                except BaseException as error:caught=error
                finally:sys.settrace(None)
                if variant=='before':self.assertIsInstance(caught,NativeDenied);self.assertEqual([True],reached)
                else:self.assertIsInstance(caught,ValueError);self.assertEqual('broker_duplicate_start_refused',str(caught));self.assertEqual([],reached)


class CapturedSourceIntegrityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.provenance = CAPTURED_PROVENANCE
        (self.directory / 'provenance.json').write_bytes(self.provenance)
        for name, raw in FRAGMENTS.items():
            (self.directory / name).write_bytes(raw)

    def test_changed_source_is_refused_before_ast_parse(self):
        name = 'broker.before.source'
        raw = FRAGMENTS[name]
        mutations = (
            ('byte length', raw + b'\n'),
            ('SHA-256', b'\0' + raw[1:]),
        )
        for check, changed in mutations:
            with self.subTest(check=check):
                (self.directory / name).write_bytes(changed)
                with mock.patch.object(ast, 'parse', side_effect=AssertionError('Unchecked AST input')):
                    with self.assertRaisesRegex(ValueError, f'{check} mismatch: broker[.]before[.]source'):
                        load_captured_fragments(self.directory)

    def test_self_repinned_provenance_is_refused_before_parsing(self):
        name = 'broker.before.source'
        raw = FRAGMENTS[name]
        changed = b'\0' + raw[1:]
        new_sha = hashlib.sha256(changed).hexdigest().encode('ascii')
        old_sha = hashlib.sha256(raw).hexdigest().encode('ascii')
        self.assertEqual(1, self.provenance.count(old_sha))
        (self.directory / name).write_bytes(changed)
        (self.directory / 'provenance.json').write_bytes(self.provenance.replace(old_sha, new_sha))
        with mock.patch.object(json, 'loads', side_effect=AssertionError('Unchecked provenance data')):
            with self.assertRaisesRegex(ValueError, r'SHA-256 mismatch: provenance[.]json'):
                load_captured_fragments(self.directory)

    def test_exec_uses_verified_buffers_when_paths_are_replaced_after_read(self):
        read_bytes = Path.read_bytes
        reads = set()

        def read_then_replace(path):
            self.assertEqual(self.directory, path.parent)
            self.assertNotIn(path.name, reads, 'Captured input was read more than once')
            raw = read_bytes(path)
            reads.add(path.name)
            path.write_bytes(b'raise RuntimeError("Unverified replacement was executed")\n')
            return raw

        with (
            mock.patch.object(sys.modules[__name__], 'FIXTURES', self.directory),
            mock.patch.object(Path, 'read_bytes', read_then_replace),
        ):
            _, verified = load_captured_fragments(self.directory)
            for variant in ('before', 'fixed'):
                scope = {}
                exec(caller_code(variant, verified), scope)
                self.assertTrue(callable(scope['broker_bootstrap']))
            for variant in ('close-before', 'fixed'):
                scope = {}
                exec(purpose_code(variant, verified), scope)
                self.assertTrue(callable(scope['BrokerPurpose'].close))
        self.assertEqual(set(FRAGMENT_PINS) | {'provenance.json'}, reads)


def causal_oracles(*, before):
    # Keep these exact existing positive oracles for both causal halves.
    observed_early = 'whole caller reached actual native observation before refusing original purpose'
    groups = (
        (
            WholeBrokerFenceTests, 'current_variant', 'before', POSIX_COORDINATOR,
            (
                ('test_existing_real_canonical_intent_refuses', observed_early),
                ('test_existing_driver_private_purpose_refuses', observed_early),
                ('test_existing_lease_purpose_refuses', observed_early),
                ('test_crash_empty_purpose_directory_is_permanent', observed_early),
                ('test_restart_after_denied_frontier_cannot_acquire_again', observed_early),
                (
                    'test_two_racing_whole_callers_only_one_reaches_real_observe',
                    'atomic purpose must allow exactly one inert frontier',
                ),
            ),
        ),
        (
            ActualSdkDuplicateAndCleanupTests, 'current_variant', 'before', POSIX_COORDINATOR,
            (
                (
                    'test_exact_start_prefix_rejects_sdk_duplicate_before_actual_review_entry',
                    'duplicate SDK start must not reach public review again',
                ),
            ),
        ),
        (
            PurposeCloseAckTests, 'purpose_variant', 'close-before', FD_CLOSE_CONTROLS,
            (
                (
                    'test_successful_close_ack_ends_generation_despite_real_numeric_reuse',
                    "ValueError('broker_purpose_close_failed') is not None",
                ),
                (
                    'test_successful_ack_also_survives_same_file_reopened_on_same_number',
                    "ValueError('broker_purpose_close_failed') is not None",
                ),
            ),
        ),
    )
    for case_type, variant_attr, before_variant, available, cases in groups:
        for name, reason in cases:
            case = case_type(name)
            if before:
                setattr(case, variant_attr, before_variant)
            yield case, reason, available


class CausalBeforeTests(unittest.TestCase):
    def test_preserved_sources_fail_the_same_nine_oracles(self):
        cases = tuple(causal_oracles(before=True))
        result = unittest.TestResult()
        unittest.TestSuite(case for case, _, _ in cases).run(result)
        expected_failures = {case.id(): reason for case, reason, available in cases if available}
        expected_skips = {case.id() for case, _, available in cases if not available}
        self.assertEqual(9, result.testsRun)
        self.assertEqual([], result.errors)
        self.assertEqual(len(expected_failures), len(result.failures))
        self.assertEqual(set(expected_failures), {case.id() for case, _ in result.failures})
        self.assertEqual(len(expected_skips), len(result.skipped))
        self.assertEqual(expected_skips, {case.id() for case, _ in result.skipped})
        for case, traceback in result.failures:
            with self.subTest(oracle=case.id()):
                self.assertIn(expected_failures[case.id()], traceback)


if __name__=='__main__':unittest.main()
