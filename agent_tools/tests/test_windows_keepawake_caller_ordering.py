"""Exact private caller ordering controls at real transport-admission frontiers.

No Windows power model or successful native reply is substituted. All identities
are public synthetic fixture data; the transport seam always denies staging.
Physical display inhibition and the original unknown arming state remain native.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock
from uuid import UUID, uuid5

from agent_tools import source_module_loader as loader
from agent_tools.tests.test_native_vm_spec import request
from agent_tools.tests.test_readiness_windows_guest import facts

REPOSITORY = Path(loader.__file__).resolve().parents[1]
FIXTURES = Path(__file__).with_name('fixtures') / 'windows_keepawake_caller_ordering'
MACHINE = '7fb3fd62-699e-4478-9bd0-498a61efb91c'
SID = 'S-1-5-21-1-2-3-1000'
BOOT = '2026-10-20T09:04:39.5000000Z'
HOSTBOOT = '25515f23-b966-4c3a-ae63-d38452375578'
OPERATION = '44444444-5555-4666-8777-888888888888'
WAKE = '55555555-6666-4777-8888-999999999999'
GENERATION = '12345678:0000000000000042:0000000000000001'
VARIANT = os.environ.get('NF5_ORDER_VARIANT')

class StagingDenied(BaseException):
    pass

def fragment(name):
    raw = (FIXTURES/name).read_bytes()
    provenance = json.loads((FIXTURES/'provenance.json').read_text())
    record = next(row for row in provenance['fragments'] if row['file'] == name)
    if hashlib.sha256(raw).hexdigest() != record['sha256']:
        raise AssertionError('Captured caller AST fragment changed')
    return raw

@unittest.skipUnless(os.name == 'posix', 'POSIX private coordinator custody')
class KeepawakeCallerOrderingTests(unittest.TestCase):
    @contextlib.contextmanager
    def scope(self, *, current_display='ready'):
        with tempfile.TemporaryDirectory(prefix='keepawake-order-') as temporary:
            root = Path(temporary).resolve();root.chmod(0o700)
            source = loader.SourceSession(REPOSITORY/'agent_tools', 'readiness_windows')
            try:
                windows = loader.Adapter(REPOSITORY/'agent_tools', 'readiness_windows', session=source)
                native = source.load('readiness_windows_remote')
                leases = source.load('readiness_windows_leases')
                transport = source.load('ssh_transport')
                readiness = source.load('readiness')
                spec = request()
                binding = {'provider':'raw-qemu-windows', 'spec':spec,
                           'setup':{'user':'recovery','administrator':'recoveryadmin','locale':'en-US','imageName':'Windows 11 Pro'},
                           'context':{'hostBootId':HOSTBOOT,'pending':[]},'uri':None,'domain':None,'xmlSha256':None}
                session = facts();session.update(machine=MACHINE.upper(),boot=BOOT,expectedSid=SID,tokenSid=SID)
                session['session'].update(Logon=1234,User='recovery')
                host = {'actor':{'pid':123,'startTicks':456},'hostBoot':HOSTBOOT,'controlConnection':'qmp:42'}
                full = {**host,'guest':'running','guestAgent':True,'sessionFacts':session,
                        'displayFacts':{'schemaVersion':1,'machine':MACHINE,'boot':BOOT,'displayState':1}}
                backend = windows.WindowsBackend(root,binding,SID)
                backend.last_facts = full
                # A genuine, protected retained metadata result exercises the same
                # local enrollment-readback route as the original private caller.
                enrollment = str(uuid5(UUID(MACHINE),'lease-enrollment:'+BOOT))
                directory = windows._directory(root/'.runtime/readiness-windows'/enrollment)
                provisional = leases.WindowsLeaseBinding(MACHINE,BOOT,SID,'2:1234','00000000:0000000000000000:0000000000000000')
                packet = native.program(binding,'lease-enroll',enrollment,expected=host,lease_binding=provisional)
                label = 'lease-enroll-'+'a'*32
                windows._save(directory/(label+'.py'),packet)
                windows._save(directory/(label+'.result.json'),{'state':'observed','provider':'raw-qemu-windows','machine':MACHINE,
                    'lease':{'schemaVersion':1,'machine':MACHINE,'boot':BOOT,'rootGeneration':GENERATION}})
                client = backend.lease_executor(deadline=time.monotonic()+210)
                def save(name,value):
                    target=root/'caller-log'/name;target.parent.mkdir(mode=0o700,exist_ok=True)
                    target.write_text(json.dumps(value,sort_keys=True));target.chmod(0o600)
                initial = readiness.Observation(backend.target,MACHINE,ordinary_session='ready',display='ready')
                current = readiness.Observation(backend.target,MACHINE,ordinary_session='ready',display=current_display)
                scope = {'b':backend,'ob':initial,'pre':current,'full':full,'client':client,'operation':OPERATION,'leaseop':OPERATION,
                         'wakeop':WAKE,'rid':'a'*64,'save':save,'args':{'kind':'cancel'},'time':time}
                calls=[]
                def deny(root,host,operation,**options):
                    calls.append(operation)
                    raise StagingDenied()
                with mock.patch.object(transport,'admitted_transport',side_effect=deny):
                    yield scope,calls
            finally:
                source.close()

    def wake_first(self, variant):
        with self.scope() as (scope,calls):
            name='before.acquire_prefix.source' if variant=='before' else 'fixed.wake_frontier.source'
            with self.assertRaises(StagingDenied):
                exec(compile(fragment(name),name,'exec'),scope)
            self.assertEqual([WAKE],calls,'caller reached lease acquisition without a fresh direct wake frontier')

    def current_witness(self, variant):
        with self.scope(current_display='sleeping') as (scope,calls):
            name='before.acquire_prefix.source' if variant=='before' else 'fixed.prearm_acquire_prefix.source'
            try:
                exec(compile(fragment(name),name,'exec'),scope)
            except StagingDenied:
                self.fail('lease acquisition reached transport admission before the sleeping current witness refused it')
            except AssertionError:
                pass
            else:
                self.fail('sleeping current witness was accepted')
            self.assertEqual([],calls)

    def test_ready_current_witness_reaches_actual_acquire_admission(self):
        variants=(VARIANT,) if VARIANT else ('before','fixed')
        for variant in variants:
            self.assertIn(variant,('before','fixed'))
            with self.subTest(variant=variant), self.scope(current_display='ready') as (scope,calls):
                name='before.acquire_prefix.source' if variant=='before' else 'fixed.prearm_acquire_prefix.source'
                with self.assertRaises(StagingDenied):
                    exec(compile(fragment(name),name,'exec'),scope)
                self.assertEqual([str(uuid5(UUID(OPERATION),'windows-lease-acquire'))],calls)

    def test_explicit_direct_wake_precedes_acquire_in_actual_caller_fragments(self):
        if VARIANT:
            self.assertIn(VARIANT,('before','fixed'));self.wake_first(VARIANT)
        else:
            with self.assertRaises(AssertionError):self.wake_first('before')
            self.wake_first('fixed')

    def test_current_sleeping_prearm_witness_stops_actual_acquire(self):
        if VARIANT:
            self.assertIn(VARIANT,('before','fixed'));self.current_witness(VARIANT)
        else:
            with self.assertRaises(AssertionError):self.current_witness('before')
            self.current_witness('fixed')

if __name__ == '__main__':
    unittest.main()
