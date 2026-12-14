"""Actual private launcher order against the real ledger and an inert native API peer.

No QEMU, SSH, credentials or guest action occurs. The peer checks the durable claim
before opening tiny owned files, then supplies an ordinary Python child's facts.
The original resource-observation failure is separate and remains unexplained.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from agent_tools.tests import red_gate
from scripts import fixture_storage_host as host
from scripts import native_fixture_storage as storage

FIXTURE = Path(__file__).with_name('fixtures') / 'windows_private_start_storage'

def subject(name):
    path = FIXTURE / name; raw = path.read_bytes()
    row = json.loads((FIXTURE/'provenance.json').read_bytes())['sources'][name]
    if len(raw) != row['bytes'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
        raise ValueError('private-start-operator-source-changed')
    module = types.ModuleType('_private_start_storage_'+name.replace('.','_'))
    module.__file__ = str(path)
    exec(compile(raw,str(path),'exec'),vars(module))
    return module

class Simulation:
    def __init__(self, testcase):
        self.testcase = testcase
        temporary = tempfile.TemporaryDirectory(); testcase.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve(); self.base.chmod(0o700)
        self.root = self.base/'source'; self.root.mkdir(mode=0o700)
        self.ledger = self.base/'ledger'; host.enroll(storage,str(self.ledger))
        self.plans = storage.StoragePlans(self.ledger)
        self.children = []; testcase.addCleanup(self.close)
        self.capacity = mock.patch.object(storage.shutil,'disk_usage',return_value=types.SimpleNamespace(free=1024**4))
        self.capacity.start(); testcase.addCleanup(self.capacity.stop)
        self.request = {'spec':{'deploymentId':'00000000-0000-4000-8000-000000000001',
                        'root':str(self.base/'new-vm'),'diskGiB':70},
                        'setup':{},'credentialFile':'INERT_NO_CREDENTIAL_READ','image':{'id':'INERT'}}
        self.key = 'windows-'+self.request['spec']['deploymentId']
        self.disks = [{'path':str(Path(self.request['spec']['root'])/'disk.qcow2'),'capacityBytes':70*1024**3},
                      {'path':str(Path(self.request['spec']['root'])/'uefi-vars.fd'),'capacityBytes':8*1024**2}]
        old = self.base/'old-vm'; old.mkdir(mode=0o700)
        self.old_disk = old/'disk.qcow2'; self.old_disk.write_bytes(b'OWNED_OLD'); self.old_disk.chmod(0o600)
        self.plans.reserve('windows-old','windows','start',str(old),
                           [{'path':str(self.old_disk),'capacityBytes':4096}],writer_pid=None)
        self.original_other = copy.deepcopy(self.plans._read()['plans'])
        self.calls = []; self.mode = 'booted'; self.actors = {}; self.first_claim = None
        self.native = types.SimpleNamespace(start=self.start)
        self.host = types.SimpleNamespace(qemu_actors=lambda:dict(self.actors),
            coverage=lambda plans,actors:host.coverage(storage,str(plans.directory),actors))

    def child(self, files):
        command = 'import sys;files=[open(p,"r+b")for p in sys.argv[1:]];print("ready",flush=True);sys.stdin.buffer.read(1)'
        child = subprocess.Popen([sys.executable,'-I','-c',command,*map(str,files)],
                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.children.append(child)
        self.testcase.assertTrue(select.select([child.stdout],[],[],5)[0], 'inert child readiness')
        self.testcase.assertEqual(b'ready\n',child.stdout.readline())
        return child

    def close(self):
        for child in self.children:
            if child.stdin is not None: child.stdin.close(); child.stdin = None
            try:
                child.wait(timeout=5)
            finally:
                for stream in (child.stdout,child.stderr):
                    if stream is not None: stream.close()

    def start(self, root, spec, setup, credential_file, *, image):
        self.calls.append(copy.deepcopy(spec))
        claim = self.plans._read()['plans'].get(self.key)
        self.testcase.assertIsNotNone(claim, 'global storage preclaim must exist at first native start')
        self.testcase.assertEqual(self.disks,claim['disks'])
        self.testcase.assertIsNone(claim['writerPid']); self.first_claim = copy.deepcopy(claim)
        if self.mode == 'blocked': return {'state':'blocked','replayAllowed':False}
        vmroot = Path(spec['root']); vmroot.mkdir(mode=0o700)
        for disk in self.disks:
            path = Path(disk['path']); path.write_bytes(b'OWNED_INERT_DISK'); path.chmod(0o600)
        self.writer = self.child([d['path'] for d in self.disks]); self.start_ticks = host.birth(self.writer.pid)
        self.actors[self.writer.pid] = (self.start_ticks,'inert-peer-not-qemu')
        self.boot = {'state':'booted-observed','deploymentId':spec['deploymentId'],
                     'qemu':{'pid':self.writer.pid,'startTicks':self.start_ticks},'replayAllowed':False}
        if self.mode == 'unknown': raise RuntimeError('inert-original-outcome-unknown')
        return copy.deepcopy(self.boot)

    def validate(self, result, disks):
        self.testcase.assertEqual(self.boot,result)
        def verify():
            self.testcase.assertEqual(self.start_ticks,host.birth(self.writer.pid))
            self.testcase.assertEqual(sorted(d['path'] for d in disks),host.writable_disks(self.writer.pid))
            if self.mode == 'wrong-birth': raise ValueError('original-writer-birth-changed')
        verify(); return self.writer.pid,verify

    def run(self, module):
        module.ROOT = self.root
        if hasattr(module,'start_with_storage'):
            return module.start_with_storage(self.request,self.base/'fixed-original',self.native,
                       self.plans,self.host,lambda:None,self.validate)
        # Execute the whole authenticated original main. Only local source/CLI
        # guards and its external native API are admitted by finite inert peers.
        raw = json.dumps(self.request).encode(); path = self.base/'ordinary-2.start.arguments.json'; path.write_bytes(raw)
        module.ROOT = self.root; module.HERE = self.base; module.PINS = {2:hashlib.sha256(raw).hexdigest()}
        import agent_tools
        digest = hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest()
        with mock.patch.object(agent_tools,'windows_vm_deploy',self.native,create=True), \
             mock.patch.object(module.os,'getresuid',return_value=(1000,1000,1000)), \
             mock.patch.object(module.Path,'cwd',return_value=self.root), \
             mock.patch.object(module.subprocess,'check_output',side_effect=[module.__dict__.get('SOURCE','ce472d5942ad597467c8e084043c3804c87e5e8b')+'\n','']), \
             mock.patch.object(sys,'path',list(sys.path)), \
             mock.patch.object(sys,'argv',[module.__file__,'--fixture','2','--execute','--expected-sha256',digest]), \
             contextlib.redirect_stdout(io.StringIO()):
            return module.main()

def preclaim_oracle(module):
    class Oracle(unittest.TestCase):
        def runTest(self):
            sim = Simulation(self); sim.run(module)
            self.assertEqual(1,len(sim.calls))
            claim = sim.plans._read()['plans'][sim.key]
            self.assertEqual(sim.writer.pid,claim['writerPid'])
            self.assertEqual(sim.original_other,{k:v for k,v in sim.plans._read()['plans'].items() if k != sim.key})
            self.assertEqual({'state':'covered','uncovered':[]},host.coverage(storage,str(sim.ledger),sim.actors))
    return Oracle()

@unittest.skipUnless(sys.platform.startswith('linux'),'Linux host storage ledger and real owned /proc disk descriptors')
class PrivateStartStorageTests(unittest.TestCase):
    def test_same_first_call_oracle_is_red_on_actual_before_and_green_on_fixed(self):
        before = FIXTURE/'operator.before.source'
        if red_gate.red_required(self,before,FIXTURE/'provenance.json'):
            result = unittest.TestResult(); preclaim_oracle(subject(before.name)).run(result)
            self.assertEqual((1,1,0),(result.testsRun,len(result.failures),len(result.errors)))
            self.assertIn('global storage preclaim must exist at first native start',result.failures[0][1])
        result = unittest.TestResult(); preclaim_oracle(subject('operator.fixed.source')).run(result)
        self.assertEqual((1,[],[]),(result.testsRun,result.failures,result.errors))

    def test_existing_exact_pending_preclaim_is_preserved_until_original_writer_binding(self):
        sim = Simulation(self); sim.plans.reserve(sim.key,'windows','start',sim.request['spec']['root'],sim.disks,writer_pid=None)
        previous = copy.deepcopy(sim.plans._read()); sim.run(subject('operator.fixed.source'))
        self.assertEqual(previous['plans'][sim.key],sim.first_claim)
        self.assertEqual({**sim.first_claim,'writerPid':sim.writer.pid},sim.plans._read()['plans'][sim.key])

    def test_insufficient_capacity_refuses_before_any_native_call_without_new_claim(self):
        sim = Simulation(self); before = copy.deepcopy(sim.plans._read())
        with mock.patch.object(storage.shutil,'disk_usage',return_value=types.SimpleNamespace(free=1)):
            with self.assertRaisesRegex(storage.FixtureStorageError,'fixture_disk_capacity_insufficient'):
                sim.run(subject('operator.fixed.source'))
        self.assertEqual([],sim.calls); self.assertEqual(before,sim.plans._read())

    def test_existing_uncovered_writer_refuses_before_new_claim_or_native_call(self):
        sim = Simulation(self); actor = sim.child([sim.old_disk]); sim.actors[actor.pid] = (host.birth(actor.pid),'inert-old')
        # A different actual held file has no registered disk identity.
        other = sim.base/'unclaimed.qcow2'; other.write_bytes(b'OWNED'); other.chmod(0o600)
        actor2 = sim.child([other]); sim.actors[actor2.pid] = (host.birth(actor2.pid),'inert-uncovered')
        before = copy.deepcopy(sim.plans._read())
        with self.assertRaisesRegex(ValueError,'existing-vm-storage-uncovered'): sim.run(subject('operator.fixed.source'))
        self.assertEqual([],sim.calls); self.assertEqual(before,sim.plans._read())

    def test_conflicting_preclaim_refuses_without_rewriting_original_claim(self):
        sim = Simulation(self); wrong = [{**sim.disks[0],'capacityBytes':1024},sim.disks[1]]
        sim.plans.reserve(sim.key,'windows','start',sim.request['spec']['root'],wrong,writer_pid=None)
        before = copy.deepcopy(sim.plans._read())
        with self.assertRaisesRegex(ValueError,'original-preclaim-conflict'): sim.run(subject('operator.fixed.source'))
        self.assertEqual([],sim.calls); self.assertEqual(before,sim.plans._read())

    def test_uncertain_original_keeps_pending_claim_and_never_retries(self):
        sim = Simulation(self); sim.mode = 'unknown'
        with self.assertRaisesRegex(RuntimeError,'inert-original-outcome-unknown'): sim.run(subject('operator.fixed.source'))
        self.assertIsNone(sim.plans._read()['plans'][sim.key]['writerPid'])
        with self.assertRaisesRegex(ValueError,'original-vm-root-exists-no-replay'): sim.run(subject('operator.fixed.source'))
        self.assertEqual(1,len(sim.calls)); self.assertIsNone(sim.writer.poll())

    def test_known_nonboot_result_keeps_claim_and_original_attempt_journal(self):
        sim = Simulation(self); sim.mode = 'blocked'; sim.run(subject('operator.fixed.source'))
        self.assertIsNone(sim.plans._read()['plans'][sim.key]['writerPid'])
        with self.assertRaises(FileExistsError): sim.run(subject('operator.fixed.source'))
        self.assertEqual(1,len(sim.calls))

    def test_changed_original_birth_prevents_binding_without_releasing_claim(self):
        sim = Simulation(self); sim.mode = 'wrong-birth'
        with self.assertRaisesRegex(ValueError,'original-writer-birth-changed'): sim.run(subject('operator.fixed.source'))
        self.assertIsNone(sim.plans._read()['plans'][sim.key]['writerPid']); self.assertEqual(1,len(sim.calls))

if __name__ == '__main__': unittest.main()
