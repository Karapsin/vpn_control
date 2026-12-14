"""Execute authenticated private pool census bodies with real owned /proc peers.

The enumerator controls when an owned child is revealed. Actual per-process birth,
FD reads stay kernel-backed; mount metadata is an explicit controlled peer. These unit receipts confer no device or
native fixture authority; the separate privileged all-process preflight does.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools.tests import red_gate

FIXTURE=Path(__file__).with_name('fixtures')/'nbd_device_census'
SUBJECT='pool.fixed.source'
PROVENANCE_SHA256='636f424accc5ed464138db2d4ec68946061461ed1f3bbf2703c28cfc62336cbf'


def source(name):
    raw=(FIXTURE/name).read_bytes()
    metadata=(FIXTURE/'provenance.json').read_bytes()
    if hashlib.sha256(metadata).hexdigest()!=PROVENANCE_SHA256:raise ValueError('nbd_census_provenance_changed')
    pin=json.loads(metadata)['sources'][name]
    if len(raw)!=pin['bytes'] or hashlib.sha256(raw).hexdigest()!=pin['sha256']:
        raise ValueError('nbd_census_fixture_changed')
    return raw.decode()


def census_body(name):
    """Keep exact original control flow, omitting only device-wide prefix checks."""
    tree=ast.parse(source(name))
    function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='dev_unused')
    start=next(i for i,n in enumerate(function.body) if isinstance(n,ast.Assign)
               and any(isinstance(target,ast.Name) and target.id=='errors' for target in n.targets))
    function.body=function.body[start:]
    return compile(ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[])),
                   'authenticated-'+name+':dev_unused-census-body','exec')


def birth(pid):
    return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[19]


def need(value,reason):
    if not value:raise ValueError(reason)


class BoundedClock:
    def __init__(self,step=5):self.value=0;self.step=step
    def monotonic(self):self.value+=self.step;return self.value
    def sleep(self,seconds):pass
    def time_ns(self):return int(self.value*1_000_000_000)


@unittest.skipUnless(sys.platform.startswith('linux') and Path('/proc/self/fd').is_dir(),
                     'Linux owned process census receipts')
class DeviceCensusTests(unittest.TestCase):
    def setUp(self):self.children=[]
    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                try:child.stdin.write(b'q');child.stdin.flush()
                except BrokenPipeError:pass
            try:self.assertEqual(child.wait(timeout=5),0)
            finally:
                if child.stdin:child.stdin.close()
                if child.stdout:child.stdout.close()

    def child(self,nondumpable=False):
        command=('import ctypes,sys;assert ctypes.CDLL(None).prctl(4,0,0,0,0)==0;'
                 'print("ready",flush=True);sys.stdin.buffer.read(1)' if nondumpable
                 else 'import sys;sys.stdin.buffer.read(1)')
        child=subprocess.Popen([sys.executable,'-I','-c',command],stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE if nondumpable else subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        self.children.append(child)
        if nondumpable:
            self.assertTrue(select.select([child.stdout],[],[],5)[0])
            self.assertEqual(child.stdout.readline(),b'ready\n')
        return child

    def run_census(self,name=None,mode='transient',clock=None):
        name=name or SUBJECT
        children=self.children
        if not children:self.child(nondumpable=mode=='permission')
        owner=self
        class ProcRoot:
            def __init__(self):self.enumerations=0
            def __truediv__(self,piece):return Path('/proc')/piece
            def iterdir(self):
                self.enumerations+=1
                if mode=='transient' and self.enumerations==3:owner.child()
                if mode=='unsettled' and self.enumerations%2==0:owner.child()
                return iter(ProcPeer(Path('/proc')/str(child.pid)) for child in children)
        class ProcPeer:
            def __init__(self,path):self.path=path;self.name=path.name
            def __truediv__(self,piece):
                if mode=='holder' and piece=='fd':return FdMetadataPeer()
                if piece=='mountinfo':return SimpleNamespace(read_text=lambda:(
                    '0 0 43:480 / /controlled-unit-peer rw - ext4 /dev/controlled rw\n'
                    if mode=='mount-holder' else ''))
                return self.path/piece
        class FdMetadataPeer:
            def iterdir(self):
                # Explicit controlled FD metadata input, never a claimed live block FD.
                return iter([SimpleNamespace(name='controlled-block-holder',
                    stat=lambda:SimpleNamespace(st_mode=stat.S_IFBLK,st_rdev=259))])
        proc=ProcRoot()
        def path(value):return proc if value=='/proc' else Path(value)
        records=[]
        namespace={'P':path,'birth':birth,'need':need,'time':clock or time,
                   'stat':stat,'DEVICE':Path('/dev/null'),
                   's':SimpleNamespace(st_rdev=259),
                   'identity':lambda value:['controlled-unit-device-peer'],
                   'save':lambda name,value:records.append((name,value))}
        exec(census_body(name),namespace)
        try:result=namespace['dev_unused']('routine-owned-process-peer')
        except ValueError as error:return {'error':error,'records':records,'enumerations':proc.enumerations}
        return {'result':result,'records':records,'enumerations':proc.enumerations}

    def test_preserved_before_refuses_real_new_child_in_its_final_enumeration(self):
        value=self.run_census('pool.before.source')
        self.assertEqual(str(value['error']),'device-census-not-closed')
        self.assertEqual(value['enumerations'],3)
        self.assertEqual(value['records'][0][1]['unsettled'],[str(self.children[1].pid)])

    def test_transient_new_child_is_inspected_before_a_stable_turn_is_accepted(self):
        value=self.run_census()
        self.assertNotIn('error',value)
        result=value['result']
        self.assertTrue(result['converged'])
        self.assertEqual(result['processes'],2)
        self.assertEqual(value['enumerations'],6)
        self.assertEqual([r['pending'] for r in result['history']],[1,1,0])
        self.assertEqual((result['holders'],result['errors'],result['unsettled']),([],[],[]))

    @unittest.skipIf(getattr(os,'geteuid',lambda:0)()==0,'real unprivileged /proc FD permission guard')
    def test_real_fd_permission_error_stays_a_refusal(self):
        value=self.run_census(mode='permission')
        self.assertEqual(str(value['error']),'device-census-not-closed')
        record=value['records'][0][1]
        self.assertFalse(record['converged'])
        self.assertEqual([row['class'] for row in record['errors']],['PermissionError'])

    def test_explicit_block_fd_holder_input_stays_a_refusal(self):
        value=self.run_census(mode='holder')
        self.assertEqual(str(value['error']),'device-census-not-closed')
        record=value['records'][0][1]
        self.assertFalse(record['converged'])
        self.assertEqual(record['holders'],[{'pid':str(self.children[0].pid),'fd':'controlled-block-holder'}])

    def test_explicit_mount_holder_input_stays_a_refusal(self):
        value=self.run_census(mode='mount-holder')
        self.assertEqual(str(value['error']),'device-census-not-closed')
        record=value['records'][0][1]
        self.assertFalse(record['converged'])
        self.assertEqual(record['holders'],[{'pid':str(self.children[0].pid),'kind':'mount'}])

    def test_continuously_new_real_children_expire_without_acceptance(self):
        value=self.run_census(mode='unsettled',clock=BoundedClock())
        self.assertEqual(str(value['error']),'device-census-not-closed')
        record=value['records'][0][1]
        self.assertFalse(record['converged'])
        self.assertTrue(record['unsettled'])
        self.assertTrue(all(row['unsettled'] for row in record['history']))
        self.assertLessEqual(len(self.children),7)

    def test_preserved_before_is_routine_red_on_the_same_positive_oracle(self):
        if not red_gate.red_required(self,FIXTURE/'pool.before.source'):return
        result=unittest.TestResult()
        with mock.patch.dict(globals(),{'SUBJECT':'pool.before.source'}):
            type(self)('test_transient_new_child_is_inspected_before_a_stable_turn_is_accepted').run(result)
        self.assertEqual(result.testsRun,1)
        self.assertEqual(result.errors,[])
        self.assertEqual(len(result.failures),1)
        self.assertIn('device-census-not-closed',result.failures[0][1])

    def test_preemption_before_first_turn_is_a_closed_refusal(self):
        value=self.run_census(mode='stable',clock=BoundedClock(step=31))
        self.assertEqual(str(value['error']),'device-census-not-closed')
        record=value['records'][0][1]
        self.assertEqual(record['history'],[])
        self.assertFalse(record['converged'])
        self.assertEqual(record['unsettled'],[])


if __name__=='__main__':unittest.main()
