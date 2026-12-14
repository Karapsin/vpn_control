"""Exact retained observer predicate over captured special-device metadata.

This is a controlled boundary-input test, not a new device or native proof.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools.tests import red_gate

FIXTURE=Path(__file__).with_name('fixtures')/'nbd_pool_observer_identity'
SUBJECT='observer.fixed.source'
PROVENANCE_SHA256='95a92d295bcb6e75578743a1fce0ca2bfd5733373a385eacd24aa2280bd4df06'


def need(value,reason):
    if not value:raise ValueError(reason)


def identity(s):
    return [s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),
            s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]


def provenance():
    raw=(FIXTURE/'provenance.json').read_bytes()
    need(hashlib.sha256(raw).hexdigest()==PROVENANCE_SHA256,'observer_provenance_changed')
    return json.loads(raw)


def facts():
    raw=(FIXTURE/'captured-node.json').read_bytes()
    pin=provenance()['capturedNodeSha256']
    need(hashlib.sha256(raw).hexdigest()==pin,'captured_node_changed')
    return json.loads(raw)


def source(name):
    raw=(FIXTURE/name).read_bytes()
    pin=provenance()['sources'][name]
    need(len(raw)==pin['bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256'],
         'observer_fixture_changed')
    return raw.decode()


def guard_body(name):
    tree=ast.parse(source(name))
    function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='local_current')
    def reason(node):
        return (node.value.args[1].value if isinstance(node,ast.Expr)
                and isinstance(node.value,ast.Call) and len(node.value.args)==2
                and isinstance(node.value.args[1],ast.Constant) else None)
    end=next(i for i,node in enumerate(function.body) if reason(node)=='original-device-node')
    start=next(i for i,node in enumerate(function.body) if isinstance(node,ast.Assign)
               and any(isinstance(t,ast.Name) and t.id=='client' for t in node.targets))
    # Exact actual kernel/client/mount/device statements, without later SSH or owner effects.
    return compile(ast.fix_missing_locations(ast.Module(body=function.body[start:end+1],type_ignores=[])),
                   'authenticated-'+name+':kernel-and-node','exec')


@unittest.skipUnless(hasattr(os,'makedev'),'POSIX original block-device observer predicates')
class ObserverIdentityTests(unittest.TestCase):
    def run_guard(self,name=None,node=None,rdev=None,mode_type=stat.S_IFBLK,
                  kernel_birth=None,kernel_tgid=None,kernel_pid=None):
        captured=facts();client=captured['client'];observed=node or captured['observedNodeIdentity']
        values=dict(zip(('st_dev','st_ino','st_uid','st_gid','st_mode','st_nlink','st_size',
                         'st_mtime_ns','st_ctime_ns'),observed))
        values['st_mode']|=mode_type
        values['st_rdev']=os.makedev(captured['major'],captured['minor']) if rdev is None else rdev
        device=SimpleNamespace(**values)
        kernel=['S']*20;kernel[19]=client['kernelPidBirth'] if kernel_birth is None else kernel_birth
        tgid=client['pid'] if kernel_tgid is None else kernel_tgid
        actual_pid=client['kernelPid'] if kernel_pid is None else kernel_pid
        class SysPeer:
            def __truediv__(self,name):
                return SimpleNamespace(read_text=lambda:str(actual_pid if name=='pid' else 180*1024**3//512))
        class ProcPeer:
            def __truediv__(self,piece):return self
            def read_text(self):return 'Tgid:\t'+str(tgid)+'\n'
        module=SimpleNamespace(SYS=SysPeer(),DEVICE=SimpleNamespace(lstat=lambda:device),
             mount_record=lambda:captured['mountRecord'],structural=lambda value:captured['mountStructuralIdentity'],
             MOUNT=SimpleNamespace(lstat=lambda:None))
        namespace={'module':module,'ready':{'client':client,'mountRecord':captured['mountRecord'],
                    'mountStructuralIdentity':captured['mountStructuralIdentity']},
                   'process':lambda *args,**kwargs:{'controlledBoundaryPeer':True},
                   'fields':lambda pid:kernel,'P':lambda path:ProcPeer(),'need':need,
                   'identity':identity,'stat':stat,'os':os}
        exec(guard_body(name or SUBJECT),namespace)

    def test_preserved_before_refuses_the_captured_timestamp_change(self):
        self.assertEqual(facts()['expectedNodeIdentity'][:7],facts()['observedNodeIdentity'][:7])
        self.assertNotEqual(facts()['expectedNodeIdentity'][7:],facts()['observedNodeIdentity'][7:])
        with self.assertRaisesRegex(ValueError,'^original-device-node$'):
            self.run_guard('observer.before.source')

    def test_captured_timestamp_change_passes_with_unchanged_intrinsic_identity(self):
        self.run_guard()

    def test_every_intrinsic_field_change_remains_a_refusal(self):
        for field in range(7):
            with self.subTest(field=field):
                changed=list(facts()['observedNodeIdentity']);changed[field]+=1
                with self.assertRaisesRegex(ValueError,'^original-device-node$'):
                    self.run_guard(node=changed)

    @unittest.skipUnless(hasattr(os,'makedev'),'POSIX block device number predicates')
    def test_type_major_and_minor_changes_remain_refusals(self):
        for kwargs in ({'mode_type':stat.S_IFCHR},{'rdev':os.makedev(44,480)},
                       {'rdev':os.makedev(43,481)}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(ValueError,'^original-device-node$'):
                    self.run_guard(**kwargs)

    def test_preserved_before_is_routine_red_on_the_same_positive_oracle(self):
        if not red_gate.red_required(self,FIXTURE/'observer.before.source'):return
        result=unittest.TestResult()
        with mock.patch.dict(globals(),{'SUBJECT':'observer.before.source'}):
            type(self)('test_captured_timestamp_change_passes_with_unchanged_intrinsic_identity').run(result)
        self.assertEqual(result.testsRun,1)
        self.assertEqual(result.failures,[])
        self.assertEqual(len(result.errors),1)
        self.assertIn('ValueError: original-device-node',result.errors[0][1])

    def test_timestamp_acceptance_does_not_relax_original_kernel_binding(self):
        cases=[({'kernel_birth':'foreign-generation'},'original-kernel-task'),
               ({'kernel_pid':1},'original-kernel-association'),
               ({'kernel_tgid':1},'original-kernel-tgid')]
        for kwargs,reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValueError,'^'+reason+'$'):
                    self.run_guard(**kwargs)


if __name__=='__main__':unittest.main()
