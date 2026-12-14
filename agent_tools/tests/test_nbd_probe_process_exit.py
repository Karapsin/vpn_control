"""Real original-process exit and zombie controls for preserved private NBD-probe failures."""
import ast
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import threading
import time
import unittest

from agent_tools import windows_vm_lifecycle as lifecycle

FIXTURE=Path(__file__).with_name('fixtures')/'nbd_probe_process_exit'
SUBJECT_WAIT=None
SUBJECT_TERMINAL=None

def before(name):
    raw=(FIXTURE/name).read_bytes();meta=json.loads((FIXTURE/'provenance.json').read_text())['sources'][name]
    if len(raw)!=meta['bytes'] or hashlib.sha256(raw).hexdigest()!=meta['sha256']:
        raise ValueError('nbd_process_beforeimage_changed')
    return raw.decode()

def need(value,reason):
    if not value:raise ValueError(reason)

def fields(pid):return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()

def birth(pid):
    row=fields(pid)
    if row[0] in {'Z','X'}:raise ValueError('instance_process_dead')
    return int(row[19])

def process(row):
    actual=fields(row['pid'])
    need(int(actual[19])==row['startTicks'] and actual[0] not in {'Z','X'},'instance_process_changed')
    need((Path('/proc')/str(row['pid'])/'cmdline').read_bytes()==row['command'],'instance_process_changed')

def old_wait(row,process,birth,seconds):
    tree=ast.parse(before('probe.before.source'))
    statements=[n for n in ast.walk(tree) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
                and isinstance(n.value.func,ast.Name) and n.value.func.id=='need'
                and len(n.value.args)==2 and isinstance(n.value.args[1],ast.Constant)
                and n.value.args[1].value=='original-client-process-absence']
    if len(statements)!=1:raise ValueError('nbd_original_guard_not_unique')
    # Exact original statement and live kernel PID, not a missing-new-helper RED.
    exec(compile(ast.Module(body=statements,type_ignores=[]),'exact-preserved-probe-absence-guard','exec'),
         {'P':Path,'server_pid':row['pid'],'need':need})

def old_terminal(row):
    text=before('settlement.before.source');tree=ast.parse(text)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='closure')
    namespace={'P':Path,'fields':fields,'need':need}
    exec(compile(ast.get_source_segment(text,node),'exact-preserved-zombie-fd-guard','exec'),namespace)
    return namespace['closure'](row)

@unittest.skipUnless(sys.platform.startswith('linux') and hasattr(os,'pidfd_open'),'Linux original-process kernel receipts')
class OriginalExitTests(unittest.TestCase):
    def setUp(self):self.children=[]
    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                try:child.stdin.write(b'q');child.stdin.flush()
                except (BrokenPipeError,AttributeError):pass
            try:child.wait(timeout=5)
            finally:
                if child.stdin is not None:child.stdin.close()
    def child(self,command='import sys;sys.stdin.buffer.read(1)'):
        child=subprocess.Popen([sys.executable,'-I','-c',command],stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.children.append(child)
        row={'pid':child.pid,'startTicks':int(fields(child.pid)[19]),
             'command':(Path('/proc')/str(child.pid)/'cmdline').read_bytes()}
        return child,row
    def test_actual_preserved_guard_fails_before_delayed_original_exit(self):
        child,row=self.child()
        with self.assertRaisesRegex(ValueError,'^original-client-process-absence$'):
            old_wait(row,process,birth,2)
        self.assertIsNone(child.poll())
    def test_waits_for_real_delayed_original_exit_without_signal_or_replay(self):
        child,row=self.child()
        def release():child.stdin.write(b'q');child.stdin.flush()
        thread=threading.Timer(.15,release);thread.start()
        try:(SUBJECT_WAIT or lifecycle._wait_actor_absent)(row,process,birth,2)
        finally:thread.join()
        self.assertTrue(lifecycle._actor_absent(row,process,birth))
        self.assertEqual(child.wait(timeout=5),0)
    def test_live_original_timeout_and_live_mismatch_remain_refusals(self):
        child,row=self.child()
        with self.assertRaisesRegex(ValueError,'^instance_stop_incomplete$'):
            lifecycle._wait_actor_absent(row,process,birth,.1)
        self.assertIsNone(child.poll())
        wrong={**row,'command':b'foreign-command\0'}
        with self.assertRaisesRegex(ValueError,'^instance_process_changed$'):
            lifecycle._wait_actor_absent(wrong,process,birth,.1)
        self.assertIsNone(child.poll())
    def test_actual_emitted_stop_packet_contains_the_reusable_wait(self):
        from agent_tools import windows_vm_deploy_remote as producer
        from agent_tools.native_vm_spec import FreshWindowsVmSpec
        from agent_tools.tests import test_native_vm_spec as specs
        packet=producer.program(FreshWindowsVmSpec.parse(specs.request()),'stop',
            setup={'imageName':'Windows 11 Pro','locale':'en-US','user':'ordinary','administrator':'fixtureAdmin'},
            context={'hostBootId':'00000000-0000-0000-0000-000000000001','pending':[]})
        tree=ast.parse(packet)
        self.assertIsInstance(tree.body[-1],ast.Expr)
        self.assertEqual(tree.body[-1].value.func.id,'_vm_main')
        # Definitions only: never call the VM entrypoint or any host/guest boundary.
        namespace={'__name__':'inert_rendered_stop'}
        exec(compile(ast.Module(body=tree.body[:-1],type_ignores=[]),'actual-stop-packet-definitions','exec'),namespace)
        child,row=self.child('pass');fd=os.pidfd_open(child.pid,0)
        try:
            self.assertTrue(select.select([fd],[],[],5)[0])
            namespace['_wait_actor_absent'](row,process,birth,.1)
        finally:os.close(fd)
        self.assertEqual(child.wait(timeout=5),0)
    @unittest.skipIf(getattr(os,'geteuid',lambda:-1)()==0,'unprivileged /proc zombie permissions required')
    def test_real_terminal_zombie_pidfd_closes_without_reading_inaccessible_fd_directory(self):
        # Real kernel access refusal, independent of the coordinator kernel's default dumpability.
        child,row=self.child('import ctypes;libc=ctypes.CDLL(None,use_errno=True);assert libc.prctl(4,0,0,0,0)==0')
        fd=os.pidfd_open(child.pid,0)
        try:
            self.assertTrue(select.select([fd],[],[],5)[0])
            self.assertEqual(fields(child.pid)[0],'Z')
            with self.assertRaises(PermissionError):old_terminal(row)
            terminal=SUBJECT_TERMINAL or (lambda item:lifecycle._actor_absent(item,process,birth))
            self.assertTrue(terminal(row))
            lifecycle._wait_actor_absent(row,process,birth,.1)
        finally:os.close(fd)
        self.assertEqual(child.wait(timeout=5),0)

if __name__=='__main__':unittest.main()
