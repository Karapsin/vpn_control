"""Actual emitted pin/prepare code, real private sockets and Linux-procfs seam.

The prepare launch and Arch identity are declared transport seams. Snapshot
ownership, complete table parsing, private files, publication and guards run.
"""
import ast
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import unittest

from agent_tools.tests.test_ssh_direct_nested_channel import COORDINATOR_CAPABLE

if COORDINATOR_CAPABLE:
    from agent_tools import ssh_fresh_nested_channel as channel

FIXTURE=Path(__file__).parent/'fixtures/current_unix_table_before'


def retained_bytes(leaf):
    raw=(FIXTURE/leaf).read_bytes();record=json.loads((FIXTURE/'provenance.json').read_bytes())
    if hashlib.sha256(raw).hexdigest()!=record['files'][leaf]:raise ValueError('retained_source_changed')
    return raw


def original_remote():
    raw=retained_bytes('original_remote.source')
    if hashlib.sha256(raw).hexdigest()!='26ffd7a94e160fc6f19b91456f4c8f284d702864ec9bc5db05872738c4d6b2c8':
        raise ValueError('original_remote_changed')
    return raw.decode()


def pin_historical_original(case,ready):
    """Model retained original records independently of today's producer bytes."""
    from agent_tools import private_inventory_lock as private,ssh_connection_session as session
    remote=original_remote().encode();source=retained_bytes('ssh_fresh_nested_channel.before.source')
    journal=channel._context_journal(case.root,'archlinux',case.corr,False,True)
    intent_path=journal/(case.corr+'.intent.json');ready_path=journal/(case.corr+'.ready.json')
    intent=json.loads(intent_path.read_bytes());admitted=json.loads(ready_path.read_bytes())
    intent['remoteSourceSha256']=hashlib.sha256(remote).hexdigest()
    intent['sourceSha256']=hashlib.sha256(source).hexdigest()
    intent['directSourcePins']['ssh_fresh_nested_channel.py']=intent['sourceSha256']
    for role,body in (('remote',remote),('ssh_fresh_nested_channel.py',source)):
        path=journal/(case.corr+'.'+role+'.source');path.write_bytes(body);path.chmod(0o600)
    intent_path.write_bytes(session._json(intent));intent_path.chmod(0o600)
    with private.Directory(journal)as directory,private.Snapshot(directory,intent_path.name)as held:
        admitted['intent']=held.pin()
    ready_path.write_bytes(session._json(admitted));ready_path.chmod(0o600)
    return {**ready,'receiptSha256':hashlib.sha256(ready_path.read_bytes()).hexdigest()}


@unittest.skipUnless(COORDINATOR_CAPABLE,'POSIX generated Linux procfs/socket fixture')
class CurrentUnixTableBudgetTests(unittest.TestCase):
    def fixture(self):
        from agent_tools.tests.test_ssh_fresh_nested_channel import FreshChannelTests
        case=FreshChannelTests('runTest');case.setUp();self.addCleanup(case.doCleanups)
        namespace,table,header,row=case.remote_snapshot_fixture()
        return case,namespace,table,header,row

    def large_table(self,header):
        return header+b''.join(('0000: 00000002 00000000 00000000 0001 03 '+str(900000+i)+'\n').encode()for i in range(1800))

    def pin_function(self,source,namespace):
        node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)and n.name=='pin')
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<exact-emitted-pin>','exec'),namespace)

    def prepare_fixture(self,source,table_kind):
        case,namespace,table,header,row=self.fixture()
        namespace['_test_socket'].close();Path(namespace['control']).unlink();Path(namespace['stage']).rmdir()
        run=case.root/'run';run.mkdir(mode=0o700);stage=run/'remote';control=stage/'m'
        namespace.update(stage=str(stage),control=str(control))
        namespace['spec']['controlPath']=str(control)
        namespace['config_pin']=namespace['file_pin'](namespace['config_file'],body=True)
        namespace['route_pin']=namespace['effective_route'](namespace['spec'])
        if table_kind=='large':table.write_bytes(self.large_table(header))
        if table_kind=='oversize':table.write_bytes(b'x'*1048577)
        if table_kind=='malformed':table.write_bytes(header+b'invalid\n')
        if table_kind=='listener':table.write_bytes(header+('0000: 00000002 00000000 00010000 0001 01 888888 '+str(control)+'\n').encode())
        launches=[];original_inner=namespace['inner']
        def capture(body=b''):
            return {'complete':True,'returnCode':0,'stdout':body,'stderr':b'','eof':{'stdout':True,'stderr':True},
                    'counts':{'stdout':len(body),'stderr':0},'timeout':False,'overflow':False,'readError':False,'pid':os.getpid()}
        def inner(argv,timeout,env=None):
            if '-M'in argv:
                launches.append(list(argv));sock=socket.socket(socket.AF_UNIX);self.addCleanup(sock.close)
                sock.bind(str(control));control.chmod(0o600)
                inode=control.lstat().st_ino;fd=case.root/'proc'/str(os.getpid())/'fd'/'3'
                fd.unlink();fd.symlink_to('socket:['+str(inode)+']')
                with table.open('ab')as handle:handle.write(('0000: 00000002 00000000 00010000 0001 01 '+str(inode)+' '+str(control)+'\n').encode())
                return capture()
            if '-T'in argv:return capture(json.dumps({'uid':os.getuid(),'boot':namespace['boot']}).encode())
            return original_inner(argv,timeout,env)
        namespace['inner']=inner
        namespace.update(corr=case.corr,action='prepare',request={'passphrase':'inert fixture passphrase'},source_sha='a'*64,
            intent_value={'correlationId':case.corr,'gatewayBoot':namespace['boot'],'gatewayUid':os.getuid(),
                          'sourceSha256':'a'*64,'configPin':namespace['config_pin'],'effectiveRoute':namespace['route_pin']},
            phase='prepare_stage',launch=None)
        self.pin_function(source,namespace)
        tree=ast.parse(source)
        refusals=next(n for n in tree.body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='_REFUSALS'for t in n.targets))
        exec(compile(ast.Module(body=[refusals],type_ignores=[]),'<exact-emitted-refusals>','exec'),namespace)
        action=tree.body[-1];self.assertIsInstance(action,ast.Try)
        stream=io.StringIO();rc=0
        with redirect_stdout(stream):
            try:exec(compile(ast.Module(body=[action],type_ignores=[]),'<exact-emitted-prepare>','exec'),namespace)
            except SystemExit as stopped:rc=stopped.code
        return case,namespace,table,stage,launches,rc,json.loads(stream.getvalue())

    def test_actual_original_snapshot_red_current_large_table_snapshot_green(self):
        case,namespace,table,header,row=self.fixture();table.write_bytes(self.large_table(header)+row)
        self.pin_function(original_remote(),namespace)
        with self.assertRaisesRegex(ValueError,'changed'):namespace['snapshot']()
        self.pin_function(channel._REMOTE,namespace)
        observed=namespace['snapshot']()
        self.assertEqual(os.getpid(),observed['actor']['pid']);self.assertEqual(row.split()[6].decode(),observed['listenerInode'])

    def test_actual_original_prepare_red_current_large_table_ready_green(self):
        *_,launches,rc,result=self.prepare_fixture(original_remote(),'large')
        self.assertEqual(1,len(launches));self.assertEqual(3,rc);self.assertEqual('unknown',result['state'])
        *_,launches,rc,result=self.prepare_fixture(channel._REMOTE,'large')
        self.assertEqual(1,len(launches));self.assertEqual(0,rc);self.assertEqual('ready',result['state'])

    def test_current_invalid_table_refuses_before_stage_secret_or_master(self):
        for kind in ('oversize','malformed','listener'):
            with self.subTest(kind=kind):
                case,namespace,table,stage,launches,rc,result=self.prepare_fixture(channel._REMOTE,kind)
                self.assertEqual([],launches);self.assertFalse(stage.exists())
                self.assertEqual(3,rc);self.assertEqual('unknown',result['state']);self.assertEqual('prepare_stage',result['failurePhase'])

    def test_current_other_files_stay_64k_and_proc_call_time_generation_bounds_stay_strict(self):
        case,namespace,table,header,row=self.fixture()
        other=case.root/'other';other.write_bytes(b'x'*65537)
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin'](str(other))
        table.write_bytes(b'x'*1048577)
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin']('/proc/net/unix')
