"""No SSH/native invocation. Actual held local guards plus real binary children.

Remote Linux process/kernel identity is a declared separate native gate. The
whole source programme is compiled and its launch/observe methods inspected;
local DTO fixtures do not claim a Linux native channel ready.
"""
import ast
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from agent_tools import ssh_fresh_nested_channel as channel
from agent_tools.tests import test_ssh_connection_session as fixtures

# These controls preserve the finite historical successor graph. New public
# work has explicit host contexts and does not inherit global old attempts.
LEGACY_SOURCE_TESTS=frozenset((
 'test_actual_ended_reviewed_source_handoff_refuses_unknown_or_foreign',
 'test_actual_reviewed_0be3_ended_predecessor_allows_only_new_handle',
 'test_reviewed_0be3_predecessor_intent_terminal_and_inventory_mutations_refuse',
 'test_reviewed_0be3_ready_receipt_binding_mutations_refuse',
 'test_actual_canonical_012_ended_can_start_one_new_current_handle',
 'test_reviewed_012_fixed_diagnostic_tuple_refuses_all_other_bindings',
 'test_canonical_012_ready_binding_mutations_refuse_even_rehashed_receipt',
 'test_canonical_012_ready_arch_uid_float_and_bool_refuse',
 'test_reviewed_012_eof_tuple_and_foreign_handle_refusal',
 'test_actual_9a_ended_handoff_requires_original_remote_sha',
 'test_actual_9527_ended_handoff_requires_original_remote_sha',
))

@unittest.skipUnless(os.name=='posix' and hasattr(os,'O_NOFOLLOW'),'POSIX protected channel custody')
class FreshChannelTests(unittest.TestCase):
    def setUp(self):
        if self._testMethodName in LEGACY_SOURCE_TESTS:
            path=Path(__file__).parent/'fixtures/ssh_direct_ended_v1/reviewed_optimizer/ssh_fresh_nested_channel.py'
            raw=path.read_bytes()
            self.assertEqual('a89b78915104aca50a6f5bbd1f7c9e9961248f308c10014572c6c77f702da603',hashlib.sha256(raw).hexdigest())
            selected=types.ModuleType('agent_tools._reviewed_legacy_fresh_controls')
            selected.__file__=str(path);selected.__package__='agent_tools'
            exec(compile(raw,str(path),'exec'),selected.__dict__)
            patch=mock.patch.dict(globals(),{'channel':selected});patch.start();self.addCleanup(patch.stop)
        # Private fixture base avoids shared macOS T directory link churn.
        real_temporary=tempfile.TemporaryDirectory
        fixture_parent=(Path(tempfile.gettempdir()).resolve()
                        if os.environ.get('VPN_CONTROL_TEST_RUNTIME_ROOT') else Path('/tmp').resolve())
        private_base=real_temporary(prefix='vcf-',dir=fixture_parent)
        self.addCleanup(private_base.cleanup);base=Path(private_base.name)
        with mock.patch.object(tempfile,'TemporaryDirectory',side_effect=lambda *a,**kw:real_temporary(*a,**{**kw,'dir':base})):
            self.f=fixtures.SessionTests(methodName='runTest');self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.config['hosts']['archlinux']['password']='inert private sentinel';self.f.write_config();self.f.ready()
        self.root=self.f.root;self.corr='b'*32;self.raw={};self.calls=[];self.real_popen=subprocess.Popen
        self.stdout=json.dumps({'state':'unknown','correlationId':self.corr}).encode();self.stderr=b'';self.rc=3
    def consumer(self,argv,**kw):
        self.assertEqual(['-F','/dev/null'],argv[1:3]);self.assertIn('-T',argv);self.assertIn('ProxyCommand=false',argv)
        remote=shlex.split(argv[-1]);self.assertEqual(['python3','-I','-B','-c'],remote[:4]);self.assertEqual(channel._REMOTE,remote[4])
        self.assertNotIn('inert private sentinel',repr(argv));self.calls.append(remote)
        # Consume real private stdin, emit bounded fixture transport response.
        code='import sys;sys.stdin.buffer.read();sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]));sys.stderr.buffer.write(bytes.fromhex(sys.argv[2]));sys.exit(int(sys.argv[3]))'
        return self.real_popen([sys.executable,'-I','-B','-c',code,self.stdout.hex(),self.stderr.hex(),str(self.rc)],**kw)
    def invoke(self,prepare=True,corr=None,retainer=None):
        function=channel.prepare if prepare else channel.status
        with mock.patch.object(channel.subprocess,'Popen',side_effect=self.consumer):
            return function(self.root,'archlinux',corr or self.corr,_private_capture=retainer or self.raw.update)
    def test_lost_launch_reply_keeps_once_intent_and_only_observes_original(self):
        before=self.f.config_path.read_bytes()
        self.assertEqual('unknown',self.invoke()['state']);self.assertEqual('prepare',self.calls[-1][6])
        self.assertTrue(self.raw['complete']);self.assertEqual(3,self.raw['returnCode'])
        self.assertEqual('unknown',self.invoke()['state']);self.assertEqual('status',self.calls[-1][6])
        self.assertEqual(before,self.f.config_path.read_bytes());self.assertEqual(1,len(self.f.spawns))
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(2,len(self.calls))
    def ready_fixture(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        master=namespace['snapshot']()
        return {'state':'ready','correlationId':self.corr,'master':master,
                'arch':{'uid':channel.EXPECTED_UID,'boot':channel.EXPECTED_BOOT},
                'controlPath':'/tmp/vpn-channel-'+self.corr+'/m'}

    def test_lost_local_readiness_reply_reconciles_existing_master_without_launch(self):
        remote=self.ready_fixture();self.invoke() # Once launch retained UNKNOWN.
        self.stdout=json.dumps(remote).encode();self.rc=0
        value=self.invoke(False)
        self.assertEqual('ready',value['state']);self.assertEqual('status',self.calls[-1][6])
        self.assertEqual('ready',self.invoke()['state']);self.assertEqual('status',self.calls[-1][6])
        self.assertEqual('prepare',self.calls[0][6]);self.assertEqual(3,len(self.calls))

    def test_positive_idle_end_allows_one_new_connection_without_job_replay(self):
        remote=self.ready_fixture();self.stdout=json.dumps(remote).encode();self.rc=0
        self.assertEqual('ready',self.invoke()['state'])
        self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':remote,'gatewayBoot':remote['master']['gatewayBoot']}).encode()
        self.assertEqual('ended',self.invoke(False)['state'])
        self.stdout=json.dumps({'state':'unknown','correlationId':'c'*32}).encode();self.rc=3
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual('prepare',self.calls[-1][6])
        self.assertEqual(2,sum(call[6]=='prepare' for call in self.calls))

    def test_positive_unseen_pending_end_allows_new_connection(self):
        self.invoke();self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':None,'gatewayBoot':channel.EXPECTED_BOOT}).encode();self.rc=0
        self.assertEqual('ended',self.invoke(False)['state'])
        self.stdout=b'{}';self.rc=3
        self.invoke(corr='c'*32);self.assertEqual('prepare',self.calls[-1][6])

    def test_readonly_route_metadata_never_launches_and_rejects_stale_receipt(self):
        self.stdout=json.dumps(self.ready_fixture()).encode();self.rc=0
        admitted=self.invoke()
        with mock.patch.object(channel.subprocess,'Popen',side_effect=self.consumer):
            metadata=channel.route_options(self.root,'archlinux',self.corr,admitted['receiptSha256'])
            self.assertEqual({'correlationId','receiptSha256','outerReceiptSha256','outerOptions','innerOptions'},set(metadata))
            self.assertEqual(self.corr,metadata['correlationId'])
            self.assertEqual('ProxyCommand=false',metadata['outerOptions'][-1])
            self.assertEqual('ProxyCommand=false',metadata['innerOptions'][-1])
            with self.assertRaises(ValueError):channel.route_options(self.root,'archlinux',self.corr,'0'*64)
        self.assertEqual(1,sum(call[6]=='prepare' for call in self.calls))

    def test_explicit_ensure_unknown_observes_once_and_bad_receipt_has_no_effect(self):
        with mock.patch.object(channel.subprocess,'Popen',side_effect=self.consumer):
            self.assertEqual('unknown',channel.ensure_channel(self.root,'archlinux',self.corr)['state'])
            self.assertEqual('unknown',channel.ensure_channel(self.root,'archlinux',self.corr)['state'])
            count=len(self.calls)
            self.assertEqual('unknown',channel.ensure_channel(self.root,'archlinux',self.corr,'0'*64)['state'])
            self.assertEqual(count,len(self.calls))
        self.assertEqual(['prepare','status'],[call[6] for call in self.calls])

    def test_explicit_ensure_positive_expiry_renews_connection_only(self):
        remote=self.ready_fixture();self.stdout=json.dumps(remote).encode();self.rc=0
        admitted=self.invoke();old_intent=(self.root/'.rag_index/ssh-fresh-nested-channel/hosts/archlinux'/(self.corr+'.intent.json')).read_bytes()
        new_id='c'*32;original_consumer=self.consumer
        def sequence(argv,**kw):
            call=shlex.split(argv[-1]);identity=call[5]
            if identity==self.corr:
                self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':remote,'gatewayBoot':remote['master']['gatewayBoot']}).encode()
            else:
                self.stdout=json.dumps({**remote,'correlationId':new_id,'controlPath':'/tmp/vpn-channel-'+new_id+'/m'}).encode()
            return original_consumer(argv,**kw)
        with mock.patch.object(channel.uuid,'uuid4',return_value=types.SimpleNamespace(hex=new_id)),mock.patch.object(channel.subprocess,'Popen',side_effect=sequence):
            metadata=channel.ensure_channel(self.root,'archlinux',self.corr,admitted['receiptSha256'])
        self.assertEqual(new_id,metadata['correlationId']);self.assertEqual(old_intent,(self.root/'.rag_index/ssh-fresh-nested-channel/hosts/archlinux'/(self.corr+'.intent.json')).read_bytes())
        self.assertEqual(['prepare','status','prepare','status'],[call[6] for call in self.calls])

    def test_actual_local_gate_failures_expose_finite_phase_before_submission(self):
        channel._journal(self.root,True,host='archlinux')
        self.root.chmod(0o777)
        try:self.assertEqual('inventory',self.invoke(False).get('failurePhase'))
        finally:self.root.chmod(0o700)
        # Real synthetic managed receipt corruption reaches the exact _read
        # parser; no credentials/error strings are projected and no SSH runs.
        ready=channel.session._journal(self.root,'archlinux',False)/'ready.json'
        saved=ready.read_bytes();ready.write_bytes(b'{private invalid sentinel')
        try:
            value=self.invoke(False)
            self.assertEqual('outer_receipt',value.get('failurePhase'));self.assertNotIn('sentinel',json.dumps(value))
        finally:ready.write_bytes(saved)
        self.assertEqual([],self.calls)

    def legacy_provider(self):
        # Execute the preserved full provider; historical bytes never derive
        # from today's implementation or an ignored previous-run directory.
        path=Path(__file__).parent/'fixtures/ssh_channel_predecessors/provider_0be3.source'
        raw=path.read_bytes()
        self.assertEqual('0be3a94c8e0e5763a70b396e22d068555e6a93697f614f12c03f09bf6610e1d6',hashlib.sha256(raw).hexdigest())
        old=types.ModuleType('agent_tools._historical_channel_fixture');old.__package__='agent_tools';old.__file__=str(path)
        exec(compile(raw,str(path),'exec'),old.__dict__);return old

    def test_actual_ended_reviewed_source_handoff_refuses_unknown_or_foreign(self):
        # Only the old source identity is a declared fixture seam. Actual
        # producer/terminal receipts, protected FD guards and real children run.
        previous=channel._REVIEWED_ENDED_PREDECESSOR
        remote=self.ready_fixture();self.stdout=json.dumps(remote).encode();self.rc=0
        old=self.legacy_provider()
        with mock.patch.dict(self.invoke.__func__.__globals__,{'channel':old}),mock.patch.object(old,'_source',return_value=previous):
            self.assertEqual('ready',self.invoke()['state'])
            self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':remote,'gatewayBoot':remote['master']['gatewayBoot']}).encode()
            self.assertEqual('ended',self.invoke(False)['state'])
        group=self.root/'.rag_index/ssh-fresh-nested-channel'
        intent=group/(self.corr+'.intent.json');terminal=group/(self.corr+'.terminal.json')
        old_intent=intent.read_bytes();old_terminal=terminal.read_bytes();count=len(self.calls)
        data=json.loads(old_terminal);data['state']='unknown';terminal.write_text(json.dumps(data))
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        terminal.write_bytes(old_terminal)
        data=json.loads(old_intent);data['sourceSha256']='0'*64;intent.write_text(json.dumps(data))
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        intent.write_bytes(old_intent)
        self.stdout=b'{}';self.rc=3
        self.invoke(corr='c'*32);self.assertEqual('prepare',self.calls[-1][6])
        self.assertEqual(old_intent,intent.read_bytes());self.assertEqual(old_terminal,terminal.read_bytes())

    def ended_0be3_fixture(self,with_ready=True):
        # Authenticated public historical source; production never imports it.
        # Only placement/declared remote response are fixture seams. Actual old
        # prepare/status produces the protected intent+ENDED receipt under real
        # local guards, followed by the actual current predecessor loop.
        path=Path(__file__).parent/'fixtures/ssh_channel_predecessors/provider_0be3.source'
        raw=path.read_bytes();digest='0be3a94c8e0e5763a70b396e22d068555e6a93697f614f12c03f09bf6610e1d6'
        self.assertEqual(digest,hashlib.sha256(raw).hexdigest())
        old=types.ModuleType('agent_tools._fixture_predecessor_0be3');old.__package__='agent_tools';old.__file__=str(path)
        exec(compile(raw,str(path),'exec'),old.__dict__)
        self.assertEqual(digest,old._source())
        self.assertEqual('a0d5a30bbb83bea3ba4dd7fb3c5b1664e5be2dd90e1ade1e82c3fb6123d032fd',hashlib.sha256(old._REMOTE.encode()).hexdigest())
        ready=self.ready_fixture() if with_ready else None
        with mock.patch.dict(self.invoke.__func__.__globals__,{'channel':old}):
            self.stdout=json.dumps(ready or {'state':'unknown','correlationId':self.corr}).encode();self.rc=0 if ready else 3
            self.assertEqual('ready' if ready else 'unknown',self.invoke()['state'])
            boot=ready['master']['gatewayBoot'] if ready else old.EXPECTED_BOOT
            self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':ready,'gatewayBoot':boot}).encode();self.rc=0
            self.assertEqual('ended',self.invoke(False)['state'])
        self.stdout=b'{}';self.rc=3
        group=self.root/'.rag_index/ssh-fresh-nested-channel';return group,group/(self.corr+'.intent.json'),group/(self.corr+'.terminal.json')

    def test_actual_reviewed_0be3_ended_predecessor_allows_only_new_handle(self):
        group,intent,terminal=self.ended_0be3_fixture();before=(intent.read_bytes(),terminal.read_bytes());count=len(self.calls)
        value=self.invoke(corr='c'*32)
        self.assertEqual(count+1,len(self.calls));self.assertEqual('prepare',self.calls[-1][6]);self.assertEqual('unknown',value['state'])
        self.assertTrue((group/('c'*32+'.intent.json')).exists());self.assertEqual(before,(intent.read_bytes(),terminal.read_bytes()))

    def test_reviewed_0be3_predecessor_intent_terminal_and_inventory_mutations_refuse(self):
        group,intent,terminal=self.ended_0be3_fixture(with_ready=False);original=intent.read_bytes();ended_raw=terminal.read_bytes();count=len(self.calls)
        for mode in ('source','source_known_other','source_bool','remote','remote_none','version_bool','host','corr','uid_float','uid_bool','outer','extra','inventory','inventory_float','intent_hash','unknown','gateway_bool','ready_hash','no_terminal'):
            intent.write_bytes(original);terminal.write_bytes(ended_raw);value=json.loads(original);ended=json.loads(ended_raw)
            if mode=='source':value['sourceSha256']='a'*64
            elif mode=='source_known_other':value['sourceSha256']=channel._REVIEWED_ENDED_PREDECESSOR_9A
            elif mode=='source_bool':value['sourceSha256']=True
            elif mode=='remote':value['remoteSourceSha256']='a'*64
            elif mode=='remote_none':value['remoteSourceSha256']=None
            elif mode=='version_bool':value['version']=True
            elif mode=='host':value['host']='foreign'
            elif mode=='corr':value['correlationId']='a'*32
            elif mode=='uid_float':value['expectedUid']=1000.0
            elif mode=='uid_bool':value['expectedUid']=True
            elif mode=='outer':value['outerReceiptSha256']='foreign'
            elif mode=='extra':value['extra']='public fixture sentinel'
            elif mode=='inventory':value['inventory']['sha256']='a'*64
            elif mode=='inventory_float':value['inventory']['generation'][3]=float(value['inventory']['generation'][3])
            elif mode=='intent_hash':ended['intentSha256']='a'*64
            elif mode=='unknown':ended['state']='unknown'
            elif mode=='gateway_bool':ended['gatewayBoot']=True
            elif mode=='ready_hash':ended['receiptSha256']='a'*64
            intent.write_text(json.dumps(value));intent.chmod(0o600)
            if mode!='intent_hash':ended['intentSha256']=hashlib.sha256(intent.read_bytes()).hexdigest()
            terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
            if mode=='no_terminal':terminal.unlink()
            with self.subTest(mode=mode):
                self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls));self.assertFalse((group/('c'*32+'.intent.json')).exists())
        intent.write_bytes(original);intent.chmod(0o600);terminal.write_bytes(ended_raw);terminal.chmod(0o600);self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def test_reviewed_0be3_ready_receipt_binding_mutations_refuse(self):
        group,intent,terminal=self.ended_0be3_fixture();ready=group/(self.corr+'.ready.json');original=ready.read_bytes();ended_raw=terminal.read_bytes();count=len(self.calls)
        for mode in ('intent_pin','corr','arch_float','control','actor_bool','extra'):
            value=json.loads(original);ended=json.loads(ended_raw)
            if mode=='intent_pin':value['intent']={}
            elif mode=='corr':value['result']['correlationId']='a'*32
            elif mode=='arch_float':value['result']['arch']['uid']=1000.0
            elif mode=='control':value['result']['controlPath']='/tmp/foreign'
            elif mode=='actor_bool':value['result']['master']['actor']['pid']=True
            elif mode=='extra':value['extra']='public fixture sentinel'
            ready.write_text(json.dumps(value));ready.chmod(0o600);ended['receiptSha256']=hashlib.sha256(ready.read_bytes()).hexdigest();terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
            with self.subTest(mode=mode):self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        ready.write_bytes(original);terminal.write_bytes(ended_raw);self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def ended_012_fixture(self,corr='b'*32,remote_sha=None,with_ready=False):
        # Exact canonical predecessor programme; only source identity and the
        # optional reviewed diagnostic hash field are declared receipt seams.
        # Diagnostic tuples were independently reviewed and positively ended
        # natively; these TempFS receipts do not claim native provenance.
        old_source='012061ebf05def240bf79005ca58f1913fb29736a4201cae56154dcc034183fd'
        old=self.legacy_provider()
        old_remote=old._REMOTE.replace("""  if path=='/proc/net/unix':
   chunks=[];total=0;read_count=0;deadline=time.monotonic()+2
   while True:
    if time.monotonic()>deadline or read_count>=256:raise ValueError('changed')
    chunk=os.read(fd,65537-total);read_count+=1
    if not chunk:break
    total+=len(chunk)
    if total>65536:raise ValueError('changed')
    chunks.append(chunk)
   body=b''.join(chunks)
  else:body=os.read(fd,65537)""",'  body=os.read(fd,65537)')
        self.assertEqual('e09d999c433654349c4e48d29947522e54f91ab69cc449050b59d9eba9684898',hashlib.sha256(old_remote.encode()).hexdigest())
        self.corr=corr;ready=self.ready_fixture() if with_ready else None
        with mock.patch.dict(self.invoke.__func__.__globals__,{'channel':old}),mock.patch.object(old,'_source',return_value=old_source),mock.patch.object(old,'_REMOTE',old_remote):
            self.stdout=json.dumps(ready or {'state':'unknown','correlationId':corr}).encode();self.rc=0 if ready else 3
            self.assertEqual('ready' if ready else 'unknown',self.invoke()['state'])
            boot=ready['master']['gatewayBoot'] if ready else channel.EXPECTED_BOOT
            self.stdout=json.dumps({'state':'ended','correlationId':corr,'prior':ready,'gatewayBoot':boot}).encode();self.rc=0
            self.assertEqual('ended',self.invoke(False)['state'])
        group=self.root/'.rag_index/ssh-fresh-nested-channel';intent=group/(corr+'.intent.json');terminal=group/(corr+'.terminal.json')
        if remote_sha is not None:
            value=json.loads(intent.read_bytes());value['remoteSourceSha256']=remote_sha;intent.write_text(json.dumps(value));intent.chmod(0o600)
            ended=json.loads(terminal.read_bytes());ended['intentSha256']=hashlib.sha256(intent.read_bytes()).hexdigest();terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
        self.stdout=b'{}';self.rc=3
        return group,intent,terminal

    def test_actual_canonical_012_ended_can_start_one_new_current_handle(self):
        group,intent,terminal=self.ended_012_fixture(with_ready=True)
        before=(intent.read_bytes(),terminal.read_bytes());count=len(self.calls)
        self.invoke(corr='c'*32)
        self.assertEqual(count+1,len(self.calls));self.assertEqual('prepare',self.calls[-1][6])
        self.assertEqual(before,(intent.read_bytes(),terminal.read_bytes()))

    def test_reviewed_012_fixed_diagnostic_tuple_refuses_all_other_bindings(self):
        corr='a10a21cfd20e4ddf9c32a1c74e393fa6';digest='f6efd83b9c2580876f7f8e38b7553346ce840c64ce9086ae8c50a23e3d6dea42'
        group,intent,terminal=self.ended_012_fixture(corr,digest)
        original_intent=intent.read_bytes();original_terminal=terminal.read_bytes();count=len(self.calls)
        def restore():intent.write_bytes(original_intent);terminal.write_bytes(original_terminal)
        for mode in ('remote','remote_none','remote_bool','version','version_bool','host','corr','boot','uid_bool','outer','extra','unknown','no_terminal','intent_hash','ready_hash','gateway_bool'):
            restore();value=json.loads(original_intent);ended=json.loads(original_terminal)
            if mode=='remote':value['remoteSourceSha256']='a'*64
            elif mode=='remote_none':value['remoteSourceSha256']=None
            elif mode=='remote_bool':value['remoteSourceSha256']=True
            elif mode=='version':value['version']=2
            elif mode=='version_bool':value['version']=True
            elif mode=='host':value['host']='foreign'
            elif mode=='corr':value['correlationId']='b'*32
            elif mode=='boot':value['expectedBoot']='foreign'
            elif mode=='uid_bool':value['expectedUid']=True
            elif mode=='outer':value['outerReceiptSha256']='invalid'
            elif mode=='extra':value['private']='inert sentinel'
            elif mode=='unknown':ended['state']='unknown'
            elif mode=='intent_hash':ended['intentSha256']='a'*64
            elif mode=='ready_hash':ended['receiptSha256']='a'*64
            elif mode=='gateway_bool':ended['gatewayBoot']=True
            intent.write_text(json.dumps(value));intent.chmod(0o600)
            if mode not in ('intent_hash',):ended['intentSha256']=hashlib.sha256(intent.read_bytes()).hexdigest()
            terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
            if mode=='no_terminal':terminal.unlink()
            with self.subTest(mode=mode):self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        restore();self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def test_canonical_012_ready_binding_mutations_refuse_even_rehashed_receipt(self):
        group,intent,terminal=self.ended_012_fixture(with_ready=True);ready=group/(self.corr+'.ready.json')
        original=ready.read_bytes();ended_raw=terminal.read_bytes();count=len(self.calls)
        for mode in ('intent_pin','corr','arch','control','pid_bool','gateway','extra'):
            value=json.loads(original);ended=json.loads(ended_raw)
            if mode=='intent_pin':value['intent']={}
            elif mode=='corr':value['result']['correlationId']='a'*32
            elif mode=='arch':value['result']['arch']['boot']='foreign'
            elif mode=='control':value['result']['controlPath']='/tmp/foreign'
            elif mode=='pid_bool':value['result']['master']['actor']['pid']=True
            elif mode=='gateway':value['result']['master']['gatewayBoot']='00000000-0000-0000-0000-000000000000'
            else:value['private']='inert sentinel'
            ready.write_text(json.dumps(value));ready.chmod(0o600)
            ended['receiptSha256']=hashlib.sha256(ready.read_bytes()).hexdigest();terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
            with self.subTest(mode=mode):self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        ready.write_bytes(original);terminal.write_bytes(ended_raw);self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def test_canonical_012_ready_arch_uid_float_and_bool_refuse(self):
        group,intent,terminal=self.ended_012_fixture(with_ready=True);ready=group/(self.corr+'.ready.json')
        original=ready.read_bytes();ended_raw=terminal.read_bytes()
        for uid in (1000.0,True):
            value=json.loads(original);ended=json.loads(ended_raw);value['result']['arch']['uid']=uid
            ready.write_text(json.dumps(value));ready.chmod(0o600)
            ended['receiptSha256']=hashlib.sha256(ready.read_bytes()).hexdigest();terminal.write_text(json.dumps(ended));terminal.chmod(0o600)
            count=len(self.calls)
            with self.subTest(uid=uid):self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
            # Keep the two actual type controls independent even on the causal
            # old-validator RED, which wrongly submitted a synthetic child.
            created=group/('c'*32+'.intent.json')
            if created.exists():created.unlink()
        ready.write_bytes(original);terminal.write_bytes(ended_raw);count=len(self.calls)
        self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def test_reviewed_012_eof_tuple_and_foreign_handle_refusal(self):
        corr='e48177f1ee694cb69abacd96ffe8f1b8';digest='37b6c10baf4b5608e62278768380d12ac415e76759c2a28871bc7730f3b44991'
        group,intent,terminal=self.ended_012_fixture(corr,digest);count=len(self.calls)
        original=intent.read_bytes();ended_raw=terminal.read_bytes()
        # Correct remote hash on a different handle is never general authority.
        wrong='b'*32;value=json.loads(original);value['correlationId']=wrong
        other=group/(wrong+'.intent.json');other.write_text(json.dumps(value));other.chmod(0o600)
        ended=json.loads(ended_raw);ended['correlationId']=wrong;ended['intentSha256']=hashlib.sha256(other.read_bytes()).hexdigest()
        other_terminal=group/(wrong+'.terminal.json');other_terminal.write_text(json.dumps(ended));other_terminal.chmod(0o600)
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        other.unlink();other_terminal.unlink();self.invoke(corr='c'*32);self.assertEqual(count+1,len(self.calls))

    def test_private_remote_diagnostic_never_projects_raw_or_extra_fields(self):
        capture={'state':'unknown','correlationId':self.corr,'failurePhase':'launch','launchCapture':{'private':'secret sentinel'}}
        self.stdout=json.dumps(capture).encode();self.rc=3
        result=self.invoke();self.assertEqual('launch',result['failurePhase']);self.assertNotIn('sentinel',json.dumps(result))
        for wrong in ({**capture,'failurePhase':'secret sentinel'},{**capture,'extra':'sentinel'}):
            self.stdout=json.dumps(wrong).encode()
            self.assertNotIn('failurePhase',self.invoke(False));self.assertNotIn('sentinel',json.dumps(self.invoke(False)))

    def test_finite_private_refusal_tuple_projects_only_validated_fields(self):
        failure={'state':'unknown','correlationId':self.corr,'failurePhase':'master_snapshot','launchCapture':{'private':'sentinel'},'failureReason':'fd_changed','exceptionClass':'FileNotFoundError','errno':2}
        self.stdout=json.dumps(failure).encode();self.rc=3
        result=self.invoke();self.assertEqual('fd_changed',result['failureReason']);self.assertEqual(2,result['errno']);self.assertEqual('FileNotFoundError',result['exceptionClass']);self.assertNotIn('sentinel',json.dumps(result))
        for key,value in (('failureReason','secret sentinel'),('exceptionClass','secret sentinel'),('errno',True),('errno',256),('errno',-1)):
            with self.subTest(key=key,value=value):
                self.stdout=json.dumps({**failure,key:value}).encode();result=self.invoke(False)
                self.assertNotIn('failureReason',result);self.assertNotIn('exceptionClass',result);self.assertNotIn('errno',result);self.assertNotIn('sentinel',json.dumps(result))
        self.stdout=json.dumps({k:v for k,v in failure.items() if k!='errno'}).encode();self.assertNotIn('failureReason',self.invoke(False))

    def test_actual_9a_ended_handoff_requires_original_remote_sha(self):
        # Exact old programme bytes are reconstructed from the two stated
        # diagnostic-only deltas. Historical source identity is an explicit
        # fixture seam; actual protected producer/terminal/child guards run.
        old=self.legacy_provider();remote_source=old._REMOTE
        # Reconstruct the prior pin solely from a fixed literal; no ignored
        # evidence dependency belongs in routine tests.
        current_pin=next(n for n in ast.parse(remote_source).body if isinstance(n,ast.FunctionDef) and n.name=='pin')
        old_literal="def pin(path):\n before=os.lstat(path)\n fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\n try:\n  body=os.read(fd,65537)\n  if len(body)>65536 or gen(before)!=gen(os.fstat(fd)) or gen(before)!=gen(os.lstat(path)):raise ValueError('changed')\n finally:os.close(fd)\n return body,gen(before)\n"
        source_lines=remote_source.splitlines(keepends=True)
        remote_source=''.join(source_lines[:current_pin.lineno-1])+old_literal+''.join(source_lines[current_pin.end_lineno:])
        root=ast.parse(remote_source);refusal=next(n for n in root.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='_REFUSALS' for t in n.targets))
        lines=remote_source.splitlines(keepends=True);old_remote=''.join(lines[:refusal.lineno-1]+lines[refusal.end_lineno:])
        old_remote=old_remote[:old_remote.rindex('except (OSError,ValueError,KeyError,subprocess.SubprocessError) as failure:')]+"except (OSError,ValueError,KeyError,subprocess.SubprocessError):\n print(json.dumps({'state':'unknown','correlationId':corr,'failurePhase':phase,'launchCapture':launch_capture(launch)},sort_keys=True));raise SystemExit(3)\n"
        self.assertEqual(channel._REVIEWED_ENDED_REMOTE_9A,hashlib.sha256(old_remote.encode()).hexdigest())
        remote=self.ready_fixture();self.stdout=json.dumps(remote).encode();self.rc=0
        previous=channel._REVIEWED_ENDED_PREDECESSOR_9A
        with mock.patch.dict(self.invoke.__func__.__globals__,{'channel':old}),mock.patch.object(old,'_source',return_value=previous),mock.patch.object(old,'_REMOTE',old_remote):
            self.assertEqual('ready',self.invoke()['state'])
            self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':remote,'gatewayBoot':remote['master']['gatewayBoot']}).encode();self.assertEqual('ended',self.invoke(False)['state'])
        group=self.root/'.rag_index/ssh-fresh-nested-channel';intent=group/(self.corr+'.intent.json');terminal=group/(self.corr+'.terminal.json');saved=intent.read_bytes();ended=terminal.read_bytes();count=len(self.calls)
        data=json.loads(saved);data['remoteSourceSha256']='0'*64;intent.write_text(json.dumps(data))
        end=json.loads(ended);end['intentSha256']=hashlib.sha256(intent.read_bytes()).hexdigest();terminal.write_text(json.dumps(end))
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        intent.write_bytes(saved);terminal.write_bytes(ended);self.stdout=b'{}';self.rc=3
        self.invoke(corr='c'*32);self.assertEqual('prepare',self.calls[-1][6]);self.assertEqual(saved,intent.read_bytes());self.assertEqual(ended,terminal.read_bytes())

    def test_actual_9527_ended_handoff_requires_original_remote_sha(self):
        # Exact old programme bytes are reconstructed from the two stated
        # diagnostic-only deltas. Historical source identity is an explicit
        # fixture seam; actual protected producer/terminal/child guards run.
        old=self.legacy_provider();remote_source=old._REMOTE
        # Reconstruct the prior pin solely from a fixed literal; no ignored
        # evidence dependency belongs in routine tests.
        current_pin=next(n for n in ast.parse(remote_source).body if isinstance(n,ast.FunctionDef) and n.name=='pin')
        old_literal="def pin(path):\n before=os.lstat(path)\n fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\n try:\n  body=os.read(fd,65537)\n  if len(body)>65536 or gen(before)!=gen(os.fstat(fd)) or gen(before)!=gen(os.lstat(path)):raise ValueError('changed')\n finally:os.close(fd)\n return body,gen(before)\n"
        source_lines=remote_source.splitlines(keepends=True)
        remote_source=''.join(source_lines[:current_pin.lineno-1])+old_literal+''.join(source_lines[current_pin.end_lineno:])
        old_remote=remote_source
        self.assertEqual(channel._REVIEWED_ENDED_REMOTE_9527,hashlib.sha256(old_remote.encode()).hexdigest())
        remote=self.ready_fixture();self.stdout=json.dumps(remote).encode();self.rc=0
        previous=channel._REVIEWED_ENDED_PREDECESSOR_9527
        with mock.patch.dict(self.invoke.__func__.__globals__,{'channel':old}),mock.patch.object(old,'_source',return_value=previous),mock.patch.object(old,'_REMOTE',old_remote):
            self.assertEqual('ready',self.invoke()['state'])
            self.stdout=json.dumps({'state':'ended','correlationId':self.corr,'prior':remote,'gatewayBoot':remote['master']['gatewayBoot']}).encode();self.assertEqual('ended',self.invoke(False)['state'])
        group=self.root/'.rag_index/ssh-fresh-nested-channel';intent=group/(self.corr+'.intent.json');terminal=group/(self.corr+'.terminal.json');saved=intent.read_bytes();ended=terminal.read_bytes();count=len(self.calls)
        data=json.loads(saved);data['remoteSourceSha256']='0'*64;intent.write_text(json.dumps(data))
        end=json.loads(ended);end['intentSha256']=hashlib.sha256(intent.read_bytes()).hexdigest();terminal.write_text(json.dumps(end))
        self.assertEqual('unknown',self.invoke(corr='c'*32)['state']);self.assertEqual(count,len(self.calls))
        intent.write_bytes(saved);terminal.write_bytes(ended);self.stdout=b'{}';self.rc=3
        self.invoke(corr='c'*32);self.assertEqual('prepare',self.calls[-1][6]);self.assertEqual(saved,intent.read_bytes());self.assertEqual(ended,terminal.read_bytes())

    def test_actual_route_unknown_retains_validated_public_cause(self):
        failure={'state':'unknown','correlationId':self.corr,'failurePhase':'master_snapshot','launchCapture':None,'failureReason':'fd_changed','exceptionClass':'FileNotFoundError','errno':2}
        self.stdout=json.dumps(failure).encode();self.rc=3;self.invoke()
        with mock.patch.object(channel.subprocess,'Popen',side_effect=self.consumer),self.assertRaises(ValueError) as caught:
            channel.route_options(self.root,'archlinux',self.corr,'0'*64)
        self.assertEqual('fd_changed',caught.exception.result['failureReason']);self.assertEqual(self.corr,caught.exception.result['correlationId']);self.assertFalse(caught.exception.result['replayAllowed'])

    def test_status_without_intent_never_submits(self):
        self.assertEqual('unknown',self.invoke(False)['state']);self.assertEqual([],self.calls)
    def test_malformed_missing_foreign_and_bool_identity_refuse(self):
        self.invoke()
        for body in (b'\xff',b'{}',b'{"state":"ready","state":"unknown"}',json.dumps({'state':'ready','correlationId':'c'*32}).encode()):
            self.stdout=body;self.rc=0
            self.assertEqual('unknown',self.invoke(False)['state']);self.assertEqual(body,self.raw['stdout'])
        self.assertFalse(channel._master_shape({'actor':{'pid':True,'startTicks':1,'uid':0}}))
    def test_cap_and_response_loss_never_offer_replay(self):
        self.stdout=b'x'*5000;self.rc=0
        value=self.invoke();self.assertEqual('unknown',value['state']);self.assertFalse(value['replayAllowed'])
        self.assertTrue(self.raw['overflow']);self.assertFalse(self.raw['complete']);self.assertEqual(5000,self.raw['counts']['stdout'])
    def test_same_inode_intent_and_config_mutation_refuse(self):
        self.invoke();intent=next((self.root/'.rag_index/ssh-fresh-nested-channel/hosts/archlinux').glob('*.intent.json'))
        value=json.loads(intent.read_bytes());value['expectedUid']=False;intent.write_text(json.dumps(value));intent.chmod(0o600)
        self.assertEqual('unknown',self.invoke(False)['state']);self.assertEqual(1,len(self.calls))
    def test_raw_retention_drift_under_held_custody_refuses(self):
        def drift(value):
            self.raw.update(value);body=self.f.config_path.read_bytes();self.f.config_path.write_bytes(body)
        self.assertEqual('unknown',self.invoke(retainer=drift)['state']);self.assertTrue(self.raw['complete'])
    def test_outer_socket_loss_after_successful_raw_retention_stops_without_replay(self):
        # Real harmless collector and real outer verifier; only the existing
        # fixture's native SSH/process facts are declared inert seams.
        from agent_tools.tests.test_ssh_channel_keeper_entry import KeeperEntryTests
        from agent_tools.check_output_retention import retain_observation_capture
        # This observation belongs to the original-only keeper campaign. Use
        # its complete authenticated producer, not a new scoped channel intent.
        legacy=KeeperEntryTests('runTest');legacy.setUp();self.addCleanup(legacy.doCleanups)
        keeper=legacy.core;self=legacy.f;ready=legacy.ready
        self.assertEqual('ready',ready['state'])
        receipt=ready['receiptSha256'];source=channel._source()
        calls_before=len(self.calls);spawns_before=len(self.f.spawns)
        self.stdout=b'';self.stderr=b'mux_client_request_session: Broken pipe\n';self.rc=255
        output=self.root/'retained-capture';output.mkdir(mode=0o700)
        retained=[];published=[];events=[]
        socket_path=Path(self.f.sockets[0].getsockname())
        real_verify=channel.session.verify_reuse
        def verify(*args,**kwargs):
            events.append(('verify',socket_path.exists()))
            return real_verify(*args,**kwargs)
        def retain(index,raw):
            self.assertEqual(0,index)
            retained.append(retain_observation_capture(output,label='query-0000',
                capture=raw,source_fingerprint=source))
            self.raw.update(raw);events.append(('retained',socket_path.exists()))
            socket_path.unlink()
        def guard():self.assertEqual(source,channel._source())
        with mock.patch.object(channel.subprocess,'Popen',side_effect=self.consumer),mock.patch.object(channel.session,'verify_reuse',side_effect=verify):
            result=keeper.bound_keep(self.root,self.corr,receipt,retain,
                lambda i,value:published.append(value),guard,clock=lambda:0,sleep=lambda _:None)
        self.assertEqual([('verify',True),('retained',True),('verify',False)],events)
        self.assertEqual(1,len(retained));self.assertEqual(1,len(published))
        raw_dir=output/'.rag_index/observation-runs'/retained[0]['runId']
        self.assertEqual(b'',(raw_dir/'stdout.private').read_bytes())
        self.assertEqual(self.stderr,(raw_dir/'stderr.private').read_bytes())
        self.assertEqual(255,self.raw['returnCode']);self.assertTrue(self.raw['complete'])
        self.assertEqual({'stdout':True,'stderr':True},self.raw['eof'])
        self.assertEqual({'stdout':0,'stderr':len(self.stderr)},self.raw['counts'])
        self.assertFalse(any(self.raw[k] for k in ('timeout','overflow','readError')))
        query=published[0]
        self.assertEqual('unknown',query['state']);self.assertEqual('closing',query['status']['failurePhase'])
        self.assertEqual([],query['inventoryDiagnostics']);self.assertFalse(query['inventoryRetentionFailed'])
        self.assertEqual(255,query['transport'][0]['returnCode'])
        self.assertEqual(1,result['queryCount']);self.assertEqual('unknown',result['lastState'])
        self.assertEqual('unknown',result['stopReason'])
        for value in (query,result):
            self.assertFalse(value['nativeActionAllowed']);self.assertFalse(value['newConnectionAllowed'])
            self.assertFalse(value['applicationReplayAllowed'])
        self.assertFalse(query['status']['replayAllowed'])
        self.assertEqual(calls_before+1,len(self.calls));self.assertEqual(spawns_before,len(self.f.spawns))

    def test_raw_retention_exception_keeps_unknown(self):
        def refuse(value):raise OSError('private sentinel')
        value=self.invoke(retainer=refuse);self.assertEqual('unknown',value['state']);self.assertNotIn('sentinel',json.dumps(value))
    def test_bad_host_ids_and_receipts_do_not_submit(self):
        for corr in ('../x','b'*31,True,None):
            self.assertEqual('unknown',channel.prepare(self.root,'archlinux',corr)['state'])
        self.assertEqual('unknown',channel.prepare(self.root,'other',self.corr)['state'])
        with self.assertRaises(ValueError):channel.route_options(self.root,'archlinux',self.corr,'x')
        self.assertEqual([],self.calls)
    def test_remote_source_is_fixed_once_launch_and_readonly_status(self):
        compile(channel._REMOTE,'exact-channel-remote','exec');tree=ast.parse(channel._REMOTE)
        self.assertIn("os.mkdir(stage,0o700)",channel._REMOTE);self.assertIn("save('intent.json'",channel._REMOTE)
        self.assertIn("'ControlPersist=18000'",channel._REMOTE);self.assertIn("'ProxyCommand=false'",channel._REMOTE)
        self.assertNotIn('os.kill(',channel._REMOTE);self.assertNotIn('unlink(',channel._REMOTE)
        self.assertIn("elif request!={}:raise ValueError('status_input')",channel._REMOTE)
    def remote_snapshot_fixture(self):
        # Exact generated CodeTypes; only Linux /proc transport facts are an
        # explicitly mapped TempFS seam. Real private Unix socket/FDs and SSH
        # binary pipes execute. This is not native gateway acceptance.
        namespace={'__builtins__':__builtins__}
        tree=ast.parse(channel._REMOTE)
        nodes=[n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom,ast.FunctionDef))]
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-generated-channel-functions','exec'),namespace)
        stage=self.root/'remote';stage.mkdir(mode=0o700);control=stage/'m'
        sock=socket.socket(socket.AF_UNIX);self.addCleanup(sock.close);sock.bind(str(control));control.chmod(0o600)
        pid=os.getpid();proc=self.root/'proc';proc.mkdir();actor=proc/str(pid);actor.mkdir();fdroot=actor/'fd';fdroot.mkdir()
        (actor/'stat').write_bytes(str(pid).encode()+b' (inert process seam) '+b' '.join([b'S']+[b'0']*18+[b'1']+[b'0']*10))
        inode=control.lstat().st_ino;(fdroot/'3').symlink_to('socket:['+str(inode)+']')
        net=proc/'net';net.mkdir();table=net/'unix'
        header=b'Num       RefCount Protocol Flags    Type St Inode Path\n'
        row=('0000: 00000002 00000000 00010000 0001 01 '+str(inode)+' '+str(control)+'\n').encode();table.write_bytes(header+row)
        import types
        facade=types.SimpleNamespace(**{name:getattr(os,name) for name in dir(os)})
        # Explicit host-ancestor metadata fixture seam. Unrelated TempFS
        # siblings alter shared macOS T metadata; the synthetic Linux route
        # has no authority over those host directories. All directories and
        # files within this test's private root retain actual full stat facts.
        external={(info.st_dev,info.st_ino):info for parent in self.root.resolve().parents for info in [parent.stat()]}
        def host_fact(info):
            held=external.get((info.st_dev,info.st_ino)) if stat.S_ISDIR(info.st_mode) else None
            if held is None:return info
            values={name:getattr(info,name) for name in dir(info) if name.startswith('st_')}
            values.update(st_nlink=held.st_nlink,st_size=held.st_size,
                          st_mtime_ns=held.st_mtime_ns,st_ctime_ns=held.st_ctime_ns)
            return types.SimpleNamespace(**values)
        facade.fstat=lambda fd:host_fact(os.fstat(fd))
        def translate(path):
            text=os.fspath(path)
            return str(proc)+text[len('/proc'):] if isinstance(text,str) and (text=='/proc' or text.startswith('/proc/')) else path
        for name in ('lstat','stat','open','readlink','listdir','lexists'):
            if name=='lexists':continue
            original=getattr(os,name)
            def wrapped(path,*args,_function=original,_name=name,**kwargs):
                value=_function(translate(path),*args,**kwargs)
                return host_fact(value) if _name in ('stat','lstat') else value
            setattr(facade,name,wrapped)
        executable=self.root/'check.py';executable.write_text('import sys;\nif "-G" in sys.argv:sys.stdout.write("identityfile '+str(self.f.key)+'\\n")\nelse:sys.stderr.write("Master running (pid='+str(pid)+')\\n")')
        real_run=subprocess.run
        subprocess_facade=types.SimpleNamespace(**{name:getattr(subprocess,name) for name in dir(subprocess)})
        def metadata_run(argv,**kw):
            self.assertEqual('ssh',argv[0]);self.assertIn('-G',argv)
            return real_run([sys.executable,'-I','-B',str(executable),*argv[1:]],**kw)
        subprocess_facade.run=metadata_run
        config=self.root/'remote-config';config.write_text('Host fixture\n Hostname inert.invalid\n');config.chmod(0o600)
        remote_spec={'configFile':str(config),'controlPath':str(control),'remoteHostAlias':'fixture'}
        # Install the declared host-ancestor facade before the original pins.
        # Baseline and closing observations must use the same environment;
        # private root/key/config metadata stays actual and strict.
        namespace.update(os=facade,subprocess=subprocess_facade,config_file=str(config),spec=remote_spec)
        namespace['config_pin']=namespace['file_pin'](str(config),body=True)
        namespace['route_pin']=namespace['effective_route'](remote_spec)
        namespace.update(stage=str(stage),control=str(control),boot=channel.EXPECTED_BOOT,
                         ssh=[sys.executable,'-I','-B',str(executable)],profile='fixture',_SOCKET_CAPTURE_BYTES=4096)
        namespace['_test_socket']=sock
        return namespace,table,header,row

    def fragmented_unix_fixture(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        # Declared procfs syscall seam: genuine TempFS descriptor bytes arrive
        # in multiple newline-complete chunks. No parser/owner guard is mocked.
        prefix=header+b''.join(('0000: 00000002 00000000 00000000 0001 03 '+str(900000+i)+'\n').encode() for i in range(120))
        table.write_bytes(prefix+row)
        real_open=namespace['os'].open;real_read=namespace['os'].read;table_fds=set();reads=[]
        def opening(path,*args,**kwargs):
            fd=real_open(path,*args,**kwargs)
            if path=='/proc/net/unix':table_fds.add(fd)
            else:table_fds.discard(fd)
            return fd
        def reading(fd,count):
            chunk=real_read(fd,min(count,len(prefix)) if fd in table_fds else count)
            if fd in table_fds:reads.append(len(chunk))
            return chunk
        namespace['os'].open=opening;namespace['os'].read=reading
        return namespace,table,prefix,row,reads

    def test_actual_proc_unix_short_read_reaches_eof_before_owned_listener_join(self):
        namespace,table,prefix,row,reads=self.fragmented_unix_fixture()
        actual=namespace['snapshot']()
        self.assertEqual(os.getpid(),actual['actor']['pid'])
        self.assertEqual(row.split()[6].decode(),actual['listenerInode'])
        self.assertEqual([len(prefix),len(row),0],reads)

    def test_actual_proc_unix_late_foreign_listener_still_refuses(self):
        namespace,table,prefix,row,reads=self.fragmented_unix_fixture()
        fields=row.split(maxsplit=7);fields[6]=str(int(fields[6])+1).encode()
        table.write_bytes(prefix+b' '.join(fields).rstrip()+b'\n')
        with self.assertRaisesRegex(ValueError,'listener_owner'):namespace['snapshot']()
        self.assertEqual(0,reads[-1]);self.assertEqual(3,len(reads))

    def test_actual_proc_unix_reader_overflow_refuses(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        table.write_bytes(b'x'*1048577)
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin']('/proc/net/unix')

    def test_actual_proc_unix_reader_call_and_time_caps_refuse_without_eof(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        table.write_bytes(b'x'*1000);real_read=namespace['os'].read;calls=[]
        def reading(fd,count):calls.append(True);return real_read(fd,min(count,1))
        namespace['os'].read=reading
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin']('/proc/net/unix')
        self.assertEqual(256,len(calls))
        namespace['os'].read=real_read
        import types
        clock=iter((0,3));namespace['time']=types.SimpleNamespace(monotonic=lambda:next(clock))
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin']('/proc/net/unix')

    def test_actual_proc_unix_eof_reader_named_generation_exchange_refuses(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        real_read=namespace['os'].read;calls=[]
        def exchange(fd,count):
            body=real_read(fd,count);calls.append(True)
            if len(calls)==1:table.write_bytes(header+row+b'\n')
            return body
        namespace['os'].read=exchange
        with self.assertRaisesRegex(ValueError,'changed'):namespace['pin']('/proc/net/unix')

    def test_actual_host_ancestor_churn_before_route_pin_uses_one_fixture_environment(self):
        real_run=subprocess.run;changed=[]
        sibling=self.root.parent/'host-ancestor-churn'
        def churn(argv,**kwargs):
            if not changed and '-G' in argv:
                before=self.root.parent.stat()
                sibling.mkdir(mode=0o700)
                after=self.root.parent.stat()
                self.assertNotEqual((before.st_size,before.st_mtime_ns,before.st_ctime_ns),
                                    (after.st_size,after.st_mtime_ns,after.st_ctime_ns))
                changed.append(True)
            return real_run(argv,**kwargs)
        with mock.patch.object(subprocess,'run',side_effect=churn):
            namespace,table,header,row=self.remote_snapshot_fixture()
        self.assertEqual(changed,[True])
        # Actual generated guard/snapshot with physical ancestor mutation.
        # Only explicitly external host ancestor metadata is a fixture seam.
        self.assertEqual(os.getpid(),namespace['snapshot']()['actor']['pid'])
        key=self.f.key;key.write_bytes(key.read_bytes()+b'!')
        with self.assertRaisesRegex(ValueError,'config_or_keys_changed'):
            namespace['snapshot']()

    def test_actual_owned_root_directory_churn_retains_structural_authority(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        self.assertEqual(os.getpid(),namespace['snapshot']()['actor']['pid'])
        # New connections bind the exact named/open ancestor inode, owner and
        # mode. Unrelated directory membership grants no authority over a leaf.
        (self.root/'foreign-owned-child').mkdir(mode=0o700)
        self.assertEqual(os.getpid(),namespace['snapshot']()['actor']['pid'])
        self.f.key.write_bytes(self.f.key.read_bytes()+b'!')
        with self.assertRaisesRegex(ValueError,'config_or_keys_changed'):
            namespace['snapshot']()

    def test_actual_remote_snapshot_private_socket_and_malformed_kernel_refusal(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        actual=namespace['snapshot']();self.assertEqual(os.getpid(),actual['actor']['pid'])
        for malformed in (b'broken header\n'+row,header+row+b'invalid row\n',header+row+row):
            table.write_bytes(malformed)
            with self.subTest(malformed=malformed),self.assertRaises(ValueError):namespace['snapshot']()

    def test_actual_openssh_randomized_listener_alias_and_foreign_refusal(self):
        namespace,table,header,row=self.remote_snapshot_fixture()
        canonical=os.fsencode(namespace['control'])
        alias=canonical+b'.aB0123456789cDeF'
        table.write_bytes(header+row.replace(canonical,alias))
        self.assertEqual(os.getpid(),namespace['snapshot']()['actor']['pid'])
        for wrong in (canonical+b'.short',canonical+b'.aB0123456789cDeF/extra',canonical+b'X.aB0123456789cDeF'):
            table.write_bytes(header+row.replace(canonical,wrong))
            with self.assertRaises(ValueError):namespace['snapshot']()
        namespace['_test_socket'].close();Path(namespace['control']).unlink();namespace['corr']=self.corr
        table.write_bytes(header+row.replace(canonical,alias))
        self.assertFalse(namespace['pending_absent']())

    def test_actual_pending_absence_refuses_live_correlated_actor_and_unknown_kernel(self):
        namespace,table,header,row=self.remote_snapshot_fixture();namespace['corr']=self.corr
        namespace['_test_socket'].close();Path(namespace['control']).unlink();table.write_bytes(header)
        self.assertTrue(namespace['pending_absent']())
        child=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(2)',self.corr],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.addCleanup(lambda:child.poll() is None and child.terminate());self.addCleanup(lambda:child.poll() is None and child.wait(timeout=3))
        fake_proc=self.root/'proc'/str(child.pid);fake_proc.mkdir();(fake_proc/'cmdline').write_bytes(b'python\0'+self.corr.encode()+b'\0')
        self.assertFalse(namespace['pending_absent']())
        child.terminate();child.wait(timeout=3);(fake_proc/'cmdline').unlink();fake_proc.rmdir()
        self.assertTrue(namespace['pending_absent']())
        table.write_bytes(b'bad kernel header\n')
        with self.assertRaises(ValueError):namespace['pending_absent']()

    def test_actual_whole_remote_status_recovers_launch_before_ready(self):
        self.whole_remote_status()

    def test_actual_whole_remote_status_proves_unseen_stage_absent(self):
        self.whole_remote_status(absent=True)

    def test_actual_whole_remote_status_kernel_timestamp_drift_keeps_master_closure(self):
        self.whole_remote_status(kernel_timestamp_drift=True)

    def test_actual_whole_ready_publication_config_drift_refuses(self):
        self.whole_remote_status(publication_drift=True)

    def test_actual_whole_remote_refusal_retains_finite_subtype(self):
        value=self.whole_remote_status(foreign_member=True)
        self.assertEqual('remote_intent',value['failurePhase'])
        self.assertEqual('directory_membership',value['failureReason'])
        self.assertEqual('ValueError',value['exceptionClass']);self.assertIsNone(value['errno'])

    def test_actual_whole_remote_failure_retains_finite_stage(self):
        self.whole_remote_status(prepare_collision=True)

    def test_actual_emitted_launch_capture_real_child_has_bounded_private_prefix(self):
        namespace={'__builtins__':__builtins__}
        nodes=[n for n in ast.parse(channel._REMOTE).body if isinstance(n,(ast.Import,ast.ImportFrom,ast.FunctionDef))]
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-emitted-launch-capture','exec'),namespace)
        namespace['_SOCKET_CAPTURE_BYTES']=4096
        child=namespace['inner']([sys.executable,'-I','-B','-c','import sys;sys.stdout.buffer.write(b"o"*2048);sys.stderr.buffer.write(b"private refusal"*100);sys.exit(255)'],2)
        proof=namespace['launch_capture'](child)
        self.assertEqual(255,proof['returnCode']);self.assertTrue(proof['complete']);self.assertTrue(all(proof['eof'].values()))
        self.assertEqual(2048,proof['counts']['stdout']);self.assertNotIn('streams',proof)
        self.assertNotIn(hashlib.sha256(child['stdout']).hexdigest(),json.dumps(proof))
        self.assertLess(len(json.dumps(proof).encode()),3072)

    def test_new_channel_emits_five_hour_idle_without_extending_command_deadlines(self):
        def oracle(provider,argv):
            self.assertIn('ControlPersist=18000',argv)
            self.assertNotIn('ControlPersist=60',argv)
            self.assertIn('ConnectTimeout=10',argv)
            self.assertEqual(18000,provider.IDLE_SECONDS)
            launches=[node.value for node in ast.walk(ast.parse(provider._REMOTE))
                      if isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id=='launch' for target in node.targets)
                      and isinstance(node.value,ast.Call)]
            self.assertEqual(1,len(launches))
            self.assertEqual(20,ast.literal_eval(launches[0].args[1]))
        import types
        fixture=Path(__file__).parent/'fixtures/ssh_five_hour_persistence'
        raw=(fixture/'fresh.before.source').read_bytes()
        provenance=json.loads((fixture/'provenance.json').read_bytes())
        self.assertEqual(provenance['freshBeforeRemoteSha256'],hashlib.sha256(raw).hexdigest())
        before=types.SimpleNamespace(**{**vars(channel),'_REMOTE':raw.decode(),
                                       'IDLE_SECONDS':provenance['freshBeforeIdleSeconds']})
        for provider,fixed in ((before,False),(channel,True)):
            with self.subTest(fixed=fixed):
                root=self.root/('five-hour-fixed' if fixed else 'five-hour-before')
                root.mkdir(mode=0o700)
                with mock.patch.object(self,'root',root),mock.patch.dict(globals(),{'channel':provider}):
                    self.whole_remote_status(prepare_launch=True)
                self.assertEqual(1,len(self.emitted_launch_argv))
                if fixed:oracle(provider,self.emitted_launch_argv[0])
                else:
                    self.assertIn('ControlPersist=60',self.emitted_launch_argv[0])
                    with self.assertRaises(AssertionError):oracle(provider,self.emitted_launch_argv[0])

    def whole_remote_status(self,absent=False,publication_drift=False,prepare_collision=False,foreign_member=False,kernel_timestamp_drift=False,prepare_launch=False,launch_echo=False):
        # Genuine emitted complete programme. Explicit Linux /proc/path and
        # Arch UID/boot getter fixture seams; real Unix socket/private FS and
        # actual binary SSH children remain. No native readiness assertion.
        namespace,table,header,row=self.remote_snapshot_fixture()
        import builtins,contextlib,io,types
        native_stage='/tmp/vpn-channel-'+self.corr
        physical=Path(namespace['stage']);native_control=native_stage+'/m'
        table.write_bytes(header+row.replace(os.fsencode(physical/'m'),native_control.encode()))
        mapped=namespace['os'];base_functions={name:getattr(mapped,name) for name in ('open','stat','lstat','listdir','readlink','mkdir')}
        def translate(path):
            value=os.fspath(path)
            if value=='/tmp':return str(self.root)
            if isinstance(value,str) and (value==native_stage or value.startswith(native_stage+'/')):return str(physical)+value[len(native_stage):]
            return path
        for name,original in base_functions.items():
            def method(path,*args,_f=original,**kwargs):return _f(translate(path),*args,**kwargs)
            setattr(mapped,name,method)
        mapped.path=types.SimpleNamespace(**{name:getattr(os.path,name) for name in dir(os.path)})
        mapped.path.lexists=lambda path:os.path.lexists(translate(path))
        proc=self.root/'proc';bootfile=proc/'sys/kernel/random/boot_id';bootfile.parent.mkdir(parents=True);bootfile.write_text(channel.EXPECTED_BOOT+'\n')
        config=namespace['config_file']
        # Original source protocol currently binds these actual launch facts.
        (physical/'intent.json').write_text(json.dumps({'correlationId':self.corr,'gatewayBoot':channel.EXPECTED_BOOT,'gatewayUid':os.getuid()}));(physical/'intent.json').chmod(0o600)
        executable=self.root/'whole-check.py'
        executable.write_text('import sys,json\nif "-G" in sys.argv:sys.stdout.write("identityfile '+str(self.f.key)+'\\n")\nelif "-O" in sys.argv:sys.stderr.write("Master running (pid='+str(os.getpid())+')\\n")\nelse:print(json.dumps({"uid":1000,"boot":"'+channel.EXPECTED_BOOT+'"}))\n')
        real_popen=subprocess.Popen;facade=types.SimpleNamespace(**{name:getattr(subprocess,name) for name in dir(subprocess)})
        self.emitted_launch_argv=[]
        def popen(argv,**kw):
            self.assertEqual('ssh',argv[0]);self.assertIn(native_control,argv)
            if prepare_launch and '-M' in argv:
                self.emitted_launch_argv.append(list(argv))
                if launch_echo:
                    kw['env']={**kw['env'],'VPN_CONTROL_SSH_PASSWORD_FILE':translate(kw['env']['VPN_CONTROL_SSH_PASSWORD_FILE'])}
                    code="import os,sys;from pathlib import Path;p=Path(os.environ['VPN_CONTROL_SSH_PASSWORD_FILE']).read_bytes();sys.stdout.buffer.write(p);sys.stderr.buffer.write(p);sys.exit(255)"
                else:code="import sys;sys.stderr.write('owned launch refusal\\n');sys.exit(255)"
                return real_popen([sys.executable,'-I','-B','-c',code],**kw)
            return real_popen([sys.executable,'-I','-B',str(executable),*argv[1:]],**kw)
        facade.Popen=popen
        def run(argv,**kw):
            self.assertEqual('ssh',argv[0]);self.assertIn('-G',argv)
            return subprocess.run([sys.executable,'-I','-B',str(executable),*argv[1:]],**kw)
        facade.run=run
        preparing=prepare_collision or prepare_launch
        remote_sys=types.SimpleNamespace(argv=['fixed',self.corr,'prepare' if preparing else 'status',config,'fixture',channel._source()],stdin=types.SimpleNamespace(buffer=io.BytesIO(b'{"passphrase":"inert fixture"}' if preparing else b'{}')))
        temporary=types.SimpleNamespace(TemporaryDirectory=lambda *args,**kw:
            tempfile.TemporaryDirectory(*args,**{**kw,'dir':translate(kw['dir'])}))
        original_import=builtins.__import__
        def importing(name,*args,**kw):
            if name=='os':return mapped
            if name=='subprocess':return facade
            if name=='sys':return remote_sys
            if name=='tempfile' and prepare_launch:return temporary
            return original_import(name,*args,**kw)
        # Exact updated original-intent DTO; all metadata facts come from the
        # genuine producer functions, with source SHA bound to current module.
        new_spec={'configFile':config,'controlPath':native_control,'remoteHostAlias':'fixture'}
        intent={'correlationId':self.corr,'gatewayBoot':channel.EXPECTED_BOOT,'gatewayUid':os.getuid(),
                'sourceSha256':channel._source(),'configPin':namespace['file_pin'](config,body=True),
                'effectiveRoute':namespace['effective_route'](new_spec)}
        (physical/'intent.json').write_text(json.dumps(intent));(physical/'intent.json').chmod(0o600)
        if prepare_launch:
            namespace['_test_socket'].close();(physical/'m').unlink();(physical/'intent.json').unlink();physical.rmdir()
            table.write_bytes(header)
        if foreign_member:(physical/'foreign').write_bytes(b'inert real foreign member')
        if absent:
            namespace['_test_socket'].close();(physical/'m').unlink();(physical/'intent.json').unlink();physical.rmdir();table.write_bytes(header)
        if kernel_timestamp_drift:
            original_read=mapped.read
            def read(fd,limit):
                body=original_read(fd,limit)
                if os.fstat(fd).st_ino==table.stat().st_ino:
                    info=table.stat();os.utime(table,ns=(info.st_atime_ns,info.st_mtime_ns+1000000))
                return body
            mapped.read=read
        if publication_drift:
            original_fsync=os.fsync;changed=[False]
            def drift(fd):
                original_fsync(fd)
                if (physical/'ready.json').exists() and not changed[0]:
                    changed[0]=True;Path(config).write_text(Path(config).read_text()+'# publication drift\n')
            mapped.fsync=drift
        scope={'__builtins__':{**vars(builtins),'__import__':importing}}
        output=io.StringIO();code=None
        with contextlib.redirect_stdout(output):
            try:exec(compile(channel._REMOTE,'actual-complete-channel-programme','exec'),scope)
            except SystemExit as ended:code=ended.code
        value=json.loads(output.getvalue())
        if foreign_member:
            self.assertEqual('unknown',value['state']);self.assertEqual(3,code)
        elif prepare_collision:
            self.assertEqual('unknown',value['state']);self.assertEqual('prepare_stage',value.get('failurePhase'));self.assertEqual(3,code)
        elif prepare_launch:
            self.assertEqual('unknown',value['state']);self.assertEqual('launch',value.get('failurePhase'));self.assertEqual(3,code)
            self.assertEqual(255,value['launchCapture']['returnCode'])
            self.assertTrue(value['launchCapture']['complete'])
            self.assertEqual({'stdout':True,'stderr':True},value['launchCapture']['eof'])
        elif publication_drift:
            self.assertEqual('unknown',value['state']);self.assertEqual(3,code);self.assertTrue((physical/'ready.json').exists())
        elif absent:
            self.assertEqual('ended',value['state']);self.assertEqual(0,code);self.assertIsNone(value['prior']);self.assertFalse(physical.exists())
        else:
            self.assertEqual('ready',value['state'],value);self.assertIsNone(code)
            self.assertTrue((physical/'ready.json').is_file())
        return value

    def test_master_dto_uses_real_private_unix_socket_metadata(self):
        parent=self.root/'socket-fixture';parent.mkdir(mode=0o700);path=parent/'m'
        sock=socket.socket(socket.AF_UNIX);self.addCleanup(sock.close);sock.bind(str(path));path.chmod(0o600)
        info=path.lstat();directory=parent.lstat()
        gen=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
        value={'actor':{'pid':os.getpid(),'startTicks':1,'uid':os.getuid()},'socket':gen(info),
               'directory':[directory.st_dev,directory.st_ino,directory.st_mode,directory.st_uid,directory.st_gid],
               'listenerInode':'1','gatewayBoot':channel.EXPECTED_BOOT}
        self.assertTrue(channel._master_shape(value))
        for key,bad in (('pid',True),('startTicks',0),('uid',True)):
            altered={**value,'actor':{**value['actor'],key:bad}};self.assertFalse(channel._master_shape(altered))

    FD_ENUMERATION_CAUSAL=[]

    def fd_enumeration_before(self):
        path=Path(__file__).parent/'fixtures/master_fd_enumeration/ssh_fresh_nested_channel.py.before.source'
        raw=path.read_bytes()
        provenance=json.loads((path.parent/'provenance.json').read_bytes())
        self.assertEqual(provenance['beforeSha256'],hashlib.sha256(raw).hexdigest())
        module=types.ModuleType('agent_tools._master_fd_enumeration_before')
        module.__file__=str(path);module.__package__='agent_tools'
        exec(compile(raw,str(path),'exec'),module.__dict__)
        return module

    def fd_enumeration_fixture(self,provider,name):
        physical=self.root/name;physical.mkdir(mode=0o700)
        with mock.patch.object(self,'root',physical),mock.patch.dict(globals(),{'channel':provider}):
            return self.remote_snapshot_fixture()

    def fd_disappearance_after_listing(self,namespace,leaf,after=None):
        # Real owned TempFS symlink removal, after the original listdir has
        # returned its names. Linux /proc facts are the existing explicit seam.
        facade=namespace['os'];listed=facade.listdir;links=facade.readlink;observed=[]
        fdroot=Path(namespace['stage']).parent/'proc'/str(os.getpid())/'fd'
        if leaf!='3':(fdroot/leaf).symlink_to('pipe:[998877]')
        target='/proc/%d/fd'%os.getpid()
        def listing(path,*args,**kwargs):
            names=listed(path,*args,**kwargs)
            if path==target:
                names=sorted(names,key=int)  # Declared deterministic proc-entry order.
                self.assertIn(leaf,names);self.assertIn('3',names)
                (fdroot/leaf).unlink()
                if after is not None:after()
            return names
        def reading(path,*args,**kwargs):
            try:
                value=links(path,*args,**kwargs);observed.append((path,value));return value
            except FileNotFoundError:
                observed.append((path,'FileNotFoundError'));raise
        facade.listdir=listing;facade.readlink=reading
        return observed

    def test_actual_unrelated_master_fd_disappearance_before_red_current_ready(self):
        for provider,fixed in [(self.fd_enumeration_before(),False),(channel,True)]:
            with self.subTest(fixed=fixed):
                namespace,table,header,row=self.fd_enumeration_fixture(provider,'fixed' if fixed else 'before')
                observed=self.fd_disappearance_after_listing(namespace,'99')
                def ready_oracle():
                    value=namespace['snapshot']()
                    self.assertEqual(row.split()[6].decode(),value['listenerInode'])
                    self.assertEqual(os.getpid(),value['actor']['pid'])
                    return value
                if fixed:value=ready_oracle();failure=None
                else:
                    with self.assertRaisesRegex(ValueError,'^fd_changed$') as caught:ready_oracle()
                    value=None;failure={'exceptionClass':type(caught.exception).__name__,'reason':str(caught.exception)}
                self.assertEqual(1,sum(path.endswith('/99')and result=='FileNotFoundError' for path,result in observed))
                self.assertTrue(any(path.endswith('/3')and result=='socket:['+row.split()[6].decode()+']' for path,result in observed))
                self.FD_ENUMERATION_CAUSAL.append({'fixed':fixed,'sourceSha256':hashlib.sha256(Path(provider.__file__).read_bytes()).hexdigest(),
                    'expectedPositiveListener':row.split()[6].decode(),'failure':failure,'snapshot':value,
                    'readlinks':observed,'listedUnrelatedFdRemovedExactlyOnce':True})

    def test_actual_missing_control_listener_fd_still_refuses(self):
        namespace,table,header,row=self.fd_enumeration_fixture(channel,'missing-listener')
        observed=self.fd_disappearance_after_listing(namespace,'3')
        with self.assertRaisesRegex(ValueError,'^listener_owner$'):namespace['snapshot']()
        self.assertEqual([('/proc/%d/fd/3'%os.getpid(),'FileNotFoundError')],observed)

    def test_actual_changed_actor_birth_or_lost_stat_still_refuses_after_fd_skip(self):
        for lost in [False,True]:
            with self.subTest(lostStat=lost):
                namespace,table,header,row=self.fd_enumeration_fixture(channel,'lost-stat' if lost else 'changed-birth')
                actor=Path(namespace['stage']).parent/'proc'/str(os.getpid())/'stat'
                def changed():
                    if lost:actor.unlink()
                    else:
                        raw=actor.read_bytes();end=raw.rindex(b')')+2;tail=raw[end:].split();tail[19]=b'2'
                        actor.write_bytes(raw[:end]+b' '.join(tail))
                observed=self.fd_disappearance_after_listing(namespace,'99',changed)
                if lost:
                    with self.assertRaises(FileNotFoundError):namespace['snapshot']()
                else:
                    with self.assertRaisesRegex(ValueError,'^closing$'):namespace['snapshot']()
                self.assertTrue(any(path.endswith('/99')and value=='FileNotFoundError' for path,value in observed))

    def test_actual_unreadable_master_fd_error_is_not_suppressed(self):
        namespace,table,header,row=self.fd_enumeration_fixture(channel,'unreadable-fd')
        facade=namespace['os'];reading=facade.readlink
        fdroot=Path(namespace['stage']).parent/'proc'/str(os.getpid())/'fd';(fdroot/'99').symlink_to('pipe:[998877]')
        target='/proc/%d/fd/99'%os.getpid();failure=PermissionError(13,'explicit proc-fact permission refusal',target)
        def unreadable(path,*args,**kwargs):
            if path==target:raise failure
            return reading(path,*args,**kwargs)
        facade.readlink=unreadable
        with self.assertRaises(PermissionError) as caught:namespace['snapshot']()
        self.assertIs(failure,caught.exception)


@unittest.skipUnless(os.name=='posix' and hasattr(os,'O_NOFOLLOW'),'POSIX bounded pin')
class ProcUnixPinTests(unittest.TestCase):
    def emitted(self,facade):
        tree=ast.parse(channel._REMOTE)
        functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ('gen','pin')]
        scope={'os':facade,'time':__import__('time')};exec(compile(ast.Module(body=functions,type_ignores=[]),'actual-emitted-pin','exec'),scope)
        return scope['pin']
    def trial(self,path,arm,change='timestamps'):
        # Explicit proc-path mapping seam; every FD/read/stat/mutation is real
        # on a private TempFS file. No claim this is native procfs acceptance.
        with tempfile.TemporaryDirectory() as tmp:
            leaf=Path(tmp)/'unix';leaf.write_bytes(b'bounded actual kernel table fixture\n')
            initial=leaf.stat();calls=[];facade=types.SimpleNamespace(**{n:getattr(os,n) for n in dir(os)})
            def drift():
                if change=='timestamps':os.utime(leaf,ns=(initial.st_atime_ns,initial.st_mtime_ns+1000000))
                elif change=='mode':leaf.chmod(0o640)
                elif change=='size':leaf.write_bytes(b'changed size')
                elif change=='inode':leaf.rename(leaf.with_suffix('.old'));leaf.write_bytes(b'bounded actual kernel table fixture\n')
            count=[0]
            def lstat(p):
                calls.append('lstat');count[0]+=1
                if arm=='name' and count[0]==2:drift()
                return os.lstat(leaf)
            def read(fd,n):
                calls.append('read');value=os.read(fd,n)
                if value and arm=='descriptor':drift()
                return value
            def fstat(fd):calls.append('fstat');return os.fstat(fd)
            facade.lstat=lstat;facade.open=lambda p,flags:os.open(leaf,flags)
            facade.read=read;facade.fstat=fstat
            body,generation=self.emitted(facade)(path)
            self.assertEqual(b'bounded actual kernel table fixture\n',body)
            self.assertEqual(9,len(generation));self.assertEqual(['lstat','read']+(['read'] if path=='/proc/net/unix' else [])+['fstat','lstat'],calls)
    def test_exact_proc_unix_timestamp_drift_descriptor_and_name(self):
        for arm in ('descriptor','name'):
            with self.subTest(arm=arm):self.trial('/proc/net/unix',arm)
    def test_regular_files_keep_timestamp_refusal(self):
        for path in ('/tmp/ready.json','/tmp/intent.json','/proc/1/stat','/proc/net/unix.other'):
            for arm in ('descriptor','name'):
                with self.subTest(path=path,arm=arm),self.assertRaisesRegex(ValueError,'changed'):self.trial(path,arm)
    def test_proc_unix_invariant_drift_refuses(self):
        for change in ('mode','size','inode'):
            for arm in ('descriptor','name'):
                # Replacing a path leaves the held original inode unchanged;
                # the exact named closing comparison still refuses it.
                with self.subTest(change=change,arm=arm),self.assertRaisesRegex(ValueError,'changed'):self.trial('/proc/net/unix',arm,change)

    def test_proc_unix_all_seven_invariant_fields_remain_strict(self):
        # UID/GID/device substitutions are explicit returned-stat fact seams;
        # the underlying open/read/descriptor and inode are real TempFS.
        for attribute in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size'):
            for arm in ('descriptor','name'):
                with self.subTest(attribute=attribute,arm=arm),tempfile.TemporaryDirectory() as tmp:
                    leaf=Path(tmp)/'unix';leaf.write_bytes(b'bounded fixture')
                    facade=types.SimpleNamespace(**{n:getattr(os,n) for n in dir(os)})
                    attributes=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
                    def alter(info):
                        value={name:getattr(info,name) for name in attributes};value[attribute]+=1
                        return types.SimpleNamespace(**value)
                    count=[0]
                    def lstat(path):
                        count[0]+=1;info=os.lstat(leaf)
                        return alter(info) if arm=='name' and count[0]==2 else info
                    facade.lstat=lstat;facade.open=lambda path,flags:os.open(leaf,flags)
                    facade.fstat=lambda fd:alter(os.fstat(fd)) if arm=='descriptor' else os.fstat(fd)
                    with self.assertRaisesRegex(ValueError,'changed'):self.emitted(facade)('/proc/net/unix')

    def test_actual_route_parent_sibling_churn_old_red_new_structural_green(self):
        # Execute unchanged emitted file_pin/parent_guard against real TempFS.
        # A sibling outside the owned fixture changes external size/times.
        names=('generation','directory_generation','parent_guard','file_pin')
        nodes=[n for n in ast.parse(channel._REMOTE).body if isinstance(n,ast.FunctionDef) and n.name in names]
        before_path=Path(__file__).parent/'fixtures/nested_directory_membership/original-ee4-remote.before.source'
        before_raw=before_path.read_bytes()
        self.assertEqual('6a67cbde6e7c34ce4745801fa58e666557225cc1f6dca803d2a1528d1f047139',hashlib.sha256(before_raw).hexdigest())
        before_nodes=[n for n in ast.parse(before_raw).body if isinstance(n,ast.FunctionDef) and n.name in names]
        with tempfile.TemporaryDirectory(prefix='vcf-',dir=Path('/tmp').resolve()) as tmp:
            host=Path(tmp).resolve();owned=host/'owned';owned.mkdir(mode=0o700);leaf=owned/'config';leaf.write_bytes(b'inert config');leaf.chmod(0o600)
            sibling=host/'sibling0';sibling.write_bytes(b'unrelated host fixture')
            baseline=host.stat();index=[0]
            def scope(stabilize=False,mode_drift=False,original=False):
                facade=types.SimpleNamespace(**{n:getattr(os,n) for n in dir(os)})
                def fact(info):
                    if not stabilize or (info.st_dev,info.st_ino)!=(baseline.st_dev,baseline.st_ino):return info
                    values={name:getattr(info,name) for name in dir(info) if name.startswith('st_')}
                    values.update(st_size=baseline.st_size,st_mtime_ns=baseline.st_mtime_ns,st_ctime_ns=baseline.st_ctime_ns)
                    return types.SimpleNamespace(**values)
                facade.stat=lambda *a,**kw:fact(os.stat(*a,**kw));facade.fstat=lambda fd:fact(os.fstat(fd))
                changed=[False]
                def read(fd,n):
                    raw=os.read(fd,n)
                    if raw and not changed[0]:
                        changed[0]=True;previous=host/('sibling'+str(index[0]));index[0]+=1;previous.rename(host/('sibling'+str(index[0])))
                        if mode_drift:host.chmod(0o750)
                    return raw
                facade.read=read
                ns={'os':facade,'Path':Path,'stat':stat,'hashlib':hashlib,'re':__import__('re')}
                exec(compile(ast.Module(body=before_nodes if original else nodes,type_ignores=[]),'unchanged-emitted-route-pin-causal-control','exec'),ns)
                return ns
            with self.assertRaisesRegex(ValueError,'route_parent_changed'):scope(original=True)['file_pin'](str(leaf),body=True)
            # Only the declared external timestamp/size fixture seam differs;
            # leaf body and actual FD hash still execute and remain identical.
            value=scope()['file_pin'](str(leaf),body=True)
            self.assertEqual(hashlib.sha256(b'inert config').hexdigest(),value['sha256'])
            with self.assertRaisesRegex(ValueError,'route_parent_changed'):scope(mode_drift=True)['file_pin'](str(leaf),body=True)

if __name__=='__main__':unittest.main()
