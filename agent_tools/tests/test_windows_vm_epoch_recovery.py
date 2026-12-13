"""Ended host fixture recovery uses a distinct proof and reuses disk-only VM topology."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from agent_tools import windows_vm_epoch_recovery as recovery
from agent_tools.tests.test_readiness_windows_lifecycle import binding, sample

OP = 'b45a58bf-9e00-495d-b4bc-e22c62908fff'
NEW_BOOT = 'e12bef93-47b2-4c8d-9a54-96cdc3788b2b'


@unittest.skipUnless(os.name=='posix','POSIX owned fixture source and process custody')
class EndedHostRecoveryTests(unittest.TestCase):
    def records(self, folder):
        spec = binding()['spec']
        uid = os.getuid()
        root = Path(folder) / 'vm'
        root.mkdir(mode=0o700)
        tpm = root / 'tpm'
        tpm.mkdir(mode=0o700)
        spec['root'] = str(root)

        def leaf(location):
            location.write_bytes(b'owned inert test bytes')
            location.chmod(0o600)
            return pin(location)
        def pin(location):
            info = location.lstat()
            return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

        mutable = {name: leaf(root / name) for name in ('disk.qcow2', 'uefi-vars.fd')}
        argv = ['/usr/bin/swtpm', 'socket', '--tpm2', '--tpmstate', 'dir=' + str(tpm),
                '--ctrl', 'type=unixio,path=' + str(root / 'swtpm.sock')]
        actor = {**sample(binding())['tpm'], 'argv': argv,
                 'commandSha256': hashlib.sha256(b'\0'.join(word.encode() for word in argv)+b'\0').hexdigest()}
        original = {'spec': spec, 'uid': uid, 'provider': 'raw-qemu-windows',
                    'ownedRunningBeforeEndedEpoch': True, 'intentionalStop': False,
                    'hostBootId': binding()['context']['hostBootId'], 'hostMachineSha256': 'a1' * 32,
                    'intentSha256': 'b2' * 32, 'rootIdentity': pin(root)[:5],
                    'mutable': {name: row[:5] for name, row in mutable.items()},
                    'backing': {'imageId': 'approved-original', 'manifestSha256': 'f3' * 32},
                    'tpmActor': actor}
        files = {'tpm2-00.permall': leaf(tpm / 'tpm2-00.permall')}
        current = {'state': 'ended-host-writer-census', 'readOnly': True, 'host': spec['host'],
                   'deploymentId': spec['deploymentId'], 'operationId': OP, 'uid': uid,
                   'virtualDiskSize': spec['diskGiB'] * 1024**3,
                   'hostMachineSha256': original['hostMachineSha256'], 'hostBootId': NEW_BOOT,
                   'originalHostBootId': original['hostBootId'], 'rootIdentity': original['rootIdentity'],
                   'originalIntentSha256': original['intentSha256'], 'mutable': mutable,
                   'originalTpmActorSha256': hashlib.sha256(recovery._pack(actor)).hexdigest(),
                   'completeWriterVisibility': True, 'completeEndpointVisibility': True,
                   'originalActorsAbsent': True, 'rootWriters': [], 'priorRecoveryUnresolved': False,
                   'intentionalStop': False, 'backing': original['backing'], 'backingVerified': True,
                   'tpm': {'identity': pin(tpm)[:5], 'files': files}, 'vncPort': spec['vncPort'],
                   'vncListenerAbsent': True, 'endpoints': dict.fromkeys(('swtpm.sock', 'qga.sock', 'qmp.sock')),
                   'executables': sample(binding())['executables'],
                   'firmwareCode': {'asset': spec['assets']['firmwareCode'],
                                    'generation': sample(binding())['firmware']['generation']}}
        return original, current

    def test_stock_before_refuses_ended_epoch_proof_and_fixed_uses_exact_owned_disk(self):
        fixture = Path(__file__).parent / 'fixtures/windows_ended_host_restart/lifecycle.before.source'
        raw = fixture.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '1bfcba28623cc710b12dc869f2b2fe364d608833b229c4dbda714ea801ceb694')
        old = types.ModuleType('agent_tools._ended_host_restart_before')
        old.__package__ = 'agent_tools'
        with patch.dict(sys.modules, {old.__name__: old}):
            exec(compile(raw, str(fixture), 'exec'), old.__dict__)
        bound = binding()
        prior = old.validate_lineage(bound, sample(bound))
        with tempfile.TemporaryDirectory() as directory:
            original, current = self.records(directory)
            with self.assertRaisesRegex(ValueError, 'windows_lifecycle_start_authority'):
                old._existing_start_program(bound, prior, current, OP, '0' * 64, None)
            plan = recovery.plan_ended_host_start(original, current, OP)
            self.assertEqual((original['hostBootId'], NEW_BOOT), (plan.old_boot, plan.current_boot))
            self.assertEqual(plan.machine, original['spec']['deploymentId'])
            qemu = plan.topology.qemu_argv
            self.assertEqual(plan.machine, qemu[qemu.index('-uuid') + 1])
            self.assertIn('file=' + original['spec']['root'] + '/disk.qcow2,if=none,id=system,format=qcow2', qemu)
            self.assertIn('order=c,menu=off', qemu)
            self.assertNotIn('seed.iso', '\n'.join(qemu))
            self.assertIn('dir=' + original['spec']['root'] + '/tpm', plan.topology.tpm_argv)

    def test_stock_capacity_limit_remains_unchanged_after_actual_warm_transfer(self):
        fixture = Path(__file__).parent / 'fixtures/windows_ended_host_restart/direct-capacity.closed.json'
        raw = fixture.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'd4f21fa50854e3ae47ef5f5336c343fc3124a63646fd2c174b2032cb56593783')
        evidence = json.loads(raw)
        self.assertEqual((evidence['cold']['exitCode'], evidence['warm']['exitCode']), (1, 0))
        self.assertTrue(evidence['warm']['hostReadyOnly'])
        self.assertNotEqual(evidence['cold']['operationId'], evidence['warm']['operationId'])
        self.assertGreater(evidence['relativeObservationMs']['coldLastSampleToLocalErrorCapture'], 60000)
        self.assertLess(evidence['relativeObservationMs']['warmLastSampleToLocalSuccessCapture'], 60000)
        spec = binding()['spec']
        memory = spec['memoryMiB'] * 1024**2
        headroom = spec['headroomMiB'] * 1024**2
        ticks = evidence['warm']['stockSamplesUnixMs']
        fresh = {'schemaVersion':1, 'deploymentId':OP, 'mode':'host-resources',
                 'state':'resources-observed', 'inventoryComplete':True,
                 'nativeActionAllowed':False, 'replayAllowed':False, 'hostBootId':NEW_BOOT}
        snapshot = {'hostBootId':NEW_BOOT, 'census':fresh, 'inventorySha256':'5'*64,
                    'resourceAliases':[spec['host']], 'pending':[], 'requestedMemoryBytes':memory,
                    'headroomBytes':headroom}
        measurement = {'physicalMemoryBytes':memory+headroom, 'runningConfiguredMemoryBytes':0,
                       'samples':[{'observedAtUnixMs':tick, 'psi':'normal',
                                   'availableMemoryBytes':memory+headroom,
                                   'vmstat':{'pswpout':0, 'oomKill':0}} for tick in ticks]}
        with patch('time.time_ns', return_value=(ticks[0]+60000)*1_000_000):
            self.assertIsNone(recovery.lifecycle._start_capacity(
                spec, {'hostBootId':NEW_BOOT}, snapshot, fresh, measurement, OP))
        with patch('time.time_ns', return_value=(ticks[0]+60001)*1_000_000):
            with self.assertRaisesRegex(ValueError, 'instance_lifecycle_capacity_unavailable'):
                recovery.lifecycle._start_capacity(spec, {'hostBootId':NEW_BOOT}, snapshot, fresh, measurement, OP)

    def test_cold_exec_consumes_freshness_before_bootstrap_warm_handoff_samples_after_it(self):
        from agent_tools import readiness_resources as resources
        from agent_tools import ssh_program_execution as owner
        fixture=Path(__file__).parent/'fixtures/windows_ended_host_restart/cold-carrier.before.source'
        raw=fixture.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         '99205393b35ddecffe0e71e68aee22c6816a7cd04b4a5285868e9754e3e32744')
        with tempfile.TemporaryDirectory() as location:
            root=Path(location).resolve()
            original,current=self.records(root)
            spec=recovery.FreshWindowsVmSpec.parse(original['spec'])
            plan=recovery.plan_ended_host_start(original,current,OP)
            expected={'uid':current['uid'],'home':str(root),'principal':'owned','currentBoot':NEW_BOOT}
            fixture_facts={'mutable':current['mutable'],'tpm':current['tpm'],'rootIdentity':current['rootIdentity'],
                           'intent':{'generation':current['mutable']['disk.qcow2'],
                                     'sha256':current['originalIntentSha256']},'endpoints':current['endpoints']}
            observed={'fixture':fixture_facts,'backing':{'directory':str(root),
                     'members':{'disk.qcow2':current['mutable']['disk.qcow2']}},
                     'hostMachineSha256':current['hostMachineSha256'],'homeIdentity':current['rootIdentity'],
                     'executables':current['executables'],'firmwareCode':current['firmwareCode']}
            memory=spec.memory_mib*1024**2
            headroom=spec.headroom_mib*1024**2
            phases=[]
            now=1796370116844
            snapshot=None

            def sample():
                phases.append('consume')
                samples=[{'observedAtUnixMs':value,'psi':'normal','availableMemoryBytes':memory+headroom,
                          'vmstat':{'pswpout':0,'oomKill':0}} for value in (now-100,now)]
                return {'hostBootId':NEW_BOOT,'inventorySha256':'7'*64,'resourceAliases':[spec.host],
                    'pending':[],'requestedMemoryBytes':memory,'headroomBytes':headroom,
                    'census':{'schemaVersion':1,'deploymentId':OP,'mode':'host-resources','state':'resources-observed',
                              'inventoryComplete':True,'vms':[],'nativeActionAllowed':False,'replayAllowed':False,
                              'hostBootId':NEW_BOOT,'samples':samples}}

            def bootstrap():
                nonlocal now
                phases.append('bootstrap')
                now+=17555

            def native_age_check(submitted):
                nonlocal now
                phases.append('native-guard')
                now+=49000
                measured={'physicalMemoryBytes':memory+headroom,'runningConfiguredMemoryBytes':0,
                          'samples':submitted['census']['samples']}
                recovery.lifecycle._start_capacity(spec.as_dict(),{'hostBootId':NEW_BOOT},submitted,
                                                   submitted['census'],measured,OP)

            def cold_exec(program,argv):
                self.assertEqual(program,str(root/'agent_tools/mcp_tool.sh'))
                self.assertEqual(argv[1:3],['ssh-workflow','program-start'])
                bootstrap()
                native_age_check(snapshot)

            def warm_admit(*args):
                bootstrap()
                return {'ok':True}

            def consume():
                nonlocal snapshot
                snapshot=sample()
                return True

            def warm_start(root_or_tmp,host,transfer,**options):
                self.assertIs(options['source_context'],context)
                self.assertTrue(options['wait_for_owner'])
                first=ast.parse(transfer['program']['source']).body[0]
                dispatched=ast.literal_eval(first.value)
                native_age_check(dispatched['capacity'])
                return {'state':'terminal'}

            with patch('time.time_ns', side_effect=lambda:now*1_000_000):
                snapshot=sample()
                with self.assertRaisesRegex(ValueError,'instance_lifecycle_capacity_unavailable'):
                    exec(compile(raw,str(fixture),'exec'),{'R':root,'x':{'transfer':{'path':'owned-transfer.json'}},
                                                         'os':types.SimpleNamespace(execv=cold_exec)})
                self.assertEqual(phases,['consume','bootstrap','native-guard'])

                phases.clear()
                now=1796370116844
                context=types.SimpleNamespace(guard=lambda:None)
                route=types.SimpleNamespace(revalidate=lambda:None)
                capacity=types.SimpleNamespace(mark_submitting=consume,submission_snapshot=lambda:snapshot)
                directory=root/'owned-fresh-op'
                with patch.object(recovery,'_observe_idle',return_value=(observed,plan,[],[])), \
                        patch.object(recovery,'_worker_body',return_value='pass\n'), \
                        patch.object(owner,'admit_start',side_effect=warm_admit), \
                        patch.object(resources,'prepare_start',return_value=capacity), \
                        patch.object(owner,'start',side_effect=warm_start):
                    result=recovery._start(root,spec,OP,expected,observed,'owned-locator',route,
                                           directory,time.monotonic()+10,context)
                self.assertEqual(result['state'],'terminal')
                self.assertEqual(phases,['bootstrap','consume','native-guard'])

    def test_public_requests_refuse_actor_source_and_fixture_overrides(self):
        inputs = {'deploymentId':binding()['spec']['deploymentId'],'operationId':OP,
                  'credentialFile':'/owned/context/credential.locator'}
        recovery.validate_request('start',inputs)
        for key,value in (('actor',{}), ('host','foreign'), ('hostBoot',NEW_BOOT),
                          ('fixtureRoot','/tmp/foreign'), ('program','print(1)')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                recovery.validate_request('start',{**inputs,key:value})
        with self.assertRaises(ValueError):
            recovery.validate_request('start',{**inputs,'operationId':inputs['deploymentId']})

    def test_recovered_actor_is_bound_through_stock_observe_login_and_frame(self):
        from agent_tools import readiness_windows_remote as packets
        item = binding()
        previously = item['context']['hostBootId']
        spec = item['spec']
        result = {'state':'vm-running-observed','deploymentId':spec['deploymentId'],'operationId':OP,
                  'previousHostBoot':previously,'currentHostBoot':NEW_BOOT,'guestReady':False,'replayAllowed':False,
                  'qemu':{'pid':20,'startTicks':31,'commandSha256':'6'*64},
                  'swtpm':{'pid':19,'startTicks':30,'commandSha256':'7'*64},
                  'stockStorageClaim':'windows-'+spec['deploymentId'],'stockStorageWriterPid':20}
        from agent_tools import readiness_windows_login as login
        from agent_tools import windows_vm_instance as instance
        current=recovery._current_binding(item,result)
        rendered=packets.program(current,'observe',OP)
        sign_in=login.program(current,'login-probe',OP,expected_sid='S-1-5-21-100-200-300-1004')
        frame=instance.inspection_program(spec,item['setup'],current['context'],OP,return_frame=True)
        for packet in (rendered,sign_in,frame):
            self.assertIn(b'instance_recovered_actor_result_changed',packet)
            self.assertIn(NEW_BOOT.encode(),packet)
            compile(packet,'<bounded recovered stock consumer>','exec')
        frame_scope=instance._inspection_epoch(current['context'],OP)
        with self.assertRaisesRegex(ValueError,'frame_original_epoch_unproved'):
            instance._inspection_epoch(current['context'],OP,original={'operationId':OP,'schemaVersion':1},collect=True)
        original={'operationId':OP,'epochCapture':frame_scope}
        self.assertEqual(instance._inspection_epoch(current['context'],OP,original=original,collect=True),frame_scope)
        with self.assertRaisesRegex(ValueError,'recovered_frame_read_only'):
            instance.inspection_program(spec,item['setup'],current['context'],OP,probe=True)
        changed=recovery._current_binding(item,{**result,'qemu':{**result['qemu'],'pid':True}})
        with self.assertRaisesRegex(ValueError,'running_actor_schema'):
            packets.program(changed,'observe',OP)

    def test_registry_context_reobserves_signed_out_without_reusing_prior_input(self):
        from agent_tools import readiness
        from agent_tools import readiness_fixture_registry as registry
        from agent_tools import readiness_windows as windows
        item = binding()
        old_boot = item['context']['hostBootId']
        spec = item['spec']
        sid = 'S-1-5-21-100-200-300-1004'
        guest_boot = '2025-01-02T03:04:05.0000000Z'
        actor = {'pid':20,'startTicks':31,'commandSha256':'6'*64}
        observation = '39f9c4ae-7c57-45db-920b-637c2a36ba32'
        session = dict.fromkeys(('Logon','Connect','Disconnect','LastInput','Current','InBytes','OutBytes',
                                 'InFrames','OutFrames','InCompressed','OutCompressed'), 0)
        session.update(SessionId=1,State=4,Flags=0,Station='Console',User='',Domain='')
        facts = {'machine':spec['deploymentId'],'boot':guest_boot,'console':1,'infoLevel':1,'session':session,
                 'tokenSid':None,'expectedSid':sid,'ordinary':True,
                 'sessions':[{'Id':1,'Name':'Console','State':4}],'explorers':[]}
        probe = {'state':'observed','machine':spec['deploymentId'],'provider':'raw-qemu-windows',
                 'guest':'running','guestAgent':True,'hostBoot':NEW_BOOT,'actor':actor,'sessionFacts':facts,
                 'controlConnection':'qmp:72','displayFacts':{'schemaVersion':1,'machine':spec['deploymentId'],
                                                             'boot':guest_boot,'displayState':1}}
        result = {'state':'vm-running-observed','deploymentId':spec['deploymentId'],'operationId':OP,
                  'previousHostBoot':old_boot,'currentHostBoot':NEW_BOOT,'guestReady':False,'replayAllowed':False,
                  'qemu':actor,'swtpm':{'pid':19,'startTicks':30,'commandSha256':'7'*64},
                  'stockStorageClaim':'windows-'+spec['deploymentId'],'stockStorageWriterPid':20}
        events = []
        with tempfile.TemporaryDirectory() as location:
            root = Path(location).resolve()
            intents = windows._directory(root/'.rag_index/windows-vm-deploy-intents')
            aliases = windows._directory(root/'.rag_index/readiness-fixtures')
            windows._save(intents/(spec['deploymentId']+'.intent.json'),
                          {'spec':spec,'setup':item['setup'],'context':item['context'],
                           'mode':'start','correlationId':OP,'callerSha256':'8'*64})
            receipt_pin = {'sha256':'9'*64}
            windows._save(aliases/'current-test.json',{'schemaVersion':3,'provider':'raw-qemu-windows',
                'fixtureId':'current-test','deploymentId':spec['deploymentId'],'operationId':OP,
                'observationId':observation,'observationPin':receipt_pin,'qualifications':[]})
            record = {'binding':recovery._current_binding(item,result),'expectedSid':sid,'hostNativeResult':result}
            def read_only(backend, mode, operation, deadline, **options):
                events.append((mode,options['interactive'],tuple(backend.capabilities)))
                self.assertEqual(backend.binding['context']['hostBootId'],NEW_BOOT)
                return copy.deepcopy(probe),types.SimpleNamespace(connection='ssh-current')
            with patch.object(recovery,'_guest_record',return_value=(record,receipt_pin)), \
                    patch.object(windows.WindowsBackend,'_run',autospec=True,side_effect=read_only):
                fixture = registry.registered_fixture(root,'current-test')
                requirements = readiness.Requirements(fixture.required_readiness)
                self.assertEqual(fixture.required_readiness,{'interactive_desktop'})
                context = fixture.context(deadline=time.monotonic()+10)
                with self.assertRaisesRegex(readiness.ReadinessBlocked,'credential_unavailable'):
                    readiness.ensure_ready(context,requirements,observation)
                self.assertEqual(events,[('observe',True,())])
                probe['actor'] = dict(actor,pid=99)
                with self.assertRaises(readiness.AdapterBlocked):
                    fixture.adapter.observe(requirements,time.monotonic()+10)
                probe['actor'] = actor
                probe['hostBoot'] = old_boot
                with self.assertRaises(readiness.AdapterBlocked):
                    fixture.adapter.observe(requirements,time.monotonic()+10)

    def test_direct_reviewed_mcp_leaf_uses_only_its_audited_bound(self):
        fixture=Path(__file__).parent/'fixtures/windows_ended_host_restart'
        proof=json.loads((fixture/'direct-leaf-bound.closed.json').read_bytes())
        with tempfile.TemporaryDirectory() as location:
            root=Path(location)
            tools=root/'focused-direct-v6/agent_tools'
            tools.mkdir(parents=True)
            leaf=tools/'mcp_server.py'
            raw=b'x'*proof['actualFileBytes']
            leaf.write_bytes(raw)
            leaf.chmod(0o600)
            local=dict(HERE=root,Path=Path,os=os,stat=stat,
                       required=lambda ok,reason: self._need_fixture(ok,reason),
                       sha=lambda content:hashlib.sha256(content).hexdigest(),
                       scope={'patchLeaves':{'agent_tools/mcp_server.py':hashlib.sha256(raw).hexdigest()}})
            for source,passes in (('direct-leaf.before.source',False),('direct-leaf.fixed.source',True)):
                with self.subTest(source=source):
                    data=(fixture/source).read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(),proof['fixtureHashes'][source])
                    code=compile(data,str(fixture/source),'exec')
                    if passes:
                        exec(code,local)
                        local['scope']['patchLeaves']['agent_tools/unrelated.py']=hashlib.sha256(raw).hexdigest()
                        other=tools/'unrelated.py'
                        other.write_bytes(raw)
                        other.chmod(0o600)
                        with self.assertRaisesRegex(ValueError,'owned_root_review_file'):
                            exec(code,local)
                    else:
                        with self.assertRaisesRegex(ValueError,'owned_root_review_file'):
                            exec(code,local)

    @staticmethod
    def _need_fixture(ok,reason):
        if not ok:raise ValueError(reason)

    def test_qualification_alias_fields_are_closed_and_bound_to_original_ids(self):
        item=binding()
        inputs={'deploymentId':item['spec']['deploymentId'],'operationId':OP,
                'observationId':'76c85489-5cf3-4cf2-8aa8-b6e6ee59a555',
                'qualificationId':'7d78b7b4-bb38-48e0-8255-56c7770d86b0'}
        recovery.validate_request('capture-login',inputs)
        recovery.validate_request('status',inputs)
        observation={key:value for key,value in inputs.items() if key!='qualificationId'}
        proof={'secureCorrelationId':'a'*32,'qualificationCorrelationId':'b'*32}
        recovery.validate_request('observe',{**observation,'previousSecuredSetup':proof})
        with self.assertRaises(ValueError):
            recovery.validate_request('observe',{**observation,'previousSecuredSetup':proof,'previousFixtureId':'older'})
        with self.assertRaises(ValueError):
            recovery.validate_request('observe',{**observation,'previousSecuredSetup':{
                **proof,'qualificationCorrelationId':proof['secureCorrelationId']}})
        with self.assertRaises(ValueError):
            recovery.validate_request('status',{key:value for key,value in inputs.items() if key!='observationId'})
        recovery.validate_request('review-login',{**inputs,'lockscreenFrame':0,'passwordFrame':2})
        for replacement in ({'lockscreenFrame':2,'passwordFrame':2},{'lockscreenFrame':False,'passwordFrame':2},
                            {'lockscreenFrame':0,'passwordFrame':32}):
            with self.assertRaises(ValueError):
                recovery.validate_request('review-login',{**inputs,**replacement})
        with self.assertRaises(ValueError):
            recovery.validate_request('capture-login',{**inputs,'command':'arbitrary'})
        with self.assertRaises(ValueError):
            recovery.validate_request('capture-login',{**inputs,'qualificationId':OP})

    def test_incomplete_census_intent_alias_and_active_writer_remain_held(self):
        with tempfile.TemporaryDirectory() as directory:
            original, current = self.records(directory)
            mutations = (
                ({'hostBootId': original['hostBootId']}, 'epoch_recovery_host_not_ended'),
                ({'hostMachineSha256': '0' * 64}, 'epoch_recovery_identity_changed'),
                ({'completeWriterVisibility': False}, 'epoch_recovery_writer_or_intent_unresolved'),
                ({'rootWriters': [{'pid': 12}]}, 'epoch_recovery_writer_or_intent_unresolved'),
                ({'intentionalStop': True}, 'epoch_recovery_writer_or_intent_unresolved'),
                ({'priorRecoveryUnresolved': True}, 'epoch_recovery_writer_or_intent_unresolved'),
                ({'backingVerified': False}, 'epoch_recovery_backing_unqualified'),
                ({'originalTpmActorSha256': '0' * 64}, 'epoch_recovery_tpm_lineage_changed'),
                ({'vncListenerAbsent': False}, 'epoch_recovery_endpoint_shape'),
            )
            for mutation, expected in mutations:
                with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, expected):
                    recovery.plan_ended_host_start(original, {**current, **mutation}, OP)
            changed = copy.deepcopy(current)
            changed['tpm']['files']['tpm2-00.permall'][2] = stat.S_IFLNK | 0o777
            with self.assertRaisesRegex(ValueError, 'epoch_recovery_tpm_changed'):
                recovery.plan_ended_host_start(original, changed, OP)


if __name__ == '__main__':
    unittest.main()
