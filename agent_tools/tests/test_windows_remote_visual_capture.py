"""Physical local journal/PNG collection; no Windows/native acceptance claim."""
import base64,contextlib,copy,hashlib,io,json,os,shlex,shutil,subprocess,sys,tempfile,types,unittest,uuid
from pathlib import Path
from unittest import mock
from PIL import Image
from agent_tools.tests.test_windows_uac_visual_bounds import model_pair,BINDING
from scripts import capture_visual_windows_remote as subject
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'scripts'))
from scripts import visual_platform,visual_target

BEFORE=Path(__file__).parent/'fixtures/windows_remote_visual_capture'
DRIVER_BEFORE=BEFORE/'capture_visual_windows_remote.before.source'
TARGET_BEFORE=BEFORE/'visual_target.before.source'
LOCAL={'kind':'native-or-client-vm','libvirt_name':'vpn-control-win11','qemu_disk':'.runtime/visual-vms/windows/vpn-control-win11.qcow2','qemu_ready_marker':'.runtime/visual-vms/windows/READY'}


def authentic(path):
    """Unfixed source bytes, verified against their recorded provenance."""
    raw=path.read_bytes();row=next(r for r in json.loads((BEFORE/'provenance.json').read_bytes())['sources']if r['fixture']==path.name)
    if len(raw)!=row['bytes'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:raise AssertionError('authentic beforeimage changed')
    return raw


def before_selector():
    """Unfixed selector with its canonical __file__, so its ROOT is the checkout."""
    module=types.ModuleType('visual_target_before');module.__file__=visual_target.__file__
    exec(compile(authentic(TARGET_BEFORE),str(TARGET_BEFORE),'exec'),module.__dict__);return module


class Fixture:
    def __init__(self,root,*,alternate=False):
        self.root=root;self.deployment=str(uuid.uuid4());self.operation=str(uuid.uuid4())
        self.start=uuid.uuid4().hex if alternate else 'a'*32
        self.journal=uuid.uuid4().hex if alternate else 'b'*32
        self.folder=root/'.runtime/windows-vm-deploy'/self.journal
        self.output=root/('alternate-output' if alternate else 'output');self.output.mkdir()
        self.manifest=root/'visual-tests/scenes.json';self.scenes=self.output/'requested-scenes.json'
        self.put(self.manifest,{'schema_version':1,'capture_contract':{'secure_scene_ids':['windows-uac']},'scenes':[{'id':'windows-uac','platforms':['windows'],'geometry_required':False}]},private=False)
        self.put(self.scenes,['windows-uac'],private=False)
        self.spec={'deploymentId':self.deployment,'host':'fixture-host','root':'/home/fixture/new-visual-vm','vncPort':5955}
        self.setup={'imageName':'Windows 11 Enterprise Evaluation','locale':'en-US','user':'visualUser','administrator':'visualAdmin','purpose':'windowsUacVisual'}
        self.context={'hostBootId':str(uuid.uuid4()),'pending':[]}
        self.start_source=self.source({'SPEC':self.spec,'SETUP':self.setup,'CONTEXT':self.context,'MODE':'start'})
        self.put(root/'.runtime/windows-vm-deploy'/self.start/'caller.py',self.start_source)
        self.intent={'spec':self.spec,'setup':self.setup,'context':self.context,'mode':'start','correlationId':self.start,'callerSha256':self.sha(self.start_source)}
        self.intent_path=root/'.rag_index/windows-vm-deploy-intents'/(self.deployment+'.intent.json');self.put(self.intent_path,self.intent)
        self.frame_source=self.source({'SPEC':self.spec,'SETUP':self.setup,'CONTEXT':self.context,'OPERATION_ID':self.operation,
            'LEAF':'setup-frame-'+uuid.UUID(self.operation).hex+'.png','PROBE':False,'RETURN_FRAME':True,'READ_EXISTING':False,'FRAME_INPUT':None})
        self.put(self.folder/'caller.py',self.frame_source)
        self.request={'spec':self.spec,'mode':'frame','correlationId':self.journal,'callerSha256':self.sha(self.frame_source)};self.put(self.folder/'request.json',self.request)
        self.put(self.folder/'closing.json',{'sourceClosing':True,'correlationId':self.journal})
        self.terminal={'complete':True,'counts':{'stdout':1000,'stderr':0},'eof':{'stdout':True,'stderr':True},'overflow':False,'pid':1234,'returnCode':0,'sendError':None,'timeout':False}
        self.put(self.folder/'native-terminal.json',self.terminal)
        rows=[]
        for name in (*subject.FRAME_OWNERS,'caller.py'):
            origin=self.folder/'caller.py'if name=='caller.py'else root/'agent_tools'/name
            raw=self.frame_source if name=='caller.py'else ('# public source fixture '+name+'\n').encode()
            if name!='caller.py':self.put(origin,raw,private=False)
            self.put(self.folder/'sources'/name,raw);rows.append({'name':name,'sourcePath':str(origin),'bytes':len(raw),'sha256':self.sha(raw),'generation':[1]*9})
        self.put(self.folder/'sources/manifest.json',{'schemaVersion':1,'sourceClosingBeforeTransfer':True,'sources':rows})
        self.image=self.png();self.put(self.folder/'frame.png',self.image)
        self.native={'state':'observed','correlationId':'c'*32,'capture':{'complete':True,'counts':{'stdout':1000,'tty':0},'eof':{'stdout':True,'tty':True},'pid':1235,'refusal':None,'returnCode':0,'timeout':False,'credentialSent':True},
            'result':{'engineeringOnly':True,'state':'frame-read-observed','deploymentId':self.deployment,'operationId':self.operation,
                'frame':'setup-frame-'+uuid.UUID(self.operation).hex+'.png','bytes':len(self.image),'sha256':self.sha(self.image),'base64':base64.b64encode(self.image).decode(),'nativeActionAllowed':False,'replayAllowed':False}}
        self.put(self.folder/'native-result.json',self.native)

    @staticmethod
    def sha(raw):return hashlib.sha256(raw).hexdigest()
    @staticmethod
    def source(values):return ''.join(name+'='+repr(value)+'\n'for name,value in values.items()).encode()
    @staticmethod
    def png(size=(1280,800)):
        stream=io.BytesIO();Image.new('RGB',size,(18,37,63)).save(stream,format='PNG');return stream.getvalue()
    @staticmethod
    def put(path,value,private=True):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(value if type(value)is bytes else json.dumps(value).encode());path.chmod(0o600 if private else 0o644)
    def collect(self,**changes):
        kwargs={'deployment_id':self.deployment,'operation_id':self.operation,'journal_id':self.journal,'manifest':self.manifest,'scenes':self.scenes,'output':self.output,**changes}
        return subject.collect(self.root,**kwargs)


class VisualPairFixture(Fixture):
    def __init__(self,root,*,alternate=False):
        super().__init__(root,alternate=alternate)
        from agent_tools import windows_uac_visual as visual
        from agent_tools.tests.test_native_vm_spec import request
        self.visual=visual;self.visual_operation=str(uuid.uuid4());self.source_commit='a'*40
        self.spec={**request(),'deploymentId':self.deployment,'host':'fixture',
                   'root':'/owned/alternate' if alternate else '/owned/vm'}
        if alternate:self.spec['vncPort']=5960
        self.setup={'imageName':'Windows 11 Pro','locale':'en-US','user':'recovery','administrator':'fixtureadmin','purpose':'windowsUacVisual'}
        self.binding={'provider':'raw-qemu-windows','spec':self.spec,'setup':self.setup,'context':self.context,'uri':None,'domain':None,'xmlSha256':None}
        source=self.source({'SPEC':self.spec,'SETUP':self.setup,'CONTEXT':self.context,'MODE':'start'})
        self.put(root/'.runtime/windows-vm-deploy'/self.start/'caller.py',source)
        self.intent.update(spec=self.spec,setup=self.setup,callerSha256=self.sha(source));self.put(self.intent_path,self.intent)
        self.directory=root/'.runtime/windows-uac-visual'/self.visual_operation
        self.put(self.directory/'intent.json',{'operationId':self.visual_operation,'deploymentId':self.deployment,'host':'fixture','replayAllowed':False})
        for module in (visual,visual.uac,visual.bounds):self.put(root/'agent_tools'/Path(module.__file__).name,Path(module.__file__).read_bytes(),private=False)
        self.put(root/'agent_tools/windows_uac_visual_bounds.cs',visual.bounds.LAUNCHER.encode('ascii'),private=False)
        self.put(root/'agent_tools/windows_uac_visual_bounds_bootstrap.ps1',visual.bounds.BOOTSTRAP.encode('ascii'),private=False)
        for step in ('raise','cancel'):
            source=visual.program(self.binding,'uac-visual-'+step,self.visual_operation)
            self.put(self.directory/(step+'.py'),source)
            self.put(self.directory/(step+'.intent.json'),{'operationId':self.visual_operation,'step':step,'sourceSha256':self.sha(source),
                                                        'sourceCommit':self.source_commit,'replayAllowed':False})
        self.consent={'pid':4242,'birth':'134368653100000000','sessionId':1,'ageSeconds':3,
            'windows':[{'hwnd':'123456','pid':4242,'desktop':r'WinSta0\Winlogon','windowClass':'#32770',
                        'rect':[206,106,434,294],'bounds':'dwm-extended-frame','dpi':'per-monitor-v2','collectorSessionId':1,'occluded':False}]}
        image=Image.new('RGB',(1280,800),(18,37,63));image.paste((220,220,220),(206,106,434,294));image.paste((20,20,20),(220,120,400,138))
        self.raw=b'P6\n1280 800\n255\n'+image.tobytes()
        self.region=visual._uac_visual_region(self.consent,1280,800)
        self.capture={'region':self.region,'consent':{key:self.consent[key]for key in ('pid','birth','sessionId')},'attempts':2,'framesSha256':[self.sha(self.raw)]*2,'collectorReceipts':model_pair(self.deployment,{**BINDING,'sessionId':1},self.consent)}
        common={'operationId':self.visual_operation,'deploymentId':self.deployment,'replayAllowed':False}
        self.raised={'state':'visual-prompt-raised','step':'raise','promptOpen':True,'promptAnswered':False,'pointerParked':True,
                     'consentAgeSeconds':3,'frameSha256':self.sha(self.raw),'capture':self.capture,**common}
        self.closed={'state':'visual-prompt-closed','step':'cancel','promptClosed':True,'escSent':True,'framesDuringPrompt':[],
                     'approvalSucceeded':False,**common}
        self.put(self.directory/'raise.result.json',self.raised);self.put(self.directory/'cancel.result.json',self.closed)
        for index in (1,2):
            self.put(self.directory/('capture-%d.ppm'%index),self.raw)
            self.put(self.directory/('capture-%d.png'%index),visual.uac._png(self.raw))
    def collect(self,**changes):
        args={'deployment_id':self.deployment,'visual_operation_id':self.visual_operation,'manifest':self.manifest,
              'scenes':self.scenes,'output':self.output,'target_sha':self.source_commit,**changes}
        return subject.collect_visual(self.root,**args)

    def set_source_commit(self, commit):
        self.source_commit=commit
        for step in ('raise','cancel'):
            path=self.directory/(step+'.intent.json')
            value=json.loads(path.read_bytes())
            if commit is None:value.pop('sourceCommit',None)
            else:value['sourceCommit']=commit
            self.put(path,value)


@unittest.skipUnless(os.name=='posix','POSIX coordinator custody')
class NativeVisualPairCollectionTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(dir=Path('/tmp').resolve());self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve()
        subprocess.run(['git','-C',str(self.root),'init','-q'],check=True,capture_output=True)
        self.first_sha=self.commit('original capture source')
        self.f=VisualPairFixture(self.root)
        self.f.set_source_commit(self.first_sha)
        # The isolated Git fixture has no origin or full publication tree. The
        # clone, terminal, frame and actual checkout gates remain in the test.
        publication=mock.patch.object(self.f.visual,'_published_visual_source',side_effect=subject._checkout_head)
        publication.start();self.addCleanup(publication.stop)

    def commit(self, message):
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                        'commit','-q','--allow-empty','-m',message],check=True,capture_output=True)
        return subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
    def test_trusted_pair_becomes_crop_full_frame_and_schema_one_record_after_close(self):
        from scripts import visual_region
        value=self.f.collect();record=visual_region.check_scene('windows','windows-uac',self.f.output)
        self.assertEqual([228,188],record['image_size']);self.assertEqual([1280,800],record['frame_size'])
        self.assertEqual(self.f.visual_operation,record['source']['visual_operation_id'])
        self.assertEqual(self.f.source_commit,record['source']['source_commit'])
        self.assertEqual(record,subject.verify_collected_visual(self.f.root,self.f.source_commit,self.f.output))
        self.assertEqual(self.f.visual.uac._png(self.f.raw),(self.f.output/'windows-uac.frame.png').read_bytes())
        self.assertTrue(value['regionEvidence']);self.assertTrue(value['promptClosed']);self.assertTrue(value['visualReviewRequired'])
        self.assertEqual(value,self.f.collect())

    def test_canonical_stamp_refuses_to_relabel_the_collected_pair_at_another_sha(self):
        self.f.collect()
        successor=self.commit('successor with an unchanged visual packet')
        with (mock.patch.object(visual_platform,'ROOT',self.f.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest)):
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'target does not match checked-out HEAD'):
                visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'original source commit is absent or differs'):
                visual_platform.stamp_capture('windows',successor,'local',self.f.output,['windows-uac'])
            self.assertFalse((self.f.output/'capture-local.json').exists())

    def test_new_collection_refuses_historical_target_but_historical_verification_is_read_only(self):
        self.f.collect()
        with (mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest)):
            stamp=visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
        before={p.name:p.read_bytes() for p in self.f.output.iterdir()}
        self.commit('different checked-out source')
        new_output=self.root/'new-output';new_output.mkdir()
        with self.assertRaisesRegex(ValueError,'target does not match checked-out HEAD'):
            self.f.collect(output=new_output)
        self.assertEqual([],list(new_output.iterdir()))
        with (mock.patch.object(self.f.visual.bounds,'CHILD','different successor collector'),
              mock.patch.object(self.f.visual.bounds,'LAUNCHER','different successor launcher')):
            record=subject.verify_collected_visual(self.root,self.first_sha,self.f.output)
            metadata=visual_platform.verify_capture_manifest(self.root,'windows',self.first_sha,Path(stamp['metadata']),
                manifest_sha256=visual_platform._json_hash(self.f.manifest),
                scenes={'windows-uac':{'id':'windows-uac','geometry_required':False}})
        self.assertEqual(record,metadata['scenes']['windows-uac']['region_record'])
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.f.output.iterdir()})

    def test_checkout_drift_during_collection_and_stamp_preserves_existing_evidence(self):
        successor='b'*40
        with (mock.patch.object(subject,'_checkout_head',side_effect=[self.first_sha,self.first_sha,successor]),
              self.assertRaisesRegex(ValueError,'checkout changed during emission')):
            self.f.collect()
        self.assertEqual([self.f.scenes],list(self.f.output.iterdir()))
        self.f.collect()
        before={p.name:p.read_bytes() for p in self.f.output.iterdir()}
        with (mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest),
              mock.patch.object(visual_platform,'_head_sha',side_effect=[self.first_sha,self.first_sha,successor]),
              self.assertRaisesRegex(visual_platform.VisualPlatformError,'checkout changed during stamping')):
            visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.f.output.iterdir()})

    def test_collection_and_stamping_use_the_explicit_checkout_despite_git_environment(self):
        other=self.root/'redirected-repository';other.mkdir()
        subprocess.run(['git','-C',str(other),'init','-q'],check=True,capture_output=True)
        subprocess.run(['git','-C',str(other),'-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
                        'commit','-q','--allow-empty','-m','other repository'],check=True,capture_output=True)
        foreign=subprocess.check_output(['git','-C',str(other),'rev-parse','HEAD'],text=True).strip()
        self.assertNotEqual(self.first_sha,foreign)
        with (mock.patch.dict(os.environ,{'GIT_DIR':str(other/'.git'),'GIT_WORK_TREE':str(other)}),
              mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest)):
            self.f.collect()
            result=visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
        self.assertEqual(self.first_sha,json.loads(Path(result['metadata']).read_bytes())['target_sha'])

    def test_secure_stamp_refuses_unpublished_worktree_even_when_head_and_packet_match(self):
        self.f.collect()
        with (mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest),
              mock.patch.object(self.f.visual,'_published_visual_source',side_effect=ValueError('source_uncommitted')),
              self.assertRaisesRegex(visual_platform.VisualPlatformError,'source_uncommitted')):
            visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
        self.assertFalse((self.f.output/'capture-local.json').exists())

    def test_collected_historical_proof_rejects_a_rewritten_packet_and_its_rehashed_intent(self):
        self.f.collect()
        path=self.f.directory/'raise.py'
        changed=path.read_bytes()+b'\n# changed original packet while preserving its binding literals\n'
        self.f.put(path,changed)
        intent=self.f.directory/'raise.intent.json'
        self.f.put(intent,{**json.loads(intent.read_bytes()),'sourceSha256':self.f.sha(changed)})
        with self.assertRaisesRegex(ValueError,'source proof differs from the original'):
            subject.verify_collected_visual(self.root,self.first_sha,self.f.output)
        record_path=self.f.output/'windows-uac.region.json'
        record=json.loads(record_path.read_bytes())
        record['source']['raise_packet_sha256']=self.f.sha(changed)
        self.f.put(record_path,record)
        with (mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest)):
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'source differs from current owner'):
                visual_platform.stamp_capture('windows',self.first_sha,'local',self.f.output,['windows-uac'])
        self.assertFalse((self.f.output/'capture-local.json').exists())

    def test_secure_region_cannot_shift_the_original_frame_origin(self):
        from scripts import visual_region
        self.f.collect()
        record_path=self.f.output/'windows-uac.region.json'
        record=json.loads(record_path.read_bytes())
        record['screen']=[-8,0,1272,800]
        frame_path=self.f.output/'windows-uac.frame.png'
        image=visual_region.visual_regression.read_png(frame_path)
        crop,_=visual_region.compose(image,tuple(record['screen']),[tuple(record['parts'][0]['rect'])])
        visual_region.visual_regression.write_png(self.f.output/'windows-uac.png',crop)
        self.f.put(record_path,record)
        self.assertEqual(record,visual_region.check_scene('windows','windows-uac',self.f.output))
        with self.assertRaisesRegex(ValueError,'region differs from the original'):
            subject.verify_collected_visual(self.root,self.first_sha,self.f.output)

    def test_driver_cannot_stamp_a_valid_same_source_pair_for_another_owned_deployment(self):
        other=VisualPairFixture(self.root,alternate=True)
        other.set_source_commit(self.first_sha)
        other.collect()
        environment=self.root/'visual-tests/environments.json'
        self.f.put(environment,{'platforms':{'windows':{'canonical_environment':'windows11-client-1280x800','local':LOCAL}}})
        real_run=subprocess.run
        def run(command,**options):
            if command[0]=='fixed-test-driver':
                return subprocess.CompletedProcess(command,0)
            if command[0]=='git':
                return real_run(command,**options)
            raise AssertionError(f'unexpected subprocess in visual driver fixture: {command[0]}')
        with (mock.patch.object(visual_platform,'ROOT',self.root),
              mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest),
              mock.patch.object(visual_platform,'ENVIRONMENTS_PATH',environment),
              mock.patch.object(visual_platform,'_head_sha',return_value=self.first_sha),
              mock.patch.dict(os.environ,{'VPN_CONTROL_VISUAL_TARGET_SHA':self.first_sha,'VPN_CONTROL_VISUAL_PROVIDER':'local'}),
              mock.patch.object(visual_platform.subprocess,'run',side_effect=run)):
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'differs from the selected deployment'):
                visual_platform.run_local_driver('windows','fixed-test-driver',other.output,['windows-uac'],
                                                  target='deployment:'+self.f.deployment)
            self.assertFalse((other.output/'capture-local.json').exists())
            result=visual_platform.run_local_driver('windows','fixed-test-driver',other.output,['windows-uac'],
                                                    target='deployment:'+other.deployment)
        self.assertEqual(other.deployment,json.loads(Path(result['metadata']).read_bytes())[
            'scenes']['windows-uac']['region_record']['source']['deployment_id'])
    def test_open_unknown_or_approved_prompt_is_held_with_no_output(self):
        for changes in ({'state':'visual-prompt-open','promptClosed':False},{'state':'unknown'},{'approvalSucceeded':True},
                        {'deploymentId':str(uuid.uuid4())},{'operationId':str(uuid.uuid4())}):
            self.f.put(self.f.directory/'cancel.result.json',{**self.f.closed,**changes})
            with self.subTest(changes=changes),self.assertRaisesRegex(ValueError,'verified visual prompt close'):self.f.collect()
            self.assertFalse((self.f.output/'windows-uac.png').exists())
    def test_missing_bounds_cannot_promote_a_legacy_full_frame(self):
        value={k:v for k,v in self.f.raised.items()if k!='capture'};self.f.put(self.f.directory/'raise.result.json',value)
        with self.assertRaisesRegex(ValueError,'trusted native bounds'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())
    def test_changed_native_bounds_session_or_occlusion_is_refused(self):
        for key,value in (('pid',9999),('collectorSessionId',0),('occluded',True),('rect',[0,0,1280,800])):
            changed=copy.deepcopy(self.f.raised);changed['capture']['region']['parts'][0]['target'][key]=value
            self.f.put(self.f.directory/'raise.result.json',changed)
            with self.subTest(key=key),self.assertRaises(ValueError):self.f.collect()
            self.assertFalse((self.f.output/'windows-uac.png').exists())
    def test_second_original_frame_digest_must_match_and_its_crop_must_stabilize(self):
        path=self.f.directory/'capture-2.ppm';changed=bytearray(self.f.raw);header=len(changed)-1280*800*3
        changed[header+(130*1280+230)*3]=17;changed=bytes(changed)
        self.f.put(path,changed);self.f.put(self.f.directory/'capture-2.png',self.f.visual.uac._png(changed))
        with self.assertRaisesRegex(ValueError,'digest mismatch'):self.f.collect()
        self.f.raised['capture']['framesSha256'][1]=self.f.sha(changed);self.f.put(self.f.directory/'raise.result.json',self.f.raised)
        with self.assertRaisesRegex(ValueError,'no two consecutive'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())
    def test_original_start_caller_custody_is_required_with_intact_pair_and_close(self):
        path=self.f.root/'.runtime/windows-vm-deploy'/self.f.start/'caller.py';source=path.read_bytes()
        self.f.put(path,source+b'# corrupt original start\n')
        with self.assertRaisesRegex(ValueError,'original start caller changed'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())
        path.unlink()
        with self.assertRaises(OSError):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())
        changed=self.f.source({'SPEC':self.f.spec,'SETUP':self.f.setup,'CONTEXT':self.f.context,'MODE':'observe'})
        self.f.put(path,changed);self.f.put(self.f.intent_path,{**self.f.intent,'callerSha256':self.f.sha(changed)})
        with self.assertRaisesRegex(ValueError,'original start context mismatch'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())

    def test_original_visual_source_must_match_current_reviewed_producer(self):
        path=self.f.directory/'raise.py';source=path.read_bytes()+b'# changed original\n';self.f.put(path,source)
        self.f.put(self.f.directory/'raise.intent.json',{'operationId':self.f.visual_operation,'step':'raise','sourceSha256':self.f.sha(source),
                                                        'sourceCommit':self.f.source_commit,'replayAllowed':False})
        with self.assertRaisesRegex(ValueError,'current owner'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())

    def test_matching_packet_bytes_cannot_move_across_published_commits(self):
        with self.assertRaisesRegex(ValueError,'target does not match checked-out HEAD'):
            self.f.collect(target_sha='b'*40)
        self.assertFalse((self.f.output/'windows-uac.png').exists())
        path=self.f.directory/'cancel.intent.json'
        self.f.put(path,{**json.loads(path.read_bytes()),'sourceCommit':'b'*40})
        with self.assertRaisesRegex(ValueError,'source commit is absent or differs'):self.f.collect()
        self.assertFalse((self.f.output/'windows-uac.png').exists())

    def test_prebinding_collector_accepted_the_same_legacy_pair_without_a_source_commit(self):
        fixture=Path(__file__).parent/'fixtures/windows_uac_visual_provenance'
        name='capture_visual_windows_remote.py.before.source'
        raw=(fixture/name).read_bytes()
        self.assertEqual(json.loads((fixture/'provenance.json').read_bytes())['files'][name],self.f.sha(raw))
        before=types.ModuleType('unfixed_visual_provenance_collector')
        before.__file__=subject.__file__
        exec(compile(raw,before.__file__,'exec'),before.__dict__)
        self.f.set_source_commit(None)
        kwargs={'deployment_id':self.f.deployment,'visual_operation_id':self.f.visual_operation,'manifest':self.f.manifest,
                'scenes':self.f.scenes,'output':self.f.output}
        with self.assertRaisesRegex(ValueError,'source commit is absent or differs'):
            subject.collect_visual(self.f.root,target_sha=self.first_sha,**kwargs)
        self.assertFalse((self.f.output/'windows-uac.png').exists())
        with self.assertRaisesRegex(AssertionError,'ValueError not raised'):
            with self.assertRaises(ValueError):
                before.collect_visual(self.f.root,**kwargs)


@unittest.skipUnless(os.name=='posix','POSIX coordinator custody')
class RemoteFrameCollectionTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(dir=Path('/tmp').resolve());self.addCleanup(temporary.cleanup)
        self.f=Fixture(Path(temporary.name).resolve())
    def no_output(self):self.assertFalse((self.f.output/'windows-uac.png').exists())

    def test_original_known_frame_is_copied_verbatim_without_acceptance_claim(self):
        value=self.f.collect();self.assertEqual(self.f.image,(self.f.output/'windows-uac.png').read_bytes())
        self.assertEqual(self.f.sha(self.f.image),value['sha256']);self.assertTrue(value['visualReviewRequired'])
        self.assertNotIn('pass',value);self.assertNotIn('productReady',value)
        self.assertEqual(value,self.f.collect())

    def test_other_existing_output_is_preserved_and_refused(self):
        path=self.f.output/'windows-uac.png';self.f.put(path,b'ORIGINAL_OTHER_CAPTURE')
        with self.assertRaisesRegex(ValueError,'another capture'):self.f.collect()
        self.assertEqual(b'ORIGINAL_OTHER_CAPTURE',path.read_bytes())

    def test_original_deployment_and_frame_operation_must_both_match(self):
        for changes in ({'deployment_id':str(uuid.uuid4())},{'operation_id':str(uuid.uuid4())},{'journal_id':'../frame'},{'operation_id':self.f.operation.upper()}):
            with self.subTest(changes=changes),self.assertRaises((ValueError,OSError)):self.f.collect(**changes)
            self.no_output()

    def test_ordinary_product_vm_is_not_repurposed_as_visual_context(self):
        value=copy.deepcopy(self.f.intent);value['setup'].pop('purpose');self.f.put(self.f.intent_path,value)
        with self.assertRaisesRegex(ValueError,'visual-purpose'):self.f.collect()
        self.no_output()

    def test_changed_original_start_source_is_refused(self):
        self.f.put(self.f.root/'.runtime/windows-vm-deploy'/self.f.start/'caller.py',self.f.start_source+b'# changed\n')
        with self.assertRaisesRegex(ValueError,'start caller changed'):self.f.collect()
        self.no_output()

    def test_changed_frame_source_owner_is_refused(self):
        self.f.put(self.f.root/'agent_tools/windows_vm_instance.py',b'# different current owner\n',private=False)
        with self.assertRaisesRegex(ValueError,'current owner'):self.f.collect()
        self.no_output()

    def test_missing_source_closing_and_nonterminal_transports_cannot_promote_image(self):
        path=self.f.folder/'closing.json';original=path.read_bytes();path.unlink()
        with self.assertRaises(OSError):self.f.collect()
        self.f.put(path,original)
        for field,value in (('complete',False),('timeout',True),('overflow',True),('returnCode',True),('eof',{'stdout':True,'stderr':False})):
            terminal={**self.f.terminal,field:value};self.f.put(self.f.folder/'native-terminal.json',terminal)
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'transport is incomplete'):self.f.collect()
            self.no_output()

    def test_frame_bytes_and_result_are_joined_not_an_arbitrary_png(self):
        original=copy.deepcopy(self.f.native)
        for field,value in (('state','unknown'),('operationId',str(uuid.uuid4())),('sha256','0'*64),('base64',base64.b64encode(b'not this image').decode())):
            changed=copy.deepcopy(original);changed['result'][field]=value;self.f.put(self.f.folder/'native-result.json',changed)
            with self.subTest(field=field),self.assertRaises(ValueError):self.f.collect()
            self.no_output()

    def test_malformed_native_envelopes_are_cleanly_refused(self):
        for field,value in ((None,[]),('capture',None),('capture',[]),('capture',{'eof':[]}),('result',None),('result',[])):
            changed=copy.deepcopy(self.f.native)
            if field is None:changed=value
            else:changed[field]=value
            self.f.put(self.f.folder/'native-result.json',changed)
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):self.f.collect()
            self.no_output()

    def test_only_full_screen_png_in_canonical_scene_is_allowed(self):
        image=self.f.png((640,400));changed=copy.deepcopy(self.f.native)
        changed['result'].update(bytes=len(image),sha256=self.f.sha(image),base64=base64.b64encode(image).decode())
        self.f.put(self.f.folder/'native-result.json',changed);self.f.put(self.f.folder/'frame.png',image)
        with self.assertRaisesRegex(ValueError,'1280x800'):self.f.collect()
        self.no_output()

    def test_symlink_input_or_output_never_follows_another_file(self):
        target=self.f.folder/'frame.png';saved=self.f.folder/'original.png';target.rename(saved);target.symlink_to(saved)
        with self.assertRaises(OSError):self.f.collect()
        target.unlink();saved.rename(target)
        output=self.f.output/'windows-uac.png';output.symlink_to(target)
        with self.assertRaises(OSError):self.f.collect()
        self.assertTrue(output.is_symlink());self.assertEqual(self.f.image,target.read_bytes())

    @contextlib.contextmanager
    def merged_capture(self,source=None):
        """Actual capture-local in the isolated root; no checkout, VM or SSH is involved."""
        root=self.f.root;script=root/'scripts/capture_visual_windows_remote.py';self.f.put(script,source or Path(subject.__file__).read_bytes(),private=False)
        from agent_tools import native_review_source_closure
        self.f.put(root/'agent_tools/native_review_source_closure.py',Path(native_review_source_closure.__file__).read_bytes(),private=False)
        self.f.put(root/'agent_tools/__init__.py',b'',private=False)
        environments=root/'visual-tests/environments.json';self.f.put(environments,{'platforms':{'windows':{'canonical_environment':'windows11-client-1280x800','local':LOCAL}}},private=False)
        driver=shlex.join((sys.executable,str(script),'--deployment-id',self.f.deployment,'--operation-id',self.f.operation,'--journal-id',self.f.journal))
        with mock.patch.object(visual_platform,'ROOT',root),mock.patch.object(visual_platform,'MANIFEST_PATH',self.f.manifest),mock.patch.object(visual_platform,'ENVIRONMENTS_PATH',environments),mock.patch.object(visual_platform,'_head_sha',return_value='a'*40),mock.patch.dict(os.environ,{'VPN_CONTROL_VISUAL_TARGET_SHA':'a'*40,'VPN_CONTROL_VISUAL_PROVIDER':'local'}):
            yield driver

    @contextlib.contextmanager
    def child_streams(self):
        """Retain the actual driver child's streams; its command is unchanged."""
        real=subprocess.run;runs=[]
        def run(command,**options):
            runs.append(real(command,**options,stdout=subprocess.PIPE,stderr=subprocess.PIPE));return runs[-1]
        with mock.patch.object(visual_platform.subprocess,'run',run):yield runs

    def target(self):return 'deployment:'+self.f.deployment

    def test_legacy_capture_local_driver_can_collect_a_diagnostic_frame_but_cannot_stamp_it(self):
        with self.merged_capture() as driver,self.assertRaisesRegex(visual_platform.VisualPlatformError,'windows-uac.frame.png'):
            visual_platform.run_local_driver('windows',driver,self.f.output,['windows-uac'],target=self.target())
        self.assertEqual(self.f.image,(self.f.output/'windows-uac.png').read_bytes())
        self.assertFalse((self.f.output/'capture-local.json').exists())

    def test_legacy_capture_local_command_with_relative_output_cannot_stamp_the_frame(self):
        self.addCleanup(os.chdir,os.getcwd());os.chdir(self.f.root);stdout=io.StringIO()
        with self.merged_capture() as driver,contextlib.redirect_stdout(stdout):
            code=visual_platform.main(['capture-local','--platform','windows','--target',self.target(),'--driver',driver,'--output','output','--scene','windows-uac'])
        self.assertEqual(1,code,stdout.getvalue());self.assertIn('windows-uac.region.json',json.loads(stdout.getvalue())['error'])
        self.assertEqual(self.f.image,(self.f.output/'windows-uac.png').read_bytes())

    def test_preserved_driver_exits_2_on_the_target_merged_capture_local_appends(self):
        with self.merged_capture(authentic(DRIVER_BEFORE)) as driver,self.child_streams() as runs,self.assertRaisesRegex(visual_platform.VisualPlatformError,'exit code 2'):
            visual_platform.run_local_driver('windows',driver,self.f.output,['windows-uac'],target=self.target())
        self.assertIn(b'unrecognized arguments: --target',runs[0].stderr);self.no_output()

    def test_preserved_selector_has_no_family_that_names_a_remote_deployment(self):
        before=before_selector()
        with self.assertRaises(before.TargetError):before.select('windows',self.target(),LOCAL)
        self.assertEqual(('deployment-windows',self.f.deployment),visual_target.select_capture('windows',self.target(),LOCAL,self.f.root))

    def test_preserved_driver_refuses_the_relative_scene_file_of_a_relative_output(self):
        fields=['--platform','windows','--manifest',str(self.f.manifest),'--output',str(self.f.output)]
        def run(driver,*extra):return subprocess.run([*shlex.split(driver),*fields,*extra],cwd=self.f.root,capture_output=True,timeout=120)
        with self.merged_capture(authentic(DRIVER_BEFORE)) as driver:
            refused=run(driver,'--scenes','output/requested-scenes.json');self.assertEqual(1,refused.returncode,refused.stderr);self.assertIn(b'collection refused',refused.stderr);self.no_output()
            # Only the spelling of the scene file differs from this control.
            control=run(driver,'--scenes',str(self.f.scenes));self.assertEqual(0,control.returncode,control.stderr)
        (self.f.output/'windows-uac.png').unlink()
        with self.merged_capture() as driver:
            current=run(driver,'--target',self.target(),'--scenes','output/requested-scenes.json');self.assertEqual(0,current.returncode,current.stderr)
        self.assertEqual(self.f.image,(self.f.output/'windows-uac.png').read_bytes())

    def test_wrong_or_unowned_deployment_is_refused_before_output_or_driver(self):
        marker=self.f.root/'driver-ran';output=self.f.root/'not-created';path=self.f.intent_path;good=copy.deepcopy(self.f.intent)
        driver=shlex.join((sys.executable,'-c','import pathlib,sys;pathlib.Path(sys.argv[1]).touch()',str(marker)))
        def refused(target=self.target()):
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'explicit visual target'):
                visual_platform.run_local_driver('windows',driver,output,['windows-uac'],target=target)
            self.assertFalse(output.exists());self.assertFalse(marker.exists())
        ordinary=copy.deepcopy(good);ordinary['setup'].pop('purpose')
        renamed=copy.deepcopy(good);renamed['spec']['deploymentId']=str(uuid.uuid4())
        with self.merged_capture():
            for target in (None,'','deployment','deployment:','deployment:'+str(uuid.uuid4()),'deployment:'+self.f.deployment.upper(),'Deployment:'+self.f.deployment,
                           'deployment:../'+self.f.deployment,'deployment:'+self.f.deployment+'\n','remote:'+self.f.deployment):
                with self.subTest(target=target):refused(target)
            for changed in (ordinary,renamed,{**good,'mode':'secure'},[],'text',b'{not json',b''):
                self.f.put(path,changed)
                with self.subTest(changed=changed):refused()
            self.f.put(path,good);path.chmod(0o640)
            with self.subTest('readable by others'):refused()
            path.chmod(0o600);saved=self.f.root/'saved.intent.json';path.rename(saved);path.symlink_to(saved)
            with self.subTest('symlink'):refused()
            path.unlink();saved.rename(path)
            # Control: selection alone was refusing; this driver then produces no scene.
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'incomplete set'):
                visual_platform.run_local_driver('windows',driver,output,['windows-uac'],target=self.target())
            self.assertTrue(marker.exists())
        for platform in ('linux','macos','android'):
            with self.subTest(platform=platform),self.assertRaises(visual_target.TargetError):
                visual_target.select_capture(platform,self.target(),{'avd_name':'a','vm_name':'v'},self.f.root)

    def test_remote_deployment_never_reaches_a_local_lifecycle_path(self):
        with self.merged_capture(),mock.patch.object(visual_platform,'_run')as run,mock.patch.object(visual_platform.subprocess,'Popen')as start:
            for action in (visual_platform.bootstrap,visual_platform.start_platform,visual_platform.stop_platform):
                with self.subTest(action=action.__name__),self.assertRaisesRegex(visual_platform.VisualPlatformError,'explicit visual target'):
                    action('windows',target=self.target(),dry_run=False)
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'explicit visual target'):visual_platform.local_probe('windows',target=self.target())
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'explicit visual target'):visual_platform.bootstrap_commands('windows',target=self.target())
            run.assert_not_called();start.assert_not_called()

    def test_local_or_other_target_cannot_reach_collection(self):
        other=str(uuid.uuid4());value=copy.deepcopy(self.f.intent);value['spec']['deploymentId']=other
        self.f.put(self.f.root/'.rag_index/windows-vm-deploy-intents'/(other+'.intent.json'),value)
        disk='qemu:'+str((visual_target.ROOT/LOCAL['qemu_disk']).resolve())
        with self.merged_capture() as driver,self.child_streams() as runs:
            for target in ('libvirt:'+LOCAL['libvirt_name'],disk,'native:windows'):
                with self.subTest(target=target),self.assertRaisesRegex(visual_platform.VisualPlatformError,'exact owned deployment'):
                    visual_platform.run_local_driver('windows',driver,self.f.output,['windows-uac'],target=target)
                self.assertEqual([],runs);self.no_output()
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'exit code 1'):
                visual_platform.run_local_driver('windows',driver,self.f.output,['windows-uac'],target='deployment:'+other)
            self.assertIn(b'deployment target mismatch',runs[-1].stderr);self.no_output()
            # Selection reads only the last path component; the driver holds every ancestor.
            intents=self.f.intent_path.parent;moved=intents.with_name('moved-intents');intents.rename(moved);intents.symlink_to(moved)
            with self.assertRaisesRegex(visual_platform.VisualPlatformError,'exit code 1'):
                visual_platform.run_local_driver('windows',driver,self.f.output,['windows-uac'],target=self.target())
            self.assertIn(b'collection refused',runs[-1].stderr);self.no_output()
        fields=['--deployment-id',self.f.deployment,'--operation-id',self.f.operation,'--journal-id',self.f.journal,'--platform','windows','--manifest',str(self.f.manifest),'--scenes',str(self.f.scenes),'--output',str(self.f.output)]
        with self.assertRaises(SystemExit)as missing,contextlib.redirect_stderr(io.StringIO()):subject.main(fields)
        self.assertEqual(2,missing.exception.code);self.no_output()

    def test_every_local_selection_equals_the_preserved_selector(self):
        before=before_selector();disk=str((visual_target.ROOT/LOCAL['qemu_disk']).resolve())
        def outcome(select,*values):
            try:return select(*values)
            except ValueError as error:return type(error).__name__,str(error)
        android={'avd_name':'owned-avd'};tart={'vm_name':'owned-vm'}
        accepted=(('android',android,'android:owned-avd'),('linux',tart,'tart:owned-vm'),('macos',tart,'tart:owned-vm'),('windows',LOCAL,'libvirt:'+LOCAL['libvirt_name']),('windows',LOCAL,'qemu:'+disk),('windows',LOCAL,'native:windows'),('linux',tart,'native:linux'),('macos',tart,'native:macos'))
        refused=(('android',android,'android:foreign'),('windows',LOCAL,'tart:owned-vm'),('windows',LOCAL,'libvirt:foreign'),('windows',LOCAL,'qemu:/foreign.qcow2'),('windows',LOCAL,'native:linux'),('linux',tart,'tart:foreign'),('linux',tart,'libvirt:'+LOCAL['libvirt_name']),('windows',LOCAL,None),('windows',LOCAL,''),('windows',LOCAL,'windows'),('windows',LOCAL,'unknown:windows'),('windows',LOCAL,'native:windows\n'))
        for platform,config,target in (*accepted,*refused):
            with self.subTest(platform=platform,target=target):
                self.assertEqual(outcome(before.select,platform,target,config),outcome(visual_target.select_capture,platform,target,config,self.f.root))
                self.assertEqual(outcome(before.select,platform,target,config),outcome(visual_target.select,platform,target,config))
        for platform,config,target in accepted:
            with self.subTest(platform=platform,target=target):self.assertEqual(tuple,type(before.select(platform,target,config)))
        for platform,config,target in refused:
            with self.subTest(platform=platform,target=target),self.assertRaises(before.TargetError):before.select(platform,target,config)


if __name__=='__main__':unittest.main()
