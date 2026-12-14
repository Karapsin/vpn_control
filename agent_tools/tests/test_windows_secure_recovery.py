"""Exact secure preadmission resolution, retained failures and one continuation."""
import ast,base64,contextlib,hashlib,inspect,io,json,os,sys,tempfile,types,unittest,uuid
from pathlib import Path
from unittest import mock
from agent_tools import windows_secure_recovery as recovery,windows_vm_deploy as deploy
from agent_tools.tests import test_native_vm_spec as specs
from agent_tools.native_vm_spec import FreshWindowsVmSpec
from agent_tools.tests import red_gate

RECOVERY_SUBJECT = recovery
RESOURCE_FIXTURE = Path(__file__).parent/'fixtures/secure_resource_recovery'
CLONE_CONTEXT_FIXTURE = Path(__file__).parent/'fixtures/secure_recovery_clone_context'

def resource_fixture():
    metadata=(RESOURCE_FIXTURE/'provenance.json').read_bytes()
    if hashlib.sha256(metadata).hexdigest()!='3ee27664e7ceb0d6ab52d084716b98a04bc92ecd89ef1a6393541fbf91532cc0':
        raise ValueError('secure_resource_provenance_changed')
    pin=json.loads(metadata)
    before=(RESOURCE_FIXTURE/'recovery.before.source').read_bytes()
    native=(RESOURCE_FIXTURE/'native-resource-failure.json').read_bytes()
    if pin['sourceSha']!='ce472d5942ad597467c8e084043c3804c87e5e8b' or hashlib.sha256(before).hexdigest()!=pin['beforeSha256'] or hashlib.sha256(native).hexdigest()!=pin['nativeFailureSha256']:
        raise ValueError('secure_resource_fixture_changed')
    return before,json.loads(native)

class SecureRecoveryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(dir=Path('/tmp').resolve());self.addCleanup(t.cleanup);self.root=Path(t.name);self.root.chmod(0o700)
        self.spec=FreshWindowsVmSpec.parse(specs.request());self.old=str(uuid.uuid4());self.setup={'imageName':'Windows 11 Pro','locale':'en-US','user':'ordinary','administrator':'fixtureAdmin'}
        self.context={'hostBootId':str(uuid.uuid4()),'pending':[]};self.calls=[]
        self.claim('start','windows-vm-deploy-intents','a'*32)
        self.secure_directory=self.claim('secure','windows-vm-deploy-secure','b'*32)
        credentials=deploy._runtime_group(self.root,'windows-vm-credentials')/self.spec.deployment_id;credentials.mkdir(mode=0o700)
        deploy.stage._retain(credentials,'final-administrator.secret',b'Final8!INERT_UNIQUE_FIXTURE_SECRET\n')
    def claim(self,mode,group,correlation):
        directory=deploy._runtime_group(self.root,'windows-vm-deploy')/correlation;directory.mkdir(mode=0o700)
        values={'SPEC':self.spec.as_dict(),'SETUP':self.setup,'CONTEXT':self.context,'MODE':mode}
        if mode=='secure':values['OPERATION_ID']=self.old
        source='\n'.join(k+'='+repr(v)for k,v in values.items()).encode()
        if mode=='secure':
            from agent_tools import windows_vm_deploy_remote as remote
            source=remote.program(self.spec,mode,setup=self.setup,context=self.context,operation_id=self.old)
        deploy.stage._retain(directory,'caller.py',source)
        parent=self.root/'.rag_index'/group;parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        claim={'spec':self.spec.as_dict(),'setup':self.setup,'context':self.context,'mode':mode,'correlationId':correlation,'callerSha256':hashlib.sha256(source).hexdigest()}
        deploy.stage._retain(parent,self.spec.deployment_id+'.intent.json',claim)
        if mode=='secure':
            failure={'schemaVersion':1,'deploymentId':self.spec.deployment_id,'mode':'secure','state':'unknown','reason':'instance_effect_or_observation_unknown','failurePhase':'secure','failureClass':'ValueError','failureCheck':'instance_secure_admission','nativeActionAllowed':False,'replayAllowed':False}
            deploy.stage._retain(directory,'native-result.json',{'state':'observed','result':failure})
            deploy.stage._retain(directory,'closing.json',{'sourceClosing':True,'correlationId':correlation})
        return directory
    def dispatch(self,root,spec,mode,**kwargs):
        self.calls.append(mode)
        if mode=='secure':raise ValueError('policy_original_exists')
        operation=kwargs['operation_id'];identity=kwargs['context']['secureRecovery']
        if mode=='secure-resolve':return {'state':'proven-unsubmitted','operationId':self.old,'resolutionId':identity['resolutionId'],'deploymentId':spec.deployment_id,'mode':mode,'replayAllowed':False}
        self.assertEqual(operation,identity['operationId'])
        if mode=='secure-continue':self.assertEqual({'password':'Final8!INERT_UNIQUE_FIXTURE_SECRET'},kwargs['payload'])
        else:self.assertNotIn('payload',kwargs)
        return {'state':'secured-observed','operationId':operation,'setupSecured':True,'productReady':False,'deploymentId':spec.deployment_id,'mode':mode,'replayAllowed':False}
    def test_public_secure_continues_proven_original_then_observes_same_successor(self):
        before={p:p.read_bytes()for p in self.secure_directory.iterdir()}
        with mock.patch.object(deploy,'_execute',side_effect=self.dispatch):
            result=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT_CREDENTIAL_HANDLE')
            again=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT_CREDENTIAL_HANDLE')
            status=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT_CREDENTIAL_HANDLE',status_only=True)
        self.assertEqual(['secure-resolve','secure-continue','secure-continue-status','secure-continue-status'],self.calls)
        self.assertEqual(result['continuationOperationId'],again['operationId']);self.assertEqual(again['operationId'],status['operationId'])
        for p,raw in before.items():self.assertEqual(raw,p.read_bytes())
    def test_resource_refusal_uses_scoped_continuation_without_replaying_original(self):
        path=self.secure_directory/'native-result.json';value=json.loads(path.read_bytes())
        _,native=resource_fixture()
        value['result']={**native,'deploymentId':self.spec.deployment_id}
        path.write_text(json.dumps(value));path.chmod(0o600)
        before={p:p.read_bytes()for p in self.secure_directory.iterdir()}
        with mock.patch.object(deploy,'_execute',side_effect=self.dispatch):
            result=RECOVERY_SUBJECT.recover(self.root,self.spec.deployment_id,self.old,'/INERT')
            again=RECOVERY_SUBJECT.recover(self.root,self.spec.deployment_id,self.old,'/INERT',status_only=True)
        self.assertEqual('secured-observed',result['state'])
        self.assertEqual(['secure-resolve','secure-continue','secure-continue-status'],self.calls)
        self.assertEqual(result['continuationOperationId'],again['operationId'])
        for p,raw in before.items():self.assertEqual(raw,p.read_bytes())
    def test_other_phases_or_incomplete_resource_refusals_never_reach_transport(self):
        path=self.secure_directory/'native-result.json';original=json.loads(path.read_bytes())
        _,native=resource_fixture()
        for change in ({'failurePhase':'principal'},{'failurePhase':'observation'},
                       {'failureClass':'OSError'},{'failureCheck':'instance_host_epoch'}):
            with self.subTest(change=change):
                value={**original,'result':{**native,'deploymentId':self.spec.deployment_id,**change}}
                path.write_text(json.dumps(value));path.chmod(0o600)
                with mock.patch.object(deploy,'_execute',side_effect=AssertionError('no transport')):
                    result=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT')
                self.assertEqual('secure_recovery_not_preadmission',result['reason'])
    def test_actual_instance_resource_refusal_precedes_principal_and_credential_effects(self):
        from agent_tools import windows_vm_instance as instance,windows_vm_resources as resources
        namespace={'SPEC':self.spec.as_dict(),'CONTEXT':self.context,'MODE':'secure',
                   '_resource_main':lambda:print(json.dumps({'state':'blocked'})),
                   'resource_measurement':resources.measurement}
        exec(compile(inspect.getsource(instance._vm_main),'actual instance resource boundary','exec'),namespace)
        output=io.StringIO()
        with mock.patch('os.geteuid',return_value=0), \
             mock.patch('os.setuid',side_effect=AssertionError('principal effect'),create=True), \
             mock.patch('sys.stdin') as input_stream, contextlib.redirect_stdout(output):
            input_stream.buffer.read.side_effect=AssertionError('credential read')
            namespace['_vm_main']()
            input_stream.buffer.read.assert_not_called()
        result=json.loads(output.getvalue())
        self.assertEqual(('unknown','resources','ValueError',None),
            (result['state'],result['failurePhase'],result['failureClass'],result['failureCheck']))
    def test_resource_refusal_kind_cannot_be_changed_in_the_recovery_journal(self):
        path=self.secure_directory/'native-result.json';value=json.loads(path.read_bytes());_,native=resource_fixture()
        value['result']={**native,'deploymentId':self.spec.deployment_id}
        path.write_text(json.dumps(value));path.chmod(0o600)
        with mock.patch.object(deploy,'_execute',side_effect=self.dispatch):
            RECOVERY_SUBJECT.recover(self.root,self.spec.deployment_id,self.old,'/INERT')
        identity=self.root/'.runtime/windows-secure-recoveries'/self.spec.deployment_id/'identity.json'
        original=json.loads(identity.read_bytes())
        for altered in ({**original,'resourcePreflightRefusal':False},
                        {key:item for key,item in original.items()if key!='resourcePreflightRefusal'}):
            identity.write_text(json.dumps(altered));identity.chmod(0o600)
            with mock.patch.object(deploy,'_execute',side_effect=AssertionError('no transport')), \
                 self.assertRaisesRegex(ValueError,'secure_recovery_journal'):
                RECOVERY_SUBJECT.recover(self.root,self.spec.deployment_id,self.old,'/INERT')
    def test_preserved_public_secure_refuses_same_prelaunch_claim_before_fix(self):
        folder=Path(__file__).parent/'fixtures/secure_preadmission_recovery';raw=(folder/'windows_vm_deploy.py.before.source').read_bytes()
        self.assertEqual(json.loads((folder/'provenance.json').read_bytes())['sourceSha256'],hashlib.sha256(raw).hexdigest())
        before=types.ModuleType('agent_tools._secure_recovery_before');before.__package__='agent_tools';before.__file__=str(folder/'windows_vm_deploy.py.before.source');exec(compile(raw,before.__file__,'exec'),before.__dict__)
        with mock.patch.object(before,'_execute',side_effect=self.dispatch),self.assertRaisesRegex(ValueError,'policy_original_exists'):
            before.secure(self.root,self.spec.deployment_id,self.old,'/INERT_CREDENTIAL_HANDLE')
        self.calls.clear()
        with mock.patch.object(deploy,'_execute',side_effect=self.dispatch):self.assertEqual('secured-observed',deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT_CREDENTIAL_HANDLE')['state'])
    def test_unknown_original_is_not_absence_and_never_reaches_transport(self):
        path=self.secure_directory/'native-result.json';value=json.loads(path.read_bytes());value['state']='unknown';path.write_text(json.dumps(value));path.chmod(0o600)
        with mock.patch.object(deploy,'_execute',side_effect=AssertionError('no transport')):
            result=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT')
        self.assertEqual('secure_recovery_original_unknown',result['reason'])
    def test_lost_continuation_ack_only_observes_original_after_restart(self):
        original=self.dispatch
        def lost(*args,**kwargs):
            if args[2]=='secure-continue':self.calls.append(args[2]);raise ValueError('ACK_LOST')
            return original(*args,**kwargs)
        with mock.patch.object(deploy,'_execute',side_effect=lost),self.assertRaisesRegex(ValueError,'ACK_LOST'):
            deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT')
        with mock.patch.object(deploy,'_execute',side_effect=original):result=deploy.secure(self.root,self.spec.deployment_id,self.old,'/INERT')
        self.assertEqual(['secure-resolve','secure-continue','secure-continue-status'],self.calls);self.assertEqual('secured-observed',result['state'])
    def test_different_original_uuid_and_modified_source_block(self):
        for change in ('identity','source'):
            with self.subTest(change=change):
                operation=str(uuid.uuid4())if change=='identity'else self.old
                if change=='source':
                    path=self.secure_directory/'caller.py';path.write_bytes(path.read_bytes()+b'\n# CHANGED\n')
                with mock.patch.object(deploy,'_execute',side_effect=AssertionError('no transport')),self.assertRaises(ValueError):deploy.secure(self.root,self.spec.deployment_id,operation,'/INERT')
    def test_preserved_recovery_principal_failure_requires_sudo_before_fixed_ordinary_route(self):
        folder=Path(__file__).parent/'fixtures/secure_recovery_principal';raw=(folder/'windows_vm_deploy.py.before.source').read_bytes()
        self.assertEqual(json.loads((folder/'provenance.json').read_bytes())['sourceSha256'],hashlib.sha256(raw).hexdigest())
        before=types.ModuleType('agent_tools._secure_principal_before');before.__package__='agent_tools';before.__file__=str(folder/'windows_vm_deploy.py.before.source');exec(compile(raw,before.__file__,'exec'),before.__dict__)
        identity={'schemaVersion':1,'deploymentId':self.spec.deployment_id,'originalOperationId':self.old,'originalSourceSha256':'c'*64,'resolutionId':str(uuid.uuid4()),'operationId':str(uuid.uuid4())}
        options={'setup':self.setup,'context':{**self.context,'secureRecovery':identity},'operation_id':identity['operationId']}
        with self.assertRaisesRegex(ValueError,'privileged_operation_requires_credential_file'):before._execute(self.root,self.spec,'secure-resolve',**options)
        from agent_tools import ssh_transport as transport
        with mock.patch.object(transport,'admitted_transport',return_value=contextlib.nullcontext(mock.Mock())),mock.patch.object(deploy.direct,'Guard',side_effect=RuntimeError('TRUSTED_ORDINARY_ROUTE')) as route,self.assertRaisesRegex(RuntimeError,'TRUSTED_ORDINARY_ROUTE'):
            deploy._execute(self.root,self.spec,'secure-resolve',**options)
        route.assert_called_once()
    def test_generated_saved_program_contains_no_credential_and_compiles(self):
        identity={'schemaVersion':1,'deploymentId':self.spec.deployment_id,'originalOperationId':self.old,'originalSourceSha256':'c'*64,'resolutionId':str(uuid.uuid4()),'operationId':str(uuid.uuid4())}
        for mode in recovery.MODES:
            source=recovery.program(self.spec,mode,setup=self.setup,context={**self.context,'secureRecovery':identity},operation_id=identity['operationId'])
            compile(source,'actual saved caller','exec');self.assertNotIn(b'INERT_UNIQUE_FIXTURE_SECRET',source)
    def context_program(self, original):
        identity={'schemaVersion':1,'deploymentId':self.spec.deployment_id,'originalOperationId':self.old,
                  'originalSourceSha256':'c'*64,'resolutionId':str(uuid.uuid4()),'operationId':str(uuid.uuid4())}
        source=RECOVERY_SUBJECT.program(self.spec,'secure-resolve',setup=self.setup,
            context={**original,'secureRecovery':identity},operation_id=identity['operationId'])
        class BeforeNativeBoundary(Exception):pass
        observed={}
        def boundary(frame,event,arg):
            if event=='call' and frame.f_code.co_filename=='<secure-context-producer>' and frame.f_code.co_name=='main':
                observed.update(CONTEXT=frame.f_globals['CONTEXT'],RECOVERY=frame.f_globals['RECOVERY'])
                raise BeforeNativeBoundary()
            return boundary
        previous=sys.gettrace();sys.settrace(boundary)
        try:
            with self.assertRaises(BeforeNativeBoundary):exec(compile(source,'<secure-context-producer>','exec'),{})
        finally:sys.settrace(previous)
        self.assertEqual(original,observed['CONTEXT'])
        self.assertEqual(identity,observed['RECOVERY'])
        return source
    def test_actual_captured_clone_context_survives_recovery_generation(self):
        _,original=clone_context_fixture()
        self.context_program(original)
    def test_restricted_blank_context_survives_recovery_generation(self):
        self.context_program({**self.context,'network':'restricted'})
    def test_invalid_clone_or_network_context_never_generates_a_caller(self):
        _,original=clone_context_fixture()
        for extra in ({'image':{}},{'network':'unrestricted'},
                      {'image':original['image'],'network':'restricted'},{'unexpected':True}):
            with self.subTest(extra=extra),self.assertRaises(ValueError):
                self.context_program({**self.context,**extra})

class NativeResolutionBodyTests(unittest.TestCase):
    def run_body(self,*,terminal=None,intent_exists=False,actor_change=False,mode='secure-resolve',lost=False,resource=False,resource_record=None):
        old=str(uuid.uuid4());new=str(uuid.uuid4());check=str(uuid.uuid5(uuid.UUID(old),'secure-setup-admission'))
        identity={'originalOperationId':old,'operationId':new,'resolutionId':str(uuid.uuid4()),'originalSourceSha256':'a'*64}
        before={'qemu':{'pid':111,'startTicks':10},'swtpm':{'pid':222,'startTicks':20}}
        state={'qualification-'+check+'.intent.json':{'operationId':check,'readOnly':True,'before':{**before,'ordinarySessionObserved':False}},'qualification-'+check+'.ack.json':{'operationId':check,'replayAllowed':False,'ack':{'pid':333}},'qualification-'+check+'.terminal.json':terminal or {'exited':True,'exitcode':0,'out-data':base64.b64encode(json.dumps({'nonce':check,'fixturePrincipal':'S-1-5-18'}).encode()).decode()},'qemu-started.json':{},'swtpm-started.json':{}}
        if resource:
            identity['resourcePreflightRefusal']=True
            state={'qemu-started.json':dict(before['qemu']),'swtpm-started.json':dict(before['swtpm'])}
            if resource_record and resource_record.startswith('qualification-'):
                resource_record='qualification-'+check+'.'+resource_record.removeprefix('qualification-')+'.json'
        if actor_change:before={**before,'qemu':{'pid':112,'startTicks':11}}
        calls=[]
        def require(ok,reason):
            if not ok:raise ValueError(reason)
        def save(name,value):
            if name in state:raise FileExistsError(name)
            state[name]=value;calls.append(name)
        if mode!='secure-resolve':
            state['secure-preadmission-closure-'+old+'.json']={'identity':identity,**before}
            if mode=='secure-continue-status':state['secure-continuation-'+old+'.intent.json']=identity
        class Boot:
            @staticmethod
            def read_text():return 'BOOT'
        namespace={'CONTEXT':{'hostBootId':'BOOT'},'RECOVERY':identity,'RECOVERY_MODE':mode,'SPEC':{'deploymentId':new},'SETUP':{},'pathlib':types.SimpleNamespace(Path=lambda _:Boot()),'os':types.SimpleNamespace(path=types.SimpleNamespace(lexists=lambda p:intent_exists or resource_record==Path(p).name)),'root':Path('/INERT'),'json':json,'uuid':uuid,'re':__import__('re'),'require':require,'chain':lambda:None,'observed':lambda:before,'qmp':lambda _:{'UUID':new},'read':lambda n:state[n],'save':save,'process':lambda _:None,'instance_intent':lambda:None,'closing':lambda:None,'owns':lambda *_:None}
        def secure(*args):
            calls.append('credential-effect'if not args[3]else'original-observation')
            if lost:raise ValueError('instance_lost_ack')
            return {'state':'secured-observed','operationId':new,'setupSecured':True,'productReady':False}
        namespace['secure_instance']=secure
        exec(compile(inspect.getsource(RECOVERY_SUBJECT._remote_run),'actual fixed remote runner','exec'),namespace)
        output=io.StringIO()
        with mock.patch('sys.stdout',output):namespace['_remote_run']()
        return json.loads(output.getvalue()),state,calls
    def test_real_remote_body_requires_exact_terminal_actor_and_absent_intent(self):
        result,state,calls=self.run_body();self.assertEqual('proven-unsubmitted',result['state']);self.assertEqual(1,len(calls))
        for kwargs in ({'terminal':{'exited':False}}, {'intent_exists':True},{'actor_change':True}):
            result,state,calls=self.run_body(**kwargs);self.assertEqual('unknown',result['state']);self.assertEqual([],calls)
    def test_remote_successor_fence_precedes_effect_and_status_has_no_effect(self):
        result,state,calls=self.run_body(mode='secure-continue',lost=True)
        self.assertEqual('unknown',result['state']);self.assertEqual('credential-effect',calls[-1]);self.assertTrue(calls[0].startswith('secure-continuation-'))
        result,state,calls=self.run_body(mode='secure-continue-status');self.assertEqual(['original-observation'],calls)
    def test_resource_refusal_resolution_needs_original_actors_and_no_effect_records(self):
        result,state,calls=self.run_body(resource=True)
        self.assertEqual('proven-unsubmitted',result['state']);self.assertEqual(1,len(calls))
        for kwargs in ({'intent_exists':True},{'actor_change':True},{'resource_record':'secure-media-ejected.json'},
                       {'resource_record':'secure.ps1'},{'resource_record':'qualification-intent'},
                       {'resource_record':'qualification-ack'},{'resource_record':'qualification-terminal'}):
            result,state,calls=self.run_body(resource=True,**kwargs)
            self.assertEqual('unknown',result['state']);self.assertEqual([],calls)

class ResourceCounterfactualTests(unittest.TestCase):
    def test_same_coordinator_and_native_oracles_fail_on_preserved_recovery(self):
        if not red_gate.red_required(self,RESOURCE_FIXTURE/'recovery.before.source'):return
        raw,_=resource_fixture();before=types.ModuleType('agent_tools._resource_recovery_before')
        before.__package__='agent_tools';before.__file__=str(RESOURCE_FIXTURE/'recovery.before.source')
        exec(compile(raw,before.__file__,'exec'),before.__dict__)
        result=unittest.TestResult()
        with mock.patch.dict(globals(),{'RECOVERY_SUBJECT':before}):
            SecureRecoveryTests('test_resource_refusal_uses_scoped_continuation_without_replaying_original').run(result)
            NativeResolutionBodyTests('test_resource_refusal_resolution_needs_original_actors_and_no_effect_records').run(result)
        self.assertEqual(result.testsRun,2)
        self.assertEqual((len(result.errors),len(result.failures)),(1,1))
        self.assertIn('secure_recovery_not_preadmission',result.errors[0][1])
        self.assertIn('proven-unsubmitted',result.failures[0][1])

def clone_context_fixture():
    raw=(CLONE_CONTEXT_FIXTURE/'recovery.before.source').read_bytes()
    context=(CLONE_CONTEXT_FIXTURE/'captured-original-context.json').read_bytes()
    provenance=(CLONE_CONTEXT_FIXTURE/'provenance.json').read_bytes()
    if hashlib.sha256(provenance).hexdigest()!='0978b960bb785bead0210fbbe30b097afa383e0a13474b4580f2b6cd7e8a89a1':
        raise ValueError('secure_clone_context_provenance_changed')
    metadata=json.loads(provenance)
    if hashlib.sha256(raw).hexdigest()!=metadata['beforeSha256'] or hashlib.sha256(context).hexdigest()!=metadata['contextSha256']:
        raise ValueError('secure_clone_context_fixture_changed')
    return raw,json.loads(context)

class CloneContextCounterfactualTests(unittest.TestCase):
    def test_same_context_oracles_fail_on_original_recovery(self):
        if not red_gate.red_required(self,CLONE_CONTEXT_FIXTURE/'recovery.before.source'):return
        raw,_=clone_context_fixture();before=types.ModuleType('agent_tools._clone_recovery_before')
        before.__package__='agent_tools';before.__file__=str(CLONE_CONTEXT_FIXTURE/'recovery.before.source')
        exec(compile(raw,before.__file__,'exec'),before.__dict__)
        result=unittest.TestResult()
        with mock.patch.dict(globals(),{'RECOVERY_SUBJECT':before}):
            SecureRecoveryTests('test_actual_captured_clone_context_survives_recovery_generation').run(result)
            SecureRecoveryTests('test_restricted_blank_context_survives_recovery_generation').run(result)
        self.assertEqual(result.testsRun,2);self.assertEqual(len(result.errors),2);self.assertEqual(result.failures,[])
        self.assertTrue(all('secure_recovery_mode' in error for _,error in result.errors))

if __name__=='__main__':unittest.main()
