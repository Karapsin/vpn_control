"""Source-derived audit framing and actual closing consumers. No Windows/native admission or cleanup claim."""
import ast,base64,copy,ctypes,hashlib,importlib.util,json,struct,sys,types,unittest
from pathlib import Path,PureWindowsPath
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
fixed=load(ROOT/'windows_tun_stages.py','_fixed_terminal_audit_stages')
# Beforeimage is a mechanical copy of the exact actual old closing consumer, not a rewritten predicate.
BEFORE=Path(__file__).with_name('fixtures')/'windows_tun_terminal_audit_closing.before.source'
namespace={};exec(compile(BEFORE.read_bytes(),str(BEFORE),'exec'),namespace);old_closing=namespace['closing']
OP='11111111-2222-4333-8444-555555555555';JOB='22222222-3333-4444-8555-666666666666';SCOPE='33333333-4444-4555-8666-777777777777';CONTROL='44444444-5555-4666-8777-888888888888';CACHE='55555555-6666-4777-8888-999999999999';RULE='resource-66666666-7777-4888-8999-aaaaaaaaaaaa.json'
SID='S-1-5-21-1-2-3-1000';ADMIN='S-1-5-21-1-2-3-500';STAGE='C:\\ProgramData\\vpn-control-vpn-'+JOB;WORKSPACE='C:\\Users\\recovery\\AppData\\Local\\VpnControlOrdinary-'+OP+'\\workspace'
STAMP='134368653065000030';ACTOR={'pid':123,'creationFileTime':int(STAMP),'sid':SID}
def i32(n):return struct.pack('<i',n)
def i64(n):return struct.pack('<q',n)
def text(v):return i32(-1)if v is None else i32(len(v.encode()))+v.encode()
def fixture(target_override=None):
 # Expected scope and resource declarations exist BEFORE constructing gate/receipt bytes.
 scope_raw=('{"schemaVersion":1,"scopeId":"'+SCOPE+'"}').encode()
 expected={'version':1,'jobId':JOB,'scopeId':SCOPE,'controllerId':CONTROL,'nativeOwner':ACTOR.copy(),
  'scopeRecord':{'path':WORKSPACE+'\\runtime-resource-scope.json','parentIdentity':'1'*24,'fileIdentity':'2'*24,'sizeBytes':len(scope_raw),'sha256':hashlib.sha256(scope_raw).hexdigest()},
  'resources':[{'id':CACHE,'kind':'CACHE'}], 'manifestNames':sorted(['sing-box.exe','config.json','received.json','runtime.log','cache.db','cache-'+CACHE+'.db','publication-'+CACHE+'.journal',RULE])}
 if target_override:expected['scopeRecord'].update(target_override)
 proof=expected['scopeRecord'];binding=i32(1)+b''.join(text(x)for x in (JOB,SCOPE,CONTROL))+i64(ACTOR['pid'])+i64(ACTOR['creationFileTime'])+text(SID)
 binding+=text(proof['path'])+text(proof['parentIdentity'])+text(proof['fileIdentity'])+i64(proof['sizeBytes'])+text(proof['sha256'])+i32(1)+text(CACHE)+text('CACHE')
 chain=bytes(32);gate=b''
 for row in (b'\x01\x00'+binding,b'\x03',b'\x02'):
  chain=hashlib.sha256(chain+row).digest();gate+=i32(len(row))+row+chain
 manifest=i32(1)+i32(len(expected['manifestNames']))+b''.join(text(n)+b'\x01'+i64(1)+b'x'*32 for n in expected['manifestNames'])
 payload=i32(3)+hashlib.sha256(binding).digest()+i32(len(manifest))+manifest+i32(1)+text(CACHE)+text('PUBLISHED');receipt=payload+hashlib.sha256(payload).digest()
 def snapshot(path,n,directory,size):
  return {'path':path,'nativeId':'0'*16+format(n,'032x'),'creationFileTime':STAMP,'lastWriteFileTime':STAMP,'attributes':0x10 if directory else 0x20,'sizeBytes':size,'links':1,'security':{'ownerSid':'S-1-5-32-544','sddl':'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'if directory else'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)'}}
 stage=snapshot(STAGE,1,True,4096);files={};entries=[]
 for n,(name,raw)in enumerate([('.admission',gate),('terminal-resource-receipt',receipt)],2):
  s=snapshot(STAGE+'\\'+name,n,False,len(raw));files[name]={'opening':s,'closing':copy.deepcopy(s),'named':copy.deepcopy(s),'firstBase64':base64.b64encode(raw).decode(),'firstEof':True,'secondEof':True,'equal':True,'secondComparedBytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
  entries.append({'name':name,'fileId':s['nativeId'][16:],'attributes':s['attributes'],'reparseTag':0,'sizeBytes':len(raw),'creationFileTime':STAMP,'lastWriteFileTime':STAMP})
 ready={'context':{'programData':'C:\\ProgramData','workspace':WORKSPACE,'ordinarySid':SID,'approvingAdminSid':ADMIN},'controllerId':CONTROL,
   'observations':{'ownerActor':ACTOR.copy(),'helperActor':{'pid':124,'creationFileTime':int(STAMP)+1},'runtimeActor':{'pid':125,'creationFileTime':int(STAMP)+2},
     'stage':{'path':STAGE,'terminalAuditExpected':{'schemaVersion':1,'stage':stage,'binding':expected}}}}
 off={'originalProcesses':[{'role':role,'pid':ready['observations'][role]['pid'],'creationFileTime':ready['observations'][role]['creationFileTime'],'originalHandleSignaled':True}for role in ('helperActor','runtimeActor')],
  'terminalAudit':{'schemaVersion':1,'openingStage':copy.deepcopy(stage),'closingStage':copy.deepcopy(stage),'namedStage':copy.deepcopy(stage),'files':files,'entriesBefore':entries,'entriesAfter':copy.deepcopy(entries),'ownHandlesClosed':True,'elapsedMs':10}}
 return ready,off
class Owner:
 def __init__(self,lease):self.tun_operation_leases=[lease];self.events=[]
 def event(self,name,value):self.events.append((name,copy.deepcopy(value)))
def lease():return {'finished':True,'offFinished':True,'inputs':{'variant':'resources-grant'},'baseline':{'brokers':[],'routes':[],'runtimes':[],'stages':[]}}
def found(stages=None):return {'brokers':[],'routes':[],'runtimes':[],'stages':[PureWindowsPath(STAGE).name]if stages is None else stages}
class AuditOracleTests(unittest.TestCase):
 def test_same_actual_old_closing_red_fixed_green_for_valid_audit_only(self):
  ready,off=fixture();proof=fixed.terminal_audit_proof(ready,off);a=lease();owner=Owner(a)
  old_closing.__globals__.update(require=fixed.require,settled=fixed.settled,census=lambda *_:found())
  with self.assertRaisesRegex(AssertionError,'^scoped-tun-scoped-state-left-behind$'):old_closing(owner,a,None)
  self.assertFalse(a.get('closed',False));self.assertEqual(owner.events,[])
  a['terminalAuditProof']=proof
  with mock.patch.object(fixed,'census',return_value=found()):result=fixed.closing(owner,a,None)
  self.assertTrue(a['closed']);self.assertEqual(result['stages'],[]);self.assertEqual(result['rawStages'],found()['stages']);self.assertEqual(owner.events[-1][0],'scoped-tun-closing-census')
 def test_failure_preassert_actual_old_red_fixed_green_same_reason(self):
  a=lease();owner=Owner(a);bad=found(['unknown-stage'])
  old_closing.__globals__.update(require=fixed.require,settled=fixed.settled,census=lambda *_:bad)
  with self.assertRaisesRegex(AssertionError,'^scoped-tun-scoped-state-left-behind$'):old_closing(owner,a,None)
  self.assertEqual(owner.events,[])
  with mock.patch.object(fixed,'census',return_value=bad):
   with self.assertRaisesRegex(AssertionError,'^scoped-tun-scoped-state-left-behind$'):fixed.closing(owner,a,None)
  self.assertEqual(owner.events,[('scoped-tun-closing-census-failure-observed',{'baseline':a['baseline'],'closing':bad,'predicate':'scoped-tun-scoped-state-left-behind','replayAllowed':False})]);self.assertFalse(a.get('closed',False))
 def test_all_other_conjuncts_and_unrelated_stage_remain_failures(self):
  for key,value in [('brokers',[7]),('routes',[['route','172.19.250.1']]),('runtimes',[8]),('stages',[PureWindowsPath(STAGE).name,'vpn-control-vpn-unrelated'])]:
   ready,off=fixture();a=lease();a['terminalAuditProof']=fixed.terminal_audit_proof(ready,off);owner=Owner(a);data=found();data[key]=value
   with self.subTest(key=key),mock.patch.object(fixed,'census',return_value=data):
    with self.assertRaisesRegex(AssertionError,'^scoped-tun-scoped-state-left-behind$'):fixed.closing(owner,a,None)
   self.assertEqual(owner.events[0][1]['closing']['rawStages'],data['stages']);self.assertFalse(a.get('closed',False))
 def test_payload_unknown_missing_or_duplicate_names_cannot_make_proof(self):
  for mode in ('payload','unknown','missing','duplicate','directory','reparse'):
   r,o=fixture();a=o['terminalAudit']
   if mode in ('payload','unknown'):a['entriesBefore'].append({**a['entriesBefore'][0],'name':'config.json'if mode=='payload'else'foreign'})
   elif mode=='missing':a['entriesBefore'].pop()
   elif mode=='duplicate':a['entriesBefore'][1]['name']='.admission'
   elif mode=='directory':a['files']['.admission']['opening']['attributes']|=0x10
   else:a['entriesBefore'][0]['reparseTag']=1
   a['entriesAfter']=copy.deepcopy(a['entriesBefore'])
   with self.subTest(mode=mode),self.assertRaises((ValueError,AssertionError)):fixed.terminal_audit_proof(r,o)
 def test_wrong_independent_binding_checksum_or_open_gate_cannot_make_proof(self):
  for mode in ('job','owner','controller','scope','target','resource','checksum','trailing','open'):
   r,o=fixture();binding=r['observations']['stage']['terminalAuditExpected']['binding'];f=o['terminalAudit']['files']['.admission']
   if mode=='job':binding['jobId']=SCOPE
   elif mode=='owner':binding['nativeOwner']['pid']+=1
   elif mode=='controller':binding['controllerId']=SCOPE
   elif mode=='scope':binding['scopeId']=JOB
   elif mode=='target':binding['scopeRecord']['fileIdentity']='f'*24
   elif mode=='resource':binding['resources'][0]['id']=SCOPE
   else:
    raw=bytearray(base64.b64decode(f['firstBase64']))
    if mode=='checksum':raw[-1]^=1
    elif mode=='trailing':raw+=b'x'
    else:raw=raw[:-74] # Remove commit/close records: initial admission remains open.
    f.update(firstBase64=base64.b64encode(raw).decode(),secondComparedBytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    for key in ('opening','closing','named'):f[key]['sizeBytes']=len(raw)
    for key in ('entriesBefore','entriesAfter'):o['terminalAudit'][key][0]['sizeBytes']=len(raw)
   with self.subTest(mode=mode),self.assertRaises((ValueError,AssertionError)):fixed.terminal_audit_proof(r,o)
 def test_changed_native_generation_acl_eof_and_close_never_make_proof(self):
  for mode in ('ready_id','ready_creation','off_id','file_id','named','acl','eof','closure','actor'):
   r,o=fixture();a=o['terminalAudit']
   if mode=='ready_id':r['observations']['stage']['terminalAuditExpected']['stage']['nativeId']='f'*48
   elif mode=='ready_creation':r['observations']['stage']['terminalAuditExpected']['stage']['creationFileTime']='1'
   elif mode=='off_id':a['closingStage']['nativeId']='f'*48
   elif mode=='file_id':a['entriesBefore'][0]['fileId']='f'*32;a['entriesAfter']=copy.deepcopy(a['entriesBefore'])
   elif mode=='named':a['files']['.admission']['named']['nativeId']='f'*48
   elif mode=='acl':a['openingStage']['security']['sddl']='O:BAD:P(A;OICI;FA;;;BU)'
   elif mode=='eof':a['files']['.admission']['secondEof']=False
   elif mode=='closure':a['ownHandlesClosed']=False
   else:o['originalProcesses'][0]['creationFileTime']+=1
   with self.subTest(mode=mode),self.assertRaises((ValueError,AssertionError)):fixed.terminal_audit_proof(r,o)
 def test_bare_boolean_or_dictionary_cannot_filter_and_baseline_not_excluded(self):
  a=lease();owner=Owner(a);r,o=fixture()
  for value in (True,{'metadataOnly':True,'stageName':PureWindowsPath(STAGE).name}):
   a['terminalAuditProof']=value
   with mock.patch.object(fixed,'census',return_value=found()),self.assertRaisesRegex(ValueError,'audit_census_requires_validated_proof'):fixed.closing(owner,a,None)
  a['terminalAuditProof']=fixed.terminal_audit_proof(r,o);a['baseline']['stages']=found()['stages']
  with mock.patch.object(fixed,'census',return_value=found()),self.assertRaisesRegex(ValueError,'audit_stage_was_in_baseline'):fixed.closing(owner,a,None)
 def test_no_mutable_expectation_keeps_original_semantics(self):
  r,o=fixture();r['observations']['stage'].pop('terminalAuditExpected');o['terminalAudit']=None;self.assertIsNone(fixed.terminal_audit_proof(r,o))
  o['terminalAudit']={}
  with self.assertRaisesRegex(ValueError,'audit_unexpected_without_ready'):fixed.terminal_audit_proof(r,o)
 def test_success_event_unchanged_no_failure_event_and_event_io_cannot_succeed(self):
  a=lease();owner=Owner(a)
  with mock.patch.object(fixed,'census',return_value=found([])):fixed.closing(owner,a,None)
  self.assertEqual(owner.events,[('scoped-tun-closing-census',{'baseline':a['baseline'],'closing':found([]),'replayAllowed':False})])
  a=lease();owner=Owner(a);owner.event=mock.Mock(side_effect=OSError('evidence unavailable'))
  with mock.patch.object(fixed,'census',return_value=found()),self.assertRaises(OSError):fixed.closing(owner,a,None)
  self.assertFalse(a.get('closed',False))
class ProtectedOffFrontierTests(unittest.TestCase):
 def test_real_off_file_acl_digest_source_and_actor_frontiers_before_proof(self):
  receipts=load(ROOT/'windows_public_updater/update_receipts.py','_real_audit_update_receipts')
  for mode in ('valid','acl','digest','source','actor','legacy','missing-audit'):
   ready,off=fixture();context={**ready['context'],'bootIdentifier':SCOPE,'ordinarySessionId':2};ready['context']=context
   source='1'*40;collector='2'*64;operation='88888888-1111-4222-8333-444444444444';request='99999999-1111-4222-8333-444444444444'
   off.update(schemaVersion=1,stage='off',ordinaryTaskOperationId=OP,productOperationId=operation,originRequestId=request,controllerId=CONTROL,context=context,collectorSourceSha256=collector,sourceSha=source)
   for row in off['originalProcesses']:row['times']={'creationFileTime':row['creationFileTime'],'exitFileTime':101}
   if mode=='source':off['sourceSha']='f'*40
   if mode=='actor':off['originalProcesses'][0]['pid']+=1
   if mode in ('legacy','missing-audit'):off['terminalAudit']=None
   raw=json.dumps(off,separators=(',',':')).encode();calls=[]
   class NativeFileBoundary:
    def __init__(self,owner,path):
     calls.append(('open',path));self.opening={'security':{'ownerSid':SID if mode=='acl'else'S-1-5-18','sddl':'O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)'}}
    def read(self,maximum):calls.append(('read',maximum));return raw
    def close(self):calls.append(('close',))
   a=lease();a.update(nativeReady=ready,offFinished=False,offRequested=True,offRequestedFileTime=100,sourceSha=source,accepted={'operationId':operation,'requestId':request},state={'workspace':PureWindowsPath(WORKSPACE),'identity':CONTROL},offTerminal={'code':'OK'})
   if mode=='legacy':a['inputs']['variant']='restart-grant';a['nativeReady']={'narrowLegacyReady':True}
   a['inputs'].update(programData='C:\\ProgramData',expectedApprovingAdminSid=ADMIN,collectorSourceSha256=collector)
   owner=Owner(a);owner.request={'operationId':OP,'sourceSha':source,'context':context,'workspace':WORKSPACE}
   record={'path':'C:\\ProgramData\\tun-evidence-'+OP+'\\off.json','sizeBytes':len(raw),'sha256':'f'*64 if mode=='digest'else hashlib.sha256(raw).hexdigest()}
   with self.subTest(mode=mode),mock.patch.object(receipts,'FileObservation',NativeFileBoundary):
    if mode=='legacy':
     before={'require':fixed.require,'read_native_record':fixed.read_native_record}
     archive=BEFORE.with_name('windows_tun_terminal_audit_legacy-off.before.source')
     exec(compile(archive.read_bytes(),str(archive),'exec'),before)
     with self.assertRaisesRegex(KeyError,'observations'):before['finish_off'](owner,a,record,receipts)
     self.assertFalse(a['offFinished']);self.assertNotIn('terminalAuditProof',a)
     fixed.finish_off(owner,a,record,receipts);self.assertIsNone(a['terminalAuditProof']);self.assertTrue(a['offFinished'])
     with mock.patch.object(fixed,'census',return_value=found()),self.assertRaisesRegex(AssertionError,'scoped-tun-scoped-state-left-behind'):fixed.closing(owner,a,None)
    elif mode=='valid':
     fixed.finish_off(owner,a,record,receipts);self.assertIsInstance(a['terminalAuditProof'],fixed._TerminalAuditProof);self.assertTrue(a['offFinished'])
    else:
     with self.assertRaises((ValueError,AssertionError)):fixed.finish_off(owner,a,record,receipts)
     self.assertNotIn('terminalAuditProof',a)
   self.assertEqual(calls[-1],('close',))
 def test_proof_storage_is_immutable(self):
  r,o=fixture();proof=fixed.terminal_audit_proof(r,o)
  with self.assertRaises((AttributeError,TypeError)):proof._raw=b'forged'
  with self.assertRaises(TypeError):proof[0]=b'forged'


class ClosedRoleEnrollmentTests(unittest.TestCase):
 def test_real_closed_contract_prefix_accepts_only_new_tun_role(self):
  contract=load(ROOT/'windows_system_collector/collector_contract.py','_actual_audit_collector_contract')
  tree=ast.parse((ROOT/'windows_system_collector/collector_contract.py').read_text());fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='validate')
  # The trace denies before first filePins phase: all real closed-role guards have executed, no native validation is simulated.
  stop=next(n.lineno for n in fn.body if isinstance(n,ast.Expr)and isinstance(n.value,ast.Call)and any(isinstance(k,ast.Subscript)and isinstance(k.slice,ast.Constant)and k.slice.value=='filePins'for k in ast.walk(n.value)))
  class BeforePins(RuntimeError):pass
  for scope,mode in [('tun','valid'),('tun','missing'),('tun','wrongsha'),('tun','alias'),('update','valid'),('update','extra')]:
   required={'schemaVersion','operationId','ordinaryTaskOperationId','scope','operationRoot','requestPath','context','pythonRuntime','filePins','directoryPins','treePins','modules','collectorRequest','rawStreamLimitBytes','ordinaryTask','closeHold'}
   r=dict.fromkeys(required);root='C:\\Users\\recovery\\system-collector-'+OP
   r.update(schemaVersion=1,operationId=OP,ordinaryTaskOperationId=OP,scope=scope,operationRoot=root,requestPath=root+'\\collector-request.json',context={'bootIdentifier':SCOPE,'machineGuid':JOB,'hardwareUuid':CONTROL,'ordinarySid':SID,'ordinarySessionId':2,'systemSessionId':0,'bootFileTimeUtc':STAMP})
   hashes={'contract':'a'*64,'worker':'b'*64};expected={**contract.FIXED,**hashes,'collector':contract.COLLECTORS[scope]}
   if scope=='tun':expected['audit']=contract.TUN_AUDIT_SHA
   r['modules']={role:{'path':root+'\\'+('windows_tun_stages.py'if role=='audit'else role+'.py'),'sha256':sha}for role,sha in expected.items()}
   if mode=='missing':r['modules'].pop('audit')
   if mode=='wrongsha':r['modules']['audit']['sha256']='0'*64
   if mode=='alias':r['modules']['audit']['path']=r['modules']['collector']['path']
   if mode=='extra':r['modules']['audit']={'path':root+'\\windows_tun_stages.py','sha256':contract.TUN_AUDIT_SHA}
   def trace(frame,event,arg):
    if event=='line'and frame.f_code is contract.validate.__code__ and frame.f_lineno==stop:raise BeforePins()
    return trace
   try:
    sys.settrace(trace)
    with self.subTest(scope=scope,mode=mode):
     if mode=='valid':
      with self.assertRaises(BeforePins):contract.validate(r,hashes)
     else:
      with self.assertRaisesRegex(ValueError,'collector-(?:fixed-source-roles|exact-source-audit|source-alias)'):contract.validate(r,hashes)
   finally:sys.settrace(None)
class KernelFunction:
 def __init__(self,call):self.call=call
 def __call__(self,*args):return self.call(*args)
class AuditKernelPeer:
 """Inert WinAPI boundary only. Actual ctypes caller/reader/parser execute; this is never native admission."""
 def __init__(self,native,mode='valid'):
  self.native=native;self.mode=mode;self.objects={};self.handles={};self.allocated={};self.calls=[];self.closed=[];self.counter=100;self.volume=0x0102030405060708
  dirs=['C:\\','C:\\ProgramData',STAGE,'C:\\Users','C:\\Users\\recovery','C:\\Users\\recovery\\AppData','C:\\Users\\recovery\\AppData\\Local',str(PureWindowsPath(WORKSPACE).parent),WORKSPACE]
  for path in dirs:self.add(path,True,b'')
  scope=WORKSPACE+'\\runtime-resource-scope.json';self.add(scope,False,('{"schemaVersion":1,"scopeId":"'+SCOPE+'"}').encode(),SID)
  # JnaWindowsInstallNative.createExportPartial protects this leaf for the ordinary SID alone.
  self.objects[scope.casefold()]['sddl']=f'O:{SID}D:P(A;;FA;;;{SID})'
  self.principal='S-1-5-18';self.elevation=1;self.scope_opens=[]
  self.owner=types.SimpleNamespace(guard=lambda:None,guard_context=lambda:None,event=lambda *_:None,
   native=types.SimpleNamespace(token=lambda:{'sid':self.principal,'elevation':self.elevation}))
  self.ready,self.off=fixture({'parentIdentity':self.legacy(WORKSPACE),'fileIdentity':self.legacy(scope)})
  for name,item in self.off['terminalAudit']['files'].items():self.add(STAGE+'\\'+name,False,base64.b64decode(item['firstBase64']))
  self.k=types.SimpleNamespace();self.a=types.SimpleNamespace();self.n=types.SimpleNamespace()
  methods={'CreateFileW':self.create,'CloseHandle':self.close,'GetFileInformationByHandle':self.info,'GetFileInformationByHandleEx':self.infoex,'GetFinalPathNameByHandleW':self.final,'GetFileType':lambda *_:1,'ReadFile':self.read,'SetFilePointerEx':self.seek,'LocalFree':self.free}
  for name,call in methods.items():setattr(self.k,name,KernelFunction(call))
  for name,call in {'GetSecurityInfo':self.security,'ConvertSecurityDescriptorToStringSecurityDescriptorW':self.sddl,'ConvertSidToStringSidW':self.sid}.items():setattr(self.a,name,KernelFunction(call))
  self.n.NtCreateFile=KernelFunction(self.ntopen)
 def add(self,path,directory,raw,sid='S-1-5-32-544'):
  self.objects[path.casefold()]={'path':path,'directory':directory,'raw':raw,'sid':sid,'id':len(self.objects)+1,'sddl':'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'if directory else'O:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)'}
 def legacy(self,path):o=self.objects[path.casefold()];return format(self.volume&0xffffffff,'08x')+format(o['id'],'016x')
 def dll(self,name,**kwargs):return {'kernel32':self.k,'advapi32':self.a,'ntdll':self.n}[name]
 def open(self,path,access,share):
  assert share==7;self.calls.append(('open',path,access,share));self.counter+=1;self.handles[self.counter]={'object':self.objects[path.casefold()],'position':0,'pass':0};return self.counter
 def create(self,path,access,share,security,disposition,flags,template):
  assert path=='C:\\'and access==0x120081 and disposition==3 and flags==0x02200000;return self.open(path,access,share)
 def ntopen(self,out,access,attrs,io,alloc,fileattrs,share,disposition,options,ea,ealen):
  oa=attrs._obj;assert oa.Length==48 and oa.Attributes==0x1040 and not oa.SecurityDescriptor and not oa.SecurityQualityOfService
  text=ctypes.cast(oa.ObjectName,ctypes.POINTER(self.native._AuditApi.US)).contents;name=ctypes.wstring_at(text.Buffer,text.Length//2)
  path=str(PureWindowsPath(self.handles[oa.RootDirectory]['object']['path'])/name);directory=bool(options&1)
  assert access==(0x120081 if directory else 0x80120080)and share==7 and disposition==1 and options==(0x200021 if directory else 0x200060)
  if name.casefold()=='runtime-resource-scope.json':
   self.scope_opens.append(self.principal)
   if self.principal!=SID:
    out._obj.value=None
    return -1073741790  # STATUS_ACCESS_DENIED
  if self.mode in ('open-denied','ambiguous-open')and name=='terminal-resource-receipt':out._obj.value=99999 if self.mode=='ambiguous-open'else None;return -1
  out._obj.value=self.open(path,access,share)
  if self.mode=='scope-replaced'and name=='runtime-resource-scope.json'and len(self.scope_opens)==2:
   handle=self.handles[out._obj.value]
   handle['object']={**handle['object'],'id':999}  # Identical bytes under a different file identity.
  return 0
 def close(self,handle):
  assert handle in self.handles and handle not in self.closed;self.closed.append(handle)
  if self.mode=='close-unknown'and self.handles[handle]['object']['path'].endswith('\\.admission'):return 0
  return 1
 def info(self,h,row):
  o=self.handles[h]['object'];stamp=int(STAMP)
  values=[0x10 if o['directory'] else 0x20,stamp&0xffffffff,stamp>>32,0,0,stamp&0xffffffff,stamp>>32,self.volume&0xffffffff,0,4096 if o['directory']else len(o['raw']),1,o['id']>>32,o['id']&0xffffffff]
  for i,v in enumerate(values):row[i]=v
  return 1
 def identity(self,o):return struct.pack('<Q',self.volume)+o['id'].to_bytes(16,'little')
 def infoex(self,h,kind,buffer,size):
  o=self.handles[h]['object']
  if kind==18:assert size==24;ctypes.memmove(buffer,self.identity(o),24);return 1
  assert o['path']==STAGE and kind in (19,20)and size==4096
  if kind==19:ctypes.set_errno(18);self.last_error=18;return 0
  names=['.admission','terminal-resource-receipt']+(['config.json']if self.mode=='payload'else[]);data=bytearray()
  for i,name in enumerate(sorted(names)):
   item=self.objects.get((STAGE+'\\'+name).casefold(),{'id':99,'raw':b'payload'});encoded=name.encode('utf-16-le');width=(88+len(encoded)+7)//8*8;row=bytearray(width)
   struct.pack_into('<I',row,0,width if i<len(names)-1 else 0)
   for at in (8,24):struct.pack_into('<Q',row,at,int(STAMP))
   struct.pack_into('<q',row,40,len(item['raw']));struct.pack_into('<I',row,56,0x20);struct.pack_into('<I',row,60,len(encoded));row[72:88]=item['id'].to_bytes(16,'little');row[88:88+len(encoded)]=encoded;data.extend(row)
  ctypes.memmove(buffer,bytes(data),len(data));return 1
 def final(self,h,out,size,flags):out.value='\\\\?\\'+self.handles[h]['object']['path'];return len(out.value)
 def read(self,h,buffer,size,count,overlapped):
  assert size==1024 and overlapped is None;state=self.handles[h];data=state['object']['raw'];part=data[state['position']:state['position']+size]
  if self.mode=='changed-read'and state['pass']and state['object']['path'].endswith('\\.admission')and part:part=bytes([part[0]^1])+part[1:]
  state['position']+=len(part);ctypes.memmove(buffer,part,len(part));count._obj.value=len(part);self.calls.append(('read',state['object']['path'],len(part)));return 1
 def seek(self,h,offset,pos,method):assert offset==0 and method==0;self.handles[h]['position']=0;self.handles[h]['pass']+=1;pos._obj.value=0;return 1
 def allocate(self,value):
  buffer=ctypes.create_unicode_buffer(value);pointer=ctypes.addressof(buffer);self.allocated[pointer]=buffer;return pointer
 def security(self,h,kind,flags,owner,group,dacl,sacl,sd):
  assert kind==1 and flags==5;p=self.allocate(str(h));sd._obj.value=p;owner._obj.value=p;return 0
 def sddl(self,sd,rev,flags,out,count):
  h=int(ctypes.wstring_at(sd));value=self.handles[h]['object']['sddl'];out._obj.value=self.allocate(value);count._obj.value=len(value)+1;return 1
 def sid(self,owner,out):h=int(ctypes.wstring_at(owner));out._obj.value=self.allocate(self.handles[h]['object']['sid']);return 1
 def free(self,p):assert p.value in self.allocated;self.allocated.pop(p.value);return None


class NativeArgumentAndClosureTests(unittest.TestCase):
 def test_actual_native_argument_reader_and_closure_with_inert_kernel(self):
  native=load(ROOT/'windows_tun_native_observer.py','_actual_audit_native_observer')
  for mode in ('valid','payload','open-denied','ambiguous-open','changed-read','close-unknown'):
   peer=AuditKernelPeer(native,mode);owner=peer.owner
   request={'runtimeImagePath':STAGE+'\\sing-box.exe','ordinaryTaskOperationId':OP,'controllerId':CONTROL,'ownerActor':ACTOR,
     'context':{'programData':'C:\\ProgramData','workspace':WORKSPACE,'ordinarySid':SID,'approvingAdminSid':ADMIN}}
   observed={'cache':{'enabled':True,'path':STAGE+'\\cache-'+CACHE+'.db'},'ruleSets':[{'path':STAGE+'\\'+RULE}]}
   if mode=='valid':
    before=BEFORE.parent/'windows_tun_terminal_audit_qualification/native-observer.proposed.source'
    raw=before.read_bytes()
    self.assertEqual(hashlib.sha256(raw).hexdigest(),'08c6d2b781b71028c48e6380aefa6fe2a8acda360e8130db3ea8c587e42f85d9')
    old=types.ModuleType('_private_scope_before')
    exec(compile(raw,str(before),'exec'),vars(old))
    denied=AuditKernelPeer(old)
    with mock.patch.object(old.os,'name','nt'),mock.patch.object(old.ctypes,'WinDLL',denied.dll,create=True):
     with self.assertRaisesRegex(ValueError,'tun-audit-relative-open'):
      old._TerminalAuditCustody(request,denied.owner,fixed,observed)
    self.assertEqual(denied.scope_opens,['S-1-5-18'])
    self.assertEqual(set(denied.handles),set(denied.closed))
   with self.subTest(mode=mode),mock.patch.object(native.os,'name','nt'),mock.patch.object(native.ctypes,'WinDLL',peer.dll,create=True),mock.patch.object(native.ctypes,'get_last_error',lambda:getattr(peer,'last_error',0),create=True):
    binding=peer.ready['observations']['stage']['terminalAuditExpected']['binding']
    peer.principal,peer.elevation=SID,0
    captured=native.capture_scope(owner,WORKSPACE,OP,SID)
    self.assertEqual(captured,{key:binding[key]for key in ('scopeId','scopeRecord')})
    self.assertEqual(peer.scope_opens,[SID,SID])
    self.assertEqual(set(peer.handles),set(peer.closed))
    self.assertEqual(peer.allocated,{})
    peer.principal,peer.elevation='S-1-5-18',1
    request['scopeObservation']=json.loads(json.dumps(captured))
    audit=native._TerminalAuditCustody(request,owner,fixed,observed)
    # The independently captured original scope expectation must precede ALL terminal metadata opens/reads.
    self.assertEqual(audit.ready['binding'],peer.ready['observations']['stage']['terminalAuditExpected']['binding'])
    self.assertFalse(any(x[1].endswith('\\.admission')or x[1].endswith('\\terminal-resource-receipt')for x in peer.calls if x[0]=='open'))
    if mode in ('open-denied','ambiguous-open','changed-read','close-unknown'):
     with self.assertRaises(ValueError):audit.finish()
     if mode=='changed-read':self.assertIn('changedChunkBase64',audit.partial['off']['files']['.admission'])
    else:
     off=copy.deepcopy(peer.off);off['terminalAudit']=audit.finish();ready=copy.deepcopy(peer.ready);ready['observations']['stage']['terminalAuditExpected']=audit.ready
     if mode=='valid':self.assertIsInstance(fixed.terminal_audit_proof(ready,off),fixed._TerminalAuditProof)
     else:
      with self.assertRaises(ValueError):fixed.terminal_audit_proof(ready,off)
    self.assertEqual(set(peer.handles),set(peer.closed));self.assertNotIn(99999,peer.closed);self.assertEqual(peer.allocated,{})
    self.assertEqual(peer.scope_opens,[SID,SID])  # SYSTEM never attempts the private open, even on failure.
    files={path for kind,path,*_ in peer.calls if kind=='open'and not peer.objects[path.casefold()]['directory']}
    self.assertEqual(files-{WORKSPACE+'\\runtime-resource-scope.json'}, {STAGE+'\\.admission',STAGE+'\\terminal-resource-receipt'}if mode not in ('open-denied','ambiguous-open')else{STAGE+'\\.admission'})
 def test_scope_capture_requires_ordinary_owner_before_native_open(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_capture_principal')
  for sid,elevation in ((ADMIN,0),(SID,1),('S-1-5-18',1)):
   peer=AuditKernelPeer(native);peer.principal,peer.elevation=sid,elevation
   with self.subTest(sid=sid,elevation=elevation),mock.patch.object(native.os,'name','nt'),mock.patch.object(native.ctypes,'WinDLL',peer.dll,create=True):
    with self.assertRaisesRegex(ValueError,'tun-audit-ordinary-scope-token'):native.capture_scope(peer.owner,WORKSPACE,OP,SID)
    self.assertEqual(peer.calls,[])
    self.assertEqual(peer.scope_opens,[])
 def test_scope_capture_rejects_another_operation_owner_or_replaced_file(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_capture_namespace')
  for mode,reason in (('foreign-task','owned-workspace'),('foreign-owner','original-scope-record'),('scope-replaced','ready-scope-namespace')):
   peer=AuditKernelPeer(native,mode);peer.principal,peer.elevation=SID,0
   if mode=='foreign-owner':peer.objects[(WORKSPACE+'\\runtime-resource-scope.json').casefold()]['sid']=ADMIN
   with self.subTest(mode=mode),mock.patch.object(native.os,'name','nt'),mock.patch.object(native.ctypes,'WinDLL',peer.dll,create=True):
    with self.assertRaisesRegex(ValueError,'tun-audit-'+reason):
     native.capture_scope(peer.owner,WORKSPACE,JOB if mode=='foreign-task'else OP,SID)
    self.assertEqual(set(peer.handles),set(peer.closed))
    self.assertEqual(peer.allocated,{})
 def test_system_invalid_observation_never_falls_back_to_opening_private_scope(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_missing_ordinary_observation')
  peer=AuditKernelPeer(native)
  request={'runtimeImagePath':STAGE+'\\sing-box.exe','ordinaryTaskOperationId':OP,'controllerId':CONTROL,'ownerActor':ACTOR,
    'context':{'programData':'C:\\ProgramData','workspace':WORKSPACE,'ordinarySid':SID,'approvingAdminSid':ADMIN}}
  observed={'cache':{'enabled':True,'path':STAGE+'\\cache-'+CACHE+'.db'},'ruleSets':[{'path':STAGE+'\\'+RULE}]}
  binding=peer.ready['observations']['stage']['terminalAuditExpected']['binding']
  for field,value in (('absent',None),('path',binding['scopeRecord']['path'].replace(OP,JOB)),('sha256','0'*64),
                      ('scopeId',JOB),('parentIdentity','0'*23),('fileIdentity','1'*25),('sizeBytes',True),('extra',0)):
   if field!='absent':
    proof={key:copy.deepcopy(binding[key])for key in ('scopeId','scopeRecord')}
    if field=='scopeId':proof[field]=value
    else:proof['scopeRecord'][field]=value
    request['scopeObservation']=proof
   with self.subTest(field=field),mock.patch.object(native.os,'name','nt'),mock.patch.object(native.ctypes,'WinDLL',peer.dll,create=True):
    with self.assertRaisesRegex(ValueError,'tun-audit-ordinary-scope-proof'):
     native._TerminalAuditCustody(request,peer.owner,fixed,observed)
    self.assertEqual(peer.scope_opens,[])
    self.assertEqual(peer.calls,[])
 def test_new_ctypes_abi_layout_is_mathematical_only_not_native_qualification(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_layout_only')
  self.assertEqual(ctypes.sizeof(native._AuditApi.US),16);self.assertEqual(native._AuditApi.US.Buffer.offset,8)
  self.assertEqual(ctypes.sizeof(native._AuditApi.OA),48);self.assertEqual(native._AuditApi.OA.RootDirectory.offset,8);self.assertEqual(native._AuditApi.OA.ObjectName.offset,16);self.assertEqual(native._AuditApi.OA.Attributes.offset,24);self.assertEqual(native._AuditApi.OA.SecurityDescriptor.offset,32);self.assertEqual(native._AuditApi.OA.SecurityQualityOfService.offset,40);self.assertEqual(ctypes.sizeof(native._AuditApi.IO),16)
class BootstrapCompositionSourceTests(unittest.TestCase):
 def test_fixed_tun_role_count_is_scope_joined_and_existing_update_count_unchanged(self):
  template=(ROOT/'windows_system_collector/system_bootstrap_template.ps1').read_text()
  guard="$requiredRoleCount=if($r.scope -ceq 'tun-seed'){11}elseif($r.scope -ceq 'tun'){10}else{9}"
  self.assertIn(guard,template)
  self.assertIn("if(@($r.modules.PSObject.Properties).Count -ne $requiredRoleCount){throw 'SC_FIXED_SOURCE_ROLE_COUNT'}",template)
  self.assertIn("$r.scope -cne '@@SCOPE@@'",template)
  self.assertIn("if($record.sha256 -cne $property.Value){throw 'SC_FIXED_SOURCE_DIGEST'}",template)
  self.assertIn("if($source.Count -ne 1){throw 'SC_FIXED_SOURCE_NATIVE_PIN'}",template)
  self.assertEqual(template.count('@@MODULES_BASE64@@'),1)
class DriverExecutingPinTests(unittest.TestCase):
 def test_real_hold_collector_hash_join_old_red_fixed_green(self):
  protocol=load(ROOT/'windows_system_collector/hold_protocol.py','_audit_hold_current');before=Path(__file__).with_name('fixtures')/'windows_tun_audit_hold_collector.before.source';old=vars(protocol).copy();exec(compile(before.read_bytes(),str(before),'exec'),old)
  value={'schemaVersion':1,'collectorOperationId':SCOPE,'collectorRoot':'C:\\ProgramData\\VpnControlOrdinaryTask-'+OP+'\\system-collector-'+SCOPE,'scope':'tun','stage':'off','sourceSha':'a'*40,'systemContractSourceSha256':hashlib.sha256((ROOT/'windows_system_collector/collector_contract.py').read_bytes()).hexdigest(),'systemWorkerSourceSha256':hashlib.sha256((ROOT/'windows_system_collector/system_collector_worker.py').read_bytes()).hexdigest(),'collectorSourceSha256':hashlib.sha256((ROOT/'windows_tun_native_observer.py').read_bytes()).hexdigest(),'receiptsPath':'C:\\owned\\update_receipts.py'}
  with self.assertRaisesRegex(ValueError,'^hold-fixed-collector-source$'):old['validate_inputs'](value,ordinary_task_operation_id=OP)
  self.assertEqual(protocol.validate_inputs(value,ordinary_task_operation_id=OP),value)
 def test_real_task_planner_old_pin_red_current_physical_source_green(self):
  task=load(ROOT/'windows_ordinary_task.py','_audit_task_current')
  fixtures=Path(__file__).with_name('fixtures');scope={'task':task,'ROOT':ROOT.parent,'Path':Path,'PureWindowsPath':PureWindowsPath,'hashlib':hashlib}
  data=fixtures/'windows_tun_audit_task_data.source';exec(compile(data.read_bytes(),str(data),'exec'),scope)
  common,inputs=scope['request'](None,'windows-proxy-lifecycle')
  old=vars(task).copy();before=fixtures/'windows_tun_audit_task_driver.before.source';exec(compile(before.read_bytes(),str(before),'exec'),old)
  with self.assertRaisesRegex(ValueError,'^dedicated-fixed-reviewed-source-roles$'):old['worker_request'](common,'windows-proxy-lifecycle',**inputs)
  self.assertEqual(task.worker_request(common,'windows-proxy-lifecycle',**inputs)['action'],'windows-proxy-lifecycle')
 def test_real_hold_source_prefix_stale_red_fixed_denied_module_frontier_green(self):
  driver=load(ROOT/'windows_ordinary_dedicated_driver.py','_audit_hold_driver');fixture=Path(__file__).with_name('fixtures')/'windows_tun_audit_driver_pins.before.source';old={'hashlib':hashlib,'PureWindowsPath':PureWindowsPath,'re':__import__('re'),'__file__':driver.__file__};exec(compile(fixture.read_bytes(),str(fixture),'exec'),old)
  roles={'windows_system_collector/hold_protocol.py':(ROOT/'windows_system_collector/hold_protocol.py').read_bytes(),'windows_system_collector/caller_hold.py':(ROOT/'windows_system_collector/caller_hold.py').read_bytes(),'windows_public_updater/update_receipts.py':(ROOT/'windows_public_updater/update_receipts.py').read_bytes()}
  class Pin:
   directory=False
   def __init__(self,raw):self.raw=raw;self.record={'sha256':hashlib.sha256(raw).hexdigest(),'nativeIdentity':{'sizeBytes':len(raw)}}
   def digest(self,verify,maximum):assert verify and len(self.raw)<=maximum;return self.raw
  owner=types.SimpleNamespace(by_path={str(PureWindowsPath(driver.__file__).parent/rel).casefold():Pin(raw)for rel,raw in roles.items()});inputs={'variant':'resources-grant'}
  with self.assertRaisesRegex(ValueError,'^dedicated-reviewed-source-pin$'):old['tun_hold'](owner,inputs,None)
  class Frontier(BaseException):pass
  func=driver.tun_hold;node=next(x for x in ast.parse((ROOT/'windows_ordinary_dedicated_driver.py').read_bytes()).body if isinstance(x,ast.FunctionDef)and x.name=='tun_hold');line=next(x.lineno for x in node.body if isinstance(x,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='protocol'for t in x.targets))
  def trace(frame,event,arg):
   if frame.f_code is func.__code__ and event=='line'and frame.f_lineno==line:raise Frontier()
   return trace
  saved=sys.gettrace()
  try:
   sys.settrace(trace)
   with self.assertRaises(Frontier):func(owner,inputs,None)
  finally:sys.settrace(saved)
 def test_real_lifecycle_inputs_module_roles_before_red_fixed_frontier_green(self):
  driver=load(ROOT/'windows_ordinary_dedicated_driver.py','_audit_current_dedicated_driver')
  before=Path(__file__).with_name('fixtures')/'windows_tun_audit_driver_pins.before.source'
  old={'hashlib':hashlib,'PureWindowsPath':PureWindowsPath,'re':__import__('re')};exec(compile(before.read_bytes(),str(before),'exec'),old)
  raw_roles={'runtime':(ROOT/'windows_lifecycle_runtime_stages.py').read_bytes(),'observer':(ROOT.parent/'scripts/windows_broker_fixture_observer.py').read_bytes(),'tun':(ROOT/'windows_tun_stages.py').read_bytes(),'reserved':(ROOT/'windows_tun_reserved_cases.py').read_bytes()}
  class Pin:
   directory=False
   def __init__(self,raw):self.raw=raw;self.record={'sha256':hashlib.sha256(raw).hexdigest(),'nativeIdentity':{'sizeBytes':len(raw)}}
   def digest(self,verify,maximum):assert verify and len(self.raw)<=maximum;return self.raw
  paths={role:'C:\\owned-source\\'+role+'.py'for role in raw_roles};owner=types.SimpleNamespace(by_path={str(PureWindowsPath(paths[k])).casefold():Pin(v)for k,v in raw_roles.items()},operation=OP)
  value={'schemaVersion':1,'variant':'resources-grant','sourceSha':'a'*40,'modules':paths,'runtime':{},'gui':None,'tun':{'variant':'resources-grant'}}
  with self.assertRaisesRegex(ValueError,'^dedicated-reviewed-source-pin$'):old['lifecycle_inputs'](owner,value)
  class Frontier(BaseException):pass
  func=driver.lifecycle_inputs;tree=ast.parse((ROOT/'windows_ordinary_dedicated_driver.py').read_bytes());node=next(x for x in tree.body if isinstance(x,ast.FunctionDef)and x.name=='lifecycle_inputs');line=next(x.lineno for x in node.body if isinstance(x,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='runtime_inputs'for t in x.targets))
  def trace(frame,event,arg):
   if frame.f_code is func.__code__ and event=='line'and frame.f_lineno==line:raise Frontier()
   return trace
  saved=sys.gettrace()
  try:
   sys.settrace(trace)
   with self.assertRaises(Frontier):func(owner,value)
  finally:sys.settrace(saved)
  # The real source guard still rejects a false digest, changed bytes, missing and aliased roles.
  for mode in ('digest','bytes','missing','alias'):
   bad=copy.deepcopy(value);pins=dict(owner.by_path)
   if mode=='digest':
    pin=Pin(raw_roles['reserved']);pin.record['sha256']='0'*64;pins[str(PureWindowsPath(paths['reserved'])).casefold()]=pin
   elif mode=='bytes':
    pin=Pin(raw_roles['reserved']);pin.raw+=b'changed';pins[str(PureWindowsPath(paths['reserved'])).casefold()]=pin
   elif mode=='missing':bad['modules'].pop('reserved')
   else:bad['modules']['reserved']=bad['modules']['tun']
   with self.subTest(mode=mode),self.assertRaises(ValueError):func(types.SimpleNamespace(by_path=pins),bad)

class PerQueryContextGateTests(unittest.TestCase):
 def exercise(self,api_type,method='snapshot',deny_before=None,enforce=True,expired=False):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_query_gate_native');peer=AuditKernelPeer(native)
  state={'permit':False,'queries':[],'cleanup':[],'enabled':False}
  class Refused(ValueError):pass
  def guard():
   if state['enabled']and deny_before is not None and len(state['queries'])+1>=deny_before:raise Refused('context-refused')
   state['permit']=True
  names={'CreateFileW','NtCreateFile','GetFileInformationByHandle','GetFileInformationByHandleEx','GetFinalPathNameByHandleW','GetFileType','ReadFile','SetFilePointerEx','GetSecurityInfo','ConvertSecurityDescriptorToStringSecurityDescriptorW','ConvertSidToStringSidW'}
  for dll in (peer.k,peer.n,peer.a):
   for name,original in list(vars(dll).items()):
    if name in names:
     def query(*args,_name=name,_original=original):
      if state['enabled']:
       if enforce and not state['permit']:raise AssertionError('query-without-fresh-context:'+_name)
       state['queries'].append(_name)
      state['permit']=False;return _original(*args)
     setattr(dll,name,KernelFunction(query))
  with mock.patch.object(native.os,'name','nt'),mock.patch.object(native.ctypes,'WinDLL',peer.dll,create=True):
   api=api_type(types.SimpleNamespace(guard_context=guard));root=api.root();state['permit']=False;state['enabled']=True
   if expired:api.end=native.time.monotonic()-1
   try:getattr(api,method)(root['handle']if method=='security'else root)
   finally:api.close();self.assertEqual(set(peer.handles),set(peer.closed));self.assertEqual(peer.allocated,{})
  return state
 def test_actual_v1_queries_red_fixed_query_sequence_green(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_query_fixed');before=Path(__file__).with_name('fixtures')/'windows_tun_audit_query_guard.before.source'
  scope={'ctypes':ctypes,'os':native.os,'time':native.time,'require':native.require,'PureWindowsPath':PureWindowsPath,'struct':struct,'json':json,'base64':base64,'hashlib':hashlib};exec(compile(before.read_bytes(),str(before),'exec'),scope)
  for method in ('info','legacy','security','snapshot'):
   with self.subTest(method=method):
    with self.assertRaisesRegex(AssertionError,'query-without-fresh-context:'):self.exercise(scope['_AuditApi'],method)
    self.assertTrue(self.exercise(native._AuditApi,method)['queries'])
 def test_refusal_before_each_native_snapshot_query_keeps_own_cleanup_unconditional(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_query_refusal');sequence=self.exercise(native._AuditApi)['queries'];self.assertEqual(len(sequence),7)
  for index in range(1,len(sequence)+1):
   with self.subTest(beforeQuery=index),self.assertRaisesRegex(ValueError,'context-refused'):self.exercise(native._AuditApi,deny_before=index)
 def test_direct_queries_v1_ignores_expired_budget_fixed_refuses_and_still_closes(self):
  native=load(ROOT/'windows_tun_native_observer.py','_audit_expired_budget');before=Path(__file__).with_name('fixtures')/'windows_tun_audit_query_guard.before.source'
  scope={'ctypes':ctypes,'os':native.os,'time':native.time,'require':native.require,'PureWindowsPath':PureWindowsPath,'struct':struct,'json':json,'base64':base64,'hashlib':hashlib};exec(compile(before.read_bytes(),str(before),'exec'),scope)
  for method in ('info','legacy','security'):
   with self.subTest(method=method):
    self.assertTrue(self.exercise(scope['_AuditApi'],method,enforce=False,expired=True)['queries'])
    with self.assertRaisesRegex(ValueError,'tun-audit-deadline'):self.exercise(native._AuditApi,method,expired=True)

if __name__=='__main__':unittest.main(verbosity=2)
