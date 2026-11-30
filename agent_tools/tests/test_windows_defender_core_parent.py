"""Whole Defender census replay; missing native service/signature facts are synthetic."""
import ast,hashlib,json,os,re,shutil,subprocess,tempfile,types,unittest
from pathlib import Path
from agent_tools import readiness_windows_idle as idle,readiness_windows_processes as processes
BEFORE_SHA='6a3e5402ac952f6ed2d9b310cc0aecf9cb9a3c1d39d34c8f2ced16e68ab7767f'
FIXED_SHA='13ae54fe3f0b507bba488247bfc960bebd43d629801bdc5de9e10c5d35b98ca3'
FIXTURE=Path(__file__).parent/'fixtures/windows_defender_core_parent'

def runtime_source():
 # Qualification BEFORE-only hash gate consciously retired for functional CI.
 # Current source and loaded bindings must agree; actual roles supply GREEN.
 raw=Path(processes.__file__).read_bytes()
 values={n.targets[0].id:ast.literal_eval(n.value)for n in ast.parse(raw).body if isinstance(n,ast.Assign)and getattr(n.targets[0],'id','')in {'NATIVE','_ROLES'}}
 if processes.NATIVE!=values['NATIVE']or processes._ROLES!=values['_ROLES']:raise ValueError('defender_core_loaded_source_changed')
 return raw

def original():
 runtime_source()
 index=json.loads((FIXTURE/'provenance.json').read_bytes());values={}
 for name,row in index['files'].items():
  raw=(FIXTURE/name).read_bytes()
  if hashlib.sha256(raw).hexdigest()!=row['sha256']:raise ValueError('defender_core_fixture_changed')
 raw=(FIXTURE/'processes.before.source').read_bytes()
 if hashlib.sha256(raw).hexdigest()!=BEFORE_SHA:raise ValueError('defender_core_before_fixture_changed')
 for n in ast.parse(raw).body:
  if isinstance(n,ast.Assign)and getattr(n.targets[0],'id','')in {'NATIVE','_ROLES'}:values[n.targets[0].id]=ast.literal_eval(n.value)
 return raw,values

def proposed_fixed_data():
 # Parse only authenticated literal data; never import/exec the proposed module.
 original()
 raw=(FIXTURE/'processes.proposed-fixed.source').read_bytes()
 if hashlib.sha256(raw).hexdigest()!=FIXED_SHA:raise ValueError('defender_core_fixed_fixture_changed')
 values={n.targets[0].id:ast.literal_eval(n.value)for n in ast.parse(raw).body if isinstance(n,ast.Assign)and getattr(n.targets[0],'id','')in {'NATIVE','_ROLES'}}
 return raw,values

def functions(roles):
 starts=list(re.finditer(r'^function ([A-Za-z0-9-]+)\(',roles,re.M));return {m[1]:roles[m.start():starts[i+1].start()if i+1<len(starts)else len(roles)]for i,m in enumerate(starts)}

def controlled_native():
 source=processes.NATIVE
 replacements={
 '[DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);':r'''public static string Case="healthy";public static int Opens=0,Closes=0;public static System.Collections.Generic.Dictionary<uint,int> Reads=new System.Collections.Generic.Dictionary<uint,int>();static IntPtr OpenProcess(uint access,bool inherit,uint pid){Opens++;Reads[pid]=Reads.ContainsKey(pid)?Reads[pid]+1:1;return new IntPtr(pid);}
 static string PathOf(uint pid){string leaf=pid==900?"DefenderAiPlatformHost.exe":pid==61?"MsMpEng.exe":pid==888?"services.exe":"MpDefenderCoreService.exe";string root=pid==888?Environment.GetEnvironmentVariable("SystemRoot")+@"\System32\":Environment.GetEnvironmentVariable("ProgramData")+@"\Microsoft\Windows Defender\Platform\4.18.26100.4-0\";if((pid==900&&Case=="child-path")||(pid==3088&&(Case=="core-path"||(Case=="core-closing-image"&&Reads[pid]>=2)))||(pid==888&&Case=="scm-path"))root=@"C:\Temp\";if(pid==3088&&Case=="core-version")root=Environment.GetEnvironmentVariable("ProgramData")+@"\Microsoft\Windows Defender\Platform\unversioned\";return root+leaf;}''',
 '[DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool QueryFullProcessImageName(IntPtr h,uint flags,StringBuilder name,ref uint count);':r'''static bool QueryFullProcessImageName(IntPtr h,uint flags,StringBuilder name,ref uint count){uint id=(uint)h.ToInt64();if((Case=="child-image-query"&&id==900)||(Case=="core-image-query"&&id==3088))return false;name.Append(PathOf(id));return true;}''',
 '[DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out long creation,out long exit,out long kernel,out long user);':r'''static bool GetProcessTimes(IntPtr h,out long creation,out long exit,out long kernel,out long user){uint id=(uint)h.ToInt64();creation=id==900?134404738935951374L:id==888?134404738880000004L:134404738899106104L;if(Case=="scm-younger"&&id==888)creation=134404738930000004L;if(Case=="core-younger"&&id==3088)creation=134404738945951374L;if((Case=="child-closing-birth"&&id==900&&Reads[id]>=2)||(Case=="core-closing-birth"&&id==3088&&Reads[id]>=2))creation+=100;exit=kernel=user=0;return true;}''',
 '[DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessInformation(IntPtr h,int kind,out uint protection,uint size);':r'''static bool GetProcessInformation(IntPtr h,int kind,out uint protection,uint size){uint id=(uint)h.ToInt64();protection=id==888?0u:3u;if((id==900&&(Case=="child-protection"||(Case=="child-closing-protection"&&Reads[id]>=2)))||(id==3088&&(Case=="core-protection"||(Case=="core-closing-protection"&&Reads[id]>=2))))protection=0;return true;}''',
 '[DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern int GetPackageFullName(IntPtr h,ref uint length,StringBuilder name);':'static int GetPackageFullName(IntPtr h,ref uint length,StringBuilder name){return 15700;}',
 '[DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);':'static bool CloseHandle(IntPtr h){Closes++;return true;}' }
 for old,new in replacements.items():
  if source.count(old)!=1:raise ValueError('defender_core_native_boundary_changed')
  source=source.replace(old,new)
 return "Add-Type -TypeDefinition @'\n"+source+"\n'@\n"

PREFIX=r'''
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$Machine='machine';$Boot='boot';$Account='account';$sessionFacts=@{machine='machine';boot='boot';expectedSid='account';ordinary=$true;console=1}
$leaseFacts=@{};$jobFacts=@{};$script:CaseName='healthy'
# Target and core-parent identity/birth/path values replay actual observations.
# Signature/owner/MDCoreSvc/services.exe facts below are SYNTHETIC positives only.
function Get-CimInstance([string]$ClassName,[string]$Filter){
 if($ClassName -eq 'Win32_Service'){
  if($Filter -match '900$'){if($script:CaseName -eq 'child-service'){[pscustomobject]@{Name='unexpected';State='Running';ProcessId=900}};return}
  if($Filter -notmatch '3088$'){throw 'UNEXPECTED_SERVICE_QUERY'}
  if($script:CaseName -eq 'service-query'){throw 'CONTROLLED_QUERY_UNAVAILABLE'}
  if($script:CaseName -eq 'service-missing'){return}
  $name=if($script:CaseName -eq 'service-name'){'OtherSvc'}else{'MDCoreSvc'}
  $state=if($script:CaseName -eq 'service-stopped'){'Stopped'}else{'Running'}
  $id=if($script:CaseName -eq 'service-pid'){3089}else{3088}
  $row=[pscustomobject]@{Name=$name;State=$state;ProcessId=$id};$row;if($script:CaseName -eq 'service-multiple'){$row};return
 }
 if($ClassName -ne 'Win32_Process'){throw 'UNEXPECTED_PROCESS_CLASS'}
 $engine=$script:CaseName -eq 'legacy-engine';$parent=if($engine){61}else{3088}
 foreach($id in @(900,$parent,888)){
  if(($script:CaseName -eq 'parent-missing' -and $id -eq 3088)-or($script:CaseName -eq 'scm-missing' -and $id -eq 888)){continue}
  $name=if($id -eq 900){'DefenderAiPlatformHost.exe'}elseif($id -eq 888){'services.exe'}elseif($id -eq 61){'MsMpEng.exe'}else{'MpDefenderCoreService.exe'}
  if(($id -eq 3088 -and $script:CaseName -eq 'core-name')-or($id -eq 888 -and $script:CaseName -eq 'scm-name')){$name='unrelated.exe'}
  $session=if(($id -eq 900 -and $script:CaseName -eq 'child-session')-or($id -eq 3088 -and $script:CaseName -eq 'core-session')-or($id -eq 888 -and $script:CaseName -eq 'scm-session')){1}else{0}
  $birth=if($id -eq 900){134404738935951370L}elseif($id -eq 888){134404738880000000L}else{134404738899106100L}
  if(($id -eq 900 -and $script:CaseName -eq 'child-birth')-or($id -eq 3088 -and $script:CaseName -eq 'core-birth')){$birth+=100}
  if($id -eq 888 -and $script:CaseName -eq 'scm-younger'){$birth=134404738930000000L}
  if($id -eq 3088 -and $script:CaseName -eq 'core-younger'){$birth=134404738945951370L}
  [pscustomobject]@{ProcessId=$id;Name=$name;SessionId=$session;ParentProcessId=if($id -eq 900){$parent}elseif($id -eq 888){0}else{888};CreationDate=[DateTime]::FromFileTimeUtc($birth)}
 }
}
function Invoke-CimMethod($InputObject,[string]$MethodName){
 $sid=if($InputObject.ProcessId -eq 900){'S-1-5-19'}else{'S-1-5-18'};$code=0
 if(($InputObject.ProcessId -eq 900 -and $script:CaseName -eq 'child-owner')-or($InputObject.ProcessId -eq 3088 -and $script:CaseName -eq 'core-owner')-or($InputObject.ProcessId -eq 888 -and $script:CaseName -eq 'scm-owner')){$sid='S-1-5-21-1-2-3-1000'}
 if(($InputObject.ProcessId -eq 900 -and $script:CaseName -eq 'child-owner-query')-or($InputObject.ProcessId -eq 3088 -and $script:CaseName -eq 'core-owner-query')){$code=2}
 @{ReturnValue=$code;Sid=$sid}
}
function Get-AuthenticodeSignature([string]$LiteralPath){
 $who=if($LiteralPath.EndsWith('\DefenderAiPlatformHost.exe')){'child'}elseif($LiteralPath.EndsWith('\MpDefenderCoreService.exe')){'core'}else{'scm'}
 if($script:CaseName -eq ($who+'-unsigned')){return @{Status='NotSigned';SignerCertificate=$null}}
 $subject=if($script:CaseName -eq ($who+'-publisher')){'CN=Other publisher'}else{'CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'}
 @{Status='Valid';SignerCertificate=@{Subject=$subject}}
}
function Get-ItemProperty { @{SystemSetupInProgress=0;OOBEInProgress=0} }
function Get-ScheduledTask { @{State='Disabled'} }
function Test-Path { $false }
'''
NEGATIVES=('child-path','child-protection','child-session','child-birth','child-image-query','child-owner','child-owner-query','child-service','child-unsigned','child-publisher','parent-missing','core-name','core-path','core-version','core-protection','core-session','core-birth','core-younger','core-image-query','core-owner','core-owner-query','core-unsigned','core-publisher','service-missing','service-name','service-stopped','service-pid','service-multiple','service-query','scm-missing','scm-name','scm-path','scm-session','scm-owner','scm-unsigned','scm-publisher','scm-younger','child-closing-birth','child-closing-protection','core-closing-birth','core-closing-image','core-closing-protection')

def harness(roles):
 runtime_source()
 output='[Console]::WriteLine(($result|ConvertTo-Json -Depth 10 -Compress))'
 if idle._OBSERVE.count(output)!=1:raise ValueError('defender_core_census_output_changed')
 text=PREFIX+controlled_native()+roles+'\n'+idle.ALLOWANCE+'\nfunction Census {\n'+idle._OBSERVE.replace(output,'return $result')+'\n}\n'
 text+=r'''
function Decision([string]$case){$script:CaseName=$case;[RecoveryProcessIdentity]::Case=$case;[RecoveryProcessIdentity]::Reads.Clear();$RecoveryRoleSignatures.Clear();$c=Census;$row=@($c.processes|Where-Object {$_.name -eq 'DefenderAiPlatformHost.exe'});if($row.Count -ne 1){throw 'TARGET_ROW_UNAVAILABLE'};return [bool]$row[0].knownSystem}
if(-not (Decision 'healthy')){throw 'DEFENDER_CORE_PARENT_REFUSED'}
if(-not (Decision 'legacy-engine')){throw 'LEGACY_ENGINE_REFUSED'}
'''
 text+='$cases=@('+','.join("'"+v+"'"for v in NEGATIVES)+")\nforeach($case in $cases){if(Decision $case){throw ('NEGATIVE_ALLOWED_'+$case)}}\n"
 text+="if([RecoveryProcessIdentity]::Opens -ne [RecoveryProcessIdentity]::Closes){throw 'NATIVE_HANDLE_CLOSURE'}\n[Console]::WriteLine((@{positive=$true;negativeCount=$cases.Count;syntheticMissingFacts=$true}|ConvertTo-Json -Compress))\n"
 return text

class PortableCoreParentEvidenceTests(unittest.TestCase):
 def test_actual_before_native_facts_and_two_function_scope(self):
  raw,before=original();_,fixed=proposed_fixed_data();observed=json.loads((FIXTURE/'native-observed.json').read_bytes())
  self.assertEqual(before['NATIVE'],processes.NATIVE)
  self.assertEqual(before['NATIVE'],fixed['NATIVE'])
  a,b=functions(before['_ROLES']),functions(processes._ROLES)
  self.assertEqual(a.keys(),b.keys());self.assertEqual({'Test-RecoveryInstalledDefender','Test-RecoveryDefenderPlatformHost'},{k for k in a if a[k]!=b[k]})
  self.assertEqual(a['Test-RecoveryMicrosoftSignature'],b['Test-RecoveryMicrosoftSignature'])
  self.assertEqual('MpDefenderCoreService.exe',observed['parentBefore']['cim']['name']);self.assertFalse(observed['canonicalRole']['verdict']);self.assertTrue(observed['unsampled'])
  self.assertNotIn('MDCoreSvc',before['_ROLES']);self.assertIn('MDCoreSvc',processes._ROLES)
 def test_same_positive_oracle_whole_census_and_os_boundaries_are_emitted(self):
  _,before=original()
  for roles in [before['_ROLES'],processes._ROLES]:
   script=harness(roles);self.assertIn("throw 'DEFENDER_CORE_PARENT_REFUSED'",script);self.assertIn('SameBirth(Facts f',script);self.assertIn('SYNTHETIC positives only',script)
  self.assertGreaterEqual(len(NEGATIVES),40)
 def test_retained_qualifier_V1_V2_guard_history_and_baseline(self):
  # Replay actual captured V1/current consumers. The production module is an
  # owned local copy of BEFORE; changed source is then written as DATA after
  # loading, never importing/executing the proposed-fixed fixture.
  old_raw=(FIXTURE/'qualification.before.source').read_bytes()
  self.assertEqual('e7642edf6b461bd526916ba2a6367f0379eec14fd58e46df6392e5a0e0cc6d9e',hashlib.sha256(old_raw).hexdigest())
  current_raw=(FIXTURE/'qualification.v2.source').read_bytes();self.assertEqual('66db7150c8f8a8b5aa6927d67de451ab30c4b471d0486c4cdf7e3d7a093f9bb2',hashlib.sha256(current_raw).hexdigest());before_raw=(FIXTURE/'processes.before.source').read_bytes();changed_raw=(FIXTURE/'processes.proposed-fixed.source').read_bytes()
  with tempfile.TemporaryDirectory()as directory:
   runtime_path=Path(directory)/'runtime.py';runtime_path.write_bytes(before_raw)
   runtime=types.ModuleType('_owned_before_runtime');runtime.__file__=str(runtime_path)
   exec(compile(before_raw,str(runtime_path),'exec'),runtime.__dict__)
   consumers=[]
   for name,raw in [('capturedV1',old_raw),('currentV2',current_raw)]:
    module=types.ModuleType('_qualification_'+name);module.__file__=__file__
    exec(compile(raw,str(FIXTURE/(name+'.source')),'exec'),module.__dict__)
    module.processes=runtime;consumers.append(module)
   def emit(module):
    _,fixed=module.saved_fixed();return module.harness(fixed['_ROLES'])
   baseline=[emit(module)for module in consumers];self.assertEqual(baseline[0],baseline[1])
   runtime_path.write_bytes(changed_raw)
   # Same oracle: emit must refuse changed production source BEFORE PS compile.
   self.assertEqual(baseline[0],emit(consumers[0]))  # V1 RED: changed source accepted.
   with self.assertRaisesRegex(ValueError,'defender_core_qualification_production_changed'):emit(consumers[1])
   runtime_path.write_bytes(before_raw)
   self.assertEqual(baseline[1],emit(consumers[1]))
   runtime._ROLES+='\n# changed loaded role binding\n'
   with self.assertRaisesRegex(ValueError,'defender_core_qualification_loaded_source_changed'):emit(consumers[1])
   print(json.dumps({'historicalQualificationOnly':True,'qualificationGuardRetiredFromFunctionalPath':True,'qualificationSourceGuard':'actualV1_RED_currentV2_GREEN','changedRuntimeAcceptedByV1':True,'changedRuntimeRefusedByV2':True,'baselineBeforeSourcePasses':True,'loadedRoleBindingTamperRefused':True,'baselineScriptSha256':hashlib.sha256(baseline[0].encode()).hexdigest(),'proposedModuleExecuted':False,'nativeExecution':False},sort_keys=True))
 def test_actual_runtime_GREEN_and_complete_reversion_refused(self):
  # The ordinary portable role-scope oracle consumes ACTUAL production bindings.
  # The retained proposed-fixed fixture remains unchanged during full reversion.
  raw=Path(processes.__file__).read_bytes();before_raw=(FIXTURE/'processes.before.source').read_bytes();self.assertEqual(FIXED_SHA,hashlib.sha256((FIXTURE/'processes.proposed-fixed.source').read_bytes()).hexdigest())
  current_raw=Path(__file__).read_bytes();tree=ast.parse(current_raw)
  runner=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='run_windows_core_replay')
  green=next(n for n in runner.body if isinstance(n,ast.Assign)and getattr(n.targets[0],'id','')=='green')
  self.assertEqual("harness(processes._ROLES)",ast.unparse(green.value.args[0]))
  emitted=[]
  with tempfile.TemporaryDirectory()as directory:
   for label,runtime_raw in [('actual',raw),('reverted',before_raw)]:
    path=Path(directory)/(label+'.py');path.write_bytes(runtime_raw)
    runtime=types.ModuleType('_functional_'+label);runtime.__file__=str(path);exec(compile(runtime_raw,str(path),'exec'),runtime.__dict__)
    consumer=types.ModuleType('_functional_consumer_'+label);consumer.__file__=__file__;exec(compile(current_raw,__file__,'exec'),consumer.__dict__);consumer.processes=runtime
    oracle=consumer.PortableCoreParentEvidenceTests('test_actual_before_native_facts_and_two_function_scope')
    if label=='actual':oracle.test_actual_before_native_facts_and_two_function_scope()
    else:
     with self.assertRaises(AssertionError):oracle.test_actual_before_native_facts_and_two_function_scope()
    script=eval(compile(ast.Expression(green.value.args[0]),'actual native GREEN argument','eval'),consumer.__dict__);emitted.append(hashlib.sha256(script.encode()).hexdigest())
  self.assertNotEqual(emitted[0],emitted[1]);self.assertEqual('1b801e544a8fcd504fadeb87a6eb2d44441c061b03f11f65e15a09df340efa95',emitted[1])
  print(json.dumps({'functionalGreenUsesActualRuntimeRoles':True,'fullProductionReversionPortableRefused':True,'savedFixedDataUnchanged':True,'actualGreenScriptSha256':emitted[0],'revertedGreenScriptSha256':emitted[1],'nativeExecution':False},sort_keys=True))
 def test_real_git_checkout_before_RED_current_fixture_bytes_GREEN(self):
  # Same real Git CRLF oracle, with complete original attributes retained.
  original();root=Path(__file__).resolve().parents[2]
  before=(FIXTURE/'attributes.before').read_bytes();current=(root/'.gitattributes').read_bytes()
  names=['processes.before.source','processes.proposed-fixed.source','native-observed.json','provenance.json','attributes.before','qualification.before.source','qualification.v2.source']
  raw={name:(FIXTURE/name).read_bytes()for name in names}
  env={key:value for key,value in os.environ.items()if not key.startswith('GIT_')};env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
  for label,attributes in [('before',before),('current',current)]:
   with self.subTest(attributes=label),tempfile.TemporaryDirectory()as directory:
    checkout=Path(directory)
    def git(*args):
     result=subprocess.run(['git','-c','core.autocrlf=true','-c','core.safecrlf=false',*args],cwd=checkout,env=env,capture_output=True,timeout=20);self.assertEqual(0,result.returncode,result.stderr.decode(errors='replace'))
    git('init','--quiet');(checkout/'.gitattributes').write_bytes(attributes)
    family=checkout/'agent_tools/tests/fixtures/windows_defender_core_parent';family.mkdir(parents=True)
    for name,value in raw.items():(family/name).write_bytes(value)
    (checkout/'control.txt').write_bytes(b'LF control\nsecond\n')
    git('add','--','.gitattributes','control.txt','agent_tools/tests/fixtures/windows_defender_core_parent')
    for name in names:(family/name).unlink()
    (checkout/'control.txt').unlink();git('checkout-index','--all')
    self.assertEqual(b'LF control\r\nsecond\r\n',(checkout/'control.txt').read_bytes())
    if label=='before':self.assertNotEqual(raw['native-observed.json'],(family/'native-observed.json').read_bytes())
    else:
     for name,value in raw.items():self.assertEqual(value,(family/name).read_bytes())

def run_windows_core_replay(case):
 runtime_source()
 def run_ps(script):
  with tempfile.TemporaryDirectory()as directory:
   path=Path(directory)/'core-parent.ps1';path.write_text(script,encoding='utf-8')
   return subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(path)],capture_output=True,timeout=90)
 _,before=original();red=run_ps(harness(before['_ROLES']));case.assertNotEqual(0,red.returncode);case.assertIn('DEFENDER_CORE_PARENT_REFUSED',(red.stdout+red.stderr).decode(errors='replace'))
 green=run_ps(harness(processes._ROLES));case.assertEqual(0,green.returncode,(green.stdout+green.stderr).decode(errors='replace'));result=json.loads(green.stdout.decode('utf-8-sig'));case.assertEqual(len(NEGATIVES),result['negativeCount']);case.assertTrue(result['syntheticMissingFacts'])
 print(json.dumps({'roleReplay':'strict-mdcore-parent','beforeReturnCode':red.returncode,'beforeOracleMarker':'DEFENDER_CORE_PARENT_REFUSED','beforeStderrSha256':hashlib.sha256(red.stderr).hexdigest(),'fixedReturnCode':green.returncode,'fixedStdoutSha256':hashlib.sha256(green.stdout).hexdigest(),'negativeCount':result['negativeCount'],'missingOsFactsSynthetic':True},sort_keys=True))

if __name__=='__main__':unittest.main()
