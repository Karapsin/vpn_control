"""Portable model controls and Windows-only actual compiled controller; no native proof."""
import base64,copy,hashlib,json,os,re,shutil,subprocess,tempfile,unittest
from pathlib import Path
from unittest import mock
from agent_tools import windows_uac_visual as visual
from agent_tools import windows_uac_visual_bounds as bounds
MACHINE='33333333-4444-4555-8666-777777777777'
BINDING={'bootFileTimeUtc':'134368653065000000','sid':'S-1-5-21-1-2-3-1001','sessionId':7,'explorerPid':4000,'explorerBirth':'134368653070000000'}
CONSENT={'pid':4242,'birth':'134368653100000000','sessionId':7}
WINDOW={'hwnd':'123456','pid':4242,'desktop':r'WinSta0\Winlogon','windowClass':'#32770','rect':[206,106,434,294],'bounds':'dwm-extended-frame','dpi':'per-monitor-v2','collectorSessionId':7,'occluded':False}
CHILD_SHA=hashlib.sha256(bounds.CHILD.replace('__NATIVE_WINDOW__',visual._NATIVE_WINDOW).encode('ascii')).hexdigest()
CONTROLLER_SHA=hashlib.sha256(bounds.LAUNCHER.encode('ascii')).hexdigest()

def model_receipt(expected,nonce,windows,index=1):
    """Synthetic admission input; never an artifact producer or native proof."""
    return {'schemaVersion':1,'state':'collected','nonce':nonce,'expected':copy.deepcopy(expected),
            'parent':{'pid':3000,'birth':'134368653101000000','sessionId':0,'sid':'S-1-5-18','image':bounds.EXE},
            'child':{'pid':6000+index,'birth':str(134368653102000000+index),'sessionId':expected['qualifiedSessionId'],'sid':'S-1-5-18','image':bounds.EXE},
            'source':{'sha256':CHILD_SHA,'controllerSha256':CONTROLLER_SHA,'executableSha256':'a'*64,'resultFileId':'1:2:'+str(index)},
            'cleanup':{'verified':True,'jobActiveProcesses':0,'privilegesRestored':True,'handlesClosed':True},'windows':copy.deepcopy(windows),'replayAllowed':False}

def model_pair(deployment,binding,consent):
    target=bounds.expected_tuple(deployment,binding,consent)
    return [{'attempt':a,'edge':e,'collector':model_receipt(target,'%064x'%i,consent['windows'],i)}for i,(a,e)in enumerate(((1,'before'),(1,'after'),(2,'before'),(2,'after')),1)]

def payload(source):
    found=re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)",source)
    if found is None:raise AssertionError('fixed payload absent')
    return json.loads(base64.b64decode(found[1]))

def _controller_span(raw):
    """Exact declaration bytes, with unique known member boundaries, not a logic rewrite."""
    start=b' public static class Controller {'
    end=b' [StructLayout(LayoutKind.Sequential)] public struct FileIdentity {'
    positions=[];offset=0
    for line in raw.splitlines(keepends=True):
        positions.append((offset,line.rstrip(b'\r\n')));offset+=len(line)
    first=[p for p,line in positions if line==start];last=[p for p,line in positions if line==end]
    if len(first)!=1 or len(last)!=1 or first[0]>=last[0]:raise ValueError('controller_declaration_boundary')
    return first[0],last[0]


def _deadline_before_launcher(current):
    """Run the exact old Controller in the current warning-clean supporting container.

    Full v1 stays immutable. Its unrelated unused Live locals prevent PS5.1 from
    compiling any class. Only its Controller is the deadline regression's subject;
    current Target/Receipt/IBoundary and inert boundary provide compilation support.
    No warning suppression, declaration rename or Controller instruction is used.
    """
    path=Path(__file__).parent/'fixtures/windows_uac_visual_bounds/v1/windows_uac_visual_bounds.cs.before.source'
    before=path.read_bytes()
    if hashlib.sha256(before).hexdigest()!='b76d9fb534d3ad6e21177f9398acb993d3446d6cae2ff2bcda1d7b193b66e41a':raise ValueError('deadline_beforeimage_changed')
    a,b=_controller_span(before);old=before[a:b];container=current.encode('ascii');x,y=_controller_span(container)
    result=container[:x]+old+container[y:];i,j=_controller_span(result)
    if result[i:j]!=old:raise ValueError('deadline_before_declaration_changed')
    return result.decode('ascii')


class BoundsAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.expected=bounds.expected_tuple(MACHINE,BINDING,CONSENT);self.value=model_receipt(self.expected,'1'*64,[WINDOW])
    def read(self,value=None):return bounds.bounds_read(self.expected,'1'*64,self.value if value is None else value,CHILD_SHA,CONTROLLER_SHA)
    def test_deadline_before_controller_bytes_and_supporting_container_provenance(self):
        current=bounds.LAUNCHER;hybrid=_deadline_before_launcher(current)
        metadata=json.loads((Path(__file__).parent/'fixtures/windows_uac_visual_bounds/ci-46325352611/provenance.json').read_text())
        compile_before=(Path(__file__).parent/'fixtures/windows_uac_visual_bounds/ci-46325352611/windows_uac_visual_bounds.cs.before.source').read_bytes()
        self.assertEqual('3ec74e0e2a2e681b2afda005a6a28e164505877a',metadata['sourceSha'])
        self.assertEqual('358afc6146972111ef4d088920a6adab19918d71382ae93ec3b5ffa11ef159dc',metadata['sha256'])
        self.assertEqual(metadata['sha256'],hashlib.sha256(compile_before).hexdigest());self.assertEqual(metadata['bytes'],len(compile_before))
        before=(Path(__file__).parent/'fixtures/windows_uac_visual_bounds/v1/windows_uac_visual_bounds.cs.before.source').read_bytes()
        a,b=_controller_span(before);x,y=_controller_span(hybrid.encode('ascii'))
        self.assertEqual(before[a:b],hybrid.encode('ascii')[x:y])
        c,d=_controller_span(current.encode('ascii'))
        self.assertEqual(current.encode('ascii')[:c],hybrid.encode('ascii')[:x]);self.assertEqual(current.encode('ascii')[d:],hybrid.encode('ascii')[y:])
        for bad in (b'not a declaration',before+before):
            with self.assertRaises(ValueError):_controller_span(bad)
        # Current file may have CRLF on Windows; the exact old declaration stays LF.
        crlf=_deadline_before_launcher(current.replace('\r\n','\n').replace('\n','\r\n')).encode('ascii');x,y=_controller_span(crlf)
        self.assertEqual(before[a:b],crlf[x:y])

    def test_target_is_qualified_session_seven_without_new_public_inputs(self):
        self.assertEqual(7,self.expected['qualifiedSessionId']);self.assertEqual(self.expected,payload(bounds.bounds_source(self.expected,'1'*64,visual._NATIVE_WINDOW))['expected'])
        self.assertEqual({'deploymentId','operationId','step'},visual.INPUT_FIELDS);self.assertEqual([WINDOW],self.read()[0])
        for session in (0,True,-1,16384):
            with self.subTest(session=session),self.assertRaises(ValueError):bounds.expected_tuple(MACHINE,{**BINDING,'sessionId':session},{**CONSENT,'sessionId':session})
    def test_refuses_wrong_identity_source_or_uncertain_cleanup(self):
        cases=[('state','unknown'),('nonce','2'*64),('replayAllowed',True),('schemaVersion',True),('expected.qualifiedSessionId',2),('expected.consentBirth','8'),('parent.sessionId',7),('parent.sid','S-1-5-21-1'),('child.pid',True),('child.birth','0'),('child.sid','S-1-5-21-1'),('child.sessionId',0),('child.image',r'C:\Temp\powershell.exe'),('source.sha256','b'*64),('source.controllerSha256','b'*64),('source.executableSha256','bad'),('source.resultFileId',''),('cleanup.verified',False),('cleanup.jobActiveProcesses',1),('cleanup.jobActiveProcesses',False),('cleanup.privilegesRestored',False),('cleanup.handlesClosed',False),('windows',[])]
        for path,value in cases:
            item=copy.deepcopy(self.value);at=item;keys=path.split('.')
            for key in keys[:-1]:at=at[key]
            at[keys[-1]]=value
            with self.subTest(path=path),self.assertRaises(ValueError):self.read(item)
    def test_unique_dialog_above_verified_consent_backdrop(self):
        backdrop = dict(WINDOW, hwnd='123457', windowClass='Background', rect=[0,0,1280,800], occluded=True)
        consent = dict(CONSENT, windows=[WINDOW, backdrop])
        region = visual._uac_visual_region(dict(CONSENT, windows=[WINDOW]),1280,800)
        capture = dict(consent=CONSENT, attempts=2, framesSha256=['f'*64]*2, region=region,
                       collectorReceipts=model_pair(MACHINE,BINDING,consent))
        self.assertEqual(4,len(visual._uac_visual_receipts(capture,deployment=MACHINE,qualified=BINDING)))
        self.assertEqual(region,visual._uac_visual_region(dict(CONSENT, windows=[backdrop, WINDOW]),1280,800))
        for invalid in (dict(pid=1),dict(collectorSessionId=8),dict(desktop='Default'),dict(hwnd=WINDOW['hwnd']),
                        dict(rect=[1,1,1280,800]),dict(rect=[False,0,1280,800]),dict(occluded=False),
                        dict(occluded=1),dict(bounds='unknown')):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                visual._uac_visual_region(dict(CONSENT, windows=[WINDOW,dict(backdrop,**invalid)]),1280,800)
        for windows in ([backdrop],[WINDOW,backdrop,WINDOW],[dict(WINDOW,occluded=True),backdrop],
                        [dict(WINDOW,rect=[0,0,1280,800]),backdrop]):
            with self.assertRaises(ValueError):
                visual._uac_visual_region(dict(CONSENT,windows=windows),1280,800)
        capture['collectorReceipts'][2]['collector']['windows'][1]['hwnd']='98765'
        with self.assertRaisesRegex(ValueError,'collector_geometry'):
            visual._uac_visual_receipts(capture,deployment=MACHINE,qualified=BINDING)

    def test_reader_preserves_bounded_window_inventory_for_geometry_validation(self):
        shell = shutil.which('powershell.exe' if os.name == 'nt' else 'pwsh')
        if not shell:
            self.skipTest('PowerShell unavailable')
        start = bounds.CHILD.index(' if($windows.Count -eq 0)')
        guard = bounds.CHILD[start:bounds.CHILD.index(' Need ((Birth', start)]
        for size, expected in ((2,0),(9,84)):
            run = subprocess.run([shell,'-NoProfile','-NonInteractive','-Command',
                                  '$windows=@(1..%d)\n'%size + guard],capture_output=True,timeout=30)
            self.assertEqual(expected,run.returncode,run.stderr[-1000:])

    def test_reader_reports_wrong_session_without_opening_a_desktop(self):
        shell = shutil.which('powershell.exe' if os.name == 'nt' else 'pwsh')
        if not shell:
            self.skipTest('PowerShell compiler unavailable')
        # An impossible session returns before any desktop API.
        head, _, tail = bounds.CHILD.partition('__NATIVE_WINDOW__')
        script = head.split('try {\n $directory=')[0] + '''
$wanted=@{consentPid=1;qualifiedSessionId=[uint32]::MaxValue}
try {
''' + visual._NATIVE_WINDOW + tail
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'reader.ps1'
            path.write_text(script, encoding='ascii')
            run = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                                  '-File', str(path)], capture_output=True, timeout=30)
        self.assertEqual(71, run.returncode, run.stderr[-1000:])
        failure = dict(schemaVersion=1, state='unknown', expected=self.expected, nonce='1'*64,
                       reason='helper_unknown', replayAllowed=False, readerExit=run.returncode)
        with self.assertRaisesRegex(ValueError, 'instance_uac_bounds_session$'):
            self.read(failure)
        for invalid in (dict(readerExit=True), dict(readerExit=999), dict(nonce='2'*64),
                        dict(expected={}), dict(state='collected'), dict(replayAllowed=True)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, 'bounds_unavailable$'):
                self.read(dict(failure, **invalid))

    def test_status_is_read_only_and_has_no_launch_path(self):
        source=bounds.bounds_source(self.expected,'1'*64,visual._NATIVE_WINDOW,status=True)
        self.assertEqual({'schemaVersion':1,'expected':self.expected,'nonce':'1'*64},payload(source))
        for forbidden in ('CreateProcess','Add-Type','SaveNew','Set-Acl','New-Item','Start-Process','ResumeThread'):self.assertNotIn(forbidden,source)
    def test_four_receipts_bind_distinct_children_nonces_order_and_native_bounds(self):
        consent={**CONSENT,'windows':[WINDOW]};capture={'consent':CONSENT,'attempts':2,'framesSha256':['f'*64]*2,'region':visual._uac_visual_region(consent,1280,800),'collectorReceipts':model_pair(MACHINE,BINDING,consent)}
        self.assertEqual(4,len(visual._uac_visual_receipts(capture,deployment=MACHINE,qualified=BINDING)))
        for mutation in ('missing','nonce','child','order','rect','deployment'):
            changed=copy.deepcopy(capture);rows=changed['collectorReceipts']
            if mutation=='missing':rows.pop()
            elif mutation=='nonce':rows[1]['collector']['nonce']=rows[0]['collector']['nonce']
            elif mutation=='child':rows[1]['collector']['child']=copy.deepcopy(rows[0]['collector']['child'])
            elif mutation=='order':rows[0]['edge']='after'
            elif mutation=='rect':rows[2]['collector']['windows'][0]['rect'][0]+=1
            elif mutation=='deployment':rows[2]['collector']['expected']['deploymentId']='55555555-6666-4777-8888-999999999999'
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):visual._uac_visual_receipts(changed,deployment=MACHINE)
    def test_census_cancel_and_expiry_programs_are_byte_exact_published_beforeimages(self):
        import sys,types
        from agent_tools.tests.test_windows_uac_visual import binding,OPERATION
        before=Path(__file__).parent/'fixtures/windows_uac_visual_bounds/aaf5af79.windows_uac_visual.py.before.source'
        module=types.ModuleType('agent_tools._uac_bounds_program_before')
        module.__dict__.update(__file__=str(before),__package__='agent_tools')
        with mock.patch.dict(sys.modules,{module.__name__:module}):
            exec(compile(before.read_bytes(),str(before),'exec'),module.__dict__)
            self.assertEqual(module.census_source('fixtureadmin'),visual.census_source('fixtureadmin'))
            inputs=binding()
            for mode,step in (('uac-visual-cancel',None),('uac-visual-settle','raise'),('uac-visual-settle','cancel')):
                with self.subTest(mode=mode,step=step):self.assertEqual(module.program(inputs,mode,OPERATION,step=step),visual.program(inputs,mode,OPERATION,step=step))

    @unittest.skipUnless(os.name=='posix','POSIX host journals')
    def test_consumed_unknown_edge_only_reads_guest_status_on_second_call(self):
        from types import SimpleNamespace
        calls=[]
        with tempfile.TemporaryDirectory()as directory:
            owner=SimpleNamespace(directory=Path(directory))
            def script(label,source):
                calls.append((label,source));self.assertTrue((Path(directory)/'bounds-01-before.intent.json').is_file());raise OSError('lost acknowledgement')
            values={'SPEC':{'deploymentId':MACHINE},'UAC_NATIVE_WINDOW':visual._NATIVE_WINDOW,'UAC_BOUNDS_CHILD_SHA':CHILD_SHA,'UAC_BOUNDS_CONTROLLER_SHA':CONTROLLER_SHA}
            with mock.patch.dict(visual.__dict__,values):
                for _ in range(2):
                    with self.assertRaises(OSError):visual._uac_visual_bounds(owner,CONSENT,BINDING,script,lambda:None,1,'before')
            self.assertEqual(['bounds-01-before','bounds-01-before-status'],[x[0]for x in calls]);self.assertEqual(payload(calls[0][1])['nonce'],payload(calls[1][1])['nonce'])
            self.assertNotIn('CreateProcess',calls[1][1]);self.assertNotIn('Add-Type',calls[1][1])

class CausalCaptureScenario(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','POSIX capture host')
    def test_identity_census_without_session0_geometry_uses_qualified_helper_and_brackets_pair(self):
        from types import SimpleNamespace
        module=visual
        if os.environ.get('VPN_UAC_BOUNDS_TEST_BEFORE')=='1':
            before=Path(__file__).parent/'fixtures/windows_uac_visual_bounds/aaf5af79.windows_uac_visual.py.before.source'
            module=__import__('types').ModuleType('agent_tools._visual_bounds_before')
            module.__dict__.update(__file__=str(before),__package__='agent_tools')
            exec(compile(before.read_bytes(),str(before),'exec'),module.__dict__)
        binding={**BINDING,'guestBoot':'2026-11-07T00:00:00.0000000Z','explorerPath':r'C:\Windows\explorer.exe','profile':r'C:\Users\fixture'}
        consent={**CONSENT,'ageSeconds':3,'windows':[]};events=[];readers=[0]
        census={'policy':{'enableLua':1,'promptOnSecureDesktop':1,'consentPromptBehaviorAdmin':5},'preload':'00000409',
                'adminSid':BINDING['sid'],'bootFileTimeUtc':BINDING['bootFileTimeUtc'],'shells':[{'pid':5000,'sessionId':7}],
                'explorers':[{'pid':4000,'sessionId':7,'birth':BINDING['explorerBirth']}],
                'consents':[{**consent,'image':r'C:\Windows\System32\consent.exe','signature':'Valid','signer':'Microsoft Windows','parentIsAppinfo':True}]}
        def script(label,source):
            if label.startswith('bounds-'):
                packet=payload(source);readers[0]+=1;events.append(label.rsplit('-',1)[-1])
                return model_receipt(packet['expected'],packet['nonce'],[WINDOW],readers[0])
            return copy.deepcopy(census)
        pixels=bytearray(bytes((30,30,30))*(1280*800));pixels[(120*1280+220)*3]=200
        raw=b'P6\n1280 800\n255\n'+bytes(pixels)
        def shot():events.append('shot');return raw
        values={'SPEC':{'deploymentId':MACHINE},'UAC_VISUAL_CENSUS_SCRIPT':'fixed identity-only census','UAC_GATE_SECONDS':10,'UAC_PROMPT_AGE':90,
                'UAC_NATIVE_WINDOW':visual._NATIVE_WINDOW,'UAC_BOUNDS_CHILD_SHA':CHILD_SHA,'UAC_BOUNDS_CONTROLLER_SHA':CONTROLLER_SHA}
        with tempfile.TemporaryDirectory()as directory,mock.patch.dict(module.__dict__,values),mock.patch('time.sleep',lambda _:None):
            capture=module._uac_visual_capture(SimpleNamespace(directory=Path(directory)),consent,binding,script,lambda:None,shot)
            self.assertEqual(4,len(capture['collectorReceipts']))
            self.assertEqual(['before','shot','after','before','shot','after'],events)
            self.assertEqual(2,capture['attempts']);self.assertEqual(2,len(capture['framesSha256']))
            self.assertEqual(raw,(Path(directory)/'capture-1.ppm').read_bytes());self.assertEqual(raw,(Path(directory)/'capture-2.ppm').read_bytes())
            visual._uac_visual_receipts(capture,deployment=MACHINE,qualified=binding)


class CausalCaptureProof(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix','POSIX host causal beforeimage')
    def test_same_scenario_fails_on_exact_published_beforeimage(self):
        import sys
        environment={**os.environ,'VPN_UAC_BOUNDS_TEST_BEFORE':'1'}
        result=subprocess.run([sys.executable,'-m','unittest',__name__+'.CausalCaptureScenario'],capture_output=True,text=True,env=environment,timeout=30)
        self.assertNotEqual(0,result.returncode)
        self.assertIn('instance_uac_visual_bounds_unavailable',result.stderr)
        self.assertIn('Ran 1 test',result.stderr)


# Inert boundary; actual Controller.Run code above it decides every result.
FAKE=r'''
namespace VpnVisualBounds {
 public sealed class Inert : IBoundary {
  public string Fail="",Calls="";public bool Timeout=false,TooLarge=false,Partial=false,CleanupUnknown=false;
  public int TargetSession=7,ParentSession=0,ActualSession=-1;bool started=false,expired=false;
  void Hit(string name){Calls+=name+",";if(Fail==name)throw new System.InvalidOperationException(name);}
  public void Prepare(){Hit("prepare");}
  public void CreateSuspended(LaunchSettings settings){Hit("create");
   if(settings.Application!=LaunchSettings.FixedApplication||settings.InheritHandles||settings.UseStandardHandles||!settings.Suspended||!settings.JobAtCreation)throw new System.Exception("unsafe_launch");
   ActualSession=settings.Session;if(Fail=="created_late")expired=true;
  }
  public Identity Bind(){Hit("bind");if(Fail=="bound_late")expired=true;return new Identity{Pid=9000,Birth="134368653102000000",Session=Fail=="wrong_tuple"?0:ActualSession,Sid=Fail=="wrong_child"?"S-1-5-21-1":"S-1-5-18",Image=LaunchSettings.FixedApplication};}
  public string SourceHash(){Hit("source");return Fail=="wrong_source"?"bad":"source";}
  public string ExecutableHash(){Hit("executable");return "exe";}
  public void Resume(){Hit("resume");started=true;}
  public bool Exited(){Hit("exit");if(Fail=="exited_expired")expired=true;return started&&!Timeout&&!TooLarge;}
  public bool Overflow(){Hit("overflow");return TooLarge;}
  public bool Expired(){Hit("deadline");return expired||(Timeout&&started);}
  public int ExitCode(){Hit("code");return Partial?1:0;}
  public void Terminate(){Hit("terminate");}
  public bool WaitEmpty(){Hit("empty");return !CleanupUnknown;}
  public bool Restore(){Hit("restore");return Fail!="restore_false";}
  public bool FilesUnchanged(){Hit("files");return true;}
  public void Fill(Receipt receipt){Hit("fill");receipt.ChildSession=ActualSession;}
  public void Dispose(){Hit("dispose");if(Fail=="cleanup_expired")expired=true;}
 }
}
'''
class HeldFileTests(unittest.TestCase):
    def test_serviced_powershell_can_have_two_links_but_private_files_cannot(self):
        before = Path(__file__).parent / 'fixtures/windows_uac_visual_bounds/v1/windows_uac_visual_bounds.cs.before.source'
        old = before.read_text(encoding='ascii')
        block = old[old.index(' public sealed class HeldFile'):old.index(' public sealed class Identity')]
        self.assertEqual('80d891a487deaef291f2601961443aa839931da1af81c5281cc5240bb9915b81',
                         hashlib.sha256(block.encode('ascii')).hexdigest())
        self.assertEqual([False, False, False, True, False, False, False], self.check_files(old))
        self.assertEqual([True, False, False, True, False, False, False], self.check_files(bounds.LAUNCHER))

    def check_files(self, launcher):
        shell = shutil.which('powershell.exe' if os.name == 'nt' else 'pwsh')
        if not shell:
            self.skipTest('PowerShell compiler unavailable')
        # Run the actual constructor and rechecks with ordinary temporary files.
        # Substitute just the fixed path and the Windows handle metadata boundary.
        prefix, marker, _ = launcher.partition(' public sealed class Identity {')
        self.assertTrue(marker)
        prefix = prefix[:prefix.index(' public sealed class Receipt')] + prefix[prefix.index(' [StructLayout'):]
        self.assertEqual(1, prefix.count(bounds.EXE))
        source = prefix.replace(bounds.EXE, 'system.exe') + r'''
 public static class Native {
  public static uint Links, Attributes, Index;
  public static bool GetFileInformationByHandle(IntPtr handle, out FileIdentity info) {
   info = new FileIdentity { Links=Links, Attributes=Attributes, IndexLow=Index };
   return true;
  }
 }
}
'''
        script = r'''
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition ([IO.File]::ReadAllText('test.cs'))
function CheckFile($path, $links, $attributes, $access, $share) {
 [VpnVisualBounds.Native]::Links=$links
 [VpnVisualBounds.Native]::Attributes=$attributes
 try {
  $file=[VpnVisualBounds.HeldFile]::new($path,$access,$share)
  try {
   if (-not $file.Same()) {throw 'unstable identity'}
   [VpnVisualBounds.Native]::Index++
   if ($file.Same()) {throw 'accepted replacement'}
   return $true
  } finally { $file.Dispose() }
 } catch {
  if ($_.Exception.GetBaseException().Message -ne 'file_identity') {throw}
  return $false
 }
}
$rows=@(
 CheckFile 'system.exe' 2 32 Read Read
 CheckFile 'system.exe' 0 32 Read Read
 CheckFile 'system.exe' 2 1024 Read Read
 CheckFile 'reader.ps1' 1 32 Read Read
 CheckFile 'reader.ps1' 2 32 Read Read
 CheckFile 'result.json' 2 32 Write ReadWrite
 CheckFile 'system.exe' 2 32 Read ReadWrite
)
[Console]::WriteLine(($rows|ConvertTo-Json -Compress))
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('system.exe', 'reader.ps1', 'result.json'):
                (root / name).touch()
            (root / 'test.cs').write_text(source, encoding='ascii')
            (root / 'test.ps1').write_text(script, encoding='ascii')
            run = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                                  '-File', 'test.ps1'], cwd=root, capture_output=True, timeout=30)
        self.assertEqual(0, run.returncode, run.stderr[-2000:])
        return json.loads(run.stdout)


@unittest.skipUnless(os.name=='nt'and shutil.which('powershell.exe'),'requires authorized Windows CI PowerShell/C# compiler; no compiler here')
class CompiledControllerTests(unittest.TestCase):
    def test_exact_published_before_compiler_warning_red_current_full_source_green(self):
        path=Path(__file__).parent/'fixtures/windows_uac_visual_bounds/ci-46325352611/windows_uac_visual_bounds.cs.before.source'
        before=path.read_bytes()
        self.assertEqual('358afc6146972111ef4d088920a6adab19918d71382ae93ec3b5ffa11ef159dc',hashlib.sha256(before).hexdigest())
        def compile_only(raw):
            script="$ErrorActionPreference='Stop';if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'PowerShell 5.1 required'};Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+base64.b64encode(raw).decode()+"')))"
            with tempfile.TemporaryDirectory()as directory:
                file=Path(directory)/'compile.ps1';file.write_text(script,encoding='utf-8')
                return subprocess.run(['powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(file)],capture_output=True,text=True,timeout=30)
        red=compile_only(before)
        self.assertNotEqual(0,red.returncode);self.assertRegex(red.stderr,r'(?is)(?:CS0168|Warning as Error).*ignored.*declared but never used')
        green=compile_only(bounds.LAUNCHER.encode('ascii'))
        self.assertEqual(0,green.returncode,green.stderr[-8000:]);self.assertEqual('',green.stderr.strip())

    def test_generated_parent_child_status_and_bootstrap_parse(self):
        expected=bounds.expected_tuple(MACHINE,BINDING,CONSENT)
        sources=[bounds.bounds_source(expected,'1'*64,visual._NATIVE_WINDOW),
                 bounds.bounds_source(expected,'1'*64,visual._NATIVE_WINDOW,status=True),
                 bounds.CHILD.replace('__NATIVE_WINDOW__',visual._NATIVE_WINDOW),bounds.BOOTSTRAP]
        encoded=base64.b64encode(json.dumps(sources).encode()).decode()
        script="$ErrorActionPreference='Stop';$sources=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'))|ConvertFrom-Json);foreach($source in $sources){$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors);if($errors.Count){throw ($errors|Out-String)}}"
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/'parse.ps1';path.write_text(script,encoding='utf-8');result=subprocess.run(['powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(path)],capture_output=True,text=True,timeout=30)
        self.assertEqual(0,result.returncode,result.stderr[-8000:])

    def test_actual_controller_binds_before_resume_and_holds_uncertainty(self):
        script=r'''$ErrorActionPreference='Stop'
Add-Type -TypeDefinition ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__SOURCE__')))
$cases=@('ok','prepare','create','bind','resume','deadline','overflow','partial','job','restore_false','dispose','wrong_source','wrong_child','wrong_tuple','created_late','bound_late','exited_expired','cleanup_expired')
$results=@(foreach($case in $cases){
 $boundary=New-Object VpnVisualBounds.Inert
 if($case -eq 'deadline'){$boundary.Timeout=$true}elseif($case -eq 'overflow'){$boundary.TooLarge=$true}elseif($case -eq 'partial'){$boundary.Partial=$true}elseif($case -eq 'job'){$boundary.CleanupUnknown=$true}elseif($case -ne 'ok'){$boundary.Fail=$case}
 $target=New-Object VpnVisualBounds.Target (7,'C:\Windows\Temp\reader.ps1','source','exe')
 $receipt=[VpnVisualBounds.Controller]::Run($boundary,$target)
 [ordered]@{case=$case;state=$receipt.State;reason=$receipt.Reason;cleanup=$receipt.Cleanup;active=$receipt.Active;session=$receipt.ChildSession;calls=$boundary.Calls}
})
[Console]::WriteLine(($results|ConvertTo-Json -Compress))
'''
        launcher=bounds.LAUNCHER
        if os.environ.get('VPN_UAC_BOUNDS_V1_DEADLINE')=='1':launcher=_deadline_before_launcher(launcher)
        script=script.replace('__SOURCE__',base64.b64encode((launcher+FAKE).encode()).decode())
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/'inert.ps1';path.write_text(script,encoding='utf-8');result=subprocess.run(['powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(path)],capture_output=True,text=True,timeout=60)
        self.assertEqual(0,result.returncode,result.stderr[-8000:]);rows=json.loads(result.stdout)
        if os.environ.get('VPN_UAC_BOUNDS_V1_DEADLINE')=='1':
            import sys
            observed={row['case']:row['state']for row in rows if row['case']in ('created_late','bound_late','exited_expired','cleanup_expired')}
            print('UAC_DEADLINE_BEFORE_OBSERVED='+json.dumps({'launcherSha256':hashlib.sha256(launcher.encode('ascii')).hexdigest(),'states':observed},sort_keys=True),file=sys.stderr)
        self.assertEqual('collected',rows[0]['state']);self.assertEqual(7,rows[0]['session']);self.assertEqual(0,rows[0]['active']);self.assertLess(rows[0]['calls'].index('prepare,'),rows[0]['calls'].index('create,'));self.assertLess(rows[0]['calls'].index('bind,'),rows[0]['calls'].index('resume,'))
        for row in rows[1:]:
            with self.subTest(case=row['case']):self.assertEqual('unknown',row['state'])
        for row in rows:
            if row['case']in ('created_late','bound_late','exited_expired','cleanup_expired'):self.assertEqual('deadline',row['reason'])
            if row['case']in ('prepare','create','bind','created_late','bound_late'):self.assertNotIn('resume,',row['calls'])
            self.assertIn('restore,',row['calls']);self.assertIn('dispose,',row['calls'])
    def test_same_compiled_deadline_scenario_fails_on_preserved_v1(self):
        import sys
        command=[sys.executable,'-m','unittest',__name__+'.CompiledControllerTests.test_actual_controller_binds_before_resume_and_holds_uncertainty']
        result=subprocess.run(command,env={**os.environ,'VPN_UAC_BOUNDS_V1_DEADLINE':'1'},capture_output=True,text=True,timeout=90)
        self.assertNotEqual(0,result.returncode);self.assertIn('Ran 1 test',result.stderr)
        self.assertNotIn('AddTypeCompilerError',result.stderr);self.assertNotIn('Warning as Error',result.stderr)
        found=re.search(r'^UAC_DEADLINE_BEFORE_OBSERVED=(\{[^\n]+\})$',result.stderr,re.M)
        self.assertIsNotNone(found,result.stderr[-8000:]);witness=json.loads(found[1])
        self.assertEqual(hashlib.sha256(_deadline_before_launcher(bounds.LAUNCHER).encode('ascii')).hexdigest(),witness['launcherSha256'])
        self.assertEqual({case:'collected'for case in ('created_late','bound_late','exited_expired','cleanup_expired')},witness['states'])

if __name__=='__main__':unittest.main()
