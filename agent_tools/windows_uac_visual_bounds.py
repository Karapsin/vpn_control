"""Fixed SYSTEM readhelper for capture edges, with no input/approval or public selectors.

Host packet custody proves the parent controller source; the stdin-executed parent
has no PSCommandPath claim. The child really runs the held fixed -File source.
Interrupted submission is consumed UNKNOWN. Only status reads may follow it.
"""
from __future__ import annotations
import base64
from contextlib import contextmanager
import os
import hashlib
import inspect
import json
from pathlib import Path
import re

_EXECUTING_CODE = inspect.currentframe().f_code
def _source_hold():
    if os.name=='nt':
        from .windows_source_custody import WindowsHeld
        return WindowsHeld()
    from .native_review_source_closure import _Held
    return _Held()


def _capture_sources():
    """Pin the executing owner and both fixed resources at import, with nofollow custody.

    The preliminary read supplies a digest only. Held bytes and generations, not
    that read, become the retained values. Request scopes reopen those same exact
    generations and keep the handles through rendering, dispatch and status.
    """
    held=_source_hold();pins={};raws={}
    try:
        for path in (Path(__file__).absolute(),Path(__file__).with_suffix('.cs').absolute(),
                     Path(__file__).with_name('windows_uac_visual_bounds_bootstrap.ps1').absolute()):
            raw=path.read_bytes()
            raw=held.read(str(path),hashlib.sha256(raw).hexdigest(),max_bytes=4*1024**2)
            pins[path.name]=(str(path),hashlib.sha256(raw).hexdigest(),held.files[str(path)][1])
            raws[path.name]=raw
        if _EXECUTING_CODE!=compile(raws[Path(__file__).name],__file__,'exec',dont_inherit=True):
            raise ValueError('windows_uac_visual_bounds_source_changed')
        held.finish();held.final_identity_pass()
        return pins,raws
    finally:held.close()


_SOURCE_PINS,_SOURCE_BYTES=_capture_sources()
LAUNCHER=_SOURCE_BYTES['windows_uac_visual_bounds.cs'].decode('ascii')
BOOTSTRAP=_SOURCE_BYTES['windows_uac_visual_bounds_bootstrap.ps1'].decode('ascii')


@contextmanager
def resource_scope():
    """A fixed-path owner/resource lifetime; no external selectors or test mode."""
    held=_source_hold()
    try:
        raw={}
        for name,(path,digest,pin)in _SOURCE_PINS.items():
            raw[name]=held.read(path,digest,max_bytes=4*1024**2)
            if held.files[path][1]!=pin:raise ValueError('windows_uac_visual_bounds_source_changed')
        def guard():
            held.finish();held.final_identity_pass()
            if (_EXECUTING_CODE!=compile(raw[Path(__file__).name],__file__,'exec',dont_inherit=True)
                    or type(LAUNCHER)is not str or LAUNCHER.encode('ascii')!=raw['windows_uac_visual_bounds.cs']
                    or type(BOOTSTRAP)is not str or BOOTSTRAP.encode('ascii')!=raw['windows_uac_visual_bounds_bootstrap.ps1']):
                raise ValueError('windows_uac_visual_bounds_source_changed')
        guard()
        try:yield guard
        finally:guard()
    finally:held.close()


EXE = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

# Both source files are fixed package resources. The native-window code is the
# existing collector, carried unchanged from windows_uac_visual._NATIVE_WINDOW.
CHILD = r'''$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$InformationPreference='SilentlyContinue'
function Need($value,$why){if(-not $value){throw $why}}
function Hash($path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Birth($process){$process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)}
function NeedVisualDeployment($expected){
 $machine=(Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 3).UUID
 Need ($machine -is [string] -and $machine.ToLowerInvariant() -ceq $expected) 'deployment'
}
function Microsoft($path){$s=Get-AuthenticodeSignature -LiteralPath $path;Need ($s.Status -eq 'Valid' -and $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -eq 'Microsoft Windows') 'signature'}
function Acl($path){
 $item=Get-Item -LiteralPath $path -Force;Need (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'reparse'
 $acl=Get-Acl -LiteralPath $path;Need ($acl.AreAccessRulesProtected -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-18') 'acl_owner'
 $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));Need ($rules.Count -eq 1 -and $rules[0].IdentityReference.Value -eq 'S-1-5-18' -and $rules[0].AccessControlType -eq 'Allow' -and $rules[0].FileSystemRights -eq 'FullControl') 'acl_rules'
}
$held=@();$result=$null
try {
 $directory=$PSScriptRoot;Acl $directory
 foreach($name in @('reader.ps1','launcher.source','request.json','identity.json','result.json')){Acl (Join-Path $directory $name)}
 $request=Get-Content -LiteralPath (Join-Path $directory 'request.json') -Raw|ConvertFrom-Json
 $identity=Get-Content -LiteralPath (Join-Path $directory 'identity.json') -Raw|ConvertFrom-Json
 Need ($request.nonce -cmatch '^[0-9a-f]{64}$' -and $identity.nonce -ceq $request.nonce) 'nonce'
 Need ($request.schemaVersion -eq 1 -and ($request.expected|ConvertTo-Json -Compress) -ceq ($identity.expected|ConvertTo-Json -Compress)) 'request_identity'
 $wanted=$request.expected
 Need ($wanted.qualifiedSessionId -gt 0 -and $wanted.qualifiedSessionId -le 16383) 'qualified_session'
 NeedVisualDeployment $wanted.deploymentId
 Need ((Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 3).LastBootUpTime.ToUniversalTime().ToFileTimeUtc().ToString() -ceq $wanted.bootFileTimeUtc) 'boot'
 Need ($PSCommandPath -ceq (Join-Path $directory 'reader.ps1') -and (Hash $PSCommandPath) -ceq $request.sourceSha256 -and $identity.sourceSha256 -ceq $request.sourceSha256) 'child_source'
 $launcherPath=Join-Path $directory 'launcher.source';Need ((Hash $launcherPath) -ceq $request.controllerSha256 -and $identity.controllerSha256 -ceq $request.controllerSha256) 'controller_source'
 $exe='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe';Microsoft $exe;Need ((Hash $exe) -ceq $request.executableSha256) 'executable_hash'
 # Child Add-Type/csc descendants start only after creation-time job association.
 Add-Type -TypeDefinition ([IO.File]::ReadAllText($launcherPath)) -ErrorAction Stop
 foreach($name in @('reader.ps1','launcher.source','request.json','identity.json')){$held+=New-Object VpnVisualBounds.HeldFile ((Join-Path $directory $name),[IO.FileAccess]::Read,[IO.FileShare]::Read)}
 Need ($held[0].Identity -ceq $identity.sourceFileId -and $held[1].Identity -ceq $identity.controllerFileId -and $held[2].Identity -ceq $identity.requestFileId) 'input_file_identity'
 $exeHeld=New-Object VpnVisualBounds.HeldFile ($exe,[IO.FileAccess]::Read,[IO.FileShare]::Read);$held+=$exeHeld
 $self=New-Object VpnVisualBounds.Identity $PID
 Need ($self.Pid -eq $identity.child.pid -and $self.Birth -ceq $identity.child.birth -and $self.Sid -ceq 'S-1-5-18' -and $self.Session -eq $wanted.qualifiedSessionId -and $self.Session -eq $identity.child.sessionId -and $self.Image -ieq $exe) 'child_identity'
 $parent=New-Object VpnVisualBounds.Identity ([int]$identity.parent.pid)
 Need ($parent.Birth -ceq $identity.parent.birth -and $parent.Sid -ceq 'S-1-5-18' -and $parent.Session -eq $identity.parent.sessionId -and $parent.Image -ieq $exe) 'parent_identity'
 $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+$PID) -OperationTimeoutSec 3
 Need ($process.ParentProcessId -eq $parent.Pid) 'parent_link'
 $explorer=Get-CimInstance Win32_Process -Filter ('ProcessId='+$wanted.explorerPid) -OperationTimeoutSec 3
 Need ($explorer.Name -ieq 'explorer.exe' -and $explorer.ExecutablePath -ieq 'C:\Windows\explorer.exe' -and $explorer.SessionId -eq $wanted.qualifiedSessionId -and (Birth (Get-Process -Id $wanted.explorerPid)) -ceq $wanted.explorerBirth) 'explorer_identity'
 $owner=Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid -OperationTimeoutSec 3;Need ($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $wanted.qualifiedAdministratorSid) 'explorer_owner'
 Microsoft $explorer.ExecutablePath
 $consents=@(Get-CimInstance Win32_Process -Filter "Name='consent.exe'" -OperationTimeoutSec 3)
 Need ($consents.Count -eq 1) 'consent_unique';$consent=$consents[0]
 Need ($consent.ProcessId -eq $wanted.consentPid -and $consent.SessionId -eq $wanted.qualifiedSessionId -and $consent.ExecutablePath -ieq 'C:\Windows\System32\consent.exe' -and (Birth (Get-Process -Id $wanted.consentPid)) -ceq $wanted.consentBirth) 'consent_identity'
 Microsoft $consent.ExecutablePath
 Need ($consent.ParentProcessId -eq (Get-CimInstance Win32_Service -Filter "Name='Appinfo'" -OperationTimeoutSec 3).ProcessId) 'consent_appinfo'
__NATIVE_WINDOW__
 # Communicate only a finite failure stage through the owned child's exit.
 # No exception text, window names or partial geometry crosses this boundary.
 if(-not ('VisualConsentWindow' -as [type])){exit 70}
 try {
  $windows=@([VisualConsentWindow]::Read([uint32]$wanted.consentPid,[uint32]$wanted.qualifiedSessionId))
 } catch {exit ([Math]::Max(70,[VisualConsentWindow]::Stage))}
 if($windows.Count -eq 0){exit ([Math]::Max(70,[VisualConsentWindow]::Stage))}
 if($windows.Count -gt 8){exit 84}
 Need ((Birth (Get-Process -Id $wanted.consentPid)) -ceq $wanted.consentBirth -and (Birth (Get-Process -Id $wanted.explorerPid)) -ceq $wanted.explorerBirth) 'generation_changed'
 foreach($file in $held){Need ($file.Same()) 'file_changed'}
 $body=([ordered]@{schemaVersion=1;nonce=$request.nonce;expected=$wanted;parent=$identity.parent;child=$identity.child;sourceSha256=$request.sourceSha256;controllerSha256=$request.controllerSha256;executableSha256=$request.executableSha256;windows=$windows}|ConvertTo-Json -Depth 12 -Compress)
 $bytes=(New-Object Text.UTF8Encoding $false).GetBytes($body);Need ($bytes.Length -gt 0 -and $bytes.Length -le 65536) 'output_bound'
 # Parent holds this exact precreated generation; no delete-sharing or inherited stdio.
 $result=New-Object VpnVisualBounds.HeldFile ((Join-Path $directory 'result.json'),[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
 Need ($result.Identity -ceq $identity.resultFileId) 'result_identity'
 $result.Stream.SetLength(0);$result.Stream.Write($bytes,0,$bytes.Length);$result.Stream.Flush($true)
} finally {
 if($null -ne $result){$result.Dispose()};foreach($file in $held){$file.Dispose()}
}
'''

PARENT = r'''$ErrorActionPreference='Stop'
__BOOTSTRAP__
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$InformationPreference='SilentlyContinue'
function Need($value,$why){if(-not $value){throw $why}}
function Hash($path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Birth($process){$process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)}
function NeedVisualDeployment($expected){
 $machine=(Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 3).UUID
 Need ($machine -is [string] -and $machine.ToLowerInvariant() -ceq $expected) 'deployment'
}
function SaveNew($path,$body){$f=New-Object IO.FileStream ($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$b=(New-Object Text.UTF8Encoding $false).GetBytes($body);$f.Write($b,0,$b.Length);$f.Flush($true)}finally{$f.Dispose()}}
function Secure($path,$directory){
 $sid=New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
 if($directory){$acl=New-Object Security.AccessControl.DirectorySecurity;$flags=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'}else{$acl=New-Object Security.AccessControl.FileSecurity;$flags=[Security.AccessControl.InheritanceFlags]::None}
 $acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($sid)
 $rule=New-Object Security.AccessControl.FileSystemAccessRule ($sid,[Security.AccessControl.FileSystemRights]::FullControl,$flags,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
 $acl.AddAccessRule($rule)
 if($directory){$info=New-Object IO.DirectoryInfo $path;$info.Create($acl)}else{Set-Acl -LiteralPath $path -AclObject $acl}
}
$payload=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__'))|ConvertFrom-Json)
$expected=$payload.expected;$nonce=$payload.nonce
$directory=Join-Path 'C:\Windows\Temp' ('vpn-control-visual-bounds-'+$nonce)
$r=[ordered]@{schemaVersion=1;state='unknown';nonce=$nonce;expected=$expected;reason='unsettled';replayAllowed=$false}
$held=@();$controller=$null;$resultHeld=$null
try {
 Need ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq 'S-1-5-18') 'system_only'
 NeedVisualDeployment $expected.deploymentId
 Need ((Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 3).LastBootUpTime.ToUniversalTime().ToFileTimeUtc().ToString() -ceq $expected.bootFileTimeUtc) 'boot'
 Need (-not (Test-Path -LiteralPath $directory)) 'intent_consumed'
 Need (-not ((Get-Item -LiteralPath 'C:\Windows\Temp' -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) 'ancestor_reparse'
 Secure $directory $true
 # A create-only guest intent precedes all compiler/helper launch. No exception retries it.
 SaveNew (Join-Path $directory 'intent.json') ($payload|ConvertTo-Json -Depth 10 -Compress)
 $source=Join-Path $directory 'reader.ps1';$controllerSource=Join-Path $directory 'launcher.source';$request=Join-Path $directory 'request.json';$result=Join-Path $directory 'result.json';$identity=Join-Path $directory 'identity.json'
 SaveNew $source ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload.child)))
 SaveNew $controllerSource ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload.controller)))
 SaveNew $result ''
 $exe='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
 $signature=Get-AuthenticodeSignature -LiteralPath $exe;Need ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -eq 'Microsoft Windows') 'fixed_executable'
 $sourceHash=Hash $source;$controllerHash=Hash $controllerSource;$executableHash=Hash $exe
 Need ($sourceHash -ceq $payload.sourceSha256 -and $controllerHash -ceq $payload.controllerSha256) 'source_hash'
 $req=[ordered]@{schemaVersion=1;nonce=$nonce;expected=$expected;sourceSha256=$sourceHash;controllerSha256=$controllerHash;executableSha256=$executableHash}
 SaveNew $request ($req|ConvertTo-Json -Depth 10 -Compress)
 foreach($name in @('intent.json','reader.ps1','launcher.source','request.json','result.json')){Secure (Join-Path $directory $name) $false}
 CompileOwned $directory $controllerSource $exe
 # Independent parent custody survives the controller's complete handle cleanup.
 foreach($path in @($source,$controllerSource,$request,$exe)){$held+=New-Object VpnVisualBounds.HeldFile ($path,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
 $resultHeld=New-Object VpnVisualBounds.HeldFile ($result,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
 $parent=New-Object VpnVisualBounds.Identity $PID
 $parentRecord=[ordered]@{pid=$parent.Pid;birth=$parent.Birth;sessionId=$parent.Session;sid=$parent.Sid;image=$parent.Image}
 $identityRecord=[ordered]@{schemaVersion=1;nonce=$nonce;expected=$expected;parent=$parentRecord;sourceSha256=$sourceHash;controllerSha256=$controllerHash;executableSha256=$executableHash;resultFileId=$resultHeld.Identity;sourceFileId=$held[0].Identity;controllerFileId=$held[1].Identity;requestFileId=$held[2].Identity}
 $controller=New-Object VpnVisualBounds.Live ([int]$expected.qualifiedSessionId,$source,$sourceHash,$executableHash,$result,$request,$controllerSource,$identity,($identityRecord|ConvertTo-Json -Depth 10 -Compress))
 $target=New-Object VpnVisualBounds.Target ([int]$expected.qualifiedSessionId,$source,$sourceHash,$executableHash)
 $receipt=[VpnVisualBounds.Controller]::Run($controller,$target)
 if($receipt.Reason -ceq 'child_failed' -and $receipt.ExitCode -ge 70 -and $receipt.ExitCode -le 84){
  $r.readerExit=$receipt.ExitCode
 }
 Need ($receipt.State -ceq 'collected' -and $receipt.Active -eq 0 -and $receipt.Cleanup -and $receipt.PrivilegesRestored -and $receipt.ExitCode -eq 0) ('helper_'+$receipt.Reason)
 Need ($resultHeld.Same() -and $resultHeld.Stream.Length -gt 0 -and $resultHeld.Stream.Length -le 65536) 'result_generation'
 $resultHeld.Stream.Position=0;$bytes=New-Object byte[] ([int]$resultHeld.Stream.Length);$count=$resultHeld.Stream.Read($bytes,0,$bytes.Length);Need ($count -eq $bytes.Length) 'partial_result'
 $body=[Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json
 Need ($body.nonce -ceq $nonce -and ($body.expected|ConvertTo-Json -Compress) -ceq ($expected|ConvertTo-Json -Compress)) 'result_identity'
 Need ($body.child.pid -eq $receipt.ChildPid -and $body.child.birth -ceq $receipt.ChildBirth -and $body.child.sessionId -eq $expected.qualifiedSessionId -and $body.child.sid -ceq 'S-1-5-18') 'result_child'
 Need (($body.parent|ConvertTo-Json -Compress) -ceq ($parentRecord|ConvertTo-Json -Compress) -and $body.sourceSha256 -ceq $sourceHash -and $body.controllerSha256 -ceq $controllerHash -and $body.executableSha256 -ceq $executableHash) 'result_source'
 foreach($file in $held){Need ($file.Same()) 'held_generation'}
 Need (-not $controller.Expired()) 'helper_deadline'
 $r=[ordered]@{schemaVersion=1;state='collected';nonce=$nonce;expected=$expected;parent=$parentRecord;child=[ordered]@{pid=$receipt.ChildPid;birth=$receipt.ChildBirth;sessionId=$receipt.ChildSession;sid=$receipt.ChildSid;image=$receipt.ChildImage};source=[ordered]@{sha256=$sourceHash;controllerSha256=$controllerHash;executableSha256=$executableHash;resultFileId=$resultHeld.Identity};cleanup=[ordered]@{verified=$true;jobActiveProcesses=0;privilegesRestored=$true;handlesClosed=$true};windows=@($body.windows);replayAllowed=$false}
} catch {$r.reason='helper_unknown';$r.errorClass=$_.Exception.GetType().Name} finally {
 try {if($null -ne $resultHeld){$resultHeld.Dispose()};foreach($file in $held){$file.Dispose()}}catch{$r=[ordered]@{schemaVersion=1;state='unknown';nonce=$nonce;expected=$expected;reason='cleanup_unknown';replayAllowed=$false}}
}
if($r.state -ceq 'collected' -and $controller.Expired()){$r=[ordered]@{schemaVersion=1;state='unknown';nonce=$nonce;expected=$expected;reason='helper_deadline';replayAllowed=$false}}
try {if(Test-Path -LiteralPath (Join-Path $directory 'intent.json')){SaveNew (Join-Path $directory 'terminal.json') ($r|ConvertTo-Json -Depth 14 -Compress);Secure (Join-Path $directory 'terminal.json') $false}}catch{$r=[ordered]@{schemaVersion=1;state='unknown';nonce=$nonce;expected=$expected;reason='journal_unknown';replayAllowed=$false}}
[Console]::WriteLine(($r|ConvertTo-Json -Depth 14 -Compress))
'''

STATUS = r'''$ErrorActionPreference='Stop'
$payload=([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__'))|ConvertFrom-Json)
$r=[ordered]@{schemaVersion=1;state='unknown';nonce=$payload.nonce;expected=$payload.expected;reason='original_unsettled';replayAllowed=$false}
try {
 if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18'){throw 'system_only'}
 $directory=Join-Path 'C:\Windows\Temp' ('vpn-control-visual-bounds-'+$payload.nonce)
 $path=Join-Path $directory 'terminal.json'
 if(Test-Path -LiteralPath $path){
  foreach($p in @($directory,$path)){
   if((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse'}
   $acl=Get-Acl -LiteralPath $p;if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne 'S-1-5-18'){throw 'acl'}
   $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]));if($rules.Count -ne 1 -or $rules[0].IdentityReference.Value -cne 'S-1-5-18' -or $rules[0].AccessControlType -ne 'Allow'){throw 'acl_rules'}
  }
  $f=New-Object IO.FileStream ($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
  try {if($f.Length -le 0 -or $f.Length -gt 65536){throw 'bound'};$reader=New-Object IO.StreamReader $f;try{$v=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}}finally{$f.Dispose()}
  if($v.nonce -cne $payload.nonce -or ($v.expected|ConvertTo-Json -Compress) -cne ($payload.expected|ConvertTo-Json -Compress)){throw 'identity'};$r=$v
 }
} catch { }
[Console]::WriteLine(($r|ConvertTo-Json -Depth 14 -Compress))
'''


def expected_tuple(deployment, binding, consent):
    """Only callers which already validated visual binding and signed census use this."""
    if (type(deployment) is not str or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', deployment) is None
            or type(binding) is not dict or type(consent) is not dict):
        raise ValueError('instance_uac_bounds_identity')
    value={'deploymentId':deployment,'bootFileTimeUtc':binding['bootFileTimeUtc'],
           'qualifiedAdministratorSid':binding['sid'],'qualifiedSessionId':binding['sessionId'],
           'explorerPid':binding['explorerPid'],'explorerBirth':binding['explorerBirth'],
           'consentPid':consent['pid'],'consentBirth':consent['birth']}
    if (type(value['qualifiedSessionId']) is not int or not 0<value['qualifiedSessionId']<=16383
            or consent.get('sessionId')!=value['qualifiedSessionId']
            or re.fullmatch(r'S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+',str(value['qualifiedAdministratorSid'])) is None
            or any(type(value[k]) is not int or value[k]<=0 for k in ('explorerPid','consentPid'))
            or any(type(value[k]) is not str or re.fullmatch(r'[1-9][0-9]{0,19}',value[k]) is None for k in ('bootFileTimeUtc','explorerBirth','consentBirth'))):
        raise ValueError('instance_uac_bounds_identity')
    return value


def _bounds_source_payload(expected, nonce, native_window, *, status=False):
    """Emit only the fixed reader or its status-only journal read; no arbitrary command."""
    if type(nonce) is not str or re.fullmatch('[0-9a-f]{64}',nonce) is None:
        raise ValueError('instance_uac_bounds_nonce')
    payload={'schemaVersion':1,'expected':expected,'nonce':nonce}
    if not status:
        child=CHILD.replace('__NATIVE_WINDOW__',native_window)
        payload.update(child=base64.b64encode(child.encode('ascii')).decode(),controller=base64.b64encode(LAUNCHER.encode('ascii')).decode(),
                       sourceSha256=hashlib.sha256(child.encode('ascii')).hexdigest(),controllerSha256=hashlib.sha256(LAUNCHER.encode('ascii')).hexdigest())
    encoded=base64.b64encode(json.dumps(payload,separators=(',',':')).encode('ascii')).decode()
    return (STATUS if status else PARENT.replace('__BOOTSTRAP__',BOOTSTRAP)).replace('__PAYLOAD__',encoded)


def bounds_source(expected, nonce, native_window, *, status=False):
    """Public local renderer refuses stale loaded owners/resources before use."""
    with resource_scope():
        return _bounds_source_payload(expected,nonce,native_window,status=status)


def bounds_read(expected, nonce, value, child_sha, controller_sha):
    """Admit no bounds until exact identity, source, exit/job0 and cleanup receipts agree."""
    stages = ('compiler', 'session', 'station', 'station_switch', 'input_desktop',
              'desktop_name', 'winlogon', 'dpi', 'enumeration', 'cloaking', 'frame',
              'occlusion', 'window', 'restore', 'multiple_windows')
    if (type(value) is dict and value.get('state') == 'unknown' and value.get('reason') == 'helper_unknown'
            and value.get('replayAllowed') is False and value.get('nonce') == nonce and value.get('expected') == expected
            and type(value.get('readerExit')) is int and 70 <= value['readerExit'] < 70 + len(stages)):
        raise ValueError('instance_uac_bounds_' + stages[value['readerExit'] - 70])
    def need(ok):
        if not ok:raise ValueError('instance_uac_visual_bounds_unavailable')
    need(type(value) is dict and set(value)=={'schemaVersion','state','nonce','expected','parent','child','source','cleanup','windows','replayAllowed'})
    need(type(value['schemaVersion']) is int and value['schemaVersion']==1 and value['state']=='collected'
         and value['nonce']==nonce and value['expected']==expected and value['replayAllowed'] is False)
    need(value['cleanup']=={'verified':True,'jobActiveProcesses':0,'privilegesRestored':True,'handlesClosed':True}
         and type(value['cleanup']) is dict and all(type(value['cleanup'][k]) is bool for k in ('verified','privilegesRestored','handlesClosed'))
         and type(value['cleanup']['jobActiveProcesses']) is int)
    child=value['child'];parent=value['parent'];source=value['source']
    for row in (child,parent):
        need(type(row) is dict and set(row)=={'pid','birth','sessionId','sid','image'}
             and type(row['pid']) is int and row['pid']>0 and type(row['birth']) is str and re.fullmatch('[1-9][0-9]{0,19}',row['birth']) is not None
             and type(row['sessionId']) is int and row['sid']=='S-1-5-18' and type(row['image']) is str and row['image'].casefold()==EXE.casefold())
    need(child['sessionId']==expected['qualifiedSessionId'] and child['pid']!=parent['pid'] and parent['sessionId']==0)
    need(type(source) is dict and set(source)=={'sha256','controllerSha256','executableSha256','resultFileId'}
         and source['sha256']==child_sha and source['controllerSha256']==controller_sha
         and type(source['executableSha256']) is str and re.fullmatch('[0-9a-f]{64}',source['executableSha256']) is not None
         and type(source['resultFileId']) is str and re.fullmatch('[0-9]+:[0-9]+:[0-9]+',source['resultFileId']) is not None)
    need(type(value['windows']) is list and 1<=len(value['windows'])<=8)
    return value['windows'],value
