$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'PowerShell 5.1 required'}
$fixture=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'input.json') -Raw|ConvertFrom-Json
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($fixture.bootstrap,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
# Retain real Reflection.Emit/PInvoke declaration coverage separately from the
# inert controller boundary. Declaring/inspecting methods calls no native export.
$realDeclarationMetadataObserved=$false
$imageDeclarationObserved=$false
$factory=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'NewVisualCompilerApi'},$true))
if($factory.Count -eq 1){
 Invoke-Expression $factory[0].Extent.Text
 $declared=NewVisualCompilerApi
 foreach($name in @('InitializeProcThreadAttributeList','UpdateProcThreadAttribute','DeleteProcThreadAttributeList','CreateProcessW','IsProcessInJob')){
  $method=$declared.GetMethod($name);if($null -eq $method){throw 'missing real native declaration'}
  $attribute=@($method.GetCustomAttributes([Runtime.InteropServices.DllImportAttribute],$false))
  if($attribute.Count -ne 1 -or $attribute[0].Value -cne 'kernel32.dll' -or $attribute[0].CharSet -ne [Runtime.InteropServices.CharSet]::Unicode){throw 'real native declaration metadata'}
 }
 if($null -ne $declared.GetMethod('AssignProcessToJobObject')){throw 'post-create assignment declaration remains'}
 $parameters=$declared.GetMethod('InitializeProcThreadAttributeList').GetParameters()
 if($parameters.Count -ne 4 -or $parameters[3].ParameterType -ne [IntPtr].MakeByRefType()){throw 'real attribute-list signature'}
 if($declared.GetMethod('UpdateProcThreadAttribute').GetParameters().Count -ne 7 -or $declared.GetMethod('DeleteProcThreadAttributeList').ReturnType -ne [void]){throw 'real job-list signature'}
 $parameters=$declared.GetMethod('CreateProcessW').GetParameters()
 if($parameters.Count -ne 10 -or $parameters[4].ParameterType -ne [bool] -or $parameters[8].ParameterType -ne [IntPtr] -or $parameters[9].ParameterType -ne [IntPtr]){throw 'real process signature'}
 $imageMethod=$declared.GetMethod('QueryFullProcessImageNameW')
 if($null -ne $imageMethod){
  $imageImport=@($imageMethod.GetCustomAttributes([Runtime.InteropServices.DllImportAttribute],$false))
  $p=$imageMethod.GetParameters()
  if($imageImport.Count -ne 1 -or $imageImport[0].Value -cne 'kernel32.dll' -or $imageImport[0].CharSet -ne [Runtime.InteropServices.CharSet]::Unicode -or $imageMethod.ReturnType -ne [bool] -or $p.Count -ne 4 -or $p[0].ParameterType -ne [IntPtr] -or $p[1].ParameterType -ne [uint32] -or $p[2].ParameterType -ne [Text.StringBuilder] -or $p[3].ParameterType -ne [uint32].MakeByRefType()){throw 'real process image signature'}
  $imageDeclarationObserved=$true
 }
 $realDeclarationMetadataObserved=$true
}
Add-Type -TypeDefinition $fixture.inert -OutputAssembly (Join-Path $PSScriptRoot 'inert.dll') -OutputType Library -ErrorAction Stop
[void][Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'inert.dll')))
[InertCompiler]::Output=[IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'inert.dll'))
# Explicit finite OS portability seam: alpha-bind only the native declaration
# factory and native static API type. Every controller statement, argument,
# condition, ordering, timeout, cleanup and result check stays byte-for-byte from
# the supplied actual source. No P/Invoke is emitted and no native API is called.
# This supports the original inline-v1 emitter without copying its control logic.
foreach($name in @('NewVisualCompilerApi','NewVisualCompilerClock','CompileOwned')){
 $nodes=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name},$true))
 if($nodes.Count -eq 0 -and $name -cne 'CompileOwned'){continue}
 if($nodes.Count -ne 1){throw 'production function absent'}
 $actual=$nodes[0].Extent.Text
 $bound=$actual.Replace('[AppDomain]','[InertAppDomain]').Replace('[VpnVisualBootstrap]','[InertCompiler]')
 Invoke-Expression $bound
}
# Only the monotonic clock implementation is replaced by a deterministic clock;
# the actual controller performs every deadline decision using that interface.
function NewVisualCompilerClock { New-Object InertCompilerClock }
function Need($ok,$reason){if(-not $ok){throw $reason}}
function SaveNew($path,$body){$file=New-Object IO.FileStream ($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$bytes=[Text.Encoding]::UTF8.GetBytes($body);$file.Write($bytes,0,$bytes.Length)}finally{$file.Dispose()}}
function Secure($path,$directory){} # ACL behavior is outside this inert API test.
$tokens=$null;$errors=$null;$parentAst=[Management.Automation.Language.Parser]::ParseInput($fixture.parent,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
$birth=@($parentAst.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Birth'},$true))
if($birth.Count -ne 1){throw 'production Birth function absent'}
Invoke-Expression $birth[0].Extent.Text
$identity=$fixture.nativeIdentity
if($null -ne $identity){[InertCompiler]::ChildPid=[int]$identity.actualChildPid}
# Map the observed distinct child to a different inert PID if the runner happens to use it.
if([InertCompiler]::ChildPid -eq $PID){[InertCompiler]::ChildPid=[InertCompiler]::ChildPid+1}
$parentSession=if($null -eq $identity){0}else{[int]$identity.expectedParentSessionId}
$childSession=if($null -eq $identity){0}else{[int]$identity.childSessionId}
$ownerReturn=if($null -eq $identity){0}else{[int]$identity.ownerReturnValue}
function Get-Process($Id){
 if($Id -eq $PID){return [pscustomobject]@{SessionId=$parentSession}}
 if($Id -ne [InertCompiler]::ChildPid){throw 'unexpected inert process PID'}
 [pscustomobject]@{StartTime=[DateTime]::FromFileTimeUtc(134368653100000000L)}
}
function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec){
 if($ClassName -cne 'Win32_Process' -or $Filter -cne ('ProcessId='+[InertCompiler]::ChildPid) -or $OperationTimeoutSec -ne 3){throw 'unexpected inert process CIM request'}
 $parentPid=if($case -ceq 'wrong-parent'){$PID+1}else{$PID}
 $session=if($case -ceq 'wrong-session'){$childSession+1}else{$childSession}
 $image=switch -CaseSensitive ($case){'native-missing-cim-image'{$null};'empty-cim-image'{''};default{[InertCompiler]::Exe}}
 [pscustomobject]@{ParentProcessId=$parentPid;ExecutablePath=$image;SessionId=$session}
}
function Invoke-CimMethod($InputObject,$MethodName,$OperationTimeoutSec){
 if($null -eq $InputObject -or $MethodName -cne 'GetOwnerSid' -or $OperationTimeoutSec -ne 3){throw 'unexpected inert process owner query'}
 $result=if($case -ceq 'owner-query-failed'){$ownerReturn+2}else{$ownerReturn}
 $sid=if($case -ceq 'wrong-owner-sid'){'S-1-5-19'}else{'S-1-5-18'}
 [pscustomobject]@{ReturnValue=$result;Sid=$sid}
}
$cases=if($null -ne $fixture.cases){$fixture.cases}else{@('ok','attribute-init','attribute-update','create-unknown','job-binding','resume-refused','created-late','bound-late','exited-expired','cleanup-expired','cleanup-unknown','handle-close')}
$rows=@(foreach($case in $cases){
 $directory=Join-Path $PSScriptRoot $case;[void][IO.Directory]::CreateDirectory($directory)
 $source=Join-Path $directory 'launcher.source';[IO.File]::WriteAllText($source,'inert held compiler source')
 $exe='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
 [InertCompiler]::Reset($case);[InertCompiler]::Directory=$directory;[InertCompiler]::Exe=$exe
 $accepted=$false;$reason=''
 try {CompileOwned $directory $source $exe;$accepted=$true}catch{$reason=$_.Exception.Message}
 [ordered]@{case=$case;accepted=$accepted;reason=$reason;calls=[InertCompiler]::Calls;attributesAlive=[InertCompiler]::AttributesAlive;jobClosed=[InertCompiler]::JobClosed;declarations=[InertCompiler]::Declarations;realDeclarationMetadataObserved=$realDeclarationMetadataObserved;imageDeclarationObserved=$imageDeclarationObserved}
})
[Console]::WriteLine(($rows|ConvertTo-Json -Depth 6 -Compress))
