$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'PowerShell 5.1 required'}
$fixture=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'input.json') -Raw|ConvertFrom-Json
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($fixture.bootstrap,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
# Retain real Reflection.Emit/PInvoke declaration coverage separately from the
# inert controller boundary. Declaring/inspecting methods calls no native export.
$realDeclarationMetadataObserved=$false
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
function Birth($process){'134368653100000000'}
function Get-Process($Id){[pscustomobject]@{SessionId=0}}
function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec){[pscustomobject]@{ParentProcessId=$PID;ExecutablePath=[InertCompiler]::Exe;SessionId=0}}
function Invoke-CimMethod($InputObject,$MethodName,$OperationTimeoutSec){[pscustomobject]@{ReturnValue=0;Sid='S-1-5-18'}}
$rows=@(foreach($case in @('ok','attribute-init','attribute-update','create-unknown','job-binding','resume-refused','created-late','bound-late','exited-expired','cleanup-expired','cleanup-unknown','handle-close')){
 $directory=Join-Path $PSScriptRoot $case;[void][IO.Directory]::CreateDirectory($directory)
 $source=Join-Path $directory 'launcher.source';[IO.File]::WriteAllText($source,'inert held compiler source')
 $exe='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
 [InertCompiler]::Reset($case);[InertCompiler]::Directory=$directory;[InertCompiler]::Exe=$exe
 $accepted=$false;$reason=''
 try {CompileOwned $directory $source $exe;$accepted=$true}catch{$reason=$_.Exception.Message}
 [ordered]@{case=$case;accepted=$accepted;reason=$reason;calls=[InertCompiler]::Calls;attributesAlive=[InertCompiler]::AttributesAlive;jobClosed=[InertCompiler]::JobClosed;declarations=[InertCompiler]::Declarations;realDeclarationMetadataObserved=$realDeclarationMetadataObserved}
})
[Console]::WriteLine(($rows|ConvertTo-Json -Depth 6 -Compress))
