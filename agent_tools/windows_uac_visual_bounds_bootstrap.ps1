# Reflection.Emit declares P/Invoke only; it starts no compiler. The compiler's
# PowerShell and any csc descendants belong to their own suspended-bound job.
function NewVisualCompilerApi {
 $name=New-Object Reflection.AssemblyName 'VpnVisualBootstrap'
 $assembly=[AppDomain]::CurrentDomain.DefineDynamicAssembly($name,[Reflection.Emit.AssemblyBuilderAccess]::Run)
 $module=$assembly.DefineDynamicModule('Native');$type=$module.DefineType('VpnVisualBootstrap',[Reflection.TypeAttributes]'Public,Sealed,Abstract')
 function Export($name,$dll,$return,$parameters){
  $method=$type.DefinePInvokeMethod($name,$dll,[Reflection.MethodAttributes]'Public,Static,PinvokeImpl',[Reflection.CallingConventions]::Standard,$return,[Type[]]$parameters,[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode)
  $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
 }
 Export 'CreateJobObjectW' 'kernel32.dll' ([IntPtr]) @([IntPtr],[string])
 Export 'SetInformationJobObject' 'kernel32.dll' ([bool]) @([IntPtr],[int],[IntPtr],[uint32])
 Export 'QueryInformationJobObject' 'kernel32.dll' ([bool]) @([IntPtr],[int],[IntPtr],[uint32],[IntPtr])
 Export 'IsProcessInJob' 'kernel32.dll' ([bool]) @([IntPtr],[IntPtr],[bool].MakeByRefType())
 Export 'InitializeProcThreadAttributeList' 'kernel32.dll' ([bool]) @([IntPtr],[int],[uint32],[IntPtr].MakeByRefType())
 Export 'UpdateProcThreadAttribute' 'kernel32.dll' ([bool]) @([IntPtr],[uint32],[IntPtr],[IntPtr],[IntPtr],[IntPtr],[IntPtr])
 Export 'DeleteProcThreadAttributeList' 'kernel32.dll' ([void]) @([IntPtr])
 Export 'CreateProcessW' 'kernel32.dll' ([bool]) @([string],[Text.StringBuilder],[IntPtr],[IntPtr],[bool],[uint32],[IntPtr],[string],[IntPtr],[IntPtr])
 Export 'QueryFullProcessImageNameW' 'kernel32.dll' ([bool]) @([IntPtr],[uint32],[Text.StringBuilder],[uint32].MakeByRefType())
 Export 'ResumeThread' 'kernel32.dll' ([uint32]) @([IntPtr])
 Export 'WaitForSingleObject' 'kernel32.dll' ([uint32]) @([IntPtr],[uint32])
 Export 'GetExitCodeProcess' 'kernel32.dll' ([bool]) @([IntPtr],[uint32].MakeByRefType())
 Export 'TerminateProcess' 'kernel32.dll' ([bool]) @([IntPtr],[uint32])
 Export 'TerminateJobObject' 'kernel32.dll' ([bool]) @([IntPtr],[uint32])
 Export 'CloseHandle' 'kernel32.dll' ([bool]) @([IntPtr])
 $type.CreateType()
}
function NewVisualCompilerClock { [Diagnostics.Stopwatch]::StartNew() }
function CompileOwned($directory,$controllerSource,$exe){
 # Production always uses these fixed native declarations and a monotonic clock.
 # Tests execute this exact controller in isolation over inert boundary objects.
 $native=NewVisualCompilerApi
 $compileSource=Join-Path $directory 'compile.ps1';$dll=Join-Path $directory 'launcher.dll'
 SaveNew $compileSource '$ErrorActionPreference="Stop";Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot "launcher.source"))) -OutputAssembly (Join-Path $PSScriptRoot "launcher.dll") -OutputType Library -ErrorAction Stop'
 Secure $compileSource $false
 $pins=@();$job=[IntPtr]::Zero;$process=[IntPtr]::Zero;$thread=[IntPtr]::Zero;$allocations=@();$complete=$false;$empty=$false;$clean=$true;$attributes=[IntPtr]::Zero;$attributeReady=$false;$deadline=$null
 try {
  foreach($path in @($compileSource,$controllerSource,$exe)){$pins+=New-Object IO.FileStream ($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
  $job=$native::CreateJobObjectW([IntPtr]::Zero,$null);Need ($job -ne [IntPtr]::Zero) 'compiler_job'
  $limitSize=if([IntPtr]::Size -eq 8){144}else{112};$limit=[Runtime.InteropServices.Marshal]::AllocHGlobal($limitSize);$allocations+=$limit
  for($i=0;$i -lt $limitSize;$i++){[Runtime.InteropServices.Marshal]::WriteByte($limit,$i,0)}
  [Runtime.InteropServices.Marshal]::WriteInt32($limit,16,0x2000)
  Need ($native::SetInformationJobObject($job,9,$limit,$limitSize)) 'compiler_job_limits'
  # Associate the kill-on-close job at creation, before any process can exist
  # outside it. JOB_LIST does not make interrupted creation a known outcome.
  $attributeSize=[IntPtr]::Zero
  [void]$native::InitializeProcThreadAttributeList([IntPtr]::Zero,1,0,[ref]$attributeSize)
  Need ($attributeSize.ToInt64() -gt 0 -and $attributeSize.ToInt64() -le 65536) 'compiler_attribute_size'
  $attributes=[Runtime.InteropServices.Marshal]::AllocHGlobal($attributeSize);$allocations+=$attributes
  Need ($native::InitializeProcThreadAttributeList($attributes,1,0,[ref]$attributeSize)) 'compiler_attribute_init'
  $attributeReady=$true
  $jobValue=[Runtime.InteropServices.Marshal]::AllocHGlobal([IntPtr]::Size);$allocations+=$jobValue
  [Runtime.InteropServices.Marshal]::WriteIntPtr($jobValue,$job)
  Need ($native::UpdateProcThreadAttribute($attributes,0,[IntPtr]0x0002000d,$jobValue,([IntPtr]([IntPtr]::Size)),[IntPtr]::Zero,[IntPtr]::Zero)) 'compiler_job_attribute'
  $plainSiSize=if([IntPtr]::Size -eq 8){104}else{68};$siSize=$plainSiSize+[IntPtr]::Size;$piSize=[IntPtr]::Size*2+8
  $si=[Runtime.InteropServices.Marshal]::AllocHGlobal($siSize);$pi=[Runtime.InteropServices.Marshal]::AllocHGlobal($piSize);$allocations+=$si;$allocations+=$pi
  for($i=0;$i -lt $siSize;$i++){[Runtime.InteropServices.Marshal]::WriteByte($si,$i,0)};for($i=0;$i -lt $piSize;$i++){[Runtime.InteropServices.Marshal]::WriteByte($pi,$i,0)}
  [Runtime.InteropServices.Marshal]::WriteInt32($si,0,$siSize)
  [Runtime.InteropServices.Marshal]::WriteIntPtr($si,$plainSiSize,$attributes)
  $command=New-Object Text.StringBuilder ('"'+$exe+'" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$compileSource+'"')
  $deadline=NewVisualCompilerClock
  Need ($native::CreateProcessW($exe,$command,[IntPtr]::Zero,[IntPtr]::Zero,$false,0x08080004,[IntPtr]::Zero,$directory,$si,$pi)) 'compiler_create_unknown'
  $process=[Runtime.InteropServices.Marshal]::ReadIntPtr($pi,0);$thread=[Runtime.InteropServices.Marshal]::ReadIntPtr($pi,[IntPtr]::Size);$childPid=[Runtime.InteropServices.Marshal]::ReadInt32($pi,[IntPtr]::Size*2)
  # Bind this generation before resume. No inherited handles or standard streams.
  $child=Get-CimInstance Win32_Process -Filter ('ProcessId='+$childPid) -OperationTimeoutSec 3
  $childBirth=Birth (Get-Process -Id $childPid);$owner=Invoke-CimMethod -InputObject $child -MethodName GetOwnerSid -OperationTimeoutSec 3
  Need ($childBirth -cmatch '^[1-9][0-9]{0,19}$' -and $child.ParentProcessId -eq $PID -and $child.SessionId -eq (Get-Process -Id $PID).SessionId -and $owner.ReturnValue -eq 0 -and $owner.Sid -ceq 'S-1-5-18') 'compiler_identity'
  # CIM can omit ExecutablePath while this process is suspended. Use the creation handle.
  $imageCapacity=32768;$image=[Text.StringBuilder]::new($imageCapacity);$imageLength=[uint32]$imageCapacity
  $imageRead=$native::QueryFullProcessImageNameW($process,[uint32]0,$image,[ref]$imageLength)
  Need ($imageRead -is [bool] -and $imageRead -and $imageLength -gt 0 -and $imageLength -lt $imageCapacity -and $image.Length -eq $imageLength -and $image.ToString() -ieq $exe) 'compiler_identity'
  $inside=$false;Need ($native::IsProcessInJob($process,$job,[ref]$inside) -and $inside) 'compiler_job_binding'
  Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
  Need ($native::ResumeThread($thread) -eq 1) 'compiler_resume_unknown'
  while($true){
   Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
   $exited=($native::WaitForSingleObject($process,0) -eq 0)
   Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
   if($exited){break}
   if(Test-Path -LiteralPath $dll){Need ((Get-Item -LiteralPath $dll).Length -le 8388608) 'compiler_overflow'}
   Start-Sleep -Milliseconds 20
  }
  $exitCode=[uint32]0;Need ($native::GetExitCodeProcess($process,[ref]$exitCode) -and $exitCode -eq 0) 'compiler_exit'
  Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
  $complete=$true
 } finally {
  if(-not $complete -and $process -ne [IntPtr]::Zero){
   if($native::WaitForSingleObject($process,0) -ne 0){if(-not $native::TerminateProcess($process,0xe002)){$clean=$false};if($native::WaitForSingleObject($process,2000) -ne 0){$clean=$false}}
  }
  if(-not $complete -and $job -ne [IntPtr]::Zero){if(-not $native::TerminateJobObject($job,0xe002)){$clean=$false}}
  if($job -ne [IntPtr]::Zero){
   $account=[Runtime.InteropServices.Marshal]::AllocHGlobal(48);$allocations+=$account;$watch=[Diagnostics.Stopwatch]::StartNew()
   do {if(-not $native::QueryInformationJobObject($job,1,$account,48,[IntPtr]::Zero)){break};if([Runtime.InteropServices.Marshal]::ReadInt32($account,40) -eq 0){$empty=$true;break};Start-Sleep -Milliseconds 20}while($watch.ElapsedMilliseconds -lt 2000)
  }
  # Destroy attributes before releasing their job-handle array or job handle.
  if($attributeReady){$native::DeleteProcThreadAttributeList($attributes);$attributeReady=$false}
  foreach($handle in @($thread,$process,$job)){if($handle -ne [IntPtr]::Zero -and -not $native::CloseHandle($handle)){$clean=$false}}
  foreach($allocation in $allocations){[Runtime.InteropServices.Marshal]::FreeHGlobal($allocation)};foreach($pin in $pins){$pin.Dispose()}
 }
 Need ($complete -and $empty -and $clean) 'compiler_cleanup_unknown'
 Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
 Need (Test-Path -LiteralPath $dll) 'compiler_output'
 $item=Get-Item -LiteralPath $dll -Force;Need (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Length -gt 0 -and $item.Length -le 8388608) 'compiler_output_bound'
 Secure $dll $false
 $file=New-Object IO.FileStream ($dll,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try {$bytes=New-Object byte[] ([int]$file.Length);Need ($file.Read($bytes,0,$bytes.Length) -eq $bytes.Length) 'compiler_partial_output';Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline';[void][Reflection.Assembly]::Load($bytes)}finally{$file.Dispose()}
 Need ($deadline.ElapsedMilliseconds -lt 15000) 'compiler_deadline'
}
