# POSIX-only test doubles for external Windows processes. The real install
# script owns launcher discovery, smoke orchestration, exit checks and cleanup.
$ErrorActionPreference = "Stop"
$env:LOCALAPPDATA = Join-Path $PWD 'local app data'
$env:ProgramFiles = Join-Path $PWD 'program files'
Set-Item 'Env:ProgramFiles(x86)' (Join-Path $PWD 'program files x86')
$env:GITHUB_ACTIONS = 'true'
$env:RUNNER_OS = 'Windows'
$env:RUNNER_ENVIRONMENT = 'github-hosted'
$Installed = Join-Path $env:LOCALAPPDATA 'vpn-control/vpn-control.exe'

function python3 { $global:LASTEXITCODE = 0 }
function python {
    if ($args.Count -ne 3 -or $args[1] -ne '--launcher' -or
        (Split-Path -Leaf $args[0]) -ne 'run_desktop_vpn_integration.py') { throw "Unexpected invocation" }
    Write-Host "EVENT probe $($args[2])"
    $global:LASTEXITCODE = $ProbeExit
}
function Stop-Process { param($Id, [switch]$Force, $ErrorAction) }
function Start-Process {
    param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru, $WindowStyle,
          [switch]$NoNewWindow, $RedirectStandardOutput, $RedirectStandardError)
    $Code = 0
    if ($FilePath -eq 'msiexec.exe') {
        if ($ArgumentList[0] -eq '/i') {
            Write-Host 'EVENT install'
            Set-Content $Installed 'inert'
        } elseif ($ArgumentList[0] -eq '/x') {
            Write-Host 'EVENT uninstall'
            Remove-Item $Installed
        } else { throw 'Unexpected MSI action' }
    } elseif ($FilePath -eq $Installed) {
        Write-Host "EVENT smoke $FilePath"
        $State = $ArgumentList[2]
        New-Item -ItemType Directory -Path (Join-Path $State 'runtime/tools') | Out-Null
        Set-Content (Join-Path $State 'workspace.json') '{}'
        Set-Content (Join-Path $State 'runtime/tools/sing-box.exe') 'inert'
    } elseif ((Split-Path -Leaf $FilePath) -eq 'vpn-control-vpn-broker.exe') {
        $Code = if ($ArgumentList) { 11 } else { 10 }
        New-Item -ItemType File -Force -Path $RedirectStandardOutput | Out-Null
        Set-Content $RedirectStandardError $(if ($ArgumentList) { 'PERMISSION_DENIED' } else { 'INVALID_ARGUMENT' })
    } else { throw "Unexpected external command" }
    $Result = [pscustomobject]@{ ExitCode = $Code; Id = 0 }
    $Result | Add-Member ScriptMethod WaitForExit { $true }
    $Result | Add-Member ScriptMethod Refresh {}
    $Result | Add-Member ScriptMethod Dispose {}
    return $Result
}
