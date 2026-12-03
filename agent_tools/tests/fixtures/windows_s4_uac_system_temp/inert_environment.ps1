param(
    [Parameter(Mandatory=$true)][string]$ObservedPath,
    [Parameter(Mandatory=$true)]
    [ValidateSet('observed','present','acl-recheck-denied','binding-missing','managed-wrong','case-mismatch','entry-failure','restore-failure')]
    [string]$Mode
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

class FixtureEnvironment {
    static [hashtable]$Values = @{}
    static [System.Collections.Generic.List[string]]$Events = [System.Collections.Generic.List[string]]::new()
    static [string]$Scratch
    static [string]$Mode

    static [object] GetEnvironmentVariable([string]$Name, [string]$Target) {
        if ($Target -cne 'Process') { throw 'inert_environment_non_process_target' }
        return [FixtureEnvironment]::Values[$Name]
    }

    static [void] SetEnvironmentVariable([string]$Name, [object]$Value, [string]$Target) {
        if ($Target -cne 'Process' -or $Name -cnotin @('TEMP','TMP','SystemTemp')) {
            throw 'inert_environment_unexpected_write'
        }
        if ($Value -ceq [FixtureEnvironment]::Scratch) {
            [FixtureEnvironment]::Events.Add("bind:$Name")
            if ($Name -ceq 'SystemTemp' -and [FixtureEnvironment]::Mode -ceq 'binding-missing') { return }
        } else {
            [FixtureEnvironment]::Events.Add("restore:$Name")
            if ($Name -ceq 'SystemTemp' -and [FixtureEnvironment]::Mode -ceq 'restore-failure') {
                throw 'inert_restore_rejected'
            }
        }
        if ($null -eq $Value) {
            [FixtureEnvironment]::Values.Remove($Name)
        } else {
            [FixtureEnvironment]::Values[$Name] = $Value
        }
    }
}

class FixtureTempPath {
    static [string]$Fallback

    static [string] GetTempPath() {
        [FixtureEnvironment]::Events.Add('managed-temp-read')
        $override = [FixtureEnvironment]::GetEnvironmentVariable('SystemTemp','Process')
        if ($null -eq $override -or [FixtureEnvironment]::Mode -ceq 'managed-wrong') {
            return [FixtureTempPath]::Fallback
        }
        if ([FixtureEnvironment]::Mode -ceq 'case-mismatch') { return $override.ToUpperInvariant() + '\' }
        return $override + '\'
    }
}

function ProcessEnvironmentSnapshot {
    [ordered]@{
        TEMP = [FixtureEnvironment]::GetEnvironmentVariable('TEMP','Process')
        TMP = [FixtureEnvironment]::GetEnvironmentVariable('TMP','Process')
        SystemTemp = [FixtureEnvironment]::GetEnvironmentVariable('SystemTemp','Process')
    }
}

function Test-SystemDirectory($path) {
    switch -CaseSensitive ($path) {
        $root {
            [FixtureEnvironment]::Events.Add('acl:root')
        }
        $scratch {
            [FixtureEnvironment]::Events.Add('acl:scratch')
            $script:scratchAclChecks++
            if ($script:scratchAclChecks -eq 2 -and $Mode -ceq 'acl-recheck-denied') {
                throw 'leaf_directory_acl'
            }
        }
        default { throw 'inert_acl_unexpected_path' }
    }
}

function Invoke-InertEntrypoint {
    [FixtureEnvironment]::Events.Add('entry')
    $script:entryEnvironment = ProcessEnvironmentSnapshot
    if ($Mode -ceq 'entry-failure') { throw 'leaf_inert_entry' }
}

$observed = Get-Content -LiteralPath $ObservedPath -Raw | ConvertFrom-Json
if ($observed.tempPolicy.managedResolution.classification -cne 'windows-system-temp' -or
    $observed.tempPolicy.processAfter.SystemTemp.present -ne $false -or
    $observed.tempPolicy.processAfter.TEMP.classification -cne 'own-scratch-exact' -or
    $observed.tempPolicy.processAfter.TMP.classification -cne 'own-scratch-exact') {
    throw 'inert_boundary_unknown_native_policy'
}
$root = 'C:\Fixture\WindowsUacPolicy'
$scratch = $root + '\scratch'
[FixtureEnvironment]::Scratch = $scratch
[FixtureEnvironment]::Mode = $Mode
[FixtureEnvironment]::Values = @{TEMP='C:\Prior\TEMP'; TMP='C:\Prior\TMP'}
if ($Mode -ceq 'present') {
    [FixtureEnvironment]::Values['SystemTemp'] = 'C:\Prior\SystemTemp'
}
[FixtureTempPath]::Fallback = 'C:\Windows\SystemTemp\'
$beforeEnvironment = ProcessEnvironmentSnapshot
$script:entryEnvironment = $null
$script:scratchAclChecks = 0
$envTouched = $false
$r = [ordered]@{
    stage='admission'; failure=$null; errorClass=$null; win32=$null; privateRootAndScratchVerified=$false;
    environmentRestored=$false; systemTempOriginalWasAbsent=$null; systemTempBound=$false;
    systemTempRestored=$false; managedTempResolvedToOwnedScratch=$false; cleanupFailures=@()
}

# __AUTHENTIC_SOURCE_SPANS__

[ordered]@{
    before = $beforeEnvironment
    after = ProcessEnvironmentSnapshot
    scratch = $scratch
    entry = $script:entryEnvironment
    events = [FixtureEnvironment]::Events.ToArray()
    result = $r
    engine = $PSVersionTable.PSVersion.ToString()
} | ConvertTo-Json -Depth 10 -Compress
