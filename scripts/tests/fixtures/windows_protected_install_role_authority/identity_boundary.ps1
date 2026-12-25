param([Parameter(Mandatory=$true)][string]$ScriptFile)
$ErrorActionPreference='Stop'
if ($env:XDG_CACHE_HOME -cne $env:VC_ROLE_TEST_CASE) {
    throw 'Parallel role checks must use their own PowerShell startup cache'
}
Microsoft.PowerShell.Utility\Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
public enum InertRole { Administrator }
public static class AuthorityEvents {
    public static string Mode { get { return Environment.GetEnvironmentVariable("VC_ROLE_TEST_IDENTITY"); } }
    public static void Note(string item) {
        File.AppendAllText(Environment.GetEnvironmentVariable("VC_ROLE_TEST_TRACE"), item + "\n");
    }
}
public sealed class InertIdentity : IDisposable {
    public static InertIdentity GetCurrent() {
        AuthorityEvents.Note("identity");
        if (AuthorityEvents.Mode == "identity-error") throw new InvalidOperationException("identity acquisition failed");
        return new InertIdentity();
    }
    public bool IsSystem {
        get {
            AuthorityEvents.Note("system");
            return AuthorityEvents.Mode == "system";
        }
    }
    public void Dispose() {
        AuthorityEvents.Note("dispose");
        if (AuthorityEvents.Mode == "dispose-error") throw new InvalidOperationException("identity dispose failed");
    }
}
public sealed class InertPrincipal {
    public InertPrincipal(InertIdentity who) {
        if (who == null) throw new ArgumentNullException("who");
        AuthorityEvents.Note("principal");
        if (AuthorityEvents.Mode == "principal-error") throw new InvalidOperationException("principal acquisition failed");
    }
    public bool IsInRole(InertRole role) {
        if (role != InertRole.Administrator) throw new ArgumentOutOfRangeException("role");
        AuthorityEvents.Note("admin-role");
        if (AuthorityEvents.Mode == "role-error") throw new InvalidOperationException("administrator check failed");
        return AuthorityEvents.Mode == "admin";
    }
}
public static class InstallerRoleFixtures {
    public static object[] ProtectedPreinstallDiagnosticLeaf() {
        AuthorityEvents.Note("protected-leaf");
        if (AuthorityEvents.Mode != "system" && AuthorityEvents.Mode != "admin") {
            throw new Win32Exception(1307, "This security ID may not be assigned as the owner of this object");
        }
        return new object[0];
    }
    public static object[] PreinstallReadinessFailure() {
        AuthorityEvents.Note("ordinary-leaf");
        return new object[0];
    }
}
'@
$accelerators=[PSObject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
$accelerators::Add('Security.Principal.WindowsIdentity',[InertIdentity])
$accelerators::Add('Security.Principal.WindowsPrincipal',[InertPrincipal])
$accelerators::Add('Security.Principal.WindowsBuiltInRole',[InertRole])
if((& ([ScriptBlock]::Create('[Security.Principal.WindowsIdentity].FullName'))) -cne 'InertIdentity'){
    throw 'The exact WindowsIdentity type expression did not bind to the inert boundary'
}
function Add-Type {
    param([Parameter(Mandatory=$true)][string[]]$Path)
    $expected=ConvertFrom-Json -InputObject $env:VC_ROLE_TEST_RESOURCE_PINS
    if($Path.Count -ne 4){throw 'Unexpected role source count'}
    $actual=@{}
    foreach($file in $Path){
        $name=[IO.Path]::GetFileName($file)
        if($actual.ContainsKey($name)){throw 'Repeated role source'}
        $actual[$name]=$true
        $digest=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if($digest -cne $expected.$name){throw 'Unexpected role source bytes'}
    }
    [AuthorityEvents]::Note('compile')
}
# Parse only after binding the inert type aliases. The Kotlin-emitted source bytes
# passed to the parser are exactly the decoded PowerShell argument.
$raw=[IO.File]::ReadAllText($ScriptFile)
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tokens,[ref]$errors)
if($errors.Count -ne 0){throw ('PowerShell fixture did not parse: '+$errors[0].Message)}
& ([ScriptBlock]::Create($raw))
