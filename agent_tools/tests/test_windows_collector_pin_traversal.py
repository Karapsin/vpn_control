"""Check actual SYSTEM bootstrap tree traversal without starting Windows processes.

Both context checks before worker launch must finish while the original installer
actors are live. Count pin path reads, independent of runner or guest speed.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1]
CURRENT = TOOLS / "windows_system_collector/ordinary_task_guard.ps1"
BEFORE = TOOLS / "tests/fixtures/windows_system_collector/before/v2/ordinary_task_guard.ps1"
# The complete Assert-Context body in the preserved 757b2ea4 guard is byte-identical to v2.
BEFORE_BODY = "9178c38a0a06a97fc70a225dc17d466742fcc10468a7c1886c466dae7e57c913"
SIZE = 48


def traversal(path):
    body = path.read_bytes().split(b"function Assert-Context {", 1)[1].split(b"function ConvertTo-OwnedArgument", 1)[0]
    if path == BEFORE and hashlib.sha256(body).hexdigest() != BEFORE_BODY:
        raise AssertionError("unexpected historical context guard")
    # Skip platform-specific boot, token and CIM checks, keeping the complete live tree loop.
    return body.split(b"Assert-OperationRootPolicy;Assert-OriginalTask", 1)[1].decode()


HARNESS = r"""
param([string]$Root,[int]$Size)
$ErrorActionPreference='Stop'
function Assert-Pin([object]$Pin) {
    $script:checked++
    if($Pin.record.bad){throw 'NATIVE_PIN_FAILURE'}
}
function Invoke-TreeGuard {
@@TRAVERSAL@@
function Pin([string]$name,[bool]$directory=$false) {
    $record=[pscustomobject]@{rawPath=$name;bad=$false}
    $record|Add-Member ScriptProperty path {$script:lookups++;$this.rawPath}
    return @{record=$record;directory=$directory}
}
function Probe([string]$expected='ok') {
    $script:checked=0;$script:lookups=0
    $result='ok'
    try{Invoke-TreeGuard}catch{$result=$_.Exception.Message}
    if($result -cne $expected){throw "expected $expected, got $result"}
    if($expected -ceq 'ok' -and $script:checked -ne $script:C.pins.Count){throw 'native guard skipped'}
}
$base=[Collections.Generic.List[object]]::new()
$names=[Collections.Generic.List[string]]::new()
$base.Add((Pin $Root $true))
for($i=0;$i -lt $Size;$i++){
    $names.Add("Lib/module-$i.py")
    $base.Add((Pin ([IO.Path]::Combine($Root,'Lib',"module-$i.py"))))
}
$tree=@{root=$Root;files=$names.ToArray()}
$script:C=@{request=@{treePins=@($tree)};pins=$base}
Probe
$count=$script:lookups
$first=$base[1]
$base[1]=Pin ($first.record.rawPath.ToUpperInvariant());Probe 'SYSTEM_TREE_FILE_NOT_PINNED'
$base[1]=Pin $first.record.rawPath $true;Probe 'SYSTEM_TREE_FILE_NOT_PINNED'
$base[1]=Pin ($first.record.rawPath+'.different');Probe 'SYSTEM_TREE_FILE_NOT_PINNED'
$base[1]=$first;$base.Add((Pin $first.record.rawPath));Probe 'SYSTEM_TREE_FILE_NOT_PINNED'
$base.RemoveAt($base.Count-1);Probe
$tree.files+=@('unexpected.exe');Probe 'SYSTEM_TREE_MEMBERSHIP_CHANGED'
$tree.files=$names.ToArray();$first.record.bad=$true;Probe 'NATIVE_PIN_FAILURE'
$first.record.bad=$false;Probe
$count
"""


class CollectorTraversalTests(unittest.TestCase):
    def reads(self, path):
        executable = shutil.which("pwsh") or shutil.which("powershell.exe")
        if not executable:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("PowerShell is required for the bootstrap regression on CI")
            self.skipTest("PowerShell unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "verify.ps1"
            script.write_text(HARNESS.replace("@@TRAVERSAL@@", traversal(path)), encoding="utf-8")
            tree = Path(tmp).resolve() / "runtime"
            (tree / "Lib").mkdir(parents=True)
            for index in range(SIZE):
                (tree / "Lib" / f"module-{index}.py").touch()
            run = subprocess.run(
                [executable, "-NoProfile", "-NonInteractive", "-File", str(script), str(tree), str(SIZE)],
                capture_output=True, text=True, timeout=30,
                env=dict(os.environ, POWERSHELL_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off"),
            )
            self.assertEqual(0, run.returncode, run.stderr)
            return int(run.stdout.strip())

    def test_runtime_membership_uses_bounded_pin_lookups(self):
        self.assertEqual(SIZE * SIZE, self.reads(BEFORE))
        self.assertLessEqual(self.reads(CURRENT), 3 * SIZE, "quadratic file pin rescans")
