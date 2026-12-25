#!/usr/bin/env python3
"""Fast Java and Windows installer admission checks. Requires JDK 17 and PowerShell 7."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest.mock import patch

import windows_install_admission_diagnostic as diagnostic


class WindowsInstallAdmissionDiagnosticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="vpn-admission-diagnostic-test-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        suffix = ".exe" if os.name == "nt" else ""
        java_home = os.environ.get("JAVA_HOME")
        cls.java = Path(java_home) / "bin" / ("java" + suffix) if java_home else Path(shutil.which("java") or "")
        javac = Path(java_home) / "bin" / ("javac" + suffix) if java_home else Path(shutil.which("javac") or "")
        if not cls.java.is_file() or not javac.is_file():
            raise RuntimeError("These diagnostic behavior checks require JDK 17")
        package = cls.root / "com" / "kardinal" / "vpncontrol" / "desktop"
        package.mkdir(parents=True)
        sources = {
            'WindowsAdmissionNative.java': r'''package com.kardinal.vpncontrol.desktop;
public interface WindowsAdmissionNative { Object openDirectory(String path); String currentSid(); String programData(); }
''',
            'WindowsInstallNativeFailure.java': r'''package com.kardinal.vpncontrol.desktop;
public final class WindowsInstallNativeFailure extends java.io.IOException {
  private final int code; public WindowsInstallNativeFailure(int code) {super("Native operation failed");this.code=code;}
  public int getCode(){return code;}
}
''',
            'JnaWindowsInstallAdmission.java': r'''package com.kardinal.vpncontrol.desktop;
public final class JnaWindowsInstallAdmission implements WindowsAdmissionNative {
  public static <E extends Throwable> RuntimeException propagate(Throwable error) throws E {throw (E)error;}
  public Object openDirectory(String path){throw propagate(new WindowsInstallNativeFailure(2));}
  public String currentSid(){return "S-1-5-21-1-2-3-4";}
  public String programData(){return "C:/ProgramData";}
}
''',
            'DesktopWindowsInstallAdmission.java': r'''package com.kardinal.vpncontrol.desktop;
import java.nio.file.Path;
public final class DesktopWindowsInstallAdmission {
  public static final DesktopWindowsInstallAdmission INSTANCE=new DesktopWindowsInstallAdmission();
  public static AutoCloseable enter$default(DesktopWindowsInstallAdmission owner,Path launcher,WindowsAdmissionNative nativeApi,
      boolean pending,Object callback,int mask,Object marker){
    switch(launcher.toString()) {
      case "missing":
        try {nativeApi.openDirectory("missing-gate");}catch(Throwable error){
          if(error instanceof WindowsInstallNativeFailure && ((WindowsInstallNativeFailure)error).getCode()==2)return ()->{};
          throw JnaWindowsInstallAdmission.propagate(error);
        }
        throw new AssertionError("Expected the injected missing native gate");
      case "trust": throw new IllegalArgumentException("Unsupported installer access mask");
      case "denied": throw JnaWindowsInstallAdmission.propagate(new WindowsInstallNativeFailure(5));
      case "null-message": throw JnaWindowsInstallAdmission.propagate(new java.io.IOException());
      default: throw new IllegalArgumentException("synthetic-secret-must-not-escape");
    }
  }
}
''',
        }
        paths = []
        for name, source in sources.items():
            path = package / name
            path.write_text(source, encoding="utf-8")
            paths.append(str(path))
        compiled = subprocess.run([str(javac), "--release", "17", "-d", str(cls.root), *paths],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if compiled.returncode:
            raise AssertionError(compiled.stderr.decode("utf-8", errors="replace"))

    def test_checked_missing_gate_remains_accepted(self):
        result = diagnostic.run_probe(self.java, self.root, "missing")
        self.assertEqual("accepted", result["admission"])
        self.assertTrue(result["leaseClosed"])
        self.assertNotIn("failure", result)

    def test_true_trust_rejection_preserves_original_class_and_safe_reason(self):
        result = diagnostic.run_probe(self.java, self.root, "trust")
        self.assertEqual("rejected", result["admission"])
        self.assertEqual("java.lang.IllegalArgumentException", result["failure"]["class"])
        self.assertEqual("Unsupported installer access mask", result["failure"]["message"])

    def test_native_access_denial_preserves_numeric_code(self):
        result = diagnostic.run_probe(self.java, self.root, "denied")
        self.assertEqual("rejected", result["admission"])
        self.assertEqual("com.kardinal.vpncontrol.desktop.WindowsInstallNativeFailure", result["failure"]["class"])
        self.assertEqual(5, result["failure"]["nativeCode"])

    def test_unknown_exception_text_is_never_printed(self):
        result = diagnostic.run_probe(self.java, self.root, "unsafe-message")
        self.assertEqual("rejected", result["admission"])
        self.assertIsNone(result["failure"]["message"])
        self.assertNotIn("synthetic-secret-must-not-escape", json.dumps(result))

    def test_unicode_ancestry_survives_non_utf8_default_charset(self):
        marker = "unicode-логи-🌐"
        with patch.dict(os.environ, {"JAVA_TOOL_OPTIONS": "-Dfile.encoding=windows-1252"}):
            result = diagnostic.run_probe(self.java, self.root, marker + "/missing")
        paths = [entry.get("path", "") for entry in result["ancestrySnapshot"]]
        self.assertTrue(any(marker in path for path in paths), paths)

    def test_unicode_classpath_is_loaded_from_the_private_request(self):
        directory = self.root / "classes-логи-🌐"
        shutil.copytree(self.root / "com", directory / "com")
        with patch.dict(os.environ, {"JAVA_TOOL_OPTIONS": "-Dfile.encoding=windows-1252"}):
            result = diagnostic.run_probe(self.java, directory, "missing")
        self.assertEqual("accepted", result["admission"])
        self.assertEqual("S-1-5-21-1-2-3-4", result["principalSid"])

    def test_null_exception_message_does_not_hide_original_failure(self):
        result = diagnostic.run_probe(self.java, self.root, "null-message")
        self.assertEqual("java.io.IOException", result["failure"]["class"])
        self.assertIsNone(result["failure"]["message"])

    def test_late_jar_cannot_enter_the_captured_classpath(self):
        architecture = diagnostic.run_probe(self.java, self.root, "missing")["processArchitecture"]
        machine = 0xAA64 if architecture in ("aarch64", "arm64") else 0x8664
        fixture = self.root / "captured-classpath"
        app = fixture / "app"
        app.mkdir(parents=True)
        launcher = fixture / "vpn-control-cli.exe"
        launcher.write_bytes(b"fixture launcher")
        java_home = fixture / "jdk"
        (java_home / "bin").mkdir(parents=True)
        (java_home / "bin" / "java.exe").write_bytes(b"fixture java")
        captured = app / "captured.jar"
        with zipfile.ZipFile(captured, "w"):
            pass
        actual_probe = diagnostic.run_probe

        def added_after_inventory(java, classpath, requested_launcher, timeout_seconds):
            with zipfile.ZipFile(app / "late.jar", "w") as archive:
                for path in (self.root / "com").rglob("*.class"):
                    archive.write(path, path.relative_to(self.root).as_posix())
            return actual_probe(self.java, classpath, "missing", timeout_seconds)

        with patch.object(diagnostic, "os", SimpleNamespace(name="nt")), \
                patch.object(diagnostic, "pe_machine", return_value=machine), \
                patch.object(diagnostic, "run_probe", side_effect=added_after_inventory):
            result = diagnostic.diagnose(launcher, java_home)
        self.assertEqual("rejected", result["admission"], "An uncaptured JAR supplied the native admission implementation")
        self.assertEqual("java.lang.ClassNotFoundException", result["failure"]["class"])
        self.assertEqual(["captured.jar"], [entry["name"] for entry in result["artifact"]["jars"]])

    def test_manifest_cannot_expand_the_captured_classpath(self):
        fixture = self.root / "manifest-classpath"
        fixture.mkdir()
        extra = fixture / "extra.jar"
        with zipfile.ZipFile(extra, "w") as archive:
            for path in (self.root / "com").rglob("*.class"):
                archive.write(path, path.relative_to(self.root).as_posix())
        for name, value in (("relative", "ex\r\n tra.jar"), ("remote", "https://invalid.example/unused.jar")):
            with self.subTest(name=name):
                captured = fixture / (name + ".jar")
                with zipfile.ZipFile(captured, "w") as archive:
                    archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\ncLaSs-PaTh: " + value + "\r\n\r\n")
                    if name == "remote":
                        # All required classes are local even before the fix;
                        # this fixture never needs to contact the remote URL.
                        for path in (self.root / "com").rglob("*.class"):
                            archive.write(path, path.relative_to(self.root).as_posix())
                result = diagnostic.run_probe(self.java, captured, "missing")
                self.assertEqual("rejected", result["admission"])
                self.assertEqual("Implicit diagnostic classpath expansion", result["failure"]["message"])

    def test_jar_index_cannot_expand_the_captured_classpath(self):
        fixture = self.root / "indexed-classpath"
        fixture.mkdir()
        with zipfile.ZipFile(fixture / "extra.jar", "w") as archive:
            for path in (self.root / "com").rglob("*.class"):
                archive.write(path, path.relative_to(self.root).as_posix())
        captured = fixture / "indexed.jar"
        with zipfile.ZipFile(captured, "w") as archive:
            archive.writestr("META-INF/INDEX.LIST", "JarIndex-Version: 1.0\n\nextra.jar\ncom/kardinal/vpncontrol/desktop\n\n")
        result = diagnostic.run_probe(self.java, captured, "missing")
        self.assertEqual("rejected", result["admission"])
        self.assertEqual("Implicit diagnostic classpath expansion", result["failure"]["message"])


class WindowsWorkerReadyPublicationTest(unittest.TestCase):
    def test_ready_and_commit_publication_reopen_only_at_their_expected_stage(self):
        """Exercise the coordinator's production wait, private reader, file open and decoder."""
        resources = Path(__file__).resolve().parents[1] / "desktopApp" / "src" / "main" / "resources"
        with tempfile.TemporaryDirectory(prefix="worker-ready-") as directory:
            root = Path(directory)
            for name in ("windows-install-native", "windows-install-original-user-launch",
                         "windows-install-helper-protocol", "windows-install-helper-inventory",
                         "windows-install-helper-roles", "windows-install-helper-msi", "windows-install-helper-sessions"):
                source = (resources / (name + ".cs")).read_text(encoding="utf-8")
                if name == "windows-install-native":
                    # Substitute just the system calls. Fail if the interception points move.
                    for original, substitute in (
                        ("SafeFileHandle file = CreateFileW(path, 0x80000000 | ReadControl | ReadAttributes,",
                         "SafeFileHandle file = ReadyProbe.Open(path, 0x80000000 | ReadControl | ReadAttributes,"),
                        ("void InspectLinkedAncestor(SafeFileHandle parent, SafeFileHandle child, string inputPrincipal) {",
                         "void InspectLinkedAncestor(SafeFileHandle parent, SafeFileHandle child, string inputPrincipal) {"
                         " if (ReadyProbe.Inspect(1)) return;"),
                        ("void Inspect(SafeFileHandle file, bool directory, bool ancestor, string inputPrincipal) {",
                         "void Inspect(SafeFileHandle file, bool directory, bool ancestor, string inputPrincipal) {"
                         " if (ReadyProbe.Inspect(2)) return;"),
                    ):
                        self.assertEqual(source.count(original), 1, original)
                        source = source.replace(original, substitute)
                (root / (name + ".cs")).write_text(source, encoding="utf-8")
            (root / "ReadyProbe.cs").write_text(READY_PROBE, encoding="utf-8")
            script = root / "run.ps1"
            script.write_text("""
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $env:XDG_CACHE_HOME -cne $PSScriptRoot) {
    throw 'The admission probe must use its own PowerShell startup cache'
}
Add-Type -LiteralPath (Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs').FullName
[ReadyProbe]::Run($PSScriptRoot)
""", encoding="utf-8")
            run = subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script)],
                                 cwd=root, env={**os.environ, "XDG_CACHE_HOME": str(root)},
                                 capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("WORKER_READY_SHARING_OK", run.stdout)


READY_PROBE = r"""
using System;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class ReadyProbe {
    const string Job="ca65d628-0123-4567-8901-deadbeef0000", Sid="S-1-5-21-12345-12345-12345-1000";
    const string Ready="worker-ready.json", Commit="commit.json", Result="worker-result.json";
    static string directory, blockedLeaf;
    static bool releaseCommit;
    static int error, readyOpens, commitOpens, failInspection, checks;
    static CoordinatorSessionAdapter adapter;

    static void Require(bool ok, string reason) { if (!ok) throw new Exception(reason); }

    // Supply only the retained fields used by ReadPrivateLeaf. Never launch a process or obtain a token.
    static T Empty<T>() { return (T)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(T)); }
    static void Set(object instance, string field, object value) {
        instance.GetType().GetField(field,BindingFlags.NonPublic|BindingFlags.Instance|BindingFlags.Public).SetValue(instance,value);
    }

    public static SafeFileHandle Open(string path,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template) {
        Require(Path.GetDirectoryName(path)==directory && access==0x80020080 && share==1 &&
                creation==3 && flags==0x00200000, "private read authority changed");
        string leaf=Path.GetFileName(path);
        if (leaf==Ready) readyOpens++;
        if (leaf==Commit) commitOpens++;
        if (leaf!=blockedLeaf && File.Exists(path)) return File.OpenHandle(path);
        var invalid=new SafeFileHandle(new IntPtr(-1),false);
        Marshal.SetLastPInvokeError(leaf==blockedLeaf ? error : 2);
        if (leaf==Commit && releaseCommit) blockedLeaf=null;
        return invalid;
    }

    public static bool Inspect(int step) {
        checks++;
        if (step==failInspection) throw new Win32Exception(32);
        return true;
    }

    sealed class Child : CoordinatorOriginalUserChild {
        public uint ProcessId => 73;
        public long CreationFileTime => 88;
        public string PrincipalSid => Sid;
        public bool Exited { get; set; }
        public void Dispose() {}
        public void ReconcileBeforeAdmission() { throw new Exception(); }
        public void ReconcileAfterAdmission() { throw new Exception(); }
        public void ReleaseLaunchImagePinAfterAdmission() { throw new Exception(); }
    }

    sealed class Wait : CoordinatorWorkerReadyWait {
        public int Pauses;
        public bool DeadlineReached { get; set; }
        public bool CancellationRequested { get; set; }
        public void Pause() {
            Require(++Pauses==1 && blockedLeaf==Ready, "unexpected wait");
            blockedLeaf=null; // The rename handle closes. Reopen the same leaf.
        }
    }

    static VpnInstallHelperProtocol.WorkerReady Observe(Child child, Wait wait) {
        try {
            return (VpnInstallHelperProtocol.WorkerReady)typeof(CoordinatorSessionAdapter)
                .GetMethod("ReadWorkerReady",BindingFlags.Instance|BindingFlags.NonPublic)
                .Invoke(adapter,new object[]{child,wait});
        } catch (TargetInvocationException failure) {
            if (failure.InnerException is Win32Exception native)
                Console.WriteLine("win32="+native.NativeErrorCode+" readyOpens="+readyOpens+" pauses="+wait.Pauses+" "+native.StackTrace);
            throw failure.InnerException;
        }
    }

    static void ExpectNative(Action action,int code) {
        try { action(); } catch (Win32Exception e) when (e.NativeErrorCode==code) { return; }
        throw new Exception("suppressed native error "+code);
    }
    static void ExpectIo(Action action,string code) {
        try { action(); } catch (IOException e) when (e.Message==code) { return; }
        throw new Exception("suppressed "+code);
    }

    public static void Run(string local) {
        directory=Path.Combine(local,"vpn-control-install-inputs",Job);
        Directory.CreateDirectory(directory);
        var owner=Empty<VpnInstallNative.ProcessPin>();
        Set(owner,"Principal",Sid);
        var request=Empty<VpnInstallHelperProtocol.Request>();
        Set(request,"JobId",Job);
        var admission=Empty<OwnerInputAdmission>();
        Set(admission,"Owner",owner);
        Set(admission,"<Request>k__BackingField",request);
        Set(admission,"<InputDirectory>k__BackingField",new SafeFileHandle(new IntPtr(42),false));
        Set(admission,"admittedLocalDirectory",local);
        adapter=Empty<CoordinatorSessionAdapter>();
        Set(adapter,"admission",admission);
        var digest=new string('a',64);
        var path=Path.Combine(directory,Ready);
        File.WriteAllBytes(path,VpnInstallHelperProtocol.EncodeWorkerReady(Job,73,88,Sid,digest));

        foreach (string leaf in new[]{Ready,Commit,Result}) {
            blockedLeaf=leaf;
            foreach (int code in new[]{2,3}) {
                error=code;
                Require(admission.ReadPrivateLeaf(leaf,true)==null,"initial missing");
                ExpectNative(()=>admission.ReadPrivateLeaf(leaf,false),code);
            }
            error=32;
            ExpectNative(()=>admission.ReadPrivateLeaf(leaf,false),32);
            if (leaf!=Ready) ExpectNative(()=>admission.ReadPrivateLeaf(leaf,true),32);
        }
        blockedLeaf=Ready;
        foreach (int code in new[]{5,33,87}) {
            error=code;
            ExpectNative(()=>admission.ReadPrivateLeaf(Ready,true),code);
        }
        blockedLeaf=null;
        foreach (int step in new[]{1,2}) {
            failInspection=step;
            ExpectNative(()=>admission.ReadPrivateLeaf(Ready,true),32);
        }
        ExpectIo(()=>admission.ReadPrivateLeaf("other",true),"INVALID_ARGUMENT");

        failInspection=checks=readyOpens=commitOpens=0;
        error=32;
        blockedLeaf=Ready;
        var wait=new Wait();
        var ready=Observe(new Child(),wait);
        Require(wait.Pauses==1 && readyOpens==2 && commitOpens==1 && checks==2,"expected one pause and both inspections");
        Require(ready.JobId==Job && ready.Pid==73 && ready.CreationFileTime==88 &&
                ready.PrincipalSid==Sid && ready.HelperSha256==digest,"wrong ready");
        blockedLeaf=Ready;
        ExpectIo(()=>Observe(new Child(),new Wait{DeadlineReached=true}),"TIMEOUT");
        ExpectIo(()=>Observe(new Child(),new Wait{CancellationRequested=true}),"CANCELLED");
        ExpectIo(()=>Observe(new Child{Exited=true},new Wait()),"RUNTIME_FAILED");
        // The owner renames commit.json before closing its DELETE handle.
        // Model exactly one conflicting open, then the published, admitted bytes.
        string commitPath=Path.Combine(directory,Commit);
        File.WriteAllText(commitPath,"{\"version\":1,\"jobId\":\""+Job+"\"}");
        blockedLeaf=Commit;
        releaseCommit=true;
        error=32;
        checks=commitOpens=0;
        try { Require(adapter.CommitExists(),"commit not acknowledged"); }
        catch (Win32Exception e) {
            throw new Exception("commit open failed: Win32 "+e.NativeErrorCode+" after "+commitOpens+" attempt(s)",e);
        }
        Require(commitOpens==2 && checks==2,"commit needs one reopen and both inspections");

        blockedLeaf=Commit;
        releaseCommit=false;
        checks=commitOpens=0;
        ExpectNative(()=>adapter.CommitExists(),32);
        Require(commitOpens==2 && checks==0,"persistent conflict must fail closed");
        error=5;
        commitOpens=0;
        ExpectNative(()=>adapter.CommitExists(),5);
        Require(commitOpens==1,"access denied is not a sharing conflict");
        blockedLeaf=null;
        foreach (int step in new[]{1,2}) {
            failInspection=step;
            checks=commitOpens=0;
            ExpectNative(()=>adapter.CommitExists(),32);
            Require(commitOpens==1,"inspection failures must not retry");
        }
        failInspection=0;
        File.Delete(commitPath);
        Require(!adapter.CommitExists(),"absent commit");
        blockedLeaf=Commit;
        releaseCommit=true;
        error=32;
        ExpectNative(()=>adapter.CommitExists(),2);
        Console.WriteLine("WORKER_READY_SHARING_OK");
    }
}
"""


if __name__ == "__main__":
    unittest.main()
