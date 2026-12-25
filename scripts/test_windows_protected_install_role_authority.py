#!/usr/bin/env python3
"""Actual protected-leaf Kotlin caller with the real PowerShell parser and inert token APIs.

The POSIX runner needs an already-resolved project Kotlin compiler and a
PowerShell executable. It does not resolve or install packages. Windows token
authority and filesystem ACLs remain covered by the native proof.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).resolve().parent / "tests/fixtures/windows_protected_install_role_authority"
CALLER = ROOT / "desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopWindowsInstallHelperRoleTest.kt"
BEFORE = FIXTURE / "DesktopWindowsInstallHelperRoleTest.S4.before.source"
BEFORE_SHA256 = "52c26bdeb43d176425c8865cc7964e9013d27401f3c325959822dc7b4f98bc57"
RESOURCE_SOURCES = (
    ROOT / "desktopApp/src/main/resources/windows-install-helper-protocol.cs",
    ROOT / "desktopApp/src/test/resources/windows-install-helper-role-fixture.cs",
    ROOT / "desktopApp/src/main/resources/windows-install-helper-roles.cs",
    ROOT / "desktopApp/src/main/resources/windows-install-native.cs",
)
KOTLIN = "2.0.21"
GRADLE = Path(os.environ.get("GRADLE_USER_HOME", str(Path.home() / ".gradle"))) / "caches/modules-2/files-2.1"
RUNTIME = (
    ("org.jetbrains.kotlin", "kotlin-stdlib", KOTLIN),
    ("org.jetbrains.kotlin", "kotlin-test", KOTLIN),
    ("org.jetbrains.kotlin", "kotlin-test-junit", KOTLIN),
    ("junit", "junit", "4.13.2"),
    ("org.hamcrest", "hamcrest-core", "1.3"),
    ("org.jetbrains", "annotations", "13.0"),
)
COMPILER = (
    ("org.jetbrains.kotlin", "kotlin-compiler-embeddable", KOTLIN),
    ("org.jetbrains.kotlin", "kotlin-script-runtime", KOTLIN),
    ("org.jetbrains.kotlin", "kotlin-reflect", "1.6.10"),
    ("org.jetbrains.kotlin", "kotlin-daemon-embeddable", KOTLIN),
    ("org.jetbrains.intellij.deps", "trove4j", "1.0.20200330"),
    ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.6.4"),
)
PROTECTED = "protectedPreinstallDiagnosticHasFixedBytesAndStrictAcl"
ORDINARY = "thrownInstallationReadinessPublishesBoundedPreinstallDiagnosticBeforeFailure"
DENIAL = ["identity", "principal", "system", "admin-role", "dispose"]
NO_OWNER = "Protected diagnostic creation requires a SYSTEM or Administrators-enabled token"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def dependency(group, name, version):
    files = list((GRADLE / group / name / version).glob(f"*/{name}-{version}.jar"))
    if len(files) != 1:
        raise FileNotFoundError(f"Already-resolved dependency unavailable: {group}:{name}:{version}")
    return str(files[0])


def preflight(root):
    if os.name != "posix":
        raise RuntimeError("The exact caller regression requires a POSIX launcher")
    java_home = os.environ.get("JAVA_HOME")
    java = Path(java_home) / "bin/java" if java_home else Path(shutil.which("java") or "")
    javac = java.resolve().with_name("javac")
    if not java.is_file() or not javac.is_file():
        raise RuntimeError("The exact caller regression requires an installed JDK 17 and its javac")
    java_version = subprocess.run([str(java), "-version"], capture_output=True, text=True, timeout=15, check=True)
    compiler_version = subprocess.run([str(javac), "-version"], capture_output=True, text=True, timeout=15, check=True)
    if (not re.search(r'(?m)^(?:java|openjdk) version "17(?:[."]|$)', java_version.stderr)
            or not re.search(r"^javac 17(?:\.|$)", compiler_version.stdout)):
        raise RuntimeError("The exact caller regression requires the same JDK 17 as desktop Gradle")

    pwsh = shutil.which("pwsh")
    if pwsh is None:
        raise RuntimeError("Put the approved PowerShell 7 executable on PATH before the protected-role check")
    environment = {
        **os.environ, "XDG_CACHE_HOME": str(root),
        "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off",
    }
    version = subprocess.run([
        pwsh, "-NoLogo", "-NoProfile", "-NonInteractive",
        "-Command", "$PSVersionTable.PSVersion.ToString()",
    ], env=environment, capture_output=True, text=True, timeout=15, check=True).stdout.strip()
    if re.fullmatch(r"7\.\d+\.\d+(?:\.\d+)?", version) is None:
        raise RuntimeError(f"The exact caller regression requires a stable PowerShell 7, found {version!r}")

    plugin_version = re.search(r'id\("org\.jetbrains\.kotlin\.jvm"\) version "([^"]+)"', (ROOT / "build.gradle.kts").read_text())
    if plugin_version is None or plugin_version[1] != KOTLIN:
        raise RuntimeError("The project Kotlin version changed. Update the protected-role oracle's resolved dependencies")
    runtime = [dependency(*coordinate) for coordinate in RUNTIME]
    compiler = [dependency(*coordinate) for coordinate in COMPILER]
    return str(java.resolve()), str(javac), (Path(pwsh).resolve(), version), runtime, compiler


class ProtectedInstallRoleAuthorityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out.mkdir(mode=0o700)
        cls.java, cls.javac, (cls.pwsh, power_shell_version), cls.runtime, cls.compiler = cls.toolchain
        source = cls.out / "DesktopWindowsInstallHelperRoleTest.kt"
        raw = (BEFORE if cls.before else CALLER).read_bytes()
        if cls.before and hashlib.sha256(raw).hexdigest() != BEFORE_SHA256:
            raise ValueError("Preserved S4 Kotlin caller bytes changed")
        source.write_bytes(raw)
        cls.resource_pins = {path.name: sha(path) for path in cls.resources.iterdir()}
        classes = cls.out / "classes"
        classes.mkdir()
        cls.classes = classes
        kotlin = [
            cls.java, "-cp", os.pathsep.join(cls.compiler + cls.runtime),
            "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect",
            "-classpath", os.pathsep.join(cls.runtime), "-d", str(classes), str(source),
        ]
        cls.checked(kotlin, "kotlin-compile", 60)
        cls.checked([cls.javac, "-cp", os.pathsep.join(cls.runtime),
                     "-d", str(classes), str(FIXTURE / "ExactRoleCaller.java")], "java-compile", 30)
        cls.shim_directory = cls.out / "bin"
        cls.shim_directory.mkdir()
        shim = cls.shim_directory / "powershell.exe"
        shim.write_bytes(("#!" + sys.executable + "\n").encode() + (FIXTURE / "powershell_shim.py").read_bytes())
        shim.chmod(0o700)
        (cls.out / "dependencies.json").write_text(json.dumps({
            "sourceSha256": sha(source), "powershellSha256": sha(cls.pwsh),
            "powershellVersion": power_shell_version, "resourceSha256": cls.resource_pins,
            "runtimeJars": {str(path): sha(Path(path)) for path in cls.runtime},
            "compilerJars": {str(path): sha(Path(path)) for path in cls.compiler},
        }, indent=2) + "\n")

    @classmethod
    def checked(cls, argv, name, timeout):
        result = subprocess.run(argv, check=False, capture_output=True, timeout=timeout)
        (cls.out / (name + ".stdout")).write_bytes(result.stdout)
        (cls.out / (name + ".stderr")).write_bytes(result.stderr)
        if result.returncode != 0:
            raise RuntimeError(f"{name} failed ({result.returncode}): {result.stderr.decode(errors='replace')}")

    def observe(self, name, identity="ordinary", control="faithful", method=PROTECTED):
        case = self.out / name
        case.mkdir()
        temp = case / "java-temp"
        temp.mkdir()
        trace = case / "events.log"
        trace.touch(exist_ok=False)
        env = {
            **os.environ,
            "PATH": str(self.shim_directory) + os.pathsep + os.environ["PATH"],
            "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off",
            # Keep each PowerShell startup cache separate from the host and the other roles.
            "XDG_CACHE_HOME": str(case),
            "VC_ROLE_TEST_CASE": str(case), "VC_ROLE_TEST_TRACE": str(trace),
            "VC_ROLE_TEST_IDENTITY": identity, "VC_ROLE_TEST_OUTPUT_CONTROL": control,
            "VC_ROLE_TEST_BOUNDARY": str(FIXTURE / "identity_boundary.ps1"),
            "VC_ROLE_TEST_PS": str(self.pwsh),
            "VC_ROLE_TEST_RESOURCE_PINS": json.dumps(self.resource_pins),
        }
        cp = os.pathsep.join([
            str(self.classes), str(self.resources), *self.runtime,
        ])
        start = time.monotonic()
        result = subprocess.run(
            [self.java, "-Djava.io.tmpdir=" + str(temp), "-cp", cp, "ExactRoleCaller", method],
            env=env, capture_output=True, timeout=65, check=False,
        )
        seconds = round(time.monotonic() - start, 3)
        (case / "jvm.stdout").write_bytes(result.stdout)
        (case / "jvm.stderr").write_bytes(result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        kind, message = result.stdout.decode("ascii").rstrip("\n").split(" ", maxsplit=1)
        row = {
            "kind": kind, "message": base64.b64decode(message, validate=True).decode(),
            "events": trace.read_text().splitlines(), "elapsedSeconds": seconds,
            "tempEntriesAfter": sorted(p.name for p in temp.iterdir()),
            "powershellExit": (
                int((case / "powershell.exit").read_text()) if (case / "powershell.exit").is_file() else None
            ),
        }
        (case / "result.json").write_text(json.dumps(row, indent=2) + "\n")
        self.assertEqual([], row["tempEntriesAfter"], row)
        self.assertTrue((case / "emitted.ps1").is_file(), row)
        return row

    def test_ordinary_protected_leaf_skips_before_compilation_or_fixture(self):
        row = self.observe("ordinary")
        self.assertEqual("assumption", row["kind"], row)
        self.assertIn(NO_OWNER, row["message"])
        self.assertEqual(DENIAL, row["events"])
        self.assertEqual(77, row["powershellExit"])

    def test_filtered_administrator_is_not_an_enabled_administrator(self):
        row = self.observe("filtered", identity="filtered")
        self.assertEqual("assumption", row["kind"], row)
        self.assertEqual(DENIAL, row["events"])
        self.assertEqual(77, row["powershellExit"])

    def test_system_and_enabled_administrator_both_run_the_same_protected_operation(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            system = pool.submit(self.observe, "system", "system")
            admin = pool.submit(self.observe, "admin", "admin")
            cases = [(system.result(), ["identity", "principal", "system", "dispose"]),
                     (admin.result(), DENIAL)]
        for row, admitted in cases:
            self.assertEqual("pass", row["kind"], row)
            self.assertEqual(admitted + ["compile", "protected-leaf"], row["events"])
            self.assertEqual(0, row["powershellExit"])

    def test_ordinary_operations_are_outside_the_protected_marker_path(self):
        row = self.observe("ordinary-sibling", method=ORDINARY)
        self.assertEqual("pass", row["kind"], row)
        self.assertEqual(["compile", "ordinary-leaf"], row["events"])
        marked = self.observe("marked-ordinary-sibling", control="ordinary-operation-marked", method=ORDINARY)
        self.assertEqual("failure", marked["kind"], marked)
        self.assertIn("77", marked["message"])
        self.assertEqual(["compile", "ordinary-leaf"], marked["events"])

    def test_marker_and_type_require_exact_exit_and_exact_content(self):
        cases = ("wrong-marker", "marker-extra", "wrong-exit")
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda case: self.observe(case, control=case), cases))
        for case, row in zip(cases, results):
            with self.subTest(case=case):
                self.assertEqual("failure", row["kind"], row)
                self.assertEqual(DENIAL, row["events"])
                self.assertEqual(77, row["powershellExit"])
                forwarded = (self.out / case / "forwarded.stdout").read_bytes()
                exit_code = int((self.out / case / "forwarded.exit").read_text())
                if case == "wrong-exit":
                    self.assertEqual(b"FIXED_INSTALL_ROLES_REQUIRES_PROTECTED_OWNER\n", forwarded)
                    self.assertEqual(78, exit_code)
                    self.assertIn("was:<78>", row["message"])
                else:
                    self.assertEqual(77, exit_code)
                    self.assertIn("org.junit.ComparisonFailure", row["message"])
                    self.assertEqual({
                        "wrong-marker": b"WRONG_MARKER\n",
                        "marker-extra": b"FIXED_INSTALL_ROLES_REQUIRES_PROTECTED_OWNER\nUNEXPECTED_OUTPUT\n",
                    }[case], forwarded)

    def test_identity_errors_fail_closed_and_dispose_if_identity_exists(self):
        cases = {
            "identity-error": ["identity"],
            "principal-error": ["identity", "principal", "dispose"],
            "role-error": DENIAL,
            "dispose-error": DENIAL,
        }
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda case: self.observe(case, identity=case), cases))
        for (case, events), row in zip(cases.items(), results):
            with self.subTest(case=case):
                self.assertEqual("failure", row["kind"], row)
                self.assertEqual(events, row["events"])
                self.assertEqual(1, row["powershellExit"])

    def test_real_kotlin_timeout_fails_and_destroys_its_owned_launcher(self):
        row = self.observe("timeout", control="timeout")
        self.assertEqual("failure", row["kind"], row)
        self.assertIn("Fixed role fixture timed out", row["message"])
        self.assertEqual([], row["events"])
        self.assertIsNone(row["powershellExit"])
        self.assertGreaterEqual(row["elapsedSeconds"], 45)
        self.assertLess(row["elapsedSeconds"], 60)


def run(root):
    toolchain = preflight(root)
    java, _, (pwsh, version), _, _ = toolchain
    print(f"Protected-role toolchain: JDK 17 {java}, Kotlin {KOTLIN}, PowerShell {version} {sha(pwsh)}", flush=True)

    resources = root / "resources"
    resources.mkdir(mode=0o700)
    for path in RESOURCE_SOURCES:
        shutil.copyfile(path, resources / path.name)
    common = {"toolchain": toolchain, "resources": resources}
    old = type("S4ProtectedRoleOracle", (ProtectedInstallRoleAuthorityTest,),
               {**common, "out": root / "red", "before": True})
    case = old("test_ordinary_protected_leaf_skips_before_compilation_or_fixture")
    red_output = io.StringIO()
    red = unittest.TextTestRunner(verbosity=2, stream=red_output).run(unittest.TestSuite([case]))
    (root / "red-unittest.log").write_text(red_output.getvalue(), encoding="utf-8")
    if red.testsRun != 1 or len(red.failures) != 1 or red.errors or red.skipped:
        print(red_output.getvalue(), file=sys.stderr)
        raise RuntimeError("S4 must reproduce the one causal ordinary-token refusal")
    result = json.loads((old.out / "ordinary/result.json").read_bytes())
    if (result["kind"] != "failure" or result["powershellExit"] != 1
            or result["events"] != ["compile", "protected-leaf"]
            or "This security ID may not be assigned as the owner of this object" not in result["message"]
            or "expected:<0> but was:<1>" not in result["message"]):
        raise RuntimeError("S4 RED did not reach the original ACL owner failure")
    print("Confirmed expected S4 RED before applying the current caller oracle.", flush=True)

    current = type("CurrentProtectedRoleOracle", (ProtectedInstallRoleAuthorityTest,),
                   {**common, "out": root / "green", "before": False})
    green = unittest.TextTestRunner(verbosity=2, stream=sys.stdout).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(current))
    return 0 if green.wasSuccessful() and not green.skipped and green.testsRun == 7 else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, help="Retain both phases in a new private directory")
    args = parser.parse_args()
    try:
        if args.evidence_dir is not None:
            root = args.evidence_dir.resolve()
            root.mkdir(mode=0o700)
            return run(root)
        with tempfile.TemporaryDirectory(prefix="vpn-protected-role-authority-") as temporary:
            return run(Path(temporary))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"Protected-role authority check refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
