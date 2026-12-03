"""Replay the exact Windows tray test consumer on authenticated native observations."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "scripts/tests/fixtures/windows_tray_notification_oracle"
TRAY = Path("desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopTrayNotificationAreaNativeTest.kt")
GROUP = "org.jetbrains.kotlin"
sys.path.insert(0, str(ROOT))
from agent_tools import local_build_environment


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def definition(source, signature):
    start = source.index("        fun " + signature)
    end = source.index("\n        }\n", start) + len("\n        }\n")
    return source[start:end]


def kotlin_string(value):
    return json.dumps(value, ensure_ascii=False).replace("$", r"\$")


def fixture_source(observations):
    encoded = []
    for index, case in enumerate(observations, 1):
        def window(row):
            return f'Window({row["hwnd"]}L, {kotlin_string(row["className"])}, {row["classError"]})'
        windows = ", ".join(window(row) for row in case["enumerated"])
        found = window(case["directObserved"]) if case["directObserved"] else "null"
        encoded.append(
            f'Fixture({kotlin_string(case["label"])}, {-index}L, {str(case["enumSuccess"]).lower()}, '
            f'listOf({windows}), {found})'
        )
    return ",\n    ".join(encoded)


def fixture_inputs():
    before = FIXTURES / "DesktopTrayNotificationAreaNativeTest.kt.before.source"
    census = FIXTURES / "win32-census.json"
    provenance = json.loads((FIXTURES / "provenance.json").read_text(encoding="utf-8"))
    if (provenance["schemaVersion"] != 1 or provenance["beforeSourcePath"] != TRAY.as_posix()
            or provenance["beforeSourceSha256"] != digest(before)
            or provenance["win32CensusSha256"] != digest(census)):
        raise ValueError("tray fixture provenance mismatch")
    recorded = json.loads(census.read_text(encoding="utf-8"))
    rows = recorded["cases"]
    if recorded["schemaVersion"] != 1 or [len(row["enumerated"]) for row in rows] != [71, 0, 2, 71, 73]:
        raise ValueError("expected five authentic default/private Win32 censuses")
    for row in rows:
        found = row["directObserved"]
        if bool(found) != row["label"].endswith("-default"):
            raise ValueError("tray fixture desktop presence mismatch")
        if found and (found["className"] != "Shell_TrayWnd" or found["classError"] or
                      any(item["hwnd"] == found["hwnd"] for item in row["enumerated"])):
            raise ValueError("tray fixture no longer reproduces the enumeration omission")
    return before.read_text(encoding="utf-8"), rows


def cached_kotlin(environment):
    build = (ROOT / "build.gradle.kts").read_text(encoding="utf-8")
    version = re.search(r'id\("org\.jetbrains\.kotlin\.jvm"\) version "([^"]+)"', build)
    if version is None:
        raise ValueError("Gradle Kotlin JVM plugin pin is missing")
    version = version[1]
    cache = Path(environment.get("GRADLE_USER_HOME", str(Path.home() / ".gradle"))) / "caches/modules-2/files-2.1"
    metadata = ElementTree.parse(ROOT / "gradle/verification-metadata.xml")
    verified = {(component.attrib["group"], component.attrib["name"], component.attrib["version"], artifact.attrib["name"]):
                {checksum.attrib["value"] for checksum in artifact.findall("{*}sha256")}
                for component in metadata.findall(".//{*}component") for artifact in component.findall("{*}artifact")}

    def artifact(group, module, release, extension):
        name = f"{module}-{release}.{extension}"
        target = list((cache / group / module / release).glob("*/" + name))
        if len(target) != 1 or digest(target[0]) not in verified.get((group, module, release, name), set()):
            raise ValueError(f"missing or unverified Gradle cache artifact {group}:{name}; run the project Gradle tests first")
        return target[0]

    compiler_name = "kotlin-compiler-embeddable"
    pom = ElementTree.parse(artifact(GROUP, compiler_name, version, "pom"))
    dependencies = [
        tuple(dependency.findtext("{*}" + key) for key in ("groupId", "artifactId", "version"))
        for dependency in pom.findall("./{*}dependencies/{*}dependency")
    ]
    if not dependencies or any(not all(row) for row in dependencies):
        raise ValueError("cached Kotlin compiler dependency metadata is incomplete")
    compiler = [artifact(GROUP, compiler_name, version, "jar"),
                *(artifact(*row, "jar") for row in dependencies),
                artifact("org.jetbrains", "annotations", "13.0", "jar")]
    classpath = [artifact(GROUP, name, version, "jar") for name in ("kotlin-stdlib", "kotlin-test")]
    return os.pathsep.join(map(str, compiler)), os.pathsep.join(map(str, classpath))


COMMON = '''
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

private const val TASKBAR = "Shell_TrayWnd"
private data class Window(val handle: Long, val className: String, val classError: Int)
private data class Fixture(
    val label: String, val desktopHandle: Long?, val enumSuccess: Boolean,
    val enumerated: List<Window>, val directObserved: Window?, val classReadOverride: Window? = null,
)
private object Native {
    private var error = 0
    fun getLastError(): Int = error
    fun observedError(code: Int) { error = code }
}
private object WinUser {
    fun interface WNDENUMPROC { fun read(hwnd: Window, parameter: Any?): Boolean }
}
private class User32 {
    lateinit var fixture: Fixture
    fun EnumWindows(callback: WinUser.WNDENUMPROC, data: Any?): Boolean {
        fixture.enumerated.forEach { check(callback.read(it, data)) }
        return fixture.enumSuccess
    }
    fun GetDesktopWindow(): Window? = fixture.desktopHandle?.let { Window(it, "desktop", 0) }
    fun FindWindowEx(desktop: Window?, after: Window?, cls: String, title: String?): Window? {
        check(after == null && title == null)
        if (desktop == null || desktop.handle != fixture.desktopHandle) return null
        // FindWindow's recorded top-level window is a candidate for the current desktop:
        // the portable lookup applies scope and class rules to the observed windows.
        return (fixture.enumerated + listOfNotNull(fixture.directObserved))
            .firstOrNull { cls.equals(it.className, ignoreCase = true) }
    }
    fun GetClassName(window: Window, name: CharArray, length: Int): Int {
        val read = fixture.classReadOverride?.takeIf { it.handle == window.handle } ?: window
        Native.observedError(read.classError)
        if (read.classError != 0) return 0
        val result = read.className.take(length - 1)
        result.toCharArray().copyInto(name)
        return result.length
    }
    companion object { val INSTANCE = User32() }
}
private object WindowsNotificationArea {
    fun present(): Boolean = User32.INSTANCE.fixture.directObserved != null
}

'''


GUARD_CONTROLS = """
val good = recorded.first()
val hit = requireNotNull(good.directObserved)
val controls = listOf(
    Triple("null-desktop", good.copy(desktopHandle = null), "GetDesktopWindow"),
    Triple("wrong-window-class", good.copy(classReadOverride = hit.copy(className = "Other")), "shell_traywnd"),
    Triple("failed-class-read", good.copy(classReadOverride = hit.copy(classError = 1400)), "taskbar class read"),
)
for ((label, input, cause) in controls) {
    User32.INSTANCE.fixture = input
    val error = runCatching { checkOracle() }.exceptionOrNull()
    check(error is AssertionError && error.message.orEmpty().contains(cause)) {
        label + " did not refuse with the expected boundary: " + error
    }
    println("PASS " + label)
}
"""


def run_variant(label, source, signature, observations, compiler, classpath, java, environment, work):
    body = definition(source, signature)
    actual_assert = next(line for line in source.splitlines() if
                         "assertEquals(" in line and "WindowsNotificationArea.present())" in line).strip()
    body += "\nprivate fun checkOracle() {\n    " + actual_assert + "\n}\n"
    kotlin = COMMON + body + "\nprivate val recorded = listOf(\n    " + fixture_source(observations) + "\n)\n"
    kotlin += '''
fun main() {
    var failures = 0
    for (fixture in recorded) {
        User32.INSTANCE.fixture = fixture
        try {
            checkOracle()
            println("PASS " + fixture.label)
        } catch (failure: AssertionError) {
            failures += 1
            println("FAIL " + fixture.label + " " + failure.message)
        }
    }
    if (failures > 0) kotlin.system.exitProcess(1)
    // GUARD_CONTROLS
}
'''
    if label == "current":
        kotlin = kotlin.replace("// GUARD_CONTROLS", GUARD_CONTROLS)
    folder = work / label
    folder.mkdir(mode=0o700)
    file = folder / "Replay.kt"
    file.write_text(kotlin)
    classes = folder / "classes"
    arguments = [str(java), "-cp", compiler, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib",
                 "-no-reflect", "-jvm-target", "17", "-classpath", classpath, "-d", str(classes), str(file)]
    result = subprocess.run(arguments, capture_output=True, env=environment, timeout=120, check=False)
    (folder / "compile.private").write_bytes(result.stdout + result.stderr)
    if result.returncode != 0:
        raise ValueError(f"{label} Kotlin oracle compilation failed: {(result.stdout + result.stderr).decode()[-6000:]}")
    result = subprocess.run([str(java), "-cp", str(classes) + os.pathsep + classpath, "ReplayKt"],
                            capture_output=True, env=environment, timeout=120, check=False)
    log = folder / "test.private"
    log.write_bytes(result.stdout + result.stderr)
    return {"exitCode": result.returncode, "sourceSha256": digest(file), "logSha256": digest(log),
            "stdout": result.stdout.decode().splitlines()}


def main():
    before, observations = fixture_inputs()
    current = (ROOT / TRAY).read_text(encoding="utf-8")
    environment = local_build_environment.apply(ROOT, dict(os.environ))
    java_home = environment.get("JAVA_HOME")
    executable = "java.exe" if os.name == "nt" else "java"
    java = Path(java_home) / "bin" / executable if java_home else shutil.which(executable, path=environment.get("PATH"))
    if not java or not Path(java).is_file():
        raise ValueError("project JDK unavailable; set JAVA_HOME to the JDK used by the Gradle tests")
    compiler, classpath = cached_kotlin(environment)
    with tempfile.TemporaryDirectory(prefix="vpn-tray-oracle-") as directory:
        work = Path(directory)
        before_result = run_variant("S4", before, "topLevelClasses()", observations, compiler, classpath, java, environment, work)
        after_result = run_variant("current", current, "hasTaskbarOnCurrentDesktop()", observations,
                                   compiler, classpath, java, environment, work)
    red_expected = [
        ("FAIL " if item["directObserved"] else "PASS ") + item["label"] for item in observations]
    red_labels = [line.partition(" Expected ")[0] for line in before_result["stdout"]]
    green_expected = ["PASS " + item["label"] for item in observations] + [
        "PASS null-desktop", "PASS wrong-window-class", "PASS failed-class-read"]
    print(json.dumps({"red": before_result, "green": after_result}, indent=2), flush=True)
    if (before_result["exitCode"] != 1 or red_labels != red_expected
            or any("Expected <false>, actual <true>" not in line for line in before_result["stdout"] if line.startswith("FAIL "))
            or after_result["exitCode"] != 0 or after_result["stdout"] != green_expected):
        raise ValueError("actual Kotlin tray oracle replay did not reproduce RED and GREEN")


if __name__ == "__main__":
    main()
