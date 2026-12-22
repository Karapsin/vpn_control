#!/usr/bin/python3
"""Run the complete native Linux desktop suite and its missing-backend controls."""

from __future__ import annotations

import collections
import json
import os
import secrets
import stat
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(HERE))

if __package__:
    from .linux_acceptance_common import evidence_digest
    from .linux_acceptance_desktop_contract import digest as hex_hash
    from .linux_acceptance_desktop_contract import read_json, uuid4
    from .linux_acceptance_suite_bundle import digest, freeze
else:
    from linux_acceptance_common import evidence_digest
    from linux_acceptance_desktop_contract import digest as hex_hash
    from linux_acceptance_desktop_contract import read_json, uuid4
    from linux_acceptance_suite_bundle import digest, freeze

MISSING = (
    "DesktopHomeSshBootstrapCleanupTest.aMissingSingBoxLeavesNoBootstrapFile",
    "DesktopValidationRuntimeCleanupTest.aFindBestCandidateWithoutSingBoxLeavesNoCredentialFile",
    "DesktopValidationRuntimeCleanupTest.theDirectProbeWithoutSingBoxLeavesNoFile",
)
FIXTURES = (
    "NativeExecutionJUnitGateTest$IgnoredFixture.nativeCheckIsIgnored",
    "NativeExecutionJUnitGateTest$AssumptionFixture.nativePrerequisiteIsAbsent",
)
DISPLAY_FALLBACK = "68d288d1fc8c5ad684cf6f122e4bbabf2afc8135654e70a814e37aa9ca42f333"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def source_identity(sha):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=REPO, text=True).strip()

    require(
        git("rev-parse", "HEAD") == sha and not git("status", "--porcelain", "--untracked-files=all"),
        "Desktop suite requires the clean candidate commit",
    )


def reason(label):
    cls, method = label.split(".", 1)
    if label in MISSING:
        return "sing-box on PATH"
    if label in FIXTURES:
        return "intentional JUnit fixture"
    if cls == "DesktopLinuxTerminalAuthorizationNativeTest":
        return "separate guest PTY"
    if cls.startswith("DesktopMac") or method.startswith(("mac", "nativeMac")):
        return "macOS"
    if (
        cls.startswith("DesktopWindows")
        or method.startswith("windows")
        or cls in ("DesktopTrayNotificationAreaNativeTest", "DesktopHomeSshBootstrapCleanupNativeTest")
    ):
        return "Windows"
    return "unclassified"


def report(folder):
    counts = collections.Counter()
    skipped = {}
    failures = []
    labels = []
    suites = list((folder / "xml").glob("TEST-*.xml"))
    for xml in sorted(suites):
        suite = ET.parse(xml).getroot()
        rows = suite.findall("testcase")
        require(suite.tag == "testsuite" and int(suite.attrib["tests"]) == len(rows), "Incomplete Gradle XML")
        observed = collections.Counter(tests=len(rows), failures=0, errors=0, skipped=0)
        for row in rows:
            label = row.attrib["classname"].split(".")[-1] + "." + row.attrib["name"]
            labels.append(label)
            if row.find("skipped") is not None:
                observed["skipped"] += 1
                skipped[label] = reason(label)
            for key in ("failure", "error"):
                if row.find(key) is not None:
                    observed[key + "s"] += 1
                    failures.append(label)
        require(all(int(suite.attrib[k]) == n for k, n in observed.items()), "Inconsistent Gradle counts")
        counts.update(observed)
    require(len(skipped) == counts["skipped"], "Duplicate skipped test")
    return dict(
        counts=dict(counts),
        suites=len(suites),
        skipReasons=skipped,
        failures=failures,
        skipCounts=dict(collections.Counter(skipped.values())),
    ), labels


def display_binary():
    system = Path("/usr/bin/Xvfb")
    if system.is_file() and system.stat().st_uid == 0 and not system.stat().st_mode & 0o022:
        return system
    # The Arch discovery host uses a verified, unpacked xorg-server-xvfb.
    local = REPO / ".runtime/linux-stage-suite/x11/usr/bin/Xvfb"
    require(digest(local) == DISPLAY_FALLBACK, "No verified Xvfb")
    return local


def write(path, data):
    with path.open("x") as file:
        print(json.dumps(data, sort_keys=True), file=file, flush=True)
        os.fsync(file.fileno())


def environment(state):
    env = {
        key: os.environ[key]
        for key in ("USER", "LOGNAME", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT")
        if key in os.environ
    }
    env.update(
        PATH="/usr/local/bin:/usr/bin:/bin",
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
        GRADLE_USER_HOME=str(Path.home() / ".gradle"),
    )
    for key in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
        path = state / key
        path.mkdir(mode=0o700)
        env[key] = str(path)
    return env


def run_task(folder, state, missing):
    folder.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    env = environment(state)
    virtual = display_binary()
    display = 500 + secrets.randbelow(12000)
    authority = state / "authority"
    authority.touch(mode=0o600)
    env.update(DISPLAY=f":{display}", XAUTHORITY=str(authority), VPN_LINUX_SUITE_RESULTS=str(folder))
    subprocess.run(
        ["xauth", "source", "-"],
        input=f"add :{display} MIT-MAGIC-COOKIE-1 {secrets.token_hex(16)}\n".encode(),
        env=env,
        check=True,
        timeout=5,
    )
    args = [
        "./gradlew",
        "--no-daemon",
        "--max-workers",
        "3",
        "--continue",
        "--console=plain",
        "--init-script",
        str(HERE / "linux_acceptance_suite.gradle"),
        ":desktopApp:test",
        "--rerun",
    ]
    if missing:
        env["VPN_LINUX_SUITE_MISSING"] = "1"
        for case in MISSING:
            args += ["--tests", "*." + case]
    write(
        folder / "start.json",
        dict(argv=args, display=display, xvfbSha256=digest(virtual), started=time.time_ns()),
    )
    with (folder / "display.log").open("xb") as out:
        server = subprocess.Popen(
            [
                virtual,
                env["DISPLAY"],
                "-auth",
                authority,
                "-extension",
                "GLX",
                "-nolisten",
                "tcp",
                "-screen",
                "0",
                "1280x800x24",
            ],
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
    try:

        def ready(environment):
            return (
                subprocess.run(["xdpyinfo"], env=environment, capture_output=True, timeout=5).returncode == 0
            )

        for _ in range(100):
            require(server.poll() is None, "Xvfb unavailable")
            if ready(env):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("Private display timeout")
        require(not ready(dict(env, XAUTHORITY="/dev/null")), "Private display exposed")
        with (folder / "terminal.log").open("xb") as out:
            status = subprocess.run(
                args, env=env, cwd=REPO, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT
            ).returncode
        write(folder / "exit.json", dict(exit=status, finished=time.time_ns()))
    finally:
        if server.poll() is None:
            server.terminate()
        code = server.wait(15)
        authority.unlink()
        gone = not Path(f"/tmp/.X11-unix/X{display}").exists() and not Path(f"/tmp/.X{display}-lock").exists()
        write(
            folder / "cleanup.json",
            dict(
                pid=server.pid, exit=code, socketAndLockAbsent=gone, authorityRemoved=not authority.exists()
            ),
        )
        require(code == 0 and gone, "Private display cleanup")
    summary, labels = report(folder)
    write(folder / "report.json", summary)
    ok = (
        status == 0
        and bool(labels)
        and not summary["failures"]
        and not summary["skipCounts"].get("unclassified")
    )
    if missing:
        ok = ok and sorted(labels) == sorted(MISSING) and not summary["skipReasons"]
    else:
        ok = (
            ok
            and all(case in labels for case in MISSING + FIXTURES)
            and summary["skipCounts"].get("separate guest PTY") == 2
        )
    return bool(ok), summary


REQUEST = {"schemaVersion", "correlationId", "deploymentId", "caseId", "route", "sourceSha", "hostBootId"}
RESULT = {"phase", "status", "observedBootId", "observations", "classpathSha256", "evidenceSha256"}
SKIPS = {"Windows", "macOS", "sing-box on PATH", "separate guest PTY", "intentional JUnit fixture"}


def validate_request(request, phase):
    require(
        type(request) is dict
        and request.keys() == REQUEST
        and type(request["schemaVersion"]) is int
        and request["schemaVersion"] == 1
        and request["caseId"] == "S01"
        and phase == "run"
        and request["route"] in ("direct", "mcp")
        and hex_hash(request["sourceSha"], 40),
        "Desktop suite request",
    )
    for key in ("correlationId", "deploymentId", "hostBootId"):
        uuid4(request[key])
    return request


def validate_result(result, request, phase):
    validate_request(request, phase)
    require(type(result) is dict and result.keys() == REQUEST | RESULT, "Suite result schema")
    require(
        validate_request({k: result[k] for k in REQUEST}, phase) == request
        and result["phase"] == phase
        and result["observedBootId"] == request["hostBootId"]
        and hex_hash(result["evidenceSha256"]),
        "Suite receipt binding",
    )
    facts = result["observations"]
    require(type(facts) is dict, "Suite observations")
    if result["status"] in ("failed", "unknown"):
        require(not facts and result["classpathSha256"] is None, "Failed suite cannot authorize a classpath")
        return result
    require(
        result["status"] == "passed"
        and facts.keys() == {"full", "missing"}
        and hex_hash(result["classpathSha256"]),
        "Suite terminal result",
    )
    for name, record in facts.items():
        require(type(record) is dict and record.keys() == {"counts", "skipCounts"}, "Suite counts")
        counts = record["counts"]
        skips = record["skipCounts"]
        require(
            type(counts) is dict
            and counts.keys() == {"tests", "failures", "errors", "skipped"}
            and all(type(count) is int and count >= 0 for count in counts.values())
            and counts["tests"] > counts["skipped"]
            and counts["errors"] == counts["failures"] == 0
            and type(skips) is dict
            and skips.keys() <= SKIPS
            and all(type(n) is int and n > 0 for n in skips.values())
            and sum(skips.values()) == counts["skipped"],
            "Incomplete suite",
        )
        if name == "missing":
            require(not skips and counts["tests"] == len(MISSING), "Missing backend controls")
        else:
            require(
                skips.get("separate guest PTY") == 2
                and skips.get("intentional JUnit fixture") == len(FIXTURES)
                and skips.get("sing-box on PATH", 0) <= len(MISSING),
                "Unexpected suite controls",
            )
    return result


def check_root(root):
    meta = root.lstat()
    require(
        root.resolve() == root
        and stat.S_ISDIR(meta.st_mode)
        and meta.st_uid == os.getuid()
        and not meta.st_mode & 0o077,
        "Public desktop suite root",
    )


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def main():
    require(
        sys.platform == "linux"
        and os.getuid() == os.geteuid() != 0
        and sys.flags.isolated
        and sys.dont_write_bytecode
        and len(sys.argv) == 1,
        "Expected ordinary Linux user and python3 -IB",
    )
    root = Path.cwd()
    check_root(root)
    require({p.name for p in root.iterdir()} == {"request.json"}, "Nonempty suite output")
    request = validate_request(read_json(root / "request.json"), "run")
    require(boot() == request["hostBootId"], "Unexpected Linux boot")
    source_identity(request["sourceSha"])
    os.umask(0o077)
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:3])
    state = root.parent / (".suite-state-" + request["correlationId"])
    state.mkdir(mode=0o700)
    results = {}
    for name in ("full", "missing"):
        try:
            ok, summary = run_task(root / name, state / name, name == "missing")
            if ok:
                results[name] = dict(counts=summary["counts"], skipCounts=summary["skipCounts"])
        except Exception:
            (root / (name + ".error")).write_text(traceback.format_exc())
    source_identity(request["sourceSha"])
    cp = None
    if len(results) == 2:
        cp = freeze(
            REPO,
            root / "pty",
            root / "full/classpath.txt",
            request["correlationId"],
            request["sourceSha"],
            request["route"],
        )
    source_identity(request["sourceSha"])
    result = dict(
        request,
        phase="run",
        observedBootId=boot(),
        status="passed" if cp else "failed",
        observations=results if cp else {},
        classpathSha256=cp,
        evidenceSha256=evidence_digest(root),
    )
    validate_result(result, request, "run")
    write(root / "result.json", result)
    return 0 if cp else 1


if __name__ == "__main__":
    raise SystemExit(main())
