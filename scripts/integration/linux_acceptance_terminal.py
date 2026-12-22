#!/usr/bin/python3
"""Run only the two fixed-command Linux terminal opt-ins in the assigned Ubuntu VM."""

from __future__ import annotations

import json
import os
import platform
import pwd
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

JAVA = Path("/usr/lib/jvm/java-17-openjdk-amd64/bin/java")
METHODS = {
    "cancel": "explicitTerminalPromptCancellationDoesNotAuthorizeCommand",
    "success": "explicitTerminalPromptAuthorizesFixedHarmlessCommand",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def admit(boot):
    account = pwd.getpwuid(os.getuid())
    info = platform.freedesktop_os_release()
    need(
        os.getuid() == os.geteuid() == account.pw_uid != 0
        and account.pw_name == "vpnfixture"
        and Path.home() == Path(account.pw_dir) == Path.home().resolve()
        and info["ID"] == "ubuntu"
        and info["VERSION_ID"] == "24.04"
        and platform.machine() == "x86_64"
        and Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot
        and subprocess.check_output(["/usr/bin/systemd-detect-virt", "--vm"], text=True).strip() == "kvm",
        "Unexpected disposable Ubuntu guest identity",
    )
    for binary in (JAVA, Path("/usr/bin/pkexec"), Path("/usr/bin/pkttyagent")):
        need(
            binary.is_file()
            and binary.resolve() == binary
            and binary.stat().st_uid == 0
            and not binary.stat().st_mode & 0o022,
            "Missing trusted terminal prerequisite",
        )
    os.environ.clear()
    os.environ.update(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin",
        HOME=account.pw_dir,
        USER=account.pw_name,
        LOGNAME=account.pw_name,
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
    )


def record(root, event, **values):
    with (root / "terminal.jsonl").open("a") as out:
        print(json.dumps(dict(event=event, time=time.time_ns(), **values)), file=out, flush=True)
        os.fsync(out.fileno())


def passed(path, mode):
    try:
        suite = ET.fromstring(path.read_bytes())
    except ET.ParseError:
        return False
    name = "com.kardinal.vpncontrol.desktop.DesktopLinuxTerminalAuthorizationNativeTest"
    cases = suite.findall("testcase")
    return (
        suite.tag == "testsuite"
        and suite.get("name") == name
        and suite.get("tests") == "1"
        and all(suite.get(k) == "0" for k in ("failures", "errors", "skipped"))
        and len(cases) == 1
        and cases[0].get("classname") == name
        and cases[0].get("name") == METHODS[mode]
        and not len(cases[0])
    )


def execute(root, bundle, mode, fixture):
    import linux_fixture_auth as auth
    import test_linux_public_install as public

    directory, correlation, account, purpose = fixture
    master, slave = public.retained_terminal_master()
    path = root / ("TEST-" + mode + ".xml")
    command = [str(JAVA), "-cp", str(bundle / "*"), "LinuxTerminalProbe"]
    env = dict(os.environ, VPN_CONTROL_NATIVE_TERMINAL_AUTH=mode)
    record(root, "submit", mode=mode, correlation=correlation, argv=command)
    try:
        try:
            with path.open("xb") as out:
                process = public.launch_with_controlling_tty(command, slave, env=env, stdout=out, cwd=root)
        finally:
            os.close(slave)
        record(root, "started", mode=mode, pid=process.pid)
        buffer = bytearray()

        def absorb(chunk):
            buffer.extend(chunk)
            del buffer[:-65536]

        selected = answered = False
        deadline = time.monotonic() + 150
        while True:
            current = public.observe_terminal_process(process, master, absorb, timeout_seconds=0)
            if current["exit"] is not None:
                break
            need(time.monotonic() < deadline, "Terminal state unresolved")
            if not selected and not answered:
                identity = public.terminal_authorized_identity_choice(bytes(buffer), account)
                if identity is not None:
                    need(
                        os.write(master, identity + b"\n") == len(identity) + 1,
                        "Incomplete identity selection",
                    )
                    selected = True
            if not answered and public.terminal_password_input_ready(bytes(buffer), master):
                record(root, "prompt", mode=mode, identitySelected=selected, noEcho=True)
                if mode == "cancel":
                    need(os.write(master, b"\x04") == 1, "Incomplete cancellation")
                else:
                    value = auth.read_credential_after_prompt(
                        credential_dir=directory,
                        correlation=correlation,
                        purpose=purpose,
                        prompt_confirmed=True,
                    )
                    try:
                        public.write_password_to_original_master(master, value.encode())
                    finally:
                        del value
                answered = True
                buffer.clear()
            time.sleep(0.05)
    finally:
        os.close(master)
    receipt = dict(
        mode=mode,
        correlation=correlation,
        pid=process.pid,
        exit=current["exit"],
        answered=answered,
        passed=current["exit"] == 0 and answered and passed(path, mode),
    )
    record(root, "exit", **receipt)
    return receipt


def exercise(root, bundle, correlation):
    import linux_fixture_auth as auth
    import test_linux_public_install as public

    state = subprocess.check_output(["passwd", "--status", "vpnfixture"], text=True).split()
    need(state[0] == "vpnfixture" and state[1] in ("L", "P"), "Unrecognized fixture account baseline")
    fixture = public.prepare_retained_fixture_auth(
        root.parent, correlation, preserve_existing_password=state[1] == "P"
    )
    terminals = [execute(root, bundle, mode, fixture) for mode in METHODS]

    def correlated(rows, expected):
        return (
            expected == correlation
            and [r["mode"] for r in rows] == list(METHODS)
            and all(r["correlation"] == expected and type(r["exit"]) is int and r["pid"] > 0 for r in rows)
        )

    restored = auth.restore(
        credential_dir=fixture[0],
        correlation=correlation,
        terminal_receipt=terminals,
        terminal_validator=correlated,
    )
    record(root, "restore", receipt=restored)
    need(restored["restored"] and not fixture[0].exists(), "Credential cleanup")
    return all(row["passed"] for row in terminals)


def main():
    import argparse
    import stat
    import sys
    import uuid

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", choices=("run",), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    need(
        str(uuid.UUID(args.run_id, version=4)) == args.run_id
        and sys.flags.isolated
        and sys.dont_write_bytecode,
        "Expected UUID4 and python3 -IB",
    )
    stage = Path("/var/lib/vpn-control-test") / args.run_id
    scripts = stage / "source/scripts"
    modules = scripts / "integration"
    need(Path(__file__).resolve() == modules / "linux_acceptance_terminal.py", "Unexpected guest script")
    for path in (
        modules,
        *modules.parents,
        modules / "linux_acceptance_terminal_contract.py",
        modules / "linux_acceptance_desktop_contract.py",
        modules / "linux_acceptance_suite_bundle.py",
    ):
        info = path.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022 and not path.is_symlink(), "Untrusted guest stage")
    sys.path.append(str(modules))
    from linux_acceptance_terminal_contract import validate_result, verify_stage

    request = verify_stage(stage, args.phase)
    admit(request["bootId"])
    sys.path.append(str(scripts))
    from linux_acceptance_common import write_result

    parent = Path.home() / "acceptance"
    parent.mkdir(mode=0o700, exist_ok=True)
    meta = parent.lstat()
    need(
        stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid() and not meta.st_mode & 0o077,
        "Unexpected terminal evidence path",
    )
    run = parent / args.run_id
    run.mkdir(mode=0o700)
    root = run / "run"
    root.mkdir(mode=0o700)
    record(root, "admitted", request=request)
    ok = exercise(root, stage / "fixture/suite", args.run_id)
    observations = dict(cancel=True, success=True, restored=True) if ok else {}
    result = write_result(root, request, args.phase, "passed" if ok else "failed", observations)
    validate_result(result, request, args.phase)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
