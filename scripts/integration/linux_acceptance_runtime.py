#!/usr/bin/python3
"""Execute exactly one admitted, directly observed Ubuntu runtime procedure."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import pwd
import shutil
import sys
import traceback
import uuid


def run(stage, request, phase):
    from linux_acceptance_common import write_result
    from linux_acceptance_desktop_session import private_directory, Unknown
    from linux_acceptance_runtime_contract import FLAGS, validate_result, desktop
    from linux_acceptance_runtime_cases import RuntimeCases

    parent = private_directory(Path.home() / "acceptance")
    work = parent / request["correlationId"]
    if phase == "after-reboot":
        desktop.require(work.exists(), "Missing pre-reboot workspace")
        private_directory(work)
        earlier = desktop.read_json(work / "before-reboot/result.json")
        validate_result(earlier, request, "before-reboot")
        from linux_acceptance_common import evidence_digest
        desktop.require(earlier["status"] == "reboot_required" and
                        evidence_digest(work / "before-reboot") == earlier["evidenceSha256"],
                        "Unverified reboot")
    else:
        work.mkdir(mode=0o700)
    root = work / phase
    root.mkdir(mode=0o700)
    for directory in (parent, work):
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    session = RuntimeCases(root, request, stage / "source")
    facts = {}
    try:
        session.conduct(phase)
        if session.active:
            raise Unknown("Unsettled process")
        before = phase == "before-reboot"
        flags = {"intent", "package", "registration"} if before else set(FLAGS[request["caseId"]]) | {"package", "quiet"}
        session.event("terminal", dict(phase=phase, epochs=sorted(session.epochs)))
        facts = {k: True for k in flags}
        facts.update(processCount=session.counter, epochs=sorted(session.epochs),
                     journalSha256=desktop.file_hash(root / "journal.jsonl"))
        shutil.rmtree(session.scratch)
        status = "reboot_required" if before else "passed"
    except Exception as error:
        session.put("failure", traceback.format_exc())
        session.event("exception", dict(name=type(error).__name__, replay=False))
        if session.owner or session.active or isinstance(error, Unknown):
            return 2
        status = "failed"
        facts = {}
    result = write_result(root, request, phase, status, facts)
    validate_result(result, request, phase)
    return int(status == "failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", choices=("run", "before-reboot", "after-reboot"), required=True)
    options = parser.parse_args()
    run_id = options.run_id
    user = pwd.getpwuid(os.getuid())
    os.umask(0o077)
    if (str(uuid.UUID(run_id, version=4)) != run_id or not sys.flags.isolated
            or not sys.dont_write_bytecode or os.getuid() == 0 or os.getuid() != os.geteuid()
            or user.pw_name != "vpnfixture" or Path.home().resolve() != Path(user.pw_dir)):
        parser.error("Requires the admitted isolated guest account")
    stage = Path("/var/lib/vpn-control-test") / run_id
    scripts = stage / "source/scripts/integration"
    if Path(__file__).resolve() != scripts / "linux_acceptance_runtime.py":
        parser.error("Unexpected runtime driver path")
    for path in (scripts, *scripts.parents, scripts / "linux_acceptance_desktop_contract.py",
                 scripts / "linux_acceptance_runtime_contract.py"):
        info = path.lstat()
        if info.st_uid or info.st_mode & 0o022 or path.is_symlink():
            parser.error("Untrusted guest stage")
    sys.path.append(str(scripts))
    from linux_acceptance_runtime_contract import verify_stage
    request = verify_stage(stage, options.phase)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if (request["bootId"] != boot) != (options.phase == "after-reboot"):
        parser.error("Unexpected guest boot")
    sys.path.append(str(stage / "source/agent_tools"))
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME=user.pw_dir, USER=user.pw_name,
                      LOGNAME=user.pw_name, LANG="C.UTF-8", LC_ALL="C.UTF-8")
    return run(stage, request, options.phase)


if __name__ == "__main__":
    raise SystemExit(main())
