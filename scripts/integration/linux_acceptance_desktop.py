#!/usr/bin/python3
"""One direct Ubuntu desktop case, admitted from a sealed guest stage."""

from __future__ import annotations

import argparse
import os
import pwd
import shutil
import sys
import traceback
import uuid
from pathlib import Path

STAGES = Path("/var/lib/vpn-control-test")


def claim(home, run_id):
    from linux_acceptance_desktop_session import private_directory

    parent = private_directory(home / "acceptance")
    run = parent / run_id
    run.mkdir(mode=0o700)
    root = run / "run"
    root.mkdir(mode=0o700)
    for directory in (parent, run):
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return root


def conduct(stage, request, root):
    from linux_acceptance_common import write_result
    from linux_acceptance_desktop_cases import Cases
    from linux_acceptance_desktop_contract import FLAGS, file_hash, validate_result
    from linux_acceptance_desktop_session import Unknown, need

    session = Cases(root, request, stage / "source")
    status = "unknown"
    observations = {}
    try:
        if request["caseId"] == "I01":
            from linux_acceptance_ubuntu_install import install

            install(session)
        session.admit()
        session.run(request["caseId"])
        need(not session.owner and not session.endpoint.exists(), "owner cleanup")
        status = "passed"
    except BaseException as error:
        session.put("failure.txt", traceback.format_exc())
        if hasattr(error, "document_frame_fragment"):
            session.put("frame-fragment", error.document_frame_fragment)
        session.event("halt", dict(kind=type(error).__name__, replay=False))
        status = "unknown" if isinstance(error, Unknown) or session.active else "failed"

    # Never mutate a workspace on ambiguous settlement. A missing terminal
    # receipt is an unresolved original, never permission to dispatch again.
    if session.owner or status == "unknown":
        session.event("unresolved", dict(processes=list(session.active), replay=False))
        return 2
    while session.stop_fixtures:
        session.stop_fixtures.pop()()
    if session.active:
        session.event("unresolved", dict(processes=list(session.active), replay=False))
        return 2
    if status == "passed":
        # Only generated, per-attempt scratch. Raw files remain in root.
        shutil.rmtree(session.scratch)
        session.event("settled", dict(epochs=sorted(session.epochs), processes=session.counter))
        observations = {key: True for key in FLAGS[request["caseId"]]}
        observations.update(
            package=True,
            quiet=True,
            controllerId=session.ep["controllerId"],
            processCount=session.counter,
            journalSha256=file_hash(root / "journal.jsonl"),
        )
    result = write_result(root, request, "run", status, observations)
    validate_result(result, request, "run")
    return 0 if status == "passed" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--phase", choices=("run",), required=True)
    options = parser.parse_args()
    os.umask(0o077)
    run_id = options.run_id
    user = pwd.getpwuid(os.getuid())
    if (
        str(uuid.UUID(run_id, version=4)) != run_id
        or user.pw_name != "vpnfixture"
        or user.pw_uid == 0
        or Path.home() != Path(user.pw_dir)
        or Path.home().resolve() != Path.home()
        or not sys.flags.isolated
        or not sys.dont_write_bytecode
    ):
        parser.error("Requires the admitted guest account, a UUID4 and python3 -IB")
    stage = STAGES / run_id
    source = stage / "source"
    scripts = source / "scripts/integration"
    if Path(__file__).resolve() != scripts / "linux_acceptance_desktop.py":
        parser.error("Wrong desktop driver location")
    for path in (scripts, *scripts.parents, scripts / "linux_acceptance_desktop_contract.py"):
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or path.is_symlink():
            parser.error("Desktop stage is not immutable to the guest account")
    sys.path.append(str(scripts))
    from linux_acceptance_desktop_contract import verify_stage

    request = verify_stage(stage, options.phase)
    if request["bootId"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        parser.error("Unexpected boot")
    sys.path.append(str(source / "agent_tools"))
    os.environ.clear()
    os.environ.update(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin",
        HOME=user.pw_dir,
        USER=user.pw_name,
        LOGNAME=user.pw_name,
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
    )
    return conduct(stage, request, claim(Path.home(), run_id))


if __name__ == "__main__":
    raise SystemExit(main())
