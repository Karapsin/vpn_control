"""Private installed-terminal claims inside the fixed Linux acceptance sweep."""
from __future__ import annotations

import json
import time

from . import linux_tui_campaign as campaign
from .linux_acceptance_cases import uuid4
from .linux_acceptance_runner import digest
from .linux_acceptance_stage import require
from scripts.integration.linux_acceptance_common import canonical


def selected(frozen):
    require("profile" not in frozen or frozen["profile"] == campaign.PROFILE, "Unknown Linux profile")
    return "profile" in frozen


def submission(directory, record):
    """Bind the create-only original produced by readiness_vm_dispatch.record_submit."""
    from scripts.integration.linux_tui_records import Records

    raw = Records(directory).read(record["identity"] + ".json", 4096)
    require(type(record["schemaVersion"]) is int and raw == (json.dumps(record, sort_keys=True) + "\n").encode(),
            "Changed Linux MCP dispatch source")


def original(repo, index, folder, frozen, intent, dispatch):
    """Check the original immutable manifest and both private, create-only claim copies."""
    from scripts.integration.linux_tui_records import Records

    body = canonical(frozen)
    require(canonical(campaign._read(repo, intent["buildId"])) == body, "Different installed TUI freeze")
    job = Records(folder)
    require(job.read("frozen.json", 4 << 20) == body + b"\n"
            and canonical(job.get("intent")) == canonical(intent)
            and Records(repo / index).read(intent["correlationId"] + ".json") == job.read("intent.json"),
            "Changed terminal exercise claim")
    deployment = job.get("deployment")
    if dispatch is not None:
        require(canonical(job.get("dispatch")) == canonical(dispatch)
                and intent["origin"]["server"]["hostBootId"] == deployment["hostBootId"],
                "Changed Linux MCP dispatch")
    else:
        require(not job.contains("dispatch.json"), "Direct terminal case has an MCP submission")
    identities(intent, deployment)
    return deployment


def identities(intent, deployment):
    """A deployment, boot, correlation and reservation are consumed by exactly one T row."""
    campaign._member(deployment)
    require(deployment["deploymentId"] == intent["deploymentId"] and deployment["role"] == intent["role"]
            and deployment["sourceSha"] == intent["sourceSha"], "Unrelated terminal deployment")
    ids = {uuid4(intent["correlationId"]), uuid4(intent["deploymentId"]), uuid4(deployment["guestBootId"])}
    require(len(ids | {intent["buildId"], uuid4(deployment["hostBootId"])}) == 5,
            "Repeated terminal exercise identity")
    return ids | {deployment["reservationId"]}


def generation(folder):
    """Validate a private process reference before the local PID lookup."""
    from scripts.integration.linux_tui_records import Records

    worker = Records(folder).get("worker")
    require(worker.keys() == {"pid", "ticks", "hostBootId"}
            and type(worker["pid"]) is int and worker["pid"] > 1
            and type(worker["ticks"]) is int and worker["ticks"] > 0
            and uuid4(worker["hostBootId"]), "Invalid terminal worker generation")
    return worker


def terminal(repo, folder, intent, deployment, result):
    from scripts.integration import linux_tui_runner as runner
    from scripts.integration.linux_tui_records import Records

    job = Records(folder)
    worker, executing = generation(folder), job.get("executing")
    journal = runner.journal(repo, intent["deploymentId"])
    start = journal.get("start")
    require(worker["pid"] == start["observer"] and executing.keys() == {"boot", "start"}
            and worker["hostBootId"] == executing["boot"] == deployment["hostBootId"]
            and type(executing["start"]) is int and 0 < executing["start"] <= start["admitted"] <= time.time_ns()
            and result["boot"] == deployment["guestBootId"] and result["summary"]["scope"] == deployment["anchor"]
            and result["summary"]["start"] == runner._digest(journal, "start")
            and journal.read("run.exit", 2) == b"0\n" and not journal.contains("hold.json"),
            "Missing terminal worker or successful foreground retirement")
    # A complete, independently retired exercise can still fail the fixed
    # campaign's accounting. An absent or uncertain receipt is never such a failure.
    try:
        campaign._result(runner.profiles.CASES[intent["caseId"]], result["boot"], deployment["anchor"], result)
        status = "passed"
    except campaign.TerminalCountMismatch:
        status = "failed"
    record = dict(intentSha256=digest(intent), deploymentSha256=digest(deployment),
                  workerSha256=digest([worker, executing]), status=status, evidence=result)
    if intent["route"] == "mcp":
        record["dispatchSha256"] = digest(job.get("dispatch"))
    return record


def stored(repo, folder, frozen, intent, deployment, *, full, state):
    """Local observations read only the originals. Certification reconstructs the entire transfer."""
    from scripts.integration import linux_tui_runner as runner
    from scripts.integration.linux_tui_records import Records

    if full:
        result = runner.replay(repo, frozen, intent, deployment, closed=True)
    else:
        result = runner.observe(repo, frozen, intent, deployment)
    expected = terminal(repo, folder, intent, deployment, result)
    require(expected["status"] == state and canonical(Records(folder).get("terminal")) == canonical(expected),
            "Changed TUI terminal receipt")
    return dict(intent=intent, deployment=deployment, result=result)


def execute(repo, folder, frozen, intent, deployment):
    from scripts.integration import linux_tui_runner as runner

    result = runner.execute(repo, frozen, intent, deployment)
    require(canonical(result) == canonical(runner.observe(repo, frozen, intent, deployment)),
            "Installed terminal proof changed before publication")
    return terminal(repo, folder, intent, deployment, result)
