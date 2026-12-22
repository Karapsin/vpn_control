"""Private, one-shot Linux acceptance claims and evidence reconciliation.

Only the candidate build ID, the admitted role and case, and canonical UUIDs
cross the launch boundary. Neither guest endpoints nor commands are inputs.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import traceback

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "agent_tools"

from . import linux_acceptance_cases as cases
from . import linux_acceptance_freeze as freeze
from . import linux_acceptance_guest as guest
from . import linux_acceptance_matrix as matrix
from . import linux_acceptance_runner as runner
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from .linux_acceptance_transport import journal, private
from scripts.integration.linux_acceptance_common import canonical


STORE = Path(".rag_index/linux-acceptance-sweeps")
ROUTES = ("direct", "mcp")
START = {"schemaVersion", "buildId", "caseId", "correlationId", "role", "deploymentId"}
INDEX = Path(".rag_index/linux-acceptance-claims")
SCRIPT = Path(__file__).resolve()


def validate_request(action, data):
    require(type(data) is dict, "Expected a Linux acceptance request")
    if action == "start":
        require(data.keys() == START and type(data["schemaVersion"]) is int and data["schemaVersion"] == 1,
                "Invalid Linux action schema")
        driver = cases.resolve(data["caseId"])
        require(type(data["role"]) is str and re.fullmatch("[a-z][a-z0-9]{0,31}", data["role"])
                and (data["role"] == "host") == (driver.family == "host"), "Unexpected guest role")
        cases.uuid4(data["deploymentId"])
        cases.uuid4(data["buildId"])
        cases.uuid4(data["correlationId"])
        require(data["correlationId"] not in (data["deploymentId"], data["buildId"]), "Reused identifier")
        require((data["buildId"] == data["deploymentId"]) == (driver.family == "host"),
                "Unexpected Linux deployment identity")
    elif action == "sweep-eligibility":
        require(data.keys() == {"buildId"}, "Expected only a build reference")
        cases.uuid4(data["buildId"])
    else:
        require(action in ("status", "collect") and data.keys() == {"correlationId"}, "Invalid observation")
        cases.uuid4(data["correlationId"])
    return data


def mcp_workflow(repo, action, data):
    """Only real MCP requests may observe this route. No public route override."""
    validate_request(action, data)
    if action == "start":
        return start(repo, data, mcp=True)
    _mcp_origin()
    if action == "sweep-eligibility":
        return eligibility(repo, data)
    return (status if action == "status" else collect)(repo, data, "mcp")


def _folder(repo, intent):
    validate_request("start", {key: intent[key] for key in START})
    require(intent["route"] in ROUTES, "Unrecognized route")
    return repo / STORE / intent["buildId"] / intent["route"] / intent["caseId"]


def _packages(frozen):
    return sorted(item["sha256"] for pair in frozen["families"].values() for item in pair.values())


def _mcp_origin():
    """Get the live transport request. The CLI has no server session."""
    try:
        from mcp.server.lowlevel.server import request_ctx
        from mcp.server.session import ServerSession
        context = request_ctx.get()
    except (ImportError, LookupError) as error:
        raise ValueError("Linux acceptance requires a live MCP request") from error
    require(isinstance(context.session, ServerSession), "Unexpected MCP session")
    return dict(server=_process(os.getpid()), requestId=str(context.request_id))


def _dispatch_record(repo, intent):
    """Reconcile an independently retained, source-admitted vm_workflow submit."""
    from . import readiness_vm_dispatch
    record = readiness_vm_dispatch._submit_record(repo, intent["correlationId"])
    require(record and record["action"] == "linux-acceptance-start"
            and record["head"] == record["reference"] == intent["sourceSha"],
            "Missing or unrelated Linux MCP dispatch")
    return record


def _intent(frozen, request, route, origin):
    require(request["buildId"] == frozen["build"]["correlationId"] and route in ROUTES, "Wrong frozen build")
    require((route == "direct" and origin is None) or
            (route == "mcp" and type(origin) is dict and origin.keys() == {"server", "requestId"}
             and type(origin["server"]) is dict and origin["server"].keys() == {"pid", "ticks", "hostBootId"}
             and all(type(origin["server"][name]) is int and origin["server"][name] > 0 for name in ("pid", "ticks"))
             and cases.uuid4(origin["server"]["hostBootId"])
             and type(origin["requestId"]) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", origin["requestId"])),
            "Missing transport origin")
    return dict(request, route=route, sourceSha=frozen["build"]["sourceSha"], origin=origin,
                packages=_packages(frozen), manifestSha256=frozen["artifacts"]["manifest"]["sha256"])


def _record(path):
    return stage._read(path, 4 << 20)


def _equal(a, b, reason):
    require(canonical(a) == canonical(b), reason)


@contextmanager
def _locked(repo, *, reading=False):
    import fcntl
    if reading and not os.path.lexists(repo / INDEX):
        yield
        return
    path = freeze._directory(repo, INDEX, not reading)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH if reading else fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _lookup(repo, correlation, route):
    path = freeze._directory(repo, INDEX)
    intent = _record(path / (cases.uuid4(correlation) + ".json"))
    require(intent["correlationId"] == correlation and intent["route"] == route, "Unrelated Linux run")
    folder = _folder(repo, intent)
    freeze._directory(repo, folder.relative_to(repo))
    _equal(intent, _record(folder / "intent.json"), "Linux claim changed")
    return folder, intent


def _process(pid):
    folder = Path("/proc") / str(pid)
    stat = (folder / "stat").read_text().rsplit(")", 1)[1].split()
    require(folder.stat().st_uid == os.getuid() and stat[0] not in ("X", "Z"), "Linux worker exited")
    return dict(pid=pid, ticks=int(stat[19]), hostBootId=guest.host_boot())


def _state(folder, intent):
    if (folder / "terminal.json").exists():
        result = _record(folder / "terminal.json")
        require(result["intentSha256"] == runner.digest(intent) and result["status"] in
                ("passed", "failed", "unknown"), "Unbound Linux terminal")
        return result["status"]
    try:
        worker = _record(folder / "worker.json")
        if _process(worker["pid"]) == worker:
            return "running"
    except (KeyError, OSError, ValueError):
        pass
    return "unknown"


def _summarize(intent, status):
    return dict(schemaVersion=1, state=status, correlationId=intent["correlationId"], route=intent["route"],
                caseId=intent["caseId"], sourceSha=intent["sourceSha"], buildId=intent["buildId"],
                deploymentId=intent["deploymentId"], replayAllowed=False)


def status(repo, data, route):
    validate_request("status", data)
    folder, intent = _lookup(repo, data["correlationId"], route)
    return _summarize(intent, _state(folder, intent))


def _stored(repo, frozen, intent, folder):
    request = {k: intent[k] for k in START}
    expected = _intent(frozen, request, intent["route"], intent["origin"])
    _equal(intent, expected, "Wrong case or artifact set")
    require(_folder(repo, intent) == folder, "Unexpected job location")
    _equal(_record(folder / "frozen.json"), frozen, "Frozen inputs changed")
    deployment = _record(folder / "deployment.json")
    if intent["route"] == "mcp":
        _equal(_record(folder / "dispatch.json"), _dispatch_record(repo, intent), "Changed MCP dispatch")
        require(intent["origin"]["server"]["hostBootId"] == deployment["hostBootId"], "MCP host changed")
    result = runner.review(folder, frozen, intent, deployment)
    terminal = _record(folder / "terminal.json")
    _equal(terminal, dict(intentSha256=runner.digest(intent), deploymentSha256=runner.digest(deployment),
                          status=result["results"][-1]["status"], evidence=result),
           "Linux evidence no longer matches its settlement")
    return result["results"]


def collect(repo, data, route):
    """Read current or historical private originals. Never open a guest connection."""
    validate_request("collect", data)
    folder, intent = _lookup(repo, data["correlationId"], route)
    state = _state(folder, intent)
    summary = _summarize(intent, state)
    if state in ("passed", "failed"):
        results = _stored(repo, _record(folder / "frozen.json"), intent, folder)
        summary.update(receiptSha256=runner.digest(results),
                       proofs=[dict(phase=r["phase"], evidenceSha256=r["evidenceSha256"]) for r in results])
    return summary


def _prior(repo, frozen, launch=None):
    """Reject overlapping package histories and concurrent use of a single deployment."""
    current = repo / STORE / frozen["build"]["correlationId"]
    for route in ROUTES:
        base = current / route
        if os.path.lexists(base):
            for folder in freeze._directory(repo, base.relative_to(repo)).iterdir():
                require(folder.name in cases.ALL, "Unrecognized Linux case directory")
                case = freeze._directory(repo, folder.relative_to(repo))
                claim = _record(case / "intent.json")
                require(case == _lookup(repo, claim["correlationId"], route)[0],
                        "Linux case lacks its original claim")
    if not os.path.lexists(repo / INDEX):
        return
    directory = freeze._directory(repo, INDEX)
    packages = set(_packages(frozen))
    requests = set()
    for row in directory.iterdir():
        if row.name.startswith(".") and row.name.endswith(".json.pending"):
            # An interrupted create before the index rename cannot reach _submit.
            # Keep its case and ID held, without poisoning other package builds.
            name = cases.uuid4(row.name[1:-len(".json.pending")])
            pending = _record(row)
            case = _folder(repo, pending)
            require(pending["correlationId"] == name and packages.isdisjoint(pending["packages"])
                    and (not launch or launch["correlationId"] != name)
                    and _record(case / "intent.json") == pending
                    and not any(os.path.lexists(case / marker) for marker in
                                ("worker.log", "worker.json", "executing.json", "terminal.json")),
                    "Unresolved Linux claim publication")
            continue
        require(row.suffix == ".json" and row.stem == cases.uuid4(row.stem), "Invalid Linux claim index")
        prior = _record(row)
        job, intent = _lookup(repo, row.stem, prior["route"])
        require(intent == prior, "Unstable Linux claim")
        if intent["route"] == "mcp":
            request = canonical(intent["origin"])
            require(request not in requests and (not launch or launch["origin"] != intent["origin"]),
                    "Reused Linux MCP dispatch")
            requests.add(request)
        state = _state(job, intent)
        if intent["buildId"] == frozen["build"]["correlationId"]:
            require(intent["manifestSha256"] == frozen["artifacts"]["manifest"]["sha256"],
                    "Previous Linux claim used a different freeze")
            if launch is None:
                require(state == "passed", "Current sweep has an unsettled or failed case")
        elif not packages.isdisjoint(intent["packages"]):
            require(state == "passed", "Prior failure or unknown on the same Linux package")
        if launch is not None:
            require(launch["correlationId"] != intent["correlationId"], "Linux correlation already used")
            if launch["deploymentId"] == intent["deploymentId"] or launch["role"] == intent["role"] == "host":
                require(state in ("passed", "failed"), "Linux deployment still in use")


def eligibility(repo, data):
    """Check recorded and unrecorded evidence against the current published build."""
    validate_request("sweep-eligibility", data)
    frozen = freeze.load(repo, data["buildId"])
    matrix.check_conflicts(repo, frozen)
    with _locked(repo, reading=True):
        _prior(repo, frozen)
    return dict(schemaVersion=1, state="eligible", buildId=data["buildId"],
                sourceSha=frozen["build"]["sourceSha"], manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                cases=len(cases.inventory.CASES), suites=len(cases.ALL) - len(cases.inventory.CASES),
                routes=list(ROUTES))


def _closed(repo, frozen, route, *, raw):
    base = STORE / frozen["build"]["correlationId"] / route
    directory = freeze._directory(repo, base)
    require({p.name for p in directory.iterdir()} == set(cases.ALL), "Incomplete Linux " + route + " route")
    table = {}
    for key in cases.ALL:
        folder = freeze._directory(repo, base / key)
        intent = _record(folder / "intent.json")
        check, expected = _lookup(repo, intent["correlationId"], route)
        require(folder == check and intent == expected and _state(folder, intent) == "passed",
                "Unsettled Linux " + key)
        if raw:
            table[key] = _stored(repo, frozen, intent, folder)
        else:
            table[key] = _record(folder / "terminal.json")["evidence"]["results"]
    matrix._route(frozen, route, table, set())
    return table


def collect_all(repo: Path, frozen: dict) -> dict:
    """Matrix admission always rechecks the two complete independent sets."""
    with _locked(repo, reading=True):
        _prior(repo, frozen)
    tables = {route: _closed(repo, frozen, route, raw=True) for route in ROUTES}
    seen = set()
    for route in ROUTES:
        matrix._route(frozen, route, tables[route], seen)
    return tables


def _publish_job(folder, name, content):
    from scripts.integration.linux_acceptance_transfer import DIRECTORY, publish
    pending = "." + name + ".pending"
    journal(folder / pending, content)
    fd = os.open(folder, DIRECTORY)
    try:
        publish(fd, pending, name)
    finally:
        os.close(fd)


def _direct_proof(repo, frozen):
    parent = repo / STORE / frozen["build"]["correlationId"]
    proof = parent / "direct.json"
    fresh = not os.path.lexists(proof)
    table = _closed(repo, frozen, "direct", raw=fresh)
    expected = dict(manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                    directSha256=runner.digest(table))
    if fresh:
        _publish_job(parent, "direct.json", expected)
    _equal(_record(proof), expected, "Direct Linux proof changed")


def _reserve(repo, frozen, intent):
    with _locked(repo):
        folder = _folder(repo, intent)
        require(not os.path.lexists(folder), "Linux case already started")
        matrix.check_conflicts(repo, frozen)
        _prior(repo, frozen, intent)
        if intent["route"] == "mcp":
            _direct_proof(repo, frozen)
            _equal(intent["origin"], _mcp_origin(), "MCP request changed")
            submit = _dispatch_record(repo, intent)
        directory = freeze._directory(repo, folder.parent.relative_to(repo), True)
        if intent["caseId"] == "S02":
            require(_record(directory / "S01/terminal.json")["status"] == "passed",
                    "Desktop suite prerequisite not met")
        deployment = runner.identity(repo, frozen, intent)
        # A partial publication also holds its ID. No path can reopen it for execution.
        private(folder)
        journal(folder / "intent.json", intent)
        journal(folder / "frozen.json", frozen)
        journal(folder / "deployment.json", deployment)
        if intent["route"] == "mcp":
            journal(folder / "dispatch.json", submit)
        _publish_job(repo / INDEX, intent["correlationId"] + ".json", intent)
        return folder


def _submit(repo, folder, intent):
    command = [sys.executable, "-IB", str(SCRIPT), "--worker", intent["correlationId"], intent["route"]]
    with (folder / "worker.log").open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        child = subprocess.Popen(command, cwd=repo, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                 start_new_session=True, umask=0o077)
    threading.Thread(target=child.wait, daemon=True).start()
    _publish_job(folder, "worker.json", _process(child.pid))


def start(repo, data, *, mcp=False):
    """Submit once. The server, not the input object, supplies the MCP origin."""
    validate_request("start", data)
    origin = _mcp_origin() if mcp else None
    route = "mcp" if mcp else "direct"
    frozen = freeze.load(repo, data["buildId"])
    intent = _intent(frozen, data, route, origin)
    folder = _reserve(repo, frozen, intent)
    try:
        _submit(repo, folder, intent)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return _summarize(intent, "unknown")
    return _summarize(intent, "submitted")


def _worker(repo, correlation, route):
    os.umask(0o077)
    folder, intent = _lookup(repo, correlation, route)
    for _ in range(300):
        if (folder / "worker.json").exists():
            break
        time.sleep(.05)
    _equal(_process(os.getpid()), _record(folder / "worker.json"), "Unexpected worker generation")
    journal(folder / "executing.json", dict(boot=guest.host_boot(), start=time.time_ns()))
    try:
        frozen = _record(folder / "frozen.json")
        deployment = _record(folder / "deployment.json")
        freeze.qualify(repo, frozen)
        results = runner.execute(repo, folder, intent, frozen, deployment)
        evidence = runner.review(folder, frozen, intent, deployment)
        _equal(evidence["results"], results, "Collected results changed")
        freeze.verify_source(repo, frozen["build"])
        terminal = dict(intentSha256=runner.digest(intent), deploymentSha256=runner.digest(deployment),
                        status=results[-1]["status"], evidence=evidence)
    except Exception:
        traceback.print_exc()
        terminal = dict(intentSha256=runner.digest(intent), status="unknown")
    _publish_job(folder, "terminal.json", terminal)
    return {"passed": 0, "failed": 1, "unknown": 2}[terminal["status"]]


def main(argv):
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("freeze", "sweep-eligibility", "start", "status", "collect"))
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    repo = SCRIPT.parents[1]
    data = _record(args.input.absolute())
    if args.action == "freeze":
        require(data.keys() == {"job", "sourceSha"} and type(data["job"]) is str, "Expected build reference")
        frozen = freeze.freeze(repo, freeze._job(repo, data["job"]), data["sourceSha"])
        reply = eligibility(repo, dict(buildId=frozen["build"]["correlationId"]))
    elif args.action == "sweep-eligibility":
        reply = eligibility(repo, data)
    elif args.action == "start":
        reply = start(repo, data)
    else:
        reply = (status if args.action == "status" else collect)(repo, data, "direct")
    print(canonical(reply).decode())


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        require(sys.flags.isolated and sys.dont_write_bytecode and Path.cwd() == SCRIPT.parents[1],
                "Unexpected Linux guest worker")
        raise SystemExit(_worker(Path.cwd(), sys.argv[2], sys.argv[3]))
    main(sys.argv[1:])
