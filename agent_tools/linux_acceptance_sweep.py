"""Private, one-shot Linux acceptance claims and evidence reconciliation.

Only the candidate build ID, the admitted role and case, and canonical UUIDs
cross the launch boundary. Neither guest endpoints nor commands are inputs.
"""
from __future__ import annotations

from contextlib import contextmanager
from itertools import islice
import os
from pathlib import Path
import re
import stat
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
from . import linux_tui_campaign as tui
from . import linux_tui_sweep as installed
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
        key = data["caseId"]
        require(type(key) is str, "Expected Linux case identifier")
        host = key not in tui.CASES and cases.resolve(key).family == "host"
        require(type(data["role"]) is str and re.fullmatch("[a-z][a-z0-9]{0,31}", data["role"])
                and (data["role"] == "host") == host, "Unexpected guest role")
        cases.uuid4(data["deploymentId"])
        cases.uuid4(data["buildId"])
        cases.uuid4(data["correlationId"])
        require(data["correlationId"] not in (data["deploymentId"], data["buildId"]), "Reused identifier")
        require((data["buildId"] == data["deploymentId"]) == host,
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


def _load(repo, build_id):
    return (tui if tui.is_tui(repo, build_id) else freeze).load(repo, build_id)


def _keys(frozen):
    return tui.CASES if installed.selected(frozen) else cases.ALL


def _manifest(frozen):
    if installed.selected(frozen):
        return tui.manifest_sha256(frozen)
    return frozen["artifacts"]["manifest"]["sha256"]


def _packages(frozen):
    if installed.selected(frozen):
        return tui.targets(frozen)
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
    if intent["caseId"] in tui.CASES:
        installed.submission(readiness_vm_dispatch._submits(repo), record)
    return record


def _intent(frozen, request, route, origin):
    require(request["buildId"] == frozen["build"]["correlationId"] and route in ROUTES, "Wrong frozen build")
    require(request["caseId"] in _keys(frozen), "Case outside the frozen Linux profile")
    require((route == "direct" and origin is None) or
            (route == "mcp" and type(origin) is dict and origin.keys() == {"server", "requestId"}
             and type(origin["server"]) is dict and origin["server"].keys() == {"pid", "ticks", "hostBootId"}
             and all(type(origin["server"][name]) is int and origin["server"][name] > 0 for name in ("pid", "ticks"))
             and cases.uuid4(origin["server"]["hostBootId"])
             and type(origin["requestId"]) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", origin["requestId"])),
            "Missing transport origin")
    return dict(request, route=route, sourceSha=frozen["build"]["sourceSha"], origin=origin,
                packages=_packages(frozen), manifestSha256=_manifest(frozen))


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


def _generation(folder, intent):
    return installed.generation(folder) if intent["caseId"] in tui.CASES else _record(folder / "worker.json")


def _state(folder, intent):
    if (folder / "terminal.json").exists():
        result = _record(folder / "terminal.json")
        require(result["intentSha256"] == runner.digest(intent) and result["status"] in
                ("passed", "failed", "unknown"), "Unbound Linux terminal")
        return result["status"]
    try:
        worker = _generation(folder, intent)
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
    state = _state(folder, intent)
    if intent["caseId"] in tui.CASES:
        _observe_tui(repo, folder, intent, state)
    return _summarize(intent, state)


def _submission(repo, frozen, intent, folder):
    request = {k: intent[k] for k in START}
    expected = _intent(frozen, request, intent["route"], intent["origin"])
    _equal(intent, expected, "Wrong case or artifact set")
    require(_folder(repo, intent) == folder, "Unexpected job location")
    if installed.selected(frozen):
        dispatch = _dispatch_record(repo, intent) if intent["route"] == "mcp" else None
        return installed.original(repo, INDEX, folder, frozen, intent, dispatch)
    _equal(_record(folder / "frozen.json"), frozen, "Frozen inputs changed")
    deployment = _record(folder / "deployment.json")
    if intent["route"] == "mcp":
        _equal(_record(folder / "dispatch.json"), _dispatch_record(repo, intent), "Changed MCP dispatch")
        require(intent["origin"]["server"]["hostBootId"] == deployment["hostBootId"], "MCP host changed")
    return deployment


def _observe_tui(repo, folder, intent, state):
    frozen = _record(folder / "frozen.json")
    deployment = _submission(repo, frozen, intent, folder)
    if state in ("passed", "failed"):
        return installed.stored(repo, folder, frozen, intent, deployment, full=False, state=state)
    if state == "running":
        require(installed.generation(folder)["hostBootId"] == deployment["hostBootId"], "Wrong worker host")


def _stored(repo, frozen, intent, folder, *, full=True, state="passed"):
    deployment = _submission(repo, frozen, intent, folder)
    if installed.selected(frozen):
        return installed.stored(repo, folder, frozen, intent, deployment, full=full, state=state)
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
    if intent["caseId"] in tui.CASES:
        row = _observe_tui(repo, folder, intent, state)
        if row:
            result = row["result"]
            summary.update(receiptSha256=runner.digest(row), cases=len(result["cases"]),
                           operations=result["operations"], decisions=result["decisions"],
                           releaseSha256=result["closure"]["releasedSha256"])
    elif state in ("passed", "failed"):
        results = _stored(repo, _record(folder / "frozen.json"), intent, folder)
        summary.update(receiptSha256=runner.digest(results),
                       proofs=[dict(phase=r["phase"], evidenceSha256=r["evidenceSha256"]) for r in results])
    return summary


def _folders(repo, current, keys):
    for route in ROUTES:
        base = current / route
        if os.path.lexists(base):
            for folder in freeze._directory(repo, base.relative_to(repo)).iterdir():
                require(folder.name in keys, "Unrecognized Linux case directory")
                yield freeze._directory(repo, folder.relative_to(repo))


def _prior_inputs(repo, job, intent):
    """Derive overlap from the recorded freeze before trusting an old claim's source and targets."""
    original = tui._read(repo, intent["buildId"])
    if not installed.selected(original):
        # A legacy freeze includes its own manifest reference only in the claim.
        recorded = _record(job / "frozen.json")
        require("manifest" not in original["artifacts"] and _manifest(recorded) == runner.digest(original),
                "Unbound legacy manifest")
        original["artifacts"]["manifest"] = recorded["artifacts"]["manifest"]
        _equal(original, recorded, "Changed legacy freeze")
    request = {key: intent[key] for key in START}
    _equal(_intent(original, request, intent["route"], intent["origin"]), intent, "Unbound prior Linux claim")
    return original


def _claims(repo):
    if not os.path.lexists(repo / INDEX):
        return
    directory = freeze._directory(repo, INDEX)
    for row in directory.iterdir():
        if row.name.startswith(".") and row.name.endswith(".json.pending"):
            # An interrupted create before the index rename cannot reach _submit.
            name = cases.uuid4(row.name[1:-len(".json.pending")])
            pending = _record(row)
            case = freeze._directory(repo, _folder(repo, pending).relative_to(repo))
            require(pending["correlationId"] == name and not os.path.lexists(directory / (name + ".json"))
                    and canonical(_record(case / "intent.json")) == canonical(pending)
                    and not any(os.path.lexists(case / marker) for marker in
                                ("worker.log", "worker.json", "executing.json", "terminal.json")),
                    "Unresolved Linux claim publication")
            yield case, pending, False
            continue
        require(row.suffix == ".json" and row.stem == cases.uuid4(row.stem), "Invalid Linux claim index")
        prior = _record(row)
        job, intent = _lookup(repo, row.stem, prior["route"])
        _equal(intent, prior, "Unstable Linux claim")
        yield job, intent, True


def _prior(repo, frozen, launch=None):
    """Reject overlapping package histories and concurrent use of a single deployment."""
    current = repo / STORE / frozen["build"]["correlationId"]
    is_tui = installed.selected(frozen)
    unclaimed = set(_folders(repo, current, _keys(frozen)))
    if is_tui and os.path.lexists(repo / STORE):
        for build in freeze._directory(repo, STORE).iterdir():
            if build != current:
                root = freeze._directory(repo, STORE / cases.uuid4(build.name))
                unclaimed.update(_folders(repo, root, cases.ALL + tui.CASES))
    packages = set(_packages(frozen))
    requests, shared, consumed = set(), {current.name}, set()
    for job, intent, published in _claims(repo):
        unclaimed.discard(job)
        prior_tui = intent["caseId"] in tui.CASES
        original = _prior_inputs(repo, job, intent) if is_tui or prior_tui else None
        shared.add(intent["buildId"])
        if prior_tui:
            ids = installed.identities(intent, _record(job / "deployment.json"))
            require(consumed.isdisjoint(ids), "Reused terminal guest or operation")
            consumed.update(ids)
        else:
            shared.update((intent["correlationId"], intent["deploymentId"]))
        if intent["route"] == "mcp":
            request = canonical(intent["origin"])
            require(request not in requests and (not launch or launch["origin"] != intent["origin"]),
                    "Reused Linux MCP dispatch")
            requests.add(request)
        same_build = intent["buildId"] == current.name
        same_source = is_tui and prior_tui and intent["sourceSha"] == frozen["build"]["sourceSha"]
        overlap = not packages.isdisjoint(intent["packages"])
        if not published:
            require(not (same_build or same_source or overlap)
                    and (not launch or launch["correlationId"] != intent["correlationId"]),
                    "Unresolved Linux claim publication")
            continue
        state = _state(job, intent)
        if same_build:
            require(intent["manifestSha256"] == _manifest(frozen),
                    "Previous Linux claim used a different freeze")
            if is_tui and launch and state == "failed":
                # TEST-006 permits only independent work in the existing pass.
                # Reproduce the negative and its release from the complete originals.
                require(intent["caseId"] != launch["caseId"] and intent["route"] == launch["route"],
                        "A failed terminal case cannot start a twin")
                _stored(repo, frozen, intent, job, state=state)
                continue
            if launch is None or is_tui:
                require(state == "passed", "Current sweep has an unsettled or failed case")
        elif overlap:
            require(state == "passed", "Prior failure or unknown on the same Linux package")
            if is_tui and not prior_tui:
                _stored(repo, original, intent, job)
        if prior_tui and (same_build or overlap or same_source):
            require(state == "passed", "Prior failed or unknown terminal exercise")
            # Direct originals are already read by the mandatory MCP admission below.
            if not (same_build and launch and launch["route"] == "mcp" and intent["route"] == "direct"):
                _stored(repo, original, intent, job, full=False)
        if launch is not None:
            require(launch["correlationId"] != intent["correlationId"], "Linux correlation already used")
            if launch["deploymentId"] == intent["deploymentId"] or launch["role"] == intent["role"] == "host":
                require(state in ("passed", "failed"), "Linux deployment still in use")
    require(not unclaimed, "Linux case lacks its original claim")
    require(consumed.isdisjoint(shared), "Linux identity already used by a terminal exercise")
    if launch is not None:
        require(consumed.isdisjoint((launch["buildId"], launch["deploymentId"], launch["correlationId"])),
                "Linux identity already used by a terminal exercise")
    return shared | consumed


def eligibility(repo, data):
    """Check recorded and unrecorded evidence against the current published build."""
    validate_request("sweep-eligibility", data)
    frozen = _load(repo, data["buildId"])
    is_tui = installed.selected(frozen)
    with _locked(repo, reading=True):
        (tui if is_tui else matrix).check_conflicts(repo, frozen)
        _prior(repo, frozen)
    return dict(schemaVersion=1, state="eligible", buildId=data["buildId"],
                sourceSha=frozen["build"]["sourceSha"], manifestSha256=_manifest(frozen),
                cases=len(tui.CASES) if is_tui else len(cases.inventory.CASES),
                suites=0 if is_tui else len(cases.ALL) - len(cases.inventory.CASES),
                routes=list(ROUTES))


def _closed(repo, frozen, route, *, raw, twin=None):
    base = STORE / frozen["build"]["correlationId"] / route
    directory = freeze._directory(repo, base)
    keys = _keys(frozen)
    require({p.name for p in directory.iterdir()} == set(keys), "Incomplete Linux " + route + " route")
    table = {}
    for key in keys:
        folder = freeze._directory(repo, base / key)
        intent = _record(folder / "intent.json")
        check, expected = _lookup(repo, intent["correlationId"], route)
        require(folder == check and intent == expected and _state(folder, intent) == "passed",
                "Unsettled Linux " + key)
        if raw or installed.selected(frozen):
            table[key] = _stored(repo, frozen, intent, folder, full=raw or key == twin)
        else:
            table[key] = _record(folder / "terminal.json")["evidence"]["results"]
    (tui.route if installed.selected(frozen) else matrix._route)(frozen, route, table, set())
    return table


def collect_all(repo: Path, frozen: dict) -> dict:
    """Recheck both complete independent sets against the matrix caller's qualified freeze."""
    with _locked(repo, reading=True):
        _prior(repo, frozen)
        tables = {route: _closed(repo, frozen, route, raw=True) for route in ROUTES}
        if installed.selected(frozen):
            parent = repo / STORE / frozen["build"]["correlationId"]
            _check_certificate(parent, frozen, _certificate(parent, frozen, tables["direct"]))
    seen = set()
    for route in ROUTES:
        (tui.route if installed.selected(frozen) else matrix._route)(frozen, route, tables[route], seen)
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


def _certificate(parent, frozen, table):
    proof = dict(manifestSha256=_manifest(frozen), directSha256=runner.digest(table))
    if installed.selected(frozen):
        terminals = {k: _record(parent / "direct" / k / "terminal.json") for k in tui.CASES}
        proof["terminalsSha256"] = runner.digest(terminals)
    return proof


def _check_certificate(parent, frozen, expected):
    if installed.selected(frozen):
        from scripts.integration.linux_tui_records import Records
        record = Records(parent).get("direct")
    else:
        record = _record(parent / "direct.json")
    _equal(record, expected, "Direct Linux proof changed")


def _direct_proof(repo, frozen, twin=None):
    parent = repo / STORE / frozen["build"]["correlationId"]
    proof = parent / "direct.json"
    fresh = not os.path.lexists(proof)
    if installed.selected(frozen):
        # Reconstruct every direct transfer before the first twin. On every subsequent
        # admission verify all original records and reconstruct the exact twin again.
        first = not os.path.lexists(parent / "mcp") or not any((parent / "mcp").iterdir())
        require(twin in tui.CASES and (first or not fresh), "Missing independent terminal proof")
        table = _closed(repo, frozen, "direct", raw=first, twin=twin)
    else:
        table = _closed(repo, frozen, "direct", raw=fresh)
    expected = _certificate(parent, frozen, table)
    if fresh:
        _publish_job(parent, "direct.json", expected)
    _check_certificate(parent, frozen, expected)


def _reserve(repo, frozen, intent):
    with _locked(repo):
        folder = _folder(repo, intent)
        require(not os.path.lexists(folder), "Linux case already started")
        is_tui = installed.selected(frozen)
        (tui if is_tui else matrix).check_conflicts(repo, frozen)
        used = _prior(repo, frozen, intent)
        if intent["route"] == "mcp":
            if is_tui:
                original = _dispatch_record(repo, intent)
            _direct_proof(repo, frozen, intent["caseId"])
            _equal(intent["origin"], _mcp_origin(), "MCP request changed")
            submit = _dispatch_record(repo, intent)
            if is_tui:
                _equal(original, submit, "Changed Linux MCP dispatch")
        directory = freeze._directory(repo, folder.parent.relative_to(repo), True)
        if intent["caseId"] == "S02":
            require(_record(directory / "S01/terminal.json")["status"] == "passed",
                    "Desktop suite prerequisite not met")
        if is_tui:
            from scripts.integration import linux_tui_runner
            deployment = linux_tui_runner.identity(repo, frozen, intent)
            require(used.isdisjoint(installed.identities(intent, deployment)), "Reused terminal deployment")
            if intent["route"] == "mcp":
                require(intent["origin"]["server"]["hostBootId"] == deployment["hostBootId"], "MCP host changed")
            tui.check_conflicts(repo, frozen)
        else:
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
    frozen = _load(repo, data["buildId"])
    intent = _intent(frozen, data, route, origin)
    folder = _reserve(repo, frozen, intent)
    try:
        _submit(repo, folder, intent)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return _summarize(intent, "unknown")
    return _summarize(intent, "submitted")


# Only these source paths can contribute a label. Never read lines, locals,
# exception messages or arguments, including those from a failed subprocess.
_TUI_SOURCES = {str(path): path.name for path in (
    SCRIPT, SCRIPT.parents[1] / "scripts/fixture_storage_host.py",
    *(SCRIPT.parent / (name + ".py") for name in (
        "linux_tui_campaign", "linux_tui_sweep", "linux_acceptance_guest", "linux_acceptance_freeze",
        "linux_acceptance_stage", "native_environment", "committed_source",
    )),
    *(SCRIPT.parents[1] / "scripts/integration" / ("linux_tui_" + suffix + ".py") for suffix in (
        "admission", "assets", "authority", "build", "capacity_window", "closure", "journal", "link",
        "live_evidence", "live_inputs", "live_recipe", "package_recipe", "package_stage", "processes",
        "profiles", "receipts", "recipe", "records", "runner", "session", "ssh_evidence", "ssh_pair",
        "ssh_recipe", "update_receipts", "update_recipe", "update_stage", "upload",
    )),
)}


def _tui_site(error):
    kind = {
        ValueError: "validation", FileNotFoundError: "missing", PermissionError: "denied",
        ProcessLookupError: "process", FileExistsError: "exists", OSError: "io", KeyError: "field",
        TypeError: "type", RuntimeError: "runtime", TimeoutError: "timeout",
        subprocess.TimeoutExpired: "timeout", subprocess.CalledProcessError: "subprocess",
    }.get(type(error), "other")
    site = "unavailable"
    for frame, line in islice(traceback.walk_tb(error.__traceback__), 64):
        code = frame.f_code
        name = _TUI_SOURCES.get(code.co_filename)
        # Report the specific check rather than a shared assertion helper.
        if (name and code.co_name not in ("require", "need", "_need", "_equal")
                and type(line) is int and 0 < line <= 99999):
            site = f"{name}:{line}"
    return f"{kind} {site}"


def _tui_failure(folder, error):
    """Best effort, only via _submit's inherited private descriptor."""
    try:
        fd = sys.stderr.fileno()
        info = os.fstat(fd)
        if not (info.st_mode == stat.S_IFREG | 0o600 and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and os.path.samestat(info, (folder / "worker.log").lstat())):
            return
        note = "tui-unknown " + _tui_site(error)
        context = error.__cause__
        if context is None and not error.__suppress_context__:
            context = error.__context__
        if context is not None:
            note += " context " + _tui_site(context)
        os.write(fd, (note + "\n").encode("ascii"))
    except Exception:
        pass  # Even a failed diagnostic must leave the original unknown settlement.


def _worker(repo, correlation, route):
    os.umask(0o077)
    folder, intent = _lookup(repo, correlation, route)
    for _ in range(300):
        if (folder / "worker.json").exists():
            break
        time.sleep(.05)
    _equal(_process(os.getpid()), _generation(folder, intent), "Unexpected worker generation")
    journal(folder / "executing.json", dict(boot=guest.host_boot(), start=time.time_ns()))
    try:
        frozen = _record(folder / "frozen.json")
        if intent["caseId"] in tui.CASES:
            tui.qualify(repo, frozen)
            deployment = _submission(repo, frozen, intent, folder)
            terminal = installed.execute(repo, folder, frozen, intent, deployment)
            _equal(_process(os.getpid()), _generation(folder, intent), "Changed worker generation")
            _equal(_submission(repo, frozen, intent, folder), deployment, "Changed TUI claim")
        else:
            deployment = _record(folder / "deployment.json")
            freeze.qualify(repo, frozen)
            results = runner.execute(repo, folder, intent, frozen, deployment)
            evidence = runner.review(folder, frozen, intent, deployment)
            _equal(evidence["results"], results, "Collected results changed")
            freeze.verify_source(repo, frozen["build"])
            terminal = dict(intentSha256=runner.digest(intent), deploymentSha256=runner.digest(deployment),
                            status=results[-1]["status"], evidence=evidence)
    except Exception as error:
        if intent["caseId"] in tui.CASES:
            _tui_failure(folder, error)
        else:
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
