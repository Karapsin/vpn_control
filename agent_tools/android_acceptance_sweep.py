"""One-shot Android acceptance operations. Only fixed cases and enrolled guest identities are selectable."""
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

from . import android_acceptance_freeze as freeze
from . import android_acceptance_guest as guest
from . import android_acceptance_runner as runner
from . import android_acceptance_matrix as matrix
from . import linux_acceptance_stage as stage
from .linux_acceptance_stage import require
from .linux_acceptance_sweep import _equal, _mcp_origin, _process, _publish_job, _state
from .linux_acceptance_transport import journal, private
from scripts.android_parity import Device
from scripts.android_parity_inventory import APIS, CASES, ROUTES
from scripts.integration.linux_acceptance_common import canonical


SCRIPT = Path(__file__).resolve()
STORE = Path(".rag_index/android-acceptance-sweeps")
CLAIMS = Path(".rag_index/android-acceptance-claims")
IDS = {"correlationId", "buildId", "roleId", "deploymentId"}
START = {"schemaVersion", "caseId", "api"} | IDS
# These procedures reach local peers through the emulator gateway. Other cases can run offline.
GATEWAY_CASES = frozenset({"D06", "D11", "I07", "I08", "P04", "P09", *(f"R{i:02d}" for i in range(2, 17))})


def validate_request(action, data):
    require(type(data) is dict, "Expected Android acceptance request")
    keys = {"start": START, "status": {"correlationId"}, "collect": {"correlationId"},
            "sweep-eligibility": {"buildId"}}
    require(action in keys and data.keys() == keys[action], "Unrecognized Android action or parameters")
    for name in data.keys() & IDS:
        freeze.identifier(data[name])
    if action == "start":
        require(type(data["schemaVersion"]) is int and data["schemaVersion"] == 1
                and type(data["api"]) is int and data["api"] in APIS
                and type(data["caseId"]) is str and data["caseId"] in CASES
                and len({data[k] for k in IDS}) == len(IDS), "Invalid Android start request")


def mcp_workflow(repo, action, data):
    """Only an active server request may submit or inspect the MCP route."""
    validate_request(action, data)
    if action == "start":
        return start(repo, data, mcp=True)
    _mcp_origin()
    if action == "sweep-eligibility":
        return eligibility(repo, data)
    return (status if action == "status" else collect)(repo, data, "mcp")


def _dispatch_record(repo, intent):
    from . import readiness_vm_dispatch
    record = readiness_vm_dispatch._submit_record(repo, intent["correlationId"])
    require(record and record["action"] == "android-acceptance-start"
            and record["head"] == record["reference"] == intent["sourceSha"],
            "Missing or unrelated Android MCP dispatch")
    return record


@contextmanager
def _locked(repo):
    import fcntl
    index = freeze.store._directory(repo, CLAIMS, True)
    fd = os.open(index, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield index
    finally:
        os.close(fd)


def _folder(repo, intent):
    validate_request("start", {k: intent[k] for k in START})
    require(intent["route"] in ROUTES, "Unknown Android route")
    return repo / STORE / intent["buildId"] / intent["route"] / str(intent["api"]) / intent["caseId"]


def _lookup(repo, identity, route):
    claim = freeze.store._directory(repo, CLAIMS) / (freeze.identifier(identity) + ".json")
    intent = stage._read(claim)
    require(intent["correlationId"] == identity and intent["route"] == route, "Unrelated Android operation")
    path = _folder(repo, intent)
    freeze.store._directory(repo, path.relative_to(repo))
    _equal(intent, stage._read(path / "intent.json"), "Android claim changed")
    if route == "mcp":
        _equal(stage._read(path / "dispatch.json"), _dispatch_record(repo, intent), "Changed MCP dispatch")
    return path, intent


def _summary(intent, state):
    return {**{key: intent[key] for key in START}, "sourceSha": intent["sourceSha"], "route": intent["route"],
            "state": state, "replayAllowed": False}


def status(repo, data, route):
    validate_request("status", data)
    folder, intent = _lookup(repo, data["correlationId"], route)
    return _summary(intent, _state(folder, intent))


def _intent(frozen, data, route, previous, origin=None):
    validate_request("start", data)
    require(data["buildId"] == frozen["build"]["correlationId"] and route in ROUTES,
            "Unexpected Android execution source")
    if route == "mcp":
        require(type(origin) is dict and origin.keys() == {"server", "requestId"}
                and type(origin["server"]) is dict and origin["server"].keys() == {"pid", "ticks", "hostBootId"}
                and all(type(origin["server"][key]) is int and origin["server"][key] > 0 for key in ("pid", "ticks"))
                and freeze.identifier(origin["server"]["hostBootId"])
                and type(origin["requestId"]) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", origin["requestId"]),
                "Unexpected Android MCP origin")
    else:
        require(origin is None, "Direct Android runs have no transport origin")
    if previous is not None:
        freeze.identifier(previous)
        require(previous != data["correlationId"], "Duplicate Android operation")
    return dict(data, route=route, origin=origin, previous=previous, sourceSha=frozen["build"]["sourceSha"],
                manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                packages={key: v["sha256"] for key, v in frozen["packages"].items()})


def _claims(repo, frozen):
    """Reopen both sides of each reservation, even when the worker never launched."""
    index = repo / CLAIMS
    current = frozen["build"]["correlationId"]
    packages = {item["sha256"] for item in frozen["packages"].values()}
    seen = set()
    if os.path.lexists(index):
        for file in freeze.store._directory(repo, CLAIMS).iterdir():
            pending = file.name.startswith(".") and file.name.endswith(".json.pending")
            ident = file.name[1:-len(".json.pending")] if pending else file.stem
            require(pending or file.suffix == ".json", "Unexpected Android claim")
            item = stage._read(file)
            require(item["correlationId"] == freeze.identifier(ident), "Renamed Android job")
            folder = _folder(repo, item)
            freeze.store._directory(repo, folder.relative_to(repo))
            _equal(item, stage._read(folder / "intent.json"), "Android claim no longer matches its job")
            if pending:
                require(item["buildId"] != current and packages.isdisjoint(item["packages"].values())
                        and not any(os.path.lexists(folder / name) for name in
                                    ("worker.json", "executing.json", "terminal.json")),
                        "An unfinished Android claim still holds these inputs")
                continue
            if item["buildId"] == current:
                require(item["manifestSha256"] == frozen["artifacts"]["manifest"]["sha256"] and folder not in seen,
                        "Android artifact set changed during execution")
                seen.add(folder)
            elif not packages.isdisjoint(item["packages"].values()):
                require(_state(folder, item) == "passed", "Unresolved Android case on the same package")
            yield folder, item
    for route in ROUTES:
        relative = STORE / current / route
        if os.path.lexists(repo / relative):
            for path in freeze.store._directory(repo, relative).iterdir():
                require(path.name in map(str, APIS), "Unexpected Android API folder")
                for case in freeze.store._directory(repo, relative / path.name).iterdir():
                    require(case in seen, "Android operation lacks its original claim")


def _prior(repo, frozen, data, route, deployment, origin):
    """Enforce one serial history per guest. An incomplete submission always consumes its handle."""
    earlier = {}
    current = deployment["main"]["lease"]
    for other, item in _claims(repo, frozen):
        require(item["correlationId"] != data["correlationId"], "Android ID already consumed")
        require(origin is None or item["origin"] != origin, "MCP request already consumed")
        if item["buildId"] == data["buildId"] and item["route"] == "mcp":
            require(route == "mcp", "Cannot start direct cases after MCP")
        if item["roleId"] == data["roleId"] or item["deploymentId"] == data["deploymentId"]:
            require(item["route"] == route and all(item[k] == data[k]
                    for k in ("buildId", "deploymentId", "api", "roleId")), "Deployment cannot switch routes or builds")
            require(_state(other, item) == "passed", "A prior operation on this device needs reconciliation")
            require(stage._read(other / "deployment.json")["main"] == deployment["main"], "Guest changed")
            earlier[item["correlationId"]] = item["previous"]
        else:
            lease = stage._read(other / "deployment.json")["main"]["lease"]
            require(lease["bootId"] != current["bootId"] and lease["actor"] != current["actor"],
                    "One physical guest cannot serve two roles")
    return last(earlier)


def last(history):
    if not history:
        return None
    tail = set(history) - set(history.values())
    require(len(tail) == 1, "Branched or cyclic guest history")
    cursor = result = tail.pop()
    remaining = dict(history)
    while cursor is not None:
        require(cursor in remaining, "Incomplete deployment history")
        cursor = remaining.pop(cursor)
    require(not remaining, "Disconnected deployment history")
    return result


def _previous(repo, intent, *, raw=False, frozen=None):
    if intent["previous"] is None:
        return None
    folder, prior = _lookup(repo, intent["previous"], intent["route"])
    require(all(prior[k] == intent[k] for k in ("roleId", "api", "deploymentId", "buildId", "manifestSha256"))
            and _state(folder, prior) == "passed", "Prior procedure has not settled")
    if raw:
        return _stored(repo, frozen, prior, folder)["measurements"]
    result = stage._read(folder / "measured.json", freeze.LIMIT)["measurements"]
    terminal = stage._read(folder / "terminal.json")
    require(freeze.fingerprint(result) == terminal["evidence"]["measurementsSha256"], "Prior result changed")
    return result


def _settled(intent, deployment, evidence):
    return dict(status="passed", intentSha256=freeze.fingerprint(intent),
                deploymentSha256=freeze.fingerprint(deployment), evidence=evidence)


def _stored(repo, frozen, intent, folder):
    expected = _intent(frozen, {k: intent[k] for k in START}, intent["route"], intent["previous"], intent["origin"])
    _equal(expected, intent, "Unrelated Android source or package")
    deployment = guest.deployment(repo, frozen, intent)
    _equal(stage._read(folder / "deployment.json"), deployment, "Guest proof changed")
    previous = _previous(repo, intent)
    evidence = runner.review(folder, frozen, intent, deployment, previous)
    _equal(stage._read(folder / "terminal.json"), _settled(intent, deployment, evidence),
           "Stored Android procedure no longer agrees with the native evidence")
    measured = stage._read(folder / "measured.json", freeze.LIMIT)["measurements"]
    require(freeze.fingerprint(measured) == evidence["measurementsSha256"], "Measurement changed")
    return dict(intent=intent, evidence=evidence, measurements=measured)


def collect(repo, data, route):
    validate_request("collect", data)
    folder, intent = _lookup(repo, data["correlationId"], route)
    state = _state(folder, intent)
    if state != "passed":
        return _summary(intent, state)
    frozen = freeze.load(repo, intent["buildId"])
    result = _stored(repo, frozen, intent, folder)
    return dict(_summary(intent, state), verified=True, evidenceSha256=freeze.fingerprint(result["evidence"]))


def eligibility(repo, data):
    validate_request("sweep-eligibility", data)
    frozen = freeze.load(repo, data["buildId"], published=True)
    matrix.check_conflicts(repo, frozen)
    with _locked(repo):
        for folder, item in _claims(repo, frozen):
            if item["buildId"] == data["buildId"]:
                require(_state(folder, item) == "passed", "An earlier Android procedure has not settled")
    table = freeze.definitions()
    rows = {}
    for api in APIS:
        coverage = table["coverage"][str(api)]
        covered = {case for mapping in coverage.values() for cases in mapping.values() for case in cases}
        require(covered == set(CASES), "Incomplete requirement map")
        for case in CASES:
            runner.driver(case)
        rows[str(api)] = {key: len(clauses) for key, clauses in coverage.items()}
    return dict(schemaVersion=1, state="eligible", buildId=data["buildId"],
                sourceSha=frozen["build"]["sourceSha"], manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                requirements=rows, proceduresPerApi=len(CASES), routes=list(ROUTES))


class _NetworkDevice(Device):
    """Bound all device reads, including both identity checks, under the reservation lock."""

    def adb_run(self, *args, timeout=5, expect=0):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "Android network qualification timed out")
        return super().adb_run(*args, timeout=min(remaining, timeout), expect=expect)


def _qualify_network(repo, frozen, main, case):
    from scripts.android_parity_runtime_underlay import qualify_cellular, qualify_gateway

    binding = main["lease"]["binding"]
    prepared = main["prepared"]
    identity = prepared["identity"]
    cellular = case == "R14" and identity["api"] == 35
    kind = "cellular" if cellular else "gateway"
    primary = Path(binding["root"])
    base, cli = guest.paths(repo, frozen)
    trace = primary / f"{kind}-{time.time_ns()}"
    device = _NetworkDevice.open(primary, trace, cli, base / "apk")
    require(stage._read(trace / "deployment.json") == dict(
        lease=main["lease"], server=prepared["daemon"], cliSha256=prepared["cliSha256"],
        adbSha256=frozen["tooling"]["sdkFiles"]["platform-tools/adb"],
        toolSha256=frozen["inputs"]["scripts/android_parity.py"]["sha256"]),
        "Network qualification opened a different Android deployment")
    device.env = dict(binding["environment"], PATH=os.defpath)
    device.deadline = time.monotonic() + 12
    mobile = qualify_cellular(device, identity) if cellular else None
    route = qualify_gateway(device, identity)
    require(case != "R14" or route["interface"] == "wlan0", "R14 must start on emulator Wi-Fi")
    return dict(route=route, mobile=mobile)


def _reserve(repo, frozen, data, route, origin):
    with _locked(repo) as index:
        intent = _intent(frozen, data, route, None, origin)
        path = _folder(repo, intent)
        require(not os.path.lexists(path), "This Android case already has an operation")
        matrix.check_conflicts(repo, frozen)
        if route == "mcp":
            _direct_proof(repo, frozen)
            _equal(origin, _mcp_origin(), "Changed Android MCP request")
            dispatch = _dispatch_record(repo, intent)
        deployment = guest.deployment(repo, frozen, intent, live=True)
        previous = _prior(repo, frozen, data, route, deployment, origin)
        if data["caseId"] in GATEWAY_CASES:
            _qualify_network(repo, frozen, deployment["main"], data["caseId"])
        intent = _intent(frozen, data, route, previous, origin)
        freeze.store._directory(repo, path.parent.relative_to(repo), True)
        private(path)
        journal(path / "intent.json", intent)
        journal(path / "deployment.json", deployment)
        if route == "mcp":
            journal(path / "dispatch.json", dispatch)
        _publish_job(index, intent["correlationId"] + ".json", intent)
        return path, intent


def finish_guest(repo, data):
    """Bind retirement to the final settled job. The environment tool must still verify the live device."""
    require(type(data) is dict and data.keys() == {"correlationId", "auxiliary", "route"}
            and type(data["auxiliary"]) is bool and data["route"] in ROUTES, "Invalid Android closure")
    folder, intent = _lookup(repo, data["correlationId"], data["route"])
    frozen = freeze.load(repo, intent["buildId"], published=True)
    auxiliary = data["auxiliary"]
    require(not auxiliary or intent["caseId"] == "C02", "No secondary transport for this procedure")
    require(_state(folder, intent) == "passed", "Cannot close an unresolved Android job")
    proof = _stored(repo, frozen, intent, folder)
    with _locked(repo):
        history = {}
        for path, item in _claims(repo, frozen):
            if item["deploymentId"] == intent["deploymentId"] or item["roleId"] == intent["roleId"]:
                require(all(item[k] == intent[k] for k in ("buildId", "route", "api", "roleId", "deploymentId"))
                        and _state(path, item) == "passed", "Unresolved Android guest history")
                history[item["correlationId"]] = item["previous"]
        require(last(history) == data["correlationId"], "Not the last Android operation on this guest")
        device = guest.identity(repo, frozen, intent, auxiliary=auxiliary, live=True)
        key = "auxiliary" if auxiliary else "main"
        _equal(device, stage._read(folder / "deployment.json")[key], "Guest changed before retirement")
        binding = device["lease"]["binding"]
        slot = runner.packages(intent["caseId"])[1]
        terminal = dict(deployment=binding["deployment"], bootId=device["lease"]["bootId"], noPendingJobs=True,
                        installedSha256=None if auxiliary else frozen["packages"][slot]["sha256"],
                        correlationId=intent["correlationId"], evidenceSha256=freeze.fingerprint(proof["evidence"]))
        journal(Path(binding["root"]) / "terminal.json", terminal)
        return terminal


def _submit(repo, folder, intent):
    cmd = [sys.executable, "-IB", str(SCRIPT), "--worker", intent["correlationId"], intent["route"]]
    with (folder / "worker.log").open("xb") as log:
        os.fchmod(log.fileno(), 0o600)
        child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 cwd=repo, start_new_session=True, umask=0o077)
    threading.Thread(target=child.wait, daemon=True).start()
    _publish_job(folder, "worker.json", _process(child.pid))


def start(repo, data, *, mcp=False):
    validate_request("start", data)
    origin = _mcp_origin() if mcp else None
    frozen = freeze.load(repo, data["buildId"], published=True)
    folder, intent = _reserve(repo, frozen, data, "mcp" if mcp else "direct", origin)
    try:
        _submit(repo, folder, intent)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return _summary(intent, "unknown")
    return _summary(intent, "submitted")


def _worker(repo, correlation, route):
    os.umask(0o077)
    folder, intent = _lookup(repo, correlation, route)
    for _ in range(300):
        if (folder / "worker.json").exists():
            break
        time.sleep(.05)
    worker = _process(os.getpid())
    _equal(worker, stage._read(folder / "worker.json"), "Not the submitted worker generation")
    journal(folder / "executing.json", dict(startedNs=time.time_ns(), correlationId=correlation,
                                           workerSha256=freeze.fingerprint(worker)))
    try:
        frozen = freeze.load(repo, intent["buildId"], published=True)
        deployment = stage._read(folder / "deployment.json")
        _equal(intent, _intent(frozen, {k: intent[k] for k in START}, route, intent["previous"], intent["origin"]),
               "Worker deployment changed")
        previous = _previous(repo, intent, raw=True, frozen=frozen)
        result = runner.execute(repo, folder, frozen, intent, deployment, previous)
        evidence = runner.review(folder, frozen, intent, deployment, previous)
        require(evidence["measurementsSha256"] == freeze.fingerprint(result), "Android result changed")
        freeze.store.verify_source(repo, frozen["build"])
        final = _settled(intent, deployment, evidence)
    except Exception:
        traceback.print_exc()
        final = dict(status="unknown", intentSha256=freeze.fingerprint(intent))
    _publish_job(folder, "terminal.json", final)
    return 0 if final["status"] == "passed" else 2


def _closed(repo, frozen, route, *, raw):
    require(route in ROUTES, "Unknown Android route")
    base = STORE / frozen["build"]["correlationId"] / route
    directory = freeze.store._directory(repo, base)
    require({item.name for item in directory.iterdir()} == set(map(str, APIS)), "Incomplete Android API coverage")
    history, table = {}, {}
    for api in APIS:
        path = freeze.store._directory(repo, base / str(api))
        require({item.name for item in path.iterdir()} == set(CASES), "Incomplete Android procedure inventory")
        table[str(api)] = cells = {}
        for case in CASES:
            folder = freeze.store._directory(repo, base / str(api) / case)
            intent = stage._read(folder / "intent.json")
            check, claim = _lookup(repo, intent["correlationId"], route)
            require(check == folder and intent == claim and _state(folder, intent) == "passed",
                    "Unverified Android procedure " + case)
            result = _stored(repo, frozen, intent, folder) if raw else dict(
                intent=intent, evidence=stage._read(folder / "terminal.json")["evidence"])
            history.setdefault(intent["deploymentId"], {})[intent["correlationId"]] = intent["previous"]
            cells[case] = result
    for chain in history.values():
        last(chain)
    return table


def _independent(tables):
    deployments, receipts, origins = {}, set(), {}
    for route, levels in tables.items():
        for api, cases in levels.items():
            for case, item in cases.items():
                intent, observation = item["intent"], item["evidence"]
                identity = (route, api, intent["roleId"], intent["deploymentId"])
                for key in (intent["roleId"], intent["deploymentId"], observation["identitySha256"]):
                    require(deployments.setdefault(key, identity) == identity, "Android deployments must be independent")
                for key in (intent["correlationId"], observation["raw"]["observations"]["sha256"]):
                    require(key not in receipts, "Android operation or evidence reused")
                    receipts.add(key)
                if intent["origin"] is not None:
                    proof = freeze.fingerprint(intent["origin"])
                    require(proof not in origins, "MCP request reused")
                    origins[proof] = case


def _direct_summary(frozen, rows):
    # Both a live check and a full replay of the verifier commit the same
    # projections. The evidence already carries the digest of each measurement.
    _independent({"direct": rows})
    entries = {api: {key: (item["intent"], item["evidence"]) for key, item in cells.items()}
               for api, cells in rows.items()}
    return dict(manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                directSha256=freeze.fingerprint(entries))


def _direct_proof(repo, frozen, rows=None):
    path = repo / STORE / frozen["build"]["correlationId"] / "direct.json"
    recorded = stage._read(path)
    if rows is None:
        rows = _closed(repo, frozen, "direct", raw=False)
    _equal(recorded, _direct_summary(frozen, rows), "Direct Android results changed")
    return recorded


def seal_direct(repo, data):
    """Review all original direct evidence once outside a time-limited transport request."""
    validate_request("sweep-eligibility", data)
    frozen = freeze.load(repo, data["buildId"], published=True)
    with _locked(repo):
        for path, item in _claims(repo, frozen):
            if item["buildId"] == data["buildId"]:
                require(item["route"] == "direct" and _state(path, item) == "passed",
                        "Only a settled direct campaign can be sealed")
        rows = _closed(repo, frozen, "direct", raw=True)
        parent = repo / STORE / data["buildId"]
        if not os.path.lexists(parent / "direct.json"):
            _publish_job(parent, "direct.json", _direct_summary(frozen, rows))
        return _direct_proof(repo, frozen, rows)


def collect_all(repo: Path, frozen: dict) -> dict:
    """Verify every procedure on both deployments. Matrix evidence always reopens original streams."""
    with _locked(repo):
        for path, item in _claims(repo, frozen):
            if item["buildId"] == frozen["build"]["correlationId"]:
                require(_state(path, item) == "passed", "Unresolved Android operation")
    tables = {route: _closed(repo, frozen, route, raw=True) for route in ROUTES}
    _direct_proof(repo, frozen, tables["direct"])
    _independent(tables)
    return tables


def main(argv):
    from argparse import ArgumentParser
    parser = ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("sweep-eligibility", "start", "status", "collect", "assign",
                                          "finish-guest", "seal-direct"))
    parser.add_argument("request", type=Path)
    args = parser.parse_args(argv)
    data = stage._read(args.request.absolute())
    repo = SCRIPT.parents[1]
    if args.action == "assign":
        require(data.keys() == {"buildId", "api", "route", "lane", "roleId"}, "Unexpected assignment")
        frozen = freeze.load(repo, data["buildId"], published=True)
        result = guest.assign(repo, frozen, data["route"], data["lane"], data["api"], data["roleId"])
    elif args.action == "finish-guest":
        result = finish_guest(repo, data)
    elif args.action == "seal-direct":
        result = seal_direct(repo, data)
    elif args.action == "sweep-eligibility":
        result = eligibility(repo, data)
    elif args.action == "start":
        result = start(repo, data)
    else:
        result = (status if args.action == "status" else collect)(repo, data, "direct")
    print(canonical(result).decode())
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        raise SystemExit(_worker(SCRIPT.parents[1], *sys.argv[2:]))
    raise SystemExit(main(sys.argv[1:]))
