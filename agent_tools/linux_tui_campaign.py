"""Freeze and reconcile the independent, installed Linux terminal profile.

The manifest is exactly the runner's input. Registration stores an external
record for each package and for three canonical documents. Publication of a
matrix observation always consumes both routes from the original sweep.
"""
from __future__ import annotations

from hashlib import sha256
import os
from pathlib import Path
import re

from . import linux_acceptance_freeze as storage
from . import linux_acceptance_stage as stage
from . import native_acceptance_matrix as matrix
from .linux_acceptance_cases import uuid4
from .linux_acceptance_stage import require
from scripts.integration.linux_acceptance_common import canonical


# Scripts are leaves in the VM dispatch graph. Include the complete terminal
# driver in both publication checks, even for an as yet unused case.
_TERMINAL_SOURCES = frozenset({
    "scripts/fixture_storage_host.py",
    "scripts/integration/linux_tui_admission.py",
    "scripts/integration/linux_tui_assets.py",
    "scripts/integration/linux_tui_authority.py",
    "scripts/integration/linux_tui_build.py",
    "scripts/integration/linux_tui_capacity_window.py",
    "scripts/integration/linux_tui_closure.py",
    "scripts/integration/linux_tui_collect.py",
    "scripts/integration/linux_tui_fedora_stage.py",
    "scripts/integration/linux_tui_guest_check.py",
    "scripts/integration/linux_tui_guest_path.py",
    "scripts/integration/linux_tui_journal.py",
    "scripts/integration/linux_tui_link.py",
    "scripts/integration/linux_tui_live_evidence.py",
    "scripts/integration/linux_tui_live_inputs.py",
    "scripts/integration/linux_tui_live_recipe.py",
    "scripts/integration/linux_tui_package.py",
    "scripts/integration/linux_tui_package_recipe.py",
    "scripts/integration/linux_tui_package_stage.py",
    "scripts/integration/linux_tui_processes.py",
    "scripts/integration/linux_tui_profiles.py",
    "scripts/integration/linux_tui_receipts.py",
    "scripts/integration/linux_tui_recipe.py",
    "scripts/integration/linux_tui_records.py",
    "scripts/integration/linux_tui_runner.py",
    "scripts/integration/linux_tui_session.py",
    "scripts/integration/linux_tui_ssh.py",
    "scripts/integration/linux_tui_ssh_evidence.py",
    "scripts/integration/linux_tui_ssh_pair.py",
    "scripts/integration/linux_tui_ssh_recipe.py",
    "scripts/integration/linux_tui_ssh_retirement.py",
    "scripts/integration/linux_tui_traffic_owner.py",
    "scripts/integration/linux_tui_update_commands.py",
    "scripts/integration/linux_tui_update_mask.py",
    "scripts/integration/linux_tui_update_receipts.py",
    "scripts/integration/linux_tui_update_recipe.py",
    "scripts/integration/linux_tui_update_stage.py",
    "scripts/integration/linux_tui_update_witness.py",
    "scripts/integration/linux_tui_upload.py",
    "scripts/linux_tui_acceptance.py",
    "scripts/linux_tui_guest.py",
    "scripts/linux_tui_input.py",
    "scripts/linux_tui_install.py",
    "scripts/linux_tui_scenarios.py",
    "scripts/linux_tui_terminal.py",
    "scripts/linux_tui_xterm.py",
})

PROFILE = "linux-installed-tui"
CASES = tuple(f"T{n:02d}" for n in range(1, 16))
_ROUTES = ("direct", "mcp")
_FAMILIES = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch"}
_WORKFLOWS = ("smoke", "locations", "routing", "subscriptions", "preferences", "credentials", "language",
              "conflict", "operations")
_STORE = Path(".rag_index/linux-acceptance-matrix")
_MANIFEST = {"schemaVersion", "profile", "build", "fingerprint", "packages", "updates", "tools", "cases", "supervisors"}
_LEGACY = {"schemaVersion", "build", "fingerprint", "runtimeSha256", "families", "files", "job", "artifacts"}


def _digest(value):
    return sha256(canonical(value)).hexdigest()


def _hash(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def manifest_sha256(frozen: dict) -> str:
    """Digest of the compact registry document, which has no trailing line feed."""
    return _digest(frozen)


def targets(frozen: dict) -> list[str]:
    """Only these six installed targets participate in cross-build attempt checks."""
    current, updates = frozen["packages"]["assets"], frozen["updates"]["assets"]
    require(current.keys() == set(_FAMILIES.values()) and updates.keys() == _FAMILIES.keys(),
            "Incomplete installed Linux targets")
    values = [row["sha256"] for row in current.values()] + [row["target"]["sha256"] for row in updates.values()]
    require(all(map(_hash, values)) and len(set(values)) == 6, "Invalid or repeated installed Linux target")
    return sorted(values)


def _read(repo, build_id):
    path = storage._index(repo, build_id) / "manifest.json"
    storage._immutable(path)
    _, raw = stage.inspect_file(path, storage._LIMIT, retain=True)
    data = stage.decode(raw)
    require(raw == canonical(data) and type(data.get("schemaVersion")) is int and data["schemaVersion"] == 1
            and type(data.get("build")) is dict and data["build"].get("correlationId") == build_id,
            "Unexpected Linux freeze document")
    return data


def _header(data):
    require(type(data) is dict and data.keys() == _MANIFEST and data["profile"] == PROFILE
            and type(data["schemaVersion"]) is int and data["schemaVersion"] == 1
            and type(data["build"]) is dict and data["build"].keys() == {"correlationId", "sourceSha"}
            and _hash(data["fingerprint"]), "Expected an installed terminal freeze")
    source = data["build"]["sourceSha"]
    require(type(source) is str and re.fullmatch("[0-9a-f]{40}", source), "Invalid terminal source")
    return source, uuid4(data["build"]["correlationId"])


def is_tui(repo: Path, build_id: str) -> bool:
    """Choose a loader only. Both profiles still require complete read-only qualification."""
    try:
        frozen = _read(repo, build_id)
    except FileNotFoundError:
        return False
    if frozen.keys() == _LEGACY:
        storage.build._request(frozen["build"])
        return False
    _header(frozen)
    return True


def _definitions(repo, frozen):
    from scripts.integration import linux_tui_assets as assets
    from scripts.integration import linux_tui_profiles as profiles

    requirement = matrix.load_requirements(repo / storage._REQUIREMENTS).get(PROFILE)
    require(requirement and requirement["platform"] == "linux" and requirement["requiredScenarios"] == list(CASES),
            "Unmapped installed terminal requirement")
    require(tuple(profiles.CASES) == CASES and profiles.PLATFORMS == _FAMILIES
            and profiles.PROFILES == ("fresh", "upgrade", "update-keyboard", "update-mixed", "update-mouse")
            and profiles.receipts.METHODS == profiles.METHODS == ("keyboard", "mixed", "mouse")
            and profiles.receipts.BACKENDS == ("pty", "xterm") and tuple(profiles.receipts.CASES) == _WORKFLOWS
            and frozen["cases"] == profiles.definition(), "Changed installed terminal cases")
    for n, key in enumerate(CASES):
        case = profiles.CASES[key]
        mode = profiles.PROFILES[n // 3] if n else "live-ssh"
        count = 87 if n == 0 else 54 if n < 6 else 7
        require(case == profiles.Case(key, tuple(_FAMILIES)[n % 3], mode)
                and len(case.expected) == len(set(case.expected)) == count, "Incomplete installed terminal coverage")
    tools, package = frozen["tools"], frozen["packages"]
    require(storage._REQUIREMENTS in tools and "agent_tools/linux_tui_campaign.py" in tools
            and _TERMINAL_SOURCES <= tools.keys()
            and package["scripts"].keys() == assets._SCRIPTS
            and all(tools[name] == digest for name, digest in package["scripts"].items())
            and tools["scripts/linux_tui_scenarios.py"] == profiles.receipts.SCENARIOS_SHA256,
            "Unbound installed terminal driver")
    # Both original release installers are identical to the tracked files.
    # A future difference requires a separately tracked historical payload.
    require(package["historical"] == {p: tools[p] for p in assets._ARCH}, "Untracked historical Arch installer")


def _documents(frozen):
    stamp = dict(schemaVersion=1, profile=PROFILE, build=frozen["build"], fingerprint=frozen["fingerprint"])
    return {
        "tooling": canonical(dict(stamp, files=frozen["tools"], supervisors=frozen["supervisors"])),
        "definitions": canonical(dict(stamp, cases=frozen["cases"], routes=list(_ROUTES))),
        "manifest": canonical(frozen),
    }


def _package_rows(frozen):
    targets(frozen)
    rows = {}
    for dist, family in _FAMILIES.items():
        rows[family + ".package"] = frozen["packages"]["assets"][family]
        for label in ("base", "target"):
            rows[family + "." + label] = frozen["updates"]["assets"][dist][label]
    require(all(_hash(row["sha256"]) and type(row["bytes"]) is int and row["bytes"] > 0 for row in rows.values())
            and len({row["sha256"] for row in rows.values()}) == 9, "Repeated or invalid terminal package")
    return rows


def _artifacts(frozen):
    hashes = [row["sha256"] for row in _package_rows(frozen).values()]
    hashes.extend(sha256(body).hexdigest() for body in _documents(frozen).values())
    require(len(set(hashes)) == 12, "Overlapping terminal artifacts")
    return sorted("sha256-" + value for value in hashes)


def _evaluate(repo, source, build_id, *, publish=False, expected=None):
    from scripts.integration import linux_tui_build as build

    # Includes exact published HEAD, whole-tree Git object and mode checks,
    # fixture provenance, original release assets and all supervisor inputs.
    require(Path(__file__).resolve(strict=True) == repo / "agent_tools/linux_tui_campaign.py",
            "Different installed terminal campaign source")
    job = build.job(repo, build_id)
    frozen = build.qualify(repo, source, build_id)
    require(_header(frozen) == (source, build_id)
            and (expected is None or canonical(expected) == canonical(frozen)), "Stale terminal freeze")
    _definitions(repo, frozen)
    rows, docs = _package_rows(frozen), _documents(frozen)
    require(all(0 < len(body) <= storage._LIMIT for body in docs.values()), "Oversize terminal freeze")
    packages = list(build.package_paths(repo, frozen))
    require(len(packages) == 9 and {key for key, _, _ in packages} == rows.keys(), "Missing terminal package")
    generations = {}
    for name, path, digest in packages:
        info = storage._immutable(path)
        require(rows[name]["sha256"] == digest and rows[name]["bytes"] == info.st_size,
                "Terminal package does not match the admitted build")
        generations[path] = stage.generation(info)
    directory = storage._index(repo, build_id, publish)
    registered = []
    for _, path, digest in packages:
        registered.append(storage._artifact(repo, frozen, "package", path, digest, publish)["artifactId"])
    for name, body in docs.items():
        path = directory / (name + ".json")
        if publish:
            storage._publish(path, body)
        generations[path] = stage.generation(storage._immutable(path))
        require(stage.inspect_file(path, storage._LIMIT, retain=True)[1] == body, "Different terminal freeze bytes")
        digest = sha256(body).hexdigest()
        registered.append(storage._artifact(repo, frozen, "linux-tui-" + name, path, digest, publish)["artifactId"])
    build.published(repo, source, frozen["tools"])
    job.verify()
    require(sorted(registered) == _artifacts(frozen)
            and {p.name for p in storage._index(repo, build_id).iterdir()} == {name + ".json" for name in docs}
            and all(stage.generation(storage._immutable(p)) == pin for p, pin in generations.items()),
            "Terminal registration or input generation changed")
    return frozen


def freeze(repo: Path, source: str, build_id: str) -> dict:
    """Publish one create-only set at the fixed job ID. Never repair a partial set."""
    require(type(source) is str and re.fullmatch("[a-f0-9]{40}", source), "Invalid terminal source")
    if os.path.lexists(repo / storage._INDEX / uuid4(build_id)):
        frozen = _read(repo, build_id)
        require(_header(frozen) == (source, build_id), "Linux build already bound")
        return _evaluate(repo, source, build_id, expected=frozen)
    return _evaluate(repo, source, build_id, publish=True)


def qualify(repo: Path, frozen: dict) -> dict:
    """Recover all original bytes and registry proofs without publication or repair."""
    source, build_id = _header(frozen)
    require(canonical(_read(repo, build_id)) == canonical(frozen), "Different terminal manifest")
    return _evaluate(repo, source, build_id, expected=frozen)


def load(repo: Path, build_id: str) -> dict:
    frozen = _read(repo, uuid4(build_id))
    source, identifier = _header(frozen)
    return _evaluate(repo, source, identifier, expected=frozen)


def check_conflicts(repo: Path, frozen: dict) -> None:
    """Check matrix conflicts on the already qualified build. The sweep owns unrecorded claims."""
    source, _ = _header(frozen)
    packages = {"sha256-" + digest for digest in targets(frozen)}
    directory = matrix._existing_directory(repo)
    if directory is None:
        require(not os.path.lexists(repo / matrix.RECEIPTS_RELATIVE), "Unusable terminal matrix directory")
        return
    requirements = matrix.load_requirements()
    retracted = matrix._read_retractions(directory, requirements)
    linked = {link["receiptId"] for link in matrix._equivalences_read_only(directory, requirements, repo, source)}
    for item in matrix._records_read_only(directory, requirements):
        receipt = item["receiptId"]
        if item["requirementId"] != PROFILE:
            continue
        if (item["originalSourceSHA"] == source or receipt in linked
                or not packages.isdisjoint(item["immutableArtifactIDs"])):
            require(item["result"] == "passed" and all(v == "passed" for v in item["scenarioResults"].values()),
                    "Prior terminal failure or unknown")
            require(receipt in retracted, "Existing installed terminal pass")


def _member(deploy):
    fields = {"schemaVersion", "protocol", "phase", "hostAlias", "role", "distribution", "sourceSha",
              "deploymentId", "directory", "sshPort", "hostBootId", "reservationId", "imageSha256", "files",
              "sshSocketInode", "qmpSocketInode", "qemuPid", "startTicks", "diskDevice", "diskInode",
              "plan", "binding", "guestBootId", "anchor", "handoff"}
    require(type(deploy) is dict and deploy.keys() == fields
            and all(_hash(deploy[k]) for k in ("plan", "binding", "imageSha256"))
            and type(deploy["reservationId"]) is str and re.fullmatch("env-[a-f0-9]{32}", deploy["reservationId"]),
            "Incomplete installed terminal membership")
    positive = ("qemuPid", "startTicks", "diskInode", "sshSocketInode", "qmpSocketInode", "sshPort")
    require(all(type(deploy[k]) is int and deploy[k] > 0 for k in positive)
            and deploy["qemuPid"] > 1 and 1024 <= deploy["sshPort"] <= 65535
            and type(deploy["diskDevice"]) is int and deploy["diskDevice"] >= 0
            and type(deploy["files"]) is dict and type(deploy["files"].get("task.qcow2")) is list
            and canonical(deploy["files"]["task.qcow2"][:2]) == canonical([deploy["diskDevice"], deploy["diskInode"]]),
            "Invalid terminal guest generation")


def _origin(origin, route, host):
    if route == "direct":
        require(origin is None, "Unexpected server for a direct terminal case")
        return
    require(type(origin) is dict and origin.keys() == {"requestId", "server"}
            and type(origin["requestId"]) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,100}", origin["requestId"]),
            "Missing terminal MCP request")
    server = origin["server"]
    require(type(server) is dict and server.keys() == {"hostBootId", "pid", "ticks"}
            and server["hostBootId"] == host
            and all(type(server[k]) is int and server[k] > 0 for k in ("pid", "ticks")),
            "Changed terminal MCP server")


class TerminalCountMismatch(ValueError):
    """Cold replay verified retirement, but exercise counts differ from the fixed profile."""


def _result(case, boot: str, anchor: str, result: dict) -> None:
    """Classify counts only after a complete closed replay with consistent evidence."""
    from scripts.integration.linux_tui_ssh_pair import POLL_LIMIT

    require(type(result) is dict and result.keys() == {"summary", "closure", "boot", "cases", "operations", "decisions"}
            and result["boot"] == uuid4(boot) and result["cases"] == list(case.expected),
            "Missing or unrelated terminal outcomes")
    jobs, phases = result["operations"], result["decisions"]
    require(type(jobs) is int and jobs > 0 and type(phases) is int and phases > 0,
            "Invalid terminal exercise counts")
    summary, closure = result["summary"], result["closure"]
    require(type(summary) is dict and summary.keys() == {"scope", "start", "transcript", "result", "review"}
            and all(map(_hash, summary.values())) and summary["scope"] == anchor,
            "Unbound terminal review")
    hashes = {"idleSha256", "closureSha256", "ticketSha256", "releasedSha256", "recordsSha256"}
    require(type(closure) is dict and closure.keys() == hashes | {"operations", "foregroundExit", "terminalExit"}
            and all(_hash(closure[key]) for key in hashes)
            and type(closure["operations"]) is int and closure["operations"] == jobs
            and type(closure["foregroundExit"]) is int and closure["foregroundExit"] == 0
            and type(closure["terminalExit"]) is int and closure["terminalExit"] in (0, 255),
            "Incomplete terminal retirement")
    if case.profile == "live-ssh":
        # The 29 package and live steps use six approvals. Each SSH task adds
        # six fixed steps plus one or more polls with a separate approval each.
        complete = 29 + 2 * 7 <= jobs <= 29 + 2 * (6 + POLL_LIMIT) and phases == 6 + jobs - 29
    else:
        complete = (jobs, phases) == ((13, 5) if case.update else (11, 2))
    if not complete:
        raise TerminalCountMismatch("Incomplete terminal exercise")


def route(frozen: dict, route: str, table: dict, seen: set[str]) -> dict:
    """Check all identities and compact proofs returned by the sweep's cold replay."""
    from scripts.integration import linux_tui_runner as runner
    from scripts.integration.linux_tui_records import encode

    require(route in _ROUTES and type(table) is dict and table.keys() == set(CASES),
            "Incomplete installed terminal route")
    checks = {}
    packages, manifest = targets(frozen), manifest_sha256(frozen)
    build_id, source = frozen["build"]["correlationId"], frozen["build"]["sourceSha"]
    for key in CASES:
        case, row = runner.profiles.CASES[key], table[key]
        require(type(row) is dict and row.keys() == {"intent", "deployment", "result"}, "Wrong terminal record")
        intent, deploy, result = row["intent"], row["deployment"], row["result"]
        _member(deploy)
        boot, host = uuid4(deploy["guestBootId"]), uuid4(deploy["hostBootId"])
        run, guest = uuid4(intent["correlationId"]), uuid4(intent["deploymentId"])
        role, origin = intent["role"], intent["origin"]
        require(type(role) is str and re.fullmatch("[a-z][a-z0-9]{0,31}", role) and role != "host",
                "Wrong terminal guest role")
        _origin(origin, route, host)
        expected = dict(schemaVersion=1, buildId=build_id, caseId=key, correlationId=run, deploymentId=guest,
                        role=role, route=route, sourceSha=source, origin=origin,
                        packages=packages, manifestSha256=manifest)
        require(canonical(intent) == canonical(expected), "Wrong installed terminal request or targets")
        handoff = runner._mapping(frozen, intent, boot, deploy["plan"], deploy["binding"])
        bindings = dict(schemaVersion=1, protocol=runner.link.host.SCOPE, phase="running", hostAlias=runner.guest.ALIAS,
                        role=role, distribution=case.distribution, sourceSha=source, deploymentId=guest,
                        imageSha256=runner.guest.installer.image_spec(case.distribution)["sha256"],
                        directory=".runtime/linux-kvm-" + guest[:8] + "/" + role, anchor=handoff["anchor"],
                        handoff=sha256(encode(handoff)).hexdigest())
        require(canonical({k: deploy[k] for k in bindings}) == canonical(bindings),
                "Different installed terminal handoff")
        _result(case, boot, handoff["anchor"], result)
        require(host not in (run, guest, boot, build_id), "Host identity reused by the exercise")
        for value in (run, guest, boot, deploy["reservationId"], result["closure"]["recordsSha256"]):
            require(value not in seen, "Reused terminal case identity or retirement")
            seen.add(value)
        if origin is not None:
            origin_id = _digest(origin)
            require(origin_id not in seen, "Reused terminal MCP request")
            seen.add(origin_id)
        checks[key] = dict(correlationId=run, deploymentId=guest, boot=boot, intentSha256=_digest(intent),
                           deploymentSha256=_digest(deploy), resultSha256=_digest(result),
                           targetSha256=runner.build.admission(frozen, case)["sha256"])
    return checks


def _document(repo, frozen):
    from . import linux_acceptance_sweep as sweep

    # Only the sweep can re-open the original exclusive claims, check submit
    # custody and re-run every reader over the closed exercise and retirement.
    tables = sweep.collect_all(repo, frozen)
    require(type(tables) is dict and tables.keys() == set(_ROUTES), "Both installed terminal routes required")
    seen = set()
    routes = {key: route(frozen, key, tables[key], seen) for key in _ROUTES}
    return dict(schema=matrix.LINUX_TUI_SCHEMA, requirementId=PROFILE, build=frozen["build"],
                immutableArtifactIDs=_artifacts(frozen), manifestSha256=manifest_sha256(frozen),
                cases=frozen["cases"], routes=routes)


def _path(build_id):
    return _STORE / uuid4(build_id) / (PROFILE + ".json")


def _observation(doc, reviewer):
    return dict(requirementId=PROFILE, platform="linux", originalSourceSHA=doc["build"]["sourceSha"],
                immutableArtifactIDs=doc["immutableArtifactIDs"], environment="linux-kvm-direct-mcp",
                evidencePath=_path(doc["build"]["correlationId"]).as_posix(), evidenceHash=_digest(doc),
                result="passed", scenarioResults=dict.fromkeys(CASES, "passed"), missingEvidence=[],
                nextFixedCommand="none", reviewerAttestation=reviewer, evidenceScope="full-native")


def _verify(repo, path, doc):
    storage._directory(repo, path.parent)
    storage._immutable(repo / path)
    require(stage.inspect_file(repo / path, matrix.LINUX_TUI_LIMIT, retain=True)[1] == canonical(doc),
            "Different installed terminal evidence")


def observation(repo: Path, frozen: dict, reviewer: str) -> dict:
    """Create the private projection only after re-reading both complete routes."""
    current = qualify(repo, frozen)
    check_conflicts(repo, current)
    doc = _document(repo, current)
    item = matrix._stored_observation(_observation(doc, reviewer), matrix.load_requirements())
    path = Path(item["evidencePath"])
    storage._directory(repo, path.parent, True)
    storage._publish(repo / path, canonical(doc))
    _verify(repo, path, doc)
    return item


def validate_observation(repo: Path, item: dict) -> None:
    """Reconstruct the native record independently at matrix admission."""
    path = Path(item["evidencePath"])
    build_id = path.parent.name
    require(item["requirementId"] == PROFILE and path == _path(build_id), "Expected installed terminal evidence")
    frozen = load(repo, build_id)
    check_conflicts(repo, frozen)
    doc = _document(repo, frozen)
    _verify(repo, path, doc)
    require(canonical(item) == canonical(_observation(doc, item["reviewerAttestation"])),
            "Installed terminal observation differs from the original routes")
