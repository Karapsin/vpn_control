"""Closed inputs and receipts shared by the Ubuntu desktop driver and collector."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import uuid
from pathlib import Path

PAYLOAD = (
    "agent_tools/windows_document_client.py",
    "scripts/integration/linux_acceptance_common.py",
    "scripts/integration/linux_acceptance_ubuntu_seat.sh",
    "scripts/integration/linux_acceptance_ubuntu_install.py",
    "scripts/integration/linux_acceptance_traffic.py",
    "scripts/integration/linux_acceptance_tray.py",
    "scripts/integration/linux_acceptance_sni.py",
    "scripts/integration/linux_acceptance_ssh.py",
    "scripts/integration/linux_acceptance_ssh_peer.py",
    "scripts/integration/socks_http_fixture.py",
    "scripts/integration/linux_acceptance_desktop.py",
    "scripts/integration/linux_acceptance_desktop_session.py",
    "scripts/integration/linux_acceptance_desktop_cases.py",
    "scripts/integration/linux_acceptance_desktop_dns.py",
    "scripts/integration/linux_acceptance_desktop_gui.py",
    "scripts/integration/linux_acceptance_desktop_contract.py",
)

_TRAY = ("activation", "tray", "continuousTraffic", "frontendCrash", "leaseExpiry", "detach", "reopen")
FLAGS = {
    "I01": (
        "fresh",
        "aptPlan",
        "xdg",
        "audit",
        "headless",
        "language",
        "gui",
        "preflight",
        "proxy",
        "vpn",
        "off",
    ),
    "O04": _TRAY,
    "O05": ("activation", "tray", "continuousTraffic", "watcherLoss"),
    "O06": _TRAY,
    "C01": ("static", "missingOwner", "streams", "ndjson"),
    "C02": ("sources", "rename", "replace", "rollback", "delete", "gui"),
    "C03": ("selection", "orderedRefresh", "partialFailure", "retry", "gui"),
    "C04": ("locations", "selection", "benchmark", "qr", "readOnly", "gui"),
    "C05": ("routing", "rollback", "qr", "cold", "direct", "proxy", "gui"),
    "C06": ("settings", "languages", "staleGuard", "atomicBatch", "gui"),
    "C07": ("automatic", "doh", "dot", "ipv4", "proxy", "gui"),
    "C08": ("invalidDns", "legacyMigration", "coldQueries", "gui"),
    "C09": ("sessionStats", "probeTraffic", "follow", "diagnostics", "redaction", "gui"),
    "C10": ("progress", "cancellation", "settlement", "retry", "gui"),
    "C19": ("stdin", "unicode", "malformed", "retained", "pin", "mismatch", "gui", "redaction"),
    "C20": ("proxy", "vpn", "chain", "rules", "direct", "refresh", "loss", "recovered"),
    "D01": ("largeRules", "largeLocations", "chunks", "deduplication", "conflict"),
    "D02": ("diagnostics", "sealedOutput", "retention"),
    "D03": ("cold", "largeRules", "customProfile"),
    "D04": ("legacySeparators", "cold"),
    "D05": ("cacheDigest", "offline", "keptBytes", "typedWarning", "gui"),
    "D06": ("denial", "rollback", "recovery", "cold"),
    "D07": ("sealedInput", "capacity", "recovery"),
    "D08": ("uid", "adversaries", "expiry", "activeTransfer"),
    "D09": ("abandonedWaiter", "responsive", "settlement", "cancellation"),
    "D10": ("abandonedUpload", "lostResponse", "reconciled", "download"),
    "D11": ("private", "sentinel", "destinationRace", "parentRace"),
    "D12": ("unicode", "malformed", "attach", "guiOwner", "pickers", "gui"),
}
CASES = tuple(FLAGS)
_REQUEST = {
    "schemaVersion",
    "correlationId",
    "caseId",
    "deploymentId",
    "bootId",
    "sourceSha",
    "route",
    "family",
    "baseSha256",
    "targetSha256",
    "runtimeSha256",
}
_RESULT = {"phase", "observedBootId", "status", "observations", "evidenceSha256"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def uuid4(value):
    require(type(value) is str and str(uuid.UUID(value, version=4)) == value, "Invalid UUID4")
    return value


def digest(value, size=64):
    return type(value) is str and len(value) == size and bool(re.fullmatch("[0-9a-f]+", value))


def validate_bound_request(request, phase, cases, additional=frozenset()):
    require(
        type(request) is dict
        and request.keys() == _REQUEST | additional
        and type(request["schemaVersion"]) is int
        and request["schemaVersion"] == 1
        and request["family"] == "deb",
        "Desktop request schema",
    )
    for key in ("correlationId", "deploymentId", "bootId"):
        uuid4(request[key])
    require(
        type(request["route"]) is str
        and request["route"] in ("direct", "mcp")
        and request["caseId"] in cases
        and phase == "run",
        "Desktop route",
    )
    require(
        digest(request["sourceSha"], 40)
        and all(digest(request[k]) for k in ("baseSha256", "targetSha256", "runtimeSha256"))
        and request["baseSha256"] != request["targetSha256"],
        "Package provenance",
    )
    return request


def validate_request(request, phase):
    return validate_bound_request(request, phase, CASES)


def validate_result(result, request, phase):
    validate_request(request, phase)
    require(type(result) is dict and result.keys() == _REQUEST | _RESULT, "Desktop result schema")
    bound = {k: result[k] for k in _REQUEST}
    require(
        validate_request(bound, phase) == request
        and result["phase"] == phase
        and result["observedBootId"] == request["bootId"]
        and digest(result["evidenceSha256"]),
        "Receipt identity",
    )
    facts = result["observations"]
    require(type(facts) is dict, "Missing observations")
    if result["status"] in ("failed", "unknown"):
        require(not facts, "Unsettled success claims")
        return result
    flags = set(FLAGS[request["caseId"]]) | {"package", "quiet"}
    require(
        result["status"] == "passed"
        and facts.keys() == flags | {"controllerId", "processCount", "journalSha256"}
        and all(facts[key] is True for key in flags),
        "Missing desktop checks",
    )
    uuid4(facts["controllerId"])
    require(
        type(facts["processCount"]) is int and facts["processCount"] > 2 and digest(facts["journalSha256"]),
        "Evidence summary",
    )
    return result


def read_json(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(pairs) == len(obj), "Duplicate field")
        return obj

    require(path.stat().st_size <= 1_048_576, "Oversize metadata")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def trusted(path, directory=False):
    meta = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022, "Insecure desktop staging")
    if not directory:
        require(meta.st_nlink == 1, "Unexpected link")


def staged_package(stage: Path, kind: str):
    package = tuple((stage / "fixture" / "packages" / kind).glob("vpn-control_*-1_amd64.deb"))
    require(len(package) == 1, "Expected one desktop DEB")
    return package[0]


def verify_manifest(stage, payload):
    for parent in (stage, *stage.parents):
        trusted(parent, True)
    index = stage / "stage-manifest.json"
    trusted(index)
    manifest = read_json(index)
    require(
        type(manifest) is dict
        and manifest.keys() == {"schemaVersion", "files"}
        and type(manifest["schemaVersion"]) is int
        and manifest["schemaVersion"] == 1
        and type(manifest["files"]) is dict,
        "Desktop manifest schema",
    )
    files = manifest["files"]
    actual = set()
    for path in stage.rglob("*"):
        if path == index:
            continue
        trusted(path, path.is_dir())
        if path.is_dir():
            continue
        relative = path.relative_to(stage).as_posix()
        require(files.get(relative) == file_hash(path), "Staged desktop digest")
        actual.add(relative)
    require(
        actual == set(files)
        and "request.json" in actual
        and {"source/" + name for name in payload} <= actual,
        "Incomplete desktop inventory",
    )
    return files


def verify_deb_pair(stage, files, request):
    require(
        {"fixture/snapshot.json", "fixture/fixture-receipt.json"} <= files.keys(), "Missing DEB provenance"
    )
    require(request["correlationId"] == stage.name, "Wrong staging directory")
    for kind in ("base", "target"):
        require(
            files[staged_package(stage, kind).relative_to(stage).as_posix()] == request[kind + "Sha256"],
            "Wrong DEB",
        )


def verify_stage(stage, phase):
    files = verify_manifest(stage, PAYLOAD)
    request = validate_request(read_json(stage / "request.json"), phase)
    verify_deb_pair(stage, files, request)
    return request
