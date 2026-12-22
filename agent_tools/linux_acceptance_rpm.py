"""Frozen inputs and terminal evidence for the disposable Fedora installer cases."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import uuid


CASES = ("I05", "I06", "I07", "I08", "I09", "I10", "I11", "I12", "O17")
PACKAGES = (
    "java-25-openjdk-devel", "rpm-build", "mate-polkit", "xorg-x11-server-Xvfb", "openbox",
    "xorg-x11-xauth", "xdotool", "xdpyinfo", "xprop", "xwininfo", "ImageMagick",
    "mesa-dri-drivers", "dbus-x11", "openssl", "polkit", "libcap", "procps-ng", "util-linux",
)
PAYLOAD = (
    "agent_tools/linux_acceptance_rpm.py",
    "agent_tools/linux_rpm_fixture_server_guest.py",
    "scripts/arch_public_update.py",
    "scripts/rpm_public_update.py",
    "scripts/fixture_environment.py",
    "scripts/macos_packaging_jdk_preflight.py",
    "scripts/prepare_desktop_update_fixture.py",
    "scripts/linux_fixture_auth.py",
    "scripts/test_linux_public_install.py",
    "scripts/integration/linux_acceptance_common.py",
    "scripts/integration/linux_acceptance_traffic.py",
    "scripts/integration/linux_acceptance_rpm_fixture.py",
    "scripts/integration/linux_acceptance_rpm_gui.py",
    "scripts/integration/linux_acceptance_rpm_variant.py",
    "scripts/integration/linux_acceptance_rpm_manager.py",
    "scripts/integration/linux_acceptance_rpm_scheduled.py",
    "scripts/integration/linux_acceptance_rpm.py",
)
_REQUEST = {"schemaVersion", "correlationId", "caseId", "deploymentId", "bootId", "sourceSha",
            "route", "family", "baseSha256", "targetSha256", "runtimeSha256"}
_RESULT = {"phase", "status", "observations", "observedBootId", "evidenceSha256"}
_EXTRA = {
    "I05": {"headless", "gui", "proxyTraffic", "tunTraffic", "unreapedOwner"},
    "I06": {"cancelled", "noTransaction"},
    "I07": {"cancelled", "noTransaction"},
    "I08": {"managerFailure"},
    "I09": {"waiterLoss", "singleDownload"},
    "I10": {"reconnected"},
    "I11": {"bothChannels"},
    "I12": {"proxyTraffic"},
    "O17": {"proxyTraffic", "unchanged", "scheduled", "benchmarked", "detached"},
}


def require(value, message):
    if not value:
        raise ValueError(message)


def uuid4(value):
    require(isinstance(value, str) and str(uuid.UUID(value, version=4)) == value, "Invalid UUID4")
    return value


def _digest(value, size=64):
    return isinstance(value, str) and len(value) == size and re.fullmatch("[a-f0-9]+", value)


def validate_request(request, phase):
    return validate_input(request, phase, "rpm", CASES)


def validate_input(request, phase, family, cases):
    require(isinstance(request, dict) and request.keys() == _REQUEST and type(request["schemaVersion"]) is int
            and request["schemaVersion"] == 1 and request["family"] == family, "Installer schema differs")
    require(phase == "run" and request["caseId"] in cases and request["route"] in ("direct", "mcp"),
            "Unknown installer case, route or phase")
    for name in ("correlationId", "deploymentId", "bootId"):
        uuid4(request[name])
    require(_digest(request["sourceSha"], 40) and request["baseSha256"] != request["targetSha256"]
            and all(_digest(request[name]) for name in ("baseSha256", "targetSha256", "runtimeSha256")),
            "Wrong installer source or asset identity")
    return request


def validate_result(result, request, phase):
    case = validate_request(request, phase)["caseId"]
    if case == "O17":
        return validate_observations(result, request, phase, validate_request, _EXTRA[case] | {"verified", "quiet",
                                     "privateState"}, {"controllerId", "operationId", "runtimeId"})
    flags = {"verified", "privateState", "quiet", "ready", "savedState"} | _EXTRA[case]
    ids = {"controllerId", "operationId", "jobId"}
    if case not in ("I06", "I07"):
        flags.add("recovered")
        ids.add("originControllerId")
    return validate_observations(result, request, phase, validate_request, flags, ids)


def validate_observations(result, request, phase, validator, flags, ids):
    require(isinstance(result, dict) and result.keys() == _REQUEST | _RESULT, "Linux result schema differs")
    require(validator({key: result[key] for key in _REQUEST}, phase) == request
            and result["phase"] == phase and result["observedBootId"] == request["bootId"]
            and _digest(result["evidenceSha256"]), "Uncorrelated Linux result")
    data = result["observations"]
    require(isinstance(data, dict), "Linux observations missing")
    if result["status"] in ("failed", "unknown"):
        require(not data, "Non-passing result cannot claim assertions")
        return result
    require(result["status"] == "passed" and data.keys() == flags | ids
            and all(data[key] is True for key in flags), "Incomplete Linux evidence")
    require(len({uuid4(data[key]) for key in ids}) == len(ids), "Reused Linux operation identity")
    return result


def _pairs(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "Duplicate Linux evidence key")
    return value


def read_json(path, limit=262144):
    require(path.lstat().st_size <= limit, "Linux input too large")
    return json.loads(path.read_bytes(), object_pairs_hook=_pairs)


def _root_path(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, "Unsafe Linux stage")
    if not directory:
        require(info.st_nlink == 1 and 0 < info.st_size <= 1024 ** 3, "Unsafe Linux staged file")


def verify_stage(stage: Path, phase):
    return verify_pair(stage, phase, validate_request, PAYLOAD)


def verify_pair(stage: Path, phase, validator, payload):
    """Bind the complete stage to its source snapshot and admitted native package pair."""
    for directory in (stage, *stage.parents):
        _root_path(directory, True)
    index = stage / "stage-manifest.json"
    _root_path(index)
    manifest = read_json(index)
    require(manifest.keys() == {"schemaVersion", "files"} and type(manifest["schemaVersion"]) is int
            and manifest["schemaVersion"] == 1 and isinstance(manifest["files"], dict), "Linux stage schema")
    files = {}
    for path in stage.rglob("*"):
        if path == index:
            continue
        if path.is_dir():
            _root_path(path, True)
            continue
        _root_path(path)
        with path.open("rb") as stream:
            files[path.relative_to(stage).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    require(files == manifest["files"], "Linux stage changed")
    request = validator(read_json(stage / "request.json"), phase)
    require(request["correlationId"] == stage.name, "Wrong Linux job directory")
    snapshot = read_json(stage / "fixture/snapshot.json", 16 * 1024 ** 2)
    receipt = read_json(stage / "fixture/fixture-receipt.json")
    fingerprint = hashlib.sha256(json.dumps(snapshot["files"], ensure_ascii=False, sort_keys=True,
                                            separators=(",", ":")).encode()).hexdigest()
    require(snapshot["sourceHead"] == request["sourceSha"]
            and fingerprint == snapshot["sourceFingerprint"] == receipt["sourceFingerprint"]
            and receipt["testOnly"] is True and receipt["productionTrustChanged"] is False
            and receipt["architecture"] == "x86_64", "Wrong Linux package origin")
    sources = {row["path"]: row.get("sha256") for row in snapshot["files"]}
    expected = {"request.json", "fixture/snapshot.json", "fixture/fixture-receipt.json"}
    for name in payload:
        relative = "source/" + name
        require(relative in files and sources.get(name) == files[relative], "Linux driver differs from snapshot")
        expected.add(relative)
    base, target = receipt["builds"]
    require(_digest(base["codeFingerprint"]) and base["codeFingerprint"] == target["codeFingerprint"]
            and base["buildNumber"] < target["buildNumber"] and target["assets"] == receipt["manifest"]["assets"],
            "Linux build mismatch")
    for label, build in (("base", base), ("target", target)):
        asset, = [a for a in build["assets"] if a["packageType"] == request["family"]]
        version = build["version"]
        name = (f"vpn-control-{version}-1.x86_64.rpm" if request["family"] == "rpm"
                else f"vpn-control_{version}-1_amd64.deb")
        relative = f"fixture/packages/{label}/{name}"
        require(build["sourceFingerprint"] == fingerprint and build["label"] == label
                and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", build["version"])
                and asset["displayVersion"] == build["version"] and asset["fileName"] == name
                and asset["architecture"] == "x86_64" and asset["platform"] == "linux"
                and relative in files and files[relative] == request[label + "Sha256"] == asset["sha256"]
                and asset["sizeBytes"] == (stage / relative).stat().st_size
                and not (stage / relative).stat().st_mode & 0o222, "Linux package metadata mismatch")
        expected.add(relative)
    require(set(files) == expected, "Unexpected Linux stage files")
    return request, receipt
