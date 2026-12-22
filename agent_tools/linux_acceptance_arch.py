"""Closed Arch acceptance inputs and receipts, shared by direct and managed callers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
import uuid


CASES = ("I13", "I15", "I14", "O07", "O13")
PACKAGES = (
    "libcap", "desktop-file-utils", "hicolor-icon-theme", "e2fsprogs", "polkit",
    "python", "python-xlib", "i3-wm", "i3status", "xorg-server", "xorg-xprop",
    "xorg-xwininfo", "xorg-xrandr", "xorg-xauth", "xorg-xset", "xdotool", "imagemagick",
    "lightdm", "lightdm-gtk-greeter", "mesa", "ttf-dejavu", "noto-fonts", "libxtst",
    "libxrender", "libxi", "alsa-lib", "gtk3", "jre17-openjdk-headless", "tar", "gzip",
    "gawk", "procps-ng", "iproute2", "curl", "sudo", "fontconfig", "libxinerama",
    "libxrandr", "xorg-xdpyinfo", "xterm", "openssl",
)
PAYLOAD = (
    "agent_tools/linux_acceptance_arch.py",
    "agent_tools/linux_deb_arch_rollback.py",
    "scripts/arch_install.sh",
    "scripts/install_arch_desktop_update.sh",
    "scripts/arch_public_update.py",
    "scripts/rpm_public_update.py",
    "scripts/fixture_environment.py",
    "scripts/macos_packaging_jdk_preflight.py",
    "scripts/prepare_desktop_update_fixture.py",
    "scripts/linux_fixture_auth.py",
    "scripts/test_linux_public_install.py",
    "scripts/integration/linux_acceptance_common.py",
    "scripts/integration/linux_acceptance_arch.py",
    "scripts/integration/linux_acceptance_arch_gui.py",
    "scripts/integration/linux_acceptance_traffic.py",
)
_REQUEST = {"schemaVersion", "correlationId", "caseId", "deploymentId", "bootId", "sourceSha",
            "route", "family", "baseSha256", "targetSha256", "runtimeSha256"}
_RESULT = {"phase", "observedBootId", "status", "observations", "evidenceSha256"}
_FLAGS = {
    "I13": {"installedBase", "headless", "gui", "tray", "proxyTraffic", "tunTraffic"},
    "I14": {"installedTarget", "waiterLoss", "singleDownload", "ready", "authorized", "recovered", "savedState"},
    "I15": {"restoredBase", "inodeTrace", "attributes", "ready", "authorized", "recovered", "savedState",
            "headless", "gui", "tray", "proxyTraffic", "tunTraffic"},
    "O07": {"activation", "tray", "detach", "reopen", "refusedHide", "continuousTraffic"},
    "before-reboot": {"xdg", "i3", "unrelatedPreserved"},
    "after-reboot": {"oneLaunch", "tray", "removed", "unrelatedPreserved"},
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def uuid4(value):
    require(isinstance(value, str) and str(uuid.UUID(value, version=4)) == value, "Invalid Arch UUID4")
    return value


def _digest(value, size=64):
    return isinstance(value, str) and len(value) == size and re.fullmatch("[0-9a-f]+", value)


def validate_request(request, phase):
    require(isinstance(request, dict) and request.keys() == _REQUEST and type(request["schemaVersion"]) is int
            and request["schemaVersion"] == 1 and request["family"] == "arch", "Arch request schema differs")
    for key in ("correlationId", "deploymentId", "bootId"):
        uuid4(request[key])
    require(request["route"] in ("direct", "mcp") and request["caseId"] in CASES, "Arch route differs")
    phases = ("before-reboot", "after-reboot") if request["caseId"] == "O13" else ("run",)
    require(phase in phases, "Arch phase differs")
    require(_digest(request["sourceSha"], 40)
            and all(_digest(request[key]) for key in ("baseSha256", "targetSha256", "runtimeSha256"))
            and request["baseSha256"] != request["targetSha256"], "Arch source or package hashes differ")
    return request


def validate_result(result, request, phase):
    validate_request(request, phase)
    require(isinstance(result, dict) and result.keys() == _REQUEST | _RESULT, "Arch result schema differs")
    origin = {key: result[key] for key in _REQUEST}
    require(validate_request(origin, phase) == request and result["phase"] == phase, "Arch receipt identity differs")
    require((uuid4(result["observedBootId"]) != request["bootId"]) == (phase == "after-reboot")
            and _digest(result["evidenceSha256"]), "Arch boot or evidence digest differs")
    expected = "reboot_required" if phase == "before-reboot" else "passed"
    data = result["observations"]
    require(isinstance(data, dict), "Arch observations missing")
    if result["status"] in ("failed", "unknown"):
        require(not data, "Arch nonterminal or failed receipt claims success")
        return result
    require(result["status"] == expected, "Arch status differs")
    case = request["caseId"]
    flags = _FLAGS[phase if case == "O13" else case] | {"tree", "privateState", "quiet"}
    identifiers = {"controllerId"}
    if case in ("I14", "I15"):
        identifiers.update(("jobId", "operationId", "originControllerId"))
    require(data.keys() == flags | identifiers and all(data[name] is True for name in flags),
            "Arch observations incomplete")
    require(len({uuid4(data[name]) for name in identifiers}) == len(identifiers), "Arch controller identity reused")
    return result


def _pairs(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "Duplicate Arch JSON key")
    return value


def read_json(path, limit=262144):
    require(path.lstat().st_size <= limit, "Arch receipt too large")
    return json.loads(path.read_bytes(), object_pairs_hook=_pairs)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def root_path(path: Path, *, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    require(expected(info.st_mode) and not info.st_mode & 0o022 and info.st_uid == 0,
            "Arch stage ownership or type differs")
    if not directory:
        require(info.st_nlink == 1 and 0 < info.st_size <= 1024 ** 3, "Arch file size or links differ")


def verify_stage(stage, phase):
    """Recheck every source file and package against the sealed, exact build."""
    for parent in (stage, *stage.parents):
        root_path(parent, directory=True)
    manifest = stage / "stage-manifest.json"
    root_path(manifest)
    index = read_json(manifest)
    require(set(index) == {"schemaVersion", "files"} and type(index["schemaVersion"]) is int and index["schemaVersion"] == 1
            and isinstance(index["files"], dict), "Arch manifest schema differs")
    files = index["files"]
    paths = set()
    for path in stage.rglob("*"):
        if path == manifest:
            continue
        if path.is_dir():
            root_path(path, directory=True)
            continue
        root_path(path)
        name = path.relative_to(stage).as_posix()
        require(name in files and sha256(path) == files[name], "Arch staged bytes differ")
        paths.add(name)
    require(paths == set(files), "Arch manifest and staged inventory differ")
    request = validate_request(read_json(stage / "request.json"), phase)
    require(request["correlationId"] == stage.name, "Arch request directory differs")
    fixture = stage / "fixture"
    receipt = read_json(fixture / "fixture-receipt.json")
    snapshot = read_json(fixture / "snapshot.json", 16 * 1024 ** 2)
    fingerprint = hashlib.sha256(json.dumps(snapshot["files"], sort_keys=True, ensure_ascii=False,
                                            separators=(",", ":")).encode()).hexdigest()
    require(snapshot["schemaVersion"] == receipt["schemaVersion"] == 1
            and snapshot["sourceHead"] == request["sourceSha"]
            and receipt["sourceFingerprint"] == snapshot["sourceFingerprint"] == fingerprint
            and receipt["testOnly"] is True and receipt["productionTrustChanged"] is False
            and receipt["architecture"] == "x86_64", "Arch package source differs")
    sources = {entry["path"]: entry.get("sha256") for entry in snapshot["files"]}
    expected = {"request.json", "fixture/fixture-receipt.json", "fixture/snapshot.json"}
    for source in PAYLOAD:
        name = "source/" + source
        require(name in paths and sources.get(source) == files[name], "Arch driver not in frozen source")
        expected.add(name)
    base, target = receipt["builds"]
    require(base["codeFingerprint"] == target["codeFingerprint"] and _digest(base["codeFingerprint"])
            and base["buildNumber"] < target["buildNumber"] and target["assets"] == receipt["manifest"]["assets"],
            "Arch package pair differs")
    for build, label in ((base, "base"), (target, "target")):
        asset, = build["assets"]
        name = "fixture/packages/" + label + "/" + asset["fileName"]
        require(build["sourceFingerprint"] == fingerprint and build["label"] == label
                and asset["fileName"] == f"vpn-control-arch-x86_64-{build['version']}.tar.gz"
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", build["version"])
                and asset["packageType"] == "arch-bundle" and asset["displayVersion"] == build["version"]
                and asset["platform"] == "linux" and asset["architecture"] == "x86_64"
                and name in paths and asset["sha256"] == files[name] == request[label + "Sha256"]
                and asset["sizeBytes"] == (stage / name).stat().st_size and not (stage / name).stat().st_mode & 0o222,
                "Arch asset identity differs")
        expected.add(name)
    require(paths == expected, "Unexpected files in Arch stage")
    return request, receipt
