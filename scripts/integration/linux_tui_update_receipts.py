"""Offline review of one admitted Linux public updater transfer.

The caller supplies immutable admission, driver and package pins separately from
the collected archive. Never derive them from the members under review. This
reader runs no guest commands, extracts no files, and never opens an installer
transcript. The protected outcome is the pinned harness's recorded observation.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import stat
import tarfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

_METHODS = ("keyboard", "mixed", "mouse")
_LAUNCHER = "/opt/vpn-control/bin/vpn-control"
_DRIVERS = {"acceptance", "guest", "input", "install", "scenarios", "terminal", "xterm"}
_GROUPS = ("case-update-pty", "case-update-xterm", "case-install-pty")
_SHA = re.compile("[0-9a-f]{64}")
_UUID = re.compile("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_VERSION = re.compile(r"(?:[1-9]|1[0-9])(?:\.(?:[0-9]|1[0-9])){2}")
_MIB = 1024 * 1024


@dataclass(frozen=True)
class UpdatePins:
    """Keep preparation request and intent, observed exits and command texts private.

    The admission and artifact registry pin the intent, preparation request,
    runner inputs and independent fixture verification. The collector supplies
    the archive hash and command results after the one authorized installation.
    """

    boot: str
    request: dict
    intent: bytes
    intent_sha256: str
    verified_boot: str
    commands: dict[str, str]
    exits: dict[str, int]  # prepare, each case-* command, collect
    inputs: dict[str, str]  # guest absolute path -> SHA-256 from the staged inputs
    fixture_receipt: bytes
    fixture_verification: bytes
    verification_sha256: str
    target_version: str
    install_method: str
    archive_sha256: str


class UpdateEvidenceError(ValueError):
    """Only fixed messages may leave the verifier."""


def _need(condition, reason):
    if not condition:
        raise UpdateEvidenceError(reason)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _positive(value):
    return type(value) is int and value > 0


def _uuid(value):
    return isinstance(value, str) and _UUID.fullmatch(value) and value != "00000000-0000-0000-0000-000000000000"


def _object(data):
    def unique(pairs):
        result = dict(pairs)
        _need(len(pairs) == len(result), "Repeated JSON field")
        return result

    def invalid_number(_):
        raise UpdateEvidenceError("Invalid JSON number")

    result = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
    _need(isinstance(result, dict), "Receipt must be a JSON object")
    return result


def _groups(method):
    _need(method in _METHODS, "Explicit installation method required")
    yield _GROUPS[0], tuple(f"pty-{m}-update" for m in _METHODS)
    yield _GROUPS[1], tuple(f"xterm-{m}-update" for m in _METHODS)
    yield _GROUPS[2], (f"pty-{method}-install",)


def inventory(method: str) -> dict[str, int]:
    """The complete transfer whitelist with maximum bytes per member."""
    files = {}
    for folder, cases in _groups(method):
        files[f"{folder}/inputs.json"] = 8192
        for case in cases:
            root = f"{folder}/{case}/"
            files[root + "events.jsonl"] = 65536
            for name in ("before", "after", "size"):
                files[root + "tty-1/" + name] = 512
            if case.startswith("xterm-"):
                files[root + "tty-1/output.ansi"] = 4 * _MIB
                files[root + "tty-1/xterm.log"] = 65536
                files[root + "Xvfb.log"] = 65536
    return files


def _archive(path, pins):
    expected = inventory(pins.install_method)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 8 * _MIB, "Invalid archive file")
        compressed = stream.read(info.st_size + 1)
    _need(len(compressed) == info.st_size and _sha(compressed) == pins.archive_sha256,
          "Archive identity mismatch")
    decoder = zlib.decompressobj(zlib.MAX_WBITS | 16)
    data = decoder.decompress(compressed, 16 * _MIB + 1)
    _need(len(data) <= 16 * _MIB and decoder.eof and not decoder.unused_data, "Invalid compressed transfer")
    members = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            name = member.name
            _need(name in expected and name not in members and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                  and member.sparse is None and not member.linkname and 0 <= member.size <= expected[name],
                  "Unexpected, repeated or invalid archive member")
            _need(not (set(member.pax_headers) - {"mtime"}), "Unexpected archive metadata")
            members[name] = data[member.offset_data:member.offset_data + member.size]
            _need(len(members[name]) == member.size, "Truncated member")
        tail = memoryview(data)[archive.offset:]
        _need(len(tail) >= 1024 and len(data) % 512 == 0 and not any(tail), "Invalid archive terminator")
    _need(members.keys() == expected.keys(), "Incomplete transfer")
    return members


def _admission(pins):
    request = pins.request
    _need(_uuid(pins.boot) and pins.verified_boot == pins.boot and _uuid(request["correlationId"])
          and request["correlationId"] != pins.boot,
          "Invalid guest boot or preparation identity")
    distro = request["distribution"]
    _need(distro in ("ubuntu", "fedora", "arch") and request["guestRole"] == distro + "-update"
          and request["profile"] == "package-update" and _positive(request["guestPort"])
          and request["guestPort"] <= 65535, "Invalid preparation role")
    artifacts = request["artifactIds"]
    _need(set(artifacts) == {"basePackage", "targetPackage", "fixtureReceipt", "bundleManifest"}
          and all(re.fullmatch(r"sha256-[a-f0-9]{64}", digest) for digest in artifacts.values())
          and artifacts["basePackage"] != artifacts["targetPackage"], "Invalid package identities")
    _need(re.fullmatch("[0-9a-f]{40}", request["sourceSha"]) and _VERSION.fullmatch(pins.target_version),
          "Invalid source or version")
    _need(len(pins.intent) <= 8192 and _sha(pins.intent) == pins.intent_sha256, "Admission intent changed")
    intent = _object(pins.intent)
    # The first pinned Ubuntu intent predates the additional one-shot metadata.
    original = {"boot", "command", "identity", "admitted", "transfer", "length", "observer"}
    if set(intent) != original:
        _need(set(intent) == original | {"qemu", "admissionSha256", "replayAllowed"},
              "Unexpected admission metadata")
        _need(intent["replayAllowed"] is False and _SHA.fullmatch(intent["admissionSha256"])
              and _positive(intent["qemu"]["pid"]) and _positive(intent["qemu"]["startTicks"]),
              "Missing one-shot admission identity")
    _need(intent["boot"] == pins.boot and intent["identity"] == request
          and _positive(intent["admitted"]) and _positive(intent["observer"]) and _positive(intent["length"])
          and _SHA.fullmatch(intent["command"]) and _SHA.fullmatch(intent["transfer"]), "Preparation intent mismatch")
    _need(set(pins.exits) == {"prepare", "collect", *_GROUPS}
          and all(type(code) is int and code == 0 for code in pins.exits.values()), "Unsuccessful or missing exit")
    return intent


def _pair(pins):
    request = pins.request
    artifacts = request["artifactIds"]
    _need(len(pins.fixture_receipt) <= 65536 and len(pins.fixture_verification) <= 8192
          and artifacts["fixtureReceipt"] == "sha256-" + _sha(pins.fixture_receipt)
          and pins.verification_sha256 == _sha(pins.fixture_verification), "Unpinned package pair")
    receipt = _object(pins.fixture_receipt)
    verified = _object(pins.fixture_verification)
    source = verified["sourceFingerprint"]
    _need(receipt["testOnly"] is True and verified["testOnly"] is True
          and receipt["productionTrustChanged"] is False and _uuid(verified["correlationId"])
          and verified["sourceHead"] == request["sourceSha"] and _SHA.fullmatch(source)
          and receipt["sourceFingerprint"] == source and _SHA.fullmatch(verified["codeFingerprint"]),
          "Different source or fixture trust")
    base, target = receipt["builds"]
    manifest = receipt["manifest"]
    _need(all(type(doc["schemaVersion"]) is int and doc["schemaVersion"] == 1
              for doc in (receipt, verified, manifest)) and verified["targetVersion"] == pins.target_version
          and _VERSION.fullmatch(verified["baseVersion"]) and verified["baseVersion"] != pins.target_version
          and manifest["assets"] == target["assets"]
          and _positive(base["buildNumber"]) and _positive(target["buildNumber"])
          and base["buildNumber"] < target["buildNumber"] == manifest["buildNumber"],
          "Unexpected package versions or manifest")
    kind = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch-bundle"}[request["distribution"]]
    for build, label in ((base, "base"), (target, "target")):
        _need(build["label"] == label and build["version"] == verified[label + "Version"]
              and build["codeFingerprint"] == verified["codeFingerprint"]
              and build["sourceFingerprint"] == source and _SHA.fullmatch(build["mainJarSha256"])
              and re.fullmatch(r"lib/app/desktopApp-[A-Za-z0-9._-]+\.jar", build["mainJar"]),
              "Unrelated fixture build")
        assets = build["assets"]
        kinds = {asset["packageType"] for asset in assets}
        _need(len(assets) == 3 and kinds == {"arch-bundle", "deb", "rpm"}, "Unexpected asset inventory")
        for asset in assets:
            _need(asset["platform"] == "linux" and asset["architecture"] == receipt["architecture"] == "x86_64"
                  and asset["displayVersion"] == build["version"] and _positive(asset["sizeBytes"])
                  and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", asset["fileName"])
                  and _SHA.fullmatch(asset["sha256"]), "Invalid package metadata")
            if asset["packageType"] == kind:
                _need("sha256-" + asset["sha256"] == artifacts[label + "Package"], "Wrong admitted package")
            if asset["packageType"] == "rpm":
                _need(asset["sha256"] == verified[label + "RpmSha256"], "Different verified RPM")
    _need(pins.inputs["/opt/vpn-control/" + base["mainJar"]] == base["mainJarSha256"],
          "Installed base JAR mismatch")
    return verified


def _commands(pins, target):
    _need(len(pins.inputs) == 9 and _LAUNCHER in pins.inputs
          and all(_SHA.fullmatch(v) for v in pins.inputs.values()), "Missing pinned inputs")
    jars = {path for path in pins.inputs if re.fullmatch(
        r"/opt/vpn-control/lib/app/desktopApp-[A-Za-z0-9._-]+\.jar", path)}
    scripts = set(pins.inputs) - jars - {_LAUNCHER}
    script = next(path for path in scripts if path.endswith("/linux_tui_acceptance.py"))
    root = str(PurePosixPath(script).parent)
    _need(len(jars) == 1 and re.fullmatch(r"/opt/tui-drivers-[A-Za-z0-9_-]+/scripts", root)
          and scripts == {f"{root}/linux_tui_{name}.py" for name in _DRIVERS}, "Unexpected staged inputs")
    _need(set(pins.commands) == set(_GROUPS), "Command inventory mismatch")
    for folder, command in pins.commands.items():
        _need(0 < len(command) <= 16384, "Invalid command length")
        argv = shlex.split(command)
        _, task, terminal = folder.split("-")
        stage = "/var/lib/vpn-control-parity/" + pins.request["guestRole"]
        method = "all" if task == "update" else pins.install_method
        expected = [script, "--tier", "guest", "--launcher", _LAUNCHER, "--guest-boot-id", pins.boot,
                    "--method", method, "--terminal", terminal, "--guest-case", task, "--evidence",
                    f"/home/vpnfixture/{folder}", "--update-stage", stage, "--target-version", pins.target_version,
                    "--target-sha256", target]
        if task == "install":
            expected.append("--allow-install")
        _need(command.count(script) == 1 and argv[argv.index(script):] == expected
              and argv.count("--allow-install") == int(task == "install"), "Command binding mismatch")


def _terminal(files, root, version, xterm):
    tty = root + "tty-1/"
    before = files[tty + "before"]
    _need(before == files[tty + "after"] and re.fullmatch(rb"[0-9a-f]{1,8}(?::[0-9a-f]{1,8}){35}\n", before),
          "Invalid or changed shell settings")
    _need(files[tty + "size"] == b"38 120\n", "Unexpected terminal geometry")
    if not xterm:
        return
    # Only update/dismiss has an Xterm transcript. No installation transcript is admitted.
    output = files[tty + "output.ansi"]
    _need(all(output.count(marker) == 1 for marker in
              (b"\x1b[?1049h", b"\x1b[?1049l", b"\x1b[?1006h", b"\x1b[?1006l", b"SHELL_READY=0")),
          "Unexpected terminal session count")
    position = 0
    for marker in (b"\x1b[?1049h", b"\x1b[?1006h", b"Check for updates", version.encode(), b"Download update",
                   b"Cancel", b"Check for updates", b"Download update", b"Install update", b"Confirm",
                   b"Dismiss update", b"\x1b[?1006l", b"\x1b[?1049l", b"SHELL_READY=0"):
        index = output.find(marker, position)
        _need(index >= 0, "Incomplete Xterm lifecycle")
        position = index + len(marker)
    returned = output[output.index(b"\x1b[?1049l"):]
    _need(b"\x1b[<" not in returned and b"^[[<" not in returned, "Pointer event reached the restored shell")


class _Journal:
    """Consume the exact workflow, including the read that resolves each mutation."""

    def __init__(self, data, method, ids, after):
        lines = data.splitlines()
        _need(0 < len(lines) <= 256 and data.endswith(b"\n"), "Invalid journal size")
        self.rows = [_object(line) for line in lines]
        self.method = method
        self.ids = ids
        self.time = after
        self.index = self.queries = self.actions = 0
        self.counts = {}
        self.controller = None
        self.revision = None

    def take(self, event, fields=""):
        row = self.rows[self.index]
        self.index += 1
        _need(row["event"] == event and set(row) == {"time", "event", *fields.split()},
              "Unexpected event or journal fields")
        _need(type(row["time"]) is int and row["time"] > self.time, "Non-causal event time")
        self.time = row["time"]
        return row

    def fresh(self, value):
        _need(_uuid(value) and value not in self.ids, "Repeated or invalid identity")
        self.ids.add(value)
        return value

    def action(self, label, *, shortcut=None):
        _need(self.take("action", "target")["target"] == label, "Unexpected interactive action")
        self.actions += 1
        by_mouse = self.method == "mouse" or (self.method == "mixed" and self.actions % 2 == 0)
        if by_mouse:
            mouse = self.take("mouse", "button point repeat")
            x, y = mouse["point"]
            _need(_positive(x) and _positive(y) and x <= 120 and y <= 38
                  and _positive(mouse["button"]) and mouse["button"] == 1
                  and _positive(mouse["repeat"]) and mouse["repeat"] == 1, "Invalid pointer action")
            self.counts["mouse"] = self.counts.get("mouse", 0) + 1
        else:
            # Pilot.focus can succeed after at most 149 Tabs. Shortcuts bypass focus traversal.
            keys = []
            while self.rows[self.index]["event"] == "key":
                keys.append(self.take("key", "key")["key"])
            if shortcut:
                _need(keys == [shortcut], "Unexpected keyboard shortcut")
            else:
                _need(1 <= len(keys) <= 150 and keys[-1] == "Return" and all(k == "Tab" for k in keys[:-1]),
                      "Invalid keyboard navigation")
            self.counts["keys"] = self.counts.get("keys", 0) + len(keys)

    def cli(self, *args, operation=None, cancelled=False, successor=False):
        command = self.take("cli", "command status stderrSha256 stdoutSha256")
        reply = self.take("reply", "controllerId requestId code final configurationRevision operationId")
        self.queries += 1
        if successor:
            self.controller = self.fresh(reply["controllerId"])
            self.revision = None
        expected = ["--json", "--controller-id", self.controller, *args]
        _need(command["command"] == expected and reply["controllerId"] == self.controller,
              "CLI query or controller mismatch")
        _need(type(command["status"]) is int and command["status"] == (130 if cancelled else 0)
              and command["stderrSha256"] == _sha(b"") and _SHA.fullmatch(command["stdoutSha256"])
              and command["stdoutSha256"] != _sha(b""), "Unsuccessful or invalid CLI receipt")
        revision = reply["configurationRevision"]
        _need(type(revision) is int and revision >= 0 and self.revision in (None, revision),
              "Unexpected workspace revision")
        self.revision = revision
        self.fresh(reply["requestId"])
        if args[-1] == "quit":
            operation = self.fresh(reply["operationId"])
        _need(reply["final"] is True and reply["operationId"] == operation
              and reply["code"] == ("CANCELLED" if cancelled else "OK"), "CLI result mismatch")

    def start(self, pins, task, source, target):
        guest = self.take("guest", "boot case")
        fixture = self.take("update-fixture", "correlation source target digest")
        _need(guest["boot"] == pins.boot and guest["case"] == task
              and fixture["correlation"] == pins.request["correlationId"]
              and fixture["source"] == source and fixture["digest"] == target
              and fixture["target"] == pins.target_version, "Wrong guest or package fixture")
        opened = self.take("open", "client pid")
        attached = self.take("attached", "client controller")
        _need(opened["client"] == attached["client"] == "tty-1" and _positive(opened["pid"]), "Invalid frontend")
        self.controller = self.fresh(attached["controller"])
        self.cli("status")
        self.action("Update")
        self.download()

    def download(self):
        self.action("Check for updates")
        self.cli("updates", "status")
        self.action("Download update")
        self.cli("updates", "status")

    def cancel_and_dismiss(self):
        self.cli("operations", "list")
        self.action("Cancel")
        op = self.fresh(self.rows[self.index]["command"][-1])
        self.cli("operations", "wait", op, operation=op, cancelled=True)
        self.cli("updates", "status")
        self.download()
        self.action("Install update")
        self.action("Cancel", shortcut="Escape")
        self.cli("updates", "status")
        self.action("Dismiss update")
        self.cli("updates", "status")
        self.cli("operations", "list")
        self.action("Close", shortcut="Escape")
        self.action("Exit", shortcut="q")
        return {"cancelledOperation": op}

    def install(self):
        self.action("Install update")
        self.action("Confirm")
        self.cli("updates", "status")
        claim = self.take("install-binding", "controllerId requestId operationId jobId version workspaceKey")
        _need(claim["controllerId"] == self.controller and _positive(claim["version"])
              and claim["version"] == 1 and _SHA.fullmatch(claim["workspaceKey"]), "Invalid install binding")
        request = self.fresh(claim["requestId"])
        op = self.fresh(claim["operationId"])
        job = self.fresh(claim["jobId"])
        authorization = self.take("native-authorized-input", "identitySelected")
        _need(type(authorization["identitySelected"]) is bool, "Invalid native input observation")
        outcome = self.take("protected", "job phase code")
        _need(outcome["job"] == job and outcome["phase"] == "SUCCEEDED" and outcome["code"] == "OK",
              "Missing successful protected outcome")
        self.cli("operations", "status", op, operation=op, successor=True)
        replacement = self.take("replacement", "controller job operation")
        _need(replacement["controller"] == self.controller and replacement["job"] == job
              and replacement["operation"] == op, "Replacement did not recover the bound installation")
        self.cli("status")
        return {"request": request, "operation": op, "job": job, "replacement": self.controller,
                "protected": {"phase": outcome["phase"], "code": outcome["code"]}}

    def finish(self):
        counts = self.take("input-counts", " ".join(self.counts))
        _need(all(_positive(counts[k]) and counts[k] == v for k, v in self.counts.items()),
              "Input totals do not match actions")
        _need(self.take("restored", "client")["client"] == "tty-1", "Shell was not restored")
        self.cli("status")
        retiring = self.take("retiring", "controller pid startTicks")
        _need(retiring["controller"] == self.controller and _positive(retiring["pid"])
              and _positive(retiring["startTicks"]), "Wrong retiring owner")
        self.cli("--if-revision", str(self.revision), "quit")
        _need(self.take("closed", "controller")["controller"] == self.controller, "Wrong closed owner")
        self.take("passed")
        _need(self.index == len(self.rows), "Trailing activity")
        return {"keys": self.counts.get("keys", 0), "mouse": self.counts.get("mouse", 0),
                "actions": self.actions, "queries": self.queries, "restored": True}


def verify_update(archive: Path, pins: UpdatePins) -> dict:
    """Verify all seven cases or raise UpdateEvidenceError without returning partial evidence."""
    try:
        intent = _admission(pins)
        pair = _pair(pins)
        request = pins.request
        target = request["artifactIds"]["targetPackage"].removeprefix("sha256-")
        _commands(pins, target)
        files = _archive(archive, pins)
        ids = {pins.boot, request["correlationId"]}
        after = intent["admitted"]
        cases = {}
        for folder, names in _groups(pins.install_method):
            _need(_object(files[folder + "/inputs.json"]) == pins.inputs, "Runner input mismatch")
            for name in names:
                terminal, method, task = name.split("-")
                root = folder + "/" + name + "/"
                _terminal(files, root, pins.target_version, terminal == "xterm")
                events = _Journal(files[root + "events.jsonl"], method, ids, after)
                events.start(pins, task, pair["sourceFingerprint"], target)
                case = {"controller": events.controller}
                case.update(events.install() if task == "install" else events.cancel_and_dismiss())
                case.update(events.finish())
                cases[name] = case
                after = events.time
        return {
            "distribution": request["distribution"], "source": request["sourceSha"], "boot": pins.boot,
            "correlation": request["correlationId"], "artifacts": request["artifactIds"].copy(),
            "fixtureSourceSha256": pair["sourceFingerprint"], "fixtureCorrelation": pair["correlationId"],
            "verificationSha256": pins.verification_sha256, "baseVersion": pair["baseVersion"],
            "targetVersion": pins.target_version,
            "intentSha256": pins.intent_sha256, "transferSha256": intent["transfer"],
            "commandSha256": {name: _sha(text.encode()) for name, text in pins.commands.items()},
            "archiveSha256": pins.archive_sha256, "members": {path: _sha(data) for path, data in files.items()},
            "cases": cases,
        }
    except UpdateEvidenceError:
        raise
    except (OSError, EOFError, ValueError, TypeError, LookupError, AttributeError, StopIteration,
            OverflowError, RecursionError, tarfile.TarError, zlib.error):
        raise UpdateEvidenceError("Malformed update evidence") from None
