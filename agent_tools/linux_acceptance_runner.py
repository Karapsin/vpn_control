"""Run one closed Linux case. All endpoint and package identities are derived locally."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re

from . import linux_acceptance_cases as cases
from . import linux_acceptance_guest as guest
from . import linux_acceptance_stage as stage
from . import linux_acceptance_suite as suite
from . import linux_acceptance_transport as transport
from .linux_acceptance_stage import require
from .linux_acceptance_transport import journal, private
from scripts.integration.linux_acceptance_common import canonical, evidence_digest
from scripts.integration import linux_acceptance_transfer as wire


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def identity(repo, frozen, intent):
    key = intent["caseId"]
    sha = frozen["build"]["sourceSha"]
    role = intent["role"]
    if key == "S01":
        require(role == "host" and intent["deploymentId"] == frozen["build"]["correlationId"],
                "Wrong desktop suite reservation")
        return dict(deploymentId=intent["deploymentId"], hostBootId=guest.host_boot(),
                    distribution="host", sourceSha=sha, role=role)
    require(re.fullmatch("[a-z][a-z0-9]{0,31}", role) and role != "host", "Invalid Linux role")
    directory = (repo / frozen["job"]).parent / role
    deployment = guest.qualify(repo, directory, sha)
    require(deployment["deploymentId"] == intent["deploymentId"]
            and deployment["distribution"] == cases.GUESTS[cases.resolve(key).family],
            "Mismatched Linux deployment")
    return deployment


def _bundle(selected, suite_folder, request):
    bundle = suite_folder / "pty"
    cases.terminal.verify_bundle(bundle, request)
    for child in sorted(bundle.iterdir()):
        name = "fixture/suite/" + stage.path_name(child.name)
        require(name not in selected and (child.name == "classpath.json" or child.suffix == ".jar"),
                "Unexpected terminal input")
        selected[name] = child, stage.inspect_file(child)[0]


def _installed_input(link, job, frozen, request):
    """Restore only a previously verified installation of this same pair on the idle guest.

    The clean install and Arch rollback cases need the original package state.
    The installed driver independently checks the selected package before use.
    """
    family, key = request["family"], request["caseId"]
    if family == "arch" or key in ("I01", "I05", "S02"):
        return
    variant = "base" if family == "rpm" or key in cases.deb_update.CASES else "target"
    receipt = job / "default/fixture-receipt.json"
    proof, data = stage.inspect_file(receipt, 1 << 20, retain=True)
    require(proof == frozen["files"]["default/fixture-receipt.json"], "Changed package receipt")
    builds = {item["label"]: item for item in stage.decode(data)["builds"]}
    require(builds.keys() == {"base", "target"}, "Bad package pair")
    rpm = family == "rpm"
    query = (["/usr/bin/rpm", "-q", "--qf", "%{VERSION}", "vpn-control"] if rpm else
             ["/usr/bin/dpkg-query", "-W", "-f=${Version}", "vpn-control"])
    version = link._text("installed-version", query)
    labels = [label for label, row in builds.items() if version == row["version"] + ("" if rpm else "-1")]
    require(len(labels) == 1, "Replacement outside the Linux pair")
    installed = builds[labels[0]]
    main = "/opt/vpn-control/" + stage.path_name(installed["mainJar"])
    require(link._text("installed-main", ["/usr/bin/sha256sum", main]) == installed["mainJarSha256"] + "  " + main,
            "Unrelated installed image")
    if labels[0] == variant:
        return
    link._command("no-owner", ["/usr/bin/pgrep", "-x",
                  "vpn-control|sing-box|linux-install.*|pkexec|pkttyagent|rpm|dnf5?|dpkg|apt|apt-get"], allowed=(1,))
    require(not link._text("no-tun", ["/usr/sbin/ip", "-o", "link", "show", "type", "tun"]),
            "Existing tunnel on guest")
    check = ["/usr/bin/rpm", "-V"] if rpm else ["/usr/bin/dpkg", "--verify"]
    require(not link._text("installed-files", [*check, "vpn-control"]), "Unverified prior installed image")
    selected = frozen["families"][family][variant]
    path = str(cases.STAGE / request["correlationId"] / "fixture/packages" / variant / stage.path_name(selected["name"]))
    require(link._text("package-bytes", ["/usr/bin/sha256sum", path]) == request[variant + "Sha256"] + "  " + path,
            "Wrong package to restore")
    installer = ["/usr/bin/rpm", "-U", "--oldpackage"] if rpm else ["/usr/bin/dpkg", "-i"]
    link._command("restore", [*transport.SUDO, *installer, path], timeout=300)


def _parent(folder, request):
    if request["caseId"] != "S02":
        return None
    other = folder.parent / "S01"
    data = stage._read(other / "request.json")
    result = suite.collect(other / "run", data)
    require(result["status"] == "passed", "No terminal classpath from the host")
    return result


def _request(frozen, intent, folder, deployment, boot):
    return cases.request_for(intent["caseId"], intent["correlationId"], intent["route"], frozen,
                             deployment, boot, deployment["hostBootId"], classpath=_parent(folder, intent))


def execute(repo: Path, folder: Path, intent: dict, frozen: dict, deployment: dict) -> list:
    """A launch has one terminal path and never resubmits a command after transport loss."""
    key = intent["caseId"]
    require(canonical(identity(repo, frozen, intent)) == canonical(deployment),
            "Deployment generation changed")
    if key == "S01":
        request = _request(frozen, intent, folder, deployment, None)
        journal(folder / "request.json", request)
        return [suite.run(repo, private(folder / "run"), request)]
    job = repo / frozen["job"]
    link = transport.Transport(repo, deployment, folder)
    original = link.observe()
    journal(folder / "boot.json", original)
    request = _request(frozen, intent, folder, deployment, original["bootId"])
    journal(folder / "request.json", request)
    selected = stage.stage_files(repo, job, frozen, request, cases.resolve(key).payload)
    if key == "S02":
        _bundle(selected, folder.parent / "S01/run", request)
    expected = stage.inspect_file(job / "default/source" / transport.SERVER)[0]
    link.bootstrap(expected)
    seal = link.stage(request, selected)
    require(link.observe() == original, "Guest changed before admission")
    _installed_input(link, job, frozen, request)
    results = []
    current = original
    for phase in cases.stages(key):
        if phase == "after-reboot":
            current = link.reboot(original)
        result = link.execute(request, phase)
        require(current["bootId"] == result["observedBootId"] and current == link.observe(),
                "Boot changed during guest execution")
        results.append(result)
        if result["status"] == "failed":
            return results
    require(results[-1]["status"] == "passed", "Missing guest settlement")
    link.retire(request, seal)
    journal(folder / "retired.json", dict(manifestSha256=seal, finalBoot=current))
    return results


class _ArchiveHash:
    """Stream the canonical archive into a digest without retaining another copy."""

    def __init__(self):
        self.sha = hashlib.sha256()
        self.size = 0

    def write(self, data):
        self.sha.update(data)
        self.size += len(data)
        return len(data)


def _staging(folder, frozen, request):
    """Reproduce stage.write_archive from retained inputs, never a live checkout or guest."""
    relative = frozen["job"]
    require(re.fullmatch(r"\.runtime/linux-kvm-[A-Za-z0-9_-]{8}/[a-z][a-z0-9]{0,31}", relative),
            "Invalid Linux fixture directory")
    job = Path(__file__).resolve().parents[1] / relative
    family = request["family"]
    variant = "arch" if family == "arch" else "default"
    source = job / "source" if os.path.lexists(job / "source") else job / variant / "source"
    snapshot = job / variant / "snapshot.json"
    proof, data = stage.inspect_file(snapshot, stage.build.MAX_SNAPSHOT_BYTES, retain=True)
    meta = stage.decode(data)
    require(proof == frozen["files"][variant + "/snapshot.json"]
            and meta["sourceFingerprint"] == frozen["fingerprint"], "Changed Linux snapshot")
    entries = stage.source_table(meta, request["sourceSha"])
    driver = cases.resolve(request["caseId"])
    selected = {"source/" + name: (source / name, entries[name]["sha256"]) for name in driver.payload}
    paths = ["snapshot.json", "fixture-receipt.json"]
    for label in ("base", "target"):
        asset = frozen["families"][family][label]
        path = stage.path_name("packages/" + label + "/" + asset["name"])
        require(asset["sha256"] == request[label + "Sha256"] == frozen["files"][variant + "/" + path],
                "Unbound Linux stage package")
        paths.append(path)
    for path in paths:
        selected["fixture/" + path] = job / variant / path, frozen["files"][variant + "/" + path]
    if request["caseId"] == "S02":
        _bundle(selected, folder.parent / "S01/run", request)
    output = _ArchiveHash()
    seal = stage.write_archive(output, selected, request)
    measured = dict(manifestSha256=seal, archiveSha256=output.sha.hexdigest(), bytes=output.size)
    require(canonical(stage._read(folder / "staging.json")) == canonical(measured), "Wrong Linux staging archive")
    return job, source, entries[transport.SERVER]["sha256"], measured


def _collection(directory):
    output = _ArchiveHash()
    fd = os.open(directory, wire.DIRECTORY)
    try:
        _, length = wire.inventory(fd, os.getuid(), export=output)
        require(wire.generation(os.fstat(fd)) == wire.generation(directory.lstat()), "Changed Linux evidence")
    finally:
        os.close(fd)
    output.write(bytes(wire.ending(length)))
    return output.sha.hexdigest()


class _RecordedSetup:
    """Replay the existing helper and package checks against prior stdout only."""

    def __init__(self, source, calls):
        self.repo = source
        self.calls = calls
        self.expected = []

    def _command(self, label, args, *, allowed=(0,), source=None, timeout=None):
        require(self.calls, "Incomplete Linux setup")
        name, command, code, raw = self.calls.pop(0)
        require((label, args) == (name, command) and code in allowed, "Wrong Linux setup command")
        self.expected.append((label,))
        return code, raw

    def _text(self, label, args):
        return self._command(label, args)[1].decode().strip()


def _transport_receipts(folder, request, staging, results, job, frozen, source, helper):
    """Verify the original transport streams, including failed observations over reboot."""
    calls = folder / "transport"
    require(calls.resolve(strict=True) == calls, "Aliased Linux transport journal")
    measured = []
    steps = []
    key = request["caseId"]
    driver = cases.resolve(key)
    run_id = request["correlationId"]
    original = stage._read(folder / "boot.json")
    seal = staging["manifestSha256"]
    setup = []
    collections = iter(results)

    def probes(boot):
        values = dict(boot=boot, volume=original["disk"], user="vpnfixture", machine="vpn-install-x86",
                      virtual="kvm", stable=boot)
        return [(name, command, 0, values[name]) for name, command in transport.PROBES.items()]

    for i, call in enumerate(sorted(calls.iterdir())):
        require(call.name.startswith(f"{i:04d}-") and call.is_dir() and not call.is_symlink(),
                "Missing Linux transport record")
        label = call.name[5:]
        intent = stage._read(call / "intent.json")
        terminal = stage._read(call / "terminal.json")
        require(intent["deployment"] == request["deploymentId"] and type(terminal["exit"]) is int
                and 0 < intent["start"] <= terminal["ended"], "Wrong Linux transport identity")
        for stream in ("stdout", "stderr"):
            path = call / stream
            limit = transport.MAX_RAW if label == "collect" else 32 << 20
            require(stage.inspect_file(path, limit)[0] == terminal[stream + "Sha256"],
                    "Original Linux stream changed")
        measured.append([label, intent, terminal])
        if label == "collect":
            row = next(collections, None)
            require(row and terminal["stdoutSha256"] == _collection(folder / row["phase"]),
                    "Linux archive differs from extracted evidence")
        if label in transport.PROBES:
            raw = stage.inspect_file(call / "stdout", 512, retain=True)[1]
            steps.append((label, intent["command"], terminal["exit"], raw.decode().strip()))
        if label.startswith("execute-") or label in ("stage", "status", "collect", "reboot", "retire"):
            code = terminal["exit"]
            if label == "reboot":
                require(code in (0, 255), "Unexpected reboot result")
                code = None
            if label in ("stage", "retire", "status"):
                response = {"stage": "staged", "retire": "retired", "status": "ready"}[label]
                require(stage._read(call / "stdout") == {"status": response}, "Unconfirmed guest action")
            steps.append((label, intent["command"], code))
        elif label not in transport.PROBES and label not in ("observer", "reconnect", "observed", "wait-login"):
            raw = stage.inspect_file(call / "stdout", 16 << 20, retain=True)[1]
            setup.append((label, intent["command"], terminal["exit"], raw))
            steps.append((label,))
    before = probes(request["bootId"])
    replay = _RecordedSetup(source, setup)
    transport.Transport.bootstrap(replay, helper)
    expected = [*before, *replay.expected, ("stage", transport.transport_arguments("stage", run_id, seal), 0), *before]
    replay.expected.clear()
    _installed_input(replay, job, frozen, request)
    expected.extend(replay.expected)
    for row in results:
        phase = row["phase"]
        if phase == "after-reboot":
            expected.extend(before)
            expected.append(("reboot", [*transport.SUDO, "/usr/bin/systemctl", "--no-block", "reboot"], None))
            expected.extend(probes(row["observedBootId"]))
        expected.extend([("execute-" + phase, driver.argv(request, phase), int(row["status"] == "failed")),
                         ("status", transport.transport_arguments("status", run_id, phase), 0),
                         ("collect", transport.transport_arguments("collect", run_id, phase), 0)])
        expected.extend(probes(row["observedBootId"]))
    if results[-1]["status"] == "passed":
        expected.append(("retire", transport.transport_arguments("retire", run_id, seal), 0))
    require(not setup and steps == expected, "Linux transport does not establish the requested phases")
    if key == "I10" and results[-1]["status"] == "passed":
        handoff = stage._read(folder / "handoff.json")
        require(handoff["state"] == "WAITING_FOR_EXIT" and all(
                handoff[k] == results[-1]["observations"][k] for k in ("jobId", "operationId")),
                "Unbound installer observer")
        observers = [(label, data["exit"]) for label, _, data in measured
                     if label in ("observer", "reconnect", "observed")]
        require(len(observers) == 3 and observers[0][0] == "observer" and observers[0][1] != 0
                and observers[1:] == [("reconnect", 0), ("observed", 0)], "Installer observer never disconnected")
    return digest(dict(staging=staging, calls=measured))


def review(folder: Path, frozen: dict, intent: dict, deployment: dict) -> dict:
    """Recheck a receipt and its raw originals without a new guest observation."""
    key = intent["caseId"]
    require(folder.is_absolute() and folder.resolve(strict=True) == folder and deployment["role"] == intent["role"]
            and deployment["deploymentId"] == intent["deploymentId"], "Wrong Linux evidence owner")
    boot = None if key == "S01" else stage._read(folder / "boot.json")
    request = _request(frozen, intent, folder, deployment, boot and boot["bootId"])
    require(canonical(request) == canonical(stage._read(folder / "request.json")), "Changed Linux request")
    if key == "S01":
        return dict(results=[suite.collect(folder / "run", request)], transportSha256=None)
    require(boot["deploymentId"] == request["deploymentId"] and boot["disk"], "Unbound boot")
    current = boot
    driver = cases.resolve(key)
    job, source, helper, staging = _staging(folder, frozen, request)
    seal = staging["manifestSha256"]
    results = []
    for phase in cases.stages(key):
        if phase == "after-reboot":
            require(stage._read(folder / "reboot-intent.json") == boot, "Missing reboot authorization")
            current = stage._read(folder / "reboot-receipt.json")
            require(current["bootId"] != boot["bootId"] and current["disk"] == boot["disk"]
                    and current["deploymentId"] == boot["deploymentId"], "Changed reboot disk")
        directory = folder / phase
        result = stage._read(directory / "result.json")
        driver.contract.validate_result(result, request, phase)
        require(result["observedBootId"] == current["bootId"] and result["status"] in (
                "failed", "reboot_required" if phase == "before-reboot" else "passed")
                and result["evidenceSha256"] == evidence_digest(directory), "Unverified raw Linux evidence")
        observations = result["observations"]
        if "journalSha256" in observations:
            require(stage.inspect_file(directory / "journal.jsonl")[0] == observations["journalSha256"],
                    "Changed Linux journal")
        results.append(result)
        if result["status"] == "failed":
            break
    if results[-1]["status"] == "passed":
        require(stage._read(folder / "retired.json") == dict(manifestSha256=seal, finalBoot=current),
                "Linux stage still retained")
    proof = _transport_receipts(folder, request, staging, results, job, frozen, source, helper)
    return dict(results=results, transportSha256=proof)
