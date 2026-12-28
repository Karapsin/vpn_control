"""Fixed 13-step Linux updater exercise for one admitted disposable boot.

The coordinator supplies immutable sources, stage, guest and claims, checks
each external boundary, and retains the original results. No transport,
authority or observation of a live guest is implemented here.
"""
from __future__ import annotations

import json
import re
import shlex
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace

from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_update_commands as commands
from scripts.integration import linux_tui_update_mask as mask
from scripts.integration import linux_tui_update_receipts as receipts
from scripts.integration import linux_tui_update_stage as stages
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_acceptance_desktop_contract import PAYLOAD as DESKTOP
from scripts.integration.linux_acceptance_terminal_contract import PAYLOAD as TERMINAL
from scripts.integration.linux_tui_guest_check import UPDATE_BEFORE
from scripts.integration.linux_tui_recipe import DRIVERS, Guest, Result, Session, canonical, document, need, same, sha

_METHODS = ("keyboard", "mixed", "mouse")
_GROUPS = ("case-update-pty", "case-update-xterm", "case-install-pty")
_FAMILIES = {"ubuntu": "deb", "arch": "arch", "fedora": "rpm"}
_DEPENDENCIES = {"ubuntu": commands.UBUNTU, "arch": commands.ARCH, "fedora": commands.FEDORA}
_CORE = {f"scripts/linux_tui_{name}.py" for name in "acceptance guest input install scenarios terminal xterm".split()}
_PAYLOAD = frozenset(DESKTOP) | frozenset(TERMINAL) | _CORE
_PYTHON = ("/usr/bin/python3", "-IBS", "-c")
_ROOT = ("sudo", "-n", *_PYTHON)
_WAIT = shlex.join((*_PYTHON, commands.WAIT))
_WITNESS = "021b978b56a4eb71e01fbc58abd99c424d0e4a5969a73cd4cb935fead4182e95"
_MIB = 1 << 20


@dataclass(frozen=True, repr=False)
class Inputs:
    """Independent host pins and the stage from build_stage on the admitted immutable pair."""

    install_method: str
    stage: stages.Stage
    stage_sha256: str
    frozen_sha256: str
    binding_sha256: str
    admitted_ns: int
    observer_pid: int
    qemu_pid: int
    qemu_start_ticks: int
    base_launcher_sha256: str
    target_size: int
    fixture_receipt: bytes
    fixture_verification: bytes
    verification_sha256: str
    driver_manifest_sha256: str


@dataclass(frozen=True, repr=False)
class _Plan:
    guest: Guest
    inputs: Inputs
    startup: str
    drivers: dict[str, str]
    tree: dict[str, str]
    runner: dict[str, str]
    pair: dict
    metadata: dict[str, bytes]
    execution: str | None
    cases: dict[str, str]
    witness: str
    transfer: bytes

    @property
    def token(self) -> str:
        return self.guest.tokens["update"]


def _digest(value, size=64):
    return type(value) is str and len(value) == size and re.fullmatch(r"[a-f0-9]+", value)


def _identity(value):
    try:
        return type(value) is str and str(uuid.UUID(value, version=4)) == value
    except ValueError:
        return False


def _integer(value, minimum=1):
    return type(value) is int and value >= minimum


def _check_guest(g: Guest, i: Inputs):
    need(type(g.distribution) is str and g.distribution in _FAMILIES
         and type(g.family) is str and _FAMILIES[g.distribution] == g.family
         and _integer(g.port, 1024) and g.port <= 65535 and _digest(g.source, 40) and _digest(g.target),
         "Invalid update route")
    need(type(i.install_method) is str and i.install_method in _METHODS and _integer(i.target_size)
         and _integer(i.admitted_ns) and _integer(i.observer_pid, 2)
         and _integer(i.qemu_pid, 2) and _integer(i.qemu_start_ticks),
         "Missing update admission")
    need(all(_digest(v) for v in (i.stage_sha256, i.frozen_sha256, i.binding_sha256, i.base_launcher_sha256,
                                  i.verification_sha256, i.driver_manifest_sha256)),
         "Invalid update commitments")
    need(type(g.tokens) is dict and "update" in g.tokens and type(g.cloud) is dict
         and type(g.drivers) is dict and type(g.collector) is bytes,
         "Missing guest inputs")
    identities = [g.boot, g.correlation, g.deployment, *g.tokens.values()]
    need(all(_identity(v) for v in identities) and len(set(identities)) == len(identities),
         "Reused guest or collector identity")


def _startup(g: Guest):
    expected = dict(guestBootId=g.boot, cloudInit="done")
    if g.distribution != "fedora":
        need(same(g.cloud, expected), "Wrong cloud readiness")
        return commands.INIT
    if "hostnameWarning" not in g.cloud:
        need(same(g.cloud, expected), "Unexpected Fedora readiness")
        return commands.RPM_READINESS + '\ntest "$rc" = 0'
    pin = g.cloud.get("cloudStatusSha256")
    need(_digest(pin) and same(g.cloud, dict(expected, hostnameWarning="fedora44-nocloud", cloudStatusSha256=pin)),
         "Unqualified Fedora warning")
    return (commands.RPM_READINESS + '\ntest "$rc" = 2' +
            "\nprintf '%s  boot-readiness.json\\n' " + pin + " | sha256sum --check --status -")


def _check_stage(g: Guest, i: Inputs):
    s = i.stage
    need(type(s) is stages.Stage and type(s.boot) is str and s.boot == g.boot
         and type(s.wire) is bytes and type(s.command) is bytes
         and type(s._records) is bytes and len(s._records) <= 1 << 20 and _digest(s.transfer_sha256)
         and 0 < len(s.wire) <= 3 << 30 and sha(s.wire) == s.transfer_sha256, "Changed update stage")
    request, admission, manifest = s.request, s.admission, s.manifest
    ids = request["artifactIds"]
    # DEB/Arch have fixed preparation role ports, separate from the forwarded deployment port.
    port = g.port if g.distribution == "fedora" else None
    sender = stages._request(g.source, g.distribution, ids, g.correlation, g.boot, port)
    need(same(request, sender.public_mapping()) and ids["targetPackage"] == "sha256-" + g.target
         and manifest["sourceSha"] == g.source and manifest["guestRole"] == sender.guest_role
         and manifest["artifactIds"] == ids and _digest(manifest["sourceFingerprint"]),
         "Wrong source, target or preparation role")
    need(stages._command(sender, g.boot, s.transfer_sha256, len(s.wire)) == s.command,
         "Changed preparation command")
    qemu = dict(pid=i.qemu_pid, startTicks=i.qemu_start_ticks)
    descriptor = dict(inputs=i.frozen_sha256, binding=i.binding_sha256, token=g.tokens["update"],
                      fields=s.intent_fields(), admission=admission, manifest=manifest, qemu=qemu)
    need(sha(canonical(descriptor) + b"\n") == i.stage_sha256, "Unbound preparation stage")


def _preparation(g: Guest, i: Inputs):
    s = i.stage
    intent = dict(boot=g.boot, command=sha(s.command), identity=s.request, admitted=i.admitted_ns,
                  transfer=s.transfer_sha256, length=len(s.wire), observer=i.observer_pid)
    records = {"request": s.request, "manifest.json": s.manifest, "admission": s.admission, "intent.json": intent}
    if g.distribution == "fedora":
        intent.update(qemu=dict(pid=i.qemu_pid, startTicks=i.qemu_start_ticks),
                      admissionSha256=sha(collector.canonical(s.admission)), replayAllowed=False)
        return {key: canonical(value) + b"\n" for key, value in records.items()}, None
    # Keep the original non-RPM byte encodings. Only guarded execution differs.
    raw = {key: json.dumps(value).encode() + (b"\n" if key == "intent.json" else b"")
           for key, value in records.items()}
    text = mask.guarded_command(s.command, distribution=g.distribution, boot=g.boot, correlation_id=g.correlation,
                                transfer_sha256=s.transfer_sha256, length=len(s.wire))
    digest = sha(canonical(s.manifest) + b"\n")
    publish = shlex.join((*_ROOT, commands.PUBLIC_STAGE, g.distribution, g.correlation, digest))
    return raw, text + "\n" + publish


def _driver_hashes(g: Guest, i: Inputs):
    need(len(_PAYLOAD) == 33 and g.drivers.keys() == _PAYLOAD
         and all(type(raw) is bytes and 0 < len(raw) <= 4 * _MIB for raw in g.drivers.values()),
         "Unexpected updater driver inventory")
    drivers = upload.hashes(g.drivers)
    need(sha(canonical(drivers)) == i.driver_manifest_sha256, "Updater driver manifest changed")
    return drivers


def _case(g: Guest, install_method: str, group: str) -> str:
    need(group in _GROUPS and install_method in _METHODS, "Unknown update case")
    _, task, terminal = group.split("-")
    method = install_method if task == "install" else "all"
    prefix = (f'umask 077; test ! -e "$HOME/{group}"; test ! -L "$HOME/{group}"; '
              'test -f /opt/tui-drivers-a/scripts/linux_tui_guest.py; test -z "$(ip -o link show type tun)"; '
              'if ps -C vpn-control -C sing-box -C pkexec -C trayer -C apt -C apt-get -C rpm -C pacman '
              '-C packagekitd -o comm=; then exit 78; fi; ')
    args = ["/usr/bin/python3", "-EBs", DRIVERS + "/scripts/linux_tui_acceptance.py", "--tier", "guest",
            "--launcher", "/opt/vpn-control/bin/vpn-control", "--guest-boot-id", g.boot, "--method", method,
            "--terminal", terminal, "--guest-case", task, "--evidence", "/home/vpnfixture/" + group,
            "--update-stage", "/var/lib/vpn-control-parity/" + g.distribution + "-update",
            "--target-version", "2.4.0", "--target-sha256", g.target]
    if task == "install":
        args += ["--allow-install"]
    return prefix + shlex.join(args).replace(" --evidence ", "   --evidence ")


def _pair(g: Guest, i: Inputs, drivers: dict, cases: dict):
    need(type(i.fixture_receipt) is bytes and 0 < len(i.fixture_receipt) <= 65536
         and type(i.fixture_verification) is bytes and 0 < len(i.fixture_verification) <= 8192,
         "Missing original package records")
    base, target = document(i.fixture_receipt)["builds"]
    jar = re.fullmatch(r"lib/app/desktopApp-([a-f0-9]+)\.jar", base["mainJar"])
    need(base["image"] == "packages/base/vpn-control" and jar, "Wrong baseline image")
    tree = {"/opt/vpn-control/bin/vpn-control": i.base_launcher_sha256,
            f"/opt/vpn-control/lib/app/desktopApp-{jar[1]}.jar": base["mainJarSha256"]}
    runner = tree | {DRIVERS + "/" + key: drivers[key] for key in _CORE}
    planned = SimpleNamespace(boot=g.boot, request=i.stage.request, inputs=runner, commands=cases,
                              install_method=i.install_method, target_version="2.4.0",
                              verification_sha256=i.verification_sha256, fixture_receipt=i.fixture_receipt,
                              fixture_verification=i.fixture_verification)
    verified = receipts._pair(planned)
    receipts._commands(planned, g.target)
    kind = {"ubuntu": "deb", "arch": "arch-bundle", "fedora": "rpm"}[g.distribution]
    selected, = (item for item in target["assets"] if item["packageType"] == kind)
    need(selected["sizeBytes"] == i.target_size and verified["baseVersion"] == "2.3.19"
         and verified["sourceFingerprint"] == i.stage.manifest["sourceFingerprint"],
         "Wrong updater pair")
    identity = verified["correlationId"]
    need(_identity(identity) and identity not in {g.boot, g.correlation, g.deployment, *g.tokens.values()},
         "Reused package pair identity")
    return verified, tree, runner


def _witness_command(request: dict) -> str:
    # A single reviewed sibling supplied by the admitted checkout. Never use a caller path.
    path = Path(__file__).with_name("linux_tui_update_witness.py")
    need(path.resolve(strict=True) == path and path.is_file() and 0 < path.stat().st_size <= 32768,
         "Missing cancellation witness")
    code = path.read_bytes()
    need(sha(code) == _WITNESS, "Cancellation witness changed")
    return shlex.join((*_PYTHON, code.decode(), canonical(request).decode()))


def _plan(guest: Guest, i: Inputs) -> _Plan:
    _check_guest(guest, i)
    g = replace(guest, tokens=guest.tokens.copy(), drivers=guest.drivers.copy(), cloud=guest.cloud.copy())
    startup = _startup(g)
    drivers = _driver_hashes(g, i)
    _check_stage(g, i)
    metadata, execution = _preparation(g, i)
    cases = {group: _case(g, i.install_method, group) for group in _GROUPS}
    pair, tree, runner = _pair(g, i, drivers, cases)
    inventory = receipts.inventory(i.install_method)
    names = {path: limit for path, limit in inventory.items() if path.startswith("case-update-")}
    need(len(inventory) == 40 and len(names) == 35, "Unexpected update receipt set")
    fingerprint = pair["sourceFingerprint"]
    witness = _witness_command(dict(boot=g.boot, correlation=g.correlation, names=names, admitted=i.admitted_ns,
                                    inputs=runner, fingerprint=fingerprint, target=g.target))
    transfer = collector.issue_plan(family=g.family, kind="update-" + i.install_method, token=g.tokens["update"],
        boot=g.boot, source_sha=g.source, manifest_sha256=sha(collector.canonical(runner)), names=inventory,
        update=dict(correlationId=g.correlation, sourceFingerprint=fingerprint, targetSha256=g.target))
    upload.collector_files(g, transfer)
    return _Plan(g, i, startup, drivers, tree, runner, pair, metadata, execution, cases, witness, transfer)


def _receipt(result: Result):
    need(_digest(result.receipt), "Missing operation receipt")
    return result.receipt


def _dependencies(raw: bytes, distro: str):
    tools = b"/usr/bin/xterm\n/usr/bin/Xvfb\n/usr/bin/xdotool\n"
    valid = raw == tools if distro == "ubuntu" else (
        tools in raw and raw.endswith(b"/usr/bin/script\ndependencies verified\n"))
    need(valid, "Incomplete updater dependency verification")


def _prepared(s: stages.Stage, raw: bytes):
    server = stages.verify_result(s, raw)["fixture"]
    need(_integer(server["serverPid"], 2) and _integer(server["serverStartTicks"])
         and _digest(server["readySha256"]), "Invalid update fixture generation")
    return server


def _prepare(session: Session, p: _Plan):
    g, i = p.guest, p.inputs
    s = i.stage
    session.approve("prepare", dict(stage=i.stage_sha256, command=sha(s.command), transfer=s.transfer_sha256,
                                    bytes=len(s.wire), drivers=i.driver_manifest_sha256,
                                    intent=sha(p.metadata["intent.json"])))
    session.step("init", p.startup, check=lambda raw: need(raw.strip(), "Missing cloud readiness"))
    session.step("upload-drivers-a", upload.upload(DRIVERS, p.drivers), files=g.drivers.copy())
    clean = _WAIT + "\n" + shlex.join((*_PYTHON, commands.CLEAN))
    session.step("deps", _DEPENDENCIES[g.distribution], before=clean,
                 check=lambda raw: _dependencies(raw, g.distribution))
    result = session.step("update-prepare", s.command.decode(), wire=s.wire, metadata=p.metadata.copy(),
                          before=clean + "\n" + upload.lock_command(DRIVERS, p.drivers),
                          execution=p.execution, check=lambda raw: _prepared(s, raw))
    return _prepared(s, result.out), _receipt(result)


def _fixture_before(p: _Plan, server: dict):
    values = dict(boot=p.guest.boot, pid=server["serverPid"], ticks=server["serverStartTicks"],
                  readySha256=server["readySha256"], fingerprint=p.pair["sourceFingerprint"])
    return "\n".join((_WAIT, upload.lock_command(DRIVERS, p.drivers),
                      shlex.join((*_PYTHON, commands.BASE_CHECK, canonical(p.tree).decode())),
                      shlex.join((*_ROOT, UPDATE_BEFORE, canonical(values).decode()))))


def _passed(raw: bytes, group: str, method: str):
    cases = dict(receipts._groups(method))[group]
    lines = (*cases, str(len(cases)) + " cases passed")
    need(raw == "".join("[linux-tui] " + line + "\n" for line in lines).encode(),
         "Unexpected updater case report")


def _checked_witness(p: _Plan, raw: bytes):
    g = p.guest
    need(type(raw) is bytes and 0 < len(raw) <= 16384, "Invalid cancellation witness size")
    observed = document(raw)
    names = {path for path in receipts.inventory(p.inputs.install_method) if path.startswith("case-update-")}
    expected = {term + "-" + method + "-update" for term in ("pty", "xterm") for method in _METHODS}
    need(raw == canonical(observed) + b"\n" and observed.keys() == {"boot", "correlation", "cases", "members"}
         and observed["boot"] == g.boot and observed["correlation"] == g.correlation
         and type(observed["members"]) is dict and observed["members"].keys() == names
         and all(_digest(v) for v in observed["members"].values()) and type(observed["cases"]) is dict
         and observed["cases"].keys() == expected, "Incomplete cancellation witness")
    ids = {g.boot, g.correlation, g.deployment, p.token, p.pair["correlationId"]}
    for name, row in observed["cases"].items():
        clicks = {"keyboard": 0, "mixed": 5, "mouse": 11}[name.split("-")[1]]
        need(type(row) is dict
             and row.keys() == {"actions", "queries", "keys", "mouse", "restored", "controller", "cancelledOperation"}
             and row["restored"] is True and same(row["actions"], 11) and same(row["queries"], 13)
             and same(row["mouse"], clicks) and _integer(row["keys"], 11 - clicks)
             and row["keys"] <= (11 - clicks) * 150, "Unverified cancellation totals")
        for value in (row["controller"], row["cancelledOperation"]):
            need(_identity(value) and value not in ids, "Reused cancellation identity")
            ids.add(value)
    return observed


def _cancel(session: Session, p: _Plan, server: dict, prepared: str):
    before = _fixture_before(p, server)
    session.approve("cancel", dict(prepared=prepared, fixture=sha(canonical(server)), cases=6,
                                   witness=sha(p.witness.encode())))
    for name in _GROUPS[:2]:
        body = p.cases[name]
        need("--allow-install" not in body, "Unexpected install permission")
        session.step(name, body, before=before,
                     check=lambda raw, key=name: _passed(raw, key, p.inputs.install_method))
    result = session.step("cancel-witness", p.witness, before=before,
                          check=lambda raw: _checked_witness(p, raw))
    return _checked_witness(p, result.out), _receipt(result)


def _install(session: Session, p: _Plan, server: dict, witness: dict, receipt: str):
    name = _GROUPS[2]
    body = p.cases[name]
    need(body.endswith(" --allow-install") and len(witness["cases"]) == 6, "Missing six cancellations")
    counts = {method: int(method == p.inputs.install_method) for method in _METHODS}
    session.approve("install", dict(cancelled=6, witness=receipt, observation=sha(canonical(witness)),
                                    install=sha(body.encode()), installations=1, **counts))
    result = session.step(name, body, before=_fixture_before(p, server),
                          check=lambda raw: _passed(raw, name, p.inputs.install_method))
    return _receipt(result)


def _settle(p: _Plan, server: dict):
    fields = dict(ROLE=p.guest.distribution + "-update", READY=server["readySha256"],
                  PID=server["serverPid"], TICKS=server["serverStartTicks"])
    need(p.guest.distribution in _FAMILIES and _digest(fields["READY"])
         and _integer(fields["PID"], 2) and _integer(fields["TICKS"]), "Unbound update fixture")
    body = commands.SETTLE
    for name, value in fields.items():
        marker = "@" + name + "@"
        need(body.count(marker) == 1, "Invalid settlement program")
        body = body.replace(marker, str(value))
    return body


def _seal(session: Session, p: _Plan, server: dict, installed: str):
    guest, token, plan = p.guest, p.token, p.transfer
    session.approve("seal", dict(installed=installed, plan=sha(plan), members=40))
    settled = session.step("settle-fixture", _settle(p, server),
                           check=lambda raw: need(raw == commands.SETTLED.encode(), "Unsettled installation"))
    files = upload.collector_files(guest, plan)
    session.step("upload-collect-" + token, upload.upload(upload.collector_root(token), upload.hashes(files)),
                 files=files)
    prefix = "collect-" + token + "-"

    def check(raw):
        return upload.checked_seal(guest, token, plan, raw, max_bytes=8 * _MIB, max_raw=14 * _MIB)

    seal = session.step(prefix + "seal", upload.collector_body(guest, token, plan, "seal"), check=check)
    info = check(seal.out)
    session.step(prefix + "status", upload.collector_body(guest, token, plan, "status"),
                 check=lambda raw: need(raw == seal.out, "Changed collector status"))
    return _receipt(settled), info, sha(seal.out)


def _proof(p: _Plan, path: Path, info: dict, witness: dict):
    g, i = p.guest, p.inputs
    intent = p.metadata["intent.json"]
    # Session only calls the archive validator after the bound preparation,
    # cases and collection have each exited zero with empty stderr.
    pins = receipts.UpdatePins(
        boot=g.boot, request=i.stage.request, verified_boot=g.boot, intent=intent, intent_sha256=sha(intent),
        commands=p.cases, exits=dict.fromkeys(("prepare", *_GROUPS, "collect"), 0), inputs=p.runner,
        fixture_receipt=i.fixture_receipt, fixture_verification=i.fixture_verification,
        verification_sha256=i.verification_sha256, target_version="2.4.0", install_method=i.install_method,
        archive_sha256=info["archiveSha256"])
    proof = receipts.verify_update(path, pins)
    install = "pty-" + i.install_method + "-install"
    cases = proof["cases"]
    need(cases.keys() == {*witness["cases"], install} and len(proof["members"]) == 40
         and all(same(cases[key], row) for key, row in witness["cases"].items())
         and all(proof["members"][key] == value for key, value in witness["members"].items()),
         "Collected cancellations differ from pre-install witness")
    need(cases[install]["protected"] == dict(phase="SUCCEEDED", code="OK") and cases[install]["restored"] is True,
         "Missing protected result or terminal restoration")
    need(proof["source"] == g.source and proof["boot"] == g.boot and proof["distribution"] == g.distribution
         and proof["correlation"] == g.correlation and proof["artifacts"] == i.stage.request["artifactIds"]
         and proof["fixtureCorrelation"] == p.pair["correlationId"]
         and proof["fixtureSourceSha256"] == p.pair["sourceFingerprint"]
         and proof["archiveSha256"] == info["archiveSha256"] and proof["transferSha256"] == i.stage.transfer_sha256
         and proof["intentSha256"] == sha(intent) and proof["verificationSha256"] == i.verification_sha256,
         "Collected update identity differs")
    job = cases[install]["job"]
    need(_identity(job) and job not in {g.boot, g.correlation, p.token, g.deployment, p.pair["correlationId"]},
         "Reused installation job")
    return proof, job


def _collect(session: Session, p: _Plan, server: dict, witness: dict, settled: str, info: dict, seal: str):
    session.approve("collect", dict(settle=settled, seal=seal, archive=info["archiveSha256"],
                                    members=info["members"], bytes=info["bytes"]))
    outputs = []

    def check(path):
        proof, job = _proof(p, path, info, witness)
        fixture = dict(boot=p.guest.boot, jobId=job, pid=server["serverPid"], ticks=server["serverStartTicks"],
                       readySha256=server["readySha256"], fingerprint=p.pair["sourceFingerprint"],
                       settleSha256=settled)
        outputs.append((path, collector.canonical(proof), canonical(fixture) + b"\n"))

    body = upload.collector_body(p.guest, p.token, p.transfer, "collect", info)
    result = session.step("collect-" + p.token + "-collect", body, archive=info.copy(), check=check)
    need(len(set(outputs)) == 1 and outputs[0][0] == result.path and len(result.out) == info["bytes"]
         and sha(result.out) == info["archiveSha256"], "Unverified or changed archive")
    _, proof, fixture = outputs[0]
    return dict(proof=document(proof), fixture=document(fixture), proofSha256=sha(proof),
                fixtureSha256=sha(fixture), operations=13, cases=7)


def run(session: Session, guest: Guest, inputs: Inputs) -> dict:
    """Verify one fixed updater route, with a separate decision before each phase."""
    try:
        p = _plan(guest, inputs)
    except (AttributeError, LookupError, TypeError, RecursionError, OSError):
        raise ValueError("Invalid frozen updater inputs") from None
    server, prepared = _prepare(session, p)
    witness, receipt = _cancel(session, p, server, prepared)
    installed = _install(session, p, server, witness, receipt)
    settled, info, seal = _seal(session, p, server, installed)
    return _collect(session, p, server, witness, settled, info, seal)
