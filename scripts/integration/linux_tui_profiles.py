"""Fixed Linux installed-client exercises on explicitly admitted disposable guests.

The package upgrade uses the actual published release. Protected update tests
instead use a test-only package pair from the same revision. Each row has its
own boot and its own authorization and evidence records.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from scripts.integration import linux_tui_live_inputs as live_inputs
from scripts.integration import linux_tui_live_recipe as live
from scripts.integration import linux_tui_package_recipe as package
from scripts.integration import linux_tui_receipts as receipts
from scripts.integration import linux_tui_ssh_recipe as ssh
from scripts.integration import linux_tui_update_recipe as update
from scripts.integration import linux_tui_update_stage as stages
from scripts.integration.linux_tui_recipe import Guest, canonical, document, need, sha
from scripts.integration.linux_tui_records import Records, encode, identity
from scripts.integration.linux_tui_session import Scope, Transcript
from scripts.integration.linux_tui_upload import hashes

PLATFORMS = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch"}
METHODS = ("keyboard", "mixed", "mouse")
PROFILES = ("fresh", "upgrade", "update-keyboard", "update-mixed", "update-mouse")


@dataclass(frozen=True)
class Case:
    case_id: str
    distribution: str
    profile: str

    @property
    def family(self):
        return PLATFORMS[self.distribution]

    @property
    def update(self):
        return self.profile.startswith("update-")

    @property
    def mode(self):
        return "fresh" if self.profile == "live-ssh" else self.profile

    @property
    def tokens(self):
        if self.update:
            return ("update",)
        if self.profile == "live-ssh":
            return ("fresh", "autostart", "live", "ssh", "ssh-drop")
        return (self.mode,)

    @property
    def expected(self):
        if self.update:
            return tuple(f"{term}-{method}-update" for term in receipts.BACKENDS for method in METHODS) + (
                "pty-" + self.profile.removeprefix("update-") + "-install",)
        labels = [f"{term}-{method}-{flow}" for term in receipts.BACKENDS
                  for method in METHODS for flow in receipts.CASES]
        if self.profile == "live-ssh":
            labels.extend(f"{term}-{method}-{flow}" for flow in ("autostart", "subscription", "gui",
                                                                  "runtime", "ssh", "ssh-drop")
                          for term in receipts.BACKENDS if term == "xterm" or flow != "gui" for method in METHODS)
        return tuple(labels)


def _cases():
    result = {}
    for mode in PROFILES:
        for distribution in PLATFORMS:
            key = f"T{len(result) + 1:02d}"
            result[key] = Case(key, distribution, "live-ssh" if key == "T01" else mode)
    return result


CASES = _cases()


def definition():
    return [dict(caseId=case.case_id, distribution=case.distribution, family=case.family,
                 profile=case.profile, tokens=list(case.tokens), outcomes=list(case.expected)) for case in CASES.values()]


@dataclass(frozen=True, repr=False)
class Continuation:
    runtime_size: int
    runtime_sha256: str
    observer: bytes
    ssh_owner: bytes
    ssh_observer: bytes


def updater_inputs(scope: Scope, guest: Guest, *, stage: stages.Stage, size: int, admitted_ns: int,
                   observer_pid: int, process: dict, launcher_sha256: str, receipt: bytes,
                   verification: bytes) -> update.Inputs:
    """Bind the unmodified stage to one boot and its separately authenticated package bytes."""
    case = CASES[scope.case]
    need(case.update and guest.distribution == case.distribution and guest.boot == scope.boot)
    qemu = dict(pid=process["qemuPid"], startTicks=process["startTicks"])
    descriptor = dict(inputs=scope.inputs, binding=scope.binding, token=guest.tokens["update"],
                      fields=stage.intent_fields(), admission=stage.admission, manifest=stage.manifest, qemu=qemu)
    return update.Inputs(
        install_method=case.profile.removeprefix("update-"), stage=stage, stage_sha256=sha(encode(descriptor)),
        frozen_sha256=scope.inputs, binding_sha256=scope.binding, admitted_ns=admitted_ns, observer_pid=observer_pid,
        qemu_pid=qemu["pid"], qemu_start_ticks=qemu["startTicks"], base_launcher_sha256=launcher_sha256,
        target_size=size, fixture_receipt=receipt, fixture_verification=verification,
        verification_sha256=sha(verification), driver_manifest_sha256=sha(canonical(hashes(guest.drivers))),
    )


def _validate(case, scope, guest):
    ids = [scope.deployment, scope.boot, scope.correlation, *guest.tokens.values()]
    need(len(ids) == len(set(identity(v) for v in ids)) and guest.tokens.keys() == set(case.tokens)
         and (case.distribution, case.family) == (guest.distribution, guest.family)
         and (scope.deployment, scope.boot, scope.correlation, scope.source) ==
             (guest.deployment, guest.boot, guest.correlation, guest.source))
    need(guest.drivers.keys() == package._DRIVERS and len(guest.drivers) == 33)
    need(guest.collector == Path(package.collector.__file__).read_bytes())
    need(len(case.expected) == len(set(case.expected)) == (7 if case.update else 87 if case.profile == "live-ssh" else 54))


def _ssh(session, guest, assets, prefix, live_result):
    proof = prefix["proof"]
    inventory = {**proof["stageSha256"], "manifest.json": proof["manifestSha256"]}
    inputs = ssh.Inputs(fresh=canonical(proof), live_inputs=canonical(live_result["proofs"]["live-inputs"]),
                        stage_sha256=sha(canonical(inventory)), drivers_sha256=sha(canonical(hashes(guest.drivers))),
                        runtime_sha256=assets.runtime_sha256, supervisor=assets.ssh_owner, observer=assets.ssh_observer)
    pair = ssh.run(session, guest, inputs)
    seals = []
    for key in ("ssh", "ssh-drop"):
        index, = (job["index"] for job in session.jobs if job["name"] == key + "-seal")
        seal = session.root.folder(f"{index:03d}-{key}-seal").read("out", 65536)
        value = document(seal)
        need(encode(value) == seal and value["request"]["token"] == guest.tokens[key]
             and value["request"]["case"] == key and value["request"]["boot"] == guest.boot)
        seals.append(value)
    return pair, seals


def _packages(session, guest, inputs, assets):
    case = CASES[session.scope.case]
    extended = case.profile == "live-ssh"
    need(type(inputs) is package.Inputs and inputs.mode == case.mode)
    need(type(assets) is Continuation if extended else assets is None)
    result = package.run(session, guest, inputs)
    proof = result["proof"]
    need(len(session.jobs) == 11 and list(result["receipts"].values()) == [job["receipt"] for job in session.jobs])
    need(proof["methods"].keys() == {t + "-" + m for t in receipts.BACKENDS for m in METHODS})
    if not extended:
        return {case.mode: proof}, {}, [result["seal"]]
    continuation = live_inputs.build(
        guest, result, binding=session.scope.binding, deb=inputs.files["target/" + Path(package._TARGETS["deb"]).name],
        runtime_bytes=assets.runtime_size, runtime_sha256=assets.runtime_sha256, observer=assets.observer)
    supplement = live.run(session, guest, continuation)
    need(len(session.jobs) == 29 and supplement["proofs"]["live"]["counts"]["cases"] == 21)
    pair, seals = _ssh(session, guest, assets, result, supplement)
    proofs = {case.mode: proof, **supplement["proofs"], "ssh-pair": pair}
    fixture = dict(supplement["fixture"], ssh=seals)
    return proofs, fixture, [result["seal"], *(supplement["seals"][k] for k in ("autostart", "live")), *seals]


def run(records: Records, scope: Scope, guard: str, guest: Guest, inputs, *, assets=None, operator=None):
    """The same recipe rechecks every raw return when called without a live operator."""
    case = CASES[scope.case]
    _validate(case, scope, guest)
    session = Transcript(records, scope, guard, operator=operator)
    if case.update:
        need(type(inputs) is update.Inputs and assets is None
             and inputs.install_method == case.profile.removeprefix("update-")
             and inputs.binding_sha256 == scope.binding and inputs.frozen_sha256 == scope.inputs)
        result = update.run(session, guest, inputs)
        proof = result["proof"]
        need(len(session.jobs) == 13 and proof["cases"].keys() == set(case.expected))
        proofs, fixture, seals = {case.profile: proof}, result["fixture"], []
    else:
        proofs, fixture, seals = _packages(session, guest, inputs, assets)
    need(not set(guest.tokens.values()) & session.seen, "A reserved token was reused as a job")
    data = dict(proofs=proofs, fixture=fixture, seals=seals, cases=list(case.expected))
    return session.finish(data), data
