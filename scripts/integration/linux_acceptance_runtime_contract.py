"""Closed Ubuntu runtime, recovery and owner case identities."""
from __future__ import annotations

import uuid

if __package__:
    from . import linux_acceptance_desktop_contract as desktop
else:
    import linux_acceptance_desktop_contract as desktop

PAYLOAD = (
    "agent_tools/windows_document_client.py",
    "scripts/integration/linux_acceptance_common.py",
    "scripts/integration/linux_acceptance_traffic.py",
    "scripts/integration/linux_acceptance_tray.py",
    "scripts/integration/linux_acceptance_desktop_session.py",
    "scripts/integration/linux_acceptance_desktop_contract.py",
    "scripts/integration/linux_acceptance_runtime_contract.py",
    "scripts/integration/linux_acceptance_runtime.py",
    "scripts/integration/linux_acceptance_desktop_gui.py",
    "scripts/integration/linux_acceptance_runtime_gui.py",
    "scripts/integration/linux_acceptance_runtime_cases.py",
    "scripts/integration/linux_acceptance_runtime_owner.py",
    "scripts/integration/linux_acceptance_runtime_service.py",
    "scripts/integration/linux_acceptance_runtime_search.py",
)
_TRAFFIC = ("traffic", "generation", "ports", "routes")
_REFRESH = ("scheduled", "headless", "pending", "terminal", "fetch") + _TRAFFIC
_REBOOT = ("login", "registration", "previousBoot", "recovered")
FLAGS = {
    "C11": ("selection", "restart", "reconnect", "guiStart", "guiStop", "guiPending") + _TRAFFIC,
    "C12": ("tun", "dns", "restart", "reconnect") + _TRAFFIC,
    "C13": ("noCapabilities", "noDevice", "recovery") + _TRAFFIC,
    "C14": ("pending", "rollback", "bothModes", "restart", "pendingMode") + _TRAFFIC,
    "C16": ("ranked", "unreachable", "rollback", "guiFindBest") + _TRAFFIC,
    "C17": ("cancellation", "unchanged", "winner") + _TRAFFIC,
    "C18": ("tun", "directProbe", "custom", "rollback", "winner") + _TRAFFIC,
    "O01": ("static", "absent", "headless"),
    "O02": ("transient", "expiry", "attachment", "singleReconnect") + _TRAFFIC,
    "O03": ("systemd", "persistent", "duplicate", "attachment", "explicitOff") + _TRAFFIC,
    "O08": ("unchanged", "scheduledFindBest", "pendingWinner") + _REFRESH,
    "O09": ("changed", "scheduledFindBest", "renamedWinner", "pendingMode") + _REFRESH,
    "O10": ("unchanged", "tun") + _REFRESH,
    "O11": ("changed", "tun") + _REFRESH,
    "O12": ("legacyMigration", "visible") + _REBOOT,
    "O14": ("explicitOff", "visible") + _REBOOT,
    "O15": ("restored", "tun", "visible") + _REBOOT + _TRAFFIC,
    "O16": ("disabled", "noStartup") + _REBOOT,
}
CASES = tuple(FLAGS)
REBOOTS = ("O12", "O14", "O15", "O16")
require = desktop.require


def validate_request(request, phase):
    desktop.validate_bound_request(request, "run", CASES)
    require(phase in (("before-reboot", "after-reboot") if request["caseId"] in REBOOTS else ("run",)),
            "Unexpected runtime phase")
    return request


def validate_result(result, request, phase):
    validate_request(request, phase)
    require(type(result) is dict and result.keys() == request.keys() | {
        "phase", "status", "observations", "observedBootId", "evidenceSha256"}, "Unexpected runtime fields")
    validate_request({k: result[k] for k in request}, phase)
    require(all(result[k] == v for k, v in request.items()) and result["phase"] == phase
            and desktop.digest(result["evidenceSha256"]), "Runtime request changed")
    desktop.uuid4(result["observedBootId"])
    require((result["observedBootId"] != request["bootId"]) == (phase == "after-reboot"), "Boot mismatch")
    facts = result["observations"]
    require(type(facts) is dict, "Expected runtime observations")
    if result["status"] in ("unknown", "failed"):
        require(not facts, "Unverified runtime success")
        return result
    before = phase == "before-reboot"
    flags = {"registration", "intent", "package"} if before else set(FLAGS[request["caseId"]]) | {"quiet", "package"}
    require(result["status"] == ("reboot_required" if before else "passed")
            and facts.keys() == flags | {"journalSha256", "processCount", "epochs"}
            and all(facts[k] is True for k in flags), "Missing runtime checks")
    require(desktop.digest(facts["journalSha256"]) and type(facts["processCount"]) is int
            and facts["processCount"] > 2 and type(facts["epochs"]) is list, "Runtime evidence")
    for epoch in facts["epochs"]:
        require(str(uuid.UUID(epoch, version=4)) == epoch, "Invalid controller ID")
    require(len(set(facts["epochs"])) == len(facts["epochs"])
            and bool(facts["epochs"]) == (request["caseId"] != "O01"
                and not (phase == "after-reboot" and request["caseId"] == "O16")), "Runtime epoch count")
    return result


def verify_stage(stage, phase):
    files = desktop.verify_manifest(stage, PAYLOAD)
    request = validate_request(desktop.read_json(stage / "request.json"), phase)
    require(stage.name == request["correlationId"], "Unexpected guest root")
    expected = {"source/" + name for name in PAYLOAD} | {
        "request.json", "fixture/fixture-receipt.json", "fixture/snapshot.json"}
    for kind in ("base", "target"):
        relative = desktop.staged_package(stage, kind).relative_to(stage).as_posix()
        require(files.get(relative) == request[kind + "Sha256"], "Wrong runtime DEB")
        expected.add(relative)
    require(files.keys() == expected, "Unexpected runtime inputs")
    return request
