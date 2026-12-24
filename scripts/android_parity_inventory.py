"""The same closed Android procedure set applies on both assigned API levels and both routes."""
from __future__ import annotations

from types import MappingProxyType

APIS = (35, 29)
ROUTES = ("direct", "mcp")
DOCUMENTS = "document-persistence-transfer"
VISUAL = "android-visual"
GROUPS = MappingProxyType({"C": "cli", "P": "product", "R": "runtime", "D": "documents", "I": "installer"})
OPERATIONS = MappingProxyType({case: tuple(names.split()) for case, names in {
    "C01": "capabilities status settings.languages",
    "C02": "status operations.list",
    "C03": "serve gui.show gui.hide quit updates.transport-probe",
    "C04": "settings.set routing.set operations.list",
    "P01": "source.show source.set subscriptions.add",
    "P02": "subscriptions.add subscriptions.update subscriptions.show subscriptions.list subscriptions.delete",
    "P03": "settings.set subscriptions.add subscriptions.list subscriptions.show",
    "P04": "locations.add locations.update locations.delete locations.show locations.select locations.list",
    "P05": "locations.import locations.export locations.list",
    "P06": "settings.set settings.show settings.languages settings.apply",
    "P07": "settings.set settings.show settings.apply status",
    "P08": "routing.show routing.set routing.apps.list routing.apps.set routing.apps.add routing.apps.remove "
           "routing.apps.select-all routing.apps.clear routing.import routing.export",
    "P09": "subscriptions.add subscriptions.update subscriptions.show subscriptions.refresh settings.set status "
           "operations.status operations.list operations.wait settings.show locations.list",
    "P10": "logs stats diagnostics.export",
    "R01": "capabilities status",
    "R02": "on off status",
    "R03": "on off status restart locations.select settings.set",
    "R04": "on off restart routing.apps.set",
    "R05": "on off restart settings.show settings.apply",
    "R06": "on off locations.add locations.select",
    "R07": "on off status",
    "R08": "find-best locations.list operations.wait",
    "R09": "find-best operations.cancel operations.wait on off",
    "R10": "locations.benchmark locations.list",
    "R11": "subscriptions.refresh subscriptions.list operations.cancel",
    "R12": "subscriptions.refresh settings.set subscriptions.show",
    "R13": "ssh.key.import ssh.key.status settings.apply",
    "R14": "on off restart ssh.key.status",
    "R15": "status stats logs",
    "R16": "operations.list operations.status operations.wait operations.cancel",
    "D01": "routing.import routing.show operations.list",
    "D02": "locations.import locations.export locations.list",
    "D03": "diagnostics.export operations.status operations.wait routing.set",
    "D04": "settings.show routing.show routing.import",
    "D05": "settings.show settings.set status capabilities operations.list",
    "D06": "locations.delete locations.import locations.select status on off",
    "D07": "locations.import routing.import",
    "D08": "routing.import routing.show",
    "D09": "routing.import operations.status",
    "D10": "routing.import routing.show operations.list",
    "D11": "status operations.cancel operations.wait",
    "D12": "diagnostics.export routing.export",
    "D13": "routing.import routing.export locations.import locations.export",
    "I01": "updates.check updates.download updates.cancel updates.install updates.dismiss updates.status",
    **{f"I{i:02d}": "updates.check updates.download updates.install updates.status" for i in range(2, 7)},
    "I07": "on off status updates.check updates.download updates.install updates.status",
    "I08": "on off status updates.check updates.download updates.install updates.status",
    "I09": "updates.check updates.download updates.install updates.status",
    **{f"I{i:02d}": "updates.check updates.download updates.status" for i in range(10, 13)},
}.items()})
CASES = tuple(OPERATIONS)


def _coverage(source):
    return MappingProxyType({key: tuple(cases.split()) for key, cases in source.items()})


_CLI = {
    "authorized-adb-cli": "C01 C02 C03 C04",
    "unauthorized-caller": "R01",
    "process-lifecycle": "R07 R16",
    "documents-positive": "D01 D02 D03 D04 D13",
    "documents-negative": "D05 D06 D07 D08 D09 D10 D11 D12",
}
_ACTIONS = _coverage({
    "consent-grant-denial": "R02",
    "foreground-service-activity-recreation": "R02 R07",
    "find-best-traffic": "R08 R09",
    "find-best-cancellation-recovery": "R09",
    "measured-benchmark": "R10",
    "active-a-pending-b": "R03 R04 R05 R06 P07",
    "connected-refresh": "R11",
    "scheduled-refresh": "R12",
    "ssh-key-replacement": "R13",
    "ssh-failure-rollback": "R14",
    "adb-disconnect": "R16",
    "status-stats-watch": "R15 P10",
    "logs-follow": "R15 P10",
    "stale-drafts-picker-retry": "P01 P02 P03 P04 P05 P06 P07 P08 P09",
})
_INSTALLER = _coverage({
    "noninteractive-rejection": "I01",
    "unknown-source-grant-denial": "I02",
    "confirmation-cancellation": "I02 I03 I09",
    "successful-replacement": "I06 I07 I08 I09",
    "exact-receipt-recovery": "I04 I05 I06",
    "loss-before-commit": "I04",
    "loss-during-confirmation": "I05 I06",
    "loss-after-handoff": "I06",
    "independent-resume": "I04 I05 I06",
    "retry-no-duplicate-session": "I04 I05 I06",
    "terminal-cleanup": "I01 I02 I03 I04 I05 I06 I07 I08 I09 I10 I11 I12",
    "repeated-install-retention": "I09",
    "wrong-signer-package-version": "I10 I11",
    "damaged-apk": "I12",
})
_DOCUMENT = _coverage({
    "large-import-readback": "D01 D02",
    "exact-retry-no-op": "D01",
    "retained-result-export": "D03",
    "android-48m-heap": "D01",
    "cold-independent-reopen": "D01 D02 D04",
    "protobuf-newline-compatibility": "D04",
    "cache-digest-bytes": "D04",
    "failed-persistence": "D05 D06",
    "mutable-input-resource-failure": "D07",
    "wrong-principal-owner-context-kind": "R01 D08",
    "expiry-forged-id-hash-length": "D09",
    "interruption-response-loss": "D10",
    "responsive-status-cancel": "D11",
    "private-no-overwrite-export": "D12",
    "racing-parent-destination": "D12",
    "unicode-surrogate": "D13",
    "gui-cli-transfer": "P03 P05 P08 P10 D13",
})


def coverage(api: int):
    if api not in APIS:
        raise ValueError("Unknown Android API")
    additional = ({"consent-denial": "R02", "consent-grant": "R02", "on-off-runtime": "R02 R03 R04"}
                  if api == 29 else {"document-response-recovery": "D10", "operation-cancellation": "R09 D11"})
    return {
        f"android-api{api}-native-cli": _coverage({f"api{api}-nondebuggable-build": "C01", **_CLI, **additional}),
        f"android-api{api}-actions": _ACTIONS,
        f"android-api{api}-installer": _INSTALLER,
        DOCUMENTS: _DOCUMENT if api == 29 else {k: v for k, v in _DOCUMENT.items() if k != "android-48m-heap"},
    }
