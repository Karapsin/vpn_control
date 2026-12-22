"""Closed behavioral Linux inventory. Discovery and both frozen routes use the same rows.

A row is due in full even when a different row covers one of its clauses.
The linked maintainer tables define the command sequence, applicable contracts,
expected outcomes, evidence and terminal cleanup for every row. Visual review,
host suite and guest terminal opt-ins retain their own gates.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

CLI = "linux-native-cli"
OWNER = "linux-owner-lifecycle"
INSTALL = "linux-installer-lifecycle"
DOCUMENT = "document-persistence-transfer"
REQUIREMENTS = (CLI, OWNER, INSTALL, DOCUMENT)
DOCUMENT_EXCLUSIONS = ("android-48m-heap",)


def _series(prefix, first, last):
    return tuple(f"{prefix}{n:02d}" for n in range(first, last + 1))


_COMMANDS = _series("C", 1, 20)
_OWNERS = _series("O", 1, 17)
_DOCUMENTS = _series("D", 1, 12)
_INSTALLS = _series("I", 1, 15)
CASES = _COMMANDS + _OWNERS + _DOCUMENTS + _INSTALLS
REBOOTS = _series("O", 12, 16)
_ARCH = ("O07", "O13", "I13", "I14", "I15")
_RPM = ("O17",) + _series("I", 5, 12)

_CLI_COVERAGE = {
    "package-installer": ("I01", "I05", "I13"),
    "packaged-public-cli": _COMMANDS,
    "stdout-stderr-exit": ("C01",),
    "unicode-space-path": _series("C", 2, 5) + _DOCUMENTS,
    "config-parity": _series("C", 2, 9),
    "operation-progress-cancellation": ("C10", "C17"),
    "headless-serve": ("O03",),
    "gui-attach-detach": _series("O", 3, 7),
    "runtime-owner": _series("C", 11, 14),
    "traffic-continuity": _series("O", 4, 7),
    "scheduled-refresh": _series("O", 8, 11) + ("O17",),
    "find-best": _series("C", 16, 18),
    "ssh-import-routing": ("C19", "C20"),
}

_TRAY = ("attach-traffic", "hide-show-traffic")
_DETACH = _TRAY + ("close-detach-traffic",)
_CRASH = _DETACH + ("gui-crash-traffic",)
_SCHEDULED = ("scheduled-without-gui",)
_OWNER_CLAUSES = {
    "O01": ("static-discovery-no-workspace", "missing-owner-status-no-start"),
    "O02": ("transient-query-owner", "query-owner-gui-reconnect"),
    "O03": ("disconnected-serve", "explicit-off-intent"),
    "O04": _CRASH,
    "O05": _TRAY,
    "O06": _CRASH,
    "O07": _DETACH,
    "O08": _SCHEDULED,
    "O09": _SCHEDULED,
    "O10": _SCHEDULED,
    "O11": _SCHEDULED,
    # Supplemental registration and login checks remain mandatory procedures.
    # They do not earn a clause that is absent from the native registry.
    "O12": (),
    "O13": (),
    "O14": ("explicit-off-intent",),
    "O15": (),
    "O16": (),
    "O17": _SCHEDULED,
    "D09": ("cli-disconnect-long-work",),
}

_DOCUMENT_CLAUSES = {
    "D01": ("large-import-readback", "exact-retry-no-op"),
    "D02": ("retained-result-export",),
    "D03": ("cold-independent-reopen",),
    "D04": ("protobuf-newline-compatibility",),
    "D05": ("cache-digest-bytes",),
    "D06": ("failed-persistence",),
    "D07": ("mutable-input-resource-failure",),
    "D08": ("wrong-principal-owner-context-kind", "expiry-forged-id-hash-length"),
    "D09": ("responsive-status-cancel",),
    "D10": ("interruption-response-loss",),
    "D11": ("private-no-overwrite-export", "racing-parent-destination"),
    "D12": ("unicode-surrogate", "gui-cli-transfer"),
}

# The installation table uses the same short keys as linux-install-cases.md.
_INSTALL_KEYS = {
    "D": "deb-fresh-dependencies-headless",
    "U": "deb-current-source-recovery",
    "R": "rpm-success-failure-recovery",
    "A": "arch-replacement-rollback",
    "T": "terminal-authorization-cancellation",
    "Q": "async-readiness",
    "L": "transport-loss-recovery",
    "P": "private-umask-workspace",
}
_INSTALL_CLAUSES = {
    "I01": "DP",
    "I02": "UTQLP",
    "I03": "UQP",
    "I04": "UQP",
    "I05": "RTQP",
    "I06": "RT",
    "I07": "RTP",
    "I08": "RTQ",
    "I09": "RQL",
    "I10": "RQL",
    "I11": "RQP",
    "I12": "RQP",
    "I13": "AP",
    "I14": "ATQLP",
    "I15": "ATQP",
}

# Additive requirements on top of an ordinary user, a new private workspace
# and sealed source-matched inputs. Each variant in a row is required.
_PRECONDITIONS = {
    "C01": "No owner or workspace, separate stdout and stderr readers",
    "C02": "Subscription sources by URL, stdin, Unicode file and QR",
    "C03": "Ordered valid, malformed and unreachable subscriptions",
    "C04": "Editable locations, benchmark endpoint and read-only subscription",
    "C05": "Controlled direct and proxied destinations with JSON and QR inputs",
    "C06": "Language catalog, stale revision and an invalid settings batch",
    "C07": "Controlled automatic, DoH and DoT resolvers with test trust",
    "C08": "Invalid DNS URLs and a legacy workspace with independent reopens",
    "C09": "Live proxy, stream readers and a synthetic diagnostic marker",
    "C10": "Gated refresh with cancellable progress and a later retry",
    "C11": "Proxy-only A and B with distinct observable egress",
    "C12": "Real TUN, installed capability, DNS and baseline routes",
    "C13": "Independent TUN denial and capability denial, followed by verified recovery",
    "C14": "Active A and staged B in both proxy-only and VPN modes",
    "C15": "Paced update download, two frontends and a disposable waiting client",
    "C16": "Disconnected with ranked candidates and an all-failing set",
    "C17": "Live proxy and delayed cancellable benchmark",
    "C18": "Live VPN, custom profile, eligible alternatives and direct probes",
    "C19": "Synthetic SSH key, malformed replacement and differing host pins",
    "C20": "Pinned SSH relay, controlled rules, refresh and relay interruption",
    "O01": "Display-free session with neither state nor owner",
    "O02": "Remembered proxy intent and a query-created owner with no GUI",
    "O03": "Unused user service name, headless manager unit and real graphical login",
    "O04": "X11 trayer and proxy-only traffic, including withdrawal of the owned tray",
    "O05": "StatusNotifier watcher with live proxy traffic and watcher withdrawal",
    "O06": "X11 trayer with real routed VPN traffic and verified TUN",
    "O07": "i3 and AWT XEmbed tray, including tray withdrawal",
    "O08": "Unattended proxy refresh with unchanged configuration",
    "O09": "Unattended proxy refresh with changed active configuration",
    "O10": "Unattended VPN refresh with unchanged configuration",
    "O11": "Unattended VPN refresh with changed active configuration",
    "O12": "Legacy managed startup and XDG login without a usable tray",
    "O13": "i3 fallback with unrelated configuration lines to preserve",
    "O14": "Autostart enabled and explicit OFF before reboot",
    "O15": "Autostart enabled and a live VPN through guest reboot",
    "O16": "Autostart disabled and passive login observation before status",
    "O17": "Unattended refresh with Find Best and two eligible proxy locations",
    "D01": "Multi-frame rules and locations, identical and conflicting retries",
    "D02": "Asynchronous diagnostics with retained operation and later state change",
    "D03": "Large rules, custom profile and independent cold owner",
    "D04": "Legacy list with LF, CR, tab and comma separators",
    "D05": "Warm and offline cache, corrupt copies and GUI fallback",
    "D06": "Controlled workspace write denial at commit and subsequent recovery",
    "D07": "Mutable input after sealing and isolated transfer capacity pressure",
    "D08": "Second ordinary UID, forged references, idle and active consumers",
    "D09": "Large gated subscription response and disposable CLI waiter",
    "D10": "Interrupted upload, lost commit response and interrupted download",
    "D11": "Permissive umask, sentinel and separate parent and destination races",
    "D12": "Unicode and malformed frames, native pickers and both owner origins",
    "I01": "Pristine apt state without xdg-utils or desktop-directories",
    "I02": "Headless terminal update under private umask with waiter loss",
    "I03": "Connected VPN and graphical upgrade authorization",
    "I04": "Paced download with graphical cancellation and CLI observer",
    "I05": "Fresh dnf installation and authorized terminal replacement",
    "I06": "Graphical authorization denial before package dispatch",
    "I07": "Terminal cancellation before authorization",
    "I08": "Isolated reviewed RPM transaction failure after authorization",
    "I09": "Paced transfer with verified waiting CLI disconnect",
    "I10": "Observation transport loss only after durable installer job admission",
    "I11": "Reviewed verbose transaction exceeding both pipe capacities",
    "I12": "Connected proxy-only GUI update and restored egress",
    "I13": "Clean i3 bundle installation using the public installation script",
    "I14": "Bundle update with verified waiting client loss",
    "I15": "Isolated immutable icon fault and kernel move watch for rollback",
}


@dataclass(frozen=True)
class Procedure:
    family: str
    installation: str
    preconditions: str
    specification: str
    reboot: bool


def _procedure(case_id):
    family = "arch" if case_id in _ARCH else "rpm" if case_id in _RPM else "deb"
    if case_id in ("I01", "I05", "I13"):
        installation = "fresh"
    elif case_id in _INSTALLS or case_id in ("C15", "O17"):
        installation = "base"
    else:
        installation = "target"
    page = (
        "linux-acceptance"
        if case_id in _COMMANDS
        else ("linux-install-cases" if case_id in _INSTALLS else "linux-owner-document-cases")
    )
    return Procedure(
        family, installation, _PRECONDITIONS[case_id], f"agent_docs/{page}.md", case_id in REBOOTS
    )


PROCEDURES = MappingProxyType({key: _procedure(key) for key in CASES})


def family(case_id: str) -> str:
    if type(case_id) is not str or case_id not in PROCEDURES:
        raise ValueError("Unknown Linux behavioral case")
    return PROCEDURES[case_id].family


def requirements(case_id: str) -> dict[str, tuple[str, ...]]:
    family(case_id)
    clauses = {}
    cli = tuple(key for key, rows in _CLI_COVERAGE.items() if case_id in rows)
    if cli:
        clauses[CLI] = cli
    if case_id in _OWNER_CLAUSES:
        clauses[OWNER] = _OWNER_CLAUSES[case_id]
    if case_id in _DOCUMENT_CLAUSES:
        clauses[DOCUMENT] = _DOCUMENT_CLAUSES[case_id]
    if case_id in _INSTALL_CLAUSES:
        clauses[INSTALL] = tuple(_INSTALL_KEYS[key] for key in _INSTALL_CLAUSES[case_id])
    return clauses


def required_cases(requirement: str) -> tuple[str, ...]:
    if requirement not in REQUIREMENTS:
        raise ValueError("Unknown Linux behavioral requirement")
    return tuple(case for case in CASES if requirement in requirements(case))
