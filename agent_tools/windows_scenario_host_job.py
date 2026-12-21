"""One durable Windows scenario job on the VM host: stages, guest programs and receipts.

native_scenario_windows renders this source with one closed plan and the existing
durable owner runs it detached on the host. It needs only a plain python3 and the
standard library, opens no listener, takes no sudo and never elevates anything.
Importing it performs no I/O. A guest program goes in once: its flat journal is
saved first, an existing journal means never again, and a lost reply ends UNKNOWN.

Exit codes: 0 passed, 1 known failure, 2 refused before any guest effect, 3 UNKNOWN.
The fence terminal closes a known exit and never an UNKNOWN one, because any integer
exit closes the fence and would let readiness-reboot through.
"""
import base64
import binascii
import datetime
import gzip
import hashlib
import hmac
import io
import json
import math
import ntpath
import os
from pathlib import Path, PureWindowsPath
import re
import secrets
import stat
import sys
import time
import types
import uuid
import zipfile
import zlib

try:
    import fcntl
except ImportError:  # CI imports this module on Windows; the job itself runs on Linux.
    fcntl = None

EXIT_PASSED, EXIT_FAILED, EXIT_REFUSED, EXIT_UNKNOWN = 0, 1, 2, 3
KNOWN_EXITS = frozenset({EXIT_PASSED, EXIT_FAILED, EXIT_REFUSED})
RESULTS = {EXIT_PASSED: "passed", EXIT_FAILED: "failed", EXIT_REFUSED: "failed", EXIT_UNKNOWN: "unknown"}
MAX_SOURCE_BYTES = 79183  # Largest stdin program proven natively.
MAX_STDOUT_BYTES = 65536
MAX_DECODED_BYTES = 2 * 1024 * 1024
MAX_TERMINAL_BYTES = 262144
PUBLISHER_OUTPUT_BYTES = 24576
INPUT_BYTES = 262144
RECEIPT_BYTES = 6144
CHUNK_BYTES = 32768
EVIDENCE_CHUNK_BYTES = 65536
FILE_BATCH = 64
READ_PIN_BATCH = 512
VM_ROOT_ENTRY_LIMIT = 3500  # Live entries; readiness_windows_lifecycle refuses a start above 4,096.
# Admission moves the closed journals of ended jobs into one archive folder of the VM root (Job._archive_closed), so the
# live count above stays near what one job adds. The scan before that is bounded too: one listing, one small read per family.
VM_ROOT_SCAN_LIMIT = 65536
VM_ROOT_ARCHIVE = "scenario-journal-archive"
# A family's files, moved in this order: the intent first, so the VM root never holds an intent without its terminal.
JOURNAL_SUFFIXES = (".intent.json", ".ack.json", ".terminal.json")
QGA_LOCK_WAIT_SECONDS = 120  # Nothing was sent while waiting; readiness keeps working between exchanges.
PROGRAM_BUDGET_SECONDS = 600
RUN_MARGIN_SECONDS = 1800  # Pins held before launch and at closing: a Python tree is thousands of hashes.
STATUS_POLL_SECONDS = 5
STATUS_FAILURES = 3
POWERSHELL_PATH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
MSIEXEC_PATH = r"C:\Windows\System32\msiexec.exe"
GUEST_ARGUMENTS = ("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                   "$s=[Console]::In.ReadToEnd(); & ([ScriptBlock]::Create($s))")
WORKSPACE_PREFIX = "C:\\ProgramData\\VpnControlOrdinaryTask-"
ROOT_PREFIX = "VpnControlOrdinary-"
BUNDLE_TOOLS = "bundle/agent_tools"
OWNER_SOURCE = "windows_ordinary_task_owner.ps1"
PUBLISHER_TEMPLATE = "windows_scenario_publisher.ps1.template"
RUN_TEMPLATE = "windows_scenario_system_run.ps1.template"
# Fixed places under the ordinary profile's LocalAppData: the per-user Python the
# python-install row creates, and the per-user MSI install of the product.
PYTHON_RELATIVE = "Programs\\Python\\Python313"
INSTALL_RELATIVE = "vpn-control"
CLI_LEAF = "vpn-control-cli.exe"
PRODUCT_NAME = "vpn-control"
UPGRADE_CODE = "{7A5E0A8E-2A7A-4BAF-9F2A-5FB2C3529AF2}"  # desktopApp/build.gradle.kts upgradeUuid.
PYTHON_REQUIRED = ("python.exe", "python313.dll", "Lib/os.py", "Lib/subprocess.py", "Lib/threading.py",
                   "Lib/json/__init__.py", "Lib/ctypes/__init__.py", "DLLs/_ctypes.pyd")
INSTALLED_REQUIRED = ("vpn-control.exe", CLI_LEAF)
INSTALL_SCENARIOS = frozenset({"windows-msi-base-install", "windows-msi-base-reset"})
TREE_FILE_LIMIT = 3800  # One tree. A product row's Python and installed trees share one request: see _pin_bound.
FILE_PIN_LIMIT, DIRECTORY_PIN_LIMIT = 4096, 1024  # windows_ordinary_task.validate_closure, per request.
DIRECTORY_BATCH = 256
# Top-level evidence only; folders holding activation.port are never entered.
EVIDENCE_NAME = (r"(?:(?:task-)?event-[0-9A-Za-z_.-]+\.json|child-[0-9A-Za-z_.-]+\.raw"
                 r"|task-child\.[0-9A-Za-z_.-]+\.raw|(?:task-)?owner-parked\.json"
                 r"|(?:python-install|msi-install|msi-uninstall)[0-9A-Za-z_.-]*\.log|update-[a-z0-9-]+\.json"
                 r"|document-gui-picker-frame-[0-9]{2}-[a-z0-9-]+\.png)")
# The public-update rows. The fixture, its TLS files and the collector roots live in the workspace,
# which the ordinary user may only read; the fixture's server-state folder alone is the user's.
UPDATE_ACTION = "windows-public-update"
UPDATE_FOLDERS = ("windows_public_updater", "windows_system_collector")
UPDATE_TLS = "update-tls"
UPDATE_NEED = "update-native-observation-needed"
PROGRAM_DATA = "C:\\ProgramData"
TRUSTSTORE_ALIAS = "vpn-control-fixture-github"
TRUSTSTORE_PASSWORD = "fixture"  # update_fixture_server.owner_jvm_environment names this store password.
FIXTURE_RELEASE = "disposable-desktop-fixture"
INVENTORY_NAME = "installed-inventory.json"
# What an installer row records of the install it left; an update row names the same facts of what its task left.
INSTALLED_FACTS = ("packageSha256", "productCode", "productVersion", "packageCode", "treeSha256", "treeFiles")
# The bootstrap's terminal event and its reply each carry the child's stdout as base64, and QGA encodes
# the reply again: 64 KiB of child output stays far below the 256 KiB event cap and MAX_TERMINAL_BYTES.
COLLECTOR_RAW_LIMIT = 65536
COLLECTOR_BUDGET_SECONDS = 1800
# A close hold's release program re-proves the pins its collector's bootstrap held: at opening and before and after its one
# publication, where the bootstrap made two passes. Its deadline follows what this job just measured that collector take on
# the same pins (release_budget). 6bd0b715's release had the flat budget of any program and outlived it.
RELEASE_WORK_FACTOR = 2
# What a release program that parks writes, create-only, beside its release before it sleeps for good.
RELEASE_PARKED_LEAF = "close-release-parked.json"
RELEASE_NOTICE_BYTES = 1024
# collector_contract.root_policy: the publisher's CreateDirectory with a protected descriptor reads back O:SYD:P natively
# (every collector root of 723417ea); a later SetSecurityInfo reads back PAI. Both are the same protected owner-only DACL.
COLLECTOR_ROOT_FORMS = ("P", "PAI")
COLLECTOR_ROOT_ACES = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})"
# collector_contract.file_policy: the form a file the publisher protects with SetAccessControl reads back natively.
COLLECTOR_FILE_SDDL = "O:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;{sid})"
# The installer helper of the installed base: the elevated coordinator and its original-user worker run this one image.
INSTALL_HELPER = ("app", "native", "windows-amd64", "vpn-control-install-helper.exe")
INSTALL_HELPER_OPERATIONS = ["validate-only", "install-user", "install-coordinator"]  # DesktopWindowsInstallHelperAdmission
INSTALL_ROLES = (("coordinator", "install-coordinator"), ("worker", "install-user"))
INSTALL_JOBS = PROGRAM_DATA + "\\vpn-control-install-jobs"
INSTALL_INPUTS = "vpn-control-install-inputs"
CENSUS_LIMIT = 16
# windows-public-update.native-install-failed serves the pair's deliberately failing MSI, which the fixture workflow
# derived from its target (scripts/windows_native_failure_msi.py), in the target's place: its manifest names that MSI,
# and its derivation receipt sits beside the served receipt, where fault-ready reads it as SYSTEM.
FAULT_RECEIPT_LEAF = "native-install-failure.json"
# windows-public-update.protected-storage-rejected: the ordinary user plants the product's machine storage root before
# the product does, owned by that user, with the full control a squatter keeps, and one canary file in it
# (update_cases.plant_counterfeit_root). The product must refuse it. The job lists that root as SYSTEM: absent before the
# task, exactly the canary once no process of the installed helper image is left, and absent again after the task.
COUNTERFEIT_CANARY = "counterfeit-canary.json"
COUNTERFEIT_ROOT_SDDL = "O:{sid}G:{sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
COUNTERFEIT_CANARY_SDDL = "O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})"
# The product may refuse that root at process admission, before the install CLI reaches any owner (5c54358f): its reply
# then has no controller, operation or owner metadata (update_cases.ADMISSION_REFUSAL), and terminal-actors takes it as
# the install child's terminal answer. The case proves it with a probe before it ends the row known.
COUNTERFEIT_ADMISSION_REFUSAL = {"controllerId": None, "ok": False, "code": "UNAVAILABLE", "final": True, "operationId": None,
                                 "configurationRevision": 0, "data": {}, "warnings": ["OWNER_METADATA_UNAVAILABLE"]}
# The product's original-user worker keeps polling for its job's receipt until its own ten-minute authorization deadline
# once its coordinator refused the root; terminal-actors is served only once no helper process is left.
HELPER_SETTLE_SECONDS = 900
HELPER_SETTLE_POLL_SECONDS = 15
RETURNED_ACTORS_EVENT = "update-returned-cleanup-expected-actors"
# The nine module roles of one SYSTEM collector request, by the guest file role that carries each.
COLLECTOR_MODULES = {"holdProtocol": "hold_protocol", "taskGuard": "task_guard", "nativeBridge": "native_bridge",
                     "native": "native_primitives", "receipts": "receipts", "observer": "broker_observer",
                     "contract": "collector_contract", "worker": "system_worker", "collector": "collector"}
# A TUN grant's collector: the same chain, with the proxy rows' own observer role and windows_tun_native_observer as its
# collector. Its one stage, tun, publishes the ready record and, once the broker and its runtime exited after the
# product's own off, the off record; its close hold is hold_protocol's tun scope, stage off.
TUN_COLLECTOR_MODULES = {**COLLECTOR_MODULES, "observer": "observer", "audit": "tun"}
TUN_STAGE = "tun"
TUN_SEED_STAGE = "tun-seed"
# The scoped VPN broker of the installed build, which native-helpers.json declares beside the installer helper, and the
# runtime it stages under ProgramData for its job (windows-vpn-broker.cs: a private vpn-control-vpn-<uuid> folder).
VPN_BROKER = ("app", "native", "windows-amd64", "vpn-control-vpn-broker.exe")
VPN_BROKER_OPERATIONS = ["authenticated-runtime-channel"]  # DesktopWindowsVpnHelperAdmission
_TUN_PIPE = re.compile(r"vpn-control-vpn-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_TUN_RUNTIME_IMAGE = re.compile(r"C:\\ProgramData\\vpn-control-vpn-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\sing-box\.exe\Z",
                                re.IGNORECASE)
UPDATE_MODULE_ROLES = ("receipts", "server", "fixture_environment", "macos_packaging_jdk_preflight",
                       "prepare_desktop_update_fixture", "broker_observer", "lifecycle", "collector")
OBSERVED_CHILDREN = ("update-public-serve", "one-public-update-install", "participating-installed-copy")
# A connected update row's own SOCKS upstream: a fixed loopback port and body, apart from the reboot rows' 41081.
UPDATE_UPSTREAM_PORT = 41082
UPDATE_UPSTREAM_TOKEN = "vpn-control-update-upstream"
# install-cancelled: its before-install collector stays as a SYSTEM watch and publishes this record after its own.
CANCEL_STAGE = "cancel-actors"
CANCEL_ACTOR_FIELDS = frozenset({"role", "pid", "parentPid", "creationFileTime", "image", "sha256", "sizeBytes", "sid", "sessionId",
                                 "elevated", "elevationType", "verb", "liveWhenSeen", "seenAfterSeconds", "jobId", "argv0MatchesImage",
                                 "originalAbsent", "reason", "exitFileTime"})
# A collector stage for the update and TUN grant rows runs inside "run", driven by the
# owner's update-native-observation-needed kind in the status file; see Job._on_status.
# "installed" reads what an installer row left behind, before evidence is copied. "declare"
# follows the evidence of a passed reboot preboot row: it publishes the product allowance.
STAGE_ORDER = ("anchor", "context", "publish", "requests", "run", "installed", "evidence", "declare", "receipt")
STOP_AFTER = frozenset({"context", "publish"})
_TOKEN_CHARACTERS = re.compile(r"[^A-Za-z0-9_.:-]+")
_LABEL = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_JOURNAL = re.compile(r"(direct-guest-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(\..*)\Z", re.S)
_BUNDLE_PATH = re.compile(r"(?:agent_tools(?:/windows_public_updater|/windows_system_collector)?|scripts|scripts/integration)/[A-Za-z0-9_.-]+\Z")
_INSTALLED_JAR = re.compile(r"app/[A-Za-z0-9_.+-]+\.jar\Z")
_FIXTURE_FILE = re.compile(r"[A-Za-z0-9_.+-]{1,120}\.msi\Z")
_ACCOUNT = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,19}\Z")
_ADMIN_SID = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\Z")
_PRODUCT_CODE = re.compile(r"\{[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_VERSION = re.compile(r"(?:[1-9]|1[0-9])\.(?:[0-9]|1[0-9])\.(?:[0-9]|1[0-9])\Z")
_GUEST_CODE = re.compile(r"(?:RUN|TASK|TOKEN|PUB)_[A-Z0-9_]{1,80}\Z")
# A publisher template refusal as its stderr carries it: the code, then an optional detail word and Win32 code.
_PUBLISHER_REFUSAL = re.compile(r"\b(PUB_[A-Z0-9_]{1,80})(?::([A-Za-z]{1,40})(?::([0-9]{1,10}))?)?")
# The finite name of the receipt check a publisher reply failed; never guest text.
_RECEIPT_CHECK = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_SETUP_WORD = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_OPEN_RUN_STATES = frozenset({"owner-parked", "deadline", "post-launch-unknown"})
# What unreadable_reason may name of a reply that did not decode: a code the program's source holds, or a cmdlet it calls.
_THROWN_CODE = re.compile(r"(?<![A-Za-z0-9])([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)(?![A-Z0-9])")
_FAILED_CMDLET = re.compile(r"\b([A-Z][a-z]{1,20})([A-Z][A-Za-z]{1,60})Command\b")
_DECODE_WORDS = {"guest_output_bound": "output_bound", "guest_output_gzip": "gzip", "guest_output_shape": "shape",
                 "guest_output_duplicate_key": "duplicate_key"}
# The system-run program's own result, written create-only into the workspace before its closing and its reply.
RUN_RESULT_LEAF = "system-run-result.json"
RUN_RESULT_BYTES = 262144
# Reboot rows: one preboot operation, readiness-reboot, then its postboot operation naming it.
PRODUCT_GUI = "vpn-control.exe"
RUNTIME_LEAF = "sing-box.exe"
# The package has no loose runtime: it ships inside an app jar and is extracted per workspace to
# runtime\tools. Its digest is runtimeAuthority in this installed record (the product's helper admission reads it).
RUNTIME_AUTHORITY = ("app", "native", "windows-amd64", "native-helpers.json")
AUTHORITY_BYTES = 65536  # DesktopWindowsPackagedHelperAdmission.MAX_MANIFEST_BYTES
ALLOWANCE_LEAF = "product-allowance.json"
ALLOWANCE_SCHEMA = "vpn-control.windows-product-allowance"
TRAFFIC_LEAF = "traffic-input.json"
UPSTREAM_TOKEN = "vpn-control-reboot-upstream"  # windows_postboot_source_roles.UPSTREAM_TOKEN
DECLARED_ROLES = ("guiLauncher", "gui", "controllerLauncher", "controller", "runtime")
_EVENT_NAME = re.compile(r"event-[0-9]{6}-([a-z0-9-]{1,80})\.json\Z")
# A TUN grant's known end as the dedicated driver names it: "cancelled", or a ControlCode final code.
_KNOWN_END = re.compile(r"(?:cancelled|[A-Z][A-Z_]{1,40})\Z")
# How far a TUN row's VPN start got, as windows_tun_stages.diagnosis names it in the owner's journal.
_TUN_REACH = re.compile(r"[a-z][a-z-]{2,40}\Z")
AUTOSTART_INTENTS = frozenset({"autostart-public-toggle-intent", "autostart-highest-fixture-intent", "product-autostart-start-intent"})
# The reboot preboots that migrate a legacy task the SYSTEM run planted (windows_autostart_reboot.migration).
LEGACY_AUTOSTART_SCENARIOS = frozenset({"reconnect", "explicit-off", "autostart-migration"})
# readiness-reboot's own VM-root journal: the only reboot submitter's record of the reboot a postboot follows.
_RECOVERY_INTENT = re.compile(r"readiness-recovery-([0-9a-f]{64})\.intent\.json\Z")
# The document rows: the shared worker's document-acceptance action, a large routing document the publisher makes
# in the guest from a fixed recipe, one spool parent under the operation root, and, for the acceptance row, one
# LOCAL SERVICE probe the job runs while the owner's serve holds its endpoint.
DOCUMENT_INPUT_LEAF = "document-large-routing.json"
DOCUMENT_INPUT_ENTRIES = 320000
DOCUMENT_TEMP = "document-temp"
DOCUMENT_CONTEXTS = 52
DOCUMENT_COLD_INPUT = "document-cold-input.json"
DOCUMENT_LEGACY_INPUT = "document-legacy-newline.json"
# windows-document-responsive: the same action with the responsive case module and its responsiveWork, two transfer
# contexts of its own, and the work fixture's self-signed localhost certificate, key and trust store, made here as the
# proxy rows' are (windows_scenario_proxy.material) and published beside the bundle files.
DOCUMENT_RESPONSIVE = "responsive"
RESPONSIVE_CONTEXTS = 2
RESPONSIVE_TLS = (("certificate", "document-work-localhost.pem"), ("privateKey", "document-work-localhost.key"),
                  ("trustStore", "document-work-trust.jks"))
# windows-disconnected-cli-config.ssh-relay-transfer: the in-guest SSH relay row's subscription origin serves a
# localhost certificate the serve's JVM trusts through scoped options; its key and trust store are made here the
# same way and published beside the bundle files. The case module names them by these leaves.
SSH_RELAY_TLS = (("certificate", "ssh-relay-localhost.pem"), ("privateKey", "ssh-relay-localhost.key"),
                 ("trustStore", "ssh-relay-trust.jks"))
# windows-document-cold.cache-bytes: the cold module with an owned in-guest subscription source. The job makes the source's
# body from a fixed recipe, its localhost certificate, key and trust store as it does the responsive row's, and the stored
# locations the product must commit for that body, from the same recipe; none of them crosses back.
DOCUMENT_CACHE = "cache-bytes"
CACHE_ENTRIES = 256
CACHE_BODY_LEAF = "document-cache-subscription.txt"
CACHE_TLS = (("certificate", "document-cache-localhost.pem"), ("privateKey", "document-cache-localhost.key"),
             ("trustStore", "document-cache-trust.jks"))
CACHE_SUBSCRIPTION_NAME = "Owned cache"
# windows-document-cold.gui-picker: the cold module with the GUI's own file picker (windows_document_gui_picker on an
# owned desktop, windows_no_tray_desktop). Two small routing documents in the product's own export form, each with its
# own suffixes, so every import the row makes changes the committed rules; the GUI shows them on its routing screen.
DOCUMENT_PICKER = "gui-picker"
PICKER_ENTRIES = 512
PICKER_INPUTS = (("pickerFirst", "document-picker-first.json", "first"), ("pickerSecond", "document-picker-second.json", "second"))
PRINCIPAL_WINDOW = "document-principal-window"
LOCAL_SERVICE = "S-1-5-19"
_DOMAIN_BOUNDARY = re.compile(r"[,\n\r\t ]")
_ROUND_TRIP_UTC = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,7}))?Z\Z")


class Refused(Exception):
    """Refused before any guest effect: exit 2."""


class KnownFailure(Exception):
    """Nothing is left running and the outcome is known: exit 1. The one exception is a close hold's release program the
    finished owner proved it consumed (collector_release_unproven): it stays open, and its fence blocks the VM's next job."""


class Unknown(Exception):
    """A lost reply, a parked owner, a passed deadline or an open child outcome: exit 3, nothing is stopped."""


class ProgramDeadline(Unknown):
    """A guest program still open at its deadline. Its outcome is unknown, and it is never sent again."""


class ReleaseParked(Exception):
    """A close hold's release program named why it parked: it sleeps for good and never exits."""


def token(value, limit=120):
    """Character-safe text for a receipt. It keeps the words it is given, so callers pass only finite codes."""
    return _TOKEN_CHARACTERS.sub("_", str(value))[:limit] or "unspecified"


WIRE_EXCERPT_BYTES = 4096  # What one exchange's diagnosis reads back of each wire file, from its end.
PUSH_TEXT_LIMIT = 160


def escaped_bytes(raw, limit=PUSH_TEXT_LIMIT):
    """Wire bytes as ASCII text, the last ``limit`` characters: a backslash doubled, every byte outside ASCII as \\xNN.

    So a raw 0xFF on the wire reads \\xff and QGA's own JSON escape for U+FFFD reads \\\\ufffd: the two never look alike.
    """
    text = bytes(raw).replace(b"\\", b"\\\\").decode("ascii", "backslashreplace")
    return text[-limit:]


def qga_exchange_facts(received, lines):
    """What one QGA exchange's own wire bytes say, for a push diagnosis only; it never decides an outcome.

    ``received`` is every byte the canonical call() read on its connection (qga.partial-wire's growth): whatever
    preceded its 0xFF sentinel, which it discarded as stale, then the sync reply and the command's reply. ``lines`` is
    the parsed lines it kept (qga.wire's growth). The last error reply names QGA's class and text, such as
    ``JSON parse error, stray '\\ufffd'``.
    """
    received, lines = bytes(received or b""), bytes(lines or b"")
    head, sentinel, tail = received.partition(b"\xff")
    facts = {"receivedBytes": len(received), "sentinels": received.count(b"\xff"),
             "beforeSentinel": escaped_bytes(head) if sentinel else None,
             "afterSentinel": escaped_bytes(tail) if sentinel else escaped_bytes(received),
             "qgaClass": None, "qgaDesc": None}
    for line in reversed(lines.split(b"\n")):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        error = value.get("error") if type(value) is dict else None
        if type(error) is dict:
            facts["qgaClass"] = token(error.get("class"), 64)
            desc = error.get("desc")
            facts["qgaDesc"] = json.dumps(desc)[1:-1][:PUSH_TEXT_LIMIT] if type(desc) is str else None
            break
    return facts


def collector_root_forms(sid):
    """Every security record collector_contract.root_policy takes for a collector root of this ordinary user."""
    return tuple({"ownerSid": "S-1-5-18", "sddl": "O:SYD:" + form + COLLECTOR_ROOT_ACES.format(sid=sid)} for form in COLLECTOR_ROOT_FORMS)


_DACL_CONTROL = re.compile(r"D:([A-Z]{0,8})(?=\(|$)")


def root_shape(security, sid):
    """A refused collector root's finite shape for the receipt: owner, DACL control flags and whether its ACEs are ours."""
    try:
        sddl = security["sddl"]
        owner = "owner-system" if security["ownerSid"] == "S-1-5-18" and sddl.startswith("O:SYD:") else "owner-other"
        control = _DACL_CONTROL.search(sddl)
        flags = "dacl-unparsed" if control is None else "dacl-" + (control.group(1) or "none")
        aces = "aces-exact" if control is not None and sddl[control.end():] == COLLECTOR_ROOT_ACES.format(sid=sid) else "aces-other"
    except (TypeError, KeyError, AttributeError):
        return "unreadable"
    return owner + ":" + flags + ":" + aces


def guest_code(value):
    """A guest refusal crosses only as its own closed code; other text stays in the private index."""
    return value if isinstance(value, str) and _GUEST_CODE.fullmatch(value) else "unclassified"


def _setup_reason(error):
    """A guard's own finite word; an OSError's text would carry host paths."""
    word = str(error) if type(error) is ValueError else ""
    return word if _SETUP_WORD.fullmatch(word) else type(error).__name__


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("guest_output_duplicate_key")
        result[key] = value
    return result


def batches(values, size):
    values = list(values)
    return [values[start:start + size] for start in range(0, len(values), size)]


def ancestors(paths):
    """Every existing parent a pinned path needs, outermost first, without duplicates."""
    found = []
    for path in paths:
        for parent in reversed(PureWindowsPath(path).parents):
            if str(parent) not in found:
                found.append(str(parent))
    return found


# Folded renderer: native slices come from the current owner, never a copy.
def fragments(owner_source, emitter):
    text = owner_source.decode("utf-8-sig")
    start = text.index("Add-Type -TypeDefinition @'\n")
    end = text.index("\npublic sealed class RetainedRawPump", start)
    native = text[start:end] + "\n'@ -ReferencedAssemblies @('System','System.Core')\n"
    start = text.index("function Assert-NativeIdentity(")
    assertions = text[start:text.index("function Add-FilePin(", start)]

    def block(source, name):
        found = source.index("public static class " + name)
        start = source.rindex("Add-Type -TypeDefinition @'", 0, found)
        end = source.index("\n'@ -ReferencedAssemblies @('System','System.Core')", found)
        return source[start:end] + "\n'@ -ReferencedAssemblies @('System','System.Core')\n"
    readonly = block(emitter._HELD_BODY, "VpnHeldProgram")
    start = readonly.index(" public static string Identity(")
    readonly = readonly[:start] + readonly[readonly.index(" public static int Refusal(", start):]
    if readonly.count("public static class VpnHeldProgram {") != 1:
        raise ValueError("publisher_fixed_held_type")
    readonly = readonly.replace("public static class VpnHeldProgram {", "public static class VpnPublisherFile {", 1)
    return {"NATIVE": native, "ASSERTIONS": assertions, "READONLY": readonly,
            "CREATE_DIRECTORY": block(emitter._ENDPOINT, "VpnCreateArtifactDirectory")}


def held_program_type(emitter):
    """The VpnHeldProgram type a saved-source launcher defines before its program runs. A collector template
    calls it for its native bridge, so on the stdin route the job defines it, from the same pinned emitter."""
    body = emitter._HELD_BODY
    found = body.index("public static class VpnHeldProgram")
    start = body.rindex("Add-Type -TypeDefinition @'", 0, found)
    end = body.index("\n'@ -ReferencedAssemblies @('System','System.Core')", found)
    return body[start:end] + "\n'@ -ReferencedAssemblies @('System','System.Core')\n"


def bound_input(value):
    """The closed program input as a gzip literal; the guest decoder refuses any other length."""
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if not 1 <= len(data) <= INPUT_BYTES:
        raise ValueError("guest_program_input_bound")
    encoded = base64.b64encode(gzip.compress(data, mtime=0)).decode("ascii")
    limit = str(INPUT_BYTES)
    return ("$iz=[IO.MemoryStream]::new([Convert]::FromBase64String('" + encoded + "'));"
            "$ig=[IO.Compression.GZipStream]::new($iz,[IO.Compression.CompressionMode]::Decompress)\n"
            "try{$ib=[byte[]]::new(" + limit + "+1);$il=0;while(($ic=$ig.Read($ib,$il," + limit + "+1-$il)) -gt 0){$il+=$ic;"
            "if($il -gt " + limit + "){throw 'IN_INPUT_BOUND'}};if($il -ne " + str(len(data)) + "){throw 'IN_INPUT_LENGTH'};"
            "$m=[Text.UTF8Encoding]::new($false,$true).GetString($ib,0,$il)|ConvertFrom-Json}finally{$ig.Dispose()}")


def fill_template(template, replacements):
    for name, value in replacements.items():
        marker = "@@" + name + "@@"
        if template.count(marker) != 1:
            raise ValueError("guest_template_marker:" + name)
        template = template.replace(marker, value)
    if "@@" in template:
        raise ValueError("guest_template_unbound")
    return template


def wrap_output(text, limit=MAX_STDOUT_BYTES):
    """Inline protocol wrapper: stdout is gzip+base64 JSON, so terminals stay small."""
    return ("$protocolResult= & {\n" + text + "\n}\n"
            "$vcRaw=[Text.UTF8Encoding]::new($false).GetBytes(($protocolResult|ConvertTo-Json -Depth 12 -Compress))\n"
            "$vcMemory=[IO.MemoryStream]::new();$vcZip=[IO.Compression.GZipStream]::new($vcMemory,[IO.Compression.CompressionMode]::Compress,$true)\n"
            "$vcZip.Write($vcRaw,0,$vcRaw.Length);$vcZip.Dispose()\n"
            "$vcOut=[Convert]::ToBase64String($vcMemory.ToArray());if($vcOut.Length -gt " + str(limit) + "){throw 'GUEST_OUTPUT_BOUND'}\n"
            "[Console]::Out.Write($vcOut)\n")


def check_source(source):
    """ASCII, no BOM, within the largest program proven on the stdin route."""
    if type(source) is not str or source.startswith("\ufeff"):
        raise ValueError("guest_source_bom")
    try:
        raw = source.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("guest_source_ascii") from None
    if not 0 < len(raw) <= MAX_SOURCE_BYTES:
        raise ValueError("guest_source_bound")
    return raw


def context_source(guest, user, native, administrator=None, approving=None):
    """Read-only and not boot-bound: this is what the boot-bound programs are built from.

    An update row also reads the SID of the fixture's administrator account, the one a grant would approve with. A row
    that another Administrators account approves (RECIPES approver) reads that account's SID as well: approving.
    """
    marker = "[Console]::WriteLine(($result|ConvertTo-Json -Depth 6 -Compress))"
    session = guest.powershell_source(user)
    if session.count(marker) != 1:
        raise ValueError("windows_context_source")
    if administrator is not None and (type(administrator) is not str or _ACCOUNT.fullmatch(administrator) is None):
        raise ValueError("windows_context_administrator")
    if approving is not None and (administrator is None or type(approving) is not str or _ACCOUNT.fullmatch(approving) is None
                                  or approving.lower() == administrator.lower()):
        raise ValueError("windows_context_administrator")
    admin = "" if administrator is None else "administratorSid=[string](Get-LocalUser -Name '" + administrator + "').SID.Value;"
    if approving is not None:
        admin += "approvingAdministratorSid=[string](Get-LocalUser -Name '" + approving + "').SID.Value;"
    body = session.replace(marker, "$sessionFacts=$result") + native + (
        "$scenarioOs=Get-CimInstance Win32_OperatingSystem\n"
        "$r=[ordered]@{sessionFacts=$sessionFacts;machineGuid=[string](Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -Name MachineGuid).MachineGuid;"
        "hardwareUuid=[string](Get-CimInstance Win32_ComputerSystemProduct).UUID;bootIdentifier=[OrdinaryNativeFacts]::BootIdentifier();"
        "bootFileTimeUtc=$scenarioOs.LastBootUpTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture);"
        "profileRoot=[string](Get-ItemProperty -LiteralPath ('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\'+$sessionFacts.expectedSid) -Name ProfileImagePath).ProfileImagePath;"
        + admin + "systemToken=@([OrdinaryNativeFacts]::Token())}\n"
        "[pscustomobject]$r\n")
    return wrap_output(body)


CLEAN_START_IMAGES = (PRODUCT_GUI, CLI_LEAF, RUNTIME_LEAF, INSTALL_HELPER[-1], VPN_BROKER[-1])
_CENSUS_IMAGE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,79}\Z")


def _ps_literal(text):
    if type(text) is not str or not text or any(ord(c) < 32 or ord(c) > 126 for c in text):
        raise ValueError("clean_start_path")
    return "'" + text.replace("'", "''") + "'"


# What else a row could leave behind that the next row's start would inherit, by the product's names (review finding 10):
# a service, a firewall rule, a Run entry (machine or any loaded user hive) named for the product or pointing into its
# install or Python folder.
CLEAN_START_NAMES = ("VPN Control", "vpn-control", "VpnControl")
CLEAN_START_COUNTS = ("tasks", "services", "firewallRules", "runEntries")


def clean_start_source(installed, python):
    """Read-only, as SYSTEM: the lower-case image names of every process of the product's images, or running from the
    install or Python folder, and how many ordinary tasks (VpnControlOrdinary-*), services, firewall rules and Run
    entries named for the product (or, for a service or Run entry, pointing into those folders) exist. Nothing is
    changed."""
    roots = "@(" + ",".join(_ps_literal(path + "\\") for path in (installed, python)) + ")"
    images = "@(" + ",".join(_ps_literal(name) for name in CLEAN_START_IMAGES) + ")"
    names = "@(" + ",".join(_ps_literal(name) for name in CLEAN_START_NAMES) + ")"
    body = ("$ErrorActionPreference='Stop'\n"
            "$images=" + images + "\n$roots=" + roots + "\n$names=" + names + "\n"
            "function Test-Product([string]$text){if(-not $text){return $false};foreach($n in $names){if($text.IndexOf($n,[StringComparison]::OrdinalIgnoreCase) -ge 0){return $true}};"
            "foreach($r in $roots){if($text.IndexOf($r,[StringComparison]::OrdinalIgnoreCase) -ge 0){return $true}};return $false}\n"
            "$found=@(Get-CimInstance Win32_Process|Where-Object{$name=([string]$_.Name).ToLowerInvariant();$path=[string]$_.ExecutablePath;"
            "($images -contains $name) -or ($path -and @($roots|Where-Object{$path.StartsWith($_,[StringComparison]::OrdinalIgnoreCase)}).Count -gt 0)}"
            "|ForEach-Object{([string]$_.Name).ToLowerInvariant()}|Sort-Object -Unique)\n"
            "$tasks=@(Get-ScheduledTask|Where-Object{$_.TaskName -like 'VpnControlOrdinary-*'})\n"
            "$services=@(Get-CimInstance Win32_Service|Where-Object{(Test-Product ([string]$_.Name)) -or (Test-Product ([string]$_.DisplayName)) -or (Test-Product ([string]$_.PathName))})\n"
            "$rules=@(foreach($n in $names){Get-NetFirewallRule -DisplayName ('*'+$n+'*')})\n"
            "$keys=@('Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
            "'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run')+"
            "@(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS'|ForEach-Object{'Registry::HKEY_USERS\\'+$_.PSChildName+'\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'})\n"
            "$run=0\nforeach($k in $keys){if(Test-Path -LiteralPath $k){$item=Get-Item -LiteralPath $k;"
            "foreach($v in $item.GetValueNames()){if((Test-Product $v) -or (Test-Product ([string]$item.GetValue($v)))){$run++}}}}\n"
            "[pscustomobject]@{processes=[string[]]$found;tasks=[int]$tasks.Count;services=[int]$services.Count;"
            "firewallRules=[int]$rules.Count;runEntries=[int]$run}\n")
    return wrap_output(body)


def decode_stdout(terminal):
    """The gzip+base64 JSON of an ended program; anything else stays a ValueError."""
    if (terminal.get("exited") is not True or type(terminal.get("exitcode")) is not int or terminal["exitcode"] != 0
            or terminal.get("out-truncated", False) or terminal.get("err-truncated", False)):
        raise ValueError("guest_program_failed")
    stdout = base64.b64decode(terminal.get("out-data", ""), validate=True)
    if base64.b64decode(terminal.get("err-data", ""), validate=True) or not 0 < len(stdout) <= MAX_STDOUT_BYTES:
        raise ValueError("guest_output_bound")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(stdout, validate=True))) as stream:
            raw = stream.read(MAX_DECODED_BYTES + 1)
    except (OSError, EOFError, zlib.error):
        raise ValueError("guest_output_gzip") from None
    if len(raw) > MAX_DECODED_BYTES:
        raise ValueError("guest_output_bound")
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
    if type(value) is not dict:
        raise ValueError("guest_output_shape")
    return value


def refused_before_effects(terminal):
    """The boot-bound prelude's own refusal: it exits 3 before any file effect, in plain JSON."""
    if terminal.get("exitcode") != 3:
        return False
    try:
        value = json.loads(base64.b64decode(terminal.get("out-data", ""), validate=True).decode("utf-8-sig"))
    except ValueError:
        return False
    return type(value) is dict and value.get("state") == "refused-before-file-effects" and value.get("fileEffects") is False


def thrown_code(stderr, source):
    """The first code an ended program's stderr names that its own source holds as a literal, else the first cmdlet its
    error record names that the source calls, else nothing. No other guest text crosses."""
    text = stderr[:MAX_TERMINAL_BYTES]
    for found in _THROWN_CODE.finditer(text):
        if "'" + found[1] + "'" in source:
            return ":" + found[1]
    for found in _FAILED_CMDLET.finditer(text):
        if found[1] + "-" + found[2] in source:
            return ":" + found[1] + "-" + found[2]
    return ""


def unreadable_reason(terminal, error, source):
    """Why an ended program's reply did not decode, in finite words a receipt may carry.

    Natively (906a0bb7, 2026-11-16) one code, system_run_unreadable, stood for a nonzero exit, a signal, a truncated
    stream, stderr, and every stdout or custody check, while the terminal that told them apart stayed on the host.
    """
    if type(terminal.get("exitcode")) is not int:
        return "signal"
    if terminal.get("out-truncated", False) or terminal.get("err-truncated", False):
        return "truncated"
    try:
        stderr = base64.b64decode(terminal.get("err-data", ""), validate=True).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return "stderr_encoding"
    if terminal["exitcode"] != 0 or stderr:
        return ("exit_%d" % terminal["exitcode"] if terminal["exitcode"] != 0 else "stderr") + thrown_code(stderr, source)
    word = str(error) if type(error) is ValueError else ""
    if word in _DECODE_WORDS:
        return _DECODE_WORDS[word]
    if word.startswith("transfer_") and _SETUP_WORD.fullmatch(word):
        return "custody:" + word  # windows_artifact_transfer's own check of the program's actor and boot.
    for kind, name in ((UnicodeDecodeError, "utf8"), (json.JSONDecodeError, "json"), (binascii.Error, "base64")):
        if isinstance(error, kind):
            return name
    return "decode:" + type(error).__name__


def layout(operation, context, row):
    """Every guest path a row may name, derived from the operation and observed profile only."""
    local = context["localAppData"]
    workspace, root = WORKSPACE_PREFIX + operation, local + "\\" + ROOT_PREFIX + operation
    python, installed = local + "\\" + PYTHON_RELATIVE, local + "\\" + INSTALL_RELATIVE
    paths = {"workspace": workspace, "operationRoot": root, "python": python, "pythonExe": python + "\\python.exe",
             "installed": installed, "cli": installed + "\\" + CLI_LEAF, "productWorkspace": root + "\\workspace",
             "workerRequest": root + "\\worker-request.json", "bootstrapRequest": root + "\\bootstrap-request.json",
             "pythonLog": root + "\\python-install.log", "msiLog": root + "\\msi-install.log",
             "msiUninstallLog": root + "\\msi-uninstall.log", "gui": installed + "\\" + PRODUCT_GUI,
             "allowance": workspace + "\\" + ALLOWANCE_LEAF}
    if row.get("reboot"):
        paths["file:trafficInput"] = workspace + "\\" + TRAFFIC_LEAF
    if row.get("document"):
        paths.update(documentInput=workspace + "\\" + DOCUMENT_INPUT_LEAF, documentTemp=root + "\\" + DOCUMENT_TEMP,
                     principalEndpoint=root + "\\workspace\\activation.port")
    for relative, role, _ in row["guestFiles"]:
        # A file of an update bundle subfolder keeps that one folder, where its siblings expect it; any other file,
        # scripts/integration ones included, sits flat in the workspace.
        parts = relative.split("/")
        paths["file:" + role] = workspace + "\\" + (parts[1] + "\\" if len(parts) == 3 and parts[1] in UPDATE_FOLDERS else "") + parts[-1]
    # A row's generated files and the runtime extracted from its installed product sit beside its bundle files.
    for role, leaf in (*row.get("generated", ()), *row.get("extracted", ())):
        paths["file:" + role] = workspace + "\\" + leaf
    if row.get("package"):
        paths["file:package"] = workspace + "\\" + row["package"]["leaf"]
    if row.get("update"):
        fixture, tls = workspace + "\\mcp-update-fixture-" + fixture_id(operation), workspace + "\\" + UPDATE_TLS
        paths.update(fixtureRoot=fixture, fixtureContent=fixture + "\\content", fixtureState=fixture + "\\server-state",
                     fixtureReceipt=fixture + "\\content\\fixture-receipt.json", fixtureTarget=fixture + "\\content\\packages\\target",
                     faultReceipt=fixture + "\\content\\" + FAULT_RECEIPT_LEAF,
                     tls=tls, certificate=tls + "\\server-cert.pem", privateKey=tls + "\\server-key.pem",
                     trustStore=tls + "\\fixture-trust.p12", harness=workspace + "\\update-harness.py",
                     evidenceRoot=PROGRAM_DATA + "\\update-evidence-" + operation,
                     counterfeitRoot=INSTALL_JOBS, counterfeitCanary=INSTALL_JOBS + "\\" + COUNTERFEIT_CANARY)
        for stage in row["update"]["collectorStages"]:
            paths["collector:" + stage] = workspace + "\\system-collector-" + collector_operation(operation, stage)
    # A TUN grant's one collector: its machine records go under ProgramData\tun-evidence-<operation> (the observer's own).
    for stage in (row.get("tun") or {}).get("collectorStages", ()):
        paths["collector:" + stage] = workspace + "\\system-collector-" + collector_operation(operation, stage)
    return paths


def fixture_id(operation):
    return str(uuid.uuid5(uuid.UUID(operation), "windows-public-update-fixture"))


def release_budget(collector_seconds):
    """A release program's deadline: the budget of any program plus RELEASE_WORK_FACTOR times what its own collector took
    on the same pins, and never more than the collector's own budget."""
    return min(COLLECTOR_BUDGET_SECONDS, PROGRAM_BUDGET_SECONDS + RELEASE_WORK_FACTOR * math.ceil(max(0.0, collector_seconds)))


def collector_operation(operation, stage):
    """One SYSTEM collector per stage of one operation: the close hold names the final one before the task runs."""
    return str(uuid.uuid5(uuid.UUID(operation), "windows-public-update-collector:" + stage))


def decision_id(operation):
    """windows_uac_decision.decision_id: one decision per scenario, its terminal in the VM root's windows-uac folder."""
    return str(uuid.uuid5(uuid.UUID(operation), "windows-uac-decision"))


def update_subfolders(operation, row):
    """Closed folders of one update row or TUN grant, parents first, with the ordinary user's rights on each."""
    if not row.get("update"):
        stages = (row.get("tun") or {}).get("collectorStages", ())
        # A TUN grant: the collector chain's two folders beside the driver, and its one collector root.
        return [] if not stages else [*((name, "0x1200a9") for name in UPDATE_FOLDERS),
                                      *(("system-collector-" + collector_operation(operation, stage), "0x1200a9") for stage in stages)]
    fixture = "mcp-update-fixture-" + fixture_id(operation)
    folders = [(name, "0x1200a9") for name in (*UPDATE_FOLDERS, UPDATE_TLS, fixture, fixture + "\\content",
                                               fixture + "\\content\\packages", fixture + "\\content\\packages\\target")]
    folders.append((fixture + "\\server-state", "FA"))  # The user's own: the server writes its probe events and ready file here.
    folders += [("system-collector-" + collector_operation(operation, stage), "0x1200a9") for stage in row["update"]["collectorStages"]]
    return folders


# DER for one Java trust store: the public certificate only, no key, so it is built on the host.
def _der(tag, body):
    size = len(body)
    head = bytes([size]) if size < 0x80 else bytes([0x80 | ((size.bit_length() + 7) // 8)]) + size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + head + body


def _der_oid(text):
    parts = [int(part) for part in text.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body.extend(reversed(chunk))
    return _der(0x06, bytes(body))


def _der_integer(value):
    return _der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def pkcs12_key(password, salt, iterations, size, name="sha256"):
    """RFC 7292 appendix B.2 with ID 3, the MAC key of a PKCS #12 store."""
    u, v = hashlib.new(name).digest_size, hashlib.new(name).block_size
    secret = password.encode("utf-16-be") + b"\0\0"

    def stretch(raw):
        return (raw * (v * ((len(raw) + v - 1) // v) // len(raw) + 1))[:v * ((len(raw) + v - 1) // v)] if raw else b""
    block = bytearray(stretch(salt) + stretch(secret))
    output = b""
    while len(output) < size:
        digest = hashlib.new(name, bytes([3]) * v + bytes(block)).digest()
        for _ in range(iterations - 1):
            digest = hashlib.new(name, digest).digest()
        output += digest
        addend = int.from_bytes((digest * (v // u + 1))[:v], "big") + 1
        for at in range(0, len(block), v):
            block[at:at + v] = ((int.from_bytes(block[at:at + v], "big") + addend) % (1 << (8 * v))).to_bytes(v, "big")
    return output[:size]


def java_truststore(certificate, salt, iterations=2048):
    """One PKCS #12 trusted certificate entry, as keytool writes it: a certificate bag with Oracle's
    trusted key usage attribute, which is what makes a JVM read it as a trust anchor."""
    attributes = sorted([_der(0x30, _der_oid("2.16.840.1.113894.746875.1.1") + _der(0x31, _der_oid("2.5.29.37.0"))),
                         _der(0x30, _der_oid("1.2.840.113549.1.9.20") + _der(0x31, _der(0x1E, TRUSTSTORE_ALIAS.encode("utf-16-be"))))])
    bag = _der(0x30, _der_oid("1.2.840.113549.1.9.22.1") + _der(0xA0, _der(0x04, certificate)))
    contents = _der(0x30, _der(0x30, _der_oid("1.2.840.113549.1.12.10.1.3") + _der(0xA0, bag) + _der(0x31, b"".join(attributes))))
    data = _der_oid("1.2.840.113549.1.7.1")
    safe = _der(0x30, _der(0x30, data + _der(0xA0, _der(0x04, contents))))
    mac = hmac.new(pkcs12_key(TRUSTSTORE_PASSWORD, salt, iterations, 32), safe, "sha256").digest()
    mac_data = _der(0x30, _der(0x30, _der(0x30, _der_oid("2.16.840.1.101.3.4.2.1") + b"\x05\x00") + _der(0x04, mac))
                    + _der(0x04, salt) + _der_integer(iterations))
    return _der(0x30, _der_integer(3) + _der(0x30, data + _der(0xA0, _der(0x04, safe))) + mac_data)


def served_fault_receipt(fixture_raw, fault_raw, packages):
    """What native-install-failed serves: the pair's own fixture receipt with its failing MSI in the target's place.

    The failing MSI's derivation receipt (native_scenario_windows.fault_receipt admitted it) must name this pair's
    target as its parent and the staged failing MSI as its output, by digest and size. The served receipt is the pair's
    receipt with that one asset in the target build and the manifest; nothing else of it changes, so the fixture server
    serves the failing MSI under the target's version and source fingerprint. Returns the bytes and the served asset.
    """
    fixture, fault = json.loads(fixture_raw), json.loads(fault_raw)
    target, parent, output = packages["targetPackage"], fault["parent"]["asset"], fault["output"]["asset"]
    if (fault.get("kind") != "windows-native-install-failed-msi" or fault.get("sourceFingerprint") != fixture.get("sourceFingerprint")
            or parent.get("sha256") != target["sha256"] or parent.get("sizeBytes") != target["bytes"]
            or output.get("sha256") != packages["faultPackage"]["sha256"] or output.get("sizeBytes") != packages["faultPackage"]["bytes"]
            or fixture["manifest"]["assets"] != [parent] or fixture["builds"][1]["assets"] != [parent]
            or output.get("displayVersion") != parent.get("displayVersion") or _FIXTURE_FILE.fullmatch(output.get("fileName", "")) is None):
        raise ValueError("fault_receipt_join")
    served = json.loads(json.dumps(fixture))
    served["builds"][1]["assets"] = [output]
    served["manifest"]["assets"] = [output]
    return (json.dumps(served, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), output


def counterfeit_canary(operation):
    """The one file the ordinary user's counterfeit storage root holds: fixed bytes naming this operation."""
    return (json.dumps({"schemaVersion": 1, "kind": "vpn-control-counterfeit-protected-storage-canary", "operationId": operation,
                        "testOnly": True}, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def update_harness(inputs, hold):
    """The literal harness the dedicated driver admits: a docstring, then exactly two literal constants."""
    text = ('"""Literal public-update inputs of one scenario operation."""\n'
            "UPDATE_INPUTS = " + repr(inputs) + "\nSYSTEM_COLLECTOR_CLOSE_HOLD = " + repr(hold) + "\n")
    compile(text, "update harness", "exec")
    return text.encode("utf-8")


def version_build(version):
    """prepare_desktop_update_fixture.version_build: the update manifest's build number of a version."""
    value = 0
    for component in (*map(int, version.split(".")), 0):
        value = value * 20 + component
    return value


def bootstrap_inputs(row, paths, *, signer=None, worker_pin=None, encode=None):
    """The one bootstrap a row may run: qualificationArguments and the child are constants of the row."""
    mode = row["bootstrapMode"]
    if mode == "qualification":
        inputs = {"qualificationSourcePath": paths["file:child"], "qualificationArguments": list(row["qualificationArguments"])}
    elif mode == "python-install":
        inputs = {"pythonInstallerPath": paths["file:package"], "pythonTargetDir": paths["python"],
                  "pythonLogPath": paths["pythonLog"], "pythonInstallerSignerCertificateSha256": signer}
    else:
        inputs = {"pythonPath": paths["pythonExe"], "workerPath": paths["file:worker"], "workerRequestPath": paths["workerRequest"],
                  "workerRequestSha256": worker_pin["sha256"], "workerRequestPinBase64": base64.b64encode(encode(worker_pin)).decode("ascii")}
    return {"mode": mode, **inputs}


def traffic_input(token=UPSTREAM_TOKEN):
    """The pinned traffic sampler input: the in-guest upstream's fixed body; the port is the product's, at run time."""
    value = {"schemaVersion": 1, "mixedPort": None, "expectedBodyHex": token.encode("ascii").hex(), "sampleCount": 8,
             "intervalSeconds": 0.1, "ioTimeoutSeconds": 2}
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def update_traffic_input():
    """A connected update row's sampler input: the body of its own upstream, before the update and after the reconnect."""
    return traffic_input(UPDATE_UPSTREAM_TOKEN)


def document_input(entries=DOCUMENT_INPUT_ENTRIES):
    """The document rows' large routing document, byte for byte what the publisher's document-input action writes:
    the product's own export form (RoutingRulesTransfer.writeExport) with a fixed timestamp and unique suffixes."""
    head = ('{\n  "type": "vpn_control_routing_rules",\n  "version": 7,\n  "exported_at": "2026-01-01T00:00:00Z",\n  "rules": {\n'
            '    "ignore_rules": false,\n    "block_quic_udp_443": false,\n    "proxy_packages": [],\n    "direct_domain_suffixes": [')
    body = ",".join('\n      "d%07d.document.invalid"' % number for number in range(entries))
    return (head + body + "\n    ]\n  }\n}").encode("ascii")


def picker_suffixes(label, entries=PICKER_ENTRIES):
    return ["%s%04d.picker.invalid" % (label, number) for number in range(entries)]


def picker_input(label, entries=PICKER_ENTRIES):
    """One of the picker row's two documents: the product's export form with a fixed timestamp and its own suffixes."""
    head = ('{\n  "type": "vpn_control_routing_rules",\n  "version": 7,\n  "exported_at": "2026-01-01T00:00:00Z",\n  "rules": {\n'
            '    "ignore_rules": false,\n    "block_quic_udp_443": false,\n    "proxy_packages": [],\n    "direct_domain_suffixes": [')
    body = ",".join('\n      "%s"' % value for value in picker_suffixes(label, entries))
    return (head + body + "\n    ]\n  }\n}").encode("ascii")


def normalized_suffixes(values):
    """RoutingRulesCharacterImport's domain entries: each string split at , LF CR tab and space, trimmed, a leading
    *. and outer dots removed, lower-cased, first occurrence kept. A legacy newline-joined entry is many domains."""
    found = {}
    for value in values:
        for token in _DOMAIN_BOUNDARY.split(value):
            token = token.strip()
            token = token[2:] if token.startswith("*.") else token
            token = token.lstrip(".").rstrip(".").lower()
            if token:
                found.setdefault(token, None)
    return list(found)


LEGACY_ENTRIES = ("alpha.legacy.invalid\nbeta.legacy.invalid\r\ngamma.legacy.invalid",
                  "*.Delta.Legacy.Invalid\tepsilon.legacy.invalid,zeta.legacy.invalid",
                  "alpha.legacy.invalid", " .eta.legacy.invalid. ", "\n\r\n")


def legacy_newline_input():
    """A routing document whose domain entries are legacy joined lists, as an older store kept them in one string."""
    value = {"type": "vpn_control_routing_rules", "version": 7, "rules": {"ignore_rules": False, "block_quic_udp_443": False,
             "proxy_packages": [], "direct_domain_suffixes": list(LEGACY_ENTRIES)}}
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def routing_semantic_sha256(suffixes):
    """What the product's export of these rules is compared by: type, version and rules, never exported_at."""
    value = {"type": "vpn_control_routing_rules", "version": 7, "rules": {"ignore_rules": False, "block_quic_udp_443": False,
             "proxy_packages": [], "direct_domain_suffixes": list(suffixes)}}
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


def document_contexts(operation):
    """The 52 reserved transfer contexts the document action names: canonical, distinct and never the operation's own."""
    return [str(uuid.uuid5(uuid.UUID(operation), "windows-document-context-%02d" % number)) for number in range(DOCUMENT_CONTEXTS)]


def responsive_contexts(operation):
    """The responsive cases' own two transfer contexts: canonical, distinct, and never one of the 52 or the operation."""
    return [str(uuid.uuid5(uuid.UUID(operation), "windows-document-responsive-context-%d" % number)) for number in range(RESPONSIVE_CONTEXTS)]


def document_inputs(row, paths, product, operation):
    """The one document-acceptance request a row may run: its fixed case module, the three document modules, the
    public harness, the guest-made large document and the spool parent; nothing else. The responsive row adds its
    responsiveWork: the responsive cases, the runtime stages, the work fixture and its two producers, the TLS files
    this job made, two contexts of its own and the same large document."""
    inputs = {"cliPath": paths["cli"], "workspace": paths["productWorkspace"], "productVersion": product["productVersion"],
              "casesPath": paths["file:cases"], "harnessPath": paths["file:harness"],
              "documentAcceptance": {"schemaVersion": 1, "clientPath": paths["file:client"], "windowsPath": paths["file:windows"],
                                     "racePath": paths["file:race"], "largeRoutingInputPath": paths["documentInput"],
                                     "spoolTempParent": paths["documentTemp"], "contexts": document_contexts(operation),
                                     "endpointPinBeforeObservation": None}}
    if row["document"]["variant"] == DOCUMENT_RESPONSIVE:
        inputs["responsiveWork"] = {
            "schemaVersion": 1, "casesPath": paths["file:responsive"], "runtimeStagesPath": paths["file:runtime"],
            "fixtureWorkerPath": paths["file:workFixture"], "socksSourcePath": paths["file:socks"], "httpsSourcePath": paths["file:https"],
            "certificatePath": paths["file:certificate"], "privateKeyPath": paths["file:privateKey"],
            "trustStorePath": paths["file:trustStore"], "contexts": responsive_contexts(operation),
            "largeRoutingInputPath": paths["documentInput"]}
    return inputs


def cache_lines(entries=CACHE_ENTRIES):
    """The cache source's subscription lines: SOCKS links over documentation addresses and names that nothing contacts.

    Eight shapes in turn: ASCII, Cyrillic, CJK and a supplementary-plane remark, credentials and a quote, backslash and
    slash percent-encoded, a bracketed IPv6 host, a query part and no fragment at all (the remark is then the host)."""
    lines = []
    for number in range(entries):
        a, b = 1 + number % 254, 1 + (number * 7) % 254
        lines.append((
            "socks://192.0.2.%d:%d#Cache%%20%03d" % (a, 1080 + number, number),
            "socks://cache-%03d.document.invalid:%d#%%D0%%9A%%D1%%8D%%D1%%88%%20%d" % (number, 2000 + number, number),
            "socks://user%d:p%%40ss%d@198.51.100.%d:%d#cred-%d" % (number, number, b, 3000 + number, number),
            "socks://[2001:db8::%x]:%d#v6-%d" % (number + 1, 4000 + number, number),
            "socks://203.0.113.%d:%d" % (a, 5000 + number),
            "socks://cache-%d.document.invalid:%d?note=x#%%E7%%BC%%93%%E5%%AD%%98-%d" % (number, 6000 + number, number),
            "socks://192.0.2.%d:%d#%%F0%%9F%%93%%A6%%20box%%20%d" % (b, 7000 + number, number),
            "socks://198.51.100.%d:%d#quote%%22back%%5Cslash%%2F%d" % (a, 8000 + number, number),
        )[number % 8])
    return lines


def cache_body(entries=CACHE_ENTRIES):
    """What the cache source serves: the lines, LF-joined, UTF-8, ending in LF."""
    return ("\n".join(cache_lines(entries)) + "\n").encode("utf-8")


def _url_component(value):
    """ProxyParserTextCodec.decodeUrlComponent over this recipe's well-formed escapes: %XX bytes as UTF-8, + as a space."""
    if "%" not in value and "+" not in value:
        return value
    output, pending, index = [], bytearray(), 0
    while index < len(value):
        char = value[index]
        if char == "%" and index + 2 < len(value) and all(item in "0123456789abcdefABCDEF" for item in value[index + 1:index + 3]):
            pending.append(int(value[index + 1:index + 3], 16))
            index += 3
            continue
        if pending:
            output.append(pending.decode("utf-8", "strict"))
            pending.clear()
        output.append(" " if char == "+" else char)
        index += 1
    if pending:
        output.append(pending.decode("utf-8", "strict"))
    return "".join(output)


def stored_socks_location(line):
    """The product's stored location for one recipe line: LocationConfigs.encodeStoredLocation of
    ProxyLinkParser.parseSocksLink, profileToJson's 25 keys in order, written as CompactJson writes them.

    A model of the product's encoding for this recipe's shapes only; checked offline against the product's compiled
    encoder (the document cache tests record the strings it wrote)."""
    trimmed = line.strip()
    if not trimmed.startswith("socks://"):
        raise ValueError("cache_recipe_shape")
    rest = trimmed[len("socks://"):]
    head, _, fragment = rest.partition("#")
    remark = _url_component(fragment)
    authority = head.partition("?")[0]
    credentials, at, host_port = authority.partition("@")
    if not at:
        credentials, host_port = "", authority
    if host_port.startswith("["):
        host, _, port = host_port[1:].partition("]")
        port = port[1:] if port.startswith(":") else port
    else:
        host, _, port = host_port.rpartition(":")
    if not host or not port.isdigit() or host_port.count(":") > 1 and not host_port.startswith("["):
        raise ValueError("cache_recipe_shape")
    username, _, password = credentials.partition(":")
    value = {"type": "socks", "protocol": "socks", "remarks": remark if remark.strip() else host, "uuid": "",
             "username": _url_component(username), "server": host, "server_port": int(port), "password": _url_component(password),
             "method": "", "network": "tcp", "flow": "", "security": "", "sni": "", "fingerprint": "chrome", "public_key": "",
             "short_id": "", "path": "", "host_header": "", "service_name": "", "header_type": "none", "alter_id": 0,
             "vmess_security": "auto", "plugin": "", "plugin_options": "", "raw_link": trimmed}
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def cache_stored_locations(entries=CACHE_ENTRIES):
    """The committed cache the product must hold after refreshing the recipe's body: one stored location per line, in order."""
    return [stored_socks_location(line) for line in cache_lines(entries)]


def cache_input(paths):
    """The cache variant's part of the cold module's literal input: its held roles and the recipe's own digests."""
    body, stored = cache_body(), cache_stored_locations()
    newline = "\n".join(stored).encode("utf-8")
    return {"fixtureWorkerPath": paths["file:cacheFixture"], "runtimeStagesPath": paths["file:runtime"],
            "socksSourcePath": paths["file:socks"], "httpsSourcePath": paths["file:https"],
            "certificatePath": paths["file:certificate"], "privateKeyPath": paths["file:privateKey"],
            "trustStorePath": paths["file:trustStore"], "bodyPath": paths["file:cacheBody"], "bodySha256": _sha(body),
            "bodyBytes": len(body), "subscriptionName": CACHE_SUBSCRIPTION_NAME, "expectedLocations": stored,
            "expectedCount": len(stored), "expectedNewlineBytes": len(newline), "expectedNewlineSha256": _sha(newline)}


def picker_case_input(paths):
    """The picker variant's part of the cold module's literal input: its two modules, its two documents and their digests."""
    return {"modulePath": paths["file:picker"], "desktopPath": paths["file:pickerDesktop"],
            "firstInputPath": paths["file:pickerFirst"], "secondInputPath": paths["file:pickerSecond"],
            "firstSemanticSha256": routing_semantic_sha256(picker_suffixes("first")),
            "secondSemanticSha256": routing_semantic_sha256(picker_suffixes("second")), "suffixCount": PICKER_ENTRIES}


def cold_input(row, paths, operation):
    """The cold module's literal input: its variant, the document it imports and the digest its export must have.
    The cache variant's names its source's roles and the stored locations its refresh must commit instead, and the
    picker variant's its modules and its two documents."""
    variant = row["document"]["variant"]
    if variant == DOCUMENT_PICKER:
        value = {"schemaVersion": 1, "variant": variant, "operationId": operation, "picker": picker_case_input(paths)}
        return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if variant == DOCUMENT_CACHE:
        value = {"schemaVersion": 1, "variant": variant, "operationId": operation, "cache": cache_input(paths)}
        return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if variant == "legacy-newline":
        source, suffixes = paths["file:legacyInput"], normalized_suffixes(LEGACY_ENTRIES)
    else:
        source, suffixes = paths["documentInput"], ["d%07d.document.invalid" % number for number in range(DOCUMENT_INPUT_ENTRIES)]
    value = {"schemaVersion": 1, "variant": variant, "operationId": operation, "routingInputPath": source,
             "expectedSemanticSha256": routing_semantic_sha256(suffixes), "expectedSuffixCount": len(suffixes)}
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def principal_outcome(found):
    """The receipt's principal part from one principal-probe reply, or UNKNOWN while its task may still exist.

    The publisher sets registered before registering and ran before Run, so a reply naming either must show
    the task read absent, and a task that ran must also have been seen to end. One that never ran was refused.
    """
    task, result = found["task"], found["probe"]
    registered, ran = task.get("registered") is True, task.get("ran") is True
    if (registered or ran) and (task.get("deleted") is not True or ran and task.get("ended") is not True):
        raise Unknown("principal_probe_task_open")
    if not ran:
        return {"state": "refused"}
    live = found.get("before") == found.get("after") and (found.get("before") or {}).get("exists") is True
    denied = (type(result) is dict and result.get("state") == "observed" and result.get("actualSid") == LOCAL_SERVICE
              and result.get("accessDenied") is True and result.get("credentialOpened") is False and result.get("win32Error") == 5
              and result.get("credentialBytesRead") == 0 and task.get("principalSid") == LOCAL_SERVICE and task.get("logonType") == 5)
    reason = None if denied and live and task.get("resultRemoved") is True else (
        "window_closed" if not live else "result_missing" if result is None else "not_denied" if not denied else "result_left")
    return {"state": "observed" if reason is None else "failed", "reason": reason,
            "principalSid": task.get("principalSid"), "win32Error": result.get("win32Error") if type(result) is dict else None}


def boot_filetime(text):
    """A guest boot as readiness reports it, LastBootUpTime in UTC round-trip form, as the FILETIME the context program reads."""
    found = _ROUND_TRIP_UTC.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        return None
    try:
        moment = datetime.datetime(*(int(part) for part in found.groups()[:6]), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    delta = moment - datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    return str((delta.days * 86400 + delta.seconds) * 10 ** 7 + int((found[7] or "").ljust(7, "0")))


def runtime_authority(raw, digest):
    """The bundled runtime's digest from the installed native-helpers.json whose exact bytes its tree pin holds."""
    if len(raw) > AUTHORITY_BYTES or _sha(raw) != digest:
        raise ValueError("runtime_authority_bytes")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    authority = value.get("runtimeAuthority") if type(value) is dict else None
    if (type(value) is not dict or set(value) != {"schemaVersion", "policySha256", "artifacts", "runtimeAuthority"}
            or type(value["schemaVersion"]) is not int
            or value["schemaVersion"] != 1 or type(authority) is not dict
            or set(authority) != {"runtimeSha256", "runtimeSizeBytes", "authoritySourceSha256"}
            or not isinstance(authority["runtimeSha256"], str) or _SHA256.fullmatch(authority["runtimeSha256"]) is None
            or type(authority["runtimeSizeBytes"]) is not int or not 64 <= authority["runtimeSizeBytes"] <= 192 * 1024 * 1024):
        raise ValueError("runtime_authority_shape")
    return authority["runtimeSha256"]


def install_helper(raw, digest, pin):
    """The installer helper as the product build declares it in the installed native-helpers.json whose exact bytes its
    tree pin holds: the artifact's digest and size must be the installed helper's own pin, with the operations, machine
    and load policy DesktopWindowsPackagedHelperAdmission admits."""
    if len(raw) > AUTHORITY_BYTES or _sha(raw) != digest:
        raise ValueError("install_helper_manifest_bytes")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    artifacts = value.get("artifacts") if type(value) is dict else None
    found = [item for item in artifacts if type(item) is dict and item.get("name") == INSTALL_HELPER[-1]] if type(artifacts) is list else []
    if (len(found) != 1 or found[0].get("sha256") != pin["sha256"] or found[0].get("sizeBytes") != pin["nativeIdentity"]["sizeBytes"]
            or found[0].get("operations") != INSTALL_HELPER_OPERATIONS or found[0].get("machine") != "AMD64"
            or found[0].get("clrHeader") is not False or found[0].get("dependentLoadFlags") != 0x800):
        raise ValueError("install_helper_manifest")
    return {"path": pin["path"], "sha256": pin["sha256"], "sizeBytes": pin["nativeIdentity"]["sizeBytes"]}


def _same_path(left, right):
    return type(left) is str and type(right) is str and ntpath.normcase(ntpath.normpath(left)) == ntpath.normcase(ntpath.normpath(right))


def census_rows(value):
    """The publisher's SYSTEM process census, in its closed shape: each process of the image it was asked for, described
    through its own handle. A process that could not be opened or is no longer running carries only its ids."""
    fields = {"pid", "parentPid", "openError", "creationFileTime", "alive", "image", "argv", "token", "imageSha256", "imageSizeBytes",
              "parent"}
    if type(value) is not list or len(value) > CENSUS_LIMIT:
        raise ValueError("collector_census_shape")
    rows = []
    for item in value:
        if (type(item) is not dict or set(item) != fields or type(item["pid"]) is not int or not 0 < item["pid"] < 2 ** 32
                or type(item["parentPid"]) is not int or not 0 <= item["parentPid"] < 2 ** 32):
            raise ValueError("collector_census_shape")
        if item["openError"] is not None or item["alive"] is not True:
            if (item["openError"] is not None and type(item["openError"]) is not int) or item["alive"] not in (None, False):
                raise ValueError("collector_census_shape")
            rows.append({"pid": item["pid"], "parentPid": item["parentPid"], "live": False})
            continue
        token, parent = item["token"], item["parent"]
        if (not isinstance(item["creationFileTime"], str) or re.fullmatch(r"[1-9][0-9]{0,19}", item["creationFileTime"]) is None
                or not isinstance(item["image"], str) or type(item["argv"]) is not list or len(item["argv"]) > 16
                or not all(isinstance(value, str) for value in item["argv"])
                or not isinstance(item["imageSha256"], str) or _SHA256.fullmatch(item["imageSha256"]) is None
                or type(item["imageSizeBytes"]) is not int or type(token) is not dict
                or set(token) != {"sid", "sessionId", "elevated", "elevationType"} or not isinstance(token["sid"], str)
                or not all(type(token[key]) is int for key in ("sessionId", "elevated", "elevationType"))
                or type(parent) is not dict or set(parent) != {"pid", "openError", "alive", "creationFileTime", "image"}
                or parent["pid"] != item["parentPid"]):
            raise ValueError("collector_census_shape")
        rows.append({**item, "creationFileTime": int(item["creationFileTime"]), "live": True})
    return rows


def backup_journal(value):
    """One SeBackupPrivilege open of an owner-only product file as the publisher journaled it: the privilege enabled on
    its own thread's impersonation token for that one open, with backup semantics and read access only, then dropped
    and reverted, the process token's own state unchanged."""
    fields = {"privilege", "scope", "processStateBefore", "processStateAfter", "enabledForOpen", "disabledAfterOpen", "reverted",
              "openError", "access", "share", "flags"}
    if (type(value) is not dict or set(value) != fields or value["privilege"] != "SeBackupPrivilege" or value["scope"] != "thread-impersonation"
            or value["processStateBefore"] not in (1, 2) or value["processStateAfter"] != value["processStateBefore"]
            or value["enabledForOpen"] is not True or value["disabledAfterOpen"] is not True or value["reverted"] is not True
            or value["openError"] != 0 or value["access"] != 0x80020000 or value["share"] != 1 or value["flags"] != 0x02200000):
        raise ValueError("collector_backup_read")
    return value


def owner_process(rows, serve, cli, sid, session):
    """The process the product runs its controller in, which the installer helper names as its owner.

    The census of the CLI image must hold the serve the owner started, as it recorded it. The installed jpackage
    launcher relaunches itself once into a child of the same image that runs the JVM; with no such child the serve
    is the controller. Nothing else of that image may be the serve's child.
    """
    def ordinary(row):
        return (row["live"] and _same_path(row["image"], cli) and row["token"]["sid"] == sid and row["token"]["elevated"] == 0
                and row["token"]["sessionId"] == session)
    served = [row for row in rows if row["pid"] == serve["pid"]]
    if len(served) != 1 or not ordinary(served[0]) or served[0]["creationFileTime"] != serve["creationFileTime"]:
        raise ValueError("collector_owner_serve")
    children = [row for row in rows if row["parentPid"] == serve["pid"] and row["pid"] != serve["pid"]]
    if not children:
        return {"pid": serve["pid"], "creationFileTime": serve["creationFileTime"], "relaunched": False}
    if len(children) != 1 or not ordinary(children[0]) or children[0]["creationFileTime"] <= serve["creationFileTime"]:
        raise ValueError("collector_owner_child")
    return {"pid": children[0]["pid"], "creationFileTime": children[0]["creationFileTime"], "relaunched": True}


def participating_copy(rows, copy, cli, digest, sid, session):
    """The participating copy in a SYSTEM census of the CLI image: exactly the serve the case started, as the owner recorded
    it, live, unelevated as the ordinary user in its session, running the installed launcher's own bytes."""
    found = [row for row in rows if row["pid"] == copy["pid"]]
    if (len(found) != 1 or not found[0]["live"] or found[0]["creationFileTime"] != copy["creationFileTime"]
            or not _same_path(found[0]["image"], cli) or found[0]["imageSha256"] != digest or found[0]["token"]["sid"] != sid
            or found[0]["token"]["elevated"] != 0 or found[0]["token"]["sessionId"] != session):
        raise ValueError("collector_participating_copy")
    return found[0]


def install_actors(rows, *, helper, job, owner, administrator_sid, sid, session):
    """The installer job's elevated coordinator and its original-user worker, live, from one SYSTEM census.

    Exactly one live process of the admitted helper image per role runs with this job and this owner as its arguments.
    The coordinator runs elevated as the approving administrator, the worker unelevated as the ordinary user, both in
    the ordinary session, and the worker was born after its coordinator. Their parents are recorded, never assumed:
    AppInfo should give the coordinator the owner that asked for it, and the secondary logon service the worker its
    coordinator. Returns the collector request's actors and the facts a receipt keeps.
    """
    found = {}
    for role, verb in INSTALL_ROLES:
        matches = [row for row in rows if row["live"] and len(row["argv"]) == 5 and row["argv"][1] == verb and row["argv"][2] == job]
        if len(matches) != 1:
            raise ValueError("collector_" + role + "_count_" + str(min(len(matches), 9)))
        row = matches[0]
        if (not _same_path(row["image"], helper["path"]) or row["imageSha256"] != helper["sha256"]
                or row["imageSizeBytes"] != helper["sizeBytes"] or row["argv"][3:] != [str(owner["pid"]), str(owner["creationFileTime"])]):
            raise ValueError("collector_" + role + "_identity")
        principal, elevated = (administrator_sid, 1) if role == "coordinator" else (sid, 0)
        if row["token"]["sid"] != principal or row["token"]["elevated"] != elevated or row["token"]["sessionId"] != session:
            raise ValueError("collector_" + role + "_token")
        found[role] = row
    coordinator, worker = found["coordinator"], found["worker"]
    if worker["creationFileTime"] <= coordinator["creationFileTime"] or worker["pid"] == coordinator["pid"]:
        raise ValueError("collector_worker_generation")
    actors = {role: {"pid": row["pid"], "creationFileTime": row["creationFileTime"], "image": helper["path"], "sha256": helper["sha256"],
                     "sid": row["token"]["sid"], "sessionId": session} for role, row in found.items()}

    def parent(row, expected):
        record = row["parent"]
        known = record["alive"] is True and record["openError"] is None
        return {"pid": row["parentPid"], "alive": known,
                "matches": row["parentPid"] == expected["pid"] and (not known or record["creationFileTime"] == str(expected["creationFileTime"]))}
    facts = {"helperSha256": helper["sha256"], "owner": owner,
             "coordinator": {"pid": coordinator["pid"], "creationFileTime": coordinator["creationFileTime"], "sid": coordinator["token"]["sid"],
                             "elevated": 1, "elevationType": coordinator["token"]["elevationType"], "sessionId": session,
                             "argv0MatchesImage": _same_path(coordinator["argv"][0], helper["path"]), "parent": parent(coordinator, owner)},
             "worker": {"pid": worker["pid"], "creationFileTime": worker["creationFileTime"], "sid": worker["token"]["sid"],
                        "elevated": 0, "elevationType": worker["token"]["elevationType"], "sessionId": session,
                        "argv0MatchesImage": _same_path(worker["argv"][0], helper["path"]),
                        "parent": parent(worker, {"pid": coordinator["pid"], "creationFileTime": coordinator["creationFileTime"]})}}
    return actors, facts


def returned_actors(value, *, need, installed, target_files, sid, session):
    """The returned owner, and GUI where the case kept one, exactly as the case recorded them before returned-cleanup."""
    if (type(value) is not dict or set(value) != {"actors", "jobId", "operationId"} or value["jobId"] != need.get("jobId")
            or value["operationId"] != need.get("productOperationId") or type(value["actors"]) is not dict
            or set(value["actors"]) not in ({"owner"}, {"owner", "gui"})):
        raise ValueError("collector_returned_actors")
    prefix = installed.rstrip("\\") + "\\"
    for actor in value["actors"].values():
        image = actor.get("image") if type(actor) is dict else None
        relative = image[len(prefix):].replace("\\", "/") if isinstance(image, str) and image.casefold().startswith(prefix.casefold()) else None
        record = next((item for name, item in target_files.items() if relative is not None and name.casefold() == relative.casefold()), None)
        if (type(actor) is not dict or set(actor) != {"pid", "creationFileTime", "image", "sha256", "sid", "sessionId"}
                or type(actor["pid"]) is not int or not 0 < actor["pid"] < 2 ** 32 or type(actor["creationFileTime"]) is not int
                or actor["creationFileTime"] <= 0 or relative is None or relative.casefold() not in ("vpn-control.exe", "vpn-control-cli.exe") or record is None
                or actor["sha256"] != record["sha256"] or actor["sid"] != sid or actor["sessionId"] != session):
            raise ValueError("collector_returned_actor")
    return value["actors"]


def vpn_broker(raw, digest, pin):
    """The scoped VPN broker as the product build declares it in the installed native-helpers.json whose exact bytes its
    tree pin holds: the artifact's digest and size must be the installed broker's own pin, with the one operation,
    machine and load policy DesktopWindowsVpnHelperAdmission admits."""
    if len(raw) > AUTHORITY_BYTES or _sha(raw) != digest:
        raise ValueError("vpn_broker_manifest_bytes")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    artifacts = value.get("artifacts") if type(value) is dict else None
    found = [item for item in artifacts if type(item) is dict and item.get("name") == VPN_BROKER[-1]] if type(artifacts) is list else []
    if (len(found) != 1 or found[0].get("sha256") != pin["sha256"] or found[0].get("sizeBytes") != pin["nativeIdentity"]["sizeBytes"]
            or found[0].get("operations") != VPN_BROKER_OPERATIONS or found[0].get("machine") != "AMD64"
            or found[0].get("clrHeader") is not False or found[0].get("dependentLoadFlags") != 0x800):
        raise ValueError("vpn_broker_manifest")
    return {"path": pin["path"], "sha256": pin["sha256"], "sizeBytes": pin["nativeIdentity"]["sizeBytes"]}


def tun_actors(rows, *, serve, worker, cli, broker, runtime_sha256, administrator_sid, sid, session):
    """A TUN grant's controller, its approved broker and the broker's runtime, live, from one SYSTEM census.

    The serve is the one the owner recorded, and the census must hold it as the worker's own child: live, the installed
    CLI image, unelevated as the ordinary user in the ordinary session. The controller is the one CLI process the serve
    relaunched into, or the serve itself. Exactly one broker of the installed image runs, elevated as the approving
    administrator in the ordinary session, born after the controller, with the controller, the ordinary SID and the
    bundled runtime's digest as its arguments, as DesktopWindowsVpnHelperAdmission builds them. Exactly one sing-box.exe
    it started after it runs from a private stage of its own under ProgramData, elevated the same, with the runtime's
    own bytes. Anything else it started (its console) is recorded. Parents are recorded, never assumed: AppInfo should
    give the broker its controller. Returns the TUN collector request's three actors and the facts a receipt keeps.
    """
    def ordinary(row):
        return (row["live"] and _same_path(row["image"], cli["path"]) and row["imageSha256"] == cli["sha256"] and row["token"]["sid"] == sid
                and row["token"]["elevated"] == 0 and row["token"]["sessionId"] == session)

    def elevated(row):
        return row["token"]["sid"] == administrator_sid and row["token"]["elevated"] == 1 and row["token"]["sessionId"] == session
    served = [row for row in rows if row["pid"] == serve["pid"]]
    if (len(served) != 1 or not ordinary(served[0]) or served[0]["creationFileTime"] != serve["creationFileTime"]
            or served[0]["parentPid"] != worker["pid"] or served[0]["creationFileTime"] <= worker["creationFileTime"]):
        raise ValueError("collector_tun_serve")
    relaunched = [row for row in rows if row["parentPid"] == serve["pid"] and row["pid"] != serve["pid"] and row["live"]
                  and _same_path(row["image"], cli["path"])]
    if len(relaunched) > 1 or any(not ordinary(row) or row["creationFileTime"] <= serve["creationFileTime"] for row in relaunched):
        raise ValueError("collector_tun_controller")
    controller = relaunched[0] if relaunched else served[0]
    brokers = [row for row in rows if row["live"] and _same_path(row["image"], broker["path"])]
    if len(brokers) != 1:
        raise ValueError("collector_tun_broker_count_" + str(min(len(brokers), 9)))
    found = brokers[0]
    if (found["imageSha256"] != broker["sha256"] or found["imageSizeBytes"] != broker["sizeBytes"] or len(found["argv"]) != 6
            or _TUN_PIPE.fullmatch(found["argv"][1]) is None
            or found["argv"][2:] != [str(controller["pid"]), str(controller["creationFileTime"]), sid, runtime_sha256]):
        raise ValueError("collector_tun_broker_identity")
    if not elevated(found):
        raise ValueError("collector_tun_broker_token")
    if found["creationFileTime"] <= controller["creationFileTime"]:
        raise ValueError("collector_tun_broker_generation")
    # A parent PID outlives its process: only a process born after the broker is its child. One that could not be read
    # or had exited is counted, never taken for the runtime, which must be found live.
    named = [row for row in rows if row["parentPid"] == found["pid"] and row["pid"] != found["pid"]]
    children = [row for row in named if row["live"] and row["creationFileTime"] > found["creationFileTime"]]
    runtimes = [row for row in children if ntpath.basename(row["image"]).casefold() == "sing-box.exe"]
    if len(runtimes) != 1:
        raise ValueError("collector_tun_runtime_count_" + str(min(len(runtimes), 9)))
    runtime = runtimes[0]
    if (_TUN_RUNTIME_IMAGE.fullmatch(runtime["image"]) is None or runtime["imageSha256"] != runtime_sha256
            or [part.casefold() for part in runtime["argv"][1:]] != ["run", "-c", "stdin"]):
        raise ValueError("collector_tun_runtime_identity")
    if not elevated(runtime):
        raise ValueError("collector_tun_runtime_token")

    def actor(row, image, digest, principal):
        return {"pid": row["pid"], "creationFileTime": row["creationFileTime"], "image": image, "sha256": digest, "sid": principal,
                "sessionId": session}

    def parent(row, expected):
        record = row["parent"]
        known = record["alive"] is True and record["openError"] is None
        return {"pid": row["parentPid"], "alive": known,
                "matches": row["parentPid"] == expected["pid"] and (not known or record["creationFileTime"] == str(expected["creationFileTime"]))}
    actors = {"ownerActor": actor(controller, cli["path"], cli["sha256"], sid),
              "helperActor": actor(found, broker["path"], broker["sha256"], administrator_sid),
              "runtimeActor": actor(runtime, runtime["image"], runtime_sha256, administrator_sid)}
    facts = {"controller": {"pid": controller["pid"], "creationFileTime": controller["creationFileTime"], "relaunched": bool(relaunched)},
             "broker": {"pid": found["pid"], "creationFileTime": found["creationFileTime"], "sid": administrator_sid, "elevated": 1,
                        "elevationType": found["token"]["elevationType"], "sessionId": session, "sha256": broker["sha256"],
                        "argv0MatchesImage": _same_path(found["argv"][0], broker["path"]), "parent": parent(found, controller)},
             "runtime": {"pid": runtime["pid"], "creationFileTime": runtime["creationFileTime"], "sid": administrator_sid, "elevated": 1,
                         "elevationType": runtime["token"]["elevationType"], "sessionId": session, "sha256": runtime_sha256,
                         "stage": ntpath.basename(ntpath.dirname(runtime["image"])).casefold(), "parent": parent(runtime, found)},
             "auxiliary": sorted(ntpath.basename(row["image"]).casefold() for row in children if row is not runtime),
             "unreadChildren": sum(1 for row in named if not row["live"])}
    return actors, facts


def _encoded(value):
    """update_receipts.encoded: the bytes a machine record is published as."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def cancelled_install_actors(publication, *, operation, helper, owner, administrator_sid, sid, session):
    """The cancel watch's record, carried whole in the before-install collector's one publication and equal to the bytes it
    published: exactly one job's coordinator, elevated as the approving administrator, and its original-user worker,
    unelevated and born after it, each running the admitted helper and naming this controller, seen live and then gone
    through its own held handle; the watch armed before either existed, and no other elevated helper left running.
    Returns terminal-actors' actors and the facts a receipt keeps."""
    if (type(publication) is not dict or publication.get("stage") != CANCEL_STAGE or type(publication.get("record")) is not dict
            or type(publication.get("first")) is not dict or publication["first"].get("stage") != "before-install"
            or type(publication.get("collector")) is not dict):
        raise ValueError("collector_cancel_watch_publication")
    record, published = publication["record"], publication["collector"]
    raw = _encoded(record)
    if (published.get("sha256") != _sha(raw) or published.get("sizeBytes") != len(raw)
            or set(record) != {"schemaVersion", "ordinaryTaskOperationId", "stage", "sourceSha", "collectorSourceSha256", "bootIdentifier",
                               "jobId", "productOperationId", "observations"}
            or record["stage"] != CANCEL_STAGE or record["ordinaryTaskOperationId"] != operation or record["productOperationId"] is not None):
        raise ValueError("collector_cancel_watch_record")
    watched, job = record["observations"], record["jobId"]
    if (type(watched) is not dict or set(watched) != {"helper", "controller", "armedBeforeActors", "actors", "others", "missed", "jobId",
                                                     "complete", "timedOut", "polls", "watchedSeconds"}
            or watched["helper"] != helper or watched["controller"] != {"pid": owner["pid"], "creationFileTime": owner["creationFileTime"]}):
        raise ValueError("collector_cancel_watch_binding")
    if (watched["armedBeforeActors"] is not True or watched["complete"] is not True or watched["timedOut"] is not False
            or not isinstance(job, str) or _UUID.fullmatch(job) is None or watched["jobId"] != job):
        raise ValueError("collector_cancel_watch_incomplete")
    rows = watched["actors"]
    if type(rows) is not list or sorted(row.get("role") for row in rows if type(row) is dict) != ["coordinator", "worker"] or len(rows) != 2:
        raise ValueError("collector_cancel_watch_roles")
    found = {row["role"]: row for row in rows}
    for role, principal, elevated in (("coordinator", administrator_sid, 1), ("worker", sid, 0)):
        row = found[role]
        if (set(row) != CANCEL_ACTOR_FIELDS or row["jobId"] != job or not _same_path(row["image"], helper["path"])
                or row["sha256"] != helper["sha256"] or row["sizeBytes"] != helper["sizeBytes"] or row["sid"] != principal
                or row["elevated"] != elevated or row["sessionId"] != session or row["originalAbsent"] is not True
                or row["reason"] != "same-handle-signaled" or type(row["pid"]) is not int or type(row["creationFileTime"]) is not int
                or type(row["exitFileTime"]) is not int or row["exitFileTime"] < row["creationFileTime"]):
            raise ValueError("collector_cancel_watch_" + role)
    coordinator, worker = found["coordinator"], found["worker"]
    if worker["creationFileTime"] <= coordinator["creationFileTime"] or worker["pid"] == coordinator["pid"]:
        raise ValueError("collector_worker_generation")
    others = watched["others"]
    if type(others) is not list or any(type(row) is not dict or row.get("elevated") == 1 and row.get("originalAbsent") is not True
                                       for row in others):
        raise ValueError("collector_cancel_watch_elevated_helper_left")
    actors = {role: {"pid": row["pid"], "creationFileTime": row["creationFileTime"], "image": helper["path"], "sha256": helper["sha256"],
                     "sid": row["sid"], "sessionId": session} for role, row in found.items()}
    facts = {"helperSha256": helper["sha256"], "owner": owner, "jobId": job,
             **{role: {key: row[key] for key in ("pid", "creationFileTime", "sid", "elevated", "elevationType", "sessionId", "parentPid",
                                                   "argv0MatchesImage", "exitFileTime", "seenAfterSeconds")} for role, row in found.items()},
             "watch": {"armedBeforeActors": True, "polls": watched["polls"], "watchedSeconds": watched["watchedSeconds"],
                       "missed": watched["missed"], "otherHelperProcesses": len(others)}}
    return actors, facts


def reboot_inputs(row, paths, product, *, runtime_authority, preboot=None):
    """A reboot row's closed request: every role a fixed file of this bundle or of the installed product.

    A preboot works in a fresh product workspace under its own root; its postboot reopens that
    same workspace and names the preboot's own checkpoint event.
    """
    reboot = row["reboot"]
    pre = reboot["phase"] != "post"  # The rebootless query row runs the preboot action in its own fresh workspace.
    workspace = paths["productWorkspace"] if pre else preboot["productWorkspace"]
    roles = {role: paths["file:" + role] for _, role, _ in row["guestFiles"] if role not in ("owner", "worker")}
    roles.update(gui=paths["gui"], powerShell=POWERSHELL_PATH, runtimeAuthority=runtime_authority)
    config = {"schemaVersion": 1, "phase": "preboot-reboot" if pre else "postboot-final", "scenario": reboot["scenario"],
              "sourceRoles": roles, "trafficInputPath": paths["file:trafficInput"],
              "autostartInputs": {"schemaVersion": 1, "snapshotScriptPath": roles["snapshotScript"], "powerShellPath": POWERSHELL_PATH,
                                  "migrationScriptPath": roles["migrationScript"], "startScriptPath": roles["startScript"],
                                  "guiPath": paths["gui"], "workspace": workspace}}
    if not pre:
        config["checkpointPath"] = preboot["operationRoot"] + "\\" + preboot["checkpointName"]
    return {"cliPath": paths["cli"], "workspace": workspace, "productVersion": product["productVersion"], "postbootAcceptance": config}


def evidence_events(raw):
    """The owner's own journal from a pulled evidence zip: top-level event files only, each bounded and exact."""
    rows = []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for info in archive.infolist():
            if _EVENT_NAME.fullmatch(info.filename) is None:
                continue
            if info.file_size > 256 * 1024:
                raise ValueError("evidence_event_bound")
            value = json.loads(archive.read(info).decode("utf-8"), object_pairs_hook=_unique)
            if type(value) is not dict or value.get("kind") != _EVENT_NAME.fullmatch(info.filename)[1]:
                raise ValueError("evidence_event_name")
            rows.append((info.filename, value))
    return rows


def product_declaration(op, machine, context, paths, hashes, events, scenario):
    """The allowance a passed preboot owner earned, checked here before any SYSTEM file declares it.

    Its checkpoint names the product it started through the autostart task: one tree of the GUI, the
    controller the GUI started, and for reconnect the runtime, with a launcher row before the GUI or the
    controller only where that launcher relaunched into it. Rows: reconnect 3 to 5, explicit-off and
    autostart-migration 2 to 4. Each is this boot's, the installed or runtime image and hash, the
    ordinary account and session, born after its parent, and no process the owner itself started or was;
    the tree's root has no declared parent.
    """
    def need(condition, code):
        if not condition:
            raise ValueError(code)
    kinds = {}
    for name, value in events:
        kinds.setdefault(value["kind"], []).append((name, value))
    checkpoints, starts = kinds.get("reboot-checkpoint", []), kinds.get("owner-started", [])
    need(len(checkpoints) == 1 and len(starts) == 1, "declaration_events")
    name, event = checkpoints[0]
    checkpoint = event["value"]
    need(event["operationId"] == op and checkpoint["operationId"] == op and checkpoint["scenario"] == scenario
         and checkpoint["deploymentId"] == machine and checkpoint["ordinarySid"] == context["ordinarySid"]
         and checkpoint["oldSessionId"] == context["ordinarySessionId"] and checkpoint["oldBootFileTimeUtc"] == context["bootFileTimeUtc"]
         and checkpoint["workspace"] == paths["productWorkspace"], "declaration_checkpoint")
    owner_pids = {starts[0][1]["value"]["pid"], *(value["value"]["pid"] for _, value in kinds.get("child-started", []))}
    rows = checkpoint["declaredProduct"]
    # A GUI or controller launcher that did not relaunch is its own JVM: only a relaunched one adds its launcher row.
    present = [row.get("role") for row in rows] if type(rows) is list and all(type(row) is dict for row in rows) else None
    need(present is not None and present == [role for role in DECLARED_ROLES if role in present]
         and {"gui", "controller"} <= set(present) and ("runtime" in present) == (scenario == "reconnect"),
         "declaration_tree")
    runtime_image = paths["productWorkspace"] + "\\runtime\\tools\\" + RUNTIME_LEAF
    for row in rows:
        runtime = row["role"] == "runtime"
        need(set(row) == {"role", "pid", "parentPid", "creationFileTime", "image", "sha256", "sid", "sessionId"}
             and type(row["pid"]) is int and type(row["parentPid"]) is int and row["pid"] > 0 and row["parentPid"] > 0
             and row["image"] == (runtime_image if runtime else paths["gui"]) and row["sha256"] == hashes["runtime" if runtime else "gui"]
             and row["sid"] == context["ordinarySid"] and row["sessionId"] == context["ordinarySessionId"]
             and type(row["creationFileTime"]) is str and re.fullmatch(r"[1-9][0-9]{0,18}", row["creationFileTime"]) is not None
             and int(row["creationFileTime"]) > int(context["bootFileTimeUtc"])
             and row["pid"] not in owner_pids and row["parentPid"] not in owner_pids, "declaration_row")
    roles = {row["role"]: row for row in rows}
    root = roles.get("guiLauncher", roles["gui"])
    pairs = (("gui", "guiLauncher"), ("controllerLauncher", "gui"),
             ("controller", "controllerLauncher" if "controllerLauncher" in roles else "gui"), ("runtime", "controller"))
    need(len({row["pid"] for row in rows}) == len(rows) and root["parentPid"] not in {row["pid"] for row in rows}
         and all(roles[child]["parentPid"] == roles[parent]["pid"]
                 and int(roles[child]["creationFileTime"]) >= int(roles[parent]["creationFileTime"])
                 for child, parent in pairs if child in roles and parent in roles), "declaration_parentage")
    declaration = {"schema": ALLOWANCE_SCHEMA, "schemaVersion": 1, "operationId": op, "machine": machine,
                   "bootFileTimeUtc": context["bootFileTimeUtc"], "ordinarySid": context["ordinarySid"],
                   "sessionId": context["ordinarySessionId"],
                   "processes": [{key: row[key] for key in ("pid", "parentPid", "creationFileTime", "image", "sha256")} for row in rows]}
    return declaration, name


def worker_inputs(row, paths, product, *, product_code=None, runtime_authority=None, preboot=None, operation=None):
    """The one worker request a row may run. casesPath and qualificationArgv come only from here."""
    if row.get("reboot"):
        return reboot_inputs(row, paths, product, runtime_authority=runtime_authority, preboot=preboot)
    if row.get("document"):
        return document_inputs(row, paths, product, operation)
    action = row["workerAction"]
    if action in {"msi-install", "msi-reset"}:
        inputs = {"msiPath": paths["file:package"], "installerLogPath": paths["msiLog"]}
        if action == "msi-reset":
            # The worker installs nothing over files the removal left in the install folder.
            inputs.update(uninstallProductCode=product_code, uninstallLogPath=paths["msiUninstallLog"], uninstallRoot=paths["installed"])
        return inputs
    if action == "qualification":
        # The packaged CLI smoke: the unchanged public harness, its sibling diagnostic import kept by -E rather than -I.
        return {"qualificationArgv": [paths["pythonExe"], "-E", "-s", "-B", paths["file:harness"], "--launcher", paths["cli"],
                                      "--expected-version", product["productVersion"]], "expectedExitCode": 0}
    return {"cliPath": paths["cli"], "workspace": paths["productWorkspace"], "productVersion": product["productVersion"],
            "casesPath": paths["file:cases"], "harnessPath": paths["file:harness"]}


def legacy_autostart_input(row, closed, file_pins, context):
    """What the SYSTEM run plants before a reboot preboot's owner starts, from that owner's own request.

    Each reboot preboot first migrates an owned legacy HighestAvailable task. The pre-migration product registered
    that task from an elevated process; an unelevated ordinary token may not (native 5594b6f5, E_ACCESSDENIED). So the
    SYSTEM run plants it with the pinned planter, for the ordinary user, before the owner and any public toggle. The
    query row, which never migrates, and every other row plant nothing."""
    reboot = row.get("reboot") or {}
    if reboot.get("phase") != "pre" or reboot.get("scenario") not in LEGACY_AUTOSTART_SCENARIOS:
        return None
    inputs = closed["postbootAcceptance"]["autostartInputs"]
    pin = file_pins["migrationScript"]
    if pin["path"] != inputs["migrationScriptPath"]:
        raise ValueError("legacy_autostart_planter_pin")
    return {"planterPin": pin, "guiPath": inputs["guiPath"], "workspace": inputs["workspace"], "principalSid": context["ordinarySid"]}


def update_worker_inputs(paths, product):
    """The one public-update request: the installed base's CLI, the fixed sibling case module and the literal harness."""
    return {"cliPath": paths["cli"], "workspace": paths["productWorkspace"], "productVersion": product["baseVersion"],
            "casesPath": paths["file:cases"], "harnessPath": paths["harness"]}


def tree_digest(root, files, pins):
    """A complete tree's identity: every relative name with its held bytes, in order."""
    by_path = {pin["path"]: pin for pin in pins}
    rows = []
    for name in sorted(files):
        pin = by_path[root + "\\" + name.replace("/", "\\")]
        rows.append([name, pin["sha256"], pin["nativeIdentity"]["sizeBytes"]])
    return _sha(json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


def _need_closed(condition, code):
    if not condition:
        raise KnownFailure("requests_not_closed:" + code)


_COMMON_FIELDS = frozenset({"schemaVersion", "context", "operationId", "operationRoot", "filePins", "directoryPins", "treePins",
                            "rawStreamLimitBytes"})


def _same_request(row, request, expected, files, directories, trees, code):
    need = _need_closed
    need(request["schemaVersion"] == 1 and request["operationId"] == expected["operationId"]
         and request["operationRoot"] == expected["operationRoot"] and request["context"] == expected["context"]
         and request["rawStreamLimitBytes"] == row["rawStreamLimitBytes"], code + "identity")
    need(request["treePins"] == trees, code + "tree")
    need({pin["path"]: pin["sha256"] for pin in request["filePins"]} == files and len(request["filePins"]) == len(files), code + "file-pins")
    need(sorted(pin["path"] for pin in request["directoryPins"]) == sorted(directories), code + "directory-pins")
    if row["bootstrapMode"] == "python-worker":
        need(request.get("pythonRuntime") == expected["pythonRuntime"], code + "python-runtime")


def assert_closed_worker(row, worker, expected):
    """The worker request before it is published: action, inputs and every pin are the row's."""
    closed = expected["worker"]
    _need_closed(row["workerAction"] is not None and type(worker) is dict
                 and set(worker) == _COMMON_FIELDS | {"pythonRuntime", "action"} | set(closed["inputs"]), "worker-fields")
    _need_closed(worker["action"] == row["workerAction"] and {key: worker[key] for key in closed["inputs"]} == closed["inputs"],
                 "worker-inputs")
    _same_request(row, worker, expected, closed["files"], closed["directories"], closed["trees"], "worker-")


def assert_closed(row, requests, expected):
    """Refuse any request this closed row does not build, before it reaches a guest."""
    need = _need_closed
    request = requests["bootstrap"]
    worker = requests.get("worker")
    runtime = {"pythonRuntime"} if row["bootstrapMode"] == "python-worker" else set()
    need((worker is None) == (row["workerAction"] is None) == (expected.get("worker") is None), "worker")
    need(type(request) is dict and set(request) == _COMMON_FIELDS | runtime | {"bootstrap"}, "fields")
    _same_request(row, request, expected, expected["files"], expected["directories"], expected["bootstrapTrees"], "")
    need(request["bootstrap"] == expected["bootstrap"], "bootstrap")
    installed = expected.get("installedRoot", "").casefold()
    # Installed application pins live only in the worker request, so an MSI can replace files.
    need(not installed or not any(pin["path"].casefold() == installed or pin["path"].casefold().startswith(installed + "\\")
                                  for pin in request["filePins"] + request["directoryPins"]), "installed-in-bootstrap")
    if worker is not None:
        assert_closed_worker(row, worker, expected)
    task = requests.get("task")
    if task is None:
        return
    policy = task.get("policyExpected", {})
    need(task.get("taskName") == "VpnControlOrdinary-" + expected["operationId"], "task-name")
    need(task.get("nativeActionAllowed") is False and task.get("requestSha256") == expected["requestSha256"]
         and task.get("sourceSha256") == expected["ownerSha256"], "task-sources")
    need(type(task.get("argv")) is list and task["argv"][:6] == [POWERSHELL_PATH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
         and task["argv"][6:7] == [expected["owner"]], "task-argv")
    need(policy.get("UserId") == expected["context"]["ordinarySid"] and policy.get("LogonType") == "InteractiveToken"
         and policy.get("WorkingDirectory") == expected["operationRoot"] and policy.get("Command") == POWERSHELL_PATH, "task-policy")


def build_receipt(plan, *, exit_code, stage, failure, context=None, task=None, evidence=None, guest_programs=0,
                  installed=None, python=None, windows=None, preboot=None, reboot=None):
    """Tokens, integers and evidence hashes only; raw evidence stays on the host until pulled.

    ``installed`` is what an installer row left behind and what a product row found; a
    later row compares the tree against it. ``windows`` claims an installed package only
    for a passed product row whose registration, complete tree and package all matched.
    """
    context = context or {}
    task = task or {}
    streams = {row["name"]: row for row in task.get("rawStreams", [])}

    def stream(name):
        row = streams.get(name)
        return None if row is None else {"bytes": row["bytes"], "sha256": row["sha256"]}
    return {
        "schema": "vpn-control." + plan["scenarioId"] + ".receipt", "schemaVersion": 1,
        "scenarioId": plan["scenarioId"], "correlationId": plan["operationId"], "deploymentId": plan["machine"],
        "bundleHash": plan["bundleHash"], "result": RESULTS[exit_code], "exitCode": exit_code, "stage": stage,
        "stoppedAfter": plan.get("stopAfter"), "failure": failure, "guestPrograms": guest_programs,
        "context": {key: context.get(key) for key in ("ordinarySid", "ordinarySessionId", "profileRoot", "bootFileTimeUtc",
                                                      "bootIdentifier", "hardwareUuid", "machineGuid")},
        "task": {"state": task.get("state"), "ownerExitCode": task.get("ownerExitCode"),
                 "terminalExitCode": task.get("terminalExitCode"), "lastTaskResult": task.get("lastTaskResult"),
                 "events": len(task.get("events", [])), "workerEvents": task.get("workerEvents"),
                 "taskDeleted": task.get("taskDeleted"), "parked": bool(task.get("parkedFiles")),
                 "commandLineMatched": task.get("commandLineMatched"), "enginePid": task.get("enginePid"),
                 "ownerPid": task.get("ownerPid"), "polls": task.get("polls"), "statusFailures": task.get("statusFailures"),
                 "stdout": stream("stdout"),
                 "stderr": stream("stderr")},
        "evidence": evidence,
        "installed": installed,
        "python": python,
        "windows": windows or {"installedPackage": False, "packageSha256": None},
        # A passed reboot preboot: what its postboot reopens and the allowance it declared.
        "preboot": preboot,
        # Any reboot row: what it left for the next one, and for a postboot the readiness-reboot it followed.
        "reboot": reboot,
    }


class Job:
    """One operation. ``rt`` is the seam: production binds real QGA, tests the shared fake peer."""

    def __init__(self, rt, plan, files):
        self.rt = rt
        self.plan = plan
        self.files = files
        self.row = plan["row"]
        self.op = plan["operationId"]
        self.machine = plan["machine"]
        self.root = Path(rt.root)
        self.data = Path(plan["dataDirectory"])
        self.workspace = WORKSPACE_PREFIX + self.op
        self.stage = "anchor"
        self.anchored = self.owns_data = self.published = False
        self.program_open = 0  # Programs whose terminal is not saved yet; a collector runs inside the SYSTEM run.
        self.programs = 0
        self.evidence_number = 0
        self.task = self.evidence = None
        self.modules = {}
        self.context = self.raw_context = self.system_token = self.operation_root = None
        self.directory_pins = []
        self.file_pins = {}
        self.read_pins = []
        self.request_pin = self.rendered_task = None
        self.paths = self.signer = self.msi = self.registered = self.prior_installed = None
        self.python_tree = self.installed_tree = self.installed = self.python_facts = self.worker = None
        self.installed_matched = self.task_checked = False
        self.prior_preboot = self.preboot = self.runtime_authority = self.runtime_sha256 = self.preboot_pins = self.readiness_reboot = None
        self.legacy_autostart = None
        self.generated = {}
        self.update = self.row.get("update")
        self.collected = {}
        self.target_install = self.update_pins = self.harness_pin = self.administrator_sid = None
        # The fixture administrator's SID, beside administrator_sid, the account a grant approves with: the same account
        # unless the row is approved by another Administrators account (RECIPES approver, plan approvingAdministrator).
        self.fixture_administrator_sid = None
        # What an update row's task left installed, read back after it (_update_after): None until read.
        self.update_after = None
        # A grant row's installer helper, the product's controller process and the installer job's two live actors, each
        # as a SYSTEM census found it; and every SeBackupPrivilege read of an owner-only product file, as journaled.
        self.install_helper = self.update_owner = self.install_actors = self.install_facts = None
        self.backup_reads = []
        # A TUN grant's broker as the installed build declares it, the runtime digest it stages, and what its one
        # collector stage's SYSTEM census found: controller, broker, runtime and their parents.
        self.vpn_broker = self.tun_runtime_sha256 = self.tun_facts = None
        self.fixture_file = self.fixture_fingerprint = self.certificate_sha256 = None
        # What the job read of a fault row's fault (its binding is Job._fault_inputs): the failing MSI it served, or the
        # counterfeit root it listed before, at and after the task.
        self.fault_facts = None
        self.document = self.row.get("document")
        self.principal = None  # The LOCAL SERVICE probe of the acceptance row: None until claimed, then its outcome.
        # A row its caller ran without a reset (plan cleanStart): how many jobs ended on this VM since its prior install,
        # all passed or refused, and what the clean-start census found. None when the plan asks for no proof.
        self.since_install = self.clean_start = None
        # Why a guest file push was lost (push_file): None unless one was; the receipt's "push".
        self.push_failure = None
        # How long each stage and guest program took, for timing.json beside the receipt. Never evidence, never decides.
        self.timing = {"schemaVersion": 1, "stages": [], "programs": []}
        self.started = rt.monotonic()
        # A close hold's release program that outlived its deadline or parked: {"stage", "reason"}. It stays open (its
        # fence blocks the VM's next job) and is never sent again; only the owner's own finish proves its release.
        self.release_unresolved = None
        self.active_tun_network = self.active_tun_ready = self.active_tun_proof = None

    def _timed(self, kind, name, began):
        try:
            self.timing[kind].append({"name": name, "at": round(began - self.started, 3), "seconds": round(self.rt.monotonic() - began, 3)})
        except Exception:
            pass

    # QGA and journal helpers.
    def _keep(self, relative, raw):
        path = self.data / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        try:
            offset = 0
            while offset < len(raw):
                offset += os.write(descriptor, raw[offset:])
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def guest_program(self, label, source, *, budget=PROGRAM_BUDGET_SECONDS, poll=1, on_poll=None):
        """Flat direct-guest journals: intent, one guest-exec, ack, original pid, terminal."""
        if _LABEL.fullmatch(label) is None:
            raise ValueError("guest_program_label")
        raw = check_source(source)
        prefix = "direct-guest-" + str(uuid.uuid5(uuid.UUID(self.op), label))
        if os.path.lexists(self.root / (prefix + ".intent.json")):
            raise Unknown("guest_program_intent_exists:" + label)
        self._keep("guest-programs/" + label + ".ps1", raw)
        began = self.rt.monotonic()
        self.rt.save(prefix + ".intent.json", {"operationId": self.op, "label": label, "sourceSha256": _sha(raw),
                                               "replayAllowed": False})
        self.programs += 1
        self.program_open += 1
        try:
            ack = self.rt.rpc("guest-exec", {"path": POWERSHELL_PATH, "arg": list(GUEST_ARGUMENTS),
                                             "input-data": base64.b64encode(raw).decode("ascii"),
                                             "capture-output": True}, budget=20)
        except Exception:
            raise Unknown("guest_exec_reply_lost:" + label) from None
        if type(ack) is not dict or set(ack) != {"pid"} or type(ack["pid"]) is not int or ack["pid"] <= 0:
            raise Unknown("guest_exec_ack_invalid:" + label)
        self.rt.save(prefix + ".ack.json", {"operationId": self.op, "label": label, "ack": ack, "replayAllowed": False})
        deadline = self.rt.monotonic() + budget
        failures = 0
        while True:
            try:
                terminal = self.rt.rpc("guest-exec-status", {"pid": ack["pid"]}, budget=8)
                failures = 0
            except Exception:
                # An exited status may be single-shot: a lost one comes back as a
                # refusal here, so this can only end UNKNOWN, never in a replay.
                terminal = None
                failures += 1
                if failures >= STATUS_FAILURES:
                    raise Unknown("guest_exec_status_lost:" + label) from None
            if type(terminal) is dict and terminal.get("exited") is True:
                break
            if self.rt.monotonic() >= deadline:
                raise ProgramDeadline("guest_program_deadline:" + label)
            if on_poll is not None:
                on_poll()
            self.rt.sleep(poll)
        if (len((json.dumps(terminal, sort_keys=True) + "\n").encode()) > MAX_TERMINAL_BYTES
                or (type(terminal.get("exitcode")) is not int and type(terminal.get("signal")) is not int)):
            raise Unknown("guest_terminal_invalid:" + label)
        self.rt.save(prefix + ".terminal.json", terminal)  # Before any decoding.
        self.program_open -= 1
        self._timed("programs", label, began)
        return terminal, ack["pid"]

    @staticmethod
    def _rendered(build):
        """A program that cannot be rendered never reached the guest, so this is a known failure."""
        try:
            source = build()
            check_source(source)
            return source
        except ValueError as error:
            raise KnownFailure("guest_source_refused:" + token(error)) from None

    def _artifact(self, package):
        """A staged package in the host's artifact cache, opened without following links."""
        path = Path(self.plan["artifactDirectory"]) / package["sha256"]
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_size != package["bytes"]
                or (hasattr(os, "getuid") and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077))):
            os.close(descriptor)
            raise ValueError("artifact_cache_unsafe")
        return descriptor

    def _chunks(self, source):
        """Bytes in memory, or a staged package read in chunks and hashed on the way."""
        if type(source) is bytes:
            for offset in range(0, len(source), CHUNK_BYTES):
                yield source[offset:offset + CHUNK_BYTES]
            return
        descriptor = self._artifact(source)
        digest, total = hashlib.sha256(), 0
        try:
            while True:
                part = os.read(descriptor, CHUNK_BYTES)
                if not part:
                    break
                digest.update(part)
                total += len(part)
                yield part
        finally:
            os.close(descriptor)
        if total != source["bytes"] or digest.hexdigest() != source["sha256"]:
            raise ValueError("artifact_cache_changed")

    def _wire_mark(self):
        """Where the wire files end now (rt.wire_mark), or None; a diagnosis only, so it never raises."""
        try:
            mark = getattr(self.rt, "wire_mark", None)
            return None if mark is None else mark()
        except Exception:
            return None

    def _exchange_facts(self, mark):
        """qga_exchange_facts of the wire bytes written since ``mark`` (rt.wire_since), or None; it never raises."""
        try:
            since = getattr(self.rt, "wire_since", None)
            grown = None if since is None or mark is None else since(mark)
            return None if grown is None else qga_exchange_facts(grown["received"], grown["lines"])
        except Exception:
            return None

    def _push_lost(self, path, step, error, facts, chunks, total, part, close, close_facts):
        """Record why a push was lost: the receipt's compact "push", the full record in push-failure.json beside it.

        Nothing here changes the outcome, which is guest_file_push_lost whatever is or is not recorded.
        """
        qga = facts or {}
        self.push_failure = {
            "command": step, "errorClass": None if error is None else type(error).__name__,
            "error": token(error, 64) if error is not None and str(error) else None,
            "chunk": chunks, "offset": total, "acknowledgedBytes": total,
            "chunkBytes": None if part is None else len(part),
            "qgaClass": qga.get("qgaClass"), "qgaDesc": qga.get("qgaDesc"),
            "receivedBytes": qga.get("receivedBytes"), "sentinels": qga.get("sentinels"), "close": close}
        record = {"schemaVersion": 1, "operationId": self.op, "path": path, **self.push_failure,
                  "exchange": facts, "closeExchange": close_facts}
        try:
            self._keep("push-failure.json", (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))
        except Exception:
            pass

    def push_file(self, path, source):
        """QGA writes in 32,768-byte chunks through call(); one line in push.jsonl, no VM-root entry.

        A lost push is guest_file_push_lost, never written again. What went wrong is recorded, not swallowed
        (_push_lost): the call that failed, its error class, QGA's own error reply, the chunk index and offset, the
        bytes the guest acknowledged, and whether the handle closed. A close error never hides the original error.
        """
        digest = hashlib.sha256()
        chunks = total = 0
        step, part, handle, parts = "guest-file-open", None, None, None
        mark = self._wire_mark()
        failure = facts = None
        try:
            try:
                handle = self.rt.rpc("guest-file-open", {"path": path, "mode": "wb"}, budget=20)
                if type(handle) is not int or handle <= 0:
                    handle = None
                    raise ValueError("guest_file_handle")
                parts = self._chunks(source)
                while True:
                    step, part = "artifact-read", None
                    part = next(parts, None)
                    if part is None:
                        break
                    step, mark = "guest-file-write", self._wire_mark()
                    reply = self.rt.rpc("guest-file-write", {"handle": handle, "buf-b64": base64.b64encode(part).decode("ascii")}, budget=20)
                    if type(reply) is not dict or reply.get("count") != len(part):
                        raise ValueError("guest_file_short_write")
                    digest.update(part)
                    chunks += 1
                    total += len(part)
                step, part = "guest-file-close", None
            except Exception as error:
                failure, facts = error, self._exchange_facts(mark)
        finally:
            try:
                getattr(parts, "close", lambda: None)()  # A staged package's descriptor closes now, not at collection.
            except Exception:
                pass
            close, close_facts = "not-opened", None
            if handle is not None:
                close_mark = self._wire_mark()
                try:
                    self.rt.rpc("guest-file-close", {"handle": handle}, budget=20)
                    close = "closed"
                except Exception as error:
                    close = "failed:" + type(error).__name__
                    if failure is None:
                        step, failure = "guest-file-close", error
                close_facts = self._exchange_facts(close_mark)
        if failure is not None:
            # No program runs here. The bytes are checked by "verify" and never written twice.
            self._push_lost(path, step, failure, facts if step != "guest-file-close" else close_facts, chunks, total, part,
                            close, close_facts)
            raise KnownFailure("guest_file_push_lost") from None
        with (self.data / "push.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"path": path, "bytes": total, "sha256": digest.hexdigest(), "chunks": chunks},
                                    sort_keys=True, separators=(",", ":")) + "\n")

    def read_guest_file(self, path, limit, *, truncate_wires=False):
        """Read-only; the caller decides what a failure means.

        Only the evidence read truncates the wire files: its chunks are what would fill the
        disk, and a status read must not erase the history kept for reading a failure.
        """
        handle = self.rt.rpc("guest-file-open", {"path": path, "mode": "rb"}, budget=8)
        if type(handle) is not int or handle <= 0:
            raise ValueError("guest_file_handle")
        raw = bytearray()
        try:
            while True:
                reply = self.rt.rpc("guest-file-read", {"handle": handle, "count": min(EVIDENCE_CHUNK_BYTES, limit + 1 - len(raw))}, budget=20)
                part = base64.b64decode(reply["buf-b64"], validate=True)
                if reply.get("count") != len(part):
                    raise ValueError("guest_file_read_count")
                raw.extend(part)
                if truncate_wires:
                    self.rt.after_read()
                if len(raw) > limit:
                    raise ValueError("guest_file_read_bound")
                if reply.get("eof") is True or not part:
                    return bytes(raw)
        finally:
            self.rt.rpc("guest-file-close", {"handle": handle}, budget=8)

    def _load(self, name):
        if name not in self.modules:
            path = self.data / BUNDLE_TOOLS / (name + ".py")
            module = types.ModuleType("_windows_scenario_" + name.replace("/", "_") + "_" + self.op.replace("-", ""))
            module.__file__ = str(path)
            sys.modules[module.__name__] = module
            exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
            self.modules[name] = module
        return self.modules[name]

    def _bundle_source(self, name):
        return (self.data / BUNDLE_TOOLS / name).read_bytes()

    # Stage 1.
    def prepare(self):
        self.data.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.mkdir(self.data, 0o700)
        except FileExistsError:
            raise Refused("job_already_exists") from None
        self.owns_data = True
        self.rt.open_wires(self.data)
        for relative, row in sorted(self.plan["files"].items()):
            raw = self.files[relative]
            if _BUNDLE_PATH.fullmatch(relative) is None or len(raw) != row["sizeBytes"] or _sha(raw) != row["sha256"]:
                raise Refused("bundle_bytes_changed")
            self._keep("bundle/" + relative, raw)
        for package in self.staged():
            # Staged before submit; the bytes are hashed here, again while pushed, and in the guest.
            try:
                for _ in self._chunks(package):
                    pass
            except (OSError, ValueError):
                raise Refused("artifact_cache_unavailable") from None

    def staged(self):
        """The admitted packages whose bytes wait in the host's artifact cache for this row.

        native-install-failed serves its failing MSI in the target's place: the target's bytes are never staged.
        """
        if self.update:
            packages = self.plan["packages"]
            if self.update["variant"] == "native-install-failed":
                return [packages["fixtureReceipt"], packages["faultPackage"], packages["faultReceipt"]]
            return [packages["targetPackage"], packages["fixtureReceipt"]]
        package = self.package()
        return [] if package is None else [package]

    def package(self):
        spec = self.row.get("package")
        return None if not spec else self.plan["packages"][spec["role"]]

    def _read_record(self, path):
        try:
            value = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique)
        except (OSError, ValueError):
            return None
        return value if type(value) is dict else None

    def _admit(self):
        """A new job refuses unless every prior exit is known and every fence is terminal.

        Only then, under the admission lock and with no job of this clone running, the closed journals of those ended
        jobs leave the VM root for its archive (_archive_closed), and the live entries left count against the bound.
        """
        ended = []
        for other in sorted(self.data.parent.iterdir()):
            if other.name == self.op or _UUID.fullmatch(other.name) is None:
                continue
            record = self._read_record(other / "job-exit.json")
            if (record is None or record.get("operationId") != other.name or type(record.get("exitCode")) is not int
                    or record["exitCode"] not in KNOWN_EXITS):
                raise Refused("prior_job_exit_unknown")
            fence = "direct-guest-" + other.name + ".intent.json"
            if (record.get("fenceAnchored") is not False and not os.path.lexists(self.root / fence)
                    and not os.path.lexists(self.root / VM_ROOT_ARCHIVE / other.name / fence)):
                raise Refused("prior_job_fence_missing")
            ended.append(other.name)
        if self.row.get("priorInstall"):
            self.prior_installed = self._prior_install()
            if self.plan.get("cleanStart") is True and (self.row.get("reboot") or {}).get("phase") != "post":
                self.since_install = self._since_install()
        if (self.row.get("reboot") or {}).get("phase") == "post":
            self.prior_preboot = self._prior_preboot()
        if self.row.get("reboot"):
            self._reboot_chain()
        if self.update:
            self.target_install = self._target_install()
        names = self._root_names()
        for name in names:
            if name.startswith("direct-guest-") and name.endswith(".intent.json"):
                if not self._closed(self.root / (name[:-len(".intent.json")] + ".terminal.json")):
                    raise Refused("prior_fence_open")
        try:
            self.rt.exclusive(lambda: self._archive_closed(ended))
        except Refused:
            raise
        except Exception:
            # Nothing reached the guest, and every file is in exactly one place: the next admission takes it from there.
            raise Refused("vm_root_archive_failed") from None
        if len(self._root_names()) > VM_ROOT_ENTRY_LIMIT:
            raise Refused("vm_root_entry_bound")
        try:
            self.rt.rpc("guest-ping", {}, budget=8)
        except Exception:
            raise Refused("guest_agent_unavailable") from None

    def _root_names(self):
        """The VM root's names, read once and bounded before anything is decided from them."""
        names = []
        with os.scandir(self.root) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > VM_ROOT_SCAN_LIMIT:
                    raise Refused("vm_root_entry_bound")
        return names

    def _closed(self, path):
        """A guest-exec terminal that closes its fence: exited, with an integer exit code."""
        terminal = self._read_record(path)
        return terminal is not None and terminal.get("exited") is True and type(terminal.get("exitcode")) is int

    def _family_operation(self, intent_path, prefix, ended):
        """The ended job a direct-guest family belongs to, or None: only its own names bind it.

        The job's fence is direct-guest-<operation> with label scenario-fence; each of its guest programs is
        direct-guest-uuid5(operation, label) (guest_program). A UAC decision's fence, whose operation is the decision's
        own id, a legacy intent without a label, or any family of an operation that is not an ended job here binds none.
        """
        intent = self._read_record(intent_path)
        operation = intent.get("operationId") if intent is not None else None
        label = intent.get("label") if intent is not None else None
        if (not isinstance(operation, str) or operation not in ended or not isinstance(label, str)
                or _LABEL.fullmatch(label) is None):
            return None
        expected = operation if label == "scenario-fence" else str(uuid.uuid5(uuid.UUID(operation), label))
        return operation if prefix == "direct-guest-" + expected else None

    def _archive_closed(self, ended):
        """Move the closed journals of ended jobs into VM_ROOT_ARCHIVE/<operation>/, unchanged, under their own names.

        Admission calls this only after every prior exit was found known and every intent in the VM root closed, under
        the admission lock and with the VM root's lock held, so no job, readiness census or UAC owner of this clone reads
        or writes the root meanwhile. A family moves only when _family_operation binds it to one of those ended jobs and
        its terminal closes it; any other name stays: a UAC decision's fence, readiness and lifecycle journals, a legacy
        or unknown family, a family with a file it does not know. Each file moves by one rename inside the VM root's file
        system and never over an existing name, intent first, so every file is in exactly one place at every instant and
        the root never holds an intent without its terminal. A crash between renames leaves an ack or terminal whose
        intent is archived; the next admission moves it after its intent. Nothing is deleted or rewritten: a fence check
        (prior_job_fence_missing) or a diagnosis of a settled job reads the same bytes in the archive. Returns the
        operations it moved files of. The root is listed again under its lock, so what is moved is what is there.
        """
        ended = set(ended)
        families = {}
        for name in self._root_names():
            match = _JOURNAL.fullmatch(name)
            if match is not None:
                families.setdefault(match[1], set()).add(match[2])
        archive = self.root / VM_ROOT_ARCHIVE
        moved = set()
        for prefix, suffixes in sorted(families.items()):
            if not suffixes <= set(JOURNAL_SUFFIXES):
                continue
            if ".intent.json" in suffixes:
                operation = self._family_operation(self.root / (prefix + ".intent.json"), prefix, ended)
                if operation is None or not self._closed(self.root / (prefix + ".terminal.json")):
                    continue
            else:
                # What a crash left: the intent, bound and closed when it moved, is in exactly one ended job's folder.
                owners = [other for other in sorted(ended) if os.path.lexists(archive / other / (prefix + ".intent.json"))]
                if len(owners) != 1 or self._family_operation(archive / owners[0] / (prefix + ".intent.json"), prefix, ended) != owners[0]:
                    continue
                operation = owners[0]
            target = archive / operation
            pairs = [(self.root / (prefix + suffix), target / (prefix + suffix)) for suffix in JOURNAL_SUFFIXES if suffix in suffixes]
            if any(not stat.S_ISREG(os.lstat(source).st_mode) or os.path.lexists(destination) for source, destination in pairs):
                continue  # Never a link or a folder, never over an existing name: the whole family stays live.
            for directory in (archive, target):
                try:
                    os.mkdir(directory, 0o700)
                except FileExistsError:
                    pass
                if not stat.S_ISDIR(os.lstat(directory).st_mode):
                    raise Refused("vm_root_archive_unsafe")
            for source, destination in pairs:
                os.rename(source, destination)
                moved.add(operation)
        if moved:
            for directory in [self.root, archive, *(archive / operation for operation in sorted(moved))]:
                _sync_directory(directory)
        return moved

    def _installer_record(self, prior):
        """A passed installer job of this VM: its receipt's installed facts, or a refusal."""
        if not isinstance(prior, str) or _UUID.fullmatch(prior) is None or prior == self.op:
            raise Refused("prior_install_unavailable")
        other = self.data.parent / prior
        receipt = self._read_record(other / "scenario-receipt.json")
        record = self._read_record(other / "job-exit.json")
        installed = receipt.get("installed") if receipt is not None else None
        if (receipt is None or record is None or record.get("exitCode") != EXIT_PASSED or receipt.get("exitCode") != EXIT_PASSED
                or receipt.get("result") != "passed" or receipt.get("correlationId") != prior or receipt.get("deploymentId") != self.machine
                or receipt.get("scenarioId") not in INSTALL_SCENARIOS or type(installed) is not dict):
            raise Refused("prior_install_unavailable")
        if (not isinstance(installed.get("productCode"), str) or _PRODUCT_CODE.fullmatch(installed["productCode"]) is None
                or not isinstance(installed.get("treeSha256"), str) or _SHA256.fullmatch(installed["treeSha256"]) is None
                or type(installed.get("treeFiles")) is not int):
            raise Refused("prior_install_other_package")
        return installed

    def _prior_install(self):
        """The passed installer job on this VM whose package this product row names: what it left is the baseline.

        An update row's baseline is the older version it updates from, so it is named by version, not by package.
        """
        prior = (self.plan.get("prior") or {}).get("install")
        installed = self._installer_record(prior)
        if self.update:
            if (installed.get("productVersion") != self.plan["product"]["baseVersion"] or not isinstance(installed.get("packageCode"), str)
                    or _PRODUCT_CODE.fullmatch(installed["packageCode"]) is None):
                raise Refused("prior_install_other_package")
            return installed
        if installed.get("packageSha256") != self.package_target()["sha256"] or installed.get("productVersion") != self.plan["product"]["productVersion"]:
            raise Refused("prior_install_other_package")
        return installed

    def _since_install(self):
        """How many jobs on this VM ended after the prior install this row names, refused unless each passed or was refused.

        A caller that skips the reset after a passed row asks for this (plan cleanStart). Every job's exit is known here
        already (_admit), and the host's own job-exit.json times order them. A job that failed or ended unknown since
        the install may have left anything behind, so only a reset can give this row its start: refused before any
        guest effect. With none, the row runs right after its install, exactly as after a reset; with some, the context
        stage adds the clean-start census (_clean_start_census). An old job without an exit record that predates the
        install never refuses the row; one after it is an unknown end.
        """
        prior = self.plan["prior"]["install"]
        try:
            anchor = os.stat(self.data.parent / prior / "job-exit.json", follow_symlinks=False).st_mtime_ns
            later = []
            for other in sorted(self.data.parent.iterdir()):
                if other.name in (self.op, prior) or _UUID.fullmatch(other.name) is None:
                    continue
                path = other / "job-exit.json"
                try:
                    stamp = os.stat(path, follow_symlinks=False).st_mtime_ns
                except FileNotFoundError:
                    # A job with no exit record is ordered by its own directory, which nothing touches once it ended:
                    # one older than the install predates it and cannot have changed this row's start; a later one is
                    # an unknown end since the install.
                    stamp = os.stat(other, follow_symlinks=False).st_mtime_ns
                    if stamp < anchor:
                        continue
                    later.append(None)
                    continue
                # Not older than the install: a tie counts as later, so a coarse clock can only add a census or a refusal.
                if stamp >= anchor:
                    later.append((self._read_record(path) or {}).get("exitCode"))
        except OSError:
            raise Refused("clean_start_unordered") from None
        if any(code not in (EXIT_PASSED, EXIT_REFUSED) for code in later):
            raise Refused("clean_start_unclean_job")
        return len(later)

    def _clean_start_census(self):
        """A read-only SYSTEM census before any publish: no process of the product, its helpers or the bundled runtime,
        none running from the install or Python folder, no ordinary task, and no service, firewall rule or Run entry of
        the product left (clean_start_source). The row's publish stage then checks the registration and the complete
        installed tree against the install, as it always does. Drift is this row's known failure before any file
        effect; its caller (native_row_queue) marks the previous row's evidence suspect, resets and runs the row again
        as a new operation."""
        terminal, _ = self.guest_program("clean-start-census", self._rendered(
            lambda: clean_start_source(self.paths["installed"], self.paths["python"])))
        try:
            value = decode_stdout(terminal)
            processes = value["processes"]
            processes = [] if processes is None else [processes] if type(processes) is str else processes
            counts = {name: value[name] for name in CLEAN_START_COUNTS}
            if (set(value) != {"processes", *CLEAN_START_COUNTS} or type(processes) is not list or len(processes) > CENSUS_LIMIT
                    or any(type(name) is not str or _CENSUS_IMAGE.fullmatch(name) is None for name in processes)
                    or any(type(count) is not int or count < 0 for count in counts.values())):
                raise ValueError("clean_start_census_shape")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("clean_start_census_unreadable") from None
        self.clean_start = {"after": self.since_install, "processes": len(processes), **counts}
        if processes:
            raise KnownFailure("clean_start_drift:process:" + token(sorted(processes)[0], 60))
        for name, word in (("tasks", "task"), ("services", "service"), ("firewallRules", "firewall-rule"), ("runEntries", "run-entry")):
            if counts[name]:
                raise KnownFailure("clean_start_drift:" + word)

    def _target_install(self):
        """The earlier install of this very target package on this VM, with the inventory msiexec left: the tree a
        successful update must produce, and the registration it must leave."""
        prior = (self.plan.get("prior") or {}).get("targetInstall")
        installed = self._installer_record(prior)
        target = self.package_target()
        if (installed.get("packageSha256") != target["sha256"] or installed.get("productVersion") != self.plan["product"]["productVersion"]
                or not isinstance(installed.get("packageCode"), str) or _PRODUCT_CODE.fullmatch(installed["packageCode"]) is None):
            raise Refused("target_install_other_package")
        value = self._read_record(self.data.parent / prior / INVENTORY_NAME)
        files = value.get("files") if value is not None else None
        try:
            if (type(files) is not dict or value.get("installed") != installed or value.get("operationId") != prior
                    or len(files) != installed["treeFiles"] or not files):
                raise ValueError("inventory")
            rows = [[name, files[name]["sha256"], files[name]["sizeBytes"]] for name in sorted(files)]
            if (any(type(item) is not dict or set(item) != {"sha256", "sizeBytes"} or _SHA256.fullmatch(str(item["sha256"])) is None
                    or type(item["sizeBytes"]) is not int for item in files.values())
                    or _sha(json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode("ascii")) != installed["treeSha256"]):
                raise ValueError("inventory")
        except (ValueError, TypeError, KeyError):
            raise Refused("target_install_inventory") from None
        return {"installed": installed, "files": files}

    def _prior_preboot(self):
        """The passed preboot this postboot names: its receipt says what to reopen and at which boot it ended."""
        prior = (self.plan.get("prior") or {}).get("preboot")
        reboot = self.row["reboot"]
        if not isinstance(prior, str) or _UUID.fullmatch(prior) is None or prior == self.op:
            raise Refused("prior_preboot_unavailable")
        other = self.data.parent / prior
        receipt = self._read_record(other / "scenario-receipt.json")
        record = self._read_record(other / "job-exit.json")
        preboot = receipt.get("preboot") if receipt is not None else None
        if (receipt is None or record is None or record.get("exitCode") != EXIT_PASSED or receipt.get("exitCode") != EXIT_PASSED
                or receipt.get("result") != "passed" or receipt.get("correlationId") != prior or receipt.get("deploymentId") != self.machine
                or receipt.get("scenarioId") != reboot["preboot"] or type(preboot) is not dict
                or set(preboot) != {"scenario", "productWorkspace", "operationRoot", "checkpointName", "checkpointSha256", "bootFileTimeUtc",
                                    "allowanceSha256", "declaredProcesses"}
                or preboot["scenario"] != reboot["scenario"] or preboot["operationRoot"] != self._prior_root(prior)
                or preboot["productWorkspace"] != preboot["operationRoot"] + "\\workspace"
                or not isinstance(preboot["checkpointName"], str) or _EVENT_NAME.fullmatch(preboot["checkpointName"]) is None
                or not isinstance(preboot["checkpointSha256"], str) or _SHA256.fullmatch(preboot["checkpointSha256"]) is None
                or not isinstance(preboot["bootFileTimeUtc"], str) or re.fullmatch(r"[1-9][0-9]{0,18}", preboot["bootFileTimeUtc"]) is None
                or type(preboot["declaredProcesses"]) is not int):
            raise Refused("prior_preboot_unavailable")
        # The same install, package and version on both sides of the reboot.
        if (receipt.get("installed") != self.prior_installed
                or receipt.get("windows") != {"installedPackage": True, "packageSha256": self.package_target()["sha256"]}):
            raise Refused("prior_preboot_other_install")
        self.readiness_reboot = self._readiness_reboot(preboot)
        return preboot

    def _readiness_reboot(self, preboot):
        """The one readiness-reboot submitted from the boot its preboot ran in, with the declared app let through.

        A later boot alone may be a crash or a restart. Only this journal of the only reboot submitter, in
        the VM root, ties the new boot to a reboot with the app running: its idle census knew every product row.
        """
        found = []
        for path in sorted(self.root.iterdir()):
            name = _RECOVERY_INTENT.fullmatch(path.name)
            intent = self._read_record(path) if name is not None else None
            before = intent.get("before") if intent is not None and intent.get("action") == "reboot" else None
            session = before.get("sessionFacts") if isinstance(before, dict) else None
            if isinstance(session, dict) and boot_filetime(session.get("boot")) == preboot["bootFileTimeUtc"]:
                found.append((name[1], intent, before))
        if len(found) != 1:
            raise Refused("prior_preboot_reboot_unproven")
        recovery, intent, before = found[0]
        result = self._read_record(self.root / ("readiness-recovery-" + recovery + ".result.json"))
        idle = before.get("idleFacts")
        rows = idle.get("processes") if isinstance(idle, dict) else None
        product = [row for row in rows if isinstance(row, dict) and row.get("name") in (PRODUCT_GUI, RUNTIME_LEAF)] if isinstance(rows, list) else []
        if (result is None or result.get("state") != "submitted" or intent.get("recoveryId") != recovery
                or not isinstance(intent.get("operationId"), str) or result.get("operationId") != intent["operationId"]
                or len(product) != preboot["declaredProcesses"] or not all(row.get("knownSystem") is True for row in product)):
            raise Refused("prior_preboot_reboot_unproven")
        return {"recoveryId": recovery, "operationId": intent["operationId"], "shutdownAcknowledged": result.get("shutdownAcknowledged") is True}

    def _reboot_chain(self):
        """One reboot chain at a time on a machine. A preboot whose owner changed the autostart task or started
        the app leaves both behind; it stays open until a passed postboot names it, and only that postboot runs meanwhile."""
        opened, closed = set(), set()
        for other in sorted(self.data.parent.iterdir()):
            if other.name == self.op or _UUID.fullmatch(other.name) is None:
                continue
            receipt = self._read_record(other / "scenario-receipt.json")
            if receipt is None:
                raise Refused("reboot_chain_unknown")
            reboot = receipt.get("reboot")
            if isinstance(reboot, dict) and reboot.get("phase") == "pre" and reboot.get("autostart") != "untouched":
                opened.add(other.name)
            if isinstance(reboot, dict) and reboot.get("phase") == "post" and receipt.get("exitCode") == EXIT_PASSED:
                closed.add(reboot.get("preboot"))
        named = self.plan["prior"]["preboot"] if self.row["reboot"]["phase"] == "post" else None
        if (opened - closed) - {named}:
            raise Refused("reboot_chain_open")
        if named is not None and named not in opened - closed:
            raise Refused("prior_preboot_unavailable")

    def _reboot_receipt(self, code):
        """What a reboot row left for the next: the owner journals an intent before each autostart change or product start."""
        autostart = "unknown"
        if code != EXIT_UNKNOWN and (self.task or {}).get("state") != "task-finished":
            autostart = "untouched"  # The owner never ran.
        elif code != EXIT_UNKNOWN and self.evidence is not None:
            try:
                raw = (self.data / self.evidence["name"]).read_bytes()
                if _sha(raw) == self.evidence["sha256"]:
                    kinds = {value["kind"] for _, value in evidence_events(raw)}
                    autostart = "changed" if kinds & AUTOSTART_INTENTS else "untouched"
            except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
                pass
        phase = self.row["reboot"]["phase"]
        return {"phase": phase, "autostart": autostart, "preboot": (self.plan.get("prior") or {}).get("preboot") if phase == "post" else None,
                "readinessReboot": self.readiness_reboot}

    def _tun_known_end(self):
        """A TUN grant's own known end, as its owner's journal in the evidence copy names it: the knownFailure of the
        driver's one dedicated-proxy-lifecycle-known-closed event ("cancelled" for the product's CANCELLED of the request,
        which an unanswered prompt also ends in, or the unexpected terminal code), None when no known end closed the row,
        "unread" when the copy cannot say. Read only; it never changes the job's exit."""
        if self.evidence is None:
            return "unread"
        try:
            raw = (self.data / self.evidence["name"]).read_bytes()
            if _sha(raw) != self.evidence["sha256"]:
                return "unread"
            closed = [value["value"] for _, value in evidence_events(raw) if value["kind"] == "dedicated-proxy-lifecycle-known-closed"]
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
            return "unread"
        if len(closed) > 1 or closed and type(closed[0]) is not dict:
            return "unread"
        known = closed[0].get("knownFailure") if closed else None
        return known if known is None or type(known) is str and _KNOWN_END.fullmatch(known) else "unread"

    def _tun_diagnosis(self):
        """Why a TUN row ended unexpectedly, as its owner's journal names it: the reach of the product's VPN start and how
        long its broker was seen (windows_tun_stages.diagnosis, on its one scoped-tun-unexpected-terminal-known event).
        None when no such end was journaled, "unread" when the copy cannot say. Read only; it never changes the job's exit."""
        if self.evidence is None:
            return "unread"
        try:
            raw = (self.data / self.evidence["name"]).read_bytes()
            if _sha(raw) != self.evidence["sha256"]:
                return "unread"
            ends = [value["value"] for _, value in evidence_events(raw) if value["kind"] == "scoped-tun-unexpected-terminal-known"]
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
            return "unread"
        if not ends:
            return None
        found = ends[0].get("diagnosis") if len(ends) == 1 and type(ends[0]) is dict else None
        if type(found) is not dict or type(found.get("reach")) is not str or _TUN_REACH.fullmatch(found["reach"]) is None:
            return "unread"
        seconds = found.get("brokerObservedSeconds")
        return {"reach": found["reach"],
                "brokerObservedSeconds": seconds if type(seconds) in (int, float) and 0 <= seconds <= 3600 else None}

    def _prior_root(self, prior):
        """The preboot's own operation root, under the profile its receipt recorded."""
        receipt = self._read_record(self.data.parent / prior / "scenario-receipt.json") or {}
        profile = (receipt.get("context") or {}).get("profileRoot")
        return None if not isinstance(profile, str) else profile + "\\AppData\\Local\\" + ROOT_PREFIX + prior

    def package_target(self):
        return self.plan["packages"]["targetPackage"]

    def stage_anchor(self):
        self.prepare()
        with self.rt.admission():
            self._admit()
            prefix = "direct-guest-" + self.op
            self.rt.save(prefix + ".intent.json", {"operationId": self.op, "label": "scenario-fence",
                                                   "scenarioId": self.plan["scenarioId"], "replayAllowed": False})
            self.anchored = True
            self.rt.save(prefix + ".ack.json", {"operationId": self.op, "ack": {"pid": self.rt.pid}, "replayAllowed": False})

    # Stage 2.
    def stage_context(self):
        guest = self._load("readiness_windows_guest")
        native = fragments(self._bundle_source(OWNER_SOURCE), self._load("windows_artifact_transfer"))["NATIVE"]
        # An update or TUN row reads the SID of the account its prompt would be approved with. A row approved by another
        # Administrators account than the fixture's (RECIPES approver) reads both: it grants with the approving one.
        administrator = self.plan["administrator"] if self.update or self.row.get("tun") else None
        approving = self.plan.get("approvingAdministrator") if administrator else None
        if (self.row.get("approver") is not None) != (approving is not None):
            raise Refused("approving_administrator_unplanned")
        terminal, _ = self.guest_program("context", self._rendered(lambda: context_source(guest, self.plan["user"], native, administrator, approving)))
        try:
            value = decode_stdout(terminal)
            if set(value) != {"sessionFacts", "machineGuid", "hardwareUuid", "bootIdentifier", "bootFileTimeUtc", "profileRoot", "systemToken",
                              *(("administratorSid",) if administrator else ()), *(("approvingAdministratorSid",) if approving else ())}:
                raise ValueError("context_fields")
            if administrator:
                self.administrator_sid = self.fixture_administrator_sid = value["administratorSid"]
                if approving:
                    self.administrator_sid = value["approvingAdministratorSid"]
                if any(type(sid) is not str or _ADMIN_SID.fullmatch(sid) is None for sid in (self.administrator_sid, self.fixture_administrator_sid)):
                    raise ValueError("context_administrator")
            facts = value["sessionFacts"]
            state = guest.validate_session(facts, facts.get("expectedSid"), self.plan["user"], self.machine)["ordinary_session"]
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("context_unreadable") from None
        if state != "ready":
            raise Refused("session_not_active:" + token(state))
        if approving and (self.administrator_sid == self.fixture_administrator_sid or facts["expectedSid"] in (self.administrator_sid, self.fixture_administrator_sid)):
            # Another administrator approves only if its SID is neither the fixture administrator's nor the ordinary user's.
            raise KnownFailure("context_approving_administrator")
        token_row = value["systemToken"]
        if type(token_row) is not list or token_row[:2] != ["S-1-5-18", "0"]:
            raise KnownFailure("context_system_token")
        self.system_token = token_row
        profile = value["profileRoot"]
        self.operation_root = profile + "\\AppData\\Local\\" + ROOT_PREFIX + self.op
        self.context = {"deploymentId": self.machine, "ordinarySid": facts["expectedSid"], "ordinarySessionId": facts["console"],
                        "profileRoot": profile, "localAppData": profile + "\\AppData\\Local",
                        "machineGuid": value["machineGuid"].lower(), "bootIdentifier": value["bootIdentifier"],
                        "bootFileTimeUtc": value["bootFileTimeUtc"]}
        self.raw_context = {"deploymentId": self.machine, "ordinarySid": facts["expectedSid"], "powerShellPath": POWERSHELL_PATH,
                            "sourceWorkspace": self.workspace,
                            "boot": {"lastBootUpTimeFileTimeUtc": value["bootFileTimeUtc"], "machineGuid": value["machineGuid"],
                                     "hardwareUuid": value["hardwareUuid"]}}
        try:
            self._load("windows_ordinary_task").validate_context(self.context)
            self._load("windows_artifact_transfer")._context(self.raw_context, self.machine)
        except ValueError:
            raise KnownFailure("context_invalid") from None
        self.paths = layout(self.op, self.context, self.row)
        if self.paths["operationRoot"] != self.operation_root:
            raise KnownFailure("context_profile_layout")
        if self.prior_preboot is not None and (int(self.context["bootFileTimeUtc"]) <= int(self.prior_preboot["bootFileTimeUtc"])
                                               or not self.prior_preboot["operationRoot"].startswith(self.context["localAppData"] + "\\")):
            # The kernel boot identifier is the same on every boot of a clone: only a later boot time is a new boot.
            raise Refused("preboot_boot_not_newer")
        # What the closed UAC action reads through uac_context(plan). The job never calls or waits on that action.
        self._keep("uac-context.json", (json.dumps({"operationRoot": self.operation_root, "ordinarySid": facts["expectedSid"],
                                                    "ordinarySessionId": facts["console"], "bootFileTimeUtc": value["bootFileTimeUtc"]},
                                                   sort_keys=True) + "\n").encode())
        if self.since_install:
            self._clean_start_census()

    # Stage 3.
    def _publisher(self, label, action, *, unknown=None, **fields):
        """One SYSTEM publisher program. An action whose effect may outlive a failed program names its UNKNOWN code."""
        emitter = self._load("windows_artifact_transfer")
        m = {"schemaVersion": 1, "action": action, "operationId": self.op, "ordinarySid": self.context["ordinarySid"],
             "kernelBootIdentifier": self.context["bootIdentifier"], "systemToken": self.system_token,
             "workspace": self.workspace, "operationRoot": self.operation_root, "localAppData": self.context["localAppData"],
             "directoryPins": self.directory_pins, **fields}

        def render():
            parts = fragments(self._bundle_source(OWNER_SOURCE), emitter)
            template = fill_template(self._bundle_source(PUBLISHER_TEMPLATE).decode("ascii"),
                                     {"INPUT": bound_input(m), "EVIDENCE_NAME": EVIDENCE_NAME, **parts})
            # 512 read pins of hashes and file IDs, or a tree listing, do not compress below the publisher bound.
            limit = MAX_STDOUT_BYTES if action in {"read-pins", "read-directories", "list-tree", "collector-observe"} else PUBLISHER_OUTPUT_BYTES
            return wrap_output(emitter._boot_bound(template, self.raw_context), limit)
        terminal, pid = self.guest_program(label, self._rendered(render))
        return self._protocol(label, terminal, pid, m, unknown)

    def _protocol(self, label, terminal, pid, m, unknown=None):
        emitter = self._load("windows_artifact_transfer")
        try:
            value = emitter.decode_guest_result({"transport": "inline"}, decode_stdout(terminal), self.raw_context, pid)
            required = {"schemaVersion", "state", "operationId", "kernelBootIdentifier", "systemToken", "allHeldAndNamedPinsClosing",
                        "productOperation", "taskOperation", "bootstrapOpening", "bootstrapClosing", "guestBootClosing", "bootstrapActorClosing"}
            if (not required <= set(value) or value["schemaVersion"] != 1 or value["operationId"] != self.op
                    or value["kernelBootIdentifier"] != m["kernelBootIdentifier"] or value["systemToken"] != m["systemToken"]
                    or value["allHeldAndNamedPinsClosing"] is not True or value["productOperation"] is not False or value["taskOperation"] is not False):
                raise ValueError("publisher_result_context")
            return value, required
        except (ValueError, TypeError, KeyError):
            # Without its reply, such a program may have left what it made; only the boot prelude's refusal ran nothing.
            if unknown is not None and not refused_before_effects(terminal):
                raise Unknown(unknown) from None
            raise KnownFailure("publisher_refused:" + token(label) + self._publisher_code(terminal)) from None

    def _publisher_code(self, terminal):
        """The template's own refusal code from a failed publisher's stderr, or nothing.

        A PUB_ name crosses only when the template holds it, with its detail word and Win32 code only when that word is
        in the template too: natively (2026-11-09) the receipt said publisher_refused:after-registration, while the
        guest's stderr named PUB_MSI_INFO:PackageCode:1608. No other guest text crosses.
        """
        try:
            text = base64.b64decode(terminal.get("err-data") or "", validate=True).decode("utf-8", "replace")
            source = self._bundle_source(PUBLISHER_TEMPLATE).decode("ascii")
        except (ValueError, TypeError, AttributeError, KeyError, OSError):
            return ""
        for found in _PUBLISHER_REFUSAL.finditer(text[:MAX_TERMINAL_BYTES]):
            name, word, number = found.groups()
            if re.search(r"['\"]" + name + r"['\":]", source) is None:
                continue
            if word is None or re.search(r"\b" + word + r"\b", source) is None:
                return ":" + name
            return ":" + name + ":" + word + ("" if number is None else ":" + number)
        return ""

    def _file_security(self):
        sid = self.context["ordinarySid"]
        return tuple({"ownerSid": "S-1-5-18", "sddl": "O:SYD:" + form + "(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + sid + ")"}
                     for form in ("P", "PAI"))

    def _directory_security(self, rights):
        sid = self.context["ordinarySid"]
        return tuple({"ownerSid": "S-1-5-18", "sddl": "O:SYD:" + form + "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" + rights + ";;;" + sid + ")"}
                     for form in ("P", "PAI"))

    def _initialize(self, read_paths):
        planner = self._load("windows_ordinary_task")
        existing = ancestors([self.workspace, self.operation_root, *read_paths])
        folders = [(name, "0x1200a9") for name in self.row.get("subfolders", ())] + update_subfolders(self.op, self.row)
        subfolders = [name for name, rights in folders if rights == "0x1200a9"]
        private = [name for name, rights in folders if rights == "FA"]
        fields = {"privateSubfolders": private} if private else {}
        roots = list((self.document or {}).get("rootSubfolders", ()))
        if roots:
            fields["rootSubfolders"] = roots
        value, required = self._publisher("publish-initialize", "initialize", existingDirectories=existing, subfolders=subfolders, **fields)
        expected = [*existing, self.workspace, *(self.workspace + "\\" + name for name in subfolders + private), self.operation_root,
                    *(self.operation_root + "\\" + name for name in roots)]
        pins = value.get("directoryPins")
        try:
            if (set(value) != required | {"workspace", "operationRoot", "createNew", "directoryPins"}
                    or value["state"] != "ordinary-publication-initialized" or value["createNew"] is not True
                    or value["workspace"] != self.workspace or value["operationRoot"] != self.operation_root
                    or type(pins) is not list or [pin.get("path") for pin in pins] != expected):
                raise ValueError("publisher_initialize_receipt")
            for pin in pins:
                planner.validate_pin(pin, True)
            by_path = {pin["path"]: pin for pin in pins}
            # The SYSTEM collector refuses any other form of its root (collector_contract.root_policy): read before any
            # task, not when an owner waits on it, and before the folders' general check so the refusal names its shape.
            sid = self.context["ordinarySid"]
            collector_paths = {self.paths["collector:" + stage]: stage for stage in self._collector_stages()}
            refused = {stage: by_path[path]["security"] for path, stage in collector_paths.items()
                       if by_path[path]["security"] not in collector_root_forms(sid)}
            if (by_path[self.workspace]["security"] not in self._directory_security("0x1200a9")
                    or by_path[self.operation_root]["security"] not in self._directory_security("0x1301bf")
                    or any(by_path[self.operation_root + "\\" + name]["security"] not in self._directory_security("0x1301bf") for name in roots)
                    or any(by_path[self.workspace + "\\" + name]["security"] not in self._directory_security(rights) for name, rights in folders
                           if self.workspace + "\\" + name not in collector_paths)):
                raise ValueError("publisher_owned_root_security")
        except (ValueError, TypeError, KeyError, AttributeError):
            raise KnownFailure("publisher_initialize_receipt") from None
        if refused:
            # What the guest read back stays in the private index; the receipt names only its finite shape.
            self._keep("collector-root-security.json", (json.dumps(refused, sort_keys=True) + "\n").encode())
            raise KnownFailure("collector_root_policy:" + root_shape(next(iter(refused.values())), sid))
        self.directory_pins = pins
        self.published = True

    def _publish_files(self, targets, label):
        """Create empty pinned endpoints, write over QGA, then verify; 64 files per batch."""
        planner = self._load("windows_ordinary_task")
        pins = {}
        for number, batch in enumerate(batches(targets, FILE_BATCH), 1):
            rows = [{key: target[key] for key in ("role", "path", "bytes", "sha256", "kind")} for target in batch]
            value, required = self._publisher(label + "-endpoints-" + str(number), "endpoints", targets=rows)
            created = value.get("endpoints")
            try:
                if (set(value) != required | {"endpoints"} or value["state"] != "ordinary-publication-created-set"
                        or type(created) is not list or len(created) != len(rows)):
                    raise ValueError("publisher_endpoint_receipt")
                for receipt, row in zip(created, rows):
                    pin = receipt["filePin"]
                    planner.validate_pin(pin)
                    if (set(receipt) != {"schemaVersion", "state", "operationId", "role", "filePin", "expectedBytes", "expectedSha256",
                                         "createNew", "heldReadOnly", "writeOpenError", "deleteOpenError"}
                            or receipt["state"] != "ordinary-publication-created" or receipt["role"] != row["role"]
                            or receipt["expectedBytes"] != row["bytes"] or receipt["expectedSha256"] != row["sha256"]
                            or receipt["createNew"] is not True or receipt["heldReadOnly"] is not True
                            or receipt["writeOpenError"] != 32 or receipt["deleteOpenError"] != 32
                            or pin["path"] != row["path"] or pin["sha256"] != _sha(b"") or pin["nativeIdentity"]["sizeBytes"] != 0
                            or pin["security"] not in self._file_security()):
                        raise ValueError("publisher_endpoint_receipt")
            except (ValueError, TypeError, KeyError):
                raise KnownFailure("publisher_endpoint_receipt") from None
            for target in batch:
                self.push_file(target["path"], target["raw"])
            rows = [{**row, "endpointPin": receipt["filePin"]} for row, receipt in zip(rows, created)]
            value, required = self._publisher(label + "-verify-" + str(number), "verify", targets=rows)
            verified = value.get("verified")
            try:
                if (set(value) != required | {"verified"} or value["state"] != "ordinary-publication-verified-set"
                        or type(verified) is not list or len(verified) != len(rows)):
                    raise ValueError("publisher_verify_receipt")
                for receipt, row in zip(verified, rows):
                    pin = receipt["filePin"]
                    planner.validate_pin(pin)
                    if (set(receipt) != {"schemaVersion", "state", "operationId", "role", "filePin", "heldPhysicalRead"}
                            or receipt["state"] != "ordinary-publication-verified" or receipt["role"] != row["role"]
                            or receipt["heldPhysicalRead"] is not True or pin["path"] != row["path"] or pin["sha256"] != row["sha256"]
                            or pin["nativeIdentity"]["sizeBytes"] != row["bytes"] or pin["security"] != row["endpointPin"]["security"]
                            or any(pin["nativeIdentity"][key] != row["endpointPin"]["nativeIdentity"][key]
                                   for key in ("attributes", "volumeSerial", "fileIndex", "links", "creationFileTime"))):
                        raise ValueError("publisher_verify_receipt")
                    pins[row["role"]] = pin
            except (ValueError, TypeError, KeyError):
                raise KnownFailure("publisher_verify_receipt") from None
        return pins

    def _read_pins(self, paths, label="publish"):
        planner = self._load("windows_ordinary_task")
        pins = []
        for number, batch in enumerate(batches(paths, READ_PIN_BATCH), 1):
            value, required = self._publisher(label + "-read-pins-" + str(number), "read-pins", readPaths=batch)
            rows = value.get("filePins")
            try:
                if (set(value) != required | {"filePins"} or value["state"] != "ordinary-publication-read-pins"
                        or type(rows) is not list or [pin.get("path") for pin in rows] != batch):
                    raise ValueError("publisher_read_pins_receipt")
                for pin in rows:
                    planner.validate_pin(pin)
            except (ValueError, TypeError, KeyError, AttributeError):
                raise KnownFailure("publisher_read_pins_receipt") from None
            pins.extend(rows)
        return pins

    def _read_directories(self, paths, label):
        planner = self._load("windows_ordinary_task")
        pins = []
        for number, batch in enumerate(batches(paths, DIRECTORY_BATCH), 1):
            value, required = self._publisher(label + "-directories-" + str(number), "read-directories", readDirectories=batch)
            rows = value.get("directoryPins")
            try:
                if (set(value) != required | {"directoryPins"} or value["state"] != "ordinary-publication-read-directories"
                        or type(rows) is not list or [pin.get("path") for pin in rows] != batch):
                    raise ValueError("publisher_read_directories_receipt")
                for pin in rows:
                    planner.validate_pin(pin, True)
            except (ValueError, TypeError, KeyError, AttributeError):
                raise KnownFailure("publisher_read_directories_receipt") from None
            pins.extend(rows)
        return pins

    def _listing(self, label, root):
        value, required = self._publisher(label + "-tree", "list-tree", treeRoot=root)
        listing = value.get("listing")
        try:
            if (set(value) != required | {"treeRoot", "listing"} or value["state"] != "ordinary-tree-listing" or value["treeRoot"] != root
                    or type(listing) is not dict or set(listing) != {"present", "files", "directories"} or type(listing["present"]) is not bool
                    or type(listing["files"]) is not list or type(listing["directories"]) is not list
                    or not all(type(name) is str and name and "\\" not in name and not name.startswith("/") and "//" not in name
                               and ".." not in name.split("/") for name in listing["files"] + listing["directories"])
                    or len(set(name.casefold() for name in listing["files"] + listing["directories"])) != len(listing["files"]) + len(listing["directories"])):
                raise ValueError("publisher_tree_receipt")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("publisher_tree_receipt") from None
        return listing

    def _listed(self, label, root, required):
        """A tree's listing: present, holding its required files, within one tree's bound."""
        listing = self._listing(label, root)
        if not listing["present"] or not set(required) <= set(listing["files"]):
            raise KnownFailure(label + "_tree_absent")
        if len(listing["files"]) > TREE_FILE_LIMIT:
            raise KnownFailure(label + "_tree_bound")
        return listing

    def _tree_paths(self, root, listing):
        """What pinning a listed tree reads: every file, every unheld ancestor, the root and every directory."""
        held = {pin["path"].casefold() for pin in self.directory_pins}
        directories = [path for path in ancestors([root]) if path.casefold() not in held]
        directories += [root, *(root + "\\" + name.replace("/", "\\") for name in sorted(listing["directories"]))]
        return [root + "\\" + name.replace("/", "\\") for name in sorted(listing["files"])], directories

    def _pin_bound(self, trees):
        """The worker request holds the most pins of a row: its fixed pins and every tree, counted before any tree pin."""
        # An update row adds its fixture receipt and package, three TLS files and the harness, native-install-failed also
        # its failing MSI's derivation receipt; a document row the document the publisher makes in the guest, which joins
        # self.generated only after this bound.
        files = (len(self.read_pins) + sum(1 for _, role, _ in self.row["guestFiles"] if role != "owner")
                 + int("package" in self.file_pins) + len(self.generated) + int(self.prior_preboot is not None)
                 + len(self.row.get("generated", ())) + len(self.row.get("extracted", ()))
                 + ((7 if self.update["variant"] == "native-install-failed" else 6) if self.update else 0)
                 + int(bool(self.document) and "documentInput" not in self.generated))
        directories = len(self.directory_pins) + 2 * int(self.prior_preboot is not None)
        for root, listing in trees:
            tree_files, tree_directories = self._tree_paths(root, listing)
            files += len(tree_files)
            directories += len(tree_directories)
        if files > FILE_PIN_LIMIT or directories > DIRECTORY_PIN_LIMIT:
            raise KnownFailure("worker_pin_bound")

    def _tree(self, label, root, role, listing):
        """A complete tree: a pin for every directory it needs and a read pin for every file."""
        paths, directories = self._tree_paths(root, listing)
        files = sorted(listing["files"])
        directory_pins = self._read_directories(directories, label)
        file_pins = self._read_pins(paths, label)
        return {"tree": {"role": role, "root": root, "files": files}, "directoryPins": directory_pins, "filePins": file_pins,
                "sha256": tree_digest(root, files, file_pins)}

    def _registration(self, label):
        """Registered products named vpn-control in the ordinary user's and the machine's MSI contexts."""
        value, required = self._publisher(label, "msi-registration", productName=PRODUCT_NAME)
        rows, scan = value.get("products"), value.get("scan")
        try:
            if (set(value) != required | {"products", "scan"} or value["state"] != "ordinary-msi-registration" or type(rows) is not list
                    or not all(type(row) is dict and set(row) == {"productCode", "context", "productName", "version", "installLocation", "packageCode"}
                               and isinstance(row["productCode"], str) and _PRODUCT_CODE.fullmatch(row["productCode"])
                               and isinstance(row["packageCode"], str) and _PRODUCT_CODE.fullmatch(row["packageCode"])
                               and row["context"] in (1, 2, 4) and row["productName"] == PRODUCT_NAME
                               and isinstance(row["version"], str) and isinstance(row["installLocation"], str) for row in rows)
                    or type(scan) is not dict or set(scan) != {"considered", "unnamed", "unnamedCodes"}
                    or not all(type(scan[key]) is int and scan[key] >= 0 for key in ("considered", "unnamed"))
                    or type(scan["unnamedCodes"]) is not list or len(scan["unnamedCodes"]) > 16
                    or not all(type(code) is int and 0 < code < 65536 for code in scan["unnamedCodes"])):
                raise ValueError("publisher_registration_receipt")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("publisher_registration_receipt") from None
        self.registration_scan = scan
        return rows

    def _count_check(self, rows):
        """A wrong registration count with what the reader saw: products considered and names it could not read."""
        scan = self.registration_scan
        unread = "unnamed_" + str(min(scan["unnamed"], 999)) + ("_rc_" + str(scan["unnamedCodes"][0]) if scan["unnamedCodes"] else "")
        return "count_" + str(min(len(rows), 9)) + ":considered_" + str(min(scan["considered"], 9999)) + ":" + unread

    def _registration_check(self, rows, code, version):
        """None for exactly one registration: per user, this product code and version, installed where the CLI is run from.

        Otherwise the finite name of the first check that failed; the rows themselves stay on the host.
        """
        if len(rows) != 1:
            return self._count_check(rows)
        row, location = rows[0], self.paths["installed"].casefold()
        for check, held in (("context_" + str(row["context"]), row["context"] == 2), ("code", row["productCode"] == code),
                            ("version", row["version"] == version), ("location_empty", row["installLocation"] != ""),
                            ("location", row["installLocation"].rstrip("\\").casefold() == location)):
            if not held:
                return check
        return None

    def _held_file(self, value, path, package):
        """The publisher's held pin of the published package; a mismatch names its finite check."""
        pin = value.get("filePin")
        try:
            self._load("windows_ordinary_task").validate_pin(pin)
        except ValueError as error:
            raise ValueError("pin_" + str(error)) from None
        for check, held in (("held_path", pin["path"] == path), ("held_sha256", pin["sha256"] == package["sha256"]),
                            ("held_size", pin["nativeIdentity"]["sizeBytes"] == package["bytes"])):
            if not held:
                raise ValueError(check)

    @staticmethod
    def _receipt_check(error):
        """Which receipt check failed, as a finite code: the guest's reply itself stays on the host."""
        text = str(error) if type(error) is ValueError else ""
        return text if _RECEIPT_CHECK.fullmatch(text) else type(error).__name__

    def _msi_properties(self):
        path, package = self.paths["file:package"], self.package()
        value, required = self._publisher("publish-msi-properties", "msi-properties", packagePath=path)
        found = value.get("package")
        try:
            if set(value) != required | {"package"}:
                raise ValueError("keys")
            if value["state"] != "ordinary-msi-properties":
                raise ValueError("state")
            if type(found) is not dict or set(found) != {"filePin", "properties"}:
                raise ValueError("package_shape_" + type(found).__name__)
            properties = found["properties"]
            if type(properties) is not dict:
                raise ValueError("properties_shape_" + type(properties).__name__)
            self._held_file(found, path, package)
        except (ValueError, TypeError, KeyError) as error:
            raise KnownFailure("publisher_msi_receipt:" + self._receipt_check(error)) from None
        code = properties.get("ProductCode")
        if (properties.get("ProductName") != PRODUCT_NAME or properties.get("ProductVersion") != self.plan["product"]["productVersion"]
                or str(properties.get("UpgradeCode")).upper() != UPGRADE_CODE or not isinstance(code, str) or _PRODUCT_CODE.fullmatch(code) is None):
            raise KnownFailure("msi_package_identity")
        return {"productCode": code, "productVersion": properties["ProductVersion"]}

    def _installer_signer(self):
        path, package = self.paths["file:package"], self.package()
        value, required = self._publisher("publish-installer-signer", "installer-signer", installerPath=path)
        signer = value.get("signer")
        try:
            if set(value) != required | {"signer"}:
                raise ValueError("keys")
            if value["state"] != "ordinary-installer-signer":
                raise ValueError("state")
            if type(signer) is not dict or set(signer) != {"filePin", "status", "subject", "certificateSha256"}:
                raise ValueError("signer_shape_" + type(signer).__name__)
            self._held_file(signer, path, package)
        except (ValueError, TypeError, KeyError) as error:
            raise KnownFailure("publisher_signer_receipt:" + self._receipt_check(error)) from None
        if (signer["status"] != "Valid" or not isinstance(signer["subject"], str) or "O=Python Software Foundation" not in signer["subject"]
                or not isinstance(signer["certificateSha256"], str) or _SHA256.fullmatch(signer["certificateSha256"]) is None):
            raise KnownFailure("python_installer_signer")
        return signer["certificateSha256"]

    def stage_publish(self):
        read_paths = list(self.row["readPins"])
        self._initialize(read_paths)
        targets = []
        for relative, role, kind in self.row["guestFiles"]:
            raw = self.files[relative]
            targets.append({"role": role, "path": self.paths["file:" + role], "bytes": len(raw), "sha256": _sha(raw), "kind": kind, "raw": raw})
        package = self.package()
        if package is not None:
            targets.append({"role": "package", "path": self.paths["file:package"], "bytes": package["bytes"], "sha256": package["sha256"],
                            "kind": "data", "raw": package})
        if self.row.get("reboot"):
            raw = traffic_input()
            self.generated["trafficInput"] = True
            targets.append({"role": "trafficInput", "path": self.paths["file:trafficInput"], "bytes": len(raw), "sha256": _sha(raw),
                            "kind": "data", "raw": raw})
        self.file_pins = self._publish_files(targets, "publish")
        self.read_pins = self._read_pins(read_paths)
        if self.row["bootstrapMode"] == "python-install":
            if self._listing("publish-python", self.paths["python"])["present"]:
                raise KnownFailure("python_tree_present")
            self.signer = self._installer_signer()
        if self.row["bootstrapMode"] == "python-worker":
            python = self._listed("python", self.paths["python"], PYTHON_REQUIRED)
            trees, installed = [(self.paths["python"], python)], None
            if self.row.get("priorInstall"):
                rows = self._registration("publish-registration")
                version = self.plan["product"]["baseVersion"] if self.update else self.plan["product"]["productVersion"]
                check = self._registration_check(rows, self.prior_installed["productCode"], version)
                if check is not None:
                    raise KnownFailure("installed_registration_differs:" + check)
                installed = self._listed("installed", self.paths["installed"], INSTALLED_REQUIRED)
                trees.append((self.paths["installed"], installed))
            # Both trees go into one worker request: a joint excess is refused before either tree is pinned.
            self._pin_bound(trees)
            self.python_tree = self._tree("python", self.paths["python"], "python-runtime", python)
            if installed is not None:
                # The updater's lease retires and re-admits exactly one installed-application tree.
                role = "installed-application" if self.update else "installed-app"
                self.installed_tree = self._tree("installed", self.paths["installed"], role, installed)
                if (self.installed_tree["sha256"] != self.prior_installed["treeSha256"]
                        or len(self.installed_tree["tree"]["files"]) != self.prior_installed["treeFiles"]):
                    raise KnownFailure("installed_tree_differs")
                self.installed = dict(self.prior_installed)
                self.installed_matched = True
                if self.row.get("reboot"):
                    self._reboot_pins(installed)
            if self.row.get("proxy"):
                self._proxy_files()
            if self._tun_grant():
                self._publish_tun_grant()
            if self.document:
                self._document_files()
            if self.row.get("sshRelay"):
                self._ssh_relay_files()
        if (self.row.get("package") or {}).get("role") == "basePackage":
            self.msi = self._msi_properties()
            self.registered = self._registration("publish-registration")
            reset = self.row["workerAction"] == "msi-reset"
            # Never a silent upgrade: install needs no product, reset exactly one registered product to remove.
            if len(self.registered) != (1 if reset else 0):
                raise KnownFailure("installed_product_state:" + self._count_check(self.registered))
            if reset and self.registered[0]["context"] != 2:
                raise KnownFailure("installed_product_state:context_" + str(self.registered[0]["context"]))
            if reset and _PRODUCT_CODE.fullmatch(self.registered[0]["productCode"]) is None:
                raise KnownFailure("installed_product_state:code")
            # Files already in the install folder would join the recorded base. Reset's worker checks the same after its removal.
            if not reset and self._listing("publish-installed", self.paths["installed"])["files"]:
                raise KnownFailure("installed_files_present")
        if self.update:
            self._publish_update()

    def _publish_update(self):
        """The fixture the update case serves, its TLS files, and the forms the SYSTEM collector will demand.

        All of it exists before any task runs: an update case waits on its collector with no deadline, so
        a refusal found after launch would leave its owner waiting for good.
        """
        sid = self.context["ordinarySid"]
        # The collector request is published as the owner was, so the owner's own pin shows the form the request will read
        # back with: O:SYD:PAI natively, which the pinned chain now takes. Any other form ends the row here, before a task.
        if self.update["collectorStages"] and self.file_pins["owner"]["security"] != {"ownerSid": "S-1-5-18", "sddl": COLLECTOR_FILE_SDDL.format(sid=sid)}:
            raise KnownFailure("collector_file_policy")
        variant = self.update["variant"]
        if self._installs() or self._counterfeit():
            # A grant's coordinator and worker, and the ones a cancel watch sees, run the base install's helper: the digest
            # and size its own installed native-helpers.json declares, which must be what the installed tree pin holds.
            # The counterfeit-root row's terminal-actors waits until no process of that image is left.
            self.install_helper = self._install_helper()
        if self.update.get("connected"):
            self._update_connection()
        if variant == "protected-storage-rejected":
            # The counterfeit is the ordinary user's to plant only where the product never made its own root: a clone
            # whose grant once made it stops here, before any task, and its run never counts.
            listing = self._listing("publish-counterfeit-root", self.paths["counterfeitRoot"])
            if listing["present"]:
                raise KnownFailure("protected_root_present")
            self.fault_facts = {"rootBefore": listing}
        try:
            receipt_raw = b"".join(self._chunks(self.plan["packages"]["fixtureReceipt"]))
            fault_raw = (b"".join(self._chunks(self.plan["packages"]["faultReceipt"])) if variant == "native-install-failed" else None)
        except (OSError, ValueError):
            raise KnownFailure("artifact_cache_changed") from None
        # The served package: the pair's target, or for native-install-failed its failing MSI, under the same receipt.
        served = self.plan["packages"]["faultPackage" if fault_raw is not None else "targetPackage"]
        try:
            fixture = json.loads(receipt_raw)
            if fault_raw is not None:
                receipt_raw, failing = served_fault_receipt(receipt_raw, fault_raw, self.plan["packages"])
                fixture = json.loads(receipt_raw)
            asset = fixture["manifest"]["assets"][0]
            if (len(fixture["manifest"]["assets"]) != 1 or asset["sha256"] != served["sha256"] or asset["sizeBytes"] != served["bytes"]
                    or asset["displayVersion"] != self.plan["product"]["productVersion"] or _FIXTURE_FILE.fullmatch(asset["fileName"]) is None
                    or _SHA256.fullmatch(fixture["sourceFingerprint"]) is None):
                raise ValueError("fixture_receipt")
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            raise KnownFailure("fixture_receipt_identity") from None
        self.fixture_file = self.paths["fixtureTarget"] + "\\" + asset["fileName"]
        self.fixture_fingerprint = fixture["sourceFingerprint"]
        targets = [{"role": "fixture-receipt", "path": self.paths["fixtureReceipt"], "bytes": len(receipt_raw), "sha256": _sha(receipt_raw),
                    "kind": "data", "raw": receipt_raw},
                   {"role": "fixture-target", "path": self.fixture_file, "bytes": served["bytes"], "sha256": served["sha256"], "kind": "data",
                    "raw": served}]
        if fault_raw is not None:
            targets.append({"role": "fault-receipt", "path": self.paths["faultReceipt"], "bytes": len(fault_raw), "sha256": _sha(fault_raw),
                            "kind": "data", "raw": fault_raw})
        pins = self._publish_files(targets, "publish-fixture")
        sealed = self._sealed(pins["fixture-target"])
        certificate, certificate_pin, key_pin = self._fixture_tls()
        store = java_truststore(certificate, os.urandom(16))
        trust = self._publish_files([{"role": "fixture-trust", "path": self.paths["trustStore"], "bytes": len(store), "sha256": _sha(store),
                                      "kind": "data", "raw": store}], "publish-trust")["fixture-trust"]
        self.certificate_sha256 = _sha(certificate)
        self.update_pins = {"receipt": pins["fixture-receipt"], "target": sealed, "certificate": certificate_pin, "privateKey": key_pin,
                            "trustStore": trust}
        if fault_raw is not None:
            # SYSTEM reads the derivation receipt at fault-ready; the ordinary task holds it unchanged for the whole run.
            self.update_pins["faultReceipt"] = pins["fault-receipt"]
            self.fault_facts = {"servedPackageSha256": failing["sha256"], "servedFileName": failing["fileName"],
                                "faultReceiptSha256": _sha(fault_raw), "packageCode": json.loads(fault_raw)["output"]["packageCode"]}

    def _update_connection(self):
        """A connected row's loopback profile and its sampler's input, both naming the case's upstream: its fixed port in
        the socks:// link the product's parser takes, and its fixed body."""
        targets = (("connectionProfile", ("socks://127.0.0.1:%d#Update%%20fixture\n" % UPDATE_UPSTREAM_PORT).encode("ascii")),
                   ("trafficInput", update_traffic_input()))
        if [role for role, _ in self.row["generated"]] != [role for role, _ in targets]:
            raise KnownFailure("update_files_not_the_row")
        self.file_pins.update(self._publish_files([{"role": role, "path": self.paths["file:" + role], "bytes": len(raw), "sha256": _sha(raw),
                                                    "kind": "data", "raw": raw} for role, raw in targets], "publish-update-connection"))

    def _sealed(self, pin):
        """The served package, now read-only: same bytes, same file, one more attribute."""
        value, required = self._publisher("publish-seal-target", "seal-readonly", sealPath=pin["path"])
        sealed = value.get("filePin")
        try:
            self._load("windows_ordinary_task").validate_pin(sealed)
            if (set(value) != required | {"filePin"} or value["state"] != "ordinary-sealed-readonly" or sealed["path"] != pin["path"]
                    or sealed["sha256"] != pin["sha256"] or not sealed["nativeIdentity"]["attributes"] & 1
                    or any(sealed["nativeIdentity"][key] != pin["nativeIdentity"][key] for key in ("volumeSerial", "fileIndex", "sizeBytes"))):
                raise ValueError("publisher_seal_receipt")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("publisher_seal_receipt") from None
        return sealed

    def _fixture_tls(self):
        """A github.com leaf and key made in the guest; only the public certificate crosses back."""
        value, required = self._publisher("publish-fixture-tls", "fixture-tls")
        tls = value.get("tls")
        try:
            planner = self._load("windows_ordinary_task")
            if set(value) != required | {"tls"} or value["state"] != "ordinary-fixture-tls" or set(tls) != {"certificateDer", "certificatePin", "privateKeyPin"}:
                raise ValueError("publisher_tls_receipt")
            certificate = base64.b64decode(tls["certificateDer"], validate=True)
            text = base64.b64encode(certificate).decode("ascii")
            pem = ("-----BEGIN CERTIFICATE-----\n" + "\n".join(text[at:at + 64] for at in range(0, len(text), 64))
                   + "\n-----END CERTIFICATE-----\n").encode("ascii")
            for name, pin in (("certificate", tls["certificatePin"]), ("privateKey", tls["privateKeyPin"])):
                planner.validate_pin(pin)
                if pin["path"] != self.paths[name] or pin["security"] not in self._file_security():
                    raise ValueError("publisher_tls_receipt")
            if not 0 < len(certificate) <= 8192 or tls["certificatePin"]["sha256"] != _sha(pem):
                raise ValueError("publisher_tls_receipt")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("publisher_tls_receipt") from None
        return certificate, tls["certificatePin"], tls["privateKeyPin"]

    def _reboot_pins(self, installed):
        """The installed runtime record a reboot row compares with, and for a postboot what its preboot left.

        Its bytes are read once over the agent and must be the ones the installed tree pin hashed.
        """
        names = [name for name in installed["files"] if name.casefold() == "/".join(RUNTIME_AUTHORITY)]
        if len(names) != 1:
            raise KnownFailure("installed_runtime_authority")
        path = self.paths["installed"] + "\\" + names[0].replace("/", "\\")
        try:
            pin = next(pin for pin in self.installed_tree["filePins"] if pin["path"] == path)
            self.runtime_sha256 = runtime_authority(self.read_guest_file(path, AUTHORITY_BYTES), pin["sha256"])
        except Exception:  # Read-only: a lost reply or other bytes changed nothing in the guest.
            raise KnownFailure("installed_runtime_authority") from None
        self.runtime_authority = path
        if self.prior_preboot is None:
            return
        preboot = self.prior_preboot
        checkpoint = preboot["operationRoot"] + "\\" + preboot["checkpointName"]
        directories = self._read_directories([preboot["operationRoot"], preboot["productWorkspace"]], "preboot")
        pins = self._read_pins([checkpoint], "preboot")
        if pins[0]["sha256"] != preboot["checkpointSha256"]:
            raise KnownFailure("preboot_checkpoint_changed")
        self.preboot_pins = {"directories": directories, "checkpoint": pins[0]}

    def _publish_tun_grant(self):
        """A TUN grant's collector forms, its broker and the runtime that broker stages, all read before any task: its
        owner waits on that collector with no deadline, so a refusal found after launch would leave it waiting for good.

        The request is published as the owner was, so the owner's pin shows the form the collector will read it in; the
        published observer is the collector the pinned contract names for scope tun; the broker is the one the installed
        native-helpers.json declares, read once over the agent against its tree pin, and that same record's runtime
        authority is the runtime this job extracted from the installed jar, the bytes the broker stages.
        """
        sid = self.context["ordinarySid"]
        if self.file_pins["owner"]["security"] != {"ownerSid": "S-1-5-18", "sddl": COLLECTOR_FILE_SDDL.format(sid=sid)}:
            raise KnownFailure("collector_file_policy")
        if self.file_pins["collector"]["sha256"] != self._load("windows_system_collector/collector_contract").COLLECTORS["tun"]:
            raise KnownFailure("tun_collector_source")
        held = {pin["path"].casefold(): pin for pin in self.installed_tree["filePins"]}
        root = self.paths["installed"]
        broker = held.get((root + "\\" + "\\".join(VPN_BROKER)).casefold())
        manifest = held.get((root + "\\" + "\\".join(RUNTIME_AUTHORITY)).casefold())
        if broker is None or manifest is None:
            raise KnownFailure("installed_vpn_broker")
        try:
            raw = self.read_guest_file(manifest["path"], AUTHORITY_BYTES)
            found, authority = vpn_broker(raw, manifest["sha256"], broker), runtime_authority(raw, manifest["sha256"])
        except Exception:  # Read-only: a lost reply or other bytes changed nothing in the guest.
            raise KnownFailure("installed_vpn_broker") from None
        if authority != self.file_pins[self._load("windows_scenario_proxy").RUNTIME_ROLE]["sha256"]:
            raise KnownFailure("installed_runtime_authority")
        self.vpn_broker, self.tun_runtime_sha256 = found, authority

    def _install_helper(self):
        """The base install's helper image: its tree pin, and the product build's own record of it in the installed
        native-helpers.json, read once over the agent against that file's tree pin. Read-only, before any task."""
        held = {pin["path"].casefold(): pin for pin in self.installed_tree["filePins"]}
        root = self.paths["installed"]
        helper = held.get((root + "\\" + "\\".join(INSTALL_HELPER)).casefold())
        manifest = held.get((root + "\\" + "\\".join(RUNTIME_AUTHORITY)).casefold())
        if helper is None or manifest is None:
            raise KnownFailure("installed_install_helper")
        try:
            return install_helper(self.read_guest_file(manifest["path"], AUTHORITY_BYTES), manifest["sha256"], helper)
        except Exception:  # Read-only: a lost reply or other bytes changed nothing in the guest.
            raise KnownFailure("installed_install_helper") from None

    def _runtime_extract(self, proxy):
        """The installed product's bundled runtime, from the one pinned jar that holds it, into the workspace."""
        planner = self._load("windows_ordinary_task")
        root, tree = self.paths["installed"], self.installed_tree
        jars = [root + "\\" + name.replace("/", "\\") for name in tree["tree"]["files"] if _INSTALLED_JAR.fullmatch(name)]
        if not jars:
            raise KnownFailure("installed_runtime_jar_absent")
        path = self.paths["file:" + proxy.RUNTIME_ROLE]
        value, required = self._publisher("publish-runtime", "runtime-extract", installedRoot=root, jarPaths=jars, runtimePath=path)
        found = value.get("runtime")
        try:
            if (set(value) != required | {"runtime"} or value["state"] != "ordinary-runtime-extracted"
                    or set(found) != {"jarPin", "filePin", "entry"} or found["entry"] != proxy.RUNTIME_ENTRY):
                raise ValueError("publisher_runtime_receipt")
            jar, pin = found["jarPin"], found["filePin"]
            planner.validate_pin(jar)
            planner.validate_pin(pin)
            # The jar it read is the installed tree's pin, so the runtime is the installed package's own bytes.
            held = {item["path"]: item for item in tree["filePins"]}
            if (jar["path"] not in jars or {key: jar[key] for key in ("sha256", "nativeIdentity", "security")}
                    != {key: held[jar["path"]][key] for key in ("sha256", "nativeIdentity", "security")}
                    or pin["path"] != path or pin["security"] not in self._file_security() or pin["nativeIdentity"]["sizeBytes"] < 1):
                raise ValueError("publisher_runtime_receipt")
        except (ValueError, TypeError, KeyError, AttributeError):
            raise KnownFailure("publisher_runtime_receipt") from None
        self.file_pins[proxy.RUNTIME_ROLE] = pin
        return pin

    def _proxy_files(self):
        """The proxy family's generated files: TLS material made here, a literal harness and the sampler input."""
        proxy, planner = self._load("windows_scenario_proxy"), self._load("windows_ordinary_task")
        variant = self.row["proxy"]["variant"]
        runtime = self._runtime_extract(proxy)
        tls = proxy.material(secrets.randbits, time.time())
        active_tun = None
        if variant == "find-best-active-tun":
            network = self._load("windows_active_tun_network")
            self.active_tun_network = network.Pair.from_memory(self.op, tls["certificate"], tls["privateKey"])
            self.active_tun_ready = self.active_tun_network.start()
            active_tun = {"network":self.active_tun_ready,
                          "seedCollectorSourceSha256":self.file_pins["seedCollector"]["sha256"]}
        admissions = {"installed": "sha256-" + self.package_target()["sha256"], "material": "proxy-material-" + _sha(tls["certificate"]),
                      "context": "windows-context-" + _sha(planner.data(self.context)),
                      "fixture": "proxy-fixture-" + self.plan["files"]["agent_tools/windows_lifecycle_runtime_fixture_worker.py"]["sha256"],
                      "source": "sha256-" + self.plan["bundleHash"]}
        # A TUN row's stage inputs: this context's administrator SID, this operation's one UAC decision and the TUN
        # collector source the pinned contract names. None of them comes from a caller.
        phase = self._load("windows_active_tun_case").phase_correlation(self.op, "find-best") if active_tun else self.op
        tun = None if not self.row.get("tun") else {
            "administratorSid": self.administrator_sid, "decisionId": decision_id(phase),
            "collectorSourceSha256": self._load("windows_system_collector/collector_contract").COLLECTORS["tun"]}
        # A grant's close hold names its one collector before the task runs, from this job's own pins of its chain.
        hold = None if not self._tun_grant() else {
            "schemaVersion": 1, "collectorOperationId": collector_operation(self.op, TUN_STAGE),
            "collectorRoot": self.paths["collector:" + TUN_STAGE], "scope": "tun", "stage": "off",
            "sourceSha": self.plan["product"]["sourceSha"], "systemContractSourceSha256": self.file_pins["collector_contract"]["sha256"],
            "systemWorkerSourceSha256": self.file_pins["system_worker"]["sha256"],
            "collectorSourceSha256": self.file_pins["collector"]["sha256"], "receiptsPath": self.paths["file:receipts"]}
        try:
            generated = proxy.files(variant, operation=self.op, paths=self.paths, runtime_sha256=runtime["sha256"],
                                    source_sha=self.plan["product"]["sourceSha"], admissions=admissions, tls=tls, tun=tun, hold=hold, active_tun=active_tun)
        except (ValueError, KeyError):
            raise KnownFailure("proxy_files_unbuilt") from None
        if [role for role, _ in self.row["generated"]] != list(generated):
            raise KnownFailure("proxy_files_not_the_row")
        targets = [{"role": role, "path": self.paths["file:" + role], "bytes": len(raw), "sha256": _sha(raw), "kind": "data", "raw": raw}
                   for role, raw in generated.items()]
        self.file_pins.update(self._publish_files(targets, "publish-proxy"))

    def _document_files(self):
        """The guest-made large document, checked against the job's own recipe, a cold row's literal inputs, and the
        responsive and cache rows' TLS material, made here as the proxy rows' is: the key lives only in this job's memory
        and the guest workspace. The cache row's source body comes from its fixed recipe beside its literal input."""
        planner = self._load("windows_ordinary_task")
        value, required = self._publisher("publish-document-input", "document-input")
        pin = value.get("filePin")
        try:
            if set(value) != required | {"filePin"} or value["state"] != "ordinary-document-input":
                raise ValueError("publisher_document_receipt")
            planner.validate_pin(pin)
            if pin["path"] != self.paths["documentInput"] or pin["security"] not in self._file_security():
                raise ValueError("publisher_document_receipt")
        except (ValueError, TypeError, KeyError):
            raise KnownFailure("publisher_document_receipt") from None
        expected = document_input()
        if pin["sha256"] != _sha(expected) or pin["nativeIdentity"]["sizeBytes"] != len(expected):
            raise KnownFailure("document_input_recipe")
        self.file_pins["documentInput"], self.generated["documentInput"] = pin, True
        variant = self.document["variant"]
        if variant is None:
            return
        targets = []
        if variant == DOCUMENT_RESPONSIVE:
            tls = self._load("windows_scenario_proxy").material(secrets.randbits, time.time())
            targets += [(role, tls[role]) for role, _ in RESPONSIVE_TLS]
        else:
            if variant == "legacy-newline":
                targets.append(("legacyInput", legacy_newline_input()))
            if variant == DOCUMENT_CACHE:
                tls = self._load("windows_scenario_proxy").material(secrets.randbits, time.time())
                targets += [(role, tls[role]) for role, _ in CACHE_TLS] + [("cacheBody", cache_body())]
            if variant == DOCUMENT_PICKER:
                targets += [(role, picker_input(label)) for role, _, label in PICKER_INPUTS]
            targets.append(("coldInput", cold_input(self.row, self.paths, self.op)))
        if [role for role, _ in self.row["generated"]] != [role for role, _ in targets]:
            raise KnownFailure("document_files_not_the_row")
        self.file_pins.update(self._publish_files([{"role": role, "path": self.paths["file:" + role], "bytes": len(raw), "sha256": _sha(raw),
                                                    "kind": "data", "raw": raw} for role, raw in targets], "publish-document"))

    def _ssh_relay_files(self):
        """The SSH relay row's origin certificate, key and trust store, made as the responsive row's are: the key
        lives only in this job's memory and the guest workspace."""
        tls = self._load("windows_scenario_proxy").material(secrets.randbits, time.time())
        targets = [(role, tls[role]) for role, _ in SSH_RELAY_TLS]
        if [role for role, _ in self.row["generated"]] != [role for role, _ in targets]:
            raise KnownFailure("ssh_relay_files_not_the_row")
        self.file_pins.update(self._publish_files([{"role": role, "path": self.paths["file:" + role], "bytes": len(raw), "sha256": _sha(raw),
                                                    "kind": "data", "raw": raw} for role, raw in targets], "publish-ssh-relay"))

    # Stage 4.
    def stage_requests(self):
        try:
            self._build_requests()
        except ValueError as error:  # The planner refused; nothing was started.
            raise KnownFailure("planner_refused:" + token(error)) from None

    def _publish_request(self, role, path, request):
        raw = self._load("windows_ordinary_task").data(request)
        pins = self._publish_files([{"role": role, "path": path, "bytes": len(raw), "sha256": _sha(raw), "kind": "data", "raw": raw}], role)
        return pins[role]

    def _python_runtime(self):
        return {"root": self.paths["python"], "interpreterPath": self.paths["pythonExe"], "version": "3.13.15", "architecture": "amd64"}

    def _build_requests(self):
        planner = self._load("windows_ordinary_task")
        row, paths, owner = self.row, self.paths, self.file_pins["owner"]
        limit = row["rawStreamLimitBytes"]
        expected = {"operationId": self.op, "operationRoot": self.operation_root, "context": self.context, "owner": owner["path"],
                    "ownerSha256": owner["sha256"], "bootstrapTrees": [], "pythonRuntime": None, "worker": None,
                    "installedRoot": paths["installed"]}
        # The task's own executable; msiexec is the worker's child and is held only by the worker request.
        bootstrap_files = [*(pin for pin in self.read_pins if pin["path"] == POWERSHELL_PATH), owner]
        bootstrap_directories, runtime = list(self.directory_pins), None
        requests = {"worker": None}
        if row["bootstrapMode"] == "qualification":
            bootstrap_files.append(self.file_pins["child"])
            inputs = bootstrap_inputs(row, paths)
        elif row["bootstrapMode"] == "python-install":
            bootstrap_files.append(self.file_pins["package"])
            inputs = bootstrap_inputs(row, paths, signer=self.signer)
        else:
            runtime = self._python_runtime()
            python = self.python_tree
            module_pins = [self.file_pins[role] for _, role, _ in row["guestFiles"] if role != "owner"]
            module_pins += [self.file_pins[role] for role in sorted(self.generated)]
            module_pins += [self.file_pins[role] for role, _ in (*row.get("generated", ()), *row.get("extracted", ()))]
            worker_files = [*self.read_pins, *python["filePins"], *module_pins]
            worker_directories = [*self.directory_pins, *python["directoryPins"]]
            if self.preboot_pins is not None:
                worker_files.append(self.preboot_pins["checkpoint"])
                worker_directories += self.preboot_pins["directories"]
            worker_trees = [python["tree"]]
            if "package" in self.file_pins:
                worker_files.append(self.file_pins["package"])
            if self.installed_tree is not None:
                worker_files += self.installed_tree["filePins"]
                worker_directories += self.installed_tree["directoryPins"]
                worker_trees.append(self.installed_tree["tree"])
            code = self.registered[0]["productCode"] if row["workerAction"] == "msi-reset" else None
            if self.update:
                # The harness names every pin above, so it is published before the request that pins it.
                self.harness_pin = self._publish_harness()
                worker_files += [*self.update_pins.values(), self.harness_pin]
                closed = update_worker_inputs(paths, self.plan["product"])
            else:
                closed = worker_inputs(row, paths, self.plan.get("product"), product_code=code, runtime_authority=self.runtime_authority,
                                       preboot=self.prior_preboot, operation=self.op)
            worker_common = planner.common_request(self.context, self.op, self.operation_root, worker_files, worker_directories,
                                                   worker_trees, limit, runtime)
            requests["worker"] = planner.worker_request(worker_common, row["workerAction"], **closed)
            self.legacy_autostart = legacy_autostart_input(row, closed, self.file_pins, self.context)
            expected["worker"] = {"inputs": closed, "files": {pin["path"]: pin["sha256"] for pin in worker_files},
                                  "directories": [pin["path"] for pin in worker_directories], "trees": worker_trees}
            expected["pythonRuntime"] = runtime
            assert_closed_worker(row, requests["worker"], expected)
            self.worker = self._publish_request("worker-request", paths["workerRequest"], requests["worker"])
            bootstrap_files += [*python["filePins"], self.file_pins["worker"], self.worker]
            bootstrap_directories += python["directoryPins"]
            expected["bootstrapTrees"] = [python["tree"]]
            inputs = bootstrap_inputs(row, paths, worker_pin=self.worker, encode=planner.data)
        common = planner.common_request(self.context, self.op, self.operation_root, bootstrap_files, bootstrap_directories,
                                        expected["bootstrapTrees"], limit, runtime)
        requests["bootstrap"] = planner.bootstrap_request(common, row["bootstrapMode"], **{k: v for k, v in inputs.items() if k != "mode"})
        expected.update(files={pin["path"]: pin["sha256"] for pin in bootstrap_files},
                        directories=[pin["path"] for pin in bootstrap_directories], bootstrap=inputs)
        assert_closed(row, requests, expected)
        self.request_pin = self._publish_request("bootstrap-request", paths["bootstrapRequest"], requests["bootstrap"])
        self.rendered_task = planner.render_task(requests["bootstrap"], owner, self.request_pin)
        assert_closed(row, {**requests, "task": self.rendered_task}, {**expected, "requestSha256": self.request_pin["sha256"]})

    # Stage 5.
    def _on_status(self, serve=True):
        """Read the fixed status file; a miss proves nothing and never ends the job.

        The host copy also says whether this scenario's UAC decision has its input terminal, so a prompt event
        stays pending until then. An update row's or a TUN grant's collector need is served here, between two polls
        of the run, and only while the run is open and the same status names no parked file: a parked owner is
        reported, never touched, and once the run has returned nothing is started for its owner.
        """
        path = self.workspace + "\\scenario-status.json"
        try:
            raw = self.read_guest_file(path, 8192)
            value = json.loads(raw, object_pairs_hook=_unique)
            if type(value) is not dict:
                return
        except Exception:
            return
        if self.row.get("uac"):
            if self.row.get("proxy",{}).get("variant") == "find-best-active-tun":
                phases=self._load("windows_active_tun_case")
                phase="find-best" if "active-tun-find-best-awaiting-input" in value.get("uacEvents",[]) else "seed"
                decisions={name:self._uac_decision(phases.phase_correlation(self.op,name)) for name in phases.PHASES}
                value.update(uacPhase=phase,uacInputCorrelationId=phases.phase_correlation(self.op,phase),
                             uacDecisions=decisions,uacDecision=decisions[phase])
            else:
                value["uacDecision"] = self._uac_decision()
        temporary = self.data / "status.json.new"
        temporary.write_bytes((json.dumps(value, sort_keys=True) + "\n").encode())
        os.replace(temporary, self.data / "status.json")
        if (self.update or self._tun_grant()) and serve and value.get("parkedFiles") == []:
            self._serve_needs(value.get("nativeNeeds"))
        if ((self.document or {}).get("principalProbe") and serve and self.principal is None and value.get("parkedFiles") == []
                and type(value.get("pendingKinds")) is list and PRINCIPAL_WINDOW in value["pendingKinds"]):
            self._principal_probe()

    def _principal_probe(self):
        """One LOCAL SERVICE task opens the live owner-private endpoint; the owner never waits on it.

        A probe the job cannot render never reaches the guest, and the publisher's boot refusal runs
        nothing: both are refused. Otherwise only the publisher's reply tells what may still exist, so a
        program that ends without it, like a reply that leaves a task possibly registered, is UNKNOWN.
        """
        self.principal = {"state": "claimed"}  # Claimed before any program, so a later poll never serves it twice.
        try:
            probe = self._load("windows_document_native").principal_refusal_powershell(
                self.paths["principalEndpoint"], self.context["ordinarySid"], LOCAL_SERVICE, 0)
        except Exception:  # Nothing reached the guest: this row's probe is refused, the run goes on.
            self.principal = {"state": "refused"}
            return
        try:
            value, required = self._publisher("document-principal-probe", "principal-probe", unknown="principal_probe_unreadable",
                                              probeSource=probe)
        except KnownFailure:
            self.principal = {"state": "refused"}
            return
        found = value.get("principal")
        try:
            if (set(value) != required | {"principal"} or value["state"] != "ordinary-principal-probe" or type(found) is not dict
                    or type(found["task"]) is not dict or "probe" not in found):
                raise ValueError("shape")
            self._keep("principal-probe.json", (json.dumps(found, sort_keys=True) + "\n").encode())
        except (ValueError, TypeError, KeyError):
            raise Unknown("principal_probe_unreadable") from None
        self.principal = principal_outcome(found)

    def _uac_decision(self, correlation=None):
        """The decision's own input terminal in the VM root, read only; None until it exists."""
        correlation=self.op if correlation is None else correlation
        path = self.root / "windows-uac" / decision_id(correlation) / "input.terminal.json"
        try:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            return None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 65536:
                return None
            terminal = json.loads(os.read(descriptor, 65537))
        except (OSError, ValueError):
            return None
        finally:
            os.close(descriptor)
        if type(terminal) is not dict or terminal.get("operationId") != decision_id(correlation):
            return None
        return {key: terminal.get(key) for key in ("state", "decision", "prompt", "promptClosed")}

    # The public-update harness.
    def _harness_inputs(self):
        """UPDATE_INPUTS and the close hold, every value read from this VM, its prior installs or the admitted fixture."""
        paths, product, update, sid = self.paths, self.plan["product"], self.update, self.context["ordinarySid"]
        root = paths["installed"]
        base = self._base_inventory()

        def registration(installed, version):
            return {"productCode": installed["productCode"], "principalSid": sid, "installContext": 2, "displayVersion": version,
                    "installLocation": root, "packageCode": installed["packageCode"]}
        installs = update["variant"] not in ("public-ready", "download-cancelled", "checksum-rejected")
        # A connected row adds its location's upstream and the sampler of the traffic before the update and after it.
        connected = update.get("connected") is True
        traffic = None if not connected else {
            "schemaVersion": 1, "trafficWorkerPath": paths["file:trafficWorker"], "trafficInputPath": paths["file:trafficInput"],
            "fixtureAdmissionArtifactId": "update-upstream-" + self.file_pins["upstreamFixture"]["sha256"],
            "sourceArtifactId": "sha256-" + self.plan["bundleHash"]}
        upstream = None if not connected else {"schemaVersion": 1, "sourcePath": paths["file:upstreamFixture"], "port": UPDATE_UPSTREAM_PORT,
                                               "token": UPDATE_UPSTREAM_TOKEN}
        inputs = {"schemaVersion": 1, "variant": update["variant"], "sourceSha": product["sourceSha"], "sourceFingerprint": self.fixture_fingerprint,
                  "modules": {role: paths["file:" + role] for role in UPDATE_MODULE_ROLES},
                  "fixture": {"fixtureId": fixture_id(self.op), "content": paths["fixtureContent"], "state": paths["fixtureState"],
                              "certificate": paths["certificate"], "privateKey": paths["privateKey"], "trustStore": paths["trustStore"],
                              "certificateSha256": self.certificate_sha256},
                  "baseVersion": product["baseVersion"], "targetVersion": product["productVersion"], "installedRoot": root,
                  "guiPath": root + "\\vpn-control.exe", "baseInventory": base, "targetInventory": self.target_install["files"],
                  "baseRegistration": registration(self.prior_installed, product["baseVersion"]),
                  "targetRegistration": registration(self.target_install["installed"], product["productVersion"]),
                  "programData": PROGRAM_DATA, "evidenceRoot": paths["evidenceRoot"], "collectorSourceSha256": self.file_pins["collector"]["sha256"],
                  "ordinarySid": sid, "ordinarySessionId": self.context["ordinarySessionId"],
                  "approvingAdminSid": self.administrator_sid if installs else None, "initialIntent": update["initialIntent"],
                  "trafficInputs": traffic, "faultInputs": self._fault_inputs(), "returnGuiRequired": False,
                  "connectionFixturePath": paths["file:connectionProfile"] if connected else None, "upstreamFixture": upstream}
        final = update["finalStage"]
        hold = None if final is None else {
            "schemaVersion": 1, "collectorOperationId": collector_operation(self.op, final), "collectorRoot": paths["collector:" + final],
            "scope": "update", "stage": final, "sourceSha": product["sourceSha"],
            "systemContractSourceSha256": self.file_pins["collector_contract"]["sha256"],
            "systemWorkerSourceSha256": self.file_pins["system_worker"]["sha256"],
            "collectorSourceSha256": self.file_pins["collector"]["sha256"], "receiptsPath": paths["file:receipts"]}
        return inputs, hold

    def _base_inventory(self):
        """The base install's files as this row's tree pins hold them: relative name, size and digest."""
        root, files = self.paths["installed"], {pin["path"]: pin for pin in self.installed_tree["filePins"]}
        base = {}
        for name in self.installed_tree["tree"]["files"]:
            pin = files[root + "\\" + name.replace("/", "\\")]
            base[name] = {"sizeBytes": pin["nativeIdentity"]["sizeBytes"], "sha256": pin["sha256"]}
        return base

    def _publish_harness(self):
        raw = update_harness(*self._harness_inputs())
        return self._publish_files([{"role": "update-harness", "path": self.paths["harness"], "bytes": len(raw), "sha256": _sha(raw),
                                     "kind": "data", "raw": raw}], "update-harness")["update-harness"]

    # Stage 5c: one SYSTEM collector per stage the owner asks for, served between two polls of the run.
    def _serve_needs(self, needs):
        """A pending stage this row has no collector for leaves its owner waiting with no deadline: that is UNKNOWN."""
        if type(needs) is not list:
            return
        for need in needs:
            if type(need) is not dict or type(need.get("stage")) is not str or need["stage"] in self.collected:
                continue
            stage = need["stage"]
            if stage not in self._collector_stages():
                raise Unknown("collector_stage_unserved:" + token(stage))
            for key in ("jobId", "productOperationId"):
                if need.get(key) is not None and (type(need[key]) is not str or _UUID.fullmatch(need[key]) is None):
                    raise Unknown("collector_need_unreadable:" + token(stage))
            self.collected[stage] = None  # Claimed before any program, so a later poll never serves it twice.
            try:
                self.collected[stage] = self._collector_stage(stage, need)
            except Unknown:
                raise
            except Exception as error:
                # Its owner still waits for this evidence; nothing here can end that wait. A check's own finite code
                # crosses, such as collector_coordinator_token; any other error only by its class name.
                raise Unknown("collector_stage_failed:" + token(stage) + ":" + token(error if isinstance(error, KnownFailure) else self._receipt_check(error))) from None

    def _collector_stage(self, stage, need):
        if stage == "terminal-actors" and self._counterfeit():
            self._counterfeit_settled()
        observed = self._collector_observe(stage, need)
        collector = collector_operation(self.op, stage)
        root = self.paths["collector:" + stage]
        request = self._collector_request(stage, need, collector, root, observed)
        raw = (json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        role = "collector-request-" + stage
        pin = self._publish_files([{"role": role, "path": root + "\\collector-request.json", "bytes": len(raw), "sha256": _sha(raw),
                                    "kind": "data", "raw": raw}], role)[role]
        source = self._collector_source(request, pin)
        watch = stage == "before-install" and self.update.get("cancelWatch") is True
        # The status copy stays current through every collector program, and no other need is served until it returns.
        # A cancel watch runs through the prompt and the install it cancels. Any other program is still proving and closing
        # after it published, while its owner goes on: a grant's owner reads before-install and raises the install-helper
        # prompt at once. Without these polls the copy named that prompt only when the program returned, two minutes
        # later on NE3, and windows-uac-review found the unanswered prompt already expired (b53e32c5, 27c2f7b8).
        began = self.rt.monotonic()
        terminal, pid = self.guest_program("collector-" + stage, source, budget=COLLECTOR_BUDGET_SECONDS,
                                           on_poll=lambda: self._on_status(serve=False))
        seconds = self.rt.monotonic() - began
        proof = self._collector_proof("collector-" + stage, terminal, pid)
        result = self._validate_collector_child(stage, request, pin, proof)
        if watch:
            publication = result["publications"][0]
            if type(publication) is dict and type(publication.get("record")) is dict:
                self._keep("collectors/before-install/cancel-actors.json", _encoded(publication["record"]))
            self.install_actors, self.install_facts = cancelled_install_actors(
                publication, operation=self.op, helper=self.install_helper, owner=self.update_owner, administrator_sid=self.administrator_sid,
                sid=self.context["ordinarySid"], session=self.context["ordinarySessionId"])
            # The case asks for cancel-actors as for any stage (update-native-observation-needed), once this record exists.
            # No collector of its own serves it: this before-install request already published it.
            self.collected[CANCEL_STAGE] = {"operationId": collector, "requestSha256": pin["sha256"], "publications": 1, "release": None}
        record = {"operationId": collector, "requestSha256": pin["sha256"], "publications": len(result["publications"]), "release": None}
        if request["closeHold"] is not None:
            # The ready this collector returned proves a final driver result with every child terminal. Its journal is
            # copied now, so a release that never returns still leaves the row's evidence and its TUN diagnosis.
            if result["callerHold"]["ready"]["driverKnownResult"] == 1:
                if not self.update or not self._counterfeit() or stage != "terminal-actors":
                    raise Unknown("unexpected_failed_driver_hold")
                self.counterfeit_driver_failed = True
            self._pre_release_evidence(stage)
            record["release"] = self._collector_release(stage, request, pin, proof, terminal, source, result, seconds)
        return record

    def _pre_release_evidence(self, stage):
        """The owner's journal as it stands once its driver's result is final, before any release. The zip shares every
        file it reads, as the copy after the run does; a refused copy only leaves the one after the run."""
        if not self.published or "evidence" not in self.row["stages"] or self.plan.get("stopAfter") is not None:
            return
        try:
            self.stage_evidence()
        except KnownFailure as error:
            self._keep("collectors/" + stage + "/pre-release-evidence.json",
                       (json.dumps({"failure": token(error)}, sort_keys=True) + "\n").encode())

    def _collector_stages(self):
        """The SYSTEM collector stages this row's owner may ask for: an update row's, or a TUN grant's one."""
        if self.update:
            return self.update["collectorStages"]
        return (self.row.get("tun") or {}).get("collectorStages", ())

    def _tun_grant(self):
        """A TUN row whose approved broker and runtime its one SYSTEM collector observes from ready to off."""
        return not self.update and TUN_STAGE in self._collector_stages()

    def _tun_approved(self):
        """A TUN row whose prompt the decision approves: a grant on the collector route, or stage-squat, which has none."""
        return not self.update and bool(self.row.get("tun")) and (self.row.get("uac") or {}).get("decision") == "approve"

    def _grant(self):
        """A row whose owner hands a committed install to the helper: its collectors observe that installer job."""
        return "authorization" in self.update["collectorStages"]

    def _installs(self):
        """A row whose later stages name its installer job's actors: a grant's, found at authorization, or the ones a
        cancelled install's before-install watch saw between the approval and the product's CANCELLED."""
        return self._grant() or self.update.get("cancelWatch") is True

    def _base_inventory(self):
        """The installed base, file by file, as its tree pins hold it: what the update starts from."""
        root, files = self.paths["installed"], {pin["path"]: pin for pin in self.installed_tree["filePins"]}
        return {name: {"sizeBytes": files[root + "\\" + name.replace("/", "\\")]["nativeIdentity"]["sizeBytes"],
                       "sha256": files[root + "\\" + name.replace("/", "\\")]["sha256"]} for name in self.installed_tree["tree"]["files"]}

    def _end_files(self):
        """The inventory of the package the variant ends with: a returned owner runs one of its two launchers."""
        return self.target_install["files"] if self.update["ends"] == "target" else self._base_inventory()

    def _fault_inputs(self):
        """A fault row's one fault-input value: the case's faultInputs and the fault-ready collector's faultBinding (and the
        counterfeit row's terminal-actors), which update_cases checks agree. No other row has fault inputs.

        participating-copy-lock: a second serve of the installed launcher on its own workspace under this operation's
        root, which the case starts and fault-ready names. native-install-failed: the failing MSI's derivation receipt as
        published beside the served receipt and pinned for the whole run, which SYSTEM reads at fault-ready; it exists
        only once _publish_update served the fixture. protected-storage-rejected: the counterfeit storage root the
        ordinary user plants, its canary's bytes and both SDDLs, every value fixed by this operation and its user.
        """
        variant = self.update["variant"]
        if variant == "participating-copy-lock":
            return {"kind": variant, "installedCliPath": self.paths["cli"],
                    "blockingWorkspace": self.operation_root + "\\copy-lock-workspace"}
        if variant == "native-install-failed":
            pin = self.update_pins["faultReceipt"]  # KeyError before publication: never an unbound fault.
            return {"kind": variant, "admittedFailingMsiMetadata": {"path": pin["path"], "sha256": pin["sha256"],
                                                                  "sizeBytes": pin["nativeIdentity"]["sizeBytes"]}}
        if variant == "protected-storage-rejected":
            sid, canary = self.context["ordinarySid"], counterfeit_canary(self.op)
            return {"kind": variant, "path": self.paths["counterfeitRoot"],
                    "canary": {"path": self.paths["counterfeitCanary"], "sha256": _sha(canary), "sizeBytes": len(canary)},
                    "canaryText": canary.decode("ascii"), "rootSddl": COUNTERFEIT_ROOT_SDDL.format(sid=sid),
                    "canarySddl": COUNTERFEIT_CANARY_SDDL.format(sid=sid)}
        return {}

    def _counterfeit(self):
        """The counterfeit-root row: an approved prompt the product must refuse, with no installer job to observe."""
        return self.update["variant"] == "protected-storage-rejected"

    def _helper_census(self, label):
        """Every process of the installed helper image, as one SYSTEM census of the publisher sees it; read only."""
        value, required = self._publisher(label, "collector-observe", childStdoutLabels=[], readDisposition=False,
                                          productWorkspace=self.paths["productWorkspace"], census={"image": self.install_helper["path"]},
                                          productPins=[], returnedActors=False)
        observation = value.get("observation")
        if (set(value) != required | {"observation"} or value["state"] != "ordinary-collector-observation" or type(observation) is not dict
                or set(observation) != {"files", "dispositions", "census", "productPins"} or observation["dispositions"] not in (None, [])
                or observation["productPins"] not in (None, [])):
            raise ValueError("collector_observation")
        return census_rows(observation["census"])

    def _counterfeit_settled(self):
        """Before the counterfeit row's terminal-actors: wait until no process of the installed helper image is left.

        A coordinator that refused the counterfeit root exits at once; its original-user worker keeps polling for the
        job's receipt until its own ten-minute authorization deadline. While any helper process lives, an installer
        actor's outcome is open, so the stage waits. A process the census lists but could not open counts as living
        until a later census no longer lists it. Past HELPER_SETTLE_SECONDS the owner keeps waiting and the job ends
        UNKNOWN with its fence open. Then the root is listed as SYSTEM for the receipt. Read only throughout.
        """
        deadline, polls, seen = self.rt.monotonic() + HELPER_SETTLE_SECONDS, 0, 0
        while True:
            polls += 1
            rows = self._helper_census("counterfeit-settle-" + str(polls))
            seen = max(seen, len(rows))
            if not rows:
                break
            if self.rt.monotonic() >= deadline:
                raise Unknown("counterfeit_installer_actors_live:" + str(min(len(rows), 9)))
            self.rt.sleep(HELPER_SETTLE_POLL_SECONDS)
        self.fault_facts.update(helperPolls=polls, helperProcessesSeen=seen,
                                rootAtTerminal=self._listing("counterfeit-terminal", self.paths["counterfeitRoot"]))

    def _counterfeit_after(self):
        """A passed counterfeit row: the root as SYSTEM listed it at terminal-actors held the canary alone, and after the
        task it is gone. Read only; anything else is this row's known failure."""
        canary_only = {"present": True, "files": [COUNTERFEIT_CANARY], "directories": []}
        if self.fault_facts.get("rootAtTerminal") != canary_only:
            raise KnownFailure("counterfeit_root_changed")
        self.fault_facts["rootAfter"] = self._listing("counterfeit-after", self.paths["counterfeitRoot"])
        if self.fault_facts["rootAfter"]["present"]:
            raise KnownFailure("counterfeit_root_left")

    def _install_job(self, need):
        """The installer job a grant's stages observe: named by the authorization need, the same in every later one."""
        job = need.get("jobId")
        if not isinstance(job, str) or _UUID.fullmatch(job) is None:
            raise ValueError("collector_job_unnamed")
        if self.install_actors is not None and job != self.install_facts["jobId"]:
            raise ValueError("collector_job_changed")
        return job

    def _collector_observe(self, stage, need):
        """The task's actors and what this stage reads, read only, as SYSTEM.

        before-install of a grant: a census of the CLI image, which holds the serve and the controller it relaunched into.
        authorization: a census of the base install's helper image and the job's worker-ready record. terminal-actors of a
        denied install: the install child's reply and the product's not-started disposition, which the product grants its
        owner alone, so the publisher opens it through SeBackupPrivilege, enabled on its own thread for that open only;
        after a handoff, the job's protected receipt. returned-cleanup: the case's own record of the actors it expects gone.
        tun, a TUN grant's one stage: the owner's native need in place of its child events, a census of the CLI image
        and of the scoped broker with every process it started, and the product's runtime config in its workspace.
        """
        tun = stage in {TUN_STAGE, TUN_SEED_STAGE}
        installs = False if tun else self._installs()
        counterfeit = not tun and stage == "terminal-actors" and self._counterfeit()
        deny = not tun and stage == "terminal-actors" and not installs and not counterfeit
        fields = {"childStdoutLabels": ["one-public-update-install"] if deny or counterfeit else [], "readDisposition": deny,
                  "productWorkspace": self.paths["productWorkspace"], "census": None, "productPins": [],
                  "returnedActors": stage == "returned-cleanup"}
        if tun:
            fields.update(census=[{"image": self.paths["cli"]}, {"image": self.vpn_broker["path"], "children": True}],
                          productPins=[self.paths["productWorkspace"] + "\\runtime-config.json"], tunNeed=True)
        elif stage == "before-install" and installs or stage == "fault-ready" and self.update["variant"] == "participating-copy-lock":
            # The CLI image: the serve and the controller it relaunched into, or the participating copy the case started. The
            # other fault rows' fault-ready reads only what their fault input names.
            fields["census"] = {"image": self.paths["cli"]}
        elif stage == "authorization":
            fields["census"] = {"image": self.install_helper["path"]}
            fields["productPins"] = [self.context["localAppData"] + "\\" + INSTALL_INPUTS + "\\" + self._install_job(need) + "\\worker-ready.json"]
        elif stage == "terminal-actors" and installs:
            fields["productPins"] = [INSTALL_JOBS + "\\" + self._install_job(need) + "\\status.json"]
            if self.update["variant"] == "native-install-failed":
                # The worker's own record of what MsiInstallProductW returned, beside the protected terminal.
                fields["productPins"].append(self.context["localAppData"] + "\\" + INSTALL_INPUTS + "\\" + self._install_job(need)
                                             + "\\worker-result.json")
        elif counterfeit:
            # The install child's own reply, and one more census: the stage waited until no helper process was left.
            fields["census"] = {"image": self.install_helper["path"]}
        value, required = self._publisher("collector-observe-" + stage, "collector-observe", **fields)
        observation = value.get("observation")
        if (set(value) != required | {"observation"} or value["state"] != "ordinary-collector-observation" or type(observation) is not dict
                or set(observation) != {"files", "dispositions", "census", "productPins"}):
            raise ValueError("collector_observation")
        files = {name: base64.b64decode(raw, validate=True) for name, raw in (observation["files"] or {}).items()}

        def event(name, kind):
            item = json.loads(files[name], object_pairs_hook=_unique)
            if type(item) is not dict or item.get("operationId") != self.op or item.get("kind") != kind or type(item.get("value")) is not dict:
                raise ValueError("collector_event")
            return item
        intent = event("task-event-000000-submission-intent.json", "submission-intent")
        submitted = event("task-event-000001-submitted.json", "submitted")
        children = {}
        for name in sorted(files):
            found = re.fullmatch(r"event-[0-9]{6}-child-(intent|started)\.json", name)
            if found:
                item = event(name, "child-" + found[1])["value"]
                children.setdefault(item["child"], {}).update(item)
        labels = {}
        for child in children.values():
            if child.get("label") in OBSERVED_CHILDREN:
                if child["label"] in labels:
                    raise ValueError("collector_child_twice")
                labels[child["label"]] = child
        stdout = {}
        for label, child in labels.items():
            name = "child-%04d.stdout.raw" % child["child"]
            if name in files:
                stdout[label] = files[name]
        returned = [event(name, RETURNED_ACTORS_EVENT)["value"] for name in sorted(files)
                    if re.fullmatch(r"event-[0-9]{6}-" + RETURNED_ACTORS_EVENT + r"\.json", name)]
        planner = self._load("windows_ordinary_task")
        dispositions, reads = [], []
        for record in observation["dispositions"] or []:
            if type(record) is not dict or set(record) != {"filePin", "backupReads"} or type(record["backupReads"]) is not list or len(record["backupReads"]) != 2:
                raise ValueError("collector_disposition")
            planner.validate_pin(record["filePin"])
            reads.extend(backup_journal(item) for item in record["backupReads"])
            dispositions.append(record["filePin"])
        pins = observation["productPins"] or []
        if type(pins) is not list or [pin.get("path") if type(pin) is dict else None for pin in pins] != fields["productPins"]:
            raise ValueError("collector_product_pins")
        for pin in pins:
            planner.validate_pin(pin)
        census = None if fields["census"] is None else census_rows(observation["census"])
        if fields["census"] is None and observation["census"] not in (None, []):
            raise ValueError("collector_census_unasked")
        self.backup_reads.extend(reads)
        if reads:
            # The publisher's own journal of every SeBackupPrivilege open it made for this stage, as validated above.
            self._keep("collectors/" + stage + "/backup-reads.json", (json.dumps(reads, sort_keys=True) + "\n").encode())
        # A TUN grant's owner asks once, naming the product's own operation of the need the status reported.
        asked = [event(name, UPDATE_NEED)["value"] for name in sorted(files)
                 if re.fullmatch(r"event-[0-9]{6}-" + UPDATE_NEED + r"\.json", name)
                 and event(name, UPDATE_NEED)["value"].get("stage")==stage] if tun else []
        if tun and (len(asked) != 1 or asked[0].get("stage") != stage
                    or asked[0].get("productOperationId") != need.get("productOperationId")):
            raise ValueError("collector_tun_need")
        return {"owner": {"pid": intent["ownerPid"], "birth": intent["ownerBirthFileTimeUtc"]},
                "worker": {"pid": submitted["value"]["pid"], "birth": submitted["value"]["birthFileTimeUtc"]},
                "children": labels, "stdout": stdout, "dispositions": dispositions, "census": census, "productPins": pins,
                "returned": returned, "need": asked[0] if tun else None}

    def _collector_request(self, stage, need, collector, root, observed):
        """One request the frozen contract admits: the task's live actors, its exact pins and this stage's inputs only."""
        if stage in {TUN_STAGE,TUN_SEED_STAGE}:
            return self._tun_collector_request(collector, root, observed, seed=stage==TUN_SEED_STAGE)
        contract = self._load("windows_system_collector/collector_contract")
        sid, session = self.context["ordinarySid"], self.context["ordinarySessionId"]
        python = self.python_tree
        powershell = next(pin for pin in self.read_pins if pin["path"] == POWERSHELL_PATH)
        interpreter = next(pin for pin in python["filePins"] if pin["path"] == self.paths["pythonExe"])

        def actor(pid, birth, image, digest):
            if type(pid) is not int or pid <= 0 or not isinstance(birth, str) or re.fullmatch(r"[1-9][0-9]{0,19}", birth) is None:
                raise ValueError("collector_actor")
            return {"pid": pid, "creationFileTime": int(birth), "image": image, "sha256": digest, "sid": sid, "sessionId": session}
        task = {"ownerActor": actor(observed["owner"]["pid"], observed["owner"]["birth"], POWERSHELL_PATH, powershell["sha256"]),
                "workerActor": actor(observed["worker"]["pid"], observed["worker"]["birth"], self.paths["pythonExe"], interpreter["sha256"]),
                "ownerSourcePin": self.file_pins["owner"], "workerSourcePin": self.file_pins["worker"],
                "bootstrapRequestPin": self.request_pin, "workerRequestPin": self.worker}
        argv = contract.task_argv(task)
        task.update(ownerArgv=argv["owner"], workerArgv=argv["worker"])
        final = stage == self.update["finalStage"]
        caller = self.file_pins["caller_hold"] if final else None
        modules = {role: {"path": self.paths["file:" + name], "sha256": self.file_pins[name]["sha256"]} for role, name in COLLECTOR_MODULES.items()}
        context = {"bootIdentifier": self.context["bootIdentifier"], "ordinarySid": sid, "ordinarySessionId": session,
                   "localAppData": self.context["localAppData"], "workspace": self.paths["productWorkspace"],
                   "approvingAdminSid": self.administrator_sid}
        actors, inputs, helper, facts, fault = {}, {}, None, None, {}

        def product_file(pin):
            return {"path": pin["path"], "sha256": pin["sha256"], "sizeBytes": pin["nativeIdentity"]["sizeBytes"]}
        if stage == "before-install":
            serve = observed["children"].get("update-public-serve")
            cli = next(pin for pin in self.installed_tree["filePins"] if pin["path"] == self.paths["cli"])
            if serve is None:
                raise ValueError("collector_owner_unobserved")
            actors["owner"] = actor(serve.get("pid"), serve.get("birthFileTimeUtc"), self.paths["cli"], cli["sha256"])
            if self._installs():
                # The coordinator and worker name the process the product's controller runs in: found here, while it lives.
                owner = owner_process(observed["census"], actors["owner"], self.paths["cli"], sid, session)
            if self.update.get("cancelWatch"):
                # The collector observes that controller live, publishes before-install and stays: a SYSTEM watch of the
                # installed helper's image for every process naming it, until the cancelled job's actors are gone.
                actors["controller"] = actor(owner["pid"], str(owner["creationFileTime"]), self.paths["cli"], cli["sha256"])
                inputs["cancelWatchHelper"] = dict(self.install_helper)
                helper = self.install_helper["sha256"]
        elif stage == "fault-ready":
            # The fault this row prepared before the install, bound by the row's one fault-input value: the participating
            # copy, the failing MSI's derivation receipt, or the counterfeit root and its canary the owner planted.
            fault = self._fault_inputs()
            if not fault:
                raise ValueError("collector_fault_unbound")
            if self.update["variant"] == "participating-copy-lock":
                # The second serve of the installed launcher the case started, live and unelevated as the ordinary user,
                # named by the owner's own child record and found so in the census.
                copy = observed["children"].get("participating-installed-copy")
                cli = next(pin for pin in self.installed_tree["filePins"] if pin["path"] == self.paths["cli"])
                if copy is None:
                    raise ValueError("collector_copy_unobserved")
                actors["participatingCopy"] = actor(copy.get("pid"), copy.get("birthFileTimeUtc"), self.paths["cli"], cli["sha256"])
                participating_copy(observed["census"], actors["participatingCopy"], self.paths["cli"], cli["sha256"], sid, session)
            # The other fault rows name no actor and no product file: the binding names what SYSTEM reads.
        elif stage == "authorization":
            if self.update_owner is None:
                raise ValueError("collector_owner_unknown")
            job = self._install_job(need)
            actors, facts = install_actors(observed["census"], helper=self.install_helper, job=job, owner=self.update_owner,
                                           administrator_sid=self.administrator_sid, sid=sid, session=session)
            facts["jobId"] = job
            inputs["workerReady"] = product_file(observed["productPins"][0])
            helper = self.install_helper["sha256"]
        elif stage == "terminal-actors" and self._installs():
            # After a handoff: the authorization stage's own actors; after a cancelled install: the ones its watch saw. Both
            # must now be gone, beside the protected terminal.
            if self.install_actors is None:
                raise ValueError("collector_actors_unknown")
            self._install_job(need)
            actors = json.loads(json.dumps(self.install_actors))
            inputs["protectedReceipt"] = product_file(observed["productPins"][0])
            if self.update["variant"] == "native-install-failed":
                inputs["workerResult"] = product_file(observed["productPins"][1])
        elif stage == "terminal-actors" and self._counterfeit():
            # No installer job to observe: the product's reply to the approved install, no helper process left (the census
            # the stage waited for, taken again here), and the counterfeit root and canary SYSTEM reads beside them.
            reply = json.loads(observed["stdout"]["one-public-update-install"], object_pairs_hook=_unique)
            admission = type(reply) is dict and all(key in reply and type(reply[key]) is type(value) and reply[key] == value
                                                    for key, value in COUNTERFEIT_ADMISSION_REFUSAL.items())
            if (type(reply) is not dict or not (isinstance(reply.get("controllerId"), str) or admission)
                    or reply.get("operationId") != need.get("productOperationId") or need.get("jobId") is not None or observed["census"]):
                raise ValueError("collector_counterfeit_terminal")
            self._keep("collectors/terminal-actors/census.json", (json.dumps(observed["census"], sort_keys=True) + "\n").encode())
            fault = self._fault_inputs()
        elif stage == "terminal-actors":
            # A denied prompt starts no installer: the product's own not-started record joins its public reply.
            reply = json.loads(observed["stdout"]["one-public-update-install"], object_pairs_hook=_unique)
            disposition = observed["dispositions"]
            if (type(reply) is not dict or not isinstance(reply.get("controllerId"), str) or not isinstance(reply.get("requestId"), str)
                    or reply.get("operationId") != need.get("productOperationId") or len(disposition) != 1 or need.get("jobId") is None):
                raise ValueError("collector_terminal_unobserved")
            self._load("windows_ordinary_task").validate_pin(disposition[0])
            context.update(originControllerId=reply["controllerId"], originRequestId=reply["requestId"])
            inputs["notStartedDisposition"] = product_file(disposition[0])
        elif stage == "returned-cleanup":
            if self.install_actors is None or len(observed["returned"]) != 1:
                raise ValueError("collector_returned_unobserved")
            self._install_job(need)
            # A grant that succeeded returns the target's launcher; a known negative terminal the base's, which the case's
            # own recovery serve runs: the inventory of the package the variant ends with.
            actors = returned_actors(observed["returned"][0], need=need, installed=self.paths["installed"],
                                     target_files=self._end_files(), sid=sid, session=session)
        else:
            raise ValueError("collector_stage")
        hold = None
        if final:
            hold = {"schemaVersion": 1, "callerSourcePin": caller, "scope": "update", "stage": stage, "sourceSha": self.plan["product"]["sourceSha"],
                    "holdReadyPath": self.operation_root + "\\collector-hold-" + collector + ".ready.json",
                    "releasePath": root + "\\close-release.json"}
        request = {"schemaVersion": 1, "operationId": collector, "ordinaryTaskOperationId": self.op, "scope": "update",
                   "operationRoot": root, "requestPath": root + "\\collector-request.json",
                   "context": {"bootIdentifier": self.context["bootIdentifier"], "bootFileTimeUtc": self.context["bootFileTimeUtc"],
                               "machineGuid": self.context["machineGuid"], "hardwareUuid": self.raw_context["boot"]["hardwareUuid"].lower(),
                               "ordinarySid": sid, "ordinarySessionId": session, "systemSessionId": 0},
                   "pythonRuntime": self._python_runtime(),
                   "filePins": [*(self.file_pins[name] for name in COLLECTOR_MODULES.values()), *python["filePins"],
                                self.file_pins["owner"], self.file_pins["worker"], self.request_pin, self.worker, *([caller] if caller else [])],
                   "directoryPins": [*self.directory_pins, *python["directoryPins"]], "treePins": [python["tree"]], "modules": modules,
                   "collectorRequest": {"schemaVersion": 1, "stage": stage, "ordinaryTaskOperationId": self.op,
                                        "sourceSha": self.plan["product"]["sourceSha"], "collectorSourceSha256": self.file_pins["collector"]["sha256"],
                                        "context": context, "jobId": need.get("jobId"), "productOperationId": need.get("productOperationId"),
                                        "actors": actors, "fileInputs": inputs, "faultBinding": fault, "programData": PROGRAM_DATA,
                                        "evidenceRoot": self.paths["evidenceRoot"], "ordinaryWorkerPid": observed["worker"]["pid"],
                                        "ordinaryWorkerBirth": observed["worker"]["birth"], "expectedHelperSha256": helper},
                   "rawStreamLimitBytes": COLLECTOR_RAW_LIMIT, "ordinaryTask": task, "closeHold": hold}
        contract.validate(request, {"contract": self.file_pins["collector_contract"]["sha256"], "worker": self.file_pins["system_worker"]["sha256"]},
                          self._lower_context())
        if stage == "before-install" and self._installs():
            self.update_owner = owner
            self._keep("collectors/before-install/census.json", (json.dumps(observed["census"], sort_keys=True) + "\n").encode())
        if stage == "fault-ready" and observed["census"] is not None:
            self._keep("collectors/fault-ready/census.json", (json.dumps(observed["census"], sort_keys=True) + "\n").encode())
        if stage == "authorization":
            self.install_actors, self.install_facts = actors, facts
            self._keep("collectors/authorization/census.json", (json.dumps(observed["census"], sort_keys=True) + "\n").encode())
        return request

    def _tun_collector_request(self, collector, root, observed, *, seed=False):
        """A TUN grant's one request, which the frozen contract admits for scope tun and windows_tun_native_observer reads.

        Its actors come from the SYSTEM census alone (tun_actors): the controller the owner's recorded serve leads to,
        the broker elevated as the approving administrator that names that controller, and that broker's runtime. The
        owner supplies only what binds the records to its lease: the product's operation and request, its controller ID
        and its serve. The product config is the SYSTEM read pin of the workspace's runtime-config.json. The close hold
        is the one the harness named before the task: scope tun, stage off.
        """
        contract = self._load("windows_system_collector/collector_contract")
        sid, session = self.context["ordinarySid"], self.context["ordinarySessionId"]
        python = self.python_tree
        powershell = next(pin for pin in self.read_pins if pin["path"] == POWERSHELL_PATH)
        interpreter = next(pin for pin in python["filePins"] if pin["path"] == self.paths["pythonExe"])

        def actor(pid, birth, image, digest):
            if type(pid) is not int or pid <= 0 or not isinstance(birth, str) or re.fullmatch(r"[1-9][0-9]{0,19}", birth) is None:
                raise ValueError("collector_actor")
            return {"pid": pid, "creationFileTime": int(birth), "image": image, "sha256": digest, "sid": sid, "sessionId": session}
        task = {"ownerActor": actor(observed["owner"]["pid"], observed["owner"]["birth"], POWERSHELL_PATH, powershell["sha256"]),
                "workerActor": actor(observed["worker"]["pid"], observed["worker"]["birth"], self.paths["pythonExe"], interpreter["sha256"]),
                "ownerSourcePin": self.file_pins["owner"], "workerSourcePin": self.file_pins["worker"],
                "bootstrapRequestPin": self.request_pin, "workerRequestPin": self.worker}
        argv = contract.task_argv(task)
        task.update(ownerArgv=argv["owner"], workerArgv=argv["worker"])
        need = observed["need"]
        serve = need.get("serve")
        if (type(serve) is not dict or set(serve) != {"pid", "birthFileTimeUtc"}
                or not all(isinstance(need.get(key), str) and _UUID.fullmatch(need[key]) for key in ("originRequestId", "controllerId"))):
            raise ValueError("collector_tun_need")
        cli = next(pin for pin in self.installed_tree["filePins"] if pin["path"] == self.paths["cli"])
        actors, facts = tun_actors(observed["census"], serve=actor(serve.get("pid"), serve.get("birthFileTimeUtc"), self.paths["cli"], cli["sha256"]),
                                   worker=task["workerActor"], cli={"path": self.paths["cli"], "sha256": cli["sha256"]}, broker=self.vpn_broker,
                                   runtime_sha256=self.tun_runtime_sha256, administrator_sid=self.administrator_sid, sid=sid, session=session)
        pin = observed["productPins"][0]
        caller = self.file_pins["caller_hold"]
        roles = {**TUN_COLLECTOR_MODULES, **({"collector":"seedCollector","nativeCollector":"collector"} if seed else {})}
        modules = {role: {"path": self.paths["file:" + name], "sha256": self.file_pins[name]["sha256"]} for role, name in roles.items()}
        request = {"schemaVersion": 1, "operationId": collector, "ordinaryTaskOperationId": self.op, "scope": "tun",
                   "operationRoot": root, "requestPath": root + "\\collector-request.json",
                   "context": {"bootIdentifier": self.context["bootIdentifier"], "bootFileTimeUtc": self.context["bootFileTimeUtc"],
                               "machineGuid": self.context["machineGuid"], "hardwareUuid": self.raw_context["boot"]["hardwareUuid"].lower(),
                               "ordinarySid": sid, "ordinarySessionId": session, "systemSessionId": 0},
                   "pythonRuntime": self._python_runtime(),
                   "filePins": [*(self.file_pins[name] for name in roles.values()), *python["filePins"],
                                self.file_pins["owner"], self.file_pins["worker"], self.request_pin, self.worker, *([] if seed else [caller])],
                   "directoryPins": [*self.directory_pins, *python["directoryPins"]], "treePins": [python["tree"]], "modules": modules,
                   "collectorRequest": {"schemaVersion": 1, "ordinaryTaskOperationId": self.op, "productOperationId": need["productOperationId"],
                                        "originRequestId": need["originRequestId"], "controllerId": need["controllerId"],
                                        "collectorSourceSha256": self.file_pins["collector"]["sha256"], "sourceSha": self.plan["product"]["sourceSha"],
                                        "context": {"ordinarySid": sid, "ordinarySessionId": session, "approvingAdminSid": self.administrator_sid,
                                                    "bootIdentifier": self.context["bootIdentifier"], "programData": PROGRAM_DATA,
                                                    "workspace": self.paths["productWorkspace"]},
                                        "guiActor": None, **actors, "helperImagePath": self.vpn_broker["path"],
                                        "helperImageSha256": self.vpn_broker["sha256"], "runtimeImagePath": actors["runtimeActor"]["image"],
                                        "runtimeImageSha256": self.tun_runtime_sha256,
                                        "configuration": {"path": pin["path"], "sha256": pin["sha256"], "sizeBytes": pin["nativeIdentity"]["sizeBytes"]}},
                   "rawStreamLimitBytes": COLLECTOR_RAW_LIMIT, "ordinaryTask": task,
                   "closeHold": {"schemaVersion": 1, "callerSourcePin": caller, "scope": "tun", "stage": "off",
                                 "sourceSha": self.plan["product"]["sourceSha"],
                                 "holdReadyPath": self.operation_root + "\\collector-hold-" + collector + ".ready.json",
                                 "releasePath": root + "\\close-release.json"}}
        if self.row.get("tun", {}).get("variant") == "resources-grant":
            if seed or "scopeObservation" not in need:
                raise ValueError("collector_tun_scope_missing")
            request["collectorRequest"]["scopeObservation"] = need["scopeObservation"]
        elif "scopeObservation" in need:
            raise ValueError("collector_tun_scope_unexpected")
        if seed:
            original = request["collectorRequest"]
            request.update(scope=TUN_SEED_STAGE,closeHold=None,
                collectorRequest={"schemaVersion":1,"ordinaryTaskOperationId":self.op,
                    "sourceSha":original["sourceSha"],"collectorSourceSha256":self.file_pins["seedCollector"]["sha256"],
                    "context":original["context"],"nativeRequest":original})
        contract.validate(request, {"contract": self.file_pins["collector_contract"]["sha256"], "worker": self.file_pins["system_worker"]["sha256"]},
                          self._lower_context())
        # The collector's own admission of the request it will read, before it is published: a refusal here starts nothing.
        if seed:
            self._load("windows_tun_replacement_observer").validate(request["collectorRequest"],
                self._load("windows_public_updater/update_receipts"),self._load("windows_tun_native_observer"))
        else:
            self._load("windows_tun_native_observer").validate(request["collectorRequest"], self._load("windows_public_updater/update_receipts"))
        self.tun_facts = facts
        self._keep("collectors/" + (TUN_SEED_STAGE if seed else TUN_STAGE) + "/census.json", (json.dumps(observed["census"], sort_keys=True) + "\n").encode())
        return request

    def _lower_context(self):
        """The collector contract's guest context: canonical lowercase GUIDs, which the guest itself never reports."""
        boot = self.raw_context["boot"]
        return {"deploymentId": self.machine, "ordinarySid": self.context["ordinarySid"], "powerShellPath": POWERSHELL_PATH,
                "sourceWorkspace": self.workspace, "boot": {"lastBootUpTimeFileTimeUtc": boot["lastBootUpTimeFileTimeUtc"],
                                                           "machineGuid": boot["machineGuid"].lower(), "hardwareUuid": boot["hardwareUuid"].lower()}}

    def _bound(self, source, context):
        """The emitter's prelude, bound to what the guest reports: WMI gives the hardware UUID in upper case and the
        prelude compares it case-sensitively, while the contract demands the lowercase form."""
        if context != self._lower_context():
            raise ValueError("collector_guest_context")
        return self._load("windows_artifact_transfer")._boot_bound(source, self.raw_context)

    def _stdin_collector(self, rendered):
        """A saved-source collector, run on the stdin route: no BOM, the held-program type its launcher used to define,
        and the inline gzip reply."""
        text = rendered.decode("utf-8-sig", "strict")
        first, rest = text.split("\n", 1)
        return wrap_output(first + "\n" + held_program_type(self._load("windows_artifact_transfer")) + rest)

    def _collector_source(self, request, pin):
        wrapper = self._load("windows_system_collector/collector_wrapper")
        rendered = wrapper.render_source(request, pin, self._bundle_source("windows_system_collector/collector_contract.py"),
                                         self._bundle_source("windows_system_collector/system_bootstrap_template.ps1"),
                                         types.SimpleNamespace(_boot_bound=self._bound), self._lower_context())
        return self._rendered(lambda: self._stdin_collector(rendered))

    def _collector_proof(self, label, terminal, pid):
        """A SYSTEM collector that parked never returns; one that returned is read with the raw context."""
        try:
            return self._load("windows_artifact_transfer").decode_guest_result({"transport": "inline"}, decode_stdout(terminal), self.raw_context, pid)
        except (ValueError, TypeError, KeyError):
            raise Unknown("collector_unreadable:" + token(label)) from None

    def _validate_collector_child(self, stage, request, request_pin, proof):
        """collector_wrapper.RetainedSystemCollector.validate_child, on this route's proof."""
        p, r = proof, request

        def need(condition, code):
            if not condition:
                raise ValueError(code)
        expected = {"schemaVersion", "state", "operationId", "ordinaryTaskOperationId", "scope", "collectorSourceSha256", "requestSha256",
                    "requestNativeIdentity", "worker", "captures", "sourceClosing", "productMutation", "bootstrapOpening", "bootstrapClosing",
                    "guestBootClosing", "bootstrapActorClosing"}
        need(type(p) is dict and set(p) == expected and p["schemaVersion"] == 1 and p["state"] == "collector-closed"
             and p["operationId"] == r["operationId"] and p["ordinaryTaskOperationId"] == r["ordinaryTaskOperationId"]
             and p["scope"] == r["scope"] and p["collectorSourceSha256"] == r["modules"]["collector"]["sha256"]
             and p["requestSha256"] == request_pin["sha256"] and p["requestNativeIdentity"] == request_pin["nativeIdentity"]
             and p["sourceClosing"] is True and p["productMutation"] is False, "collector-closed-child-origin")
        w = p["worker"]
        need(type(w) is dict and set(w) == {"pid", "birthFileTimeUtc", "image", "sessionId", "exitCode", "bothEof", "originalHandleRetained"},
             "collector-original-child-native-generation")
        # The bootstrap reads its child's session from the retained handle's token while the child runs. A session it
        # could not read is never taken as 0: it fails on its own code, apart from a child in another session.
        need(type(w["sessionId"]) is int, "collector-original-child-session-unread")
        need(type(w["pid"]) is int and w["pid"] > 0 and type(w["birthFileTimeUtc"]) is str
             and re.fullmatch("[1-9][0-9]{16,19}", w["birthFileTimeUtc"]) and w["image"] == r["pythonRuntime"]["interpreterPath"]
             and type(w["sessionId"]) is int and w["sessionId"] == 0 and type(w["exitCode"]) is int and w["exitCode"] == 0
             and w["bothEof"] is True and w["originalHandleRetained"] is True, "collector-original-child-native-generation")
        need(type(p["captures"]) is list and len(p["captures"]) == 2, "collector-dual-full-captures")
        captures = {}
        for value in p["captures"]:
            need(type(value) is dict and set(value) == {"name", "sizeBytes", "sha256", "base64", "eof", "nativeIdentity"}
                 and value["name"] in {"stdout", "stderr"} and value["name"] not in captures and value["eof"] is True
                 and type(value["sizeBytes"]) is int and 0 <= value["sizeBytes"] <= r["rawStreamLimitBytes"]
                 and type(value["base64"]) is str and len(value["base64"]) <= 4 * r["rawStreamLimitBytes"] // 3 + 4,
                 "collector-original-child-capture-schema")
            raw = base64.b64decode(value["base64"], validate=True)
            need(len(raw) == value["sizeBytes"] and _sha(raw) == value["sha256"] and value["nativeIdentity"].get("sizeBytes") == len(raw),
                 "collector-original-child-full-capture-digest")
            captures[value["name"]] = raw
            self._keep("collectors/" + stage + "/child." + value["name"] + ".raw", raw)
        need(not captures["stderr"], "collector-child-unexpected-stderr")
        result = json.loads(captures["stdout"].decode("utf-8", "strict"))
        need(type(result) is dict and set(result) == {"schemaVersion", "state", "operationId", "ordinaryTaskOperationId", "scope",
                                                      "collectorSourceSha256", "workerActor", "publications", "closing", "callerHold"}
             and result["schemaVersion"] == 1 and result["state"] == "collector-completed"
             and all(result[key] == p[key] for key in ("operationId", "ordinaryTaskOperationId", "scope", "collectorSourceSha256")),
             "collector-child-result-join")
        actor = result["workerActor"]
        need(actor["pid"] == w["pid"] and actor["birthFileTimeUtc"] == w["birthFileTimeUtc"] and actor["image"] == w["image"]
             and actor["bootIdentifier"] == r["context"]["bootIdentifier"] and actor["token"]["sid"] == "S-1-5-18"
             and actor["token"]["sessionId"] == 0 and actor["token"]["elevation"] == 1, "collector-child-current-system-actor")
        need(result["closing"].get("sourceClosing") is True and type(result["closing"].get("files")) is int
             and result["closing"]["files"] == len(r["filePins"]) + 1
             and re.fullmatch("[a-f0-9]{64}", result["closing"].get("completeFileDigestSha256", "")), "collector-child-complete-source-closing")
        # An update stage publishes its one record; a TUN grant's collector its ready and then its off record.
        need(type(result["publications"]) is list and len(result["publications"]) == (1 if r["scope"] == "update" else 2),
             "collector-finite-publication-count")
        h, value = r["closeHold"], result["callerHold"]
        if h is None:
            need(value is None, "collector-unrequested-caller-hold")
        else:
            protocol = self._load("windows_system_collector/hold_protocol")
            need(type(value) is dict and set(value) == {"ready", "sha256", "nativeFile", "originalHandleRetained"}
                 and value["originalHandleRetained"] is True, "collector-held-ready-proof-schema")
            ready = protocol.validate_ready(value["ready"], request=r)
            worker = r["ordinaryTask"]["workerActor"]
            need(value["sha256"] == _sha(protocol.encoded(ready)) and value["nativeFile"]["path"] == h["holdReadyPath"]
                 and value["nativeFile"]["security"]["ownerSid"] == r["context"]["ordinarySid"]
                 and value["nativeFile"]["nativeIdentity"]["sizeBytes"] == len(protocol.encoded(ready)), "collector-held-ready-file-byte-join")
            protocol.native_identity(value["nativeFile"]["nativeIdentity"])
            need(ready["collectorOperationId"] == r["operationId"] and ready["ordinaryTaskOperationId"] == r["ordinaryTaskOperationId"]
                 and ready["bootIdentifier"] == r["context"]["bootIdentifier"]
                 and all(ready[key] == h[key] for key in ("scope", "stage", "sourceSha", "callerSourcePin"))
                 and ready["collectorRequestSha256"] == request_pin["sha256"]
                 and ready["ordinaryWorker"] == {"pid": worker["pid"], "birthFileTimeUtc": str(worker["creationFileTime"]),
                                                 **{key: worker[key] for key in ("image", "sha256", "sid", "sessionId")}}
                 and ready["systemActor"] == {"pid": p["bootstrapOpening"]["pid"], "birthFileTimeUtc": p["bootstrapOpening"]["birthFileTimeUtc"]}
                 and ready["collectorChild"] == {key: actor[key] for key in ("pid", "birthFileTimeUtc")}, "collector-held-ready-original-generations")
        return result

    def _collector_release(self, stage, request, pin, proof, terminal, source, result, collector_seconds):
        """collector_wrapper's start_release and render_release_source, on the stdin route: the caller's hold ends only here.

        Its deadline follows the collector's own measured time (release_budget). A program that outlives it, or that names
        its park, is left as it is and never sent again: the run goes on, and only the owner's own finish, which a held
        owner reaches only after its hold read the release, settles the row (stage_run). None then stands for the release."""
        protocol = self._load("windows_system_collector/hold_protocol")
        contract = self._load("windows_system_collector/collector_contract")
        hold = result["callerHold"]
        captures = {value["name"]: value for value in proof["captures"]}
        closure = {"systemExitCode": terminal["exitcode"], "childExitCode": proof["worker"]["exitCode"], "bothChildEof": proof["worker"]["bothEof"],
                   "sourceClosing": True, "qgaStdoutSha256": _sha(base64.b64decode(terminal.get("out-data", ""), validate=True)),
                   "qgaStderrSha256": _sha(base64.b64decode(terminal.get("err-data", ""), validate=True)),
                   "childStdoutSha256": captures["stdout"]["sha256"], "childStderrSha256": captures["stderr"]["sha256"],
                   "systemSourceSha256": _sha(source.encode("ascii"))}
        record = {**protocol.common_from_ready(hold["ready"]), "kind": "collector-close-release", "holdReadySha256": hold["sha256"],
                  "holdReadyNativeIdentity": hold["nativeFile"]["nativeIdentity"], "closure": closure}
        protocol.validate_release(record, hold["ready"], hold["sha256"], hold["nativeFile"]["nativeIdentity"], request=request)
        bridge = next(item for item in request["filePins"] if item["path"] == request["modules"]["nativeBridge"]["path"])
        substitutions = {"BRIDGE_PIN_BASE64": base64.b64encode(contract.encoded(bridge)).decode(),
                         "REQUEST_PIN_BASE64": base64.b64encode(contract.encoded(pin)).decode(),
                         "RELEASE_BASE64": base64.b64encode(protocol.encoded(record)).decode(),
                         "READY_PIN_BASE64": base64.b64encode(contract.encoded({**hold["nativeFile"], "sha256": hold["sha256"]})).decode(),
                         "OPERATION": request["operationId"]}
        template = self._bundle_source("windows_system_collector/release_template.ps1").decode("utf-8", "strict")
        if set(re.findall(r"@@([A-Z0-9_]+)@@", template)) != set(substitutions):
            raise ValueError("collector-release-placeholders")
        for key, value in substitutions.items():
            if template.count("@@" + key + "@@") != 1:
                raise ValueError("collector-release-placeholder-count")
            template = template.replace("@@" + key + "@@", value)
        label = "collector-release-" + stage
        rendered = self._rendered(lambda: self._stdin_collector(self._bound(template, self._lower_context()).encode("utf-8-sig")))
        try:
            released, pid = self.guest_program(label, rendered, budget=release_budget(collector_seconds), poll=STATUS_POLL_SECONDS,
                                               on_poll=lambda: self._release_poll(stage, request))
        except ProgramDeadline:
            return self._release_unresolved(stage, "deadline")
        except ReleaseParked as parked:
            return self._release_unresolved(stage, "parked:" + str(parked))
        p = self._collector_proof(label, released, pid)
        if (type(p) is not dict or set(p) != {"schemaVersion", "state", "operationId", "requestSha256", "releasePath", "releaseSha256",
                                              "releaseNativeIdentity", "sourceClosing", "originalCollectorKnownClosed", "productMutation",
                                              "bootstrapOpening", "bootstrapClosing", "guestBootClosing", "bootstrapActorClosing"}
                or p["schemaVersion"] != 1 or p["state"] != "collector-release-published" or p["operationId"] != request["operationId"]
                or p["requestSha256"] != pin["sha256"] or p["releasePath"] != request["closeHold"]["releasePath"]
                or p["releaseSha256"] != _sha(protocol.encoded(record)) or p["sourceClosing"] is not True
                or p["originalCollectorKnownClosed"] is not True or p["productMutation"] is not False):
            raise Unknown("collector_release_unproven:" + token(stage))
        protocol.native_identity(p["releaseNativeIdentity"])
        return p["releaseSha256"]

    def _release_poll(self, stage, request):
        """Between two polls of a release program: the status copy, and the notice a parked release leaves. Only its own
        Park-Original writes that name, so once it exists the program never exits, whatever the bytes say."""
        self._on_status(serve=False)
        try:
            raw = self.read_guest_file(request["operationRoot"] + "\\" + RELEASE_PARKED_LEAF, RELEASE_NOTICE_BYTES)
        except Exception:
            return  # Not there: still working, or parked before it could name why. Its deadline decides.
        reason = "notice-unreadable"
        try:
            value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
            if (type(value) is dict and set(value) == {"schemaVersion", "state", "operationId", "reason", "releaseAttempted"}
                    and value["schemaVersion"] == 1 and value["state"] == "collector-release-parked"
                    and value["operationId"] == request["operationId"] and type(value["reason"]) is str
                    and type(value["releaseAttempted"]) is bool):
                reason = token(value["reason"], 64)
        except (ValueError, UnicodeDecodeError):
            pass
        self._keep("collectors/" + stage + "/release-parked.json", raw)
        raise ReleaseParked(reason)

    def _release_unresolved(self, stage, reason):
        self.release_unresolved = {"stage": stage, "reason": reason}
        self._keep("collectors/" + stage + "/release-unresolved.json", (json.dumps(self.release_unresolved, sort_keys=True) + "\n").encode())
        return None

    def _release_settled(self):
        """An unresolved release whose effect the owner proved: the task finished and was deleted and the owner returned,
        unparked. A held owner returns only once its hold read the release (windows_ordinary_dedicated_driver close_hold);
        every other path parks it."""
        task = self.task or {}
        return (self.release_unresolved is not None and task.get("state") == "task-finished" and task.get("taskDeleted") is True
                and type(task.get("ownerExitCode")) is int and not task.get("parkedFiles"))

    def _open_programs(self):
        """Programs whose terminal is not saved, less a settled release: it only sleeps parked or rehashes its pins, and
        writes nothing the owner's journal holds, so the copy after the run may go on. Its fence stays open."""
        return self.program_open - int(self._release_settled())

    def _release_token(self, prefix):
        return prefix + ":" + token(self.release_unresolved["stage"]) + ":" + self.release_unresolved["reason"]

    def _collector_receipt(self):
        rows = {}
        for stage, record in sorted(self.collected.items()):
            rows[stage] = None if record is None else {"requestSha256": record["requestSha256"], "released": record["release"] is not None}
            if record is not None and (self.release_unresolved or {}).get("stage") == stage:
                rows[stage]["releaseUnresolved"] = self.release_unresolved["reason"]
        return rows

    def _system_run_source(self, m):
        emitter = self._load("windows_artifact_transfer")
        parts = fragments(self._bundle_source(OWNER_SOURCE), emitter)
        template = fill_template(self._bundle_source(RUN_TEMPLATE).decode("ascii"),
                                 {"INPUT": bound_input(m), "NATIVE": parts["NATIVE"], "ASSERTIONS": parts["ASSERTIONS"],
                                  "POLICY_VALIDATOR": self.rendered_task["policyValidatorPowerShell"]})
        return wrap_output(emitter._boot_bound(template, self.raw_context))

    def stage_run(self):
        """The SYSTEM run. A release left unresolved inside it settles only by the owner's finish: then the row ends known,
        never passed, with its evidence copied; any other end of the run stays UNKNOWN and names the release."""
        try:
            self._stage_run()
        except (Unknown, KnownFailure) as error:
            if self.release_unresolved is None or isinstance(error, KnownFailure) and self._release_settled():
                raise
            # The run's own end stays beside the release that held it open.
            self._keep("collectors/" + token(self.release_unresolved["stage"]) + "/run-after-release.json",
                       (json.dumps({"failure": token(error)}, sort_keys=True) + "\n").encode())
            raise Unknown(self._release_token("collector_release_unresolved")) from None
        if self.release_unresolved is not None:
            if not self._release_settled():
                raise Unknown(self._release_token("collector_release_unresolved"))
            raise KnownFailure(self._release_token("collector_release_unproven"))

    def _stage_run(self):
        task = self.rendered_task
        m = {"schemaVersion": 1, "operationId": self.op, "mode": self.row["bootstrapMode"], "scenarioId": self.plan["scenarioId"],
             "context": self.context, "workspace": self.workspace, "taskName": task["taskName"], "taskRequestPin": self.request_pin,
             "taskArguments": task["policyExpected"]["Arguments"], "deadlineSeconds": self.row["deadlineSeconds"],
             # A BSTR is UTF-16: the planner's UTF-8 declaration describes bytes COM never sees.
             "taskXml": re.sub(r"\A<\?xml[^>]*\?>\s*", "", task["xmlUtf8"]),
             "uacKinds": self.row["uac"].get("events",[self.row["uac"]["event"]]) if self.row.get("uac") else [], "nativeNeeds": bool(self.update) or self._tun_grant(),
             "legacyAutostart": self.legacy_autostart}
        source = self._rendered(lambda: self._system_run_source(m))
        terminal, pid = self.guest_program("system-run", source, budget=self.row["deadlineSeconds"] + RUN_MARGIN_SECONDS,
                                           poll=STATUS_POLL_SECONDS, on_poll=self._on_status)
        self._on_status(serve=False)  # The final copy for observers; the run has returned, so no need is served.
        if refused_before_effects(terminal):
            raise KnownFailure("system_run_refused_before_file_effects")
        emitter = self._load("windows_artifact_transfer")
        try:
            value = emitter.decode_guest_result({"transport": "inline"}, decode_stdout(terminal), self.raw_context, pid)
        except (ValueError, TypeError, KeyError) as error:
            self._unreadable_run(pid, unreadable_reason(terminal, error, source))
        state = value.get("state")
        self.task = value
        self._keep("system-run-index.json", (json.dumps(value, sort_keys=True) + "\n").encode())
        if value.get("operationId") != self.op or value.get("productOperation") is not False:
            raise Unknown("system_run_identity")
        if state == "refused-before-launch":
            raise KnownFailure("refused_before_launch:" + guest_code(value.get("code")))
        if state != "task-finished":
            raise Unknown(state if state in _OPEN_RUN_STATES else "system_run_state_unrecognized")
        self._check_task(value)
        self.task_checked = True
        if (self.document or {}).get("principalProbe"):
            state = (self.principal or {}).get("state")
            if state != "observed":
                raise KnownFailure("document_principal_" + ("unserved" if state is None else state if state != "failed" else self.principal["reason"]))

    def _unreadable_run(self, pid, reason):
        """An ended run whose reply did not decode: its own durable result, read back. It never runs again.

        The run writes its result create-only into the SYSTEM workspace before its boot-bound closing and its reply, so a
        closing or an output step that fails leaves it. The guest agent's file read takes it: no program and no boot
        binding. It counts only when it names this operation and the run's own process. A finished run that deleted its
        task left nothing running, so the row ends as this known failure, never a pass: the run's closing is unproven.
        Any other result, or none, stays UNKNOWN; reason says what the reply was either way.
        """
        try:
            raw = self.read_guest_file(self.workspace + "\\" + RUN_RESULT_LEAF, RUN_RESULT_BYTES)
            record = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)
            value = record["run"] if type(record) is dict else None
            if (set(record) != {"schemaVersion", "operationId", "runPid", "run"} or record["schemaVersion"] != 1
                    or record["operationId"] != self.op or type(record["runPid"]) is not int or record["runPid"] != pid
                    or type(value) is not dict or value.get("operationId") != self.op or value.get("productOperation") is not False):
                raise ValueError("run_result_identity")
        except Exception:
            raise Unknown("system_run_unreadable:" + reason) from None
        self._keep("system-run-result.json", raw)
        self.task = value
        if value.get("state") == "task-finished" and value.get("taskDeleted") is True and value.get("sourceClosing") is True:
            raise KnownFailure("system_run_unreadable_settled:" + reason)
        raise Unknown("system_run_unreadable:" + reason)

    def _check_task(self, value):
        def need(condition, code):
            if not condition:
                raise KnownFailure("task_" + code)
        expected = self.row["expectedExit"]
        kinds = [row.get("kind") for row in value.get("events", [])]
        streams = {row.get("name"): row for row in value.get("rawStreams", [])}
        # The owner's journal is the only proof of its child. One that opened and shows
        # neither a terminal nor a refusal means an owner that died, and its child may be live.
        if kinds and "terminal" not in kinds and "refused-before-native-start" not in kinds:
            raise Unknown("task_child_outcome_unknown")
        need(value.get("taskDeleted") is True, "not_deleted")
        if getattr(self, "counterfeit_driver_failed", False) and (
                value.get("ownerExitCode") != 1 or value.get("terminalExitCode") != 1):
            raise Unknown("counterfeit_driver_exit_mismatch")
        need(value.get("ownerExitCode") == expected and value.get("terminalExitCode") == expected, "exit_code")
        need(len(kinds) >= 3 and kinds[0] == "submission-intent" and kinds[-1] == "terminal", "events")
        need(value.get("commandLineMatched") is True, "command_line")
        for name, text in self.row["expectedStreams"].items():
            raw = text.encode("ascii")
            need(streams.get(name, {}).get("bytes") == len(raw) and streams[name].get("sha256") == _sha(raw), name)

    # Stage 5b: what an installer row left behind, read after its owner finished.
    def stage_installed(self):
        if self.update:
            # The product's own update installs its target, or leaves the base: the variant names which a pass leaves.
            found = self._update_after()
            if found["role"] != self.update["ends"]:
                raise KnownFailure("update_installed_differs:" + (found["role"] or found["check"]))
            if self._counterfeit():
                self._counterfeit_after()
            return
        if self.row["bootstrapMode"] == "python-install":
            listing = self._listing("after-python", self.paths["python"])
            if not listing["present"] or not set(PYTHON_REQUIRED) <= set(listing["files"]):
                raise KnownFailure("python_tree_absent")
            self.python_facts = {"files": len(listing["files"]), "directories": len(listing["directories"])}
            return
        if self.row["workerAction"] not in {"msi-install", "msi-reset"}:
            return
        rows = self._registration("after-registration")
        check = self._registration_check(rows, self.msi["productCode"], self.msi["productVersion"])
        if check is not None:
            raise KnownFailure("installed_registration_differs:" + check)
        tree = self._tree("after-installed", self.paths["installed"], "installed-app",
                          self._listed("after-installed", self.paths["installed"], INSTALLED_REQUIRED))
        self.installed = {"packageSha256": self.package()["sha256"], "productCode": self.msi["productCode"],
                          "productVersion": self.msi["productVersion"], "packageCode": rows[0]["packageCode"],
                          "treeSha256": tree["sha256"], "treeFiles": len(tree["tree"]["files"])}
        # What msiexec installed, file by file: a later update row compares the tree it finds, or expects, with it.
        files = {pin["path"]: pin for pin in tree["filePins"]}
        inventory = {name: {"sizeBytes": files[self.paths["installed"] + "\\" + name.replace("/", "\\")]["nativeIdentity"]["sizeBytes"],
                            "sha256": files[self.paths["installed"] + "\\" + name.replace("/", "\\")]["sha256"]} for name in tree["tree"]["files"]}
        self._keep(INVENTORY_NAME, (json.dumps({"schemaVersion": 1, "operationId": self.op, "installed": self.installed,
                                                 "installLocation": self.paths["installed"], "files": inventory},
                                                sort_keys=True, separators=(",", ":")) + "\n").encode())

    def _update_after(self):
        """What an update row's task left installed, read as an installer row reads what it installed: the registration and
        the complete installed tree, here after the task was deleted. Named by the one declared install it exactly is: the
        target, whose earlier install recorded its tree, or the base this row started from; otherwise by the first check
        the variant's own install failed. Read only. A read that fails leaves no name and raises its own known failure."""
        self.update_after = {"role": None, "check": "unread"}  # Set before any program: never read twice.
        try:
            rows = self._registration("after-registration")
            tree = self._tree("after-installed", self.paths["installed"], "installed-app",
                              self._listed("after-installed", self.paths["installed"], INSTALLED_REQUIRED))
        except KnownFailure as error:
            self.update_after["check"] = token(error)
            raise
        found = {"treeSha256": tree["sha256"], "treeFiles": len(tree["tree"]["files"])}
        checks = {}
        for role, installed in (("target", self.target_install["installed"]), ("base", self.prior_installed)):
            check = self._registration_check(rows, installed["productCode"], installed["productVersion"])
            if check is None and rows[0]["packageCode"] != installed["packageCode"]:
                check = "package_code"
            if check is None and found != {key: installed[key] for key in found}:
                check = "tree"
            if check is None:
                self.update_after = {"role": role, **{key: installed[key] for key in INSTALLED_FACTS}}
                return self.update_after
            checks[role] = check
        self.update_after = {"role": None, "check": self.update["ends"] + "_" + checks[self.update["ends"]]}
        return self.update_after

    # Stage 6.
    def stage_evidence(self):
        self.evidence_number += 1
        number = self.evidence_number
        value, required = self._publisher("evidence-zip-" + str(number), "evidence-zip", evidenceNumber=number)
        path = self.workspace + "\\evidence-" + str(number) + ".zip"
        if (set(value) != required | {"zipPath", "zipBytes", "zipSha256", "entries"} or value["state"] != "ordinary-evidence-zip"
                or value["zipPath"] != path or type(value["zipBytes"]) is not int or type(value["entries"]) is not int):
            raise KnownFailure("evidence_receipt")
        try:
            raw = self.read_guest_file(path, value["zipBytes"], truncate_wires=True)
        except Exception:
            raise KnownFailure("evidence_read_lost") from None
        if len(raw) != value["zipBytes"] or _sha(raw) != value["zipSha256"]:
            raise KnownFailure("evidence_hash")
        name = "evidence-" + str(number) + ".zip"
        self._keep(name, raw)
        self.evidence = {"name": name, "bytes": len(raw), "sha256": value["zipSha256"], "entries": value["entries"]}

    # Stage 6b: a passed reboot preboot declares the product it left running, for the reviewed idle allowance.
    def stage_declare(self):
        raw = (self.data / self.evidence["name"]).read_bytes()
        if len(raw) != self.evidence["bytes"] or _sha(raw) != self.evidence["sha256"]:
            raise KnownFailure("evidence_changed")
        hashes = {pin["path"]: pin["sha256"] for pin in self.installed_tree["filePins"]}
        try:
            declaration, name = product_declaration(self.op, self.machine, self.context, self.paths,
                                                    {"gui": hashes[self.paths["gui"]], "runtime": self.runtime_sha256},
                                                    evidence_events(raw), self.row["reboot"]["scenario"])
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                checkpoint = archive.read(name)
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile):
            raise KnownFailure("product_declaration_refused") from None
        data = (json.dumps(declaration, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        # SYSTEM-owned, user read-only, create-only: the only file the idle census accepts as a declaration.
        self._publish_files([{"role": "allowance", "path": self.paths["allowance"], "bytes": len(data), "sha256": _sha(data),
                              "kind": "data", "raw": data}], "declare")
        self.preboot = {"scenario": self.row["reboot"]["scenario"], "productWorkspace": self.paths["productWorkspace"],
                        "operationRoot": self.operation_root, "checkpointName": name, "checkpointSha256": _sha(checkpoint),
                        "bootFileTimeUtc": self.context["bootFileTimeUtc"], "allowanceSha256": _sha(data),
                        "declaredProcesses": len(declaration["processes"])}

    def _keep_timing(self):
        """timing.json beside the receipt: the job's own seconds per stage and guest program, read by collect and kept
        beside the program record on the coordinator. It decides nothing and is no evidence; a failed write is ignored."""
        try:
            value = dict(self.timing, seconds=round(self.rt.monotonic() - self.started, 3))
            raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            if len(raw) <= 16384:
                self._keep("timing.json", raw)
        except Exception:
            pass

    # Stage 7 and the end of the job.
    def _finish_active_tun(self, code):
        if self.active_tun_network is None:
            return
        if code not in KNOWN_EXITS or self._open_programs() or self.task is not None and (
                self.task.get("state") != "task-finished" or self.task.get("taskDeleted") is not True):
            # No unrelated stop and no early destruction of the original fixture.
            # Its own listeners remain retained with the unresolved host process.
            return
        self.active_tun_network.close()
        ledger=self.active_tun_network.snapshot()
        raw=_encoded(ledger)
        self._keep("active-tun-host-ledger.json",raw)
        self.active_tun_proof={"hostListenersClosed":True,"ledgerFile":"active-tun-host-ledger.json",
                               "ledgerFileSha256":_sha(raw),"ledgerBytes":len(raw),
                               "network":self.active_tun_ready,"nativeWitnessValidated":False}
        if code == EXIT_PASSED and self.plan.get("stopAfter") is None:
            if self.evidence is None:
                raise ValueError("active_tun_guest_evidence_absent")
            evidence=(self.data/self.evidence["name"]).read_bytes()
            if _sha(evidence)!=self.evidence["sha256"]:
                raise ValueError("active_tun_guest_evidence_changed")
            try:
                value=self._load("windows_active_tun_network").validate_evidence(
                    self.op,self.active_tun_ready,ledger,evidence_events(evidence))
            except (ValueError,KeyError,TypeError) as error:
                self.active_tun_proof["failure"]=str(error)[:120]
                raise KnownFailure("active_tun_native_witness_failed") from None
            self.active_tun_proof.update(nativeWitnessValidated=True,proof=value)

    def _finish(self, code, failure):
        try:
            self._finish_active_tun(code)
        except KnownFailure as error:
            code,failure=EXIT_FAILED,token(error)
        except (ValueError,OSError,KeyError,TypeError):
            code,failure=EXIT_UNKNOWN,"active_tun_fixture_closure_unproven"
        try:
            if self.owns_data:
                # The raw identity as the guest reports it: this is what a first proof reads.
                context = None if self.context is None else {**self.context, **{
                    "hardwareUuid": self.raw_context["boot"]["hardwareUuid"], "machineGuid": self.raw_context["boot"]["machineGuid"]}}
                # Installed-package evidence: a passed product row whose MSI registration, complete
                # installed tree and --version under the ordinary token (the worker's own static probe,
                # the dedicated driver's before a proxy row's runtime or an update's case, or the harness) all held.
                # A job stopped before its task matched the first two but never ran --version.
                # An update row claims the package its task left, read back after the task as an installer row reads what
                # it installed (_update_after), and only the one its variant ends with: the target after a granted install,
                # whose --version the case asked after the update, or else the base it started from, unchanged, whose
                # --version the driver asked before the case. That the start was the base is the match before the task.
                claimed = (code == EXIT_PASSED and self.row["evidenceClass"] == "product" and self.installed_matched
                           and self.task_checked and self.plan.get("stopAfter") is None
                           and (not self.update or (self.update_after or {}).get("role") == self.update["ends"]))
                package = None if not claimed else self.update_after["packageSha256"] if self.update else self.package_target()["sha256"]
                windows = {"installedPackage": claimed, "packageSha256": package}
                receipt = build_receipt(self.plan, exit_code=code, stage=self.stage, failure=failure, context=context,
                                        task=self.task, evidence=self.evidence, guest_programs=self.programs,
                                        installed=self.installed, python=self.python_facts, windows=windows, preboot=self.preboot,
                                        reboot=self._reboot_receipt(code) if self.row.get("reboot") else None)
                if self.active_tun_network is not None:
                    receipt["activeTun"] = self.active_tun_proof
                if self.document:
                    receipt["document"] = {"variant": self.document["variant"], "principal": self.principal}
                if self.since_install:
                    # Run with no reset since its prior install: the jobs since then and what the census found of the start.
                    receipt["cleanStart"] = self.clean_start or {"after": self.since_install, "processes": None, "tasks": None}
                if self.push_failure is not None:
                    receipt["push"] = self.push_failure  # Why guest_file_push_lost; push-failure.json holds the wire excerpts.
                if self.update:
                    prior = self.plan.get("prior") or {}
                    # The base install this row started from (installed above is what it found there before its task), the
                    # earlier install of its target that recorded the target's tree, and what its task left installed.
                    receipt["update"] = {"variant": self.update["variant"], "collectors": self._collector_receipt(),
                                         "baseInstall": prior.get("install"), "targetInstall": prior.get("targetInstall"),
                                         "installedAfter": self.update_after}
                    # What the first native runs must show: the installer's live actors as a SYSTEM census found them,
                    # their parents as recorded, and how many owner-only product files were read through SeBackupPrivilege.
                    if self.install_facts is not None:
                        receipt["update"]["installer"] = self.install_facts
                    if self._grant():
                        # Who approves the grant, as the context read it: the account the job granted with (the approving
                        # administrator the collectors held the coordinator to) and the fixture administrator, the same
                        # account unless another Administrators account approves (RECIPES approver).
                        receipt["update"]["approval"] = {"approver": self.row.get("approver", "administrator"),
                                                         "approvingAdminSid": self.administrator_sid,
                                                         "administratorSid": self.fixture_administrator_sid}
                    if self.backup_reads:
                        receipt["update"]["backupReads"] = len(self.backup_reads)
                    # A fault row's own facts: the failing MSI it served, or the counterfeit root as SYSTEM listed it.
                    if self.fault_facts is not None:
                        receipt["update"]["fault"] = self.fault_facts
                if self._tun_grant() or self._tun_approved():
                    # What the first native runs must show: the controller, the approved broker and its runtime as the
                    # SYSTEM census found them, elevated as the approving administrator, and their parents as recorded.
                    # An approved row with no collector (stage-squat) names only its known end, which collect joins.
                    receipt["tun"] = {"variant": self.row["tun"]["variant"], "collectors": self._collector_receipt(),
                                      "knownEnd": self._tun_known_end()}
                    diagnosis = self._tun_diagnosis()
                    if diagnosis is not None:
                        receipt["tun"]["diagnosis"] = diagnosis  # Why an unexpected end happened, from the owner's journal.
                    if self.tun_facts is not None:
                        receipt["tun"]["broker"] = self.tun_facts
                raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
                if len(raw) > RECEIPT_BYTES and "push" in receipt:
                    # A diagnosis never costs the receipt: past the bound only its call and class stay (the rest is
                    # in push-failure.json).
                    receipt["push"] = {key: self.push_failure[key] for key in ("command", "errorClass", "qgaClass")}
                    raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
                if len(raw) > RECEIPT_BYTES:
                    raise ValueError("receipt_bound")
                self._keep_timing()
                self._keep("scenario-receipt.json", raw)
                self._keep("job-exit.json", (json.dumps({"schemaVersion": 1, "operationId": self.op, "exitCode": code,
                                                         "fenceAnchored": self.anchored}, sort_keys=True) + "\n").encode())
            if self.anchored and code in KNOWN_EXITS:
                self.rt.save("direct-guest-" + self.op + ".terminal.json", {"exited": True, "exitcode": code})
        except Exception:
            code, failure = EXIT_UNKNOWN, "finish_failed"
        self.rt.emit(json.dumps({"schemaVersion": 1, "operationId": self.op, "scenarioExit": code, "failure": failure},
                                sort_keys=True, separators=(",", ":")))
        return code

    def run(self):
        code, failure = EXIT_PASSED, None
        stop = self.plan.get("stopAfter")
        stages = {"anchor": self.stage_anchor, "context": self.stage_context, "publish": self.stage_publish,
                  "requests": self.stage_requests, "run": self.stage_run, "installed": self.stage_installed}
        try:
            for name in self.row["stages"]:
                if name not in stages:
                    break
                self.stage = name
                began = self.rt.monotonic()
                try:
                    stages[name]()
                finally:
                    self._timed("stages", name, began)
                if stop == name:
                    break
        except Refused as error:
            code, failure = EXIT_REFUSED, token(error)
        except KnownFailure as error:
            code, failure = EXIT_FAILED, token(error)
        except Unknown as error:
            code, failure = EXIT_UNKNOWN, token(error)
        except Exception as error:
            if self.anchored:
                code, failure = EXIT_UNKNOWN, "unexpected:" + type(error).__name__
            else:  # Only guest-ping went out. A partly saved intent still blocks through prior_fence_open.
                code, failure = EXIT_REFUSED, "host_prepare:" + type(error).__name__
        if (code == EXIT_FAILED and self.update and self.update_after is None and stop is None and not self._open_programs()
                and (self.task or {}).get("state") == "task-finished" and self.task.get("taskDeleted") is True):
            # A known failure once the update task was deleted, such as a grant whose prompt ended CANCELLED: what the
            # task left installed is read the same way and stands beside the failure, which it never changes. Only a
            # lost reply of that read leaves the outcome unknown.
            try:
                self._update_after()
                if self._counterfeit() and self.fault_facts is not None:
                    # A counterfeit row ends known only once its case removed the root: SYSTEM's listing stands beside it.
                    self.fault_facts["rootAfter"] = self._listing("counterfeit-after", self.paths["counterfeitRoot"])
            except KnownFailure:
                pass  # Its own check is kept in update_after.
            except Exception as error:
                code = EXIT_UNKNOWN
                failure = failure or token(error if isinstance(error, Unknown) else "unexpected:" + type(error).__name__)
        if self.published and not self._open_programs() and stop is None and "evidence" in self.row["stages"]:
            # Only after the last program returned: a lost ack or terminal ends the job here. This copy
            # stops and deletes nothing and leaves a parked owner's live files as they are; its one
            # new file is the zip in the workspace.
            before, stage = code, self.stage
            self.stage = "evidence"
            began = self.rt.monotonic()
            try:
                self.stage_evidence()
            except KnownFailure as error:
                if code == EXIT_PASSED:
                    code, failure = EXIT_FAILED, token(error)
            except Exception as error:
                code = EXIT_UNKNOWN
                failure = failure or token(error if isinstance(error, Unknown) else "unexpected:" + type(error).__name__)
            self._timed("stages", "evidence", began)
            if before != EXIT_PASSED:
                self.stage = stage
        if code == EXIT_PASSED and stop is None and "declare" in self.row["stages"]:
            self.stage = "declare"
            began = self.rt.monotonic()
            try:
                self.stage_declare()
            except KnownFailure as error:
                code, failure = EXIT_FAILED, token(error)
            except Exception as error:
                code = EXIT_UNKNOWN
                failure = token(error if isinstance(error, Unknown) else "unexpected:" + type(error).__name__)
            self._timed("stages", "declare", began)
        if code == EXIT_PASSED and stop is None:
            self.stage = "receipt"
        return self._finish(code, failure)


def run_job(rt, plan, files):
    return Job(rt, plan, files).run()


def _sync_directory(path):
    """Best effort: a rename a crash undoes leaves its file where it was, which the next admission handles alike."""
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def locked_exchange(path, perform, *, wait=QGA_LOCK_WAIT_SECONDS, monotonic=time.monotonic, sleep=time.sleep):
    """Flock around one exchange only, released before returning, so readiness still works."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        limit = monotonic() + wait
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if monotonic() >= limit:
                    raise ValueError("scenario_qga_busy") from None
                sleep(.05)
        return perform()
    finally:
        os.close(descriptor)


def _host_boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _staged_files():
    payload = json.loads(gzip.decompress(base64.b64decode(FILES_GZ)))
    return {relative: base64.b64decode(value) for relative, value in payload.items()}


def _host_main():
    """Production binding of the seam; run only inside the rendered program."""
    _CANONICAL_INSTANCE_DEFINITIONS()
    plan = PLAN

    def marker(code, failure):
        print(json.dumps({"schemaVersion": 1, "operationId": plan["operationId"], "scenarioExit": code,
                          "failure": token(failure)}, sort_keys=True, separators=(",", ":")))
        return code
    try:
        chain()
        current_actor = read("qemu-started.json")

        def vm_guard():
            require(_host_boot() == CONTEXT["hostBootId"], "instance_host_epoch")
            instance_intent()
            closing()
            process(current_actor)
            owns(current_actor["pid"], root / "qmp.sock", True)
            mutable = read("mutable-artifacts.json")
            require(set(mutable) == {"disk.qcow2", "uefi-vars.fd"}, "instance_mutable_receipt")
            for name, identity in mutable.items():
                require(identity == list(structure(private(root / name))), "instance_mutable_changed")
                owns(current_actor["pid"], root / name)
            tpm = read("swtpm-started.json")
            process(tpm)
            owns(tpm["pid"], root / "swtpm.sock", True)
        vm_guard()

        def sync_lost(sid):
            # Persist the pre-command boundary even if subsequent wire reads truncate the captures.
            record = {"operationId": plan["operationId"], "syncId": sid, "receivedBytes": 0,
                      "command": "guest-file-write", "commandSent": False, "monotonic": time.monotonic()}
            path = Path(plan["dataDirectory"]) / ("sync-timeout-" + str(sid) + ".json")
            with path.open("x", encoding="ascii") as stream:
                json.dump(record, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())

        def exchange(command, arguments, budget=8):
            def perform():
                global QGA_PEER_PID, QGA_GUARD
                vm_guard()
                QGA_PEER_PID = current_actor["pid"]
                owns(QGA_PEER_PID, root / "qga.sock", True)
                named = os.lstat(root / "qga.sock")

                def guarded():
                    vm_guard()
                    require(os.lstat(root / "qga.sock").st_ino == named.st_ino, "instance_qga_changed")
                QGA_GUARD = guarded
                options = {"_sync_lost": sync_lost} if command == "guest-file-write" else {}
                value = call(str(root / "qga.sock"), command, arguments, _deadline=time.monotonic() + budget, **options)
                vm_guard()
                return value
            return locked_exchange(root / "intent.json", perform)

        def durable_save(name, value):
            save(name, value)
            descriptor = os.open(root, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

        wire_paths = []

        def open_wires(data):
            global wire, partial_wire
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | os.O_NOFOLLOW
            wire = os.open(data / "qga.wire", flags, 0o600)
            partial_wire = os.open(data / "qga.partial-wire", flags, 0o600)
            wire_paths[:] = [data / "qga.wire", data / "qga.partial-wire"]

        def after_read():
            for descriptor in (wire, partial_wire):
                if descriptor != -1:
                    os.ftruncate(descriptor, 0)

        def wire_mark():
            # Where qga.wire and qga.partial-wire end now, for a push diagnosis (Job._exchange_facts).
            return None if not wire_paths else (os.fstat(wire).st_size, os.fstat(partial_wire).st_size)

        def wire_since(mark):
            # What each wire file grew by since the mark, at most WIRE_EXCERPT_BYTES of its end; read-only.
            grown = []
            for path, start in zip(wire_paths, mark):
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    size = os.fstat(descriptor).st_size
                    begin = max(start if start <= size else 0, size - WIRE_EXCERPT_BYTES)
                    grown.append(os.pread(descriptor, size - begin, begin))
                finally:
                    os.close(descriptor)
            return {"lines": grown[0], "received": grown[1]}

        def admission():
            lock = Path(plan["dataDirectory"]).parent / ".admission.lock"
            descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            return os.fdopen(descriptor, "rb")
        def exclusive(perform):
            # The VM root's own lock, which readiness holds for its whole census and each QGA exchange for its one call.
            return locked_exchange(root / "intent.json", perform)
        rt = types.SimpleNamespace(root=root, pid=os.getpid(), rpc=exchange, save=durable_save, sleep=time.sleep,
                                   monotonic=time.monotonic, emit=print, open_wires=open_wires, after_read=after_read,
                                   admission=admission, wire_mark=wire_mark, wire_since=wire_since, exclusive=exclusive)
        files = _staged_files()
    except Exception as error:  # Nothing reached the guest and no fence exists.
        return marker(EXIT_REFUSED, "host_setup:" + _setup_reason(error))
    try:
        return run_job(rt, plan, files)
    except BaseException as error:
        return marker(EXIT_UNKNOWN, "unexpected:" + type(error).__name__)
