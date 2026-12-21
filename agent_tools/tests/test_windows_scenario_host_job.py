"""The durable job's stages, journals and exit rules over one shared fake guest agent.

The fake models the wire, not Windows: nothing here proves a PowerShell behaviour on
Windows. The flat journals are judged by the real host_work classifier, and the real
emitter and planner build and read every program and request. PrincipalProbeProgramTests
alone runs one template function's control flow under PowerShell, against a fake scheduler.
The parsing tests need PowerShell. On any host, here_strings reads only where the strings
and here-strings of each rendered program open and close.
"""
import ast
import importlib.util
import base64
from contextlib import nullcontext
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import uuid
import zipfile

from agent_tools import native_scenario_bundle as bundles
from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as driver
from agent_tools import windows_artifact_transfer as emitter
from agent_tools import windows_document_native as document_native
from agent_tools import windows_ordinary_task as planner
from agent_tools import windows_scenario_host_job as job
from agent_tools.tests.test_readiness_windows_guest import facts
from agent_tools.tests.test_windows_idle_receipt_classes import Receipts, current_source

# What a clean-start census reports when a row left nothing behind (job.clean_start_source).
CLEAN_CENSUS = {"processes": [], "tasks": 0, "services": 0, "firewallRules": 0, "runEntries": 0}

ROOT = Path(__file__).resolve().parents[2]


def powershell_binary(which=shutil.which):
    """The guest always runs Windows PowerShell 5.1, so its parser goes first where it exists."""
    return which("powershell.exe") or which("powershell") or which("pwsh")


POWERSHELL = powershell_binary()
SID = "S-1-5-21-1-2-3-1000"
MACHINE = "33333333-4444-4555-8666-777777777777"
USER = "recovery"
PROFILE = "C:\\Users\\recovery"
RAW_GUID = "A1B2C3D4-0000-4000-8000-000000000001"
BOOT_IDENTIFIER = "11111111-2222-4333-8444-555555555555"
FILETIME = "134368653065000000"
TOKEN = ["S-1-5-18", "0", "1", "1", "True", "True"]
OS_OWNER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
BUNDLE_FILES = ("agent_tools/windows_scenario_host_job.py", "agent_tools/windows_ordinary_task.py", "agent_tools/windows_ordinary_process_owner.py",
                "agent_tools/windows_ordinary_task_owner.ps1", "agent_tools/windows_artifact_transfer.py", "agent_tools/readiness_windows_guest.py",
                "agent_tools/windows_scenario_publisher.ps1.template", "agent_tools/windows_scenario_system_run.ps1.template",
                "agent_tools/windows_scenario_qualification_child.ps1", "agent_tools/windows_disconnected_cli_cases.py",
                "agent_tools/windows_streaming_cli_cases.py", "agent_tools/windows_ssh_import_routing_cases.py",
                "agent_tools/windows_ssh_relay_cases.py", "agent_tools/windows_ssh_relay_fixture.py",
                "scripts/test_packaged_cli.py", "scripts/windows_install_admission_diagnostic.py",
                "agent_tools/windows_postboot_source_roles.py", "agent_tools/windows_postboot_action.py", "agent_tools/windows_preboot_action.py",
                "agent_tools/windows_autostart_reboot.py", "agent_tools/windows_lifecycle_cases.py", "agent_tools/windows_runtime_branch_cases.py",
                "agent_tools/windows_lifecycle_runtime_stages.py", "scripts/windows_broker_fixture_observer.py",
                "agent_tools/windows_lifecycle_traffic_worker.py", "scripts/integration/socks_http_fixture.py",
                "agent_tools/windows_runtime_tcp_listeners.ps1", "agent_tools/windows_autostart_snapshot.ps1",
                "agent_tools/windows_autostart_create_highest_fixture.ps1", "agent_tools/windows_autostart_task_start.ps1",
                "agent_tools/windows_postboot_startup_actors.ps1",
                "agent_tools/windows_scenario_proxy.py", "agent_tools/windows_ordinary_dedicated_driver.py",
                "agent_tools/windows_lifecycle_runtime_fixture_worker.py", "scripts/integration/https_subscription_relay_fixture.py",
                "agent_tools/windows_tun_stages.py", "agent_tools/windows_tun_direct_sampler.py", "agent_tools/windows_tun_native_observer.py",
                "agent_tools/windows_tun_replacement_observer.py", "agent_tools/windows_active_tun_case.py",
                "agent_tools/windows_active_tun_network.py", "agent_tools/windows_tun_reserved_cases.py",
                "agent_tools/windows_lifecycle_scheduled_cases.py", "agent_tools/windows_no_tray_desktop.py",
                "agent_tools/windows_public_updater/update_cases.py", "agent_tools/windows_public_updater/update_receipts.py",
                "agent_tools/windows_public_updater/update_fixture_server.py", "agent_tools/windows_public_updater/native_collector.py",
                "scripts/fixture_environment.py", "scripts/macos_packaging_jdk_preflight.py", "scripts/prepare_desktop_update_fixture.py",
                "agent_tools/windows_system_collector/caller_hold.py", "agent_tools/windows_system_collector/hold_protocol.py",
                "agent_tools/windows_system_collector/collector_contract.py", "agent_tools/windows_system_collector/collector_wrapper.py",
                "agent_tools/windows_system_collector/system_bootstrap_template.ps1",
                "agent_tools/windows_system_collector/release_template.ps1",
                "agent_tools/windows_system_collector/system_collector_worker.py",
                "agent_tools/windows_system_collector/native_primitives.py", "agent_tools/windows_system_collector/ordinary_task_guard.ps1",
                "agent_tools/windows_system_collector/system_collector_native.cs",
                "agent_tools/windows_document_cli_cases.py", "agent_tools/windows_document_cold_cases.py",
                "agent_tools/windows_document_client.py", "agent_tools/windows_document_native.py",
                "agent_tools/windows_document_export_race.py", "agent_tools/windows_document_responsive_cli_cases.py",
                "agent_tools/windows_document_responsive_cases.py", "agent_tools/windows_document_gated_https_fixture.py",
                "agent_tools/windows_document_cache_fixture.py", "agent_tools/windows_document_gui_picker.py")
PYTHON_ROOT = PROFILE + "\\AppData\\Local\\Programs\\Python\\Python313"
INSTALLED_ROOT = PROFILE + "\\AppData\\Local\\vpn-control"
OLD_CODE = "{11111111-2222-4333-8444-555555555555}"
NEW_CODE = "{66666666-7777-4888-8999-AAAAAAAAAAAA}"
PACKAGE_CODE = "{77777777-8888-4999-8AAA-BBBBBBBBBBBB}"
VERSION = "2.2.15"

# The system-run template's create-only result file in the workspace (windows_scenario_host_job.RUN_RESULT_LEAF).
RUN_RESULT_LEAF = "system-run-result.json"
# How powershell.exe -Command writes an uncaught throw and a failed CIM call to a redirected stderr: a model of the
# record's shape for the reason words, not a native capture (906a0bb7's own terminal stayed on the VM host).
CLOSING_THROW = ("BOOTSTRAP_ACTOR_OR_BOOT_CLOSING\r\nAt line:1 char:34\r\n+ $s=[Console]::In.ReadToEnd(); & ([ScriptBlock]::Create($s))\r\n"
                 "    + CategoryInfo          : OperationStopped: (BOOTSTRAP_ACTOR_OR_BOOT_CLOSING:String) [], RuntimeException\r\n"
                 "    + FullyQualifiedErrorId : BOOTSTRAP_ACTOR_OR_BOOT_CLOSING\r\n")
CIM_FAILURE = ("Get-CimInstance : Quota violation\r\nAt line:3 char:6\r\n"
               "    + CategoryInfo          : NotSpecified: (:) [Get-CimInstance], CimException\r\n"
               "    + FullyQualifiedErrorId : HRESULT 0x8004106c,Microsoft.Management.Infrastructure.CimCmdlets.GetCimInstanceCommand\r\n")


def out_data(value):
    return base64.b64encode(base64.b64encode(gzip.compress(json.dumps(value).encode(), mtime=0))).decode()


def program_input(source):
    found = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", source)
    return None if found is None else json.loads(gzip.decompress(base64.b64decode(found[1])))


_CODE_MARK = re.compile("[`#<@'\"()]")
_EXPANDABLE_MARK = re.compile('[`"$]')
_TYPE_DEFINITION = "Add-Type -TypeDefinition @'"
_TYPE_TERMINATOR = re.compile(r"'@(?: -ReferencedAssemblies @\('[A-Za-z.]+'(?:,'[A-Za-z.]+')*\))?\Z")
_DECLARED_TYPE = re.compile(r"^public (?:static |sealed )?(?:class|struct|enum) (\w+)", re.M)


def here_strings(source):
    """Where a PowerShell program's here-strings open and close, by its tokenizer's rules as modelled here.

    A host without PowerShell can check this much of a rendered program; where a runner has PowerShell, the
    parsing tests remain the proof. Only the quote layer is read: quoted strings, comments and here-strings. A
    header is @' or @" ending its line outside any string or comment, and its body runs to the first later line
    that begins with the matching '@ or "@, whatever that body holds: a here-string never holds another of its
    own kind. Returns [(header line, terminator line, body)]. Raises ValueError naming the line of a string,
    comment or here-string left open, of text after a header, and of a terminator that begins a line outside
    any here-string, which PowerShell would read as the start of a quoted string and no rendered program means.
    """
    found, end = [], len(source)

    def line(offset):
        return source.count("\n", 0, offset) + 1

    def literal(at):
        opened = at
        while True:
            at = source.find("'", at + 1)
            if at < 0:
                raise ValueError("string_open:line %d" % line(opened))
            if not source.startswith("'", at + 1):
                return at + 1
            at += 1  # A doubled quote is one quote character of the string.

    def expandable(at):
        opened, at = at, at + 1
        while True:
            mark = _EXPANDABLE_MARK.search(source, at)
            if mark is None:
                raise ValueError("string_open:line %d" % line(opened))
            at = mark.start()
            if source[at] == "`" or source.startswith('""', at):
                at += 2
            elif source[at] == '"':
                return at + 1
            else:  # $( ... ) inside the string is code again, with quotes of its own.
                at = code(at + 2, opened) if source.startswith("$(", at) else at + 1

    def code(at, string=None):
        """Reads code to the end of the program, or to the parenthesis that closes a $( ... ) of the string given."""
        depth = 0
        while True:
            mark = _CODE_MARK.search(source, at)
            if mark is None:
                if string is not None:
                    raise ValueError("string_open:line %d" % line(string))
                return end
            at = mark.start()
            character, starts_line = source[at], at == 0 or source[at - 1] == "\n"
            if character in "'\"" and starts_line and source.startswith("@", at + 1):
                before = "none was open before it" if not found else "the one opened at line %d ended at line %d" % found[-1][:2]
                raise ValueError("here_string_terminator_outside:line %d:%s" % (line(at), before))
            if character == "`":
                at += 2
            elif character == "#" and (starts_line or source[at - 1] in " \t;{}()"):
                stop = source.find("\n", at)
                at = end if stop < 0 else stop
            elif character == "<" and source.startswith("#", at + 1):
                close = source.find("#>", at + 2)
                if close < 0:
                    raise ValueError("comment_open:line %d" % line(at))
                at = close + 2
            elif character == "@" and source[at + 1:at + 2] in ("'", '"'):
                stop = source.find("\n", at)
                if stop < 0 or source[at + 2:stop].strip(" \t\r"):
                    raise ValueError("here_string_header_text:line %d" % line(at))
                close = source.find("\n" + source[at + 1] + "@", stop)
                if close < 0:
                    raise ValueError("here_string_open:line %d" % line(at))
                found.append((line(at), line(close + 1), source[stop + 1:close]))
                at = close + 3
            elif character == "'":
                at = literal(at)
            elif character == '"':
                at = expandable(at)
            elif string is not None and character == ")" and depth == 0:
                return at + 1
            else:
                depth += {"(": 1, ")": -1}.get(character, 0)
                at += 1

    code(0)
    return found


def compiled_types(source):
    """The C# types each here-string of a rendered guest program declares at its top level, one list per here-string.

    Every here-string of such a program is one Add-Type statement's type definition, from its header to the
    terminator that ends the statement; any other is refused."""
    lines, declared = source.split("\n"), []
    for opened, closed, body in here_strings(source):
        if lines[opened - 1].strip() != _TYPE_DEFINITION or _TYPE_TERMINATOR.match(lines[closed - 1]) is None:
            raise ValueError("here_string_not_a_type_definition:line %d" % opened)
        declared.append(_DECLARED_TYPE.findall(body))
    return declared


class FakeQga:
    """The one fake guest agent peer of these tests: an effect happens, then its reply may be lost."""

    def __init__(self):
        self.calls = []
        self.programs = []
        self.files = {}
        self.pending = {}
        self.handles = {}
        self.next_pid = 4000
        self.next_index = 100
        self.polls_before_exit = 1
        self.lose = lambda command, kind, ordinal: None
        self.session_flags = 1
        self.run_changes = {}
        self.run_state = None
        self.run_code = "RUN_SYNTHETIC_CODE"
        self.program_exit = {}
        self.program_stderr = {}
        self.run_result = True  # Whether the system-run program leaves its durable result file, as the template does.
        self.status_file = None
        self.write_sizes = []
        # The guest's trees and MSI state: what list-tree, read-pins and msi-registration report.
        self.python_tree = (["DLLs/_ctypes.pyd", "Lib/ctypes/__init__.py", "Lib/json/__init__.py", "Lib/os.py", "Lib/subprocess.py",
                             "Lib/threading.py", "python.exe", "python313.dll"], ["DLLs", "Lib", "Lib/ctypes", "Lib/json"])
        self.trees = {PYTHON_ROOT: self.python_tree}
        self.installed_tree = (["app/vpn-control-cli.cfg", "runtime/bin/java.exe", "vpn-control-cli.exe", "vpn-control.exe"],
                               ["app", "runtime", "runtime/bin"])
        self.registration = []
        self.msi_properties = {"ProductCode": NEW_CODE, "ProductName": "vpn-control", "ProductVersion": VERSION,
                               "UpgradeCode": "{7a5e0a8e-2a7a-4baf-9f2a-5fb2c3529af2}"}
        self.signer_status = "Valid"
        # Return codes of product names the registration reader could not read.
        self.unnamed_codes = []
        # action -> callable(reply): what a real guest might say instead.
        self.reply_changes = {}
        # The DACL form a file the publisher creates and then protects reads back with. Natively (2026-11-08,
        # every worker-request.json pin of eight runs) SetAccessControl's protected DACL reads back auto-inherited.
        self.endpoint_form = "PAI"
        self.install_effect = True
        self.task_exit = None
        self.requests_seen = []
        self.boot_filetime = FILETIME
        self.guest_data = {}  # Bytes an earlier job left in the guest, read by a later one's read-pins.
        self.evidence_factory = None
        # The installed jars that hold the bundled runtime entry, and what the read pins of a path were.
        self.runtime_jars = {"app/desktopApp.jar"}
        self.runtime_bytes = b"MZ bundled sing-box"
        self.read_pin_records = {}
        self.runtime_reply = None
        self.census = dict(CLEAN_CENSUS)  # What the clean-start census finds: nothing left behind.

    def file_security(self):
        return {"ownerSid": "S-1-5-18", "sddl": "O:SYD:" + self.endpoint_form + "(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + SID + ")"}

    def count(self, command):
        return sum(1 for name, _ in self.calls if name == command)

    def kinds(self):
        return [kind for kind, _ in self.programs]

    def rpc(self, command, arguments, budget=8):
        self.calls.append((command, arguments))
        kind = None
        handler = getattr(self, "_" + command.replace("-", "_"))
        result = handler(arguments)
        if command == "guest-exec":
            kind = self.programs[-1][0]
        failure = self.lose(command, kind, self.count(command))
        if failure is not None:
            raise failure
        return result

    def _guest_ping(self, arguments):
        return {}

    def _guest_exec(self, arguments):
        if arguments["path"] != job.POWERSHELL_PATH or arguments["arg"] != list(job.GUEST_ARGUMENTS) or arguments["capture-output"] is not True:
            raise AssertionError("guest-exec shape changed")
        source = base64.b64decode(arguments["input-data"]).decode("ascii")
        self.next_pid += 1
        pid = self.next_pid
        m = program_input(source)
        if m is None and "Win32_Process" in source and "VpnControlOrdinary-*" in source:
            kind, terminal = "clean-start-census", {"exited": True, "exitcode": 0, "out-data": out_data(self.census)}
        elif m is None:
            kind, terminal = "context", self._context()
        elif "taskName" in m:
            kind, terminal = "system-run", self._system_run(m, pid)
        else:
            kind, terminal = m["action"], self._publisher(m, pid)
        if kind in self.program_exit:
            terminal = {"exited": True, "exitcode": self.program_exit[kind],
                        "err-data": base64.b64encode(self.program_stderr.get(kind, b"refused")).decode()}
        self.programs.append((kind, source))
        self.pending[pid] = {"polls": self.polls_before_exit, "terminal": terminal}
        return {"pid": pid}

    def _guest_exec_status(self, arguments):
        row = self.pending.get(arguments["pid"])
        if row is None:
            raise ValueError()  # The agent no longer tracks this pid.
        if row["polls"] > 0:
            row["polls"] -= 1
            return {"exited": False}
        del self.pending[arguments["pid"]]
        return row["terminal"]

    def _guest_file_open(self, arguments):
        path, mode = arguments["path"], arguments["mode"]
        if mode == "wb":
            self.files[path] = b""
        elif path not in self.files and not self.listed(path):
            raise ValueError()
        self.next_index += 1
        self.handles[self.next_index] = {"path": path, "offset": 0}
        return self.next_index

    def listed(self, path):
        """A file of a guest tree: an agent read returns the bytes read-pins hash."""
        return any(path.startswith(root + "\\") and path[len(root) + 1:].replace("\\", "/") in files for root, (files, _) in self.trees.items())

    def _guest_file_write(self, arguments):
        raw = base64.b64decode(arguments["buf-b64"])
        self.write_sizes.append(len(raw))
        path = self.handles[arguments["handle"]]["path"]
        self.files[path] += raw
        return {"count": len(raw), "eof": False}

    def _guest_file_read(self, arguments):
        row = self.handles[arguments["handle"]]
        whole = self.files[row["path"]] if row["path"] in self.files else self.content(row["path"])
        raw = whole[row["offset"]:row["offset"] + arguments["count"]]
        row["offset"] += len(raw)
        return {"count": len(raw), "buf-b64": base64.b64encode(raw).decode(), "eof": row["offset"] >= len(whole)}

    def _guest_file_close(self, arguments):
        del self.handles[arguments["handle"]]
        return {}

    def _context(self):
        value = facts()
        value["machine"] = MACHINE.upper()
        value["session"]["Flags"] = self.session_flags
        return {"exited": True, "exitcode": 0, "out-data": out_data({
            "sessionFacts": value, "machineGuid": RAW_GUID, "hardwareUuid": MACHINE.upper(), "bootIdentifier": BOOT_IDENTIFIER,
            "bootFileTimeUtc": self.boot_filetime, "profileRoot": PROFILE, "systemToken": TOKEN})}

    def _actor(self, pid):
        return {"pid": pid, "birthFileTimeUtc": "134368653065000001", "sessionId": 0, "path": job.POWERSHELL_PATH, "principalSid": "S-1-5-18",
                "is64BitProcess": True, "powerShellMajor": 5, "powerShellEdition": "Desktop", "tokenElevation": 1, "tokenElevationType": 1,
                "boot": {"lastBootUpTimeFileTimeUtc": self.boot_filetime, "machineGuid": RAW_GUID, "hardwareUuid": MACHINE.upper()}}

    def _pin(self, path, *, directory=False, raw=b"", security=None):
        self.next_index += 1
        identity = {"volumeSerial": 7, "fileIndex": self.next_index, "attributes": 16 if directory else 32}
        if directory:
            return {"path": path, "nativeIdentity": identity, "security": security or {"ownerSid": "S-1-5-18", "sddl": "O:SYD:P(A;;FA;;;SY)"}}
        identity.update(sizeBytes=len(raw), links=1, creationFileTime=FILETIME, lastWriteFileTime=FILETIME)
        return {"path": path, "nativeIdentity": identity, "sha256": hashlib.sha256(raw).hexdigest(),
                "security": security or {"ownerSid": "S-1-5-18", "sddl": "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + SID + ")"}}

    def _publisher(self, m, pid):
        reply = {"schemaVersion": 1, "operationId": m["operationId"], "kernelBootIdentifier": m["kernelBootIdentifier"], "systemToken": m["systemToken"],
                 "allHeldAndNamedPinsClosing": True, "productOperation": False, "taskOperation": False, "bootstrapOpening": self._actor(pid),
                 "bootstrapClosing": self._actor(pid), "guestBootClosing": True, "bootstrapActorClosing": True}
        action = m["action"]
        if action == "initialize":
            def directory(path, rights):
                return self._pin(path, directory=True, security={"ownerSid": "S-1-5-18", "sddl": "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" + rights + ";;;" + SID + ")"})
            pins = [self._pin(path, directory=True) for path in m["existingDirectories"]]
            pins.append(directory(m["workspace"], "0x1200a9"))
            pins.extend(directory(m["workspace"] + "\\" + name, "0x1200a9") for name in m["subfolders"])
            pins.append(directory(m["operationRoot"], "0x1301bf"))
            pins.extend(directory(m["operationRoot"] + "\\" + name, "0x1301bf") for name in m.get("rootSubfolders", []))
            reply.update(state="ordinary-publication-initialized", workspace=m["workspace"], operationRoot=m["operationRoot"], createNew=True, directoryPins=pins)
        elif action == "endpoints":
            created = []
            for target in m["targets"]:
                if target["path"] in self.files:
                    raise AssertionError("endpoint created twice")
                self.files[target["path"]] = b""
                created.append({"schemaVersion": 1, "state": "ordinary-publication-created", "operationId": m["operationId"], "role": target["role"],
                                "filePin": self._pin(target["path"], security=self.file_security()), "expectedBytes": target["bytes"],
                                "expectedSha256": target["sha256"],
                                "createNew": True, "heldReadOnly": True, "writeOpenError": 32, "deleteOpenError": 32})
            reply.update(state="ordinary-publication-created-set", endpoints=created)
        elif action == "verify":
            verified = []
            for target in m["targets"]:
                raw = self.files[target["path"]]
                if hashlib.sha256(raw).hexdigest() != target["sha256"]:
                    return {"exited": True, "exitcode": 1, "err-data": base64.b64encode(b"PUB_FILE_HASH_OR_SIZE").decode()}
                identity = dict(target["endpointPin"]["nativeIdentity"], sizeBytes=len(raw))
                verified.append({"schemaVersion": 1, "state": "ordinary-publication-verified", "operationId": m["operationId"], "role": target["role"],
                                 "filePin": {"path": target["path"], "nativeIdentity": identity, "security": target["endpointPin"]["security"], "sha256": target["sha256"]},
                                 "heldPhysicalRead": True})
            reply.update(state="ordinary-publication-verified-set", verified=verified)
        elif action == "read-pins":
            pins = [self._pin(path, raw=self.content(path), security={
                "ownerSid": OS_OWNER, "sddl": "O:" + OS_OWNER + "D:P(A;;FA;;;" + OS_OWNER + ")(A;;FRFX;;;BU)"}) for path in m["readPaths"]]
            self.read_pin_records.update({pin["path"]: pin for pin in pins})
            reply.update(state="ordinary-publication-read-pins", filePins=pins)
        elif action == "runtime-extract":
            app = m["installedRoot"] + "\\app\\"
            if not all(path.startswith(app) and path.endswith(".jar") and "\\" not in path[len(app):] for path in m["jarPaths"]):
                return {"exited": True, "exitcode": 1, "err-data": base64.b64encode(b"PUB_RUNTIME_JAR").decode()}
            found = [path for path in m["jarPaths"] if "app/" + path[len(app):] in self.runtime_jars]
            if len(found) != 1 or m["runtimePath"] != m["workspace"] + "\\sing-box.exe" or m["runtimePath"] in self.files:
                return {"exited": True, "exitcode": 1, "err-data": base64.b64encode(b"PUB_RUNTIME_ENTRY_COUNT").decode()}
            self.files[m["runtimePath"]] = self.runtime_bytes
            # The jar is read through a held pin of the same file the installed tree pinned.
            runtime = {"jarPin": dict(self.read_pin_records[found[0]]), "filePin": self._pin(m["runtimePath"], raw=self.runtime_bytes),
                       "entry": "bin/windows-amd64/sing-box.exe"}
            if self.runtime_reply is not None:
                self.runtime_reply(runtime)
            reply.update(state="ordinary-runtime-extracted", runtime=runtime)
        elif action == "list-tree":
            found = self.trees.get(m["treeRoot"])
            listing = {"present": found is not None, "files": list(found[0]) if found else [], "directories": list(found[1]) if found else []}
            reply.update(state="ordinary-tree-listing", treeRoot=m["treeRoot"], listing=listing)
        elif action == "read-directories":
            reply.update(state="ordinary-publication-read-directories", directoryPins=[self._pin(path, directory=True) for path in m["readDirectories"]])
        elif action == "installer-signer":
            reply.update(state="ordinary-installer-signer", signer={"filePin": self._pin(m["installerPath"], raw=self.files[m["installerPath"]]),
                         "status": self.signer_status, "subject": "CN=Python Software Foundation, O=Python Software Foundation, C=US",
                         "certificateSha256": "c" * 64})
        elif action == "msi-properties":
            reply.update(state="ordinary-msi-properties", package={"filePin": self._pin(m["packagePath"], raw=self.files[m["packagePath"]]),
                                                                   "properties": dict(self.msi_properties)})
        elif action == "msi-registration":
            # Three other products (the Python runtime's) are considered beside any vpn-control row.
            reply.update(state="ordinary-msi-registration", products=[dict(row) for row in self.registration],
                         scan={"considered": len(self.registration) + 3 + len(self.unnamed_codes), "unnamed": len(self.unnamed_codes),
                               "unnamedCodes": list(self.unnamed_codes)})
        elif action == "evidence-zip":
            path = m["workspace"] + "\\evidence-" + str(m["evidenceNumber"]) + ".zip"
            raw = self.evidence_factory(m) if self.evidence_factory is not None else b"PK" + b"evidence" * 40000
            self.files[path] = raw
            reply.update(state="ordinary-evidence-zip", zipPath=path, zipBytes=len(raw), zipSha256=hashlib.sha256(raw).hexdigest(), entries=5)
        else:
            raise AssertionError("closed publisher action")
        change = self.reply_changes.get(action)
        if change is not None:
            change(reply)
        return {"exited": True, "exitcode": 0, "out-data": out_data(reply)}

    def content(self, path):
        """Installed bytes depend on what was installed, so a changed product changes the tree digest."""
        if path in self.guest_data:
            return self.guest_data[path]
        return b"exe:" + str(self.msi_properties["ProductVersion"]).encode() if path.startswith(INSTALLED_ROOT + "\\") else b"exe"

    def install(self, worker):
        if worker["action"] in {"msi-install", "msi-reset"}:
            self.registration = [{"productCode": self.msi_properties["ProductCode"], "context": 2, "productName": "vpn-control",
                                  "version": self.msi_properties["ProductVersion"], "installLocation": INSTALLED_ROOT + "\\",
                                  "packageCode": PACKAGE_CODE}]
            # msiexec /x removes only the package's own files and /i adds its files beside whatever else is there.
            files, directories = self.trees.get(INSTALLED_ROOT, ([], []))
            if worker["action"] == "msi-reset":
                files = [name for name in files if name not in self.installed_tree[0]]
            self.trees[INSTALLED_ROOT] = (sorted({*files, *self.installed_tree[0]}), sorted({*directories, *self.installed_tree[1]}))

    def _system_run(self, m, pid):
        pin = m["taskRequestPin"]
        request = json.loads(self.files[pin["path"]])
        if hashlib.sha256(self.files[pin["path"]]).hexdigest() != pin["sha256"] or request["bootstrap"]["mode"] != m["mode"]:
            raise AssertionError("request pin differs from the published bytes")
        worker = None
        if m["mode"] == "python-worker":
            worker = json.loads(self.files[request["bootstrap"]["workerRequestPath"]])
            if hashlib.sha256(self.files[request["bootstrap"]["workerRequestPath"]]).hexdigest() != request["bootstrap"]["workerRequestSha256"]:
                raise AssertionError("worker request differs from the published bytes")
        self.requests_seen.append({"bootstrap": request, "worker": worker})
        if m["taskXml"].startswith("<?xml") or planner.policy_fields(m["taskXml"])["Arguments"] != m["taskArguments"]:
            raise AssertionError("task policy differs")
        reply = {"schemaVersion": 1, "operationId": m["operationId"], "productOperation": False, "bootstrapOpening": self._actor(pid),
                 "bootstrapClosing": self._actor(pid), "guestBootClosing": True, "bootstrapActorClosing": True}
        if self.run_state is not None:
            reply.update(state=self.run_state, code=self.run_code, parkedFiles=["owner-parked.json"], taskDeleted=False)
        else:
            def stream(name, text):
                return {"name": name, "bytes": len(text), "sha256": hashlib.sha256(text.encode()).hexdigest()}
            exit_code = (7 if m["mode"] == "qualification" else 0) if self.task_exit is None else self.task_exit
            if m["mode"] == "python-install" and exit_code == 0 and self.install_effect:
                self.trees[PYTHON_ROOT] = self.python_tree
            if worker is not None and exit_code == 0 and self.install_effect:
                self.install(worker)
            reply.update({"state": "task-finished", "taskName": m["taskName"], "instanceGuid": "{guid}", "enginePid": 900, "ownerPid": 901,
                          "ownerBirthFileTimeUtc": "134368653065000002", "ownerExitCode": exit_code, "lastTaskResult": exit_code, "terminalExitCode": exit_code,
                          "commandLineMatched": True, "workerEvents": 0, "taskDeleted": True, "polls": 2, "statusFailures": 0, "parkedFiles": [],
                          "sourceClosing": True, "legacyAutostartLeft": False,
                          "events": [{"name": "task-event-00000" + str(i) + "-" + kind + ".json", "bytes": 9, "sha256": "0" * 64, "kind": kind}
                                     for i, kind in enumerate(("submission-intent", "submitted", "terminal"))],
                          "rawStreams": ([stream("stdout", "stdout|scenario-ok"), stream("stderr", "stderr|scenario-ok")] if m["mode"] == "qualification"
                                         else [stream("stdout", ""), stream("stderr", "")])})
            reply.update(self.run_changes)
        if self.run_result:
            # The template's create-only result file: its $r, written before the boot-bound closing adds the actor pair.
            run = {key: value for key, value in reply.items()
                   if key not in {"bootstrapOpening", "bootstrapClosing", "guestBootClosing", "bootstrapActorClosing"}}
            self.files[m["workspace"] + "\\" + RUN_RESULT_LEAF] = json.dumps(
                {"schemaVersion": 1, "operationId": m["operationId"], "runPid": pid, "run": run}).encode()
        return {"exited": True, "exitcode": 0, "out-data": out_data(reply)}


class FakeRuntime:
    """The host seam: flat create-only journals over real files, no process, no socket."""

    def __init__(self, root, qga):
        self.root = root
        self.qga = qga
        self.pid = 777
        self.clock = 0.0
        self.emitted = []
        self.reads = 0

    def rpc(self, command, arguments, budget=8):
        return self.qga.rpc(command, arguments, budget=budget)

    def save(self, name, value):
        with open(self.root / name, "x", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True)
        (self.root / name).chmod(0o600)

    def sleep(self, seconds):
        self.clock += seconds

    def monotonic(self):
        return self.clock

    def emit(self, line):
        self.emitted.append(json.loads(line))

    def open_wires(self, data):
        pass

    def after_read(self):
        self.reads += 1

    def admission(self):
        return nullcontext()

    def exclusive(self, perform):
        """The VM root's lock: what runs under it is counted, so a test sees the archive move only inside it."""
        self.exclusive_calls = getattr(self, "exclusive_calls", 0) + 1
        self.locked = True
        try:
            return perform()
        finally:
            self.locked = False


def bundle_files():
    files = {}
    for relative in BUNDLE_FILES:
        files[relative] = (ROOT / relative).read_bytes()
    return files


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.vm = self.work / "vm"
        self.vm.mkdir(mode=0o700)
        self.machine_data = self.work / "home/.cache/vpn-control-windows-scenarios" / MACHINE
        self.qga = FakeQga()
        self.rt = FakeRuntime(self.vm, self.qga)
        self.files = bundle_files()

    def plan(self, operation=None, **changes):
        operation = operation or str(uuid.uuid4())
        row = json.loads(json.dumps(driver.RECIPES["windows-ordinary-qualification"]))
        return {"schemaVersion": 1, "operationId": operation, "scenarioId": "windows-ordinary-qualification", "machine": MACHINE, "bundleHash": "a" * 64,
                "user": USER, "dataDirectory": str(self.machine_data / operation), "row": row, "stopAfter": None,
                "files": {path: {"sha256": hashlib.sha256(raw).hexdigest(), "sizeBytes": len(raw)} for path, raw in self.files.items()}, **changes}

    def run_job(self, **changes):
        plan = self.plan(**changes)
        self.addCleanup(self.forget_modules, plan["operationId"])
        code = job.run_job(self.rt, plan, self.files)
        return plan, code, self.receipt(plan)

    @staticmethod
    def forget_modules(operation):
        import sys
        for name in [name for name in sys.modules if name.endswith(operation.replace("-", ""))]:
            del sys.modules[name]

    def receipt(self, plan):
        path = Path(plan["dataDirectory"]) / "scenario-receipt.json"
        return json.loads(path.read_bytes()) if path.exists() else None

    def fence(self, plan, suffix):
        return self.vm / ("direct-guest-" + plan["operationId"] + suffix)

    def classify(self):
        receipts = Receipts(self.vm)
        return receipts.run(current_source())


class CompleteJobTests(Base):
    def test_complete_qualification_passes_and_every_journal_closes(self):
        plan, code, receipt = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual({"schemaVersion": 1, "operationId": plan["operationId"], "scenarioExit": 0, "failure": None}, self.rt.emitted[-1])
        self.assertEqual(["context", "initialize", "endpoints", "verify", "read-pins", "endpoints", "verify", "system-run", "evidence-zip"], self.qga.kinds())
        self.assertEqual(("passed", "receipt", 0, 9), (receipt["result"], receipt["stage"], receipt["exitCode"], receipt["guestPrograms"]))
        self.assertEqual("vpn-control.windows-ordinary-qualification.receipt", receipt["schema"])
        self.assertEqual((7, 3, True, False), (receipt["task"]["ownerExitCode"], receipt["task"]["events"], receipt["task"]["taskDeleted"], receipt["task"]["parked"]))
        self.assertEqual((2, 0), (receipt["task"]["polls"], receipt["task"]["statusFailures"]))
        self.assertEqual({"ordinarySid": SID, "ordinarySessionId": 2, "profileRoot": PROFILE, "bootFileTimeUtc": FILETIME, "bootIdentifier": BOOT_IDENTIFIER,
                          "hardwareUuid": MACHINE.upper(), "machineGuid": RAW_GUID}, receipt["context"], "the raw identity, as a first proof reads it")
        self.assertEqual({"exited": True, "exitcode": 0}, json.loads(self.fence(plan, ".terminal.json").read_bytes()))
        self.assertEqual({"schemaVersion": 1, "operationId": plan["operationId"], "exitCode": 0, "fenceAnchored": True},
                         json.loads((Path(plan["dataDirectory"]) / "job-exit.json").read_bytes()))
        result = self.classify()
        self.assertEqual([], result["unresolved"])
        self.assertEqual(10, result["terminalCount"])
        # Three flat entries per program and for the fence; every name is one host_work classifies.
        self.assertEqual(30, len(list(self.vm.iterdir())))
        self.assertTrue(all(re.fullmatch(r"direct-guest-[0-9a-f-]{36}\.(?:intent|ack|terminal)\.json", path.name) for path in self.vm.iterdir()))

    def test_requests_are_the_planner_output_and_reach_the_guest_exactly(self):
        plan, code, _ = self.run_job()
        self.assertEqual(0, code)
        root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
        workspace = "C:\\ProgramData\\VpnControlOrdinaryTask-" + plan["operationId"]
        request = json.loads(self.qga.files[root + "\\bootstrap-request.json"])
        self.assertEqual({"mode": "qualification", "qualificationSourcePath": workspace + "\\windows_scenario_qualification_child.ps1",
                          "qualificationArguments": ["-Value", "scenario-ok"]}, request["bootstrap"])
        self.assertEqual({job.POWERSHELL_PATH, workspace + "\\windows_ordinary_task_owner.ps1", workspace + "\\windows_scenario_qualification_child.ps1"},
                         {pin["path"] for pin in request["filePins"]})
        self.assertEqual(self.files["agent_tools/windows_scenario_qualification_child.ps1"], self.qga.files[workspace + "\\windows_scenario_qualification_child.ps1"])
        self.assertEqual(self.files["agent_tools/windows_ordinary_task_owner.ps1"], self.qga.files[workspace + "\\windows_ordinary_task_owner.ps1"])
        # Raw for the guest, lowercase canonical for the planner.
        self.assertEqual(RAW_GUID.lower(), request["context"]["machineGuid"])
        self.assertEqual(MACHINE, request["context"]["deploymentId"])
        planner.validate_closure(request)

    def test_stop_after_ends_early_without_a_task_and_says_so(self):
        for stop, kinds in (("context", ["context"]), ("publish", ["context", "initialize", "endpoints", "verify", "read-pins"])):
            with self.subTest(stop=stop):
                self.qga.programs.clear()
                plan, code, receipt = self.run_job(stopAfter=stop)
                self.assertEqual(0, code)
                self.assertEqual(kinds, self.qga.kinds())
                self.assertEqual((stop, stop), (receipt["stoppedAfter"], receipt["stage"]))
                self.assertTrue(self.fence(plan, ".terminal.json").exists())

    def test_status_file_is_read_between_polls_without_a_vm_root_entry(self):
        self.qga.polls_before_exit = 3
        self.qga.files["placeholder"] = b""
        original = self.qga._system_run

        def with_status(m, pid):
            self.qga.files[m["workspace"] + "\\scenario-status.json"] = json.dumps({"poll": 2, "lastEventOrdinal": 1, "pendingKinds": [], "parkedFiles": []}).encode()
            return original(m, pid)
        self.qga._system_run = with_status
        plan, code, _ = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual(2, json.loads((Path(plan["dataDirectory"]) / "status.json").read_bytes())["poll"])
        self.assertEqual(30, len(list(self.vm.iterdir())))
        self.assertEqual(5, self.rt.reads, "only the five evidence reads may truncate the wire files, never a status read")

    def test_a_missed_status_write_is_tolerated_and_reported(self):
        self.qga.run_changes = {"polls": 9, "statusFailures": 4}
        _, code, receipt = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual((9, 4), (receipt["task"]["polls"], receipt["task"]["statusFailures"]))


class JournalRuleTests(Base):
    def job(self, **changes):
        plan = self.plan(**changes)
        self.addCleanup(self.forget_modules, plan["operationId"])
        instance = job.Job(self.rt, plan, self.files)
        instance.data.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        instance.data.mkdir(mode=0o700)
        instance.owns_data = True
        return instance

    def test_journal_is_saved_before_the_guest_exec_and_the_terminal_before_decoding(self):
        instance = self.job()
        seen = {}
        original = self.qga._guest_exec

        def exec_after_intent(arguments):
            seen["names"] = sorted(path.name for path in self.vm.iterdir())
            return original(arguments)
        self.qga._guest_exec = exec_after_intent
        terminal, pid = instance.guest_program("sample", job.wrap_output("[pscustomobject]@{a=1}"))
        prefix = "direct-guest-" + str(uuid.uuid5(uuid.UUID(instance.op), "sample"))
        self.assertEqual([prefix + ".intent.json"], seen["names"])
        self.assertEqual({prefix + suffix for suffix in (".intent.json", ".ack.json", ".terminal.json")}, {path.name for path in self.vm.iterdir()})
        self.assertEqual(pid, json.loads((self.vm / (prefix + ".ack.json")).read_bytes())["ack"]["pid"])
        self.assertEqual(terminal, json.loads((self.vm / (prefix + ".terminal.json")).read_bytes()))

    def test_an_existing_intent_means_never_guest_exec_again(self):
        instance = self.job()
        instance.guest_program("sample", job.wrap_output("[pscustomobject]@{a=1}"))
        with self.assertRaisesRegex(job.Unknown, "guest_program_intent_exists:sample"):
            instance.guest_program("sample", job.wrap_output("[pscustomobject]@{a=1}"))
        self.assertEqual(1, self.qga.count("guest-exec"))

    def test_sources_outside_the_stdin_route_are_refused_before_any_journal(self):
        instance = self.job()
        for source, reason in (("\ufeffa", "guest_source_bom"), ("caf\u00e9", "guest_source_ascii"), ("a" * 79184, "guest_source_bound"), ("", "guest_source_bound")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                instance.guest_program("sample", source)
        self.assertEqual([], list(self.vm.iterdir()))
        self.assertEqual(0, self.qga.count("guest-exec"))
        instance.guest_program("largest", "a" * 79183)
        self.assertEqual(1, self.qga.count("guest-exec"))

    def test_lost_guest_exec_reply_never_resubmits_and_ends_unknown(self):
        self.qga.lose = lambda command, kind, ordinal: TimeoutError("collection-deadline") if kind == "system-run" else None
        plan, code, receipt = self.run_job()
        self.assertEqual(3, code)
        self.assertEqual(1, self.qga.kinds().count("system-run"))
        self.assertEqual("system-run", self.qga.kinds()[-1], "a lost ack ends the job: no other SYSTEM program goes in")
        self.assertEqual(("unknown", "run", "guest_exec_reply_lost:system-run"), (receipt["result"], receipt["stage"], receipt["failure"]))
        self.assertEqual({"schemaVersion": 1, "operationId": plan["operationId"], "scenarioExit": 3, "failure": "guest_exec_reply_lost:system-run"}, self.rt.emitted[-1])
        self.assertFalse(self.fence(plan, ".terminal.json").exists())
        reasons = {row["receipt"]: row["reason"] for row in self.classify()["unresolved"]}
        self.assertEqual("original_guest_work_unresolved", reasons["direct-guest-" + plan["operationId"] + ".intent.json"])
        self.assertIn("direct-guest-" + str(uuid.uuid5(uuid.UUID(plan["operationId"]), "system-run")) + ".intent.json", reasons)

    def test_lost_terminal_reply_ends_unknown_with_one_guest_exec(self):
        losses = []

        def lose(command, kind, ordinal):
            if command == "guest-exec-status" and not losses and self.qga.programs[-1][0] == "context" and not self.qga.pending:
                losses.append(ordinal)
                return TimeoutError("collection-deadline")
            return None
        self.qga.lose = lose
        plan, code, receipt = self.run_job()
        self.assertEqual(3, code)
        self.assertEqual(["context"], self.qga.kinds())
        self.assertEqual("guest_exec_status_lost:context", receipt["failure"])
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_lost_terminal_after_publishing_sends_no_other_program(self):
        losses = []

        def lose(command, kind, ordinal):
            if command == "guest-exec-status" and not losses and self.qga.programs[-1][0] == "system-run" and not self.qga.pending:
                losses.append(ordinal)
                return TimeoutError("collection-deadline")
            return None
        self.qga.lose = lose
        plan, code, receipt = self.run_job()
        self.assertEqual((3, "guest_exec_status_lost:system-run", "run"), (code, receipt["failure"], receipt["stage"]))
        self.assertEqual("system-run", self.qga.kinds()[-1])
        self.assertIsNone(receipt["evidence"])
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_run_program_past_its_deadline_gets_no_other_program_beside_it(self):
        original = self.qga._system_run

        def forever(m, pid):
            self.qga.polls_before_exit = 10 ** 9
            return original(m, pid)
        self.qga._system_run = forever
        plan, code, receipt = self.run_job()
        self.assertEqual((3, "guest_program_deadline:system-run", "run"), (code, receipt["failure"], receipt["stage"]))
        self.assertEqual("system-run", self.qga.kinds()[-1])
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_lost_running_status_is_only_a_read_miss(self):
        losses = []

        def lose(command, kind, ordinal):
            if command == "guest-exec-status" and len(losses) < 2 and self.qga.programs[-1][0] == "initialize":
                if self.qga.pending:
                    losses.append(ordinal)
                    return OSError("reset")
            return None
        self.qga.lose = lose
        self.qga.polls_before_exit = 4
        _, code, _ = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual(2, len(losses))

    def test_program_deadline_ends_unknown_and_stops_nothing(self):
        self.qga.polls_before_exit = 10 ** 9
        plan, code, receipt = self.run_job()
        self.assertEqual(3, code)
        self.assertEqual("guest_program_deadline:context", receipt["failure"])
        self.assertEqual(["context"], self.qga.kinds())
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_an_unknown_outcome_leaves_the_fence_open_and_only_a_copy_follows_a_returned_program(self):
        for state in ("owner-parked", "deadline", "post-launch-unknown"):
            with self.subTest(state=state):
                # A fresh guest and clone per case: one UNKNOWN blocks every later job by design.
                self.setUp()
                self.qga.run_state = state
                plan, code, receipt = self.run_job()
                self.assertEqual(3, code)
                self.assertEqual(state, receipt["failure"])
                self.assertEqual("run", receipt["stage"])
                self.assertFalse(self.fence(plan, ".terminal.json").exists())
                self.assertIn("direct-guest-" + plan["operationId"] + ".intent.json", {row["receipt"] for row in self.classify()["unresolved"]})
                self.assertEqual(3, json.loads((Path(plan["dataDirectory"]) / "job-exit.json").read_bytes())["exitCode"])
                self.assertEqual(["system-run", "evidence-zip"], self.qga.kinds()[-2:], "that program returned, so one read-only copy may follow")
                self.assertEqual(False, receipt["task"]["taskDeleted"])

    def test_a_guest_state_outside_the_closed_list_is_unknown_and_crosses_as_a_word(self):
        self.qga.run_state = "C:\\Users\\private-account\\state"
        plan, code, receipt = self.run_job()
        self.assertEqual((3, "system_run_state_unrecognized"), (code, receipt["failure"]))
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_nonzero_system_run_exit_is_unknown_not_a_refusal(self):
        self.qga.program_exit["system-run"] = 1
        self.qga.run_result = False  # No durable result: nothing tells what the run left.
        plan, code, receipt = self.run_job()
        self.assertEqual((3, "system_run_unreadable:exit_1"), (code, receipt["failure"]))
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_an_unreadable_run_reply_names_why_in_finite_words(self):
        # Natively (906a0bb7) every one of these was the same system_run_unreadable, and the terminal stayed on the host.
        def terminal(**fields):
            return lambda value: {"exited": True, "exitcode": 0, "out-data": out_data(value), **fields}

        def stderr(text):
            return base64.b64encode(text.encode()).decode()
        closing = {**self.qga._actor(1), "pid": 1}
        cases = (
            ("closing", terminal(exitcode=1, **{"err-data": stderr(CLOSING_THROW)}), "exit_1:BOOTSTRAP_ACTOR_OR_BOOT_CLOSING"),
            ("wmi", terminal(exitcode=1, **{"err-data": stderr(CIM_FAILURE)}), "exit_1:Get-CimInstance"),
            ("private-text", terminal(exitcode=1, **{"err-data": stderr("C:\\Users\\private-account\\x NOT_A_SOURCE_CODE")}), "exit_1"),
            ("stderr", terminal(**{"err-data": stderr("WARNING: something")}), "stderr"),
            ("signal", lambda value: {"exited": True, "signal": 9}, "signal"),
            ("truncated", terminal(**{"out-truncated": True}), "truncated"),
            ("gzip", lambda value: {"exited": True, "exitcode": 0, "out-data": base64.b64encode(b"bm90LWd6aXA=").decode()}, "gzip"),
            ("empty", lambda value: {"exited": True, "exitcode": 0, "out-data": ""}, "output_bound"),
            ("custody", lambda value: {"exited": True, "exitcode": 0, "out-data": out_data({**value, "bootstrapClosing": closing})},
             "custody:transfer_actor_pid"),
        )
        for name, change, reason in cases:
            with self.subTest(name=name):
                self.setUp()
                self.qga.run_result = False
                original = self.qga._system_run

                def changed(m, pid, original=original, change=change):
                    return change(json.loads(gzip.decompress(base64.b64decode(base64.b64decode(original(m, pid)["out-data"])))))
                self.qga._system_run = changed
                plan, code, receipt = self.run_job()
                self.assertEqual((3, "system_run_unreadable:" + reason), (code, receipt["failure"]))
                self.assertEqual(1, self.qga.kinds().count("system-run"), "never a second run")
                self.assertNotIn("private-account", json.dumps(receipt))

    def test_an_unreadable_finished_run_is_read_back_from_its_own_result_and_ends_known(self):
        self.qga.program_exit["system-run"] = 1
        self.qga.program_stderr["system-run"] = CLOSING_THROW.encode()
        plan, code, receipt = self.run_job()
        self.assertEqual((1, "system_run_unreadable_settled:exit_1:BOOTSTRAP_ACTOR_OR_BOOT_CLOSING", "run", "failed"),
                         (code, receipt["failure"], receipt["stage"], receipt["result"]))
        self.assertEqual((True, "task-finished", 3), (receipt["task"]["taskDeleted"], receipt["task"]["state"], receipt["task"]["events"]))
        self.assertEqual(False, receipt["windows"]["installedPackage"])
        self.assertEqual(1, self.qga.kinds().count("system-run"), "read back, never run again")
        self.assertEqual(["system-run", "evidence-zip"], self.qga.kinds()[-2:])
        self.assertEqual(1, json.loads((Path(plan["dataDirectory"]) / "job-exit.json").read_bytes())["exitCode"])
        self.assertTrue(self.fence(plan, ".terminal.json").exists(), "a known exit closes the fence")
        kept = json.loads((Path(plan["dataDirectory"]) / "system-run-result.json").read_bytes())
        self.assertEqual(("task-finished", plan["operationId"]), (kept["run"]["state"], kept["operationId"]))
        self.qga.program_exit.clear()
        _, after, admitted = self.run_job()
        self.assertEqual((0, None), (after, admitted["failure"]), "the clone admits its next job")
        self.assertEqual(RUN_RESULT_LEAF, job.RUN_RESULT_LEAF)

    def test_a_durable_result_that_is_open_or_not_this_runs_own_stays_unknown(self):
        def rewrite(change):
            def apply(m, pid, original=self.qga._system_run):
                terminal = original(m, pid)
                path = m["workspace"] + "\\" + RUN_RESULT_LEAF
                record = json.loads(self.qga.files[path])
                change(record, pid)
                self.qga.files[path] = json.dumps(record).encode()
                return terminal
            return apply
        cases = (("deadline", lambda record, pid: record["run"].update(state="deadline", taskDeleted=False)),
                 ("not-deleted", lambda record, pid: record["run"].update(taskDeleted=False)),
                 ("other-pid", lambda record, pid: record.update(runPid=pid + 1)),
                 ("other-operation", lambda record, pid: record.update(operationId=str(uuid.uuid4()))),
                 ("product", lambda record, pid: record["run"].update(productOperation=True)),
                 ("extra-key", lambda record, pid: record.update(note="x")))
        for name, change in cases:
            with self.subTest(name=name):
                self.setUp()
                self.qga.program_exit["system-run"] = 1
                self.qga._system_run = rewrite(change)
                plan, code, receipt = self.run_job()
                self.assertEqual((3, "system_run_unreadable:exit_1"), (code, receipt["failure"]))
                self.assertFalse(self.fence(plan, ".terminal.json").exists())
                self.assertEqual(1, self.qga.kinds().count("system-run"))

    def test_a_host_error_before_the_fence_is_a_refusal_and_blocks_nothing(self):
        original = self.rt.open_wires

        def full(data):
            raise OSError("disk full")
        self.rt.open_wires = full
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "host_prepare:OSError", "failed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"schemaVersion": 1, "operationId": plan["operationId"], "exitCode": 2, "fenceAnchored": False},
                         json.loads((Path(plan["dataDirectory"]) / "job-exit.json").read_bytes()))
        self.assertEqual([], list(self.vm.iterdir()))
        self.assertEqual(0, self.qga.count("guest-exec"))
        self.rt.open_wires = original
        self.assertEqual(0, self.run_job()[1])

    def test_a_partly_saved_fence_intent_still_blocks_the_next_job(self):
        original = self.rt.save

        def partial(name, value):
            original(name, value)
            raise OSError("disk full")
        self.rt.save = partial
        first, code, receipt = self.run_job()
        self.assertEqual((2, "host_prepare:OSError"), (code, receipt["failure"]))
        self.assertTrue(self.fence(first, ".intent.json").exists())
        self.rt.save = original
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "prior_fence_open"), (code, receipt["failure"]))
        self.assertEqual(0, self.qga.count("guest-exec"))

    def test_an_unexpected_host_error_is_unknown(self):
        original = self.rt.save

        def fail_after_ack(name, value):
            if name.endswith(".ack.json") and self.qga.count("guest-exec"):
                raise OSError("disk full")
            original(name, value)
        self.rt.save = fail_after_ack
        plan, code, receipt = self.run_job()
        self.assertEqual((3, "unexpected:OSError"), (code, receipt["failure"]))
        self.assertFalse(self.fence(plan, ".terminal.json").exists())


class KnownFailureTests(Base):
    def assert_known_failure(self, plan, code, receipt, failure):
        self.assertEqual((1, "failed", failure), (code, receipt["result"], receipt["failure"]))
        self.assertEqual({"exited": True, "exitcode": 1}, json.loads(self.fence(plan, ".terminal.json").read_bytes()))
        self.assertEqual([], self.classify()["unresolved"])

    def test_wrong_task_outcomes_are_known_failures_and_close_the_fence(self):
        for changes, failure in (({"ownerExitCode": 0, "terminalExitCode": 0, "lastTaskResult": 0}, "task_exit_code"),
                                 ({"taskDeleted": False}, "task_not_deleted"),
                                 ({"commandLineMatched": False}, "task_command_line"),
                                 ({"events": []}, "task_events"),
                                 ({"rawStreams": []}, "task_stdout")):
            with self.subTest(failure=failure):
                self.setUp()
                self.qga.run_changes = changes
                plan, code, receipt = self.run_job()
                self.assert_known_failure(plan, code, receipt, failure)
                self.assertEqual("evidence-zip", self.qga.kinds()[-1], "a known failure still keeps its evidence")

    @staticmethod
    def owner_events(*kinds):
        return [{"name": "task-event-00000" + str(i) + "-" + kind + ".json", "bytes": 9, "sha256": "0" * 64, "kind": kind} for i, kind in enumerate(kinds)]

    def test_an_owner_that_left_its_child_outcome_open_is_unknown_and_blocks_the_next_job(self):
        for kinds, exit_code in ((("submission-intent",), None), (("submission-intent", "submitted"), None),
                                 (("submission-intent", "submitted"), -1073741510), (("submission-intent", "submitted", "pending"), 7)):
            with self.subTest(kinds=kinds, exit_code=exit_code):
                self.setUp()
                self.qga.run_changes = {"ownerExitCode": exit_code, "terminalExitCode": None, "lastTaskResult": None, "rawStreams": [], "events": self.owner_events(*kinds)}
                plan, code, receipt = self.run_job()
                self.assertEqual((3, "unknown", "task_child_outcome_unknown"), (code, receipt["result"], receipt["failure"]))
                self.assertFalse(self.fence(plan, ".terminal.json").exists())
                self.assertIn("direct-guest-" + plan["operationId"] + ".intent.json", {row["receipt"] for row in self.classify()["unresolved"]})
                count = self.qga.count("guest-exec")
                self.qga.run_changes = {}
                _, code, receipt = self.run_job()
                self.assertEqual((2, "prior_job_exit_unknown"), (code, receipt["failure"]))
                self.assertEqual(count, self.qga.count("guest-exec"))

    def test_an_owner_that_proved_no_child_started_is_a_known_failure(self):
        for kinds, exit_code in ((("refused-before-native-start",), 1), (("refused-before-native-start",), None),
                                 (("submission-intent", "refused-before-native-start"), 1), ((), None)):
            with self.subTest(kinds=kinds, exit_code=exit_code):
                self.setUp()
                self.qga.run_changes = {"ownerExitCode": exit_code, "terminalExitCode": None, "lastTaskResult": 1, "rawStreams": [], "commandLineMatched": False, "events": self.owner_events(*kinds)}
                plan, code, receipt = self.run_job()
                self.assert_known_failure(plan, code, receipt, "task_exit_code")

    def test_a_known_terminal_with_a_lost_owner_exit_stays_a_known_failure(self):
        self.qga.run_changes = {"ownerExitCode": None}
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "task_exit_code")

    def test_guest_exception_text_stays_in_the_private_index(self):
        self.qga.run_state = "refused-before-launch"
        self.qga.run_code = "Access to the path 'C:\\Users\\private-account\\x' is denied."
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "refused_before_launch:unclassified")
        data = Path(plan["dataDirectory"])
        self.assertIn("private-account", (data / "system-run-index.json").read_text(), "the raw message is kept for reading the original")
        raw = (data / "scenario-receipt.json").read_bytes()
        self.assertNotIn(b"private-account", raw)
        self.assertEqual("refused_before_launch:unclassified", self.rt.emitted[-1]["failure"])
        summary = driver.NativeScenarioWindowsDriver(ROOT, lambda value: ROOT)._summary(
            types.SimpleNamespace(correlation_id=plan["operationId"], scenario_id=plan["scenarioId"]), raw, {"operationId": plan["operationId"], "exitCode": 1})
        projected = execution.ScenarioExecutor._project_collection(summary)
        self.assertEqual("refused_before_launch:unclassified", projected["windows"]["failure"])
        self.assertNotIn("private-account", json.dumps(projected))

    def test_only_closed_guest_codes_cross(self):
        for value in ("RUN_BOOT_WAIT", "TASK_PIN_DIGEST_CHANGED", "TOKEN_TASK_XML", "PUB_ACTION", "RUN_A1_B2"):
            self.assertEqual(value, job.guest_code(value))
        for value in ("RUN_", "RUN_lower", "OTHER_CODE", "DOMAIN_USER", "RUN_A B", "C:\\Users\\x", "RUN_A\n", "RUN_" + "A" * 81, "", None, 7, ["RUN_A"]):
            self.assertEqual("unclassified", job.guest_code(value), repr(value))

    def test_a_publisher_that_returned_undecodable_output_is_a_known_failure(self):
        original = self.qga._publisher

        def corrupt(m, pid):
            result = original(m, pid)
            return {"exited": True, "exitcode": 0, "out-data": base64.b64encode(base64.b64encode(b"not gzip")).decode()} if m["action"] == "initialize" else result
        self.qga._publisher = corrupt
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "publisher_refused:publish-initialize")

    def test_refused_before_launch_is_a_known_failure(self):
        self.qga.run_state = "refused-before-launch"
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "refused_before_launch:RUN_SYNTHETIC_CODE")

    def test_a_boot_refusal_of_the_run_program_is_known_and_any_other_nonzero_exit_is_not(self):
        refusal = {"exited": True, "exitcode": 3, "out-data": base64.b64encode(json.dumps({"state": "refused-before-file-effects", "code": "GUEST_BOOT_OR_ACTOR_MISMATCH", "fileEffects": False}).encode()).decode()}
        self.assertTrue(job.refused_before_effects(refusal))
        for terminal in ({"exited": True, "exitcode": 1, "out-data": refusal["out-data"]}, {"exited": True, "exitcode": 3}, {"exited": True, "exitcode": 3, "out-data": "not base64!"},
                         {"exited": True, "exitcode": 3, "out-data": base64.b64encode(b'{"state":"refused-before-file-effects","fileEffects":true}').decode()}):
            self.assertFalse(job.refused_before_effects(terminal))
        original = self.qga._system_run
        self.qga._system_run = lambda m, pid: (original(m, pid), refusal)[1]
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "system_run_refused_before_file_effects")

    def test_a_program_that_cannot_be_rendered_never_reaches_the_guest(self):
        real = job.MAX_SOURCE_BYTES
        original = job.check_source

        def narrow(source):
            # The context program passes; the first publisher program is over the bound.
            if "Add-Type -AssemblyName System.IO.Compression" in source:
                raise ValueError("guest_source_bound")
            return original(source)
        with mock.patch.object(job, "check_source", narrow):
            plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "guest_source_refused:guest_source_bound")
        self.assertEqual(["context"], self.qga.kinds())
        self.assertEqual(79183, real)

    def test_a_failed_publisher_program_is_a_known_failure(self):
        self.qga.program_exit["endpoints"] = 1
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "publisher_refused:publish-endpoints-1")
        self.assertEqual(1, self.qga.kinds().count("endpoints"))

    def test_a_changed_write_is_refused_by_verify_and_never_rewritten(self):
        original = self.qga._guest_file_write

        def corrupt(arguments):
            result = original(arguments)
            path = self.qga.handles[arguments["handle"]]["path"]
            self.qga.files[path] = self.qga.files[path][:-1] + b"X"
            return result
        self.qga._guest_file_write = corrupt
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "publisher_refused:publish-verify-1:PUB_FILE_HASH_OR_SIZE")
        self.assertEqual(1, self.qga.kinds().count("verify"))

    def test_a_lost_file_write_reply_is_never_written_twice(self):
        self.qga.lose = lambda command, kind, ordinal: TimeoutError() if command == "guest-file-write" else None
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "guest_file_push_lost")
        self.assertEqual(1, self.qga.count("guest-file-write"))

    def test_missing_evidence_turns_a_pass_into_a_known_failure(self):
        self.qga.lose = lambda command, kind, ordinal: TimeoutError() if command == "guest-file-read" and self.qga.kinds()[-1] == "evidence-zip" else None
        plan, code, receipt = self.run_job()
        self.assert_known_failure(plan, code, receipt, "evidence_read_lost")
        self.assertIsNone(receipt["evidence"])

    def test_evidence_bytes_are_kept_on_the_host_and_named_by_their_hash(self):
        plan, code, receipt = self.run_job()
        raw = (Path(plan["dataDirectory"]) / receipt["evidence"]["name"]).read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest(), 5), (receipt["evidence"]["bytes"], receipt["evidence"]["sha256"], receipt["evidence"]["entries"]))
        self.assertEqual(0, code)
        self.assertGreater(self.rt.reads, 1, "each 65,536-byte read lets the host truncate its wire files")


class AdmissionTests(Base):
    def prior(self, *, exit_code=0, fence=None, anchored=True, record=True):
        """A prior job as its files say; ``fence`` is the terminal, or None for none."""
        operation = str(uuid.uuid4())
        data = self.machine_data / operation
        data.mkdir(parents=True, mode=0o700)
        if record:
            (data / "job-exit.json").write_text(json.dumps({"schemaVersion": 1, "operationId": operation, "exitCode": exit_code, "fenceAnchored": anchored}))
        if anchored:
            self.rt.save("direct-guest-" + operation + ".intent.json", {"operationId": operation})
            self.rt.save("direct-guest-" + operation + ".ack.json", {"operationId": operation, "ack": {"pid": 5}, "replayAllowed": False})
            if fence is not None:
                self.rt.save("direct-guest-" + operation + ".terminal.json", fence)
        return operation

    def assert_refused(self, reason):
        before = {path.name for path in self.vm.iterdir()}
        plan, code, receipt = self.run_job()
        self.assertEqual((2, reason, "failed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual(0, self.qga.count("guest-exec"))
        self.assertEqual(before, {path.name for path in self.vm.iterdir()}, "a refused job anchors nothing")
        self.assertEqual({"schemaVersion": 1, "operationId": plan["operationId"], "exitCode": 2, "fenceAnchored": False},
                         json.loads((Path(plan["dataDirectory"]) / "job-exit.json").read_bytes()))

    def test_a_new_job_refuses_while_a_prior_exit_is_unknown(self):
        self.prior(exit_code=3)
        self.assert_refused("prior_job_exit_unknown")

    def test_a_new_job_refuses_while_a_prior_job_left_no_exit(self):
        self.prior(record=False)
        self.assert_refused("prior_job_exit_unknown")

    def test_a_new_job_refuses_while_a_prior_fence_is_open(self):
        self.prior(exit_code=0)
        self.assert_refused("prior_fence_open")

    def test_a_terminal_without_an_integer_exit_does_not_close_a_prior_fence(self):
        self.prior(exit_code=0, fence={"exited": True})
        self.assert_refused("prior_fence_open")

    def test_a_prior_anchored_job_with_its_fence_gone_refuses(self):
        operation = str(uuid.uuid4())
        data = self.machine_data / operation
        data.mkdir(parents=True, mode=0o700)
        (data / "job-exit.json").write_text(json.dumps({"schemaVersion": 1, "operationId": operation, "exitCode": 0, "fenceAnchored": True}))
        self.assert_refused("prior_job_fence_missing")

    def test_a_real_unknown_job_blocks_the_next_one(self):
        self.qga.run_state = "owner-parked"
        _, code, _ = self.run_job()
        self.assertEqual(3, code)
        count = self.qga.count("guest-exec")
        self.qga.run_state = None
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "prior_job_exit_unknown"), (code, receipt["failure"]))
        self.assertEqual(count, self.qga.count("guest-exec"))
        self.assertFalse(self.fence(plan, ".intent.json").exists())

    def test_closed_prior_jobs_admit_the_next_one(self):
        for exit_code in (0, 1):
            self.prior(exit_code=exit_code, fence={"exited": True, "exitcode": exit_code})
        self.prior(exit_code=2, anchored=False)
        _, code, _ = self.run_job()
        self.assertEqual(0, code)

    def test_a_refused_job_does_not_block_the_next_one(self):
        self.qga.session_flags = 0
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "session_not_active:locked", "context"), (code, receipt["failure"], receipt["stage"]))
        self.assertEqual({"exited": True, "exitcode": 2}, json.loads(self.fence(plan, ".terminal.json").read_bytes()))
        self.assertEqual(["context"], self.qga.kinds())
        self.qga.session_flags = 1
        self.assertEqual(0, self.run_job()[1])

    def test_vm_root_entry_bound_is_the_start_fence_margin(self):
        for number in range(3501):
            (self.vm / ("filler-" + str(number))).touch()
        self.assert_refused("vm_root_entry_bound")

    def test_vm_root_at_the_bound_still_admits(self):
        for number in range(3500):
            (self.vm / ("filler-" + str(number))).touch()
        self.assertEqual(0, self.run_job()[1])


class VmRootArchiveTests(Base):
    """Clone ND2 (deployment 961e9684): its S_D5 reset 041be0c4 was refused vm_root_entry_bound before any guest effect.

    About forty rows had each left their closed direct-guest journals in the VM root, and every later job on the clone
    refused the same way. Admission now moves the closed journals of ended jobs into the root's archive folder."""
    prior = AdmissionTests.prior
    assert_refused = AdmissionTests.assert_refused

    def settled(self, *, programs=29, exit_code=0):
        """An ended job as the host job leaves it: its exit, its closed fence and closed guest programs named by uuid5."""
        operation = str(uuid.uuid4())
        data = self.machine_data / operation
        data.mkdir(parents=True, mode=0o700)
        (data / "job-exit.json").write_text(json.dumps({"schemaVersion": 1, "operationId": operation, "exitCode": exit_code,
                                                        "fenceAnchored": True}))
        fence = "direct-guest-" + operation
        self.rt.save(fence + ".intent.json", {"operationId": operation, "label": "scenario-fence",
                                              "scenarioId": "windows-msi-base-reset", "replayAllowed": False})
        self.rt.save(fence + ".ack.json", {"operationId": operation, "ack": {"pid": 5}, "replayAllowed": False})
        for number in range(programs):
            label = "program-" + str(number)
            prefix = "direct-guest-" + str(uuid.uuid5(uuid.UUID(operation), label))
            self.rt.save(prefix + ".intent.json", {"operationId": operation, "label": label, "sourceSha256": "0" * 64,
                                                   "replayAllowed": False})
            self.rt.save(prefix + ".ack.json", {"operationId": operation, "label": label, "ack": {"pid": 100 + number},
                                                "replayAllowed": False})
            self.rt.save(prefix + ".terminal.json", {"exited": True, "exitcode": 0})
        self.rt.save(fence + ".terminal.json", {"exited": True, "exitcode": exit_code})
        return operation

    def snapshot(self):
        return {path.name: path.read_bytes() for path in self.vm.iterdir() if path.is_file()}

    def archived(self):
        archive = self.vm / job.VM_ROOT_ARCHIVE
        rows = [(path.name, path.read_bytes()) for folder in archive.iterdir() for path in folder.iterdir()] if archive.exists() else []
        names = [name for name, _ in rows]
        self.assertEqual(len(names), len(set(names)), "no journal is archived twice")
        return dict(rows)

    def test_settled_rows_beyond_the_bound_are_archived_and_the_next_job_runs(self):
        operations = [self.settled() for _ in range(40)]
        before = self.snapshot()
        self.assertGreater(len(before), job.VM_ROOT_ENTRY_LIMIT)
        plan, code, receipt = self.run_job()
        self.assertEqual((0, None), (code, receipt["failure"]), "the unfixed admission refused vm_root_entry_bound")
        self.assertEqual(before, self.archived(), "every closed journal moved unchanged: none lost, none left twice")
        archive = self.vm / job.VM_ROOT_ARCHIVE
        self.assertEqual(set(operations), {path.name for path in archive.iterdir()}, "one folder per ended job")
        for operation in operations:
            self.assertEqual(90, len(list((archive / operation).iterdir())))
            self.assertTrue((archive / operation / ("direct-guest-" + operation + ".intent.json")).exists())
        live = {path.name for path in self.vm.iterdir()}
        self.assertFalse(live & set(before))
        self.assertEqual(31, len(live), "this job's own thirty journals and the archive folder")
        self.assertEqual([], self.classify()["unresolved"])
        self.assertEqual(1, self.rt.exclusive_calls)

    def test_archiving_takes_each_ended_job_once_and_the_fence_check_reads_the_archive(self):
        first, code, _ = self.run_job()
        self.assertEqual(0, code)
        first_names = self.snapshot()
        second, code, _ = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual(first_names, self.archived())
        self.assertEqual({first["operationId"]}, {path.name for path in (self.vm / job.VM_ROOT_ARCHIVE).iterdir()})
        second_names = self.snapshot()
        # The first job's fence is only in the archive now; prior_job_fence_missing reads it there.
        self.assertFalse(self.fence(first, ".intent.json").exists())
        third, code, receipt = self.run_job()
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({**first_names, **second_names}, self.archived())
        self.assertEqual([], self.classify()["unresolved"])
        # A fence in neither place still refuses.
        (self.vm / job.VM_ROOT_ARCHIVE / first["operationId"] / ("direct-guest-" + first["operationId"] + ".intent.json")).unlink()
        names, sent = set(os.listdir(self.vm)), self.qga.count("guest-exec")
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "prior_job_fence_missing"), (code, receipt["failure"]))
        self.assertEqual((names, sent), (set(os.listdir(self.vm)), self.qga.count("guest-exec")))

    def test_only_closed_journals_bound_to_an_ended_job_move(self):
        operation = self.settled(programs=2)
        legacy = self.prior(exit_code=0, fence={"exited": True, "exitcode": 0})  # An intent without a label stays.
        decision = job.decision_id(operation)
        self.rt.save("direct-guest-" + decision + ".intent.json", {"operationId": decision, "label": "uac-decision", "replayAllowed": False})
        self.rt.save("direct-guest-" + decision + ".ack.json", {"operationId": decision, "ack": {"pid": 9}, "replayAllowed": False})
        self.rt.save("direct-guest-" + decision + ".terminal.json", {"exited": True, "exitcode": 0})
        stranger = str(uuid.uuid4())  # No job of this clone: no data directory.
        alien = "direct-guest-" + str(uuid.uuid5(uuid.UUID(stranger), "context"))
        self.rt.save(alien + ".intent.json", {"operationId": stranger, "label": "context", "replayAllowed": False})
        self.rt.save(alien + ".terminal.json", {"exited": True, "exitcode": 0})
        misnamed = "direct-guest-" + str(uuid.uuid4())  # Claims the job, but its name is no uuid5 of the job and label.
        self.rt.save(misnamed + ".intent.json", {"operationId": operation, "label": "context", "replayAllowed": False})
        self.rt.save(misnamed + ".terminal.json", {"exited": True, "exitcode": 0})
        extra = "direct-guest-" + str(uuid.uuid5(uuid.UUID(operation), "extra"))  # A file this archive does not know.
        self.rt.save(extra + ".intent.json", {"operationId": operation, "label": "extra", "replayAllowed": False})
        self.rt.save(extra + ".terminal.json", {"exited": True, "exitcode": 0})
        self.rt.save(extra + ".observed-terminal.json", {"exited": True, "exitcode": 0})
        linked = "direct-guest-" + str(uuid.uuid5(uuid.UUID(operation), "linked"))  # A link is never moved.
        self.rt.save(linked + ".intent.json", {"operationId": operation, "label": "linked", "replayAllowed": False})
        (self.vm / "elsewhere.json").write_text(json.dumps({"exited": True, "exitcode": 0}))
        os.symlink(self.vm / "elsewhere.json", self.vm / (linked + ".terminal.json"))
        self.rt.save("readiness-" + stranger + "-session.intent.json", {"operationId": stranger})
        expected = {name for name in self.snapshot() if name.startswith("direct-guest-" + operation)
                    or any(name.startswith("direct-guest-" + str(uuid.uuid5(uuid.UUID(operation), "program-" + str(n)))) for n in range(2))}
        stays = set(os.listdir(self.vm)) - expected
        self.assertEqual(9, len(expected))
        plan, code, _ = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual(expected, set(self.archived()))
        self.assertTrue(stays <= set(os.listdir(self.vm)), "everything else stays live")
        self.assertIn("direct-guest-" + legacy + ".intent.json", stays)
        self.assertEqual([operation], [path.name for path in (self.vm / job.VM_ROOT_ARCHIVE).iterdir()])

    def test_nothing_moves_while_a_prior_exit_is_unknown(self):
        self.settled()
        self.prior(exit_code=3, fence={"exited": True, "exitcode": 3})
        self.assert_refused("prior_job_exit_unknown")
        self.assertFalse((self.vm / job.VM_ROOT_ARCHIVE).exists())

    def test_nothing_moves_while_any_fence_is_open(self):
        self.settled()
        self.prior(exit_code=0)  # Its fence never closed.
        self.assert_refused("prior_fence_open")
        self.assertFalse((self.vm / job.VM_ROOT_ARCHIVE).exists())

    def test_a_crash_between_renames_loses_nothing_and_the_next_admission_finishes(self):
        operations = [self.settled(programs=3) for _ in range(2)]
        before = self.snapshot()
        rename, calls = os.rename, []

        def crash(source, destination):
            self.assertTrue(self.rt.locked, "the archive moves only under the VM root's lock")
            calls.append(Path(source).name)
            if len(calls) == 5:  # The second family's ack: its intent moved, its ack and terminal not yet.
                raise OSError("crash")
            rename(source, destination)
        with mock.patch.object(job.os, "rename", crash):
            plan, code, receipt = self.run_job()
        self.assertEqual((2, "vm_root_archive_failed"), (code, receipt["failure"]))
        self.assertEqual(0, self.qga.count("guest-exec"))
        live = self.snapshot()
        kept = self.archived()
        self.assertFalse(set(live) & set(kept), "every file is in exactly one place")
        self.assertEqual(before, {**{name: raw for name, raw in live.items() if name in before}, **kept})
        split = calls[3][:-len(".intent.json")]
        self.assertEqual((True, True, True), (split + ".intent.json" in kept, split + ".ack.json" in live, split + ".terminal.json" in live),
                         "the crash split one family: its intent archived, its ack and terminal still live")
        self.assertEqual([], self.classify()["unresolved"], "no intent is left without its terminal")
        plan, code, receipt = self.run_job()
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual(before, self.archived())
        self.assertEqual(set(operations), {path.name for path in (self.vm / job.VM_ROOT_ARCHIVE).iterdir()})

    def test_an_archived_name_is_never_written_over(self):
        operation = self.settled(programs=1)
        fence = "direct-guest-" + operation + ".intent.json"
        folder = self.vm / job.VM_ROOT_ARCHIVE / operation
        folder.mkdir(parents=True, mode=0o700)
        (folder / fence).write_bytes(b"older")
        original = (self.vm / fence).read_bytes()
        plan, code, _ = self.run_job()
        self.assertEqual(0, code)
        self.assertEqual(b"older", (folder / fence).read_bytes())
        self.assertEqual(original, (self.vm / fence).read_bytes(), "the fence stays live with its ack and terminal")
        self.assertTrue((self.vm / ("direct-guest-" + operation + ".terminal.json")).exists())

    def test_live_entries_alone_count_against_the_bound(self):
        self.settled()
        for number in range(job.VM_ROOT_ENTRY_LIMIT):
            (self.vm / ("filler-" + str(number))).touch()
        # Fillers plus the archive folder are one past the bound: what stays live still refuses.
        plan, code, receipt = self.run_job()
        self.assertEqual((2, "vm_root_entry_bound"), (code, receipt["failure"]))
        self.assertEqual(0, self.qga.count("guest-exec"))
        self.assertFalse(self.fence(plan, ".intent.json").exists())
        self.assertEqual(90, len(self.archived()))

    def test_an_unreachable_agent_refuses_before_any_fence(self):
        self.qga.lose = lambda command, kind, ordinal: TimeoutError() if command == "guest-ping" else None
        self.assert_refused("guest_agent_unavailable")

    def test_a_second_job_of_one_operation_touches_nothing(self):
        plan, code, _ = self.run_job()
        self.assertEqual(0, code)
        count = self.qga.count("guest-exec")
        before = {path.name: path.stat().st_mtime_ns for path in self.vm.iterdir()}
        receipt = (Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes()
        again = job.run_job(self.rt, plan, self.files)
        self.assertEqual(2, again)
        self.assertEqual("job_already_exists", self.rt.emitted[-1]["failure"])
        self.assertEqual(count, self.qga.count("guest-exec"))
        self.assertEqual(before, {path.name: path.stat().st_mtime_ns for path in self.vm.iterdir()})
        self.assertEqual(receipt, (Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes())

    def test_changed_bundle_bytes_are_refused_before_any_guest_effect(self):
        plan = self.plan()
        self.addCleanup(self.forget_modules, plan["operationId"])
        files = dict(self.files)
        files["agent_tools/windows_scenario_qualification_child.ps1"] = b"changed"
        self.assertEqual(2, job.run_job(self.rt, plan, files))
        self.assertEqual("bundle_bytes_changed", self.rt.emitted[-1]["failure"])
        self.assertEqual(0, len(self.qga.calls))


class ChunkTests(Base):
    def test_chunks_add_no_vm_root_entries_and_one_push_line_per_file(self):
        plan = self.plan()
        instance = job.Job(self.rt, plan, self.files)
        instance.data.mkdir(parents=True, mode=0o700)
        raw = random.Random(7).randbytes(32768 * 40 + 11)
        before = sorted(path.name for path in self.vm.iterdir())
        instance.push_file("C:\\ProgramData\\target.bin", raw)
        self.assertEqual(before, sorted(path.name for path in self.vm.iterdir()))
        self.assertEqual(raw, self.qga.files["C:\\ProgramData\\target.bin"])
        self.assertEqual(41, len(self.qga.write_sizes))
        self.assertEqual(32768, max(self.qga.write_sizes))
        lines = (instance.data / "push.jsonl").read_text().splitlines()
        self.assertEqual([{"path": "C:\\ProgramData\\target.bin", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "chunks": 41}],
                         [json.loads(line) for line in lines])


# QGA's reply to a stray byte, as NE2's qga.partial-wire held it (2026-11-17, 11 times): its JSON escapes U+FFFD.
STRAY_REPLY = b'{"error":{"class":"GenericError","desc":"JSON parse error, stray \'\\ufffd\'"}}'


def push_before(case, name):
    fixture = Path(__file__).parent / "fixtures" / "windows_host_submit"
    source = fixture / name
    case.assertEqual(json.loads((fixture / "provenance.json").read_bytes())["files"][name]["sha256"],
                     hashlib.sha256(source.read_bytes()).hexdigest())
    return source


class PushFailureTests(Base):
    """NE2 74e99864 (operator B, 2026-11-17): eleven guest_file_push_lost receipts named no cause. push_file swallowed
    the exception, and its close in a finally could replace it. Beforeimage: fixtures/windows_host_submit (fd17037c)."""

    PATH = "C:\\ProgramData\\target.bin"

    def instance(self):
        plan = self.plan()
        instance = job.Job(self.rt, plan, self.files)
        instance.data.mkdir(parents=True, mode=0o700)
        return instance

    def push(self, instance, raw):
        with self.assertRaises(job.KnownFailure) as caught:
            instance.push_file(self.PATH, raw)
        self.assertEqual("guest_file_push_lost", str(caught.exception))
        return instance.push_failure

    def unfixed(self):
        source = push_before(self, "push_file.before.source")
        namespace = dict(job.__dict__)
        exec(compile(source.read_bytes(), str(source), "exec"), namespace)
        return source, mock.patch.object(job.Job, "push_file", namespace["push_file"])

    def test_a_lost_write_names_its_call_chunk_offset_and_acknowledged_bytes_RED_swallowed_GREEN(self):
        from agent_tools.tests import red_gate
        raw = random.Random(11).randbytes(32768 * 4 + 5)
        self.qga.lose = lambda command, kind, ordinal: ValueError() if command == "guest-file-write" and ordinal == 3 else None
        source, unfixed = self.unfixed()
        if red_gate.red_required(self, source):
            with unfixed:
                instance = self.instance()
                # RED: the same KnownFailure, and not one word of why.
                self.assertIsNone(self.push(instance, raw))
                self.assertFalse((instance.data / "push-failure.json").exists())
            self.qga.calls.clear()
        instance = self.instance()
        failure = self.push(instance, raw)
        self.assertEqual({"command": "guest-file-write", "errorClass": "ValueError", "error": None, "chunk": 2, "offset": 65536,
                          "acknowledgedBytes": 65536, "chunkBytes": 32768, "qgaClass": None, "qgaDesc": None,
                          "receivedBytes": None, "sentinels": None, "close": "closed"}, failure)
        record = json.loads((instance.data / "push-failure.json").read_bytes())
        self.assertEqual((self.PATH, instance.op, None), (record["path"], record["operationId"], record["exchange"]))
        self.assertEqual(3, self.qga.count("guest-file-write"), "a lost chunk is never written twice")
        self.assertEqual(1, self.qga.count("guest-file-close"))
        self.assertFalse((instance.data / "push.jsonl").exists())

    def test_a_failing_close_never_hides_the_write_error_RED_replaced_GREEN(self):
        from agent_tools.tests import red_gate
        raw = random.Random(12).randbytes(32768 * 2)
        losses = {"guest-file-write": ValueError("guest_reply"), "guest-file-close": TimeoutError("collection-deadline")}
        self.qga.lose = lambda command, kind, ordinal: losses.get(command) if command != "guest-file-write" or ordinal == 2 else None
        source, unfixed = self.unfixed()
        if red_gate.red_required(self, source):
            with unfixed:
                # RED: the close's TimeoutError replaced the write's error, and neither was kept.
                self.assertIsNone(self.push(self.instance(), raw))
            self.qga.calls.clear()
        failure = self.push(self.instance(), raw)
        self.assertEqual(("guest-file-write", "ValueError", "guest_reply", 1, 32768, "failed:TimeoutError"),
                         tuple(failure[key] for key in ("command", "errorClass", "error", "chunk", "acknowledgedBytes", "close")))

    def test_a_close_alone_that_fails_is_the_push_failure(self):
        self.qga.lose = lambda command, kind, ordinal: TimeoutError() if command == "guest-file-close" else None
        failure = self.push(self.instance(), b"x" * 40000)
        self.assertEqual(("guest-file-close", "TimeoutError", 2, 40000, None, "failed:TimeoutError"),
                         tuple(failure[key] for key in ("command", "errorClass", "chunk", "acknowledgedBytes", "chunkBytes", "close")))

    def test_an_invalid_handle_is_never_closed_or_written(self):
        original = self.qga._guest_file_open
        self.qga._guest_file_open = lambda arguments: (original(arguments), 0)[1]
        failure = self.push(self.instance(), b"x")
        self.assertEqual(("guest-file-open", "ValueError", "guest_file_handle", "not-opened"),
                         tuple(failure[key] for key in ("command", "errorClass", "error", "close")))
        self.assertEqual(0, self.qga.count("guest-file-write") + self.qga.count("guest-file-close"))

    def test_a_staged_package_that_changed_is_named_as_the_artifact_read(self):
        instance = self.instance()
        raw = b"package " * 9000
        directory = self.work / "artifacts"
        directory.mkdir(mode=0o700)
        package = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        (directory / package["sha256"]).write_bytes(raw[:-1] + b"#")
        (directory / package["sha256"]).chmod(0o600)
        instance.plan = {**instance.plan, "artifactDirectory": str(directory)}
        with self.assertRaises(job.KnownFailure):
            instance.push_file(self.PATH, package)
        self.assertEqual(("artifact-read", "ValueError", "artifact_cache_changed", "closed"),
                         tuple(instance.push_failure[key] for key in ("command", "errorClass", "error", "close")))

    def test_a_receipt_past_its_bound_keeps_only_the_push_call_and_class(self):
        instance = self.instance()
        instance.push_failure = {"command": "guest-file-write", "errorClass": "ValueError", "error": None, "chunk": 0, "offset": 0,
                                 "acknowledgedBytes": 0, "chunkBytes": 1, "qgaClass": "GenericError", "qgaDesc": "d" * 160,
                                 "receivedBytes": 1, "sentinels": 1, "close": "closed"}
        probe = self.instance()
        probe.owns_data, probe.evidence = True, {"padding": ""}
        self.assertEqual(1, probe._finish(1, "guest_file_push_lost"))
        base = len((probe.data / "scenario-receipt.json").read_bytes())
        compact = {"command": "guest-file-write", "errorClass": "ValueError", "qgaClass": "GenericError"}
        room = len(',"push":' + json.dumps(compact, sort_keys=True, separators=(",", ":")))
        instance.owns_data = True
        instance.evidence = {"padding": "p" * (job.RECEIPT_BYTES - base - room)}  # The compact push fits, the full one does not.
        self.assertEqual(1, instance._finish(1, "guest_file_push_lost"))
        raw = (instance.data / "scenario-receipt.json").read_bytes()
        self.assertEqual(compact, json.loads(raw)["push"])
        self.assertLessEqual(len(raw), job.RECEIPT_BYTES)


class QgaExchangeFactsTests(unittest.TestCase):
    """A push diagnosis reads the wire bytes of its own exchange; a raw byte and QGA's JSON escape never look alike."""

    def test_the_ne2_reply_reads_as_the_error_after_the_sync_reply(self):
        received = b'\xff{"return":7}\n' + STRAY_REPLY + b"\n"
        facts = job.qga_exchange_facts(received, b'{"return":7}\n' + STRAY_REPLY + b"\n")
        self.assertEqual(("GenericError", "JSON parse error, stray '\\ufffd'", 1, ""),
                         (facts["qgaClass"], facts["qgaDesc"], facts["sentinels"], facts["beforeSentinel"]))

    def test_raw_bytes_and_escapes_stay_distinct(self):
        self.assertEqual("\\xff", job.escaped_bytes(b"\xff"))
        self.assertEqual("\\\\ufffd", job.escaped_bytes(b"\\ufffd"))
        self.assertEqual("\\xef\\xbf\\xbd", job.escaped_bytes("\ufffd".encode()))
        self.assertEqual(job.PUSH_TEXT_LIMIT, len(job.escaped_bytes(b"a" * 1000)))

    def test_bytes_before_the_sentinel_are_kept_apart(self):
        facts = job.qga_exchange_facts(b'{"return":{"count":32768}}\n\xff{"return":9}\n{"return":{}}\n', b'{"return":9}\n{"return":{}}\n')
        self.assertEqual(('{"return":{"count":32768}}\n', None, 1), (facts["beforeSentinel"], facts["qgaClass"], facts["sentinels"]))

    def test_unparsable_or_empty_wires_name_nothing(self):
        self.assertEqual({"receivedBytes": 0, "sentinels": 0, "beforeSentinel": None, "afterSentinel": "", "qgaClass": None, "qgaDesc": None},
                         job.qga_exchange_facts(b"", b""))
        self.assertIsNone(job.qga_exchange_facts(b"\xfe\xfe", b"\xfe{\n")["qgaClass"])


@unittest.skipUnless(os.name == "posix", "a Unix socket peer, as the VM host's qga.sock is")
class CanonicalCallBytesTests(unittest.TestCase):
    """Could the tool itself send QGA a stray byte? The canonical call() (windows_guest_input._REMOTE_RUNTIME, which
    guest_rpc_definitions renders into the job) against a socket peer that records every byte: each request is ASCII
    after its one leading 0xFF, whatever the chunk holds and wherever a chunk splits a UTF-8 sequence."""

    def setUp(self):
        from agent_tools import windows_guest_input
        source = windows_guest_input._REMOTE_RUNTIME
        tree = ast.parse(source)
        node = next(item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == "call")
        self.namespace = {"verify_peer": lambda client, sock: None}  # The peer-credential check is Linux SO_PEERCRED.
        exec("import base64,hashlib,json,os,re,secrets,socket,stat,sys,tempfile,gzip,time,select,struct\n"
             + ast.get_source_segment(source, node), self.namespace)
        directory = tempfile.mkdtemp(prefix="qga-", dir="/tmp")
        self.addCleanup(shutil.rmtree, directory, True)
        self.sock = os.path.join(directory, "s")
        self.wire = os.path.join(directory, "wire")
        self.partial = os.path.join(directory, "partial")
        for name, path in (("wire", self.wire), ("partial_wire", self.partial)):
            self.namespace[name] = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self.addCleanup(os.close, self.namespace[name])

    def serve(self, reply):
        """One connection: answer the sync, then the command with ``reply`` (bytes) or its own count."""
        import socket
        import threading
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(self.sock)
        server.listen(1)
        seen = bytearray()

        def run():
            connection, _ = server.accept()
            with connection:
                def line():
                    raw = bytearray()
                    while not raw.endswith(b"\n"):
                        part = connection.recv(65536)
                        if not part:
                            break
                        raw.extend(part)
                    seen.extend(raw)
                    return bytes(raw)
                sync = json.loads(line()[1:])
                connection.sendall(b"\xff" + json.dumps({"return": sync["arguments"]["id"]}).encode() + b"\n")
                request = json.loads(line())
                count = len(base64.b64decode(request["arguments"].get("buf-b64", "")))
                connection.sendall(reply if reply is not None else json.dumps({"return": {"count": count, "eof": False}}).encode() + b"\n")
            server.close()
        thread = threading.Thread(target=run)
        thread.start()
        self.addCleanup(thread.join, 5)
        return seen, thread

    def test_only_silence_before_the_write_allows_a_fresh_sync(self):
        """02b09a14, a4805b35 and a2f4bd75: zero received bytes and no write acknowledgement."""
        from agent_tools.windows_vm_deploy_remote import guest_rpc_definitions
        import struct
        for fault in ("silent", "twice", "partial", "eof", "id", "send", "reply", "guard", "log", "other", "expired"):
            with self.subTest(fault=fault):
                ns = dict(self.namespace)
                exec(guest_rpc_definitions(), ns)
                peers = [mock.Mock(), mock.Mock()]
                for peer in peers:
                    peer.getsockopt.return_value = struct.pack("3i", 11, os.geteuid(), os.getegid())
                guard = mock.Mock(side_effect=[None, ValueError() if fault == "guard" else None])
                ns.update(socket=mock.Mock(socket=mock.Mock(side_effect=peers)), QGA_PEER_PID=11, QGA_GUARD=guard,
                          secrets=mock.Mock(randbits=mock.Mock(side_effect=[17, 23])))
                def inputs(data):
                    return [bytes([b]) for b in data] + [TimeoutError()]
                first = b'\xff{"return":17}\n'
                peers[0].recv.side_effect = {"partial": inputs(b"\xff"), "eof": [b""], "id": inputs(b'\xff{"return":0}\n'),
                                             "send": inputs(first), "reply": inputs(first)}.get(fault, inputs(b""))
                if fault == "send":
                    peers[0].sendall.side_effect = [None, TimeoutError()]
                peers[1].recv.side_effect = inputs(b"" if fault == "twice" else b'\xff{"return":23}\n{"return":{"count":32768}}\n')
                lost = mock.Mock(side_effect=OSError() if fault == "log" else None)
                if fault == "expired":
                    ns["time"] = mock.Mock(monotonic=mock.Mock(return_value=0))
                    lost.side_effect = lambda sid: setattr(ns["time"].monotonic, "return_value", 21)
                call = ns["call"]
                opts = {"_sync_lost": lost} if "_sync_lost" in call.__code__.co_varnames else {}
                command = "guest-ping" if fault == "other" else "guest-file-write"
                args = {"handle": 7, "buf-b64": base64.b64encode(b"x" * 32768).decode()}
                if fault == "silent":
                    self.assertEqual({"count": 32768}, call(self.sock, command, args, **opts))
                    self.assertLessEqual(peers[0].settimeout.call_args.args[0], 5)
                else:
                    with self.assertRaises((OSError, ValueError)):
                        call(self.sock, command, args, **opts)
                self.assertEqual(2 if fault in ("silent", "twice", "guard") else 1, guard.call_count)
                self.assertEqual(ns["socket"].socket.call_count, sum(p.close.call_count for p in peers))
                self.assertEqual(int(fault in ("silent", "twice", "guard", "log", "expired")), lost.call_count)
                writes = [json.loads(c.args[0]) for p in peers for c in p.sendall.call_args_list if not c.args[0].startswith(b"\xff")]
                self.assertEqual([{"execute": command, "arguments": args}] if fault in ("silent", "send", "reply") else [], writes)

    def test_every_request_byte_is_ascii_after_its_one_sentinel(self):
        chunks = [bytes(range(256)) * 128, "é€😀".encode()[:-1], "😀".encode()[1:] + b"\xff\xfe\x00", b"\xef\xbf\xbd" * 3]
        for chunk in chunks:
            with self.subTest(chunk=chunk[:8]):
                if os.path.exists(self.sock):
                    os.unlink(self.sock)
                seen, thread = self.serve(None)
                value = self.namespace["call"](self.sock, "guest-file-write", {"handle": 7, "buf-b64": base64.b64encode(chunk).decode("ascii")})
                thread.join(5)
                self.assertEqual({"count": len(chunk), "eof": False}, value)
                self.assertEqual(1, seen.count(b"\xff"))
                self.assertTrue(seen.startswith(b"\xff"))
                self.assertTrue(all(byte < 0x80 for byte in seen[1:]), "nothing but ASCII follows the sentinel")

    def test_the_ne2_reply_raises_and_its_bytes_are_what_the_diagnosis_reads(self):
        seen, thread = self.serve(STRAY_REPLY + b"\n")
        with self.assertRaises(ValueError):
            self.namespace["call"](self.sock, "guest-file-write", {"handle": 7, "buf-b64": base64.b64encode(b"x" * 32768).decode("ascii")})
        thread.join(5)
        with open(self.partial, "rb") as stream:
            received = stream.read()
        with open(self.wire, "rb") as stream:
            lines = stream.read()
        facts = job.qga_exchange_facts(received, lines)
        self.assertEqual(("GenericError", "JSON parse error, stray '\\ufffd'", 1), (facts["qgaClass"], facts["qgaDesc"], facts["sentinels"]))
        self.assertTrue(received.endswith(STRAY_REPLY + b"\n"))


class DecodeTests(unittest.TestCase):
    @staticmethod
    def terminal(stdout):
        return {"exited": True, "exitcode": 0, "out-data": base64.b64encode(base64.b64encode(stdout)).decode()}

    def test_a_good_reply_decodes(self):
        self.assertEqual({"a": 1}, job.decode_stdout(self.terminal(gzip.compress(b'{"a":1}', mtime=0))))

    def test_undecodable_gzip_is_a_value_error_like_every_other_bad_reply(self):
        good = gzip.compress(b'{"a":1}' * 200, mtime=0)
        flipped = good[:len(good) // 2] + bytes([good[len(good) // 2] ^ 0xff]) + good[len(good) // 2 + 1:]
        for name, raw in (("not-gzip", b"not gzip"), ("truncated", good[:-6]), ("flipped", flipped), ("empty-member", good[:10])):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "guest_output_gzip"):
                job.decode_stdout(self.terminal(raw))


class PublisherFunctionOutputTests(unittest.TestCase):
    """A PowerShell function returns everything it does not capture.

    Natively (2026-11-08) the MSI reader's bare COM calls made its result a list, so a
    good package failed as publisher_msi_receipt:package_shape_list before msiexec.
    """

    def test_the_msi_reader_has_no_bare_method_call_statement(self):
        source = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        body = source[source.index("function Get-MsiProperties"):source.index("function Get-MsiRegistration")]
        self.assertEqual([], re.findall(r"(?:^|[;{])\s*(\$[A-Za-z]+\.[A-Za-z]+\()", body, re.M))


class RegistrationReaderTests(unittest.TestCase):
    """The ordinary user's per-user install must be visible to the SYSTEM reader.

    Natively (2026-11-08) msiexec registered vpn-control 2.2.16 per user, unmanaged, for
    the ordinary SID, and the reader that enumerated each context by that SID and named
    products by ProductName returned no row (installed_product_state:count_0). The reader
    now enumerates every user and context at once and reads InstalledProductName, as the
    natively proven installed-context reader in windows_tertiary_guest_stage does, and it
    counts a name it cannot read instead of dropping that product silently.
    """

    def body(self, source):
        return source[source.index("function Get-MsiRegistration"):source.index("function New-EvidenceZip")]

    def test_the_reader_enumerates_every_user_and_context_and_counts_unread_names(self):
        body = self.body((ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii"))
        self.assertIn('MsiEnumProductsExW(null,"S-1-1-0",7,', body)
        self.assertIn("'InstalledProductName'", body)
        self.assertIn("$unnamed=$unnamed+1", body)
        self.assertNotIn("return rc==0&&size<=1024?value.ToString():null", body)

    def test_each_row_carries_the_package_code_of_its_own_registration(self):
        # An update row's inputs bind the base and target registrations by package code, read where the row was found.
        # Natively (2026-11-09) SYSTEM's MsiGetProductInfoExW answered 1608 for PackageCode of the per-user install, while
        # installed properties read; the code is the revision number of the cached package LocalPackage names.
        body = self.body((ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii"))
        self.assertIn("packageCode=[VpnScenarioMsiRegistration]::PackageCode($product.Code,$product.Sid,$product.Context)", body)
        self.assertNotIn("'PackageCode'", body)
        self.assertIn('Info(code,user,context,"LocalPackage")', body)
        self.assertIn("MsiSummaryInfoGetPropertyW(handle,9,out type,out number,ref time,value,ref size)", body)
        self.assertIn("finally{MsiCloseHandle(handle);}", body)


class ClosedDoorTests(unittest.TestCase):
    OPERATION = "11111111-1111-4111-8111-111111111111"
    ROOT_PATH = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + OPERATION
    WORKSPACE = "C:\\ProgramData\\VpnControlOrdinaryTask-" + OPERATION
    OWNER = WORKSPACE + "\\windows_ordinary_task_owner.ps1"
    CHILD = WORKSPACE + "\\windows_scenario_qualification_child.ps1"

    def build(self):
        from agent_tools.tests.test_windows_ordinary_task import pin
        row = json.loads(json.dumps(driver.RECIPES["windows-ordinary-qualification"]))
        context = {"deploymentId": MACHINE, "ordinarySid": SID, "ordinarySessionId": 2, "profileRoot": PROFILE, "localAppData": PROFILE + "\\AppData\\Local",
                   "machineGuid": RAW_GUID.lower(), "bootIdentifier": BOOT_IDENTIFIER, "bootFileTimeUtc": FILETIME}
        owner_raw = (ROOT / "agent_tools/windows_ordinary_task_owner.ps1").read_bytes()
        owner = pin(self.OWNER, size=len(owner_raw), digest=hashlib.sha256(owner_raw).hexdigest())
        child = pin(self.CHILD, size=259, digest="1" * 64)
        engine = pin(job.POWERSHELL_PATH)
        directories = [pin(path, directory=True) for path in job.ancestors([self.WORKSPACE, self.ROOT_PATH, job.POWERSHELL_PATH])]
        directories += [pin(self.WORKSPACE, directory=True), pin(self.ROOT_PATH, directory=True)]
        common = planner.common_request(context, self.OPERATION, self.ROOT_PATH, [engine, owner, child], directories, [], row["rawStreamLimitBytes"])
        request = planner.bootstrap_request(common, "qualification", qualificationSourcePath=self.CHILD, qualificationArguments=["-Value", "scenario-ok"])
        raw = planner.data(request)
        request_pin = pin(self.ROOT_PATH + "\\bootstrap-request.json", size=len(raw), digest=hashlib.sha256(raw).hexdigest())
        task = planner.render_task(request, owner, request_pin)
        expected = {"operationId": self.OPERATION, "operationRoot": self.ROOT_PATH, "context": dict(context),
                    "files": {item["path"]: item["sha256"] for item in (engine, owner, child)},
                    "directories": [item["path"] for item in directories], "owner": self.OWNER, "ownerSha256": owner["sha256"],
                    "requestSha256": request_pin["sha256"], "bootstrapTrees": [], "pythonRuntime": None, "worker": None,
                    "installedRoot": PROFILE + "\\AppData\\Local\\vpn-control",
                    "bootstrap": job.bootstrap_inputs(row, job.layout(self.OPERATION, context, row))}
        self.assertEqual(self.CHILD, expected["bootstrap"]["qualificationSourcePath"])
        return row, request, task, expected

    def test_the_built_requests_pass(self):
        row, request, task, expected = self.build()
        job.assert_closed(row, {"worker": None, "bootstrap": request}, expected)
        job.assert_closed(row, {"worker": None, "bootstrap": request, "task": task}, expected)

    def test_assert_closed_refuses_mutated_requests(self):
        def request_change(change):
            def apply(row, request, task, expected):
                change(request)
            return apply

        def task_change(change):
            def apply(row, request, task, expected):
                change(task)
            return apply
        cases = {
            "free-arguments": request_change(lambda r: r["bootstrap"].update(qualificationArguments=["-Value", "other"])),
            "extra-argument": request_change(lambda r: r["bootstrap"]["qualificationArguments"].append("-Extra")),
            "other-source": request_change(lambda r: r["bootstrap"].update(qualificationSourcePath=self.OWNER)),
            "other-mode": request_change(lambda r: r["bootstrap"].update(mode="python-install")),
            "worker-argv": request_change(lambda r: r["bootstrap"].update(qualificationArgv=["cmd.exe"])),
            "cases-path": request_change(lambda r: r.update(casesPath=self.CHILD)),
            "worker-action": request_change(lambda r: r.update(action="qualification")),
            "python-runtime": request_change(lambda r: r.update(pythonRuntime={})),
            "extra-file-pin": request_change(lambda r: r["filePins"].append(dict(r["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
            "changed-file-hash": request_change(lambda r: r["filePins"][1].update(sha256="2" * 64)),
            "extra-directory": request_change(lambda r: r["directoryPins"].append(dict(r["directoryPins"][0], path="C:\\Other"))),
            "tree": request_change(lambda r: r["treePins"].append({"role": "installed-app", "root": "C:\\App", "files": []})),
            "other-operation": request_change(lambda r: r.update(operationId=str(uuid.uuid4()))),
            "other-root": request_change(lambda r: r.update(operationRoot=PROFILE + "\\AppData\\Local\\Other")),
            "other-limit": request_change(lambda r: r.update(rawStreamLimitBytes=64 * 1024 * 1024)),
            "other-context": request_change(lambda r: r["context"].update(ordinarySessionId=9)),
            "worker-request": lambda row, request, task, expected: expected.update(_worker=True),
            "task-name": task_change(lambda t: t.update(taskName="Other")),
            "task-allowed": task_change(lambda t: t.update(nativeActionAllowed=True)),
            "task-argv": task_change(lambda t: t["argv"].__setitem__(6, self.CHILD)),
            "task-exe": task_change(lambda t: t["argv"].__setitem__(0, "C:\\Windows\\System32\\cmd.exe")),
            "task-user": task_change(lambda t: t["policyExpected"].update(UserId="S-1-5-18")),
            "task-request": task_change(lambda t: t.update(requestSha256="3" * 64)),
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                row, request, task, expected = self.build()
                change(row, request, task, expected)
                worker = {"action": "windows-public-update"} if "_worker" in expected else None
                requests = {"worker": worker, "bootstrap": request, "task": task}
                with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                    job.assert_closed(row, requests, expected)

    def test_evidence_regex_refuses_activation_port(self):
        pattern = re.compile(job.EVIDENCE_NAME)
        for name in ("task-event-000000-submission-intent.json", "event-000012-update-ready.json", "child-3.stdout.raw", "task-child.stdout.raw",
                     "task-child.stderr.raw", "owner-parked.json", "task-owner-parked.json", "python-install.log", "python-install_000_core.log", "msi-install.log",
                     "msi-uninstall.log"):
            self.assertIsNotNone(pattern.fullmatch(name), name)
        for name in ("activation.port", "workspace\\activation.port", "event-1\\activation.port", "child-activation.port", "task-event-1.json.port",
                     "bootstrap-request.json", "worker-request.json", "secret.key", "../event-1.json", "event-1/activation.port", "windows_ordinary_task_owner.ps1", "",
                     "package.msi", "msi-repair.log", "workspace"):
            self.assertIsNone(pattern.fullmatch(name), name)

    def test_the_guest_program_uses_exactly_the_tested_evidence_names(self):
        template = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        self.assertEqual(1, template.count("$allowed='\\A@@EVIDENCE_NAME@@\\z'"))
        self.assertNotIn("-Recurse", template)
        self.assertNotIn("'", job.EVIDENCE_NAME)

    def test_templates_write_only_under_the_operation_roots_and_refuse_other_actions(self):
        publisher = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        run = (ROOT / "agent_tools/windows_scenario_system_run.ps1.template").read_text(encoding="ascii")
        self.assertIn("throw 'PUB_ACTION'", publisher)
        self.assertEqual(2, publisher.count("Assert-OwnedPath $target.path"))
        self.assertIn("@('qualification','python-install','python-worker') -ccontains $m.mode", run)
        for forbidden in ("Stop-Process", "Stop-ScheduledTask", "Remove-Item", ".Terminate(", ".Kill(", "shutdown.exe", "Start-Process", "RunLevel>Highest", "Park-"):
            self.assertNotIn(forbidden, publisher + run, forbidden)
        self.assertNotIn("WaitForExit()", run.split("if($end -ceq 'exited'")[0], "the wait loop keeps polling")
        self.assertNotIn("Guard-Full", run[run.index("while($null -eq $end){"):run.index("if($end -ceq 'exited'")], "no full guard in the wait loop")

    @staticmethod
    def run_template():
        return (ROOT / "agent_tools/windows_scenario_system_run.ps1.template").read_text(encoding="ascii")

    def test_the_run_leaves_its_result_create_only_before_its_closing_and_reply(self):
        # Natively (906a0bb7) the run's reply did not decode and nothing in the guest held what the run had found.
        run = self.run_template()
        write = run.index("'" + RUN_RESULT_LEAF + "'")
        self.assertLess(run.index("foreach($p in $script:P.pins){try{"), write, "after the body's try and catch: $r is final")
        self.assertLess(write, run.index("[Console]::WriteLine(($r|ConvertTo-Json -Depth 8 -Compress))"), "before the closing and the reply")
        line = run[run.rindex("\n", 0, write) + 1:run.index("\n", write)]
        self.assertTrue(line.startswith("try{") and line.endswith("}catch{}"), "a failed write never changes the reply")
        for part in ("[IO.FileMode]::CreateNew", "runPid=$PID", "run=$r", "schemaVersion=1;operationId=$m.operationId",
                     "(Join-Path $m.workspace ", "$runFile.Flush($true)", "-Depth 8 -Compress"):
            self.assertIn(part, line)
        self.assertEqual(1, run.count(RUN_RESULT_LEAF))

    def test_the_status_file_passes_a_real_null_as_the_replace_backup(self):
        # PowerShell turns $null into '' for a .NET string parameter, and File.Replace refuses ''.
        run = self.run_template()
        self.assertIn("[IO.File]::Replace($temporary,$path,[NullString]::Value)", run)
        self.assertNotIn("Replace($temporary,$path,$null)", run)

    def test_a_script_module_cmdlet_gets_its_own_stop_preference(self):
        # Get-ScheduledTask is a CDXML function: the program's Stop preference does not reach it, and any stderr makes the reply unreadable.
        self.assertIn("Get-ScheduledTask -TaskPath '\\' -TaskName $name -ErrorAction Stop", self.run_template())

    def test_an_owner_that_exits_during_its_identity_reads_stays_a_known_outcome(self):
        run = self.run_template()
        identity = run[run.index("$birth=([OrdinaryNativeFacts]::Birth($parent.Handle))"):run.index("try{$running.Refresh()")]
        self.assertLess(identity.index("try{$image=[string]$parent.Path}catch{"), identity.index("if(-not $parent.HasExited){"), "the image is read first, then the process is proven alive")
        self.assertLess(identity.index("if(-not $parent.HasExited){"), identity.index("N ($image -ieq"), "a wrong image stops only a live process")
        self.assertLess(identity.index("N ($image -ieq"), identity.index("Get-CimInstance"))
        self.assertIn("try{$cim=Get-CimInstance Win32_Process -Filter ('ProcessId='+$parent.Id) -OperationTimeoutSec 5", identity)
        self.assertIn("}catch{$line=''}", identity, "a missed read leaves the command line unmatched, a known failure")
        self.assertEqual(2, identity.count("'RUN_OWNER_IDENTITY'"), "birth, then image")

    def test_the_task_is_deleted_only_after_nothing_can_be_left_running(self):
        run = self.run_template()
        closing = run[run.index("if($end -ceq 'exited' -or $end -ceq 'ended'){"):run.index("}else{\n  # A parked owner or a passed row deadline")]
        delete = closing.index("$folder.DeleteTask($name,0)")
        self.assertLess(closing.index("if($end -ceq 'ended'){N ((Count-OperationProcesses) -eq 0) 'RUN_OPERATION_PROCESS_ALIVE'}"), delete)
        self.assertLess(closing.index("N ($rows.Count -eq 0 -or $null -ne $terminal -or $refused) 'RUN_CHILD_OUTCOME_UNKNOWN'"), delete)
        self.assertIn("if($value.kind -ceq 'refused-before-native-start'){$refused=$true}", closing)
        census = run[run.index("function Count-OperationProcesses"):run.index("$r=$null\ntry{")]
        self.assertIn(".Contains($m.operationId)", census)
        self.assertIn("Get-CimInstance Win32_Process", census)

    def test_a_refused_launch_never_follows_a_consumed_launch(self):
        run = self.run_template()
        self.assertLess(run.index("$script:P.launchConsumed=$true"), run.index("$running=$registered.Run($null)"))
        self.assertIn("state=$(if($unknown){'post-launch-unknown'}else{'refused-before-launch'})", run)


class HereStringTests(unittest.TestCase):
    """The quote-layer reader a host without PowerShell checks rendered programs with: what it finds and what it refuses."""

    def test_here_strings_are_found_past_quoted_strings_and_comments(self):
        source = "\n".join((
            "$a='it''s quoted';$b='@@PATH@@'",  # A quoted string that ends in @' opens nothing.
            " # the task's comment may hold an apostrophe",
            "$c=\"a `\" kept and $(Join-Path \"x)\" 'y') done\";$d=1 # and so may the last one's",
            "Add-Type -TypeDefinition @'",
            "public static class One {}",
            "\"@ belongs to the other kind",
            "'@ -ReferencedAssemblies @('System')",
            "$e=@\"  ",
            "'@ is text in this one",
            "\"@",
            "$f=@'",
            "'@",
            ""))
        self.assertEqual([(4, 7, "public static class One {}\n\"@ belongs to the other kind"), (8, 10, "'@ is text in this one"), (11, 12, "")],
                         here_strings(source))

    def test_a_here_string_wrapped_in_one_of_its_own_kind_is_refused_where_powershell_stopped(self):
        # Run 42656925414, in small: the inner terminator ends the outer here-string, and PowerShell stops at what follows it.
        source = "\n".join((
            ". ([scriptblock]::Create(@'",
            "function Add-ObserverType {",
            " Add-Type -TypeDefinition @'",
            "public static class VpnScenarioObserver {}",
            "'@ -ReferencedAssemblies @('System','System.Core')",
            "}",
            "'@))",
            ""))
        with self.assertRaisesRegex(ValueError, r"\Ahere_string_terminator_outside:line 7:the one opened at line 1 ended at line 5\Z"):
            here_strings(source)

    def test_what_is_left_open_or_misplaced_is_refused_with_its_line(self):
        for source, refusal in (("$a=1\n$b=@'\nbody\n", "here_string_open:line 2"),
                                ("$b=@'\nbody\n '@\n", "here_string_open:line 1"),  # A terminator begins its line.
                                ("$b=@' text\n'@\n", "here_string_header_text:line 1"),
                                ("$a=1\n'@\n", "here_string_terminator_outside:line 2:none was open before it"),
                                ("\n$a='open\n$b=2\n", "string_open:line 2"),
                                ("$a=\"open\n", "string_open:line 1"),
                                ("$a=\"x $(Get-Item 'y'\n", "string_open:line 1"),
                                ("$a=1 <# open\n", "comment_open:line 1")):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, r"\A" + re.escape(refusal) + r"\Z"):
                here_strings(source)

    def test_only_a_type_definition_counts_as_a_here_string_of_a_rendered_program(self):
        program = ("Add-Type -TypeDefinition @'\nusing System;\npublic static class One {\n public sealed class Nested {}\n}\n"
                   "public sealed class Two {}\n'@ -ReferencedAssemblies @('System','System.Core')\n $x=1\n Add-Type -TypeDefinition @'\n'@\n")
        self.assertEqual([["One", "Two"], []], compiled_types(program))
        for other in ("$text=@'\npublic static class One {}\n'@\n", program.replace(" -ReferencedAssemblies @('System','System.Core')", "|Out-Null")):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, r"\Ahere_string_not_a_type_definition:line 1\Z"):
                compiled_types(other)


class SourceTests(Base):
    def job_with_context(self, **changes):
        plan = self.plan(**changes)
        self.addCleanup(self.forget_modules, plan["operationId"])
        instance = job.Job(self.rt, plan, self.files)
        instance.prepare()
        instance.stage_context()
        return instance

    def rendered(self):
        """Every guest program of the row at its largest declared input."""
        instance = self.job_with_context()
        pin = self.qga._pin("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        directories = [dict(self.qga._pin("C:\\" + "d" * 40 + str(number), directory=True)) for number in range(64)]
        instance.directory_pins = directories
        sources = {}
        original = instance.guest_program

        def capture(label, source, **options):
            sources[label] = source
            raise job.Unknown("captured")
        instance.guest_program = capture
        target = {"role": "r", "path": instance.workspace + "\\" + "f" * 64 + ".py", "bytes": 1, "sha256": "0" * 64, "kind": "data"}
        folders = job.update_subfolders(instance.op, {"update": {"collectorStages": ["before-install", "terminal-actors"]}})
        fixture = instance.workspace + "\\mcp-update-fixture-" + job.fixture_id(instance.op)
        for action, label, fields in (("initialize", "initialize", {"existingDirectories": job.ancestors([instance.workspace, instance.operation_root, job.POWERSHELL_PATH]), "subfolders": []}),
                                      ("initialize", "initialize-update", {"existingDirectories": job.ancestors([instance.workspace, instance.operation_root, job.POWERSHELL_PATH]),
                                                                           "subfolders": [name for name, rights in folders if rights == "0x1200a9"],
                                                                           "privateSubfolders": [name for name, rights in folders if rights == "FA"]}),
                                      ("initialize", "initialize-document", {"existingDirectories": job.ancestors([instance.workspace, instance.operation_root, job.POWERSHELL_PATH]),
                                                                             "subfolders": [], "rootSubfolders": [job.DOCUMENT_TEMP]}),
                                      ("document-input", "document-input", {}),
                                      ("principal-probe", "principal-probe", {"probeSource": document_native.principal_refusal_powershell(
                                          instance.operation_root + "\\workspace\\activation.port", SID, job.LOCAL_SERVICE, 0)}),
                                      ("seal-readonly", "seal-readonly", {"sealPath": fixture + "\\content\\packages\\target\\vpn-control-" + "9" * 40 + ".msi"}),
                                      ("fixture-tls", "fixture-tls", {}),
                                      ("collector-observe", "collector-observe", {"childStdoutLabels": ["one-public-update-install"], "readDisposition": True,
                                                                                  "productWorkspace": instance.workspace + "\\product-workspace"}),
                                      ("endpoints", "endpoints", {"targets": [dict(target, role="r" + str(i)) for i in range(job.FILE_BATCH)]}),
                                      ("verify", "verify", {"targets": [dict(target, role="r" + str(i), endpointPin=pin) for i in range(job.FILE_BATCH)]}),
                                      ("read-pins", "read-pins", {"readPaths": ["C:\\Python\\Lib\\" + "x" * 60 + str(i) + ".py" for i in range(job.READ_PIN_BATCH)]}),
                                      ("read-directories", "read-directories", {"readDirectories": [PYTHON_ROOT + "\\Lib\\" + "x" * 60 + str(i) for i in range(job.DIRECTORY_BATCH)]}),
                                      ("list-tree", "list-tree", {"treeRoot": PYTHON_ROOT}),
                                      ("installer-signer", "installer-signer", {"installerPath": instance.workspace + "\\python-3.13.15-amd64.exe"}),
                                      ("msi-properties", "msi-properties", {"packagePath": instance.workspace + "\\package.msi"}),
                                      ("msi-registration", "msi-registration", {"productName": "vpn-control"}),
                                      ("runtime-extract", "runtime-extract", {"installedRoot": INSTALLED_ROOT, "runtimePath": instance.workspace + "\\sing-box.exe",
                                                                              "jarPaths": [INSTALLED_ROOT + "\\app\\" + "j" * 60 + str(i) + ".jar" for i in range(400)]}),
                                      ("evidence-zip", "evidence", {"evidenceNumber": 1})):
            try:
                instance._publisher(label, action, **fields)
            except job.Unknown:
                pass
        instance.guest_program = original
        context_program = self.qga.programs[0][1]
        instance.rendered_task = {"policyValidatorPowerShell": planner.task_policy_powershell(
            {"UserId": SID, "LogonType": "InteractiveToken", "ExecutionTimeLimit": "PT0S", "MultipleInstancesPolicy": "IgnoreNew", "WorkingDirectory": instance.operation_root,
             "Command": job.POWERSHELL_PATH, "Arguments": "-NoProfile " + "a" * 2000})}
        run = instance._system_run_source({"schemaVersion": 1, "operationId": instance.op, "mode": "qualification", "scenarioId": instance.plan["scenarioId"], "context": instance.context,
                                           "workspace": instance.workspace, "taskName": "t", "taskRequestPin": pin, "taskArguments": "a" * 2000, "deadlineSeconds": 300, "taskXml": "<Task>" + "x" * 8000 + "</Task>"})
        return {"context": context_program, **sources, "run": run}

    def test_sources_are_ascii_and_within_the_largest_proven_bound(self):
        sources = self.rendered()
        self.assertEqual({"context", "initialize", "initialize-update", "initialize-document", "seal-readonly", "fixture-tls", "collector-observe",
                          "document-input", "principal-probe", "endpoints", "verify", "read-pins",
                          "read-directories", "list-tree", "installer-signer", "msi-properties", "msi-registration", "runtime-extract", "evidence", "run"},
                         set(sources))
        for name, source in sources.items():
            with self.subTest(name=name):
                raw = job.check_source(source)
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
                self.assertLessEqual(len(raw), 79183)
                self.assertNotIn("@@", source)
                self.assertIn("$protocolResult= & {", source)
        self.assertIn("-gt 24576", sources["endpoints"])
        self.assertIn("-gt 65536", sources["read-pins"])
        self.assertIn("-gt 65536", sources["read-directories"])
        self.assertIn("-gt 65536", sources["list-tree"])
        self.assertIn("-gt 24576", sources["msi-registration"])
        self.assertIn("-gt 24576", sources["runtime-extract"])
        run = sources["run"]
        self.assertLess(run.index("'" + RUN_RESULT_LEAF + "'"), run.index("$bootstrapClosing=Read-ProgramBootstrap"),
                        "the result is durable before the boot-bound closing can throw")

    @unittest.skipUnless(POWERSHELL, "PowerShell parser unavailable; hosted Windows and Linux runners have one")
    def test_every_rendered_source_parses(self):
        with tempfile.TemporaryDirectory(prefix="scenario-sources-") as directory:
            for name, source in self.rendered().items():
                path = Path(directory) / (name + ".ps1")
                path.write_text(source, encoding="ascii")
                script = ("$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile('" + str(path).replace("'", "''")
                          + "',[ref]$tokens,[ref]$errors);if(@($errors).Count){$errors|ForEach-Object {[Console]::Error.WriteLine($_.Message)};exit 9}")
                result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
                self.assertEqual(0, result.returncode, name + ": " + result.stderr.decode("utf-8", "replace"))

    def test_every_rendered_source_keeps_its_here_strings_whole(self):
        # What a host without PowerShell can prove of the same programs: every here-string opens and closes where
        # PowerShell would read it, and each is the type definition its program means to compile, in order.
        boot, native = ["VpnArtifactToken"], ["OrdinaryNativeFacts"]
        publisher = [boot, native, ["VpnCreateArtifactDirectory"], ["VpnPublisherFile"], ["VpnScenarioMsiRegistration"], ["VpnScenarioObserver"]]
        expected = {"context": [["SessionFacts"], native], "run": [boot, native]}
        sources = self.rendered()
        self.assertLessEqual({"context", "run", "msi-registration", "principal-probe", "collector-observe"}, set(sources))
        for name, source in sources.items():
            with self.subTest(name=name):
                self.assertEqual(expected.get(name, publisher), compiled_types(source))

    @unittest.skipUnless(POWERSHELL, "PowerShell unavailable; hosted Windows and Linux runners have one")
    def test_the_status_file_is_really_replaced_on_every_poll(self):
        template = (ROOT / "agent_tools/windows_scenario_system_run.ps1.template").read_text(encoding="ascii")
        body = template[template.index("function Write-Status("):template.index("function Read-FirstEvent(")]
        with tempfile.TemporaryDirectory(prefix="scenario-status-") as directory:
            script = Path(directory) / "write-status.ps1"
            script.write_text("$ErrorActionPreference='Stop';$m=[pscustomobject]@{workspace='" + directory.replace("'", "''") + "'}\n" + body
                              + "foreach($number in 1,2,3){Write-Status ([ordered]@{poll=$number})}\n", encoding="ascii")
            result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
            self.assertEqual(0, result.returncode, result.stderr.decode("utf-8", "replace"))
            self.assertEqual(3, json.loads((Path(directory) / "scenario-status.json").read_text())["poll"])
            self.assertFalse((Path(directory) / "scenario-status.json.new").exists())

    def test_the_parser_of_the_guest_goes_first(self):
        found = {"powershell.exe": "C:\\ps51\\powershell.exe", "pwsh": "C:\\ps7\\pwsh.exe"}
        self.assertEqual("C:\\ps51\\powershell.exe", powershell_binary(found.get))
        self.assertEqual("/usr/bin/pwsh", powershell_binary({"pwsh": "/usr/bin/pwsh"}.get))
        self.assertIsNone(powershell_binary({}.get))

    def test_templates_and_child_are_exact_ascii_and_kept_out_of_line_ending_conversion(self):
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        for name in ("windows_scenario_publisher.ps1.template", "windows_scenario_system_run.ps1.template", "windows_scenario_qualification_child.ps1"):
            self.assertIn("/agent_tools/" + name + " -text", attributes)
            raw = (ROOT / "agent_tools" / name).read_bytes()
            self.assertNotIn(b"\r", raw)
        for name in ("windows_scenario_publisher.ps1.template", "windows_scenario_system_run.ps1.template"):
            (ROOT / "agent_tools" / name).read_bytes().decode("ascii")
        child = (ROOT / "agent_tools/windows_scenario_qualification_child.ps1").read_bytes()
        self.assertEqual(259, len(child))
        self.assertTrue(child.startswith(b"\xef\xbb\xbf"))
        self.assertEqual("220abad9c02a9e86460980e2f7045cb65671746ccc7a8fd8d099b008009a87f9", hashlib.sha256(child).hexdigest())

    def test_native_slices_come_from_the_current_owner(self):
        owner = (ROOT / "agent_tools/windows_ordinary_task_owner.ps1").read_bytes()
        parts = job.fragments(owner, emitter)
        text = owner.decode("utf-8-sig")
        self.assertIn(parts["NATIVE"].split("public sealed class")[0].rstrip().rsplit("\n'@", 1)[0], text)
        self.assertNotIn("RetainedRawPump", parts["NATIVE"])
        self.assertIn(parts["ASSERTIONS"], text)
        self.assertIn("PinIdentity", parts["ASSERTIONS"])
        self.assertEqual({"NATIVE", "ASSERTIONS", "READONLY", "CREATE_DIRECTORY"}, set(parts))
        self.assertIn("public static class VpnPublisherFile {", parts["READONLY"])
        self.assertNotIn("public static string Identity(", parts["READONLY"])

    def test_publisher_replies_fit_their_bounds_after_compression(self):
        def pin(number):
            rng = random.Random(number)
            return {"path": "C:\\Users\\recovery\\AppData\\Local\\Programs\\Python\\Lib\\pkg%03d\\module_%04d.py" % (number % 40, number),
                    "nativeIdentity": {"attributes": 32, "volumeSerial": 123456789, "fileIndex": rng.getrandbits(60), "sizeBytes": rng.getrandbits(20), "links": 1,
                                       "creationFileTime": str(134000000000000000 + rng.getrandbits(40)), "lastWriteFileTime": str(134000000000000000 + rng.getrandbits(40))},
                    "security": {"ownerSid": "S-1-5-18", "sddl": "O:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + SID + ")"},
                    "sha256": hashlib.sha256(str(number).encode()).hexdigest()}

        def encoded(rows):
            return len(base64.b64encode(gzip.compress(json.dumps({"filePins": rows}, separators=(",", ":")).encode())))
        self.assertLessEqual(encoded([pin(i) for i in range(job.FILE_BATCH)]), job.PUBLISHER_OUTPUT_BYTES)
        self.assertLessEqual(encoded([pin(i) for i in range(job.READ_PIN_BATCH)]), job.MAX_STDOUT_BYTES)

        def directory(number):
            rng = random.Random(number)
            return {"path": PYTHON_ROOT + "\\Lib\\site\\pkg%04d" % number,
                    "nativeIdentity": {"attributes": 16, "volumeSerial": 123456789, "fileIndex": rng.getrandbits(60)},
                    "security": {"ownerSid": SID, "sddl": "O:" + SID + "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;" + SID + ")"}}
        self.assertLessEqual(len(base64.b64encode(gzip.compress(json.dumps({"directoryPins": [directory(i) for i in range(job.DIRECTORY_BATCH)]}).encode()))),
                             job.MAX_STDOUT_BYTES)
        names = ["Lib/%s/module_%04d.py" % (["encodings", "email", "asyncio", "json", "tkinter", "idlelib"][i % 6], i) for i in range(job.TREE_FILE_LIMIT)]
        listing = {"listing": {"present": True, "files": names, "directories": ["Lib/d%03d" % i for i in range(300)]}}
        self.assertLessEqual(len(base64.b64encode(gzip.compress(json.dumps(listing).encode()))), job.MAX_STDOUT_BYTES)

    def test_the_planner_pins_the_installer_the_owner_script_pins(self):
        owner = (ROOT / "agent_tools/windows_ordinary_task_owner.ps1").read_text(encoding="utf-8-sig")
        self.assertIn("record.sha256 -cne '" + planner.PYTHON_INSTALLER_SHA256 + "'", owner)
        self.assertIn("stream.Length -ne " + str(planner.PYTHON_INSTALLER_BYTES) + ")", owner)


class FamilyBase(Base):
    """The first family on one fake VM: setup rows, then product rows that name what setup left."""

    def setUp(self):
        super().setUp()
        self.artifacts = self.work / "home/.cache/vpn-control-windows-scenarios/artifacts"
        self.artifacts.mkdir(parents=True, mode=0o700)
        self.msi = random.Random(3).randbytes(job.CHUNK_BYTES * 3 + 5)
        self.packages = {}
        for role, raw in (("basePackage", self.msi), ("targetPackage", self.msi), ("pythonInstaller", random.Random(4).randbytes(40000))):
            digest = hashlib.sha256(raw).hexdigest()
            (self.artifacts / digest).write_bytes(raw)
            (self.artifacts / digest).chmod(0o600)
            self.packages[role] = {"sha256": digest, "bytes": len(raw)}
        # The planner pins the real installer's bytes; this synthetic installer stands in for them in the job's own planner.
        original = job.Job._load
        installer = self.packages["pythonInstaller"]

        def load(instance, name):
            module = original(instance, name)
            if name == "windows_ordinary_task":
                module.PYTHON_INSTALLER_SHA256, module.PYTHON_INSTALLER_BYTES = installer["sha256"], installer["bytes"]
            return module
        patcher = mock.patch.object(job.Job, "_load", load)
        patcher.start()
        self.addCleanup(patcher.stop)

    def family_plan(self, scenario, *, prior=None, operation=None, stop=None, clean_start=False):
        row = json.loads(json.dumps(driver.RECIPES[scenario]))
        keys = [key for key in row["artifactKeys"] if key in driver.PACKAGE_KINDS]
        product = {"sourceSha": "a" * 40, "productVersion": VERSION} if "scenarioInput" in row["artifactKeys"] else None
        return self.plan(operation, scenarioId=scenario, row=row, artifactDirectory=str(self.artifacts),
                         packages={key: self.packages[key] for key in keys}, product=product,
                         prior={} if prior is None else {"install": prior}, stopAfter=stop,
                         **({"cleanStart": True} if clean_start else {}))

    def run_family(self, scenario, **options):
        plan = self.family_plan(scenario, **options)
        self.addCleanup(self.forget_modules, plan["operationId"])
        start = len(self.qga.programs)
        code = job.run_job(self.rt, plan, self.files)
        return plan, code, self.receipt(plan), [kind for kind, _ in self.qga.programs[start:]]

    def install_base(self):
        plan, code, receipt, _ = self.run_family("windows-msi-base-install")
        self.assertEqual((0, None), (code, receipt["failure"]))
        return plan["operationId"], receipt

    def pins_under(self, request, root):
        return [pin["path"] for pin in request["filePins"] + request["directoryPins"]
                if pin["path"] == root or pin["path"].startswith(root + "\\")]


class PublisherReceiptCheckTests(FamilyBase):
    """A publisher reply that fails a receipt check names that check, only by a finite code."""

    def test_each_failed_package_check_is_named(self):
        def pin(reply):
            return reply["package"]["filePin"]
        cases = (
            ("array", lambda reply: reply.update(package=[{"note": "stray output"}, reply["package"]]), "package_shape_list"),
            ("properties", lambda reply: reply["package"].update(properties=["ProductCode"]), "properties_shape_list"),
            ("links", lambda reply: pin(reply)["nativeIdentity"].update(links=2), "pin_single-link-file-digest"),
            ("path", lambda reply: pin(reply).update(path=pin(reply)["path"] + "x"), "held_path"),
            ("hash", lambda reply: pin(reply).update(sha256="0" * 64), "held_sha256"),
            ("size", lambda reply: pin(reply)["nativeIdentity"].update(sizeBytes=1), "held_size"),
            ("state", lambda reply: reply.update(state="ordinary-other"), "state"),
            ("keys", lambda reply: reply.update(extra=True), "keys"),
        )
        for name, change, check in cases:
            with self.subTest(name=name):
                self.qga.reply_changes = {"msi-properties": change}
                plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
                self.assertEqual((1, "publisher_msi_receipt:" + check), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)

    def test_a_signer_reply_names_its_check_too(self):
        del self.qga.trees[PYTHON_ROOT]
        self.qga.reply_changes = {"installer-signer": lambda reply: reply.update(signer=[reply["signer"]])}
        plan, code, receipt, kinds = self.run_family("windows-python-install")
        self.assertEqual((1, "publisher_signer_receipt:signer_shape_list"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_guest_text_never_becomes_the_check_name(self):
        self.assertEqual("ValueError", job.Job._receipt_check(ValueError("C:\\Users\\someone\\package.msi is locked")))
        self.assertEqual("TypeError", job.Job._receipt_check(TypeError("unhashable type: 'dict'")))
        self.assertEqual("KeyError", job.Job._receipt_check(KeyError("properties")))
        self.assertEqual("held_size", job.Job._receipt_check(ValueError("held_size")))


class FamilyJobTests(FamilyBase):
    def test_the_family_runs_in_order_on_one_vm(self):
        del self.qga.trees[PYTHON_ROOT]
        plan, code, receipt, kinds = self.run_family("windows-python-install")
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual(["context", "initialize", "endpoints", "verify", "read-pins", "list-tree", "installer-signer", "endpoints", "verify",
                          "system-run", "list-tree", "evidence-zip"], kinds)
        self.assertEqual({"files": 8, "directories": 4}, receipt["python"])
        bootstrap = self.qga.requests_seen[-1]["bootstrap"]["bootstrap"]
        workspace = job.WORKSPACE_PREFIX + plan["operationId"]
        self.assertEqual({"mode": "python-install", "pythonInstallerPath": workspace + "\\python-3.13.15-amd64.exe", "pythonTargetDir": PYTHON_ROOT,
                          "pythonLogPath": PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"] + "\\python-install.log",
                          "pythonInstallerSignerCertificateSha256": "c" * 64}, bootstrap)

        install, receipt = self.install_base()
        tree = receipt["installed"].pop("treeSha256")
        self.assertRegex(tree, "[0-9a-f]{64}")
        self.assertEqual({"packageSha256": self.packages["basePackage"]["sha256"], "productCode": NEW_CODE, "productVersion": VERSION, "treeFiles": 4,
                          "packageCode": PACKAGE_CODE},
                         receipt["installed"])
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"], "setup never claims an installed package")
        seen = self.qga.requests_seen[-1]
        self.assertEqual("msi-install", seen["worker"]["action"])
        self.assertIn(job.MSIEXEC_PATH, {pin["path"] for pin in seen["worker"]["filePins"]})
        self.assertNotIn(job.MSIEXEC_PATH, {pin["path"] for pin in seen["bootstrap"]["filePins"]})
        self.assertEqual([], self.pins_under(seen["bootstrap"], INSTALLED_ROOT))

        for scenario in ("windows-packaged-cli-smoke", "windows-disconnected-cli-config", "windows-streaming-client-interrupt",
                         "windows-disconnected-cli-config.ssh-import-routing"):
            with self.subTest(scenario=scenario):
                plan, code, receipt, kinds = self.run_family(scenario, prior=install)
                self.assertEqual((0, None), (code, receipt["failure"]))
                self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
                self.assertEqual(tree, receipt["installed"]["treeSha256"])
                self.assertNotIn("list-tree", kinds[kinds.index("system-run"):], "a product row installs nothing")
                seen = self.qga.requests_seen[-1]
                self.assertEqual([], self.pins_under(seen["bootstrap"], INSTALLED_ROOT), "installed pins live only in the worker request")
                self.assertEqual(["installed-app", "python-runtime"], sorted(tree_["role"] for tree_ in seen["worker"]["treePins"]))
                self.assertEqual(["python-runtime"], [tree_["role"] for tree_ in seen["bootstrap"]["treePins"]])
                root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
                workspace = job.WORKSPACE_PREFIX + plan["operationId"]
                if scenario == "windows-packaged-cli-smoke":
                    self.assertEqual([PYTHON_ROOT + "\\python.exe", "-E", "-s", "-B", workspace + "\\test_packaged_cli.py", "--launcher",
                                      INSTALLED_ROOT + "\\vpn-control-cli.exe", "--expected-version", VERSION], seen["worker"]["qualificationArgv"])
                    self.assertNotIn("casesPath", seen["worker"])
                else:
                    # The SSH row is a variant of the disconnected row: the same owner action, its own case module.
                    self.assertEqual(scenario.removeprefix("windows-").split(".")[0], seen["worker"]["action"])
                    self.assertEqual(workspace + "\\" + {"windows-disconnected-cli-config": "windows_disconnected_cli_cases.py",
                                                         "windows-streaming-client-interrupt": "windows_streaming_cli_cases.py",
                                                         "windows-disconnected-cli-config.ssh-import-routing": "windows_ssh_import_routing_cases.py"}[scenario],
                                     seen["worker"]["casesPath"])
                    self.assertEqual(root + "\\workspace", seen["worker"]["workspace"])
                    self.assertNotIn("qualificationArgv", seen["worker"])
                planner.validate_closure(seen["worker"])
                planner.validate_python_runtime(seen["bootstrap"], seen["bootstrap"]["bootstrap"]["pythonPath"])

        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual("msi-reset", self.qga.requests_seen[-1]["worker"]["action"])
        self.assertEqual(NEW_CODE, self.qga.requests_seen[-1]["worker"]["uninstallProductCode"], "the exact registered product, by its code")
        self.assertEqual(INSTALLED_ROOT, self.qga.requests_seen[-1]["worker"]["uninstallRoot"], "the folder the removal must leave without files")
        self.assertEqual(tree, receipt["installed"]["treeSha256"])
        plan, code, receipt, _ = self.run_family("windows-packaged-cli-smoke", prior=plan["operationId"])
        self.assertEqual((0, True), (code, receipt["windows"]["installedPackage"]))
        self.assertEqual([], self.classify()["unresolved"])
        journal = r"direct-guest-[0-9a-f-]{36}\.(?:intent|ack|terminal)\.json"
        self.assertTrue(all(re.fullmatch(journal, path.name) for path in self.vm.iterdir() if path.name != job.VM_ROOT_ARCHIVE))
        # Each admission archived the journals of the jobs before it: only the last job's stay live.
        archived = [path.name for folder in (self.vm / job.VM_ROOT_ARCHIVE).iterdir() for path in folder.iterdir()]
        self.assertEqual(7, len(list((self.vm / job.VM_ROOT_ARCHIVE).iterdir())), "the seven jobs before the last")
        self.assertTrue(archived and all(re.fullmatch(journal, name) for name in archived))

    def test_a_large_package_goes_in_chunks_with_no_vm_root_entry_per_chunk(self):
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual(0, code)
        package = job.WORKSPACE_PREFIX + plan["operationId"] + "\\package.msi"
        self.assertEqual(self.msi, self.qga.files[package])
        lines = [json.loads(line) for line in (Path(plan["dataDirectory"]) / "push.jsonl").read_text().splitlines()]
        self.assertEqual([{"path": package, "bytes": len(self.msi), "sha256": hashlib.sha256(self.msi).hexdigest(), "chunks": 4}],
                         [line for line in lines if line["path"] == package])
        self.assertEqual(3 * (len(kinds) + 1), len(list(self.vm.iterdir())), "three flat journal entries per program and the fence, none per chunk")

    def test_an_unstaged_or_changed_package_is_refused_before_any_guest_effect(self):
        digest = self.packages["basePackage"]["sha256"]
        for change in ("changed", "missing"):
            with self.subTest(change=change):
                if change == "changed":
                    (self.artifacts / digest).write_bytes(b"x" * len(self.msi))
                else:
                    (self.artifacts / digest).unlink()
                plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
                self.assertEqual((2, "artifact_cache_unavailable", []), (code, receipt["failure"], kinds))
                self.assertFalse(self.fence(plan, ".intent.json").exists())
        self.assertEqual(0, self.qga.count("guest-exec"))

    def test_a_base_install_never_takes_files_it_did_not_install_into_its_baseline(self):
        self.qga.trees[INSTALLED_ROOT] = (["runtime-cache.bin"], ["app"])
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual((1, "installed_files_present", None), (code, receipt["failure"], receipt["installed"]))
        self.assertNotIn("system-run", kinds)
        # An empty folder holds nothing the installed-tree digest would count.
        self.qga.trees[INSTALLED_ROOT] = ([], ["app"])
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual((0, None, 4), (code, receipt["failure"], receipt["installed"]["treeFiles"]))

    def test_installer_rows_never_upgrade_or_remove_silently(self):
        self.qga.registration = [{"productCode": OLD_CODE, "context": 2, "productName": "vpn-control", "version": "2.2.13",
                                  "installLocation": INSTALLED_ROOT, "packageCode": PACKAGE_CODE}]
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual((1, "installed_product_state:count_1:considered_4:unnamed_0"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)
        self.qga.registration = []
        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((1, "installed_product_state:count_0:considered_3:unnamed_0"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)
        self.qga.registration = [{"productCode": OLD_CODE, "context": 4, "productName": "vpn-control", "version": "2.2.13",
                                  "installLocation": INSTALLED_ROOT, "packageCode": PACKAGE_CODE}]
        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((1, "installed_product_state:context_4"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_a_package_naming_another_product_or_version_is_refused_by_its_own_properties(self):
        for name, change in (("version", {"ProductVersion": "2.2.13"}), ("name", {"ProductName": "other"}),
                             ("upgrade", {"UpgradeCode": "{00000000-0000-4000-8000-000000000000}"}), ("code", {"ProductCode": "not-a-code"})):
            with self.subTest(name=name):
                self.qga.msi_properties = {**self.qga.msi_properties, **change}
                plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
                self.assertEqual((1, "msi_package_identity"), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)
                self.qga.msi_properties = FakeQga().msi_properties

    def test_python_is_installed_once_per_vm(self):
        plan, code, receipt, kinds = self.run_family("windows-python-install")
        self.assertEqual((1, "python_tree_present"), (code, receipt["failure"]))
        self.assertNotIn("installer-signer", kinds)
        self.assertNotIn("system-run", kinds)

    def test_an_installer_without_the_python_signature_never_runs(self):
        del self.qga.trees[PYTHON_ROOT]
        self.qga.signer_status = "NotSigned"
        plan, code, receipt, kinds = self.run_family("windows-python-install")
        self.assertEqual((1, "python_installer_signer"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_a_registration_read_that_could_not_name_products_says_so(self):
        # Natively the reader saw no vpn-control row after a good per-user install; its
        # count says what it considered and which name reads failed, never which names.
        self.qga.unnamed_codes = [1608, 1605]
        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((1, "installed_product_state:count_0:considered_5:unnamed_2_rc_1608"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_a_registration_reply_without_its_scan_is_refused(self):
        self.qga.reply_changes = {"msi-registration": lambda reply: reply.pop("scan")}
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual((1, "publisher_registration_receipt"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_a_failed_publisher_names_the_templates_own_refusal_code(self):
        # Natively (2026-11-09) msiexec installed the package, then the registration reader threw
        # PUB_MSI_INFO:PackageCode:1608 and the receipt said only publisher_refused:after-registration.
        native = (b'Exception calling "Info" with "4" argument(s): "PUB_MSI_INFO:PackageCode:1608"\r\n'
                  b"At line:279 char:3\r\n+   $rows.Add([ordered]@{productCode=$product.Code;context=[int]$produc ...\r\n")
        self.qga.registration = [{"productCode": OLD_CODE, "context": 2, "productName": "vpn-control", "version": "2.2.13",
                                  "installLocation": INSTALLED_ROOT, "packageCode": PACKAGE_CODE}]
        self.qga.program_exit["msi-registration"] = 1
        self.qga.program_stderr["msi-registration"] = native
        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((1, "publisher_refused:publish-registration:PUB_MSI_INFO:PackageCode:1608"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_only_the_templates_own_codes_and_words_cross_from_publisher_stderr(self):
        for stderr, expected in ((b"Access to the path C:\\Users\\private is denied.", "publisher_refused:publish-registration"),
                                 (b"PUB_NOT_A_TEMPLATE_CODE:LocalPackage:5", "publisher_refused:publish-registration"),
                                 (b"PUB_MSI_INFO:Privateaccountname:5", "publisher_refused:publish-registration:PUB_MSI_INFO"),
                                 (b"PUB_MSI_LOCAL_PACKAGE", "publisher_refused:publish-registration:PUB_MSI_LOCAL_PACKAGE"),
                                 (b"x\xff\xfe PUB_MSI_SUMMARY:LocalPackage:1610", "publisher_refused:publish-registration:PUB_MSI_SUMMARY:LocalPackage:1610")):
            with self.subTest(stderr=stderr):
                self.qga.program_exit["msi-registration"] = 1
                self.qga.program_stderr["msi-registration"] = stderr
                plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
                self.assertEqual((1, expected), (code, receipt["failure"]))

    def test_a_registration_row_without_a_package_code_is_refused(self):
        self.qga.registration = [{"productCode": OLD_CODE, "context": 2, "productName": "vpn-control", "version": "2.2.13",
                                  "installLocation": INSTALLED_ROOT, "packageCode": PACKAGE_CODE}]
        self.qga.reply_changes = {"msi-registration": lambda reply: [row.pop("packageCode") for row in reply["products"]]}
        plan, code, receipt, kinds = self.run_family("windows-msi-base-reset")
        self.assertEqual((1, "publisher_registration_receipt"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_a_python_install_that_left_no_tree_is_a_known_failure(self):
        del self.qga.trees[PYTHON_ROOT]
        self.qga.install_effect = False
        plan, code, receipt, kinds = self.run_family("windows-python-install")
        self.assertEqual((1, "python_tree_absent", "installed"), (code, receipt["failure"], receipt["stage"]))
        self.assertEqual(["system-run", "list-tree", "evidence-zip"], kinds[-3:])

    def test_an_installer_that_registered_something_else_is_a_known_failure(self):
        self.qga.install_effect = False
        plan, code, receipt, kinds = self.run_family("windows-msi-base-install")
        self.assertEqual((1, "installed_registration_differs:count_0:considered_3:unnamed_0", "installed"),
                         (code, receipt["failure"], receipt["stage"]))
        self.assertIsNone(receipt["installed"])


class ProductAdmissionTests(FamilyBase):
    def assert_refused(self, scenario, reason, prior):
        plan, code, receipt, kinds = self.run_family(scenario, prior=prior)
        self.assertEqual((2, reason, []), (code, receipt["failure"], kinds))
        self.assertFalse(self.fence(plan, ".intent.json").exists(), "a refused job anchors nothing")

    def test_a_product_row_needs_a_passed_install_of_its_own_package(self):
        self.assert_refused("windows-packaged-cli-smoke", "prior_install_unavailable", str(uuid.uuid4()))
        plan, code, _, _ = self.run_family("windows-ordinary-qualification")
        self.assertEqual(0, code)
        self.assert_refused("windows-packaged-cli-smoke", "prior_install_unavailable", plan["operationId"])
        install, _ = self.install_base()
        other = random.Random(9).randbytes(100)
        self.packages["targetPackage"] = {"sha256": hashlib.sha256(other).hexdigest(), "bytes": len(other)}
        self.assert_refused("windows-disconnected-cli-config", "prior_install_other_package", install)

    def test_a_failed_install_is_no_baseline(self):
        self.qga.task_exit = 1
        plan, code, receipt, _ = self.run_family("windows-msi-base-install")
        self.assertEqual(1, code)
        self.qga.task_exit = None
        self.assert_refused("windows-streaming-client-interrupt", "prior_install_unavailable", plan["operationId"])

    def test_the_installed_product_must_still_be_what_setup_left(self):
        install, _ = self.install_base()
        cases = (("tree", lambda: setattr(self.qga, "installed_tree", (self.qga.installed_tree[0] + ["app/extra.jar"], self.qga.installed_tree[1])),
                  "installed_tree_differs"),
                 ("bytes", lambda: self.qga.msi_properties.update(ProductVersion="2.2.16"), "installed_tree_differs"),
                 ("registration", lambda: self.qga.registration[0].update(version="2.2.16"), "installed_registration_differs:version"),
                 ("second", lambda: self.qga.registration.append(dict(self.qga.registration[0], context=4)), "installed_registration_differs:count_2:considered_5:unnamed_0"),
                 ("location", lambda: self.qga.registration[0].update(installLocation="C:\\Other\\"), "installed_registration_differs:location"),
                 ("unset", lambda: self.qga.registration[0].update(installLocation=""), "installed_registration_differs:location_empty"),
                 ("machine", lambda: self.qga.registration[0].update(context=4), "installed_registration_differs:context_4"))
        for name, change, reason in cases:
            with self.subTest(name=name):
                saved = (json.loads(json.dumps(self.qga.registration)), dict(self.qga.msi_properties), self.qga.installed_tree)
                change()
                self.qga.trees[INSTALLED_ROOT] = self.qga.installed_tree
                plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install)
                self.assertEqual((1, reason), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
                self.qga.registration, self.qga.msi_properties, self.qga.installed_tree = saved
                self.qga.trees[INSTALLED_ROOT] = self.qga.installed_tree

    def test_a_failed_product_run_claims_nothing(self):
        install, _ = self.install_base()
        self.qga.task_exit = 1
        plan, code, receipt, _ = self.run_family("windows-packaged-cli-smoke", prior=install)
        self.assertEqual((1, "task_exit_code"), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])

    def test_a_product_row_stopped_before_its_task_claims_nothing(self):
        # Registration and installed tree match at publish, but no worker ran: no --version under the ordinary token.
        install, _ = self.install_base()
        for stop in ("context", "publish"):
            with self.subTest(stop=stop):
                plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, stop=stop)
                self.assertEqual((0, stop, stop), (code, receipt["stoppedAfter"], receipt["stage"]))
                self.assertNotIn("system-run", kinds)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])


class JobTimingTests(FamilyBase):
    """The job times its own stages and guest programs in timing.json beside the receipt, which stays exactly as it was.
    RED on a34e07cb: nothing on the host says where a row's time went."""

    def test_the_job_times_its_stages_and_programs_and_the_receipt_does_not_change(self):
        install, _ = self.install_base()
        self.rt.sleep(5)  # The fake clock: a job's times are differences of it.
        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install)
        self.assertEqual(0, code)
        path = Path(plan["dataDirectory"]) / "timing.json"
        timing = json.loads(path.read_bytes())
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        ran = []
        for name in plan["row"]["stages"]:
            if name not in ("anchor", "context", "publish", "requests", "run", "installed"):
                break
            ran.append(name)
        self.assertEqual([*ran, "evidence"], [row["name"] for row in timing["stages"]])
        self.assertEqual(receipt["guestPrograms"], len(timing["programs"]))
        self.assertEqual("context", timing["programs"][0]["name"])
        self.assertTrue(all(row["seconds"] >= 0 and row["at"] >= 0 for row in timing["stages"] + timing["programs"]))
        self.assertGreaterEqual(timing["seconds"], sum(row["seconds"] for row in timing["stages"]) - 1e-6)
        built = job.build_receipt(plan, exit_code=0, stage="receipt", failure=None)
        self.assertEqual(set(built), set(receipt), "timing is no field of the receipt")

    def test_a_timing_file_that_cannot_be_written_changes_nothing(self):
        install, _ = self.install_base()
        original = job.Job._keep

        def keep(instance, relative, raw):
            if relative == "timing.json":
                raise OSError("disk full")
            return original(instance, relative, raw)
        with mock.patch.object(job.Job, "_keep", keep):
            plan, code, receipt, _ = self.run_family("windows-packaged-cli-smoke", prior=install)
        self.assertEqual((0, "passed"), (code, receipt["result"]))
        self.assertFalse((Path(plan["dataDirectory"]) / "timing.json").exists())


class CleanStartTests(FamilyBase):
    """S6: a caller that ran no reset after a passed row asks the job to prove the row's start (plan cleanStart).

    Natively every discovery row ran after its own 7.0-7.6 min reset. Now a reset follows only a failed or unknown row or
    a drift: with jobs since its install the row first refuses unless all passed, then runs a read-only census before
    any publish, and its publish stage checks the registration and the complete installed tree as always. RED on
    a34e07cb: the job knows no clean-start request.
    """

    def baseline(self):
        if getattr(self, "installed_once", False):
            plan, code, receipt, _ = self.run_family("windows-msi-base-reset")
            self.assertEqual((0, None), (code, receipt["failure"]))
            return plan["operationId"]
        self.installed_once = True
        return self.install_base()[0]

    def test_right_after_its_install_a_row_runs_as_after_a_reset_and_records_nothing_new(self):
        install = self.baseline()
        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, clean_start=True)
        self.assertEqual((0, "passed"), (code, receipt["result"]))
        self.assertNotIn("clean-start-census", kinds)
        self.assertEqual(["context", "initialize"], kinds[:2])
        self.assertNotIn("cleanStart", receipt, "the same evidence as a row run right after its reset")

    def test_after_passed_rows_a_census_proves_the_start_before_any_publish(self):
        install = self.baseline()
        for _ in range(2):
            self.assertEqual(0, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
        plan, code, receipt, kinds = self.run_family("windows-disconnected-cli-config", prior=install, clean_start=True)
        self.assertEqual((0, "passed"), (code, receipt["result"]))
        self.assertEqual(["context", "clean-start-census", "initialize"], kinds[:3])
        self.assertEqual({"after": 2, "processes": 0, "tasks": 0, "services": 0, "firewallRules": 0, "runEntries": 0},
                         receipt["cleanStart"])
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        census = [source for kind, source in self.qga.programs if kind == "clean-start-census"][-1]
        for word in ("vpn-control.exe", "vpn-control-cli.exe", "sing-box.exe", "vpn-control-install-helper.exe", "vpn-control-vpn-broker.exe",
                     INSTALLED_ROOT + "\\", PYTHON_ROOT + "\\", "VpnControlOrdinary-*", "VPN Control", "vpn-control"):
            self.assertIn("'" + word + "'", census)
        for reader in ("Win32_Service", "Get-NetFirewallRule -DisplayName", "CurrentVersion\\Run", "HKEY_USERS"):
            self.assertIn(reader, census)
        for verb in ("Stop-", "Remove-", "Set-", "New-", "Unregister-", "Start-"):
            self.assertNotIn(verb, census.split("$protocolResult= & {", 1)[1].split("\n}\n", 1)[0], "read only")

    def test_what_the_census_finds_left_behind_is_drift_before_any_file_effect(self):
        cases = (({**CLEAN_CENSUS, "processes": ["vpn-control.exe"]}, "clean_start_drift:process:vpn-control.exe", 1),
                 ({**CLEAN_CENSUS, "processes": "sing-box.exe"}, "clean_start_drift:process:sing-box.exe", 1),
                 ({**CLEAN_CENSUS, "tasks": 2}, "clean_start_drift:task", 0),
                 ({**CLEAN_CENSUS, "services": 1}, "clean_start_drift:service", 0),
                 ({**CLEAN_CENSUS, "firewallRules": 2}, "clean_start_drift:firewall-rule", 0),
                 ({**CLEAN_CENSUS, "runEntries": 1}, "clean_start_drift:run-entry", 0),
                 ({**CLEAN_CENSUS, "processes": ["C:\\Users\\x\\vpn-control.exe"]}, "clean_start_census_unreadable", None),
                 ({**CLEAN_CENSUS, "tasks": -1}, "clean_start_census_unreadable", None),
                 ({"processes": [], "tasks": 0}, "clean_start_census_unreadable", None),
                 ({**CLEAN_CENSUS, "other": 1}, "clean_start_census_unreadable", None))
        for census, failure, processes in cases:
            with self.subTest(failure=failure, census=census):
                install = self.baseline()
                self.assertEqual(0, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
                self.qga.census = census
                plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, clean_start=True)
                self.qga.census = dict(CLEAN_CENSUS)
                self.assertEqual((1, failure, "context"), (code, receipt["failure"], receipt["stage"]))
                self.assertEqual(["context", "clean-start-census"], kinds, "no publish, no task")
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
                self.assertEqual(processes, receipt["cleanStart"]["processes"])
                self.assertEqual(1, receipt["cleanStart"]["after"])
                self.assertEqual({"exited": True, "exitcode": 1}, json.loads(self.fence(plan, ".terminal.json").read_bytes()))

    def test_a_failed_job_since_the_install_leaves_only_a_reset(self):
        install = self.baseline()
        self.qga.task_exit = 1
        self.assertEqual(1, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
        self.qga.task_exit = None
        pings = self.qga.count("guest-ping")
        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, clean_start=True)
        self.assertEqual((2, "clean_start_unclean_job", []), (code, receipt["failure"], kinds))
        self.assertEqual(pings, self.qga.count("guest-ping"), "refused before any guest contact")
        self.assertFalse(self.fence(plan, ".intent.json").exists())
        reset = self.baseline()
        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=reset, clean_start=True)
        self.assertEqual((0, "passed"), (code, receipt["result"]), "after the reset the row runs as after any reset")
        self.assertNotIn("cleanStart", receipt)

    def before(self, name):
        fixture = Path(__file__).parent / "fixtures" / "windows_clean_start"
        source = fixture / name
        self.assertEqual(json.loads((fixture / "provenance.json").read_bytes())["files"][name]["sha256"],
                         hashlib.sha256(source.read_bytes()).hexdigest())
        return source

    def test_a_service_firewall_rule_or_run_entry_left_behind_is_drift_RED_unseen_GREEN(self):
        """Review finding 10: the census saw only processes and ordinary tasks."""
        from agent_tools.tests import red_gate
        source = self.before("clean_start_census.before.source")
        leaks = {"service": {"services": 1}, "firewall-rule": {"firewallRules": 1}, "run-entry": {"runEntries": 1}}
        if red_gate.red_required(self, source):
            namespace = dict(job.__dict__)
            exec(compile(source.read_bytes(), str(source), "exec"), namespace)
            census = namespace["clean_start_source"](INSTALLED_ROOT, PYTHON_ROOT)
            # RED: the bf8d2da2 census read neither services, firewall rules nor Run keys, so nothing could report them.
            for reader in ("Win32_Service", "NetFirewallRule", "CurrentVersion\\Run"):
                self.assertNotIn(reader, census)
            with mock.patch.object(job.Job, "_clean_start_census", namespace["_clean_start_census"]):
                for word, counts in leaks.items():
                    with self.subTest(before=word):
                        install = self.baseline()
                        self.assertEqual(0, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
                        self.qga.census = {"processes": [], "tasks": 0}  # all the old census could say
                        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, clean_start=True)
                        self.assertEqual((0, "passed"), (code, receipt["result"]), "the leak went unseen")
        for word, counts in leaks.items():
            with self.subTest(word=word):
                install = self.baseline()
                self.assertEqual(0, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
                self.qga.census = {**CLEAN_CENSUS, **counts}
                plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install, clean_start=True)
                self.qga.census = dict(CLEAN_CENSUS)
                self.assertEqual((1, "clean_start_drift:" + word, ["context", "clean-start-census"]), (code, receipt["failure"], kinds))
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])

    def test_an_old_job_without_an_exit_record_before_the_install_never_refuses_RED_unordered_GREEN(self):
        """Review finding 14: _since_install stat'ed every job's job-exit.json, so an old job without one refused."""
        from agent_tools.tests import red_gate
        install = self.baseline()
        plan = self.family_plan("windows-packaged-cli-smoke", prior=install, clean_start=True)
        jobs = Path(plan["dataDirectory"]).parent
        anchor = os.stat(jobs / install / "job-exit.json").st_mtime_ns
        old = jobs / str(uuid.uuid4())
        old.mkdir(mode=0o700)
        os.utime(old, ns=(anchor - 10**9, anchor - 10**9))
        state = types.SimpleNamespace(data=Path(plan["dataDirectory"]), op=plan["operationId"], plan=plan,
                                      _read_record=lambda path: job.Job._read_record(None, path))
        source = self.before("since_install.before.source")
        if red_gate.red_required(self, source):
            namespace = dict(job.__dict__)
            exec(compile(source.read_bytes(), str(source), "exec"), namespace)
            with self.assertRaises(job.Refused) as caught:
                namespace["_since_install"](state)
            # RED: the old job, from before the install, refused this row's clean start.
            self.assertEqual("clean_start_unordered", str(caught.exception))
        self.assertEqual(0, job.Job._since_install(state))
        # One without an exit record after the install is an unknown end since it: only a reset gives the row its start.
        later = jobs / str(uuid.uuid4())
        later.mkdir(mode=0o700)
        os.utime(later, ns=(anchor + 10**9, anchor + 10**9))
        with self.assertRaises(job.Refused) as caught:
            job.Job._since_install(state)
        self.assertEqual("clean_start_unclean_job", str(caught.exception))

    def test_without_the_request_nothing_changes(self):
        install = self.baseline()
        self.assertEqual(0, self.run_family("windows-packaged-cli-smoke", prior=install)[1])
        plan, code, receipt, kinds = self.run_family("windows-packaged-cli-smoke", prior=install)
        self.assertEqual(0, code)
        self.assertNotIn("clean-start-census", kinds)
        self.assertNotIn("cleanStart", receipt)


class PinBoundTests(FamilyBase):
    """A product row's worker request holds both trees, so their joint bound is checked before either tree is pinned."""

    def grow(self, python_files, python_directories=0):
        # One PowerShell pin, the worker, harness and diagnostic, 3,708 Python files and 384 installed files are 4,096 pins.
        files, directories = self.qga.python_tree
        self.qga.python_tree = (files + ["Lib/site/m%05d.py" % number for number in range(python_files)],
                                directories + ["Lib/site", *("Lib/site/d%04d" % number for number in range(python_directories))])
        self.qga.trees[PYTHON_ROOT] = self.qga.python_tree
        files, directories = self.qga.installed_tree
        self.qga.installed_tree = (files + ["app/lib%04d.jar" % number for number in range(380)], directories)
        install, _ = self.install_base()
        return self.run_family("windows-packaged-cli-smoke", prior=install)

    def assert_refused_before_any_tree_pin(self, code, receipt, kinds):
        self.assertEqual((1, "worker_pin_bound"), (code, receipt["failure"]))
        self.assertEqual(["read-pins"], [kind for kind in kinds if kind in {"read-pins", "read-directories"}], "only the fixed OS pins were read")
        self.assertNotIn("system-run", kinds)
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])

    def test_a_product_row_at_both_planner_bounds_runs(self):
        plan, code, receipt, _ = self.grow(3700, 1000)
        self.assertEqual((0, None), (code, receipt["failure"]))
        worker = self.qga.requests_seen[-1]["worker"]
        self.assertEqual((4096, 1024), (len(worker["filePins"]), len(worker["directoryPins"])))

    def test_one_file_over_the_bound_refuses_before_any_tree_pin(self):
        self.assert_refused_before_any_tree_pin(*self.grow(3701)[1:])

    def test_one_directory_over_the_bound_refuses_before_any_tree_pin(self):
        self.assert_refused_before_any_tree_pin(*self.grow(3700, 1001)[1:])


class WorkerClosedDoorTests(FamilyBase):
    """Every worker row's requests as the job built them from synthetic pins, then mutated: each is refused."""

    def captured(self, scenario, prior=None, calls=None):
        calls = [] if calls is None else calls
        original = job.assert_closed

        def record(row, requests, expected):
            calls.append(json.loads(json.dumps([row, requests, expected])))
            return original(row, requests, expected)
        with mock.patch.object(job, "assert_closed", record):
            plan, code, receipt, _ = self.run_family(scenario, prior=prior)
        self.assertEqual((0, None), (code, receipt["failure"]))
        return plan, calls[-1]

    def assert_refused(self, captured, change):
        row, requests, expected = json.loads(json.dumps(captured))
        change(row, requests, expected)
        with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
            job.assert_closed(row, requests, expected)

    def test_the_built_worker_requests_pass_and_each_mutation_is_refused(self):
        plan, base = self.captured("windows-msi-base-install")
        install = plan["operationId"]
        captures = {"windows-msi-base-install": base}
        for scenario in ("windows-packaged-cli-smoke", "windows-disconnected-cli-config", "windows-streaming-client-interrupt", "windows-msi-base-reset",
                         "windows-disconnected-cli-config.ssh-import-routing"):
            captures[scenario] = self.captured(scenario, None if scenario.endswith("reset") else install)[1]
        installed_pin = dict(captures["windows-packaged-cli-smoke"][1]["worker"]["filePins"][-1])

        def worker(change):
            return lambda row, requests, expected: change(requests["worker"])

        def both(change):
            def apply(row, requests, expected):
                change(requests["worker"])
                change({"filePins": [], "directoryPins": [], **expected["worker"]})
            return apply
        common = {
            "worker-action": worker(lambda w: w.update(action="msi-install" if w["action"] != "msi-install" else "qualification")),
            "worker-extra-pin": worker(lambda w: w["filePins"].append(dict(w["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
            "worker-changed-hash": worker(lambda w: w["filePins"][0].update(sha256="2" * 64)),
            "worker-tree": worker(lambda w: w["treePins"].pop()),
            "worker-runtime": worker(lambda w: w.update(pythonRuntime=dict(w["pythonRuntime"], root="C:\\Python"))),
            "worker-root": worker(lambda w: w.update(operationRoot=PROFILE + "\\AppData\\Local\\Other")),
            "bootstrap-mode": lambda row, requests, expected: requests["bootstrap"]["bootstrap"].update(mode="qualification"),
            "bootstrap-worker-pin": lambda row, requests, expected: requests["bootstrap"]["bootstrap"].update(workerRequestSha256="3" * 64),
            "bootstrap-tree": lambda row, requests, expected: requests["bootstrap"]["treePins"].clear(),
            "installed-in-bootstrap": lambda row, requests, expected: (requests["bootstrap"]["filePins"].append(installed_pin),
                                                                       expected["files"].update({installed_pin["path"]: installed_pin["sha256"]})),
            "no-worker": lambda row, requests, expected: requests.update(worker=None),
        }
        special = {
            "windows-msi-base-install": {"msi-path": worker(lambda w: w.update(msiPath=w["msiPath"] + ".other")),
                                         "extra-reset-code": worker(lambda w: w.update(uninstallProductCode=OLD_CODE))},
            "windows-msi-base-reset": {"uninstall-code": worker(lambda w: w.update(uninstallProductCode=OLD_CODE)),
                                       "uninstall-log": worker(lambda w: w.update(uninstallLogPath=w["installerLogPath"])),
                                       "uninstall-root": worker(lambda w: w.update(uninstallRoot=PYTHON_ROOT))},
            "windows-packaged-cli-smoke": {"argv-extra": worker(lambda w: w["qualificationArgv"].append("--extra")),
                                           "argv-isolated": worker(lambda w: w["qualificationArgv"].__setitem__(1, "-I")),
                                           "argv-version": worker(lambda w: w["qualificationArgv"].__setitem__(-1, "2.2.13")),
                                           "cases-path": worker(lambda w: w.update(casesPath=w["qualificationArgv"][4]))},
            "windows-disconnected-cli-config": {"cases-path": worker(lambda w: w.update(casesPath=w["harnessPath"])),
                                                "free-argv": worker(lambda w: w.update(qualificationArgv=["cmd.exe"])),
                                                "workspace": worker(lambda w: w.update(workspace=w["workspace"] + "-other"))},
            "windows-disconnected-cli-config.ssh-import-routing": {"cases-path": worker(lambda w: w.update(casesPath=w["harnessPath"])),
                "disconnected-cases": worker(lambda w: w.update(casesPath=w["casesPath"].replace("windows_ssh_import_routing_cases.py",
                                                                                                  "windows_disconnected_cli_cases.py"))),
                "action": worker(lambda w: w.update(action="streaming-client-interrupt"))},
            "windows-streaming-client-interrupt": {"cases-path": worker(lambda w: w.update(casesPath=w["harnessPath"])),
                                                   "action": worker(lambda w: w.update(action="disconnected-cli-config"))},
        }
        for scenario, captured in captures.items():
            job.assert_closed(*captured)
            for name, change in {**common, **special[scenario]}.items():
                with self.subTest(scenario=scenario, change=name):
                    self.assert_refused(captured, change)


AUTHORITY = INSTALLED_ROOT + "\\app\\native\\windows-amd64\\native-helpers.json"


def authority_record(runtime_sha256, **changes):
    """native-helpers.json as scripts/windows_native_helpers.py writes it: the bundled runtime's digest and size."""
    value = {"schemaVersion": 1, "policySha256": "e" * 64, "artifacts": [],
             "runtimeAuthority": {"runtimeSha256": runtime_sha256, "runtimeSizeBytes": 41943040, "authoritySourceSha256": "f" * 64}}
    value.update(changes)
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def iso_boot(filetime):
    """A boot FILETIME as readiness's sessionFacts.boot reports it: LastBootUpTime in UTC, round-trip format."""
    ticks = int(filetime)
    moment = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=ticks // 10 ** 7)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % (ticks % 10 ** 7)


def without_autostart(events):
    """An owner that failed before it changed autostart: no autostart intent and no checkpoint in its journal."""
    events[:] = [row for row in events if row[0] not in job.AUTOSTART_INTENTS and row[0] != "reboot-checkpoint"]


class RebootFamilyTests(FamilyBase):
    """A reboot pair on one fake VM: the preboot declares the app it left running, readiness-reboot runs, then the postboot."""

    def setUp(self):
        super().setUp()
        files, directories = self.qga.installed_tree
        # The package's own layout: no loose runtime, which ships inside an app jar; its digest is in native-helpers.json.
        native = ["app/native/windows-amd64/" + name for name in ("native-helpers.json", "vpn-control-install-helper.exe",
                                                                   "vpn-control-vpn-broker.exe")]
        self.qga.installed_tree = (sorted([*files, "app/desktopApp.jar", "app/kotlin-stdlib.jar", *native]),
                                   sorted([*directories, "app/native", "app/native/windows-amd64"]))
        self.runtime = hashlib.sha256(b"bundled sing-box.exe").hexdigest()
        self.qga.guest_data[AUTHORITY] = authority_record(self.runtime)
        self.install, _ = self.install_base()
        self.change_rows = None
        self.change_events = None
        self.qga.evidence_factory = self.evidence

    def declared(self, workspace, scenario):
        product = hashlib.sha256(b"exe:" + VERSION.encode()).hexdigest()
        rows = [{"role": role, "pid": 500 + number, "parentPid": 40 if number == 0 else 500 + number - 1,
                 "creationFileTime": str(int(self.qga.boot_filetime) + 1000 + number),
                 "image": workspace + "\\runtime\\tools\\sing-box.exe" if role == "runtime" else INSTALLED_ROOT + "\\vpn-control.exe",
                 "sha256": self.runtime if role == "runtime" else product, "sid": SID, "sessionId": 2}
                for number, role in enumerate(job.DECLARED_ROLES[:5 if scenario == "reconnect" else 4])]
        if self.change_rows is not None:
            self.change_rows(rows)
        return rows

    def evidence(self, m):
        worker = self.qga.requests_seen[-1]["worker"] if self.qga.requests_seen else None
        operation = m["operationId"]
        # A reboot owner's journal. A job whose owner never ran, or no reboot owner, copies none here.
        config = worker.get("postbootAcceptance") if worker is not None and worker["operationId"] == operation else None
        events = [] if config is None else [("owner-started", {"operationId": operation, "pid": 900}),
                                            ("child-started", {"child": 0, "pid": 901}), ("child-started", {"child": 1, "pid": 902})]
        if config is not None and config["phase"] == "preboot-reboot" and config["scenario"] != "query-first":
            # The SYSTEM run's planted legacy task first, then an intent before each autostart change and the product's own start.
            events += [("autostart-legacy-fixture-observed", {}), ("autostart-public-toggle-intent", {"enabled": True}),
                       ("autostart-public-toggle-observed", {}), ("product-autostart-start-intent", {})]
            events.append(("reboot-checkpoint", {"schemaVersion": 3, "kind": "owned-reboot-checkpoint", "operationId": operation,
                           "scenario": config["scenario"], "deploymentId": MACHINE, "ordinarySid": SID, "oldSessionId": 2,
                           "oldBootFileTimeUtc": self.qga.boot_filetime, "workspace": worker["workspace"],
                           "declaredProduct": self.declared(worker["workspace"], config["scenario"]), "replayAllowed": False}))
        if self.change_events is not None:
            self.change_events(events)
        memory = io.BytesIO()
        with zipfile.ZipFile(memory, "w") as archive:
            for ordinal, (kind, value) in enumerate(events):
                archive.writestr("event-%06d-%s.json" % (ordinal, kind), json.dumps(
                    {"schemaVersion": 1, "operationId": operation, "ordinal": ordinal, "kind": kind, "value": value}, sort_keys=True))
            archive.writestr("child-0000.stdout.raw", b"")
        return memory.getvalue()

    def run_reboot(self, scenario, *, preboot=None, **options):
        plan = self.family_plan(scenario, prior=self.install, **options)
        if preboot is not None:
            plan["prior"]["preboot"] = preboot
        self.addCleanup(self.forget_modules, plan["operationId"])
        start = len(self.qga.programs)
        code = job.run_job(self.rt, plan, self.files)
        return plan, code, self.receipt(plan), [kind for kind, _ in self.qga.programs[start:]]

    def submit_reboot(self, receipt, *, action="reboot", boot=None, products=None, known=True):
        """readiness-reboot's own VM-root journal: submitted from the preboot's boot, its idle census knowing the declared app."""
        preboot = receipt["preboot"]
        recovery, operation = hashlib.sha256(uuid.uuid4().bytes).hexdigest(), str(uuid.uuid4())
        count = preboot["declaredProcesses"] if products is None else products
        rows = [{"pid": 4, "name": "System", "session": 0, "knownSystem": True, "self": False}] + [
            {"pid": 500 + number, "name": "sing-box.exe" if number == 4 else "vpn-control.exe", "session": 2, "knownSystem": known, "self": False}
            for number in range(count)]
        before = {"state": "observed", "operationId": operation, "guestAgent": True,
                  "sessionFacts": {"boot": iso_boot(boot or preboot["bootFileTimeUtc"])}, "idleFacts": {"processes": rows}}
        name = "readiness-recovery-" + recovery
        for suffix, value in ((".intent.json", {"action": action, "recoveryId": recovery, "operationId": operation, "before": before,
                                                 "replayAllowed": False}),
                              (".ack.json", {"operationId": operation, "responseObserved": True, "replayAllowed": False}),
                              (".result.json", {**before, "state": "submitted", "guest": "booting", "shutdownAcknowledged": True})):
            (self.vm / (name + suffix)).write_text(json.dumps(value, sort_keys=True) + "\n")
        return recovery, operation

    def new_boot(self, receipt):
        """The guest after a boot: the same clone at a later boot time, the preboot's files in place."""
        preboot = receipt["preboot"]
        with zipfile.ZipFile(io.BytesIO(self.qga.files[job.WORKSPACE_PREFIX + receipt["correlationId"] + "\\evidence-1.zip"])) as archive:
            self.qga.guest_data[preboot["operationRoot"] + "\\" + preboot["checkpointName"]] = archive.read(preboot["checkpointName"])
        self.qga.boot_filetime = str(int(self.qga.boot_filetime) + 600000000)

    def reboot(self, receipt):
        """readiness-reboot: its journal from the preboot's boot, then the guest's new boot."""
        submitted = self.submit_reboot(receipt)
        self.new_boot(receipt)
        return submitted

    def fresh_history(self):
        """Another clone's job history beside the same base install: an open reboot chain stays with the old one."""
        old, self.machine_data = self.machine_data, self.work / ("history-" + str(uuid.uuid4())) / MACHINE
        self.machine_data.mkdir(parents=True, mode=0o700)
        shutil.copytree(old / self.install, self.machine_data / self.install)

    def test_each_pair_declares_its_app_and_its_postboot_needs_a_new_boot(self):
        for name in ("windows-reboot-reconnect", "windows-reboot-explicit-off", "windows-autostart-migration"):
            with self.subTest(name=name):
                scenario = driver.RECIPES[name + ".pre"]["reboot"]["scenario"]
                pre, code, receipt, kinds = self.run_reboot(name + ".pre")
                self.assertEqual((0, None, True), (code, receipt["failure"], receipt["windows"]["installedPackage"]))
                self.assertEqual(["system-run", "evidence-zip", "endpoints", "verify"], kinds[-4:], "the declaration is the last guest effect")
                worker = self.qga.requests_seen[-1]["worker"]
                root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + pre["operationId"]
                self.assertEqual(("windows-preboot-reboot", root + "\\workspace", scenario),
                                 (worker["action"], worker["workspace"], worker["postbootAcceptance"]["scenario"]))
                self.assertEqual(AUTHORITY, worker["postbootAcceptance"]["sourceRoles"]["runtimeAuthority"])
                planner.worker_request({key: worker[key] for key in job._COMMON_FIELDS | {"pythonRuntime"}}, worker["action"],
                                       **{key: worker[key] for key in ("cliPath", "workspace", "productVersion", "postbootAcceptance")})
                allowance = json.loads(self.qga.files[job.WORKSPACE_PREFIX + pre["operationId"] + "\\product-allowance.json"])
                count = 5 if scenario == "reconnect" else 4
                # The runtime is declared by the digest the installed record names, the GUI by its installed file.
                self.assertEqual({row["image"].rsplit("\\", 1)[1]: row["sha256"] for row in allowance["processes"]},
                                 {"vpn-control.exe": hashlib.sha256(b"exe:" + VERSION.encode()).hexdigest(),
                                  **({"sing-box.exe": self.runtime} if scenario == "reconnect" else {})})
                self.assertEqual({"schema": "vpn-control.windows-product-allowance", "schemaVersion": 1, "operationId": pre["operationId"],
                                  "machine": MACHINE, "bootFileTimeUtc": self.qga.boot_filetime, "ordinarySid": SID, "sessionId": 2},
                                 {key: value for key, value in allowance.items() if key != "processes"})
                self.assertEqual(count, len(allowance["processes"]))
                self.assertEqual({"scenario": scenario, "productWorkspace": root + "\\workspace", "operationRoot": root,
                                  "checkpointName": "event-000007-reboot-checkpoint.json", "bootFileTimeUtc": self.qga.boot_filetime,
                                  "declaredProcesses": count},
                                 {key: value for key, value in receipt["preboot"].items() if key not in ("checkpointSha256", "allowanceSha256")})
                self.assertEqual({"phase": "pre", "autostart": "changed", "preboot": None, "readinessReboot": None}, receipt["reboot"])
                # No readiness-reboot yet: the postboot is refused before any guest program.
                post, code, refused, kinds = self.run_reboot(name + ".post", preboot=pre["operationId"])
                self.assertEqual((2, "prior_preboot_reboot_unproven", []), (code, refused["failure"], kinds))
                # Submitted, but the guest has not booted again: refused after its read-only context.
                recovery, operation = self.submit_reboot(receipt)
                post, code, refused, kinds = self.run_reboot(name + ".post", preboot=pre["operationId"])
                self.assertEqual((2, "preboot_boot_not_newer", ["context"]), (code, refused["failure"], kinds))
                self.new_boot(receipt)
                post, code, passed, kinds = self.run_reboot(name + ".post", preboot=pre["operationId"])
                self.assertEqual((0, None, True, None), (code, passed["failure"], passed["windows"]["installedPackage"], passed["preboot"]))
                self.assertEqual({"phase": "post", "preboot": pre["operationId"],
                                  "readinessReboot": {"recoveryId": recovery, "operationId": operation, "shutdownAcknowledged": True}},
                                 {key: value for key, value in passed["reboot"].items() if key != "autostart"})
                self.assertNotIn("declare", passed["stage"])
                worker = self.qga.requests_seen[-1]["worker"]
                config = worker["postbootAcceptance"]
                self.assertEqual(("windows-postboot-final", root + "\\workspace", root + "\\event-000007-reboot-checkpoint.json"),
                                 (worker["action"], worker["workspace"], config["checkpointPath"]))
                self.assertIn(root + "\\workspace", [pin["path"] for pin in worker["directoryPins"]])
                planner.worker_request({key: worker[key] for key in job._COMMON_FIELDS | {"pythonRuntime"}}, worker["action"],
                                       **{key: worker[key] for key in ("cliPath", "workspace", "productVersion", "postbootAcceptance")})
        self.assertEqual([], self.classify()["unresolved"])

    def test_each_reboot_preboot_has_the_system_run_plant_its_legacy_task_and_no_other_row_does(self):
        # Native 5594b6f5: an unelevated ordinary token may not register the HighestAvailable task, so the SYSTEM run
        # plants it from the pinned planter, for the ordinary user, before the owner it then starts.
        for name in ("windows-reboot-reconnect", "windows-reboot-explicit-off", "windows-autostart-migration"):
            with self.subTest(name=name):
                self.fresh_history()
                pre, code, receipt, kinds = self.run_reboot(name + ".pre")
                self.assertEqual(0, code)
                source = next(source for kind, source in reversed(self.qga.programs) if kind == "system-run")
                legacy = program_input(source)["legacyAutostart"]
                worker = self.qga.requests_seen[-1]["worker"]
                inputs = worker["postbootAcceptance"]["autostartInputs"]
                pin = next(pin for pin in worker["filePins"] if pin["path"] == inputs["migrationScriptPath"])
                self.assertEqual({"planterPin": pin, "guiPath": inputs["guiPath"], "workspace": inputs["workspace"], "principalSid": SID}, legacy)
                self.assertEqual(planner.POSTBOOT_ROLE_HASHES["migrationScript"], pin["sha256"])
                self.assertEqual("changed", receipt["reboot"]["autostart"])
        for name in ("windows-reboot-reconnect.post", "windows-query-owner-gui-reconnect"):
            self.assertIsNone(job.legacy_autostart_input(driver.RECIPES[name], None, {}, None), name)
        self.assertIsNone(job.legacy_autostart_input({"workerAction": "qualification"}, None, {}, None))

    def test_a_declaration_with_any_wrong_fact_is_never_published(self):
        cases = {
            "wrong-hash": lambda rows: rows[0].update(sha256="0" * 64),
            "wrong-sid": lambda rows: rows[1].update(sid="S-1-5-21-9-9-9-1000"),
            "wrong-session": lambda rows: rows[2].update(sessionId=3),
            "owner-child": lambda rows: rows[0].update(parentPid=900),
            "owner-grandchild": lambda rows: rows[0].update(parentPid=902),
            "broken-tree": lambda rows: rows[3].update(parentPid=40),
            "before-this-boot": lambda rows: rows[4].update(creationFileTime=FILETIME),
            "no-runtime": lambda rows: rows.pop(),
            "other-image": lambda rows: rows[1].update(image=INSTALLED_ROOT + "\\vpn-control-cli.exe"),
            "other-runtime-image": lambda rows: rows[4].update(image=INSTALLED_ROOT + "\\sing-box.exe"),
            "runtime-with-the-gui-hash": lambda rows: rows[4].update(sha256=rows[0]["sha256"]),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.fresh_history()  # Each refused declaration leaves its app behind and holds its clone.
                self.change_rows = change
                plan, code, receipt, kinds = self.run_reboot("windows-reboot-reconnect.pre")
                self.assertEqual((1, "product_declaration_refused", "declare", None), (code, receipt["failure"], receipt["stage"], receipt["preboot"]))
                self.assertEqual(["system-run", "evidence-zip"], kinds[-2:])
                self.assertNotIn(job.WORKSPACE_PREFIX + plan["operationId"] + "\\product-allowance.json", self.qga.files)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
        self.change_rows = None
        for name, change in {"two-checkpoints": lambda events: events.append(events[-1]),
                             "no-owner-start": lambda events: events.pop(0)}.items():
            with self.subTest(case=name):
                self.fresh_history()
                self.change_events = change
                plan, code, receipt, kinds = self.run_reboot("windows-reboot-explicit-off.pre")
                self.assertEqual((1, "product_declaration_refused"), (code, receipt["failure"]))

    def test_a_controller_that_is_its_own_jvm_is_declared_and_admits_its_postboot(self):
        # The shape the native census of f56f4a4c recorded for the query CLI's controller, and inferred, not recorded,
        # for the GUI's: no controllerLauncher row, the controller the GUI JVM's child. Before, declaration_tree.
        def own_jvm(rows):
            launcher = next(row for row in rows if row["role"] == "controllerLauncher")
            rows.remove(launcher)
            next(row for row in rows if row["role"] == "controller")["parentPid"] = launcher["parentPid"]
        self.change_rows = own_jvm
        for name, count in (("windows-reboot-reconnect", 4), ("windows-reboot-explicit-off", 3)):
            with self.subTest(name=name):
                self.fresh_history()
                pre, code, receipt, kinds = self.run_reboot(name + ".pre")
                self.assertEqual((0, None), (code, receipt["failure"]))
                self.assertEqual(count, receipt["preboot"]["declaredProcesses"])
                allowance = json.loads(self.qga.files[job.WORKSPACE_PREFIX + pre["operationId"] + "\\product-allowance.json"])
                processes = {row["pid"]: row for row in allowance["processes"]}
                self.assertEqual(501, processes[503]["parentPid"], "the controller is declared as the GUI JVM's child")
                self.reboot(receipt)
                post, code, passed, kinds = self.run_reboot(name + ".post", preboot=pre["operationId"])
                self.assertEqual((0, None), (code, passed["failure"]))
        self.change_rows = None

    def test_a_gui_that_is_its_own_jvm_is_declared_and_admits_its_postboot(self):
        # An autostart GUI that did not relaunch, and a controller that did not either: neither launcher row, the GUI
        # the tree's root under the scheduler. No such GUI has been recorded. Before, declaration_tree.
        def both_own_jvm(rows):
            launchers = {row["role"]: row for row in rows if row["role"] in ("guiLauncher", "controllerLauncher")}
            rows[:] = [row for row in rows if row["role"] not in launchers]
            roles = {row["role"]: row for row in rows}
            roles["gui"]["parentPid"] = launchers["guiLauncher"]["parentPid"]
            roles["controller"]["parentPid"] = roles["gui"]["pid"]
        self.change_rows = both_own_jvm
        for name, count in (("windows-reboot-reconnect", 3), ("windows-reboot-explicit-off", 2)):
            with self.subTest(name=name):
                self.fresh_history()
                pre, code, receipt, kinds = self.run_reboot(name + ".pre")
                self.assertEqual((0, None), (code, receipt["failure"]))
                self.assertEqual(count, receipt["preboot"]["declaredProcesses"])
                allowance = json.loads(self.qga.files[job.WORKSPACE_PREFIX + pre["operationId"] + "\\product-allowance.json"])
                processes = {row["pid"]: row for row in allowance["processes"]}
                self.assertEqual((40, 501), (processes[501]["parentPid"], processes[503]["parentPid"]), "the GUI is the root")
                self.reboot(receipt)
                post, code, passed, kinds = self.run_reboot(name + ".post", preboot=pre["operationId"])
                self.assertEqual((0, None), (code, passed["failure"]))
        self.change_rows = None

    def test_a_postboot_without_its_own_passed_preboot_claims_nothing(self):
        def refused(prior, name="windows-reboot-reconnect.post"):
            plan, code, receipt, kinds = self.run_reboot(name, preboot=prior)
            self.assertEqual((2, "prior_preboot_unavailable", []), (code, receipt["failure"], kinds))
            self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
            self.assertFalse(self.fence(plan, ".intent.json").exists())
        refused(str(uuid.uuid4()))
        refused(self.install)
        # A preboot that failed before it changed autostart is no preboot, and holds nothing.
        self.qga.task_exit, self.change_events = 1, without_autostart
        failed, code, _, _ = self.run_reboot("windows-reboot-reconnect.pre")
        self.assertEqual(1, code)
        self.qga.task_exit, self.change_events = None, None
        refused(failed["operationId"])
        other, code, receipt, _ = self.run_reboot("windows-reboot-explicit-off.pre")
        self.assertEqual(0, code)
        refused(other["operationId"])
        plan = self.family_plan("windows-reboot-reconnect.post", prior=self.install)
        self.assertEqual(2, job.run_job(self.rt, plan, self.files))
        self.assertEqual("prior_preboot_unavailable", self.receipt(plan)["failure"])

    def test_a_changed_checkpoint_after_the_reboot_is_a_known_failure(self):
        pre, code, receipt, _ = self.run_reboot("windows-reboot-explicit-off.pre")
        self.reboot(receipt)
        key = receipt["preboot"]["operationRoot"] + "\\" + receipt["preboot"]["checkpointName"]
        self.qga.guest_data[key] += b" "
        plan, code, failed, kinds = self.run_reboot("windows-reboot-explicit-off.post", preboot=pre["operationId"])
        self.assertEqual((1, "preboot_checkpoint_changed"), (code, failed["failure"]))
        self.assertNotIn("system-run", kinds)

    def test_the_query_row_whose_run_reply_did_not_decode_ends_known_from_its_durable_result(self):
        # 906a0bb7 natively: windows-query-owner-gui-reconnect ended UNKNOWN system_run_unreadable, and every later job on
        # the clone refused prior_job_exit_unknown. The run had ended; what it found stayed in the guest unread.
        self.qga.program_exit["system-run"] = 1
        self.qga.program_stderr["system-run"] = CLOSING_THROW.encode()
        plan, code, receipt, kinds = self.run_reboot("windows-query-owner-gui-reconnect")
        self.assertEqual((1, "system_run_unreadable_settled:exit_1:BOOTSTRAP_ACTOR_OR_BOOT_CLOSING"), (code, receipt["failure"]))
        self.assertEqual(["system-run", "evidence-zip"], kinds[-2:])
        self.assertEqual(1, kinds.count("system-run"))
        self.assertEqual((True, False), (receipt["task"]["taskDeleted"], receipt["windows"]["installedPackage"]))
        self.qga.program_exit.clear()
        _, again, passed, _ = self.run_reboot("windows-query-owner-gui-reconnect")
        self.assertEqual((0, None), (again, passed["failure"]), "no prior_job_exit_unknown")

    def test_the_query_row_runs_the_preboot_action_and_declares_nothing(self):
        plan, code, receipt, kinds = self.run_reboot("windows-query-owner-gui-reconnect")
        self.assertEqual((0, None, None), (code, receipt["failure"], receipt["preboot"]))
        self.assertEqual({"phase": "none", "autostart": "untouched", "preboot": None, "readinessReboot": None}, receipt["reboot"])
        self.assertEqual(["system-run", "evidence-zip"], kinds[-2:])
        worker = self.qga.requests_seen[-1]["worker"]
        self.assertEqual(("windows-preboot-reboot", "query-first"), (worker["action"], worker["postbootAcceptance"]["scenario"]))
        self.assertNotIn(job.WORKSPACE_PREFIX + plan["operationId"] + "\\product-allowance.json", self.qga.files)

    def test_the_runtime_digest_comes_only_from_the_installed_record(self):
        # Before, every reboot row looked for a loose installed sing-box.exe, which the package never has, and failed here.
        layout = self.qga.installed_tree
        cases = {"absent": None, "no-authority": authority_record(self.runtime, runtimeAuthority=None),
                 "short-digest": authority_record("ab" * 16), "duplicate-key": b'{"schemaVersion":1,"schemaVersion":1}\n'}
        for name, raw in cases.items():
            with self.subTest(case=name):
                # A fresh base install whose installed tree already holds this record.
                self.qga.registration, self.qga.trees[INSTALLED_ROOT], self.qga.evidence_factory = [], ([], []), None
                if raw is None:
                    self.qga.installed_tree = ([path for path in layout[0] if not path.endswith("native-helpers.json")], layout[1])
                else:
                    self.qga.installed_tree, self.qga.guest_data[AUTHORITY] = layout, raw
                self.install, _ = self.install_base()
                self.qga.evidence_factory = self.evidence
                plan, code, receipt, kinds = self.run_reboot("windows-reboot-reconnect.pre")
                self.assertEqual((1, "installed_runtime_authority", "publish"), (code, receipt["failure"], receipt["stage"]))
                self.assertNotIn("system-run", kinds)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])

    def test_only_the_readiness_reboot_from_the_preboot_boot_admits_its_postboot(self):
        pre, code, receipt, _ = self.run_reboot("windows-reboot-reconnect.pre")
        self.assertEqual(0, code)
        self.new_boot(receipt)  # A later boot readiness-reboot never submitted: a crash or a restart.

        def refused():
            plan, code, refused, kinds = self.run_reboot("windows-reboot-reconnect.post", preboot=pre["operationId"])
            self.assertEqual((2, "prior_preboot_reboot_unproven", []), (code, refused["failure"], kinds))
            for path in self.vm.glob("readiness-recovery-*"):
                path.unlink()
        refused()
        cases = {"a-resume": {"action": "resume"}, "another-boot": {"boot": str(int(receipt["preboot"]["bootFileTimeUtc"]) + 10)},
                 "one-declared-process-missing": {"products": receipt["preboot"]["declaredProcesses"] - 1},
                 "a-product-row-the-census-did-not-know": {"known": False}}
        for name, change in cases.items():
            with self.subTest(case=name):
                self.submit_reboot(receipt, **change)
                refused()
        self.submit_reboot(receipt)
        self.submit_reboot(receipt)
        refused()  # Two from one boot: which one rebooted is not known.
        recovery, operation = self.submit_reboot(receipt)
        plan, code, passed, _ = self.run_reboot("windows-reboot-reconnect.post", preboot=pre["operationId"])
        self.assertEqual((0, {"recoveryId": recovery, "operationId": operation, "shutdownAcknowledged": True}),
                         (code, passed["reboot"]["readinessReboot"]))
        self.assertEqual([], self.classify()["unresolved"])

    def test_a_postboot_refuses_a_preboot_that_ran_on_another_install(self):
        pre, code, receipt, _ = self.run_reboot("windows-reboot-explicit-off.pre")
        self.assertEqual(0, code)
        # The same package and version installed again over another layout: another installed tree.
        files, directories = self.qga.installed_tree
        self.qga.installed_tree = (sorted([*files, "app/extra.jar"]), directories)
        reset, code, _, _ = self.run_family("windows-msi-base-reset")
        self.assertEqual(0, code)
        self.reboot(receipt)
        self.install = reset["operationId"]
        plan, code, refused, kinds = self.run_reboot("windows-reboot-explicit-off.post", preboot=pre["operationId"])
        self.assertEqual((2, "prior_preboot_other_install", []), (code, refused["failure"], kinds))

    def test_a_preboot_that_changed_autostart_holds_reboot_rows_until_its_postboot_passes(self):
        def refused(scenario, reason="reboot_chain_open", **options):
            plan, code, refused, kinds = self.run_reboot(scenario, **options)
            self.assertEqual((2, reason, []), (code, refused["failure"], kinds))
        pre, code, receipt, _ = self.run_reboot("windows-reboot-explicit-off.pre")
        self.assertEqual(0, code)
        # Its app runs from the task it registered: another preboot would meet that task while its own serve runs.
        refused("windows-reboot-reconnect.pre")
        refused("windows-query-owner-gui-reconnect")
        self.reboot(receipt)
        post, code, _, _ = self.run_reboot("windows-reboot-explicit-off.post", preboot=pre["operationId"])
        self.assertEqual(0, code)
        refused("windows-reboot-explicit-off.post", "prior_preboot_unavailable", preboot=pre["operationId"])
        # A preboot whose owner never reached autostart leaves nothing behind.
        self.qga.task_exit, self.change_events = 1, without_autostart
        early, code, receipt, _ = self.run_reboot("windows-reboot-reconnect.pre")
        self.assertEqual((1, "untouched"), (code, receipt["reboot"]["autostart"]))
        # One that did is never closed on this clone: a new attempt is a new operation on another clone.
        self.change_events = None
        failed, code, receipt, _ = self.run_reboot("windows-reboot-reconnect.pre")
        self.assertEqual((1, "changed"), (code, receipt["reboot"]["autostart"]))
        self.qga.task_exit = None
        refused("windows-reboot-explicit-off.pre")
        refused("windows-reboot-reconnect.post", "prior_preboot_unavailable", preboot=failed["operationId"])
        plan, code, _, _ = self.run_family("windows-packaged-cli-smoke", prior=self.install)
        self.assertEqual(0, code, "a row that is no reboot row is not held")

    def test_the_traffic_input_is_the_pinned_fixed_body(self):
        value = json.loads(job.traffic_input())
        self.assertEqual(job.UPSTREAM_TOKEN.encode("ascii").hex(), value["expectedBodyHex"])
        from agent_tools import windows_postboot_source_roles as source_roles
        self.assertEqual(source_roles.UPSTREAM_TOKEN, job.UPSTREAM_TOKEN)
        self.assertEqual(job.DECLARED_ROLES, ("guiLauncher", "gui", "controllerLauncher", "controller", "runtime"))


_PROXY_TLS = []


def proxy_tls():
    """One generated key for this module: making it is the slow part, and its own tests live in test_windows_proxy_lifecycle."""
    if not _PROXY_TLS:
        from agent_tools import windows_scenario_proxy as proxy
        _PROXY_TLS.append(proxy.material(random.Random(5).getrandbits, 1793000000))
    return _PROXY_TLS[0]


def proxy_inputs(raw):
    """The literal harness's two constants, read as the dedicated driver reads them: no statement runs."""
    tree = ast.parse(raw.decode("ascii"))
    values = {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)}
    if set(values) != {"LIFECYCLE_INPUTS", "SYSTEM_COLLECTOR_CLOSE_HOLD"} or len(tree.body) != 3:
        raise AssertionError("harness is not literal")
    return values


class ProxyFamilyBase(FamilyBase):
    """windows-proxy-lifecycle.<variant> on the same fake VM: an installed base whose app folder holds the runtime's jar."""

    def setUp(self):
        super().setUp()
        files, directories = self.qga.installed_tree
        self.qga.installed_tree = (sorted(files + ["app/desktopApp.jar", "app/skiko-awt.jar"]), directories)
        self.material_calls = []
        loaded = job.Job._load

        def load(instance, name):
            module = loaded(instance, name)
            if name == "windows_scenario_proxy":
                module.material = lambda randbits, now: self.material_calls.append((randbits, now)) or proxy_tls()
            return module
        patcher = mock.patch.object(job.Job, "_load", load)
        patcher.start()
        self.addCleanup(patcher.stop)


class ProxyFamilyTests(ProxyFamilyBase):
    def test_every_proxy_row_runs_on_one_installed_base_and_refuses_each_mutated_request(self):
        install, base = self.install_base()
        tree, tls = base["installed"]["treeSha256"], proxy_tls()
        runtime_sha = hashlib.sha256(self.qga.runtime_bytes).hexdigest()
        captures, original = {}, job.assert_closed

        def record(row, requests, expected):
            captures[row["proxy"]["variant"]] = json.loads(json.dumps([row, requests, expected]))
            return original(row, requests, expected)
        for variant in driver.PROXY_VARIANTS:
            scenario = "windows-proxy-lifecycle." + variant
            with self.subTest(variant=variant):
                with mock.patch.object(job, "assert_closed", record):
                    plan, code, receipt, kinds = self.run_family(scenario, prior=install)
                self.assertEqual((0, None), (code, receipt["failure"]))
                self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
                self.assertEqual(tree, receipt["installed"]["treeSha256"], "a proxy row leaves the one base as it found it")
                self.assertLess(kinds.index("runtime-extract"), kinds.index("system-run"))
                self.assertIs(job.secrets.randbits, self.material_calls[-1][0], "the key comes from the host's own CSPRNG")
                seen = self.qga.requests_seen[-1]
                worker, workspace = seen["worker"], job.WORKSPACE_PREFIX + plan["operationId"]
                root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
                # The driver's --version probe runs this launcher and expects this admitted version.
                self.assertEqual(("windows-proxy-lifecycle", workspace + "\\windows_lifecycle_cases.py", workspace + "\\proxy-harness.py",
                                  root + "\\workspace", INSTALLED_ROOT + "\\vpn-control-cli.exe", VERSION),
                                 (worker["action"], worker["casesPath"], worker["harnessPath"], worker["workspace"], worker["cliPath"],
                                  worker["productVersion"]))
                pins = {pin["path"]: pin for pin in worker["filePins"]}
                self.assertEqual(runtime_sha, pins[workspace + "\\sing-box.exe"]["sha256"])
                for role, leaf in driver.RECIPES[scenario]["generated"]:
                    self.assertEqual(hashlib.sha256(self.qga.files[workspace + "\\" + leaf]).hexdigest(), pins[workspace + "\\" + leaf]["sha256"])
                for role in ("certificate", "privateKey", "trustStore"):
                    self.assertEqual(tls[role], self.qga.files[workspace + "\\" + dict(driver.RECIPES[scenario]["generated"])[role]])
                inputs = proxy_inputs(self.qga.files[workspace + "\\proxy-harness.py"])["LIFECYCLE_INPUTS"]
                self.assertEqual((variant, "a" * 40, runtime_sha, plan["operationId"], root + "\\workspace\\runtime\\tools\\sing-box.exe"),
                                 (inputs["variant"], inputs["sourceSha"], inputs["runtime"]["runtimeSha256"], inputs["runtime"]["operationId"],
                                  inputs["runtime"]["runtimeImagePath"]))
                self.assertEqual("sha256-" + self.packages["targetPackage"]["sha256"], inputs["runtime"]["installedAdmissionArtifactId"])
                self.assertEqual(variant in driver._PROXY_BRANCH_VARIANTS, "branch" in inputs)
                if "branch" in inputs:
                    self.assertEqual((workspace + "\\sing-box.exe", runtime_sha), (inputs["branch"]["fixtureRuntimeToolPath"], inputs["branch"]["runtimeSha256"]))
                if variant == "gui-pending":
                    self.assertEqual(INSTALLED_ROOT + "\\vpn-control.exe", inputs["gui"]["guiPath"])
                    self.assertIn(inputs["gui"]["guiPath"], pins, "the GUI is the installed tree's own pinned launcher")
                self.assertEqual(variant == "scheduled-refresh", "scheduled" in inputs)
                if "scheduled" in inputs:
                    # The GUI the census looks for is the installed tree's own pinned launcher; the sampler input is the job's.
                    self.assertEqual(INSTALLED_ROOT + "\\vpn-control.exe", inputs["scheduled"]["guiPath"])
                    for key in ("guiPath", "trafficWorkerPath", "trafficInputPath"):
                        self.assertIn(inputs["scheduled"][key], pins)
                    self.assertEqual(workspace + "\\windows_lifecycle_scheduled_cases.py", inputs["modules"]["scheduled"])
                self.assertEqual(variant == "no-tray-close", "noTray" in inputs)
                if "noTray" in inputs:
                    # The lease starts the installed tree's own pinned launcher; the sampler input is the job's.
                    self.assertEqual(INSTALLED_ROOT + "\\vpn-control.exe", inputs["noTray"]["guiPath"])
                    for key in ("guiPath", "trafficWorkerPath", "trafficInputPath"):
                        self.assertIn(inputs["noTray"][key], pins)
                    self.assertEqual(workspace + "\\windows_no_tray_desktop.py", inputs["modules"]["noTray"])
                for path in (*inputs["modules"].values(), inputs["runtime"]["fixtureWorkerPath"], inputs["runtime"]["socksSourcePath"],
                             inputs["runtime"]["httpsSourcePath"], inputs["runtime"]["certificatePath"], inputs["runtime"]["trustStorePath"]):
                    self.assertIn(path, pins, "every file the harness names is held by the worker")
                planner.validate_closure(worker)
                self.assertEqual([], self.pins_under(seen["bootstrap"], INSTALLED_ROOT), "installed pins live only in the worker request")
                self.assertNotIn(workspace + "\\proxy-localhost.key", {pin["path"] for pin in seen["bootstrap"]["filePins"]})
        self.assertEqual([], self.classify()["unresolved"])
        self.assertEqual(set(driver.PROXY_VARIANTS), set(captures))
        # The loop takes its rows from the table, so a table without the row would leave the no-tray assertions above unrun.
        self.assertIn("no-tray-close", sorted(captures))
        for variant, captured in captures.items():
            job.assert_closed(*captured)
            for name, change in self.mutations().items():
                with self.subTest(variant=variant, change=name):
                    row, requests, expected = json.loads(json.dumps(captured))
                    change(row, requests, expected)
                    with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                        job.assert_closed(row, requests, expected)

    def test_a_runtime_that_is_not_the_installed_trees_own_is_a_known_failure(self):
        install, _ = self.install_base()
        cases = (("another-jar-pin", lambda runtime: runtime["jarPin"].update(sha256="0" * 64)),
                 ("jar-outside-the-tree", lambda runtime: runtime["jarPin"].update(path=INSTALLED_ROOT + "\\app\\other.jar")),
                 ("another-target", lambda runtime: runtime["filePin"].update(path=PROFILE + "\\sing-box.exe")),
                 ("another-entry", lambda runtime: runtime.update(entry="bin/windows-amd64/other.exe")))
        for name, change in cases:
            with self.subTest(name=name):
                self.qga.runtime_reply = change
                plan, code, receipt, kinds = self.run_family("windows-proxy-lifecycle.generated", prior=install)
                self.assertEqual((1, "publisher_runtime_receipt"), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
        self.qga.runtime_reply = None
        for jars, reason in (({"app/desktopApp.jar", "app/skiko-awt.jar"}, "publisher_refused:publish-runtime:PUB_RUNTIME_ENTRY_COUNT"),
                             (set(), "publisher_refused:publish-runtime:PUB_RUNTIME_ENTRY_COUNT")):
            with self.subTest(jars=sorted(jars)):
                self.qga.runtime_jars = jars
                plan, code, receipt, kinds = self.run_family("windows-proxy-lifecycle.find-best-success", prior=install)
                self.assertEqual((1, reason), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)

    def test_an_installed_tree_without_a_jar_never_reaches_the_guest_for_its_runtime(self):
        self.qga.installed_tree = (["vpn-control-cli.exe", "vpn-control.exe"], [])
        install, _ = self.install_base()
        plan, code, receipt, kinds = self.run_family("windows-proxy-lifecycle.find-best-cancel", prior=install)
        self.assertEqual((1, "installed_runtime_jar_absent"), (code, receipt["failure"]))
        self.assertNotIn("runtime-extract", kinds)

    def test_a_proxy_row_needs_a_passed_install_of_its_own_package(self):
        foreign = self.run_family("windows-ordinary-qualification")[0]["operationId"]
        for variant in driver.PROXY_VARIANTS:
            scenario = "windows-proxy-lifecycle." + variant
            with self.subTest(variant=variant):
                for prior in (str(uuid.uuid4()), foreign):
                    plan, code, receipt, kinds = self.run_family(scenario, prior=prior)
                    self.assertEqual((2, "prior_install_unavailable", []), (code, receipt["failure"], kinds))
                    self.assertFalse(self.fence(plan, ".intent.json").exists(), "a refused job anchors nothing")
        install, _ = self.install_base()
        other = random.Random(9).randbytes(100)
        self.packages["targetPackage"] = {"sha256": hashlib.sha256(other).hexdigest(), "bytes": len(other)}
        plan, code, receipt, kinds = self.run_family("windows-proxy-lifecycle.large", prior=install)
        self.assertEqual((2, "prior_install_other_package", []), (code, receipt["failure"], kinds))
        self.assertFalse(self.fence(plan, ".intent.json").exists())

    @staticmethod
    def mutations():
        """Each change a caller might try on a built proxy request; every one must be refused."""
        def worker(change):
            return lambda row, requests, expected: change(requests["worker"])

        def pin_named(leaf):
            def change(w):
                next(item for item in w["filePins"] if item["path"].endswith("\\" + leaf)).update(sha256="2" * 64)
            return change
        return {
            "cases-is-harness": worker(lambda w: w.update(casesPath=w["harnessPath"])),
            "harness-is-cases": worker(lambda w: w.update(harnessPath=w["casesPath"])),
            "action": worker(lambda w: w.update(action="windows-public-update")),
            "generic-action": worker(lambda w: w.update(action="disconnected-cli-config")),
            "free-argv": worker(lambda w: w.update(qualificationArgv=["cmd.exe"])),
            "runtime-dropped": worker(lambda w: w["filePins"].remove(next(item for item in w["filePins"] if item["path"].endswith("\\sing-box.exe")))),
            "runtime-changed": worker(pin_named("sing-box.exe")),
            "harness-changed": worker(pin_named("proxy-harness.py")),
            "key-changed": worker(pin_named("proxy-localhost.key")),
            "driver-changed": worker(pin_named("windows_ordinary_dedicated_driver.py")),
            "extra-pin": worker(lambda w: w["filePins"].append(dict(w["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
            "workspace": worker(lambda w: w.update(workspace=w["workspace"] + "-other")),
            "bootstrap-mode": lambda row, requests, expected: requests["bootstrap"]["bootstrap"].update(mode="qualification"),
            "no-worker": lambda row, requests, expected: requests.update(worker=None),
        }


class TunQga(FakeQga):
    """The same peer; a TUN row's context also reads the administrator its prompt would be approved with."""

    def _guest_exec(self, arguments):
        self.admin_requested = "administratorSid=" in base64.b64decode(arguments["input-data"]).decode("ascii")
        return super()._guest_exec(arguments)

    def _context(self):
        terminal = super()._context()
        if not self.admin_requested:
            return terminal
        value = json.loads(gzip.decompress(base64.b64decode(base64.b64decode(terminal["out-data"]))))
        value["administratorSid"] = TUN_ADMIN_SID
        return {"exited": True, "exitcode": 0, "out-data": out_data(value)}


TUN_ADMIN_SID = "S-1-5-21-1-2-3-500"


class HeldPin:
    """A worker request pin as the dedicated driver holds it: the published bytes, read back."""

    def __init__(self, pin, raw):
        self.record, self.raw, self.directory = pin, raw, False

    def digest(self, return_bytes=False, maximum=0):
        return self.raw if return_bytes else self.record["sha256"]


class ScopedTunFamilyTests(ProxyFamilyBase):
    """windows-scoped-tun.restart-deny on the fake VM: the proxy family's job plus the TUN stages, every stage input the job's own."""

    def setUp(self):
        super().setUp()
        self.qga = TunQga()
        files, directories = self.qga.installed_tree
        self.qga.installed_tree = (sorted(files + ["app/desktopApp.jar", "app/skiko-awt.jar"]), directories)
        self.rt = FakeRuntime(self.vm, self.qga)

    def run_tun(self, variant, install, **changes):
        plan = self.family_plan("windows-scoped-tun." + variant, prior=install)
        plan.update(administrator="recoveryadmin", **changes)
        self.addCleanup(self.forget_modules, plan["operationId"])
        start = len(self.qga.programs)
        code = job.run_job(self.rt, plan, self.files)
        return plan, code, self.receipt(plan), self.qga.programs[start:]

    def test_the_denial_row_publishes_the_stages_with_inputs_from_this_job_alone(self):
        from agent_tools import windows_ordinary_dedicated_driver as dedicated
        from agent_tools import windows_tun_stages as stages
        from agent_tools.windows_system_collector import collector_contract as contract
        install, base = self.install_base()
        plan, code, receipt, programs = self.run_tun("restart-deny", install)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        kinds = [kind for kind, _ in programs]
        self.assertLess(kinds.index("runtime-extract"), kinds.index("system-run"))
        self.assertIn("administratorSid=", programs[kinds.index("context")][1], "the context reads the approving administrator's SID")
        run = program_input(programs[kinds.index("system-run")][1])
        self.assertEqual(["scoped-tun-awaiting-current-input"], run["uacKinds"], "the status reports the prompt event the client polls for")
        workspace, operation = job.WORKSPACE_PREFIX + plan["operationId"], plan["operationId"]
        root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + operation
        worker = self.qga.requests_seen[-1]["worker"]
        self.assertEqual(("windows-proxy-lifecycle", workspace + "\\windows_lifecycle_cases.py", workspace + "\\proxy-harness.py"),
                         (worker["action"], worker["casesPath"], worker["harnessPath"]))
        inputs = proxy_inputs(self.qga.files[workspace + "\\proxy-harness.py"])["LIFECYCLE_INPUTS"]
        tun = inputs["tun"]
        self.assertEqual(set(stages.FIELDS), set(tun), "a denial carries no sampler")
        self.assertEqual({"schemaVersion": 1, "variant": "restart-deny", "pendingLocation": "Owned B",
                          "runtimeConfigPath": root + "\\workspace\\runtime-config.json", "guiPath": INSTALLED_ROOT + "\\vpn-control.exe",
                          "installedAdmissionArtifactId": "sha256-" + self.packages["targetPackage"]["sha256"],
                          "ordinaryContextArtifactId": inputs["runtime"]["ordinaryContextArtifactId"],
                          "expectedApprovingAdminSid": TUN_ADMIN_SID, "uacDecisionId": job.decision_id(operation),
                          "programData": "C:\\ProgramData", "collectorSourceSha256": contract.COLLECTORS["tun"]}, tun)
        self.assertEqual(stages.decision_id(operation), tun["uacDecisionId"], "the stages recompute the same one decision")
        self.assertEqual(workspace + "\\windows_tun_stages.py", inputs["modules"]["tun"])
        pins = {pin["path"]: pin for pin in worker["filePins"]}
        for path in (*inputs["modules"].values(), tun["guiPath"]):
            self.assertIn(path, pins, "every file the stages name is held by the worker")
        self.assertNotIn(workspace + "\\windows_tun_direct_sampler.py", pins)
        planner.validate_closure(worker)
        # The dedicated driver admits these inputs exactly as published, with the joins it checks.
        owner = types.SimpleNamespace(operation=operation, raw_limit=16 * 1024 * 1024,
                                      by_path={path.casefold(): HeldPin(pin, self.qga.files.get(path, b"")) for path, pin in pins.items()})
        self.assertIs(inputs, dedicated.lifecycle_inputs(owner, inputs))
        self.assertEqual([], self.classify()["unresolved"])

    def test_the_stage_inputs_follow_this_job_and_no_other(self):
        install, _ = self.install_base()
        first, _, _, _ = self.run_tun("restart-deny", install)
        second, code, _, _ = self.run_tun("restart-deny", install)
        self.assertEqual(0, code)
        values = [proxy_inputs(self.qga.files[job.WORKSPACE_PREFIX + plan["operationId"] + "\\proxy-harness.py"])["LIFECYCLE_INPUTS"]["tun"]
                  for plan in (first, second)]
        self.assertEqual([job.decision_id(first["operationId"]), job.decision_id(second["operationId"])], [value["uacDecisionId"] for value in values])
        self.assertNotEqual(values[0]["uacDecisionId"], values[1]["uacDecisionId"])

    def test_a_context_without_the_administrator_sid_never_reaches_publish(self):
        install, _ = self.install_base()
        self.qga.admin_requested = False
        original = self.qga._context
        self.qga._context = lambda: FakeQga._context(self.qga)  # The guest answered without the account's SID.
        plan, code, receipt, programs = self.run_tun("restart-deny", install)
        self.qga._context = original
        self.assertEqual((1, "context_unreadable"), (code, receipt["failure"]))
        self.assertEqual(["context"], [kind for kind, _ in programs])


JOB_ID = "88888888-9999-4aaa-8bbb-cccccccccccc"
PRODUCT_OPERATION = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
BASE = "2.2.14"
ADMIN_SID = "S-1-5-21-1-2-3-500"
# A grant row's guest: the base install's helper and the product build's record of it, and the processes a SYSTEM census
# of the CLI and helper images finds: the serve the owner started, the JVM it relaunched into, the job's coordinator,
# elevated as the approving administrator, and its original-user worker.
HELPER_RELATIVE = "app/native/windows-amd64/vpn-control-install-helper.exe"
MANIFEST_RELATIVE = "app/native/windows-amd64/native-helpers.json"
HELPER_BYTES = b"MZ fake vpn-control-install-helper"
CLI_PATH = INSTALLED_ROOT + "\\vpn-control-cli.exe"
HELPER_PATH = INSTALLED_ROOT + "\\" + HELPER_RELATIVE.replace("/", "\\")
SERVE_PID, JVM_PID, COORDINATOR_PID, WORKER_PID, RETURNED_PID = 903, 913, 921, 922, 950
SERVE_BIRTH, JVM_BIRTH, COORDINATOR_BIRTH, WORKER_BIRTH = 134368653065000004, 134368653065000006, 134368653065000020, 134368653065000021
SESSION = 2
WORKER_READY = PROFILE + "\\AppData\\Local\\vpn-control-install-inputs\\" + JOB_ID + "\\worker-ready.json"
PROTECTED_RECEIPT = "C:\\ProgramData\\vpn-control-install-jobs\\" + JOB_ID + "\\status.json"
BACKUP_JOURNAL = {"privilege": "SeBackupPrivilege", "scope": "thread-impersonation", "access": 0x80020000, "share": 1, "flags": 0x02200000,
                  "processStateBefore": 1, "enabledForOpen": True, "disabledAfterOpen": True, "reverted": True, "openError": 0,
                  "processStateAfter": 1}


def helper_manifest(helper=HELPER_BYTES, **changes):
    """native-helpers.json as scripts/windows_native_helpers.py writes it, naming the installer helper's own bytes."""
    artifact = {"name": "vpn-control-install-helper.exe", "sha256": hashlib.sha256(helper).hexdigest(), "sizeBytes": len(helper),
                "minimumWindowsBuild": 22621, "operations": ["validate-only", "install-user", "install-coordinator"], "machine": "AMD64",
                "sections": [], "clrHeader": False, "imports": [], "delayImports": [], "dependentLoadFlags": 2048, **changes}
    broker = dict(artifact, name="vpn-control-vpn-broker.exe", operations=["authenticated-runtime-channel"])
    return (json.dumps({"schemaVersion": 1, "policySha256": "e" * 64, "artifacts": [artifact, broker],
                        "runtimeAuthority": {"runtimeSha256": "d" * 64, "runtimeSizeBytes": 41943040, "authoritySourceSha256": "f" * 64}},
                       indent=2, sort_keys=True) + "\n").encode()


def process_row(pid, parent, birth, image, argv, sid, elevated, *, image_bytes, parent_row=None):
    """One process as the publisher's census describes it through its own handle (VpnScenarioObserver.Describe)."""
    return {"pid": pid, "parentPid": parent, "openError": None, "creationFileTime": str(birth), "alive": True, "image": image,
            "argv": list(argv), "token": {"sid": sid, "sessionId": SESSION, "elevated": elevated, "elevationType": 2 if elevated else 1},
            "imageSha256": hashlib.sha256(image_bytes).hexdigest(), "imageSizeBytes": len(image_bytes),
            "parent": parent_row or {"pid": parent, "openError": 87, "alive": None, "creationFileTime": None, "image": None}}


def grant_processes():
    """The serve the owner started and the JVM it relaunched into; then the job's coordinator, whose parent the owner was
    and which has exited at the handoff, and the worker whose parent is the coordinator. Both name the JVM as owner."""
    cli = b"exe:" + BASE.encode()
    owner = [str(JVM_PID), str(JVM_BIRTH)]
    return [process_row(SERVE_PID, 902, SERVE_BIRTH, CLI_PATH, [CLI_PATH, "--state-dir", "w", "serve"], SID, 0, image_bytes=cli),
            process_row(JVM_PID, SERVE_PID, JVM_BIRTH, CLI_PATH, [CLI_PATH, "--state-dir", "w", "serve"], SID, 0, image_bytes=cli,
                        parent_row={"pid": SERVE_PID, "openError": None, "alive": True, "creationFileTime": str(SERVE_BIRTH), "image": CLI_PATH}),
            process_row(COORDINATOR_PID, JVM_PID, COORDINATOR_BIRTH, HELPER_PATH, [HELPER_PATH, "install-coordinator", JOB_ID, *owner], ADMIN_SID, 1,
                        image_bytes=HELPER_BYTES),
            process_row(WORKER_PID, COORDINATOR_PID, WORKER_BIRTH, HELPER_PATH, [HELPER_PATH, "install-user", JOB_ID, *owner], SID, 0,
                        image_bytes=HELPER_BYTES, parent_row={"pid": COORDINATOR_PID, "openError": None, "alive": True,
                                                              "creationFileTime": str(COORDINATOR_BIRTH), "image": HELPER_PATH})]


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def watch_observations(request, **changes):
    """What native_collector.watch_cancelled_installer publishes for a cancelled install: armed before either actor, the job's
    coordinator (AppInfo's child of the controller) and its worker (the coordinator's), each seen live and then gone."""
    helper, controller = request["fileInputs"]["cancelWatchHelper"], request["actors"]["controller"]

    def row(role, pid, parent, birth, sid, elevated):
        return {"role": role, "pid": pid, "parentPid": parent, "creationFileTime": birth, "image": helper["path"], "sha256": helper["sha256"],
                "sizeBytes": helper["sizeBytes"], "sid": sid, "sessionId": SESSION, "elevated": elevated, "elevationType": 2 if elevated else 1,
                "verb": "install-coordinator" if role == "coordinator" else "install-user", "liveWhenSeen": True, "seenAfterSeconds": 41.5,
                "jobId": JOB_ID, "argv0MatchesImage": True, "originalAbsent": True, "reason": "same-handle-signaled", "exitFileTime": birth + 900}
    value = {"helper": dict(helper), "controller": {"pid": controller["pid"], "creationFileTime": controller["creationFileTime"]},
             "armedBeforeActors": True, "actors": [row("coordinator", COORDINATOR_PID, JVM_PID, COORDINATOR_BIRTH, ADMIN_SID, 1),
                                                    row("worker", WORKER_PID, COORDINATOR_PID, WORKER_BIRTH, SID, 0)],
             "others": [], "missed": 0, "jobId": JOB_ID, "complete": True, "timedOut": False, "polls": 812, "watchedSeconds": 64.2}
    value.update(changes)
    return value


def release_writer_sddl(sid):
    """What the release a release program publishes reads back as: PublishMachineFile (system_collector_native.cs) creates it
    with this protected descriptor, and a protected DACL given at create time reads back without the auto-inherited flag,
    as every CreateDirectory-made collector root did natively (723417ea)."""
    native = (ROOT / "agent_tools/windows_system_collector/system_collector_native.cs").read_text(encoding="utf-8")
    [prefix] = re.findall(r'ConvertStringSecurityDescriptorToSecurityDescriptor\("(O:SYD:[^"]*)"\+ordinarySid\+"\)"', native)
    return prefix + sid + ")"


def release_published_forms(source, sid):
    """The forms the rendered release program takes for the release it published, followed from its own text."""
    def literal(name):
        [value] = re.findall(r"^\$" + name + r"='([^']*)'\+\$request\.context\.ordinarySid\+'\)'$", source, re.M)
        return value + sid + ")"
    if "$publishedForms -cnotcontains $publishedSecurity[1]" in source:
        aces = literal("fileAces")
        [forms] = re.findall(r"^\$publishedForms=@\((.*)\)$", source, re.M)
        return [prefix + aces for prefix in re.findall(r"\('([^']*)'\+\$fileAces\)", forms)]
    if "$publishedSecurity[1] -cne $required" in source:
        return [literal("required")]
    raise AssertionError("release publication check changed")


class UpdateQga(FakeQga):
    """The same wire peer, plus what an update row's owner and SYSTEM collector would leave: the owner asks for each of its
    stages once the one before was served, and its task ends after the release.

    A SYSTEM open of the product's owner-only not-started disposition is refused unless the rendered publisher reads it
    through Read-BackupPin, the template's SeBackupPrivilege reader: that is the guest this fake stands for. Nothing here
    proves what that reader does on Windows; test_windows_update_grant_collectors runs it only where Windows runs it."""

    def __init__(self):
        super().__init__()
        self.collectors, self.releases, self.served, self.request_pins = [], [], [], []
        self.run_pid = None
        self.run_polls = None  # Polls before the SYSTEM run returns; by default it waits on its collectors.
        self.needs = ["before-install", "terminal-actors"]
        self.parked_files = []  # What the run's status names as parked.
        self.verified = {}
        self.disposition = b'{"disposition":"NOT_STARTED"}'
        self.source = ""
        self.installed_tree = (sorted({*self.installed_tree[0], HELPER_RELATIVE, MANIFEST_RELATIVE}),
                               sorted({*self.installed_tree[1], "app/native", "app/native/windows-amd64"}))
        self.guest_data.update({HELPER_PATH: HELPER_BYTES, INSTALLED_ROOT + "\\" + MANIFEST_RELATIVE.replace("/", "\\"): helper_manifest()})
        self.processes = grant_processes()
        self.product_files = {}
        self.returned = None  # The case's record of the actors it expects gone before returned-cleanup.
        self.update_effect = None  # What the product's own update leaves once a passed update task ends: None leaves the base.
        self.effect_pending = False
        self.copy = None  # (pid, birth) of the participating copy the case started, as its child events record it.
        self.watch = None  # What a cancel watch saw: the observations its before-install collector publishes after its own.
        self.watch_polls = 0  # Status polls of the SYSTEM run's copy while the watch collector runs.
        # Polls any other collector program stays open after it published: natively its proof and teardown, which on NE3
        # outlasted the owner's next step by two minutes (b53e32c5, 27c2f7b8). 0 ends it at its first status read.
        self.collector_polls = 0
        self.status_reads = []  # Which program, if any, was open while the status copy was read.
        self.root_form = "P"  # The DACL control a collector root reads back: natively P.
        # The release program, as its rendered text says it behaves: it publishes the release, which frees the owner, then
        # checks what it published against the forms it takes and parks for good on any other, naming why when its text
        # does. release_seconds is how long it works before it returns, on the runtime's clock (clock).
        self.release_seconds = 0
        self.release_publishes = True  # False: it parks before publishing, with release_park_reason, and the owner waits.
        self.release_park_reason = "ACK_ORIGINAL_UNKNOWN"
        self.clock = lambda: 0.0
        self.child_session = 0  # The worker session a collector's proof carries: null where the bootstrap read none (72c2fa02).

    def install(self, worker):
        """An update task's own effect is the product's installer, not msiexec's: whatever update_effect leaves, once the
        SYSTEM run returns. A run that never returns leaves the guest as it was."""
        if worker["action"] != "windows-public-update":
            return super().install(worker)
        self.effect_pending = self.update_effect is not None

    def _guest_exec_status(self, arguments):
        row = self.pending.get(arguments["pid"])
        if row is not None and self.clock() < row.get("until", 0):
            return {"exited": False}
        terminal = super()._guest_exec_status(arguments)
        if arguments["pid"] == self.run_pid and terminal.get("exited") is True and self.effect_pending:
            self.effect_pending = False
            self.update_effect()
        return terminal

    def _guest_exec(self, arguments):
        source = base64.b64decode(arguments["input-data"]).decode("ascii")
        self.source = source
        if "$RequestPinBase64=" in source or "$releaseBytes=" in source:
            if arguments["path"] != job.POWERSHELL_PATH or arguments["arg"] != list(job.GUEST_ARGUMENTS):
                raise AssertionError("guest-exec shape changed")
            self.next_pid += 1
            pid = self.next_pid
            kind = "collector-release" if "$releaseBytes=" in source else "collector"
            terminal = self._release(source, pid) if kind == "collector-release" else self._collector(source, pid)
            self.programs.append((kind, source))
            watching = kind == "collector" and "cancelWatchHelper" in self.collectors[-1]["collectorRequest"].get("fileInputs", {})
            polls = self.watch_polls if watching else self.collector_polls if kind == "collector" else 0
            self.pending[pid] = {"polls": polls, "terminal": terminal, "collector": kind == "collector"}
            if kind == "collector-release" and terminal is None:
                self.pending[pid]["polls"] = 10 ** 9  # Parked: Park-Original sleeps for good.
            elif kind == "collector-release":
                self.pending[pid]["until"] = self.clock() + self.release_seconds
            return {"pid": pid}
        self.admin_requested = "administratorSid=" in source
        ack = super()._guest_exec(arguments)
        if self.programs[-1][0] == "system-run" and (program_input(source) or {}).get("nativeNeeds"):
            self.run_pid = ack["pid"]
            if self.run_polls is not None:
                self.pending[ack["pid"]]["polls"] = self.run_polls
            elif self.needs:
                self.pending[ack["pid"]]["polls"] = 10 ** 6  # The owner waits on its collectors.
        return ack

    def _guest_file_open(self, arguments):
        if arguments["path"].endswith("\\scenario-status.json") and arguments["mode"] == "rb":
            open_collectors = [pid for pid, entry in self.pending.items() if entry.get("collector") and entry["polls"] > 0]
            self.status_reads.append(bool(open_collectors))
            served = len([kind for kind, _ in self.programs if kind == "collector"])
            # The owner names each stage once it reads the one before. cancel-actors has no collector of its own: the owner
            # asks for it after its before-install watch published it, then goes on to its next stage.
            needs, asked = [], 0
            for stage in self.needs:
                if asked > served:
                    break
                needs.append(stage)
                asked += stage != "cancel-actors"
            installer = {"jobId": JOB_ID, "productOperationId": PRODUCT_OPERATION}
            values = {"before-install": {"jobId": None, "productOperationId": None}, "authorization": installer,
                      "terminal-actors": installer, "returned-cleanup": installer, "cancel-actors": {"jobId": JOB_ID, "productOperationId": None}}
            self.files[arguments["path"]] = json.dumps({"schemaVersion": 1, "poll": len(self.calls), "pendingKinds": [],
                                                        "parkedFiles": list(self.parked_files),
                                                        "uacEvents": ["update-uac-action-pending"] if served else [],
                                                        "nativeNeeds": [{"name": "event", "ordinal": i, "stage": stage,
                                                                         **values.get(stage, {"jobId": None, "productOperationId": None})}
                                                                        for i, stage in enumerate(needs)]}).encode()
        return super()._guest_file_open(arguments)

    def _context(self):
        terminal = super()._context()
        if not self.admin_requested:
            return terminal
        value = json.loads(gzip.decompress(base64.b64decode(base64.b64decode(terminal["out-data"]))))
        value["administratorSid"] = ADMIN_SID
        return {"exited": True, "exitcode": 0, "out-data": out_data(value)}

    def _publisher(self, m, pid):
        action = m["action"]
        if action not in {"initialize", "verify", "fixture-tls", "seal-readonly", "collector-observe"}:
            return super()._publisher(m, pid)
        reply = {"schemaVersion": 1, "operationId": m["operationId"], "kernelBootIdentifier": m["kernelBootIdentifier"], "systemToken": m["systemToken"],
                 "allHeldAndNamedPinsClosing": True, "productOperation": False, "taskOperation": False, "bootstrapOpening": self._actor(pid),
                 "bootstrapClosing": self._actor(pid), "guestBootClosing": True, "bootstrapActorClosing": True}
        if action == "initialize":
            def directory(path, rights, form="P"):
                return self._pin(path, directory=True, security={"ownerSid": "S-1-5-18", "sddl": "O:SYD:" + form + "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" + rights + ";;;" + SID + ")"})
            pins = [self._pin(path, directory=True) for path in m["existingDirectories"]]
            pins.append(directory(m["workspace"], "0x1200a9"))
            # A protected DACL set at CreateDirectory reads back without the auto-inherited flag, as every native
            # collector root did (723417ea, 2026-11-17); root_form changes that for one test.
            pins.extend(directory(m["workspace"] + "\\" + name, "0x1200a9", self.root_form if name.startswith("system-collector-") else "P")
                        for name in m["subfolders"])
            pins.extend(directory(m["workspace"] + "\\" + name, "FA") for name in m.get("privateSubfolders", []))
            pins.append(directory(m["operationRoot"], "0x1301bf"))
            pins.extend(directory(m["operationRoot"] + "\\" + name, "0x1301bf") for name in m.get("rootSubfolders", []))
            reply.update(state="ordinary-publication-initialized", workspace=m["workspace"], operationRoot=m["operationRoot"], createNew=True, directoryPins=pins)
        elif action == "verify":
            terminal = super()._publisher(m, pid)
            for row in json.loads(gzip.decompress(base64.b64decode(base64.b64decode(terminal["out-data"]))))["verified"]:
                self.verified[row["filePin"]["path"]] = row["filePin"]
            return terminal
        elif action == "fixture-tls":
            der = b"0\x82\x01\x00certificate-der"
            text = base64.b64encode(der).decode()
            pem = ("-----BEGIN CERTIFICATE-----\n" + "\n".join(text[at:at + 64] for at in range(0, len(text), 64)) + "\n-----END CERTIFICATE-----\n").encode()
            folder = m["workspace"] + "\\update-tls"
            # New-GeneratedFile protects its files as New-Endpoint does, so they read back in the same form.
            reply.update(state="ordinary-fixture-tls", tls={"certificateDer": text,
                                                            "certificatePin": self._pin(folder + "\\server-cert.pem", raw=pem, security=self.file_security()),
                                                            "privateKeyPin": self._pin(folder + "\\server-key.pem", raw=b"generated key",
                                                                                       security=self.file_security())})
        elif action == "seal-readonly":
            pin = json.loads(json.dumps(self.verified[m["sealPath"]]))
            pin["nativeIdentity"]["attributes"] = 33
            reply.update(state="ordinary-sealed-readonly", filePin=pin)
        else:
            def event(ordinal, kind, value, task=False):
                body = {"schemaVersion": 1, "operationId": m["operationId"], "ordinal": ordinal, "kind": kind, "value": value}
                if task:
                    body.update(ownerPid=901, ownerBirthFileTimeUtc="134368653065000002")
                return base64.b64encode(json.dumps(body).encode()).decode()
            files = {"task-event-000000-submission-intent.json": event(0, "submission-intent", {"mode": "python-worker"}, True),
                     "task-event-000001-submitted.json": event(1, "submitted", {"pid": 902, "birthFileTimeUtc": "134368653065000003",
                                                                                "originalHandleRetained": True}, True),
                     "event-000002-child-intent.json": event(2, "child-intent", {"child": 0, "label": "update-public-serve", "argv": ["cli", "serve"]}),
                     "event-000003-child-started.json": event(3, "child-started", {"child": 0, "pid": SERVE_PID, "birthFileTimeUtc": str(SERVE_BIRTH)}),
                     "event-000004-child-intent.json": event(4, "child-intent", {"child": 1, "label": "public-cli", "argv": ["cli", "status"]})}
            if self.copy is not None:  # The participating copy, a second serve of the installed launcher the case started.
                files["event-000006-child-intent.json"] = event(6, "child-intent", {"child": 3, "label": "participating-installed-copy",
                                                                                   "argv": ["cli", "serve"]})
                files["event-000007-child-started.json"] = event(7, "child-started", {"child": 3, "pid": self.copy[0],
                                                                                     "birthFileTimeUtc": str(self.copy[1])})
            dispositions = []
            if "one-public-update-install" in m["childStdoutLabels"]:
                files["event-000009-child-intent.json"] = event(9, "child-intent", {"child": 5, "label": "one-public-update-install", "argv": ["cli"]})
                files["event-000010-child-started.json"] = event(10, "child-started", {"child": 5, "pid": 904, "birthFileTimeUtc": "134368653065000005"})
                files["child-0005.stdout.raw"] = base64.b64encode(json.dumps({"schemaVersion": 1, "ok": False, "code": "CANCELLED", "final": True,
                                                                              "controllerId": "controller-1", "requestId": "request-1",
                                                                              "operationId": PRODUCT_OPERATION}).encode()).decode()
            if m.get("returnedActors") and self.returned is not None:
                files["event-000040-update-returned-cleanup-expected-actors.json"] = event(40, "update-returned-cleanup-expected-actors", self.returned)
            if m["readDisposition"]:
                # DesktopWindowsExportFile creates it O:<owner>G:<owner>D:P(A;;FA;;;<owner>): no ACE for SYSTEM. Only the
                # template's SeBackupPrivilege reader opens it, and it opens the name twice.
                if "ForEach-Object {Read-BackupPin $_.FullName}" not in self.source:
                    return {"exited": True, "exitcode": 1, "err-data": base64.b64encode(b"Access to the path is denied.").decode()}
                dispositions.append({"filePin": self._pin(m["productWorkspace"] + "\\.install-not-started-" + "a" * 64 + ".json", raw=self.disposition,
                                                          security={"ownerSid": SID, "sddl": "O:" + SID + "D:P(A;;FA;;;" + SID + ")"}),
                                     "backupReads": [dict(BACKUP_JOURNAL), dict(BACKUP_JOURNAL)]})
            census = []
            if m.get("census") is not None:
                leaf = m["census"]["image"].rsplit("\\", 1)[-1].casefold()  # Census matches the snapshot's image leaf, as the C# does.
                census = [json.loads(json.dumps(row)) for row in self.processes if row["image"].rsplit("\\", 1)[-1].casefold() == leaf]
            pins = []
            for path in m.get("productPins") or []:
                if path not in self.product_files:
                    return {"exited": True, "exitcode": 1, "err-data": base64.b64encode(b"Could not find file.").decode()}
                pins.append(self._pin(path, raw=self.product_files[path], security={"ownerSid": "S-1-5-32-544", "sddl": "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GR;;;BU)"}))
            reply.update(state="ordinary-collector-observation", observation={"files": files, "dispositions": dispositions, "census": census,
                                                                              "productPins": pins})
        return {"exited": True, "exitcode": 0, "out-data": out_data(reply)}

    def _request(self, source, pattern):
        pin = json.loads(base64.b64decode(re.search(pattern, source)[1]))
        return pin, json.loads(self.files[pin["path"]])

    def _collector(self, source, pid):
        pin, request = self._request(source, r"\$RequestPinBase64='([A-Za-z0-9+/=]+)'")
        self.collectors.append(request)
        self.request_pins.append(pin)
        worker = {"pid": 6000 + len(self.collectors), "birthFileTimeUtc": "134368653065000010", "image": request["pythonRuntime"]["interpreterPath"]}
        hold, caller = request["closeHold"], None
        if hold is not None:
            ordinary = request["ordinaryTask"]["workerActor"]
            ready = {"schemaVersion": 1, "kind": "caller-collector-close-ready", "ordinaryTaskOperationId": request["ordinaryTaskOperationId"],
                     "collectorOperationId": request["operationId"], "sourceSha": hold["sourceSha"], "scope": "update", "stage": hold["stage"],
                     "bootIdentifier": request["context"]["bootIdentifier"],
                     "ordinaryWorker": {"pid": ordinary["pid"], "birthFileTimeUtc": str(ordinary["creationFileTime"]),
                                        **{key: ordinary[key] for key in ("image", "sha256", "sid", "sessionId")}},
                     "callerSourcePin": hold["callerSourcePin"], "collectorRequestSha256": pin["sha256"],
                     "systemActor": {"pid": pid, "birthFileTimeUtc": "134368653065000001"},
                     "collectorChild": {"pid": worker["pid"], "birthFileTimeUtc": worker["birthFileTimeUtc"]},
                     "driverKnownResult": (1 if self.task_exit == 1 and request["collectorRequest"]["faultBinding"].get("kind")
                                           == "protected-storage-rejected" else 0), "allOriginalChildrenTerminalAndEof": True}
            raw = encoded(ready)
            caller = {"ready": ready, "sha256": hashlib.sha256(raw).hexdigest(), "originalHandleRetained": True,
                      "nativeFile": {"path": hold["holdReadyPath"], "nativeIdentity": self._pin(hold["holdReadyPath"], raw=raw)["nativeIdentity"],
                                     "security": {"ownerSid": SID, "sddl": "O:" + SID + "D:P(A;;FA;;;" + SID + ")"}}}
        publication = {"stage": request["collectorRequest"]["stage"], "noProductMutation": True}
        asked = request["collectorRequest"]
        if "cancelWatchHelper" in asked["fileInputs"] and self.watch is not None:
            # native_collector.collect_and_publish of a cancel watch: before-install first, then the watch's own record,
            # carried whole beside the bytes it was published as.
            observations = self.watch(asked)
            record = {"schemaVersion": 1, "ordinaryTaskOperationId": asked["ordinaryTaskOperationId"], "sourceSha": asked["sourceSha"],
                      "collectorSourceSha256": asked["collectorSourceSha256"], "bootIdentifier": asked["context"]["bootIdentifier"],
                      "stage": "cancel-actors", "jobId": observations["jobId"], "productOperationId": None, "observations": observations}
            raw = encoded(record)

            def published(stage, data):
                return {"path": asked["evidenceRoot"] + "\\" + stage + ".json", "sizeBytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "createOnly": True, "readOnlyProductObservation": True}
            publication = {"collector": published("cancel-actors", raw), "ordinaryTaskOperationId": asked["ordinaryTaskOperationId"],
                           "jobId": observations["jobId"], "stage": "cancel-actors", "noProductMutation": True, "record": record,
                           "first": {"collector": published("before-install", b"{}\n"), "stage": "before-install"}}
        result = {"schemaVersion": 1, "state": "collector-completed", "operationId": request["operationId"],
                  "ordinaryTaskOperationId": request["ordinaryTaskOperationId"], "scope": "update",
                  "collectorSourceSha256": request["modules"]["collector"]["sha256"],
                  "workerActor": {"pid": worker["pid"], "birthFileTimeUtc": worker["birthFileTimeUtc"], "image": worker["image"],
                                  "bootIdentifier": request["context"]["bootIdentifier"], "token": {"sid": "S-1-5-18", "sessionId": 0, "elevation": 1}},
                  "publications": [publication],
                  "closing": {"sourceClosing": True, "files": len(request["filePins"]) + 1, "completeFileDigestSha256": "a" * 64}, "callerHold": caller}
        stdout = json.dumps(result).encode()

        def capture(name, raw):
            return {"name": name, "sizeBytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "base64": base64.b64encode(raw).decode(),
                    "eof": True, "nativeIdentity": {"sizeBytes": len(raw)}}
        proof = {"schemaVersion": 1, "state": "collector-closed", "operationId": request["operationId"],
                 "ordinaryTaskOperationId": request["ordinaryTaskOperationId"], "scope": "update",
                 "collectorSourceSha256": request["modules"]["collector"]["sha256"], "requestSha256": pin["sha256"],
                 "requestNativeIdentity": pin["nativeIdentity"],
                 "worker": {"pid": worker["pid"], "birthFileTimeUtc": worker["birthFileTimeUtc"], "image": worker["image"], "sessionId": self.child_session,
                            "exitCode": 0, "bothEof": True, "originalHandleRetained": True},
                 "captures": [capture("stdout", stdout), capture("stderr", b"")], "sourceClosing": True, "productMutation": False,
                 "bootstrapOpening": self._actor(pid), "bootstrapClosing": self._actor(pid), "guestBootClosing": True, "bootstrapActorClosing": True}
        if hold is None and self.run_pid in self.pending and len(self.collectors) == len([stage for stage in self.needs if stage != "cancel-actors"]):
            self.pending[self.run_pid]["polls"] = 0
        return {"exited": True, "exitcode": 0, "out-data": out_data(proof)}

    def _release(self, source, pid):
        pin, request = self._request(source, r"\$requestRecord=.*?FromBase64String\('([A-Za-z0-9+/=]+)'\)")
        release = base64.b64decode(re.search(r"\$releaseBytes=\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]+)'\)", source)[1])
        self.releases.append(json.loads(release))
        reason = self.release_park_reason
        if self.release_publishes:
            self.files[request["closeHold"]["releasePath"]] = release
            if self.run_pid in self.pending:
                self.pending[self.run_pid]["polls"] = 0  # The caller's hold is released: its owner finishes.
            if release_writer_sddl(SID) in release_published_forms(source, SID):
                reason = None
            else:
                reason = "ACK_PUBLISHED_NATIVE_POLICY"
        if reason is not None:
            if "'close-release-parked.json'" in source:
                self.files[request["operationRoot"] + "\\close-release-parked.json"] = json.dumps(
                    {"schemaVersion": 1, "state": "collector-release-parked", "operationId": request["operationId"], "reason": reason,
                     "releaseAttempted": self.release_publishes}).encode()
            return None
        proof = {"schemaVersion": 1, "state": "collector-release-published", "operationId": request["operationId"], "requestSha256": pin["sha256"],
                 "releasePath": request["closeHold"]["releasePath"], "releaseSha256": hashlib.sha256(release).hexdigest(),
                 "releaseNativeIdentity": self._pin(request["closeHold"]["releasePath"], raw=release)["nativeIdentity"], "sourceClosing": True,
                 "originalCollectorKnownClosed": True, "productMutation": False, "bootstrapOpening": self._actor(pid), "bootstrapClosing": self._actor(pid),
                 "guestBootClosing": True, "bootstrapActorClosing": True}
        return {"exited": True, "exitcode": 0, "out-data": out_data(proof)}


class UpdateFamilyBase(FamilyBase):
    """One VM: install the target once, which records the tree it leaves, then reset to the older base and update."""

    def setUp(self):
        super().setUp()
        self.qga = UpdateQga()
        self.rt = FakeRuntime(self.vm, self.qga)
        self.base_msi = random.Random(5).randbytes(job.CHUNK_BYTES + 9)
        receipt = {"schemaVersion": 1, "testOnly": True, "productionTrustChanged": False, "sourceFingerprint": "f" * 64,
                   "manifest": {"assets": [{"fileName": "vpn-control-" + VERSION + ".msi", "sha256": self.packages["targetPackage"]["sha256"],
                                            "sizeBytes": self.packages["targetPackage"]["bytes"], "displayVersion": VERSION}]}}
        for role, raw in (("basePackage", self.base_msi), ("fixtureReceipt", json.dumps(receipt).encode())):
            digest = hashlib.sha256(raw).hexdigest()
            (self.artifacts / digest).write_bytes(raw)
            (self.artifacts / digest).chmod(0o600)
            self.packages[role] = {"sha256": digest, "bytes": len(raw)}

    def install(self, scenario, role, version, *, prior=None):
        self.qga.msi_properties["ProductVersion"] = version
        row = json.loads(json.dumps(driver.RECIPES[scenario]))
        plan = self.plan(None, scenarioId=scenario, row=row, artifactDirectory=str(self.artifacts),
                         packages={"basePackage": self.packages[role]}, product={"sourceSha": "a" * 40, "productVersion": version},
                         prior={} if prior is None else {"install": prior})
        self.addCleanup(self.forget_modules, plan["operationId"])
        code = job.run_job(self.rt, plan, self.files)
        self.assertEqual((0, None), (code, self.receipt(plan)["failure"]))
        return plan["operationId"]

    def prepared(self):
        """The target's own install records its tree; the reset leaves the older base the update starts from. As a real
        pair's, the two packages register two product codes."""
        target = self.install("windows-msi-base-install", "targetPackage", VERSION)
        self.qga.msi_properties["ProductCode"] = OLD_CODE
        base = self.install("windows-msi-base-reset", "basePackage", BASE)
        self.qga.programs.clear()
        self.qga.requests_seen.clear()
        return base, target

    def to_target(self, code=NEW_CODE, version=VERSION):
        """The product's own update that succeeded: the target's registration and files replace the base's."""
        self.qga.msi_properties.update(ProductCode=code, ProductVersion=version)
        self.qga.registration = [{"productCode": code, "context": 2, "productName": "vpn-control", "version": version,
                                  "installLocation": INSTALLED_ROOT + "\\", "packageCode": PACKAGE_CODE}]

    def to_base(self):
        """The base the reset left, as it registered it: what every update starts from."""
        self.to_target(OLD_CODE, BASE)

    def installed_record(self, operation):
        """What an install job recorded of the install it left: its receipt's installed facts."""
        return json.loads((self.machine_data / operation / "scenario-receipt.json").read_bytes())["installed"]

    def update_plan(self, variant, base, target, **changes):
        row = json.loads(json.dumps(driver.RECIPES["windows-public-update." + variant]))
        fields = {"scenarioId": "windows-public-update." + variant, "row": row, "artifactDirectory": str(self.artifacts),
                  "packages": {key: self.packages[key] for key in ("targetPackage", "fixtureReceipt")},
                  "product": {"sourceSha": "a" * 40, "productVersion": VERSION, "baseVersion": BASE},
                  "prior": {"install": base, "targetInstall": target}, "administrator": "recoveryadmin"}
        return self.plan(None, **{**fields, **changes})

    def run_update(self, variant, base, target, **changes):
        plan = self.update_plan(variant, base, target, **changes)
        self.addCleanup(self.forget_modules, plan["operationId"])
        code = job.run_job(self.rt, plan, self.files)
        return plan, code, self.receipt(plan)

    def suppose_the_request_form(self, form=None):
        """Guest files that read back in the form the job takes for its collector request, or in another one."""
        self.qga.endpoint_form = form or job.COLLECTOR_FILE_SDDL.split("(", 1)[0][len("O:SYD:"):]

    def grant_guest(self, target):
        """What a grant's product and owner leave for its four stages: the worker's ready record, the protected terminal
        and the case's own record of the returned owner, whose image is the target install's GUI."""
        ready = {"version": 2, "jobId": JOB_ID, "pid": WORKER_PID, "creationFileTime": WORKER_BIRTH, "principalSid": SID,
                 "helperSha256": hashlib.sha256(HELPER_BYTES).hexdigest()}
        self.to_base()  # An earlier grant that passed left its target: this one starts from the base again.
        self.qga.needs = ["before-install", "authorization", "terminal-actors", "returned-cleanup"]
        self.qga.product_files = {WORKER_READY: json.dumps(ready, separators=(",", ":")).encode(),
                                  PROTECTED_RECEIPT: ('{"version":1,"jobId":"' + JOB_ID + '","sequence":6,"phase":"Succeeded","code":"OK"}').encode()}
        files = json.loads((self.machine_data / target / job.INVENTORY_NAME).read_bytes())["files"]
        self.qga.returned = {"actors": {"owner": {"pid": RETURNED_PID, "creationFileTime": 134368653065000040, "image": INSTALLED_ROOT + "\\vpn-control.exe",
                                                  "sha256": files["vpn-control.exe"]["sha256"], "sid": SID, "sessionId": SESSION}},
                             "jobId": JOB_ID, "operationId": PRODUCT_OPERATION}
        self.qga.update_effect = self.to_target  # A grant that succeeded leaves the target installed.

    def forget(self, plan):
        """An UNKNOWN job keeps the fake VM refusing new ones: a subtest's own job, its fence and open programs go."""
        shutil.rmtree(plan["dataDirectory"])
        for path in self.vm.glob("direct-guest-*.intent.json"):
            if not path.with_name(path.name[:-len(".intent.json")] + ".terminal.json").exists():
                path.unlink()
        self.qga.programs.clear()
        self.qga.collectors.clear()
        self.qga.releases.clear()


class UpdateFamilyTests(UpdateFamilyBase):
    def harness(self, plan):
        raw = self.qga.files[job.WORKSPACE_PREFIX + plan["operationId"] + "\\update-harness.py"]
        tree = ast.parse(raw.decode("utf-8"))
        self.assertIsInstance(tree.body[0].value, ast.Constant)
        self.assertEqual(["UPDATE_INPUTS", "SYSTEM_COLLECTOR_CLOSE_HOLD"], [node.targets[0].id for node in tree.body[1:]])
        return [ast.literal_eval(node.value) for node in tree.body[1:]]

    def test_a_no_system_row_runs_the_case_with_its_fixture_and_no_collector(self):
        base, target = self.prepared()
        self.qga.needs = []
        plan, code, receipt = self.run_update("public-ready", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["basePackage"]["sha256"]}, receipt["windows"],
                         "the base it started from, read back unchanged after the task")
        self.assertEqual({"variant": "public-ready", "collectors": {}, "baseInstall": base, "targetInstall": target,
                          "installedAfter": {"role": "base", **self.installed_record(base)}}, receipt["update"])
        kinds = self.qga.kinds()
        self.assertNotIn("collector", kinds)
        self.assertLess(kinds.index("seal-readonly"), kinds.index("system-run"))
        self.assertLess(kinds.index("fixture-tls"), kinds.index("system-run"))
        worker = self.qga.requests_seen[-1]["worker"]
        self.assertEqual("windows-public-update", worker["action"])
        self.assertEqual(["installed-application", "python-runtime"], sorted(tree["role"] for tree in worker["treePins"]))
        workspace = job.WORKSPACE_PREFIX + plan["operationId"]
        self.assertEqual(workspace + "\\windows_public_updater\\update_cases.py", worker["casesPath"])
        self.assertEqual(workspace + "\\update-harness.py", worker["harnessPath"])
        self.assertEqual(BASE, worker["productVersion"], "the update starts from the installed base")
        planner.validate_closure(worker)
        inputs, hold = self.harness(plan)
        self.assertIsNone(hold)
        from agent_tools.windows_public_updater import update_cases
        pins = {pin["path"].casefold(): types.SimpleNamespace(record=pin) for pin in worker["filePins"]}
        owner = types.SimpleNamespace(request={"context": worker["context"], "productVersion": worker["productVersion"]}, by_path=pins)
        self.assertIs(inputs, update_cases.validate_inputs(owner, inputs))
        sealed = pins[(workspace + "\\mcp-update-fixture-" + job.fixture_id(plan["operationId"]) + "\\content\\packages\\target\\vpn-control-"
                       + VERSION + ".msi").casefold()].record
        self.assertTrue(sealed["nativeIdentity"]["attributes"] & 1, "the served package is pinned read-only")
        self.assertIsNone(inputs["approvingAdminSid"])
        self.assertEqual(json.loads((self.machine_data / target / job.INVENTORY_NAME).read_bytes())["files"], inputs["targetInventory"])
        self.assertEqual(set(self.qga.installed_tree[0]), set(inputs["baseInventory"]))

    def test_a_deny_row_serves_both_collector_stages_inside_the_run_and_releases_the_hold(self):
        base, target = self.prepared()
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual(2, receipt["update"]["backupReads"], "the disposition's held and named opens, each through SeBackupPrivilege")
        kinds = self.qga.kinds()
        run = kinds.index("system-run")
        self.assertEqual(["collector-observe", "endpoints", "verify", "collector", "collector-observe", "endpoints", "verify", "collector",
                          "evidence-zip", "collector-release"], kinds[run + 1:run + 11],
                         "both stages run between two polls of the SYSTEM run; the journal is copied before the release")
        self.assertEqual(["before-install", "terminal-actors"], [request["collectorRequest"]["stage"] for request in self.qga.collectors])
        first, final = self.qga.collectors
        self.assertIsNone(first["closeHold"])
        self.assertEqual("terminal-actors", final["closeHold"]["stage"])
        owner = first["collectorRequest"]["actors"]["owner"]
        self.assertEqual((903, 134368653065000004), (owner["pid"], owner["creationFileTime"]))
        self.assertEqual({"pid": 902, "creationFileTime": 134368653065000003}, {key: final["ordinaryTask"]["workerActor"][key] for key in ("pid", "creationFileTime")})
        self.assertEqual({}, final["collectorRequest"]["actors"], "a denied prompt starts no installer")
        self.assertEqual(("controller-1", "request-1"), (final["collectorRequest"]["context"]["originControllerId"], final["collectorRequest"]["context"]["originRequestId"]))
        self.assertEqual(MACHINE, first["context"]["hardwareUuid"], "the contract's lowercase form")
        self.assertEqual([job.collector_operation(plan["operationId"], "terminal-actors")], [release["collectorOperationId"] for release in self.qga.releases])
        self.assertEqual({"before-install": {"requestSha256": hashlib.sha256(self.qga.files[first["requestPath"]]).hexdigest(), "released": False},
                          "terminal-actors": {"requestSha256": hashlib.sha256(self.qga.files[final["requestPath"]]).hexdigest(), "released": True}},
                         receipt["update"]["collectors"])
        inputs, hold = self.harness(plan)
        self.assertEqual(ADMIN_SID, inputs["approvingAdminSid"])
        from agent_tools.windows_system_collector import hold_protocol
        self.assertIs(hold, hold_protocol.validate_inputs(hold, ordinary_task_operation_id=plan["operationId"], program_data="C:\\ProgramData"))
        self.assertEqual(final["operationRoot"], hold["collectorRoot"])
        self.assertEqual([], self.classify()["unresolved"])

    def test_the_collector_program_is_the_rendered_template_on_the_stdin_route(self):
        base, target = self.prepared()
        self.run_update("uac-denied", base, target)
        for kind, source in self.qga.programs:
            if kind in {"collector", "collector-release"}:
                with self.subTest(kind=kind):
                    raw = job.check_source(source)
                    self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
                    defined = source.index("public static class VpnHeldProgram")
                    self.assertLess(defined, source.index("[VpnHeldProgram]::Identity("), "the launcher's type exists before the template calls it")
                    self.assertIn("$expectedHardware='" + MACHINE.upper() + "'", source, "the prelude compares what WMI reports")
                    self.assertIn("$protocolResult= & {", source)
                    self.assertEqual([["VpnHeldProgram"], ["VpnArtifactToken"]], compiled_types(source),
                                     "the launcher's type and the prelude's are the only here-strings, each whole")

    @unittest.skipUnless(POWERSHELL, "PowerShell parser unavailable; hosted Windows and Linux runners have one")
    def test_the_collector_and_release_programs_parse(self):
        base, target = self.prepared()
        self.run_update("uac-denied", base, target)
        sources = [(kind, source) for kind, source in self.qga.programs if kind in {"collector", "collector-release"}]
        self.assertEqual(["collector", "collector", "collector-release"], [kind for kind, _ in sources])
        with tempfile.TemporaryDirectory(prefix="collector-sources-") as directory:
            for number, (kind, source) in enumerate(sources):
                path = Path(directory) / (kind + "-" + str(number) + ".ps1")
                path.write_text(source, encoding="ascii")
                script = ("$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile('" + str(path).replace("'", "''")
                          + "',[ref]$tokens,[ref]$errors);if(@($errors).Count){$errors|ForEach-Object {[Console]::Error.WriteLine($_.Message)};exit 9}")
                result = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
                self.assertEqual(0, result.returncode, kind + ": " + result.stderr.decode("utf-8", "replace"))

    def test_a_stage_the_row_cannot_serve_ends_unknown_with_the_fence_open(self):
        base, target = self.prepared()
        self.qga.needs = ["authorization"]
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((3, "collector_stage_unserved:authorization"), (code, receipt["failure"]))
        self.assertFalse(self.fence(plan, ".terminal.json").exists())
        self.assertNotIn("collector", self.qga.kinds())

    def test_a_collector_that_never_returns_is_unknown_and_nothing_follows_it(self):
        base, target = self.prepared()
        original = self.qga._collector

        def parked(source, pid):
            original(source, pid)
            return {"exited": False}
        self.qga._collector = parked
        self.qga.polls_before_exit = 1
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual(3, code)
        self.assertTrue(receipt["failure"].startswith("collector_stage_failed:before-install") or receipt["failure"].startswith("guest_"), receipt["failure"])
        self.assertEqual(1, self.qga.kinds().count("collector"))
        self.assertNotIn("evidence-zip", self.qga.kinds()[self.qga.kinds().index("system-run"):], "no copy while a program is open")
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_collector_root_as_the_publisher_creates_it_natively_runs_the_row(self):
        """Every native collector root read back O:SYD:P (723417ea, and the seven TUN grant rows on S_D4, 2.2.19): the
        job demanded PAI alone and ended each at publish with collector_root_policy, before any task. Both forms are the
        same SYSTEM-owned protected DACL with the same three explicit ACEs, so either runs the row."""
        for form in ("P", "PAI"):
            with self.subTest(form=form):
                self.setUp()
                base, target = self.prepared()
                self.qga.root_form = form
                plan, code, receipt = self.run_update("uac-denied", base, target)
                self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
                self.assertIn("system-run", self.qga.kinds())

    def test_a_collector_root_in_any_other_form_refuses_before_any_task_and_keeps_what_it_read(self):
        aces = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + SID + ")"
        system = "S-1-5-18"
        forms = {"unprotected": (system, "O:SYD:" + aces, "owner-system:dacl-none:aces-exact"),
                 "auto-inherited-only": (system, "O:SYD:AI" + aces, "owner-system:dacl-AI:aces-exact"),
                 "inherited-ace": (system, "O:SYD:P" + aces.replace("(A;OICI;FA;;;SY)", "(A;OICIID;FA;;;SY)"), "owner-system:dacl-P:aces-other"),
                 "extra-ace": (system, "O:SYD:P" + aces + "(A;OICI;FA;;;WD)", "owner-system:dacl-P:aces-other"),
                 "ordinary-writes": (system, "O:SYD:P" + aces.replace("0x1200a9", "FA"), "owner-system:dacl-P:aces-other"),
                 "administrators-own": ("S-1-5-32-544", "O:BAD:P" + aces, "owner-other:dacl-P:aces-exact")}
        for name, (owner, sddl, shape) in forms.items():
            with self.subTest(name):
                self.setUp()
                base, target = self.prepared()
                original = self.qga._publisher

                def other(m, pid, security={"ownerSid": owner, "sddl": sddl}):
                    terminal = original(m, pid)
                    if m["action"] == "initialize":
                        reply = json.loads(gzip.decompress(base64.b64decode(base64.b64decode(terminal["out-data"]))))
                        for pin in reply["directoryPins"]:
                            if "\\system-collector-" in pin["path"]:
                                pin["security"] = dict(security)
                        terminal = {"exited": True, "exitcode": 0, "out-data": out_data(reply)}
                    return terminal
                self.qga._publisher = other
                plan, code, receipt = self.run_update("uac-denied", base, target)
                self.assertEqual((1, "collector_root_policy:" + shape, "publish"), (code, receipt["failure"], receipt["stage"]))
                self.assertNotIn("system-run", self.qga.kinds())
                kept = json.loads((Path(plan["dataDirectory"]) / "collector-root-security.json").read_text())
                self.assertEqual({stage: {"ownerSid": owner, "sddl": sddl} for stage in kept}, kept, "what the guest read back is kept")
                self.assertTrue(kept)

    def test_the_collector_takes_its_request_in_the_form_the_publisher_writes(self):
        """Natively a file the publisher creates and then protects with SetAccessControl reads back O:SYD:PAI (every
        worker-request.json pin of eight runs). The pinned chain took its request only as O:SYD:P, so the row ended at
        publish with collector_file_policy; it now takes exactly that native form, and the deny row runs through."""
        base, target = self.prepared()
        self.assertEqual("PAI", self.qga.endpoint_form, "the fake guest reads back the native form")
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual(2, len(self.qga.request_pins))
        for pin in self.qga.request_pins:
            self.assertEqual({"ownerSid": "S-1-5-18", "sddl": "O:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;" + SID + ")"}, pin["security"])

    def test_a_request_in_any_other_form_stops_the_row_before_its_task(self):
        """O:SYD:P, the form the chain demanded at 70ed16cc and that no writer of this route produces, ends at publish."""
        base, target = self.prepared()
        self.suppose_the_request_form("P")
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((1, "collector_file_policy", "publish"), (code, receipt["failure"], receipt["stage"]))
        self.assertNotIn("system-run", self.qga.kinds())
        self.assertTrue(self.fence(plan, ".terminal.json").exists(), "a known failure closes the fence")

    def test_the_owner_only_disposition_is_read_through_the_backup_privilege_alone(self):
        """terminal-actors opens .install-not-started-*.json as SYSTEM. The product creates it
        O:<owner>G:<owner>D:P(A;;FA;;;<owner>), so only an open with SeBackupPrivilege enabled and backup semantics
        reads it: the template's Read-BackupPin, whose two opens are journaled and kept."""
        base, target = self.prepared()
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((0, None), (code, receipt["failure"]))
        final = self.qga.collectors[-1]["collectorRequest"]
        self.assertEqual(["notStartedDisposition"], list(final["fileInputs"]))
        self.assertEqual(hashlib.sha256(self.qga.disposition).hexdigest(), final["fileInputs"]["notStartedDisposition"]["sha256"])
        self.assertEqual(2, receipt["update"]["backupReads"])
        kept = Path(plan["dataDirectory"]) / "collectors" / "terminal-actors" / "backup-reads.json"
        self.assertEqual([BACKUP_JOURNAL, BACKUP_JOURNAL], json.loads(kept.read_bytes()), "both journals, kept for the first native read")

    def test_a_publisher_without_the_backup_reader_leaves_terminal_actors_unknown(self):
        """The 70ed16cc reader, New-ReadPin, opens the disposition with no privilege: refused while the owner waits."""
        base, target = self.prepared()
        reader = "ForEach-Object {Read-BackupPin $_.FullName}"
        template = self.files["agent_tools/windows_scenario_publisher.ps1.template"].decode("ascii")
        self.assertEqual(1, template.count(reader))
        self.files["agent_tools/windows_scenario_publisher.ps1.template"] = template.replace(reader, "ForEach-Object {New-ReadPin $_.FullName}").encode("ascii")
        plan, code, receipt = self.run_update("uac-denied", base, target, files={
            path: {"sha256": hashlib.sha256(raw).hexdigest(), "sizeBytes": len(raw)} for path, raw in self.files.items()})
        self.assertEqual((3, "collector_stage_failed:terminal-actors:publisher_refused:collector-observe-terminal-actors"),
                         (code, receipt["failure"]))
        kinds = self.qga.kinds()
        self.assertEqual(1, kinds.count("collector"), "before-install only")
        self.assertNotIn("collector-release", kinds)
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_backup_read_that_kept_the_privilege_or_changed_the_process_token_is_never_used(self):
        base, target = self.prepared()
        plan = None
        for change in ({"disabledAfterOpen": False}, {"reverted": False}, {"processStateAfter": 2}, {"processStateBefore": 0, "processStateAfter": 0},
                       {"scope": "process"}, {"access": 0x80000000 | 0x40000000}, {"flags": 0x00200000}, {"openError": 5}):
            with self.subTest(change=change):
                self.qga.programs.clear()
                self.qga.collectors.clear()
                original = dict(BACKUP_JOURNAL)
                BACKUP_JOURNAL.update(change)
                try:
                    plan, code, receipt = self.run_update("uac-denied", base, target)
                    self.assertEqual((3, "collector_stage_failed:terminal-actors:collector_backup_read"), (code, receipt["failure"]))
                    self.assertEqual(1, self.qga.kinds().count("collector"))
                finally:
                    BACKUP_JOURNAL.clear()
                    BACKUP_JOURNAL.update(original)
                    self.forget(plan)

    def test_a_need_beside_a_parked_file_starts_nothing(self):
        """A parked owner is reported and never touched: its status may still name a need it asked for before parking."""
        base, target = self.prepared()
        self.qga.needs, self.qga.parked_files = ["before-install"], ["owner-parked.json"]
        self.qga.run_state, self.qga.run_polls = "owner-parked", 2
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((3, "owner-parked"), (code, receipt["failure"]))
        kinds = self.qga.kinds()
        self.assertEqual(["system-run", "evidence-zip"], kinds[kinds.index("system-run"):], "no collector program for a parked owner")
        self.assertEqual([], self.qga.collectors)
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_need_read_after_the_run_returned_starts_nothing(self):
        """The last status copy is read after the run returned, here at its deadline. A need in it is never served:
        nothing starts for an owner the run has stopped watching."""
        base, target = self.prepared()
        self.qga.needs = ["before-install"]
        self.qga.run_state, self.qga.run_polls = "deadline", 0
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((3, "deadline"), (code, receipt["failure"]))
        kinds = self.qga.kinds()
        self.assertEqual(["system-run", "evidence-zip"], kinds[kinds.index("system-run"):])
        self.assertEqual([], self.qga.collectors)
        status = json.loads((Path(plan["dataDirectory"]) / "status.json").read_bytes())
        self.assertEqual(["before-install"], [need["stage"] for need in status["nativeNeeds"]], "the copy is still kept for observers")

    def test_the_update_needs_the_target_install_inventory_and_an_older_base(self):
        base, target = self.prepared()
        for prior, reason in (({"install": base, "targetInstall": base}, "target_install_other_package"),
                              ({"install": target, "targetInstall": target}, "prior_install_other_package"),
                              ({"install": base, "targetInstall": str(uuid.uuid4())}, "prior_install_unavailable")):
            with self.subTest(prior=prior):
                plan = self.update_plan("public-ready", base, target, prior=prior)
                self.addCleanup(self.forget_modules, plan["operationId"])
                self.assertEqual(2, job.run_job(self.rt, plan, self.files))
                self.assertEqual(reason, self.rt.emitted[-1]["failure"])
        inventory = self.machine_data / target / job.INVENTORY_NAME
        value = json.loads(inventory.read_bytes())
        value["files"]["vpn-control.exe"]["sha256"] = "0" * 64
        inventory.chmod(0o600)
        inventory.write_bytes(json.dumps(value).encode())
        plan, code, receipt = self.run_update("public-ready", base, target)
        self.assertEqual((2, "target_install_inventory"), (code, self.rt.emitted[-1]["failure"]))

    def test_the_status_copy_names_the_decision_once_its_terminal_exists(self):
        base, target = self.prepared()
        plan = self.update_plan("uac-denied", base, target)
        decision = job.decision_id(plan["operationId"])
        directory = self.vm / "windows-uac" / decision
        directory.mkdir(parents=True, mode=0o700)
        (directory / "input.terminal.json").write_text(json.dumps({"state": "input-ack-only", "operationId": decision, "attempt": 1, "decision": "deny",
                                                                   "prompt": "install-helper", "promptClosed": True, "approvalSucceeded": False,
                                                                   "productOutcomeProved": False, "replayAllowed": False}))
        (directory / "input.terminal.json").chmod(0o600)
        self.addCleanup(self.forget_modules, plan["operationId"])
        self.assertEqual(0, job.run_job(self.rt, plan, self.files))
        status = json.loads((Path(plan["dataDirectory"]) / "status.json").read_bytes())
        self.assertEqual({"state": "input-ack-only", "decision": "deny", "prompt": "install-helper", "promptClosed": True}, status["uacDecision"])
        self.assertEqual(["update-uac-action-pending"], status["uacEvents"])

    def test_a_grant_row_discovers_its_installer_actors_and_serves_every_stage(self):
        """A grant's owner waits on four SYSTEM stages. before-install finds the controller the serve relaunched into;
        authorization the job's coordinator, elevated as the approving administrator, and its original-user worker, live,
        with the worker's ready record; terminal-actors asks for both again beside the protected terminal; returned-cleanup
        for the returned owner the case recorded. At 70ed16cc no stage discovered the actors: the row was refused."""
        base, target = self.prepared()
        helper = hashlib.sha256(HELPER_BYTES).hexdigest()
        coordinator = {"pid": COORDINATOR_PID, "creationFileTime": COORDINATOR_BIRTH, "image": HELPER_PATH, "sha256": helper, "sid": ADMIN_SID,
                       "sessionId": SESSION}
        worker = {"pid": WORKER_PID, "creationFileTime": WORKER_BIRTH, "image": HELPER_PATH, "sha256": helper, "sid": SID, "sessionId": SESSION}
        for variant in ("success-off", "wait-client-loss", "installer-wait-client-loss"):
            with self.subTest(variant=variant):
                self.qga.programs.clear()
                self.qga.collectors.clear()
                self.qga.releases.clear()
                self.grant_guest(target)
                plan, code, receipt = self.run_update(variant, base, target)
                self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
                kinds = self.qga.kinds()
                run = kinds.index("system-run")
                self.assertEqual(["collector-observe", "endpoints", "verify", "collector"] * 4 + ["evidence-zip", "collector-release"],
                                 kinds[run + 1:run + 19])
                before, authorization, terminal, cleanup = self.qga.collectors
                self.assertEqual(["before-install", "authorization", "terminal-actors", "returned-cleanup"],
                                 [request["collectorRequest"]["stage"] for request in self.qga.collectors])
                request = authorization["collectorRequest"]
                self.assertEqual({"coordinator": coordinator, "worker": worker}, request["actors"])
                self.assertEqual(helper, request["expectedHelperSha256"])
                self.assertEqual((JOB_ID, PRODUCT_OPERATION, ADMIN_SID), (request["jobId"], request["productOperationId"], request["context"]["approvingAdminSid"]))
                ready = self.qga.product_files[WORKER_READY]
                self.assertEqual({"workerReady": {"path": WORKER_READY, "sha256": hashlib.sha256(ready).hexdigest(), "sizeBytes": len(ready)}},
                                 request["fileInputs"])
                self.assertEqual(request["actors"], terminal["collectorRequest"]["actors"], "the same two actors, which must now be gone")
                self.assertEqual([PROTECTED_RECEIPT], [item["path"] for item in terminal["collectorRequest"]["fileInputs"].values()])
                self.assertEqual(["protectedReceipt"], list(terminal["collectorRequest"]["fileInputs"]))
                self.assertEqual(self.qga.returned["actors"], cleanup["collectorRequest"]["actors"])
                self.assertEqual([None, None, None], [item["closeHold"] for item in (before, authorization, terminal)])
                self.assertEqual("returned-cleanup", cleanup["closeHold"]["stage"])
                self.assertEqual([job.collector_operation(plan["operationId"], "returned-cleanup")],
                                 [release["collectorOperationId"] for release in self.qga.releases])
                installer = receipt["update"]["installer"]
                self.assertEqual({"pid": JVM_PID, "creationFileTime": JVM_BIRTH, "relaunched": True}, installer["owner"])
                self.assertEqual((ADMIN_SID, 1, 2, SESSION), tuple(installer["coordinator"][key] for key in ("sid", "elevated", "elevationType", "sessionId")))
                self.assertEqual((SID, 0, 1, SESSION), tuple(installer["worker"][key] for key in ("sid", "elevated", "elevationType", "sessionId")))
                self.assertEqual({"pid": JVM_PID, "alive": False, "matches": True}, installer["coordinator"]["parent"], "AppInfo's parent: the owner")
                self.assertEqual({"pid": COORDINATOR_PID, "alive": True, "matches": True}, installer["worker"]["parent"], "seclogon's parent: the coordinator")
                self.assertEqual((JOB_ID, helper), (installer["jobId"], installer["helperSha256"]))
                inputs, hold = self.harness(plan)
                self.assertEqual(ADMIN_SID, inputs["approvingAdminSid"])
                self.assertEqual("returned-cleanup", hold["stage"])
                for stage in ("before-install", "authorization"):
                    self.assertTrue((Path(plan["dataDirectory"]) / "collectors" / stage / "census.json").exists())
                self.assertLessEqual(len((Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes()), job.RECEIPT_BYTES)

    def test_a_grant_prompt_event_reaches_the_host_copy_while_the_before_install_collector_still_runs(self):
        """b53e32c5 and 27c2f7b8 (NE3, tools 2db462ee): the owner reads before-install, starts the install and publishes
        update-uac-action-pending while the SYSTEM collector program is still proving and closing (214 and 206 s natively).
        No status poll ran during a collector that is not a cancel watch, so the host copy named the prompt only once that
        program returned, about two minutes after the prompt rose. Every windows-uac-review gate then ran after the
        unanswered prompt had expired (instance_uac_consent_absent), and the grant ended CANCELLED. The copy must stay
        current through every collector program, which still serves no other need until it returns."""
        base, target = self.prepared()
        self.grant_guest(target)
        self.qga.collector_polls = 3
        plan = self.update_plan("success-off", base, target)
        self.addCleanup(self.forget_modules, plan["operationId"])
        status = Path(plan["dataDirectory"]) / "status.json"
        copies, served = [], []
        polled = self.qga._guest_exec_status

        def poll(arguments):
            row = self.qga.pending.get(arguments["pid"])
            if row is not None and row.get("collector") and len(self.qga.collectors) == 1:
                # What the host copy, which windows-uac-review's caller waits on, said during the before-install program.
                copies.append(json.loads(status.read_bytes()).get("uacEvents") if status.exists() else None)
                served.append(len(self.qga.collectors))
            return polled(arguments)
        self.qga._guest_exec_status = poll
        code = job.run_job(self.rt, plan, self.files)
        receipt = self.receipt(plan)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual(4, len(copies), "three open polls and the exit")
        self.assertIn(["update-uac-action-pending"], copies,
                      "the host copy named the pending prompt before the before-install collector program returned")
        self.assertEqual([1] * len(served), served, "no other collector started while before-install ran")
        self.assertEqual(["before-install", "authorization", "terminal-actors", "returned-cleanup"],
                         [request["collectorRequest"]["stage"] for request in self.qga.collectors])

    def test_authorization_takes_only_the_jobs_own_live_coordinator_and_worker(self):
        """Every refusal leaves the owner waiting on authorization, so it is UNKNOWN with its own finite code and no
        collector program for that stage."""
        base, target = self.prepared()

        def extra_coordinator(rows):
            rows.append({**json.loads(json.dumps(rows[2])), "pid": 930})
        cases = (("collector_coordinator_token", lambda rows: rows[2]["token"].update(elevated=0)),
                 ("collector_coordinator_token", lambda rows: rows[2]["token"].update(sid=SID)),
                 ("collector_coordinator_token", lambda rows: rows[2]["token"].update(sessionId=1)),
                 ("collector_worker_token", lambda rows: rows[3]["token"].update(sid=ADMIN_SID, elevated=1)),
                 ("collector_worker_token", lambda rows: rows[3]["token"].update(elevated=1)),
                 ("collector_coordinator_identity", lambda rows: rows[2].update(imageSha256="0" * 64)),
                 ("collector_coordinator_identity", lambda rows: rows[2].update(image=PROFILE + "\\Downloads\\vpn-control-install-helper.exe")),
                 ("collector_worker_identity", lambda rows: rows[3]["argv"].__setitem__(3, str(SERVE_PID))),
                 ("collector_worker_identity", lambda rows: rows[3]["argv"].__setitem__(4, str(JVM_BIRTH + 1))),
                 ("collector_coordinator_count_2", extra_coordinator),
                 ("collector_coordinator_count_0", lambda rows: rows[2].update(alive=False)),
                 ("collector_coordinator_count_0", lambda rows: rows[2].update(openError=5, alive=None)),
                 ("collector_worker_count_0", lambda rows: rows.pop(3)),
                 ("collector_worker_count_0", lambda rows: rows[3]["argv"].__setitem__(2, PRODUCT_OPERATION)),
                 ("collector_worker_generation", lambda rows: rows[3].update(creationFileTime=str(COORDINATOR_BIRTH - 1))))
        for reason, change in cases:
            with self.subTest(reason=reason, change=change):
                self.grant_guest(target)
                self.qga.processes = grant_processes()
                change(self.qga.processes)
                plan, code, receipt = self.run_update("success-off", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:authorization:" + reason), (code, receipt["failure"]))
                    self.assertEqual(["before-install"], [request["collectorRequest"]["stage"] for request in self.qga.collectors])
                    self.assertFalse(self.fence(plan, ".terminal.json").exists())
                finally:
                    self.forget(plan)

    def test_a_collector_proof_without_its_workers_session_ends_on_its_own_code(self):
        """Grant row 72c2fa02 natively: before-install's worker published and exited 0, and the SYSTEM proof carried
        sessionId null. That is never session 0, and the receipt names it apart from a child in another session. The
        owner may already have read the published evidence and gone on, so the outcome stays open: UNKNOWN, no later stage served."""
        base, target = self.prepared()
        for session, reason in ((None, "collector-original-child-session-unread"), (1, "collector-original-child-native-generation")):
            with self.subTest(session=session):
                self.grant_guest(target)
                self.qga.child_session = session
                plan, code, receipt = self.run_update("success-off", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:before-install:" + reason), (code, receipt["failure"]))
                    self.assertEqual(["before-install"], [request["collectorRequest"]["stage"] for request in self.qga.collectors])
                    self.assertFalse(self.fence(plan, ".terminal.json").exists())
                finally:
                    self.forget(plan)

    def test_before_install_finds_the_controller_the_helper_will_name(self):
        base, target = self.prepared()
        cases = (("collector_owner_serve", lambda rows: rows.pop(0)),
                 ("collector_owner_serve", lambda rows: rows[0].update(creationFileTime=str(SERVE_BIRTH + 1))),
                 ("collector_owner_serve", lambda rows: rows[0]["token"].update(elevated=1)),
                 ("collector_owner_child", lambda rows: rows.append({**json.loads(json.dumps(rows[1])), "pid": 914})),
                 ("collector_owner_child", lambda rows: rows[1].update(creationFileTime=str(SERVE_BIRTH - 1))),
                 ("collector_owner_child", lambda rows: rows[1]["token"].update(sid=ADMIN_SID)))
        for reason, change in cases:
            with self.subTest(reason=reason, change=change):
                self.grant_guest(target)
                self.qga.processes = grant_processes()
                change(self.qga.processes)
                plan, code, receipt = self.run_update("success-off", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:before-install:" + reason), (code, receipt["failure"]))
                    self.assertEqual([], self.qga.collectors)
                finally:
                    self.forget(plan)
        # A serve that never relaunched is its own controller: the helper must name the serve itself.
        self.grant_guest(target)
        self.qga.processes = [row for row in grant_processes() if row["pid"] != JVM_PID]
        for row in self.qga.processes:
            if row["argv"][1:2] in (["install-coordinator"], ["install-user"]):
                row["argv"][3:] = [str(SERVE_PID), str(SERVE_BIRTH)]
        plan, code, receipt = self.run_update("success-off", base, target)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"pid": SERVE_PID, "creationFileTime": SERVE_BIRTH, "relaunched": False}, receipt["update"]["installer"]["owner"])

    def test_later_stages_take_only_the_authorized_job_and_the_cases_own_returned_owner(self):
        base, target = self.prepared()
        files = json.loads((self.machine_data / target / job.INVENTORY_NAME).read_bytes())["files"]
        for stage, reason, change in (
                ("returned-cleanup", "collector_returned_actor", lambda q: q.returned["actors"]["owner"].update(sid=ADMIN_SID)),
                ("returned-cleanup", "collector_returned_actor", lambda q: q.returned["actors"]["owner"].update(sha256="0" * 64)),
                ("returned-cleanup", "collector_returned_actor", lambda q: q.returned["actors"]["owner"].update(image=INSTALLED_ROOT + "\\app\\x.exe")),
                ("returned-cleanup", "collector_returned_actors", lambda q: q.returned.update(jobId=PRODUCT_OPERATION)),
                ("returned-cleanup", "collector_returned_actors", lambda q: q.returned["actors"].update(tray=q.returned["actors"]["owner"])),
                ("returned-cleanup", "collector_returned_unobserved", lambda q: setattr(q, "returned", None)),
                ("terminal-actors", "publisher_refused:collector-observe-terminal-actors", lambda q: q.product_files.pop(PROTECTED_RECEIPT))):
            with self.subTest(stage=stage, reason=reason):
                self.grant_guest(target)
                change(self.qga)
                plan, code, receipt = self.run_update("success-off", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:" + stage + ":" + reason), (code, receipt["failure"]))
                finally:
                    self.forget(plan)

    def test_the_real_collector_takes_every_request_a_grant_builds(self):
        """native_collector.collect, the pinned SYSTEM collector's own code, over each request this job built, with the
        guest's processes and product files as the fake reports them: every stage is admitted and observes its actors."""
        import importlib.util
        from agent_tools.windows_public_updater import native_collector, update_receipts
        spec = importlib.util.spec_from_file_location("_grant_observer", ROOT / "scripts/windows_broker_fixture_observer.py")
        observer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(observer)
        base, target = self.prepared()
        self.grant_guest(target)
        plan, code, receipt = self.run_update("success-off", base, target)
        self.assertEqual(0, code)
        cli = self.harness(plan)[0]["baseInventory"]["vpn-control-cli.exe"]["sha256"]
        live = {SERVE_PID, COORDINATOR_PID, WORKER_PID}

        class Process:
            def __init__(self, row):
                self.row = row
            def __enter__(self):
                return self
            def __exit__(self, *_):
                return False
            def times(self):
                return {"creationFileTime": int(self.row["creationFileTime"])}
            def wait(self):
                return 258
            def describe(self):
                sha = cli if self.row["image"] == CLI_PATH else self.row["imageSha256"]
                return {"image": self.row["image"], "creationFileTime": int(self.row["creationFileTime"]), "exitFileTime": 0,
                        "token": dict(self.row["token"]), "sha256": sha, "sizeBytes": self.row["imageSizeBytes"]}

        class Native:
            def open_process(self, pid, access):
                rows = [row for row in self.rows if row["pid"] == pid and pid in live]
                if not rows:
                    raise observer.ProcessAbsent("absent")
                return Process(rows[0])
        Native.rows = self.qga.processes
        observing = types.SimpleNamespace(WindowsNative=Native, require_identity=observer.require_identity, observe_exit=observer.observe_exit)

        class File:
            def __init__(self, owner, path, directory=False, replaceable=False):
                self.raw = test.qga.product_files[path]
                security = ({"ownerSid": "S-1-5-32-544", "sddl": "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GR;;;BU)"} if path == PROTECTED_RECEIPT
                            else {"ownerSid": SID, "sddl": "O:" + SID + "D:P(A;;FA;;;" + SID + ")(A;;GR;;;BA)(A;;GR;;;SY)"})
                self.opening = {"path": path, "nativeIdentity": {"sizeBytes": len(self.raw)}, "security": security}
            def read(self, maximum):
                return self.raw
            def close(self):
                pass
        test = self
        for request in self.qga.collectors:
            stage = request["collectorRequest"]["stage"]
            if stage in ("terminal-actors", "returned-cleanup"):
                live.clear()  # Both installer actors and the returned owner have exited by then.
            owner = types.SimpleNamespace(native=types.SimpleNamespace(boot_identifier=lambda: request["context"]["bootIdentifier"],
                                                                       token=lambda: {"sid": "S-1-5-18", "elevation": 1}),
                                          guard=lambda: None,
                                          by_path={str(Path(native_collector.__file__)).casefold(): types.SimpleNamespace(
                                              record={"sha256": request["collectorRequest"]["collectorSourceSha256"]})})
            with self.subTest(stage=stage), mock.patch.object(update_receipts, "FileObservation", File):
                value = native_collector.collect(request["collectorRequest"], owner, update_receipts, observing)
                observations = value["observations"]
                if stage == "before-install":
                    self.assertEqual(SERVE_PID, observations["ordinaryOwner"]["pid"])
                elif stage == "authorization":
                    self.assertEqual((ADMIN_SID, 1), (observations["coordinator"]["token"]["sid"], observations["coordinator"]["token"]["elevated"]))
                    self.assertEqual((SID, 0), (observations["originalUserWorker"]["token"]["sid"], observations["originalUserWorker"]["token"]["elevated"]))
                    self.assertEqual(WORKER_PID, observations["workerReady"]["record"]["pid"])
                    self.assertEqual(request["collectorRequest"]["actors"], observations["actorExpectations"])
                elif stage == "terminal-actors":
                    self.assertEqual("SUCCEEDED", observations["protectedReceipt"]["phase"])
                    self.assertTrue(all(item["originalAbsent"] for item in observations["actorExitObservations"]))
                else:
                    self.assertTrue(observations["ownerOriginalAbsent"])


class UpdateInstalledTests(UpdateFamilyBase):
    """GAP-UPD: _finish claimed nothing for an update row (not self.update), so no update run could pass the matrix. The job
    now reads back, after the task, what the task left installed, as an installer row reads what it installed, and claims
    that package only when it is the one its variant ends with: the target after a granted install, otherwise the base."""

    AFTER = ["msi-registration", "list-tree", "read-directories", "read-pins"]

    def fresh(self):
        self.qga.programs.clear()
        self.qga.collectors.clear()
        self.qga.releases.clear()

    def test_a_row_that_ends_with_its_base_claims_it_from_reads_after_its_task(self):
        base, target = self.prepared()
        record = self.installed_record(base)
        for variant in ("public-ready", "download-cancelled", "checksum-rejected", "uac-denied"):
            with self.subTest(variant=variant):
                self.fresh()
                self.qga.needs = ["before-install", "terminal-actors"] if variant == "uac-denied" else []
                plan, code, receipt = self.run_update(variant, base, target)
                self.assertEqual((0, None, "receipt"), (code, receipt["failure"], receipt["stage"]))
                self.assertEqual({"installedPackage": True, "packageSha256": self.packages["basePackage"]["sha256"]}, receipt["windows"])
                self.assertEqual({"baseInstall": base, "targetInstall": target, "installedAfter": {"role": "base", **record}},
                                 {key: receipt["update"].get(key) for key in ("baseInstall", "targetInstall", "installedAfter")})
                self.assertEqual(record, receipt["installed"], "what it found before its task: the base install's own record")
                self.assertEqual(self.AFTER + ["evidence-zip"], self.qga.kinds()[-5:], "read back once the task ended, before the copy")
        self.assertEqual([], self.classify()["unresolved"])

    def test_a_granted_update_claims_the_target_from_reads_after_its_task(self):
        base, target = self.prepared()
        record = self.installed_record(target)
        for variant in ("success-off", "wait-client-loss", "installer-wait-client-loss"):
            with self.subTest(variant=variant):
                self.fresh()
                self.grant_guest(target)
                plan, code, receipt = self.run_update(variant, base, target)
                self.assertEqual((0, None, "receipt"), (code, receipt["failure"], receipt["stage"]))
                self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
                self.assertEqual({"role": "target", **record}, receipt["update"].get("installedAfter"), "the target install's own record")
                self.assertEqual(self.installed_record(base), receipt["installed"], "it started from the base")
                self.assertEqual(self.AFTER + ["evidence-zip"], self.qga.kinds()[-5:])
                self.assertLessEqual(len((Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes()), job.RECEIPT_BYTES)

    def test_a_passed_row_that_left_another_package_claims_nothing(self):
        base, target = self.prepared()
        tree = self.qga.trees[INSTALLED_ROOT]

        def extra_file():
            self.qga.trees[INSTALLED_ROOT] = (sorted(tree[0] + ["app/extra.jar"]), tree[1])
        cases = (("public-ready", self.to_target, "update_installed_differs:target", "target"),
                 ("success-off", None, "update_installed_differs:base", "base"),
                 ("public-ready", lambda: self.to_target(OLD_CODE, "2.2.13"), "update_installed_differs:base_version", None),
                 ("checksum-rejected", extra_file, "update_installed_differs:base_tree", None))
        for variant, effect, failure, role in cases:
            with self.subTest(variant=variant, failure=failure):
                self.fresh()
                if variant == "success-off":
                    self.grant_guest(target)
                else:
                    self.to_base()
                    self.qga.needs = []
                self.qga.update_effect = effect
                try:
                    plan, code, receipt = self.run_update(variant, base, target)
                    self.assertEqual((1, failure, "installed"), (code, receipt["failure"], receipt["stage"]))
                    self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
                    self.assertEqual(role, (receipt["update"].get("installedAfter") or {}).get("role"))
                    self.assertTrue(self.fence(plan, ".terminal.json").exists(), "a known failure closes the fence")
                finally:
                    self.qga.trees[INSTALLED_ROOT] = tree

    def test_a_cancelled_grant_names_the_base_it_left_beside_its_failure(self):
        """An expired prompt reaches a grant as the product's CANCELLED: the case closes what it started after before-install
        and ends 1. The base it left is read back the same way and stands beside the failure; nothing is claimed."""
        base, target = self.prepared()
        self.grant_guest(target)
        self.qga.needs = ["before-install"]
        self.qga.task_exit = 1
        plan, code, receipt = self.run_update("success-off", base, target)
        self.assertEqual((1, "task_exit_code", "run"), (code, receipt["failure"], receipt["stage"]))
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
        self.assertEqual({"role": "base", **self.installed_record(base)}, receipt["update"].get("installedAfter"))
        self.assertEqual(self.AFTER + ["evidence-zip"], self.qga.kinds()[-5:])
        self.assertTrue(self.fence(plan, ".terminal.json").exists())

    def test_a_lost_read_after_a_failed_task_leaves_the_outcome_unknown(self):
        base, target = self.prepared()
        self.qga.needs = []
        self.qga.task_exit = 1

        def lose(command, kind, ordinal):
            if command == "guest-exec" and kind == "msi-registration" and "system-run" in self.qga.kinds():
                return TimeoutError("reply lost")
        self.qga.lose = lose
        plan, code, receipt = self.run_update("public-ready", base, target)
        self.assertEqual((3, "task_exit_code"), (code, receipt["failure"]))
        self.assertEqual({"role": None, "check": "unread"}, receipt["update"].get("installedAfter"))
        kinds = self.qga.kinds()
        self.assertEqual(["system-run", "msi-registration"], kinds[kinds.index("system-run"):], "nothing follows a program that may still run")
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_task_that_never_finished_or_never_ran_is_never_read_back(self):
        base, target = self.prepared()
        self.qga.needs, self.qga.parked_files = ["before-install"], ["owner-parked.json"]
        self.qga.run_state, self.qga.run_polls = "owner-parked", 2
        plan, code, receipt = self.run_update("uac-denied", base, target)
        self.assertEqual((3, "owner-parked", None), (code, receipt["failure"], receipt["update"].get("installedAfter")))
        kinds = self.qga.kinds()
        self.assertEqual(["system-run", "evidence-zip"], kinds[kinds.index("system-run"):])
        self.forget(plan)
        self.qga.run_state, self.qga.run_polls, self.qga.parked_files = None, None, []
        plan, code, receipt = self.run_update("public-ready", base, target, stopAfter="publish")
        self.assertEqual((0, "publish", None), (code, receipt["stoppedAfter"], receipt["update"].get("installedAfter")))
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
        self.assertNotIn("system-run", self.qga.kinds())


COPY_PID, COPY_BIRTH = 960, 134368653065000030


class UpdateVariantJobTests(UpdateFamilyBase):
    """install-cancelled, success-reconnect, its explicit-off twin and participating-copy-lock: what the job publishes for each
    and what each SYSTEM stage it serves names. At 9a8db1e5 the first three were refused before any journal, the twin did
    not exist, and the job built none of it."""

    def harness(self, plan):
        raw = self.qga.files[job.WORKSPACE_PREFIX + plan["operationId"] + "\\update-harness.py"]
        tree = ast.parse(raw.decode("utf-8"))
        return [ast.literal_eval(node.value) for node in tree.body[1:]]

    def stages(self):
        return [request["collectorRequest"]["stage"] for request in self.qga.collectors]

    def admits(self, plan, inputs):
        """update_cases.validate_inputs over the worker's own pins: the harness is one the case module takes."""
        from agent_tools.windows_public_updater import update_cases
        worker = self.qga.requests_seen[-1]["worker"]
        pins = {pin["path"].casefold(): types.SimpleNamespace(record=pin) for pin in worker["filePins"]}
        owner = types.SimpleNamespace(request={"context": worker["context"], "productVersion": worker["productVersion"]}, by_path=pins)
        self.assertIs(inputs, update_cases.validate_inputs(owner, inputs))
        return worker

    def test_the_connected_row_publishes_the_profile_upstream_and_sampler_input_its_case_connects_through(self):
        """success-reconnect: the socks:// link of the case's own upstream on its fixed port (the scheme ProxyLinkParser
        dispatches), that upstream's reviewed source, and the sampler with its input naming the upstream's body. At
        9a8db1e5 the job passed initialIntent off with no profile and no traffic inputs, and the row was refused."""
        from agent_tools import windows_ordinary_dedicated_driver as dedicated
        base, target = self.prepared()
        self.grant_guest(target)
        plan, code, receipt = self.run_update("success-reconnect", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(["before-install", "authorization", "terminal-actors", "returned-cleanup"], self.stages())
        workspace = job.WORKSPACE_PREFIX + plan["operationId"]
        inputs, hold = self.harness(plan)
        self.assertEqual("returned-cleanup", hold["stage"])
        self.assertEqual(("reconnect", workspace + "\\update-connection-profile.txt"), (inputs["initialIntent"], inputs["connectionFixturePath"]))
        self.assertEqual(b"socks://127.0.0.1:41082#Update%20fixture\n", self.qga.files[inputs["connectionFixturePath"]])
        self.assertEqual({"schemaVersion": 1, "sourcePath": workspace + "\\socks_http_fixture.py", "port": job.UPDATE_UPSTREAM_PORT,
                          "token": job.UPDATE_UPSTREAM_TOKEN}, inputs["upstreamFixture"])
        traffic = inputs["trafficInputs"]
        self.assertEqual((workspace + "\\windows_lifecycle_traffic_worker.py", workspace + "\\update-traffic-input.json"),
                         (traffic["trafficWorkerPath"], traffic["trafficInputPath"]))
        sampled = json.loads(self.qga.files[traffic["trafficInputPath"]])
        self.assertEqual((None, job.UPDATE_UPSTREAM_TOKEN.encode().hex()), (sampled["mixedPort"], sampled["expectedBodyHex"]),
                         "the product's own mixed port at run time, the upstream's body")
        worker = self.admits(plan, inputs)
        pins = {pin["path"]: pin["sha256"] for pin in worker["filePins"]}
        self.assertEqual((dedicated.SOCKS_SHA, dedicated.TRAFFIC_SHA), (pins[inputs["upstreamFixture"]["sourcePath"]], pins[traffic["trafficWorkerPath"]]),
                         "the reviewed bytes the dedicated driver holds them to")
        self.assertIn(inputs["connectionFixturePath"], pins)
        self.assertIn(traffic["trafficInputPath"], pins)
        self.assertEqual("update-upstream-" + dedicated.SOCKS_SHA, traffic["fixtureAdmissionArtifactId"])

    def test_the_explicit_off_twin_is_connected_the_same_way_with_its_intent_off(self):
        """success-explicit-off: the same profile, upstream and sampler as success-reconnect, so its owner connects before
        it turns off; only the intent the case is to find after the update differs."""
        base, target = self.prepared()
        self.grant_guest(target)
        plan, code, receipt = self.run_update("success-explicit-off", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(["before-install", "authorization", "terminal-actors", "returned-cleanup"], self.stages())
        workspace = job.WORKSPACE_PREFIX + plan["operationId"]
        inputs, hold = self.harness(plan)
        self.assertEqual("returned-cleanup", hold["stage"])
        self.assertEqual(("off", workspace + "\\update-connection-profile.txt", job.UPDATE_UPSTREAM_PORT),
                         (inputs["initialIntent"], inputs["connectionFixturePath"], inputs["upstreamFixture"]["port"]))
        self.assertEqual(b"socks://127.0.0.1:41082#Update%20fixture\n", self.qga.files[inputs["connectionFixturePath"]])
        self.assertEqual(workspace + "\\update-traffic-input.json", inputs["trafficInputs"]["trafficInputPath"])
        self.admits(plan, inputs)

    def test_a_disconnected_row_names_no_connection(self):
        base, target = self.prepared()
        self.grant_guest(target)
        plan, code, receipt = self.run_update("success-off", base, target)
        self.assertEqual(0, code)
        inputs, _ = self.harness(plan)
        self.assertEqual(("off", None, None, None, {}), (inputs["initialIntent"], inputs["trafficInputs"], inputs["connectionFixturePath"],
                                                        inputs["upstreamFixture"], inputs["faultInputs"]))
        self.admits(plan, inputs)

    def copy_lock_guest(self, base, target):
        """A participating copy: the second serve of the installed launcher the case started, which the coordinator never
        stops; its terminal is FAILED RUNTIME_FAILED and the base stays. The case's own recovery serve is the returned owner,
        running the base launcher."""
        self.grant_guest(target)
        self.qga.needs = ["before-install", "fault-ready", "authorization", "terminal-actors", "returned-cleanup"]
        self.qga.update_effect = None
        self.qga.copy = (COPY_PID, COPY_BIRTH)
        self.qga.processes.append(process_row(COPY_PID, 902, COPY_BIRTH, CLI_PATH, [CLI_PATH, "--state-dir", "copy-lock-workspace", "serve"], SID, 0,
                                              image_bytes=b"exe:" + BASE.encode()))
        self.qga.product_files[PROTECTED_RECEIPT] = ('{"version":1,"jobId":"' + JOB_ID + '","sequence":6,"phase":"Failed","code":"RUNTIME_FAILED"}').encode()
        files = json.loads((self.machine_data / base / job.INVENTORY_NAME).read_bytes())["files"]
        self.qga.returned = {"actors": {"owner": {"pid": RETURNED_PID, "creationFileTime": 134368653065000040, "image": CLI_PATH,
                                                  "sha256": files["vpn-control-cli.exe"]["sha256"], "sid": SID, "sessionId": SESSION}},
                             "jobId": JOB_ID, "operationId": PRODUCT_OPERATION}

    def test_the_copy_lock_row_names_the_copy_it_started_at_fault_ready_and_ends_with_its_base(self):
        """fault-ready names exactly the copy the owner recorded, found live and unelevated in a SYSTEM census of the CLI image,
        beside the row's own fault inputs; returned-cleanup takes the case's recovery owner on the base launcher. At 9a8db1e5
        the job passed no fault inputs, served no fault-ready and checked a returned owner against the target alone."""
        base, target = self.prepared()
        self.copy_lock_guest(base, target)
        plan, code, receipt = self.run_update("participating-copy-lock", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["basePackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(["before-install", "fault-ready", "authorization", "terminal-actors", "returned-cleanup"], self.stages())
        inputs, hold = self.harness(plan)
        root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
        self.assertEqual({"kind": "participating-copy-lock", "installedCliPath": CLI_PATH, "blockingWorkspace": root + "\\copy-lock-workspace"},
                         inputs["faultInputs"])
        fault = self.qga.collectors[1]["collectorRequest"]
        cli = hashlib.sha256(b"exe:" + BASE.encode()).hexdigest()
        self.assertEqual({"participatingCopy": {"pid": COPY_PID, "creationFileTime": COPY_BIRTH, "image": CLI_PATH, "sha256": cli, "sid": SID,
                                                "sessionId": SESSION}}, fault["actors"])
        self.assertEqual(inputs["faultInputs"], fault["faultBinding"], "the binding the collector checks is the case's own fault inputs")
        self.assertEqual([None] * 4 + ["returned-cleanup"], [request["closeHold"] and request["closeHold"]["stage"] for request in self.qga.collectors])
        self.assertEqual(self.qga.returned["actors"], self.qga.collectors[-1]["collectorRequest"]["actors"])
        self.assertEqual({"role": "base", **self.installed_record(base)}, receipt["update"]["installedAfter"])
        self.admits(plan, inputs)
        self.assertTrue((Path(plan["dataDirectory"]) / "collectors" / "fault-ready" / "census.json").exists())

    def test_fault_ready_takes_only_the_copy_the_case_started(self):
        base, target = self.prepared()
        for reason, change in (("collector_copy_unobserved", lambda q: setattr(q, "copy", None)),
                               ("collector_participating_copy", lambda q: q.processes[-1]["token"].update(elevated=1)),
                               ("collector_participating_copy", lambda q: q.processes[-1].update(creationFileTime=str(COPY_BIRTH + 1))),
                               ("collector_participating_copy", lambda q: q.processes[-1].update(imageSha256="0" * 64)),
                               ("collector_participating_copy", lambda q: q.processes.pop())):
            with self.subTest(reason=reason):
                self.qga.programs.clear()
                self.qga.collectors.clear()
                self.qga.releases.clear()
                self.qga.processes = grant_processes()
                self.copy_lock_guest(base, target)
                change(self.qga)
                plan, code, receipt = self.run_update("participating-copy-lock", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:fault-ready:" + reason), (code, receipt["failure"]))
                    self.assertEqual(["before-install"], self.stages())
                finally:
                    self.forget(plan)

    def cancel_guest(self, **changes):
        """install-cancelled: the before-install collector stays as a watch while the case cancels and the prompt is approved,
        then publishes what it saw; the protected terminal is CANCELLED and the base stays."""
        self.to_base()
        # As update_cases asks: before-install, then cancel-actors once the watch published it, then terminal-actors.
        self.qga.needs = ["before-install", "cancel-actors", "terminal-actors"]
        self.qga.update_effect = None
        self.qga.watch = lambda request: watch_observations(request, **changes)
        self.qga.watch_polls = 3
        self.qga.product_files = {PROTECTED_RECEIPT: ('{"version":1,"jobId":"' + JOB_ID + '","sequence":4,"phase":"Cancelled","code":"CANCELLED"}').encode()}

    def test_a_cancelled_install_is_watched_from_before_install_and_terminal_actors_names_the_watched_pair(self):
        """before-install names the controller found in the census and the installed helper: the collector publishes the
        owner it saw, stays, and publishes cancel-actors. The job keeps that record, checks it, and terminal-actors asks for
        exactly that coordinator and worker beside the protected CANCELLED. The status copy stays current meanwhile."""
        base, target = self.prepared()
        self.cancel_guest()
        plan, code, receipt = self.run_update("install-cancelled", base, target)
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["basePackage"]["sha256"]}, receipt["windows"])
        before, terminal = self.qga.collectors
        helper = {"path": HELPER_PATH, "sha256": hashlib.sha256(HELPER_BYTES).hexdigest(), "sizeBytes": len(HELPER_BYTES)}
        self.assertEqual({"cancelWatchHelper": helper}, before["collectorRequest"]["fileInputs"])
        self.assertEqual(helper["sha256"], before["collectorRequest"]["expectedHelperSha256"])
        self.assertEqual({"pid": JVM_PID, "creationFileTime": JVM_BIRTH}, {key: before["collectorRequest"]["actors"]["controller"][key]
                                                                           for key in ("pid", "creationFileTime")})
        self.assertIsNone(before["closeHold"])
        self.assertEqual("terminal-actors", terminal["closeHold"]["stage"])
        actors = terminal["collectorRequest"]["actors"]
        self.assertEqual({"coordinator": (COORDINATOR_PID, COORDINATOR_BIRTH, ADMIN_SID), "worker": (WORKER_PID, WORKER_BIRTH, SID)},
                         {role: (actor["pid"], actor["creationFileTime"], actor["sid"]) for role, actor in actors.items()})
        self.assertEqual({"protectedReceipt": {"path": PROTECTED_RECEIPT, "sha256": hashlib.sha256(self.qga.product_files[PROTECTED_RECEIPT]).hexdigest(),
                                               "sizeBytes": len(self.qga.product_files[PROTECTED_RECEIPT])}},
                         terminal["collectorRequest"]["fileInputs"])
        installer = receipt["update"]["installer"]
        self.assertEqual((JOB_ID, True, 812), (installer["jobId"], installer["watch"]["armedBeforeActors"], installer["watch"]["polls"]))
        self.assertEqual((ADMIN_SID, 1, SID, 0), (installer["coordinator"]["sid"], installer["coordinator"]["elevated"],
                                                  installer["worker"]["sid"], installer["worker"]["elevated"]))
        kept = json.loads((Path(plan["dataDirectory"]) / "collectors" / "before-install" / "cancel-actors.json").read_bytes())
        self.assertEqual(("cancel-actors", JOB_ID), (kept["stage"], kept["jobId"]))
        self.assertIn(True, self.qga.status_reads, "the status copy was read while the watch ran")
        self.assertEqual({"role": "base", **self.installed_record(base)}, receipt["update"]["installedAfter"])
        collectors = receipt["update"]["collectors"]
        self.assertEqual(["before-install", "cancel-actors", "terminal-actors"], sorted(collectors),
                         "the owner's cancel-actors need is the watch's own record, never an unserved stage")
        self.assertEqual((collectors["before-install"]["requestSha256"], False), (collectors["cancel-actors"]["requestSha256"],
                                                                                 collectors["cancel-actors"]["released"]))
        self.assertEqual(2, len(self.qga.collectors), "no collector program serves cancel-actors")
        inputs, hold = self.harness(plan)
        self.assertEqual("terminal-actors", hold["stage"])
        self.admits(plan, inputs)

    def test_a_watch_record_that_proves_less_leaves_the_owner_waiting_unknown(self):
        base, target = self.prepared()
        cases = (("collector_cancel_watch_roles", {"actors": []}),
                 ("collector_cancel_watch_incomplete", {"armedBeforeActors": False}),
                 ("collector_cancel_watch_incomplete", {"timedOut": True}),
                 ("collector_cancel_watch_incomplete", {"complete": False}),
                 ("collector_cancel_watch_elevated_helper_left", {"others": [{"pid": 930, "elevated": 1, "originalAbsent": False}]}))
        for reason, changes in cases:
            with self.subTest(reason=reason):
                self.qga.programs.clear()
                self.qga.collectors.clear()
                self.qga.releases.clear()
                self.cancel_guest(**changes)
                plan, code, receipt = self.run_update("install-cancelled", base, target)
                try:
                    self.assertEqual((3, "collector_stage_failed:before-install:" + reason), (code, receipt["failure"]))
                    self.assertTrue((Path(plan["dataDirectory"]) / "collectors" / "before-install" / "cancel-actors.json").exists(),
                                    "what the watch published is kept whatever it proves")
                    self.assertFalse(self.fence(plan, ".terminal.json").exists())
                finally:
                    self.forget(plan)


DOCUMENT_ROWS = ("windows-document-acceptance", "windows-document-cold.cold-reopen", "windows-document-cold.legacy-newline",
                 "windows-document-cold.gui-owner", "windows-document-cold.gui-picker")


SECOND_ADMIN_SID = "S-1-5-21-1-2-3-502"


class SecondAdministratorQga(UpdateQga):
    """A clone made with a second Administrators account: its context also reads that account's SID when the job asks."""

    def __init__(self):
        super().__init__()
        self.approving_sid = SECOND_ADMIN_SID  # None: the guest read no such account.
        self.approving_requested = False

    def _guest_exec(self, arguments):
        source = base64.b64decode(arguments["input-data"]).decode("ascii")
        if "$RequestPinBase64=" not in source and "$releaseBytes=" not in source:
            self.approving_requested = "approvingAdministratorSid=" in source
        return super()._guest_exec(arguments)

    def _context(self):
        terminal = super()._context()
        if not self.approving_requested or self.approving_sid is None:
            return terminal
        value = json.loads(gzip.decompress(base64.b64decode(base64.b64decode(terminal["out-data"]))))
        value["approvingAdministratorSid"] = self.approving_sid
        return {"exited": True, "exitcode": 0, "out-data": out_data(value)}


class SecondAdministratorGrantTests(UpdateFamilyBase):
    """T6: windows-public-update.different-admin, approved by the clone's second Administrators account.

    Before, the job's context read only the fixture administrator's SID and granted with it, so nothing could prove that
    another administrator approved, nor record who did beside the worker the original user ran."""

    def setUp(self):
        super().setUp()
        self.qga = SecondAdministratorQga()
        self.rt = FakeRuntime(self.vm, self.qga)

    def harness(self, plan):
        raw = self.qga.files[job.WORKSPACE_PREFIX + plan["operationId"] + "\\update-harness.py"]
        return [ast.literal_eval(node.value) for node in ast.parse(raw.decode("utf-8")).body[1:]]

    def grant_as(self, target, coordinator_sid):
        """A grant whose installer coordinator the census finds elevated under coordinator_sid, its worker as the user."""
        self.grant_guest(target)
        self.qga.processes = grant_processes()
        self.qga.processes[2]["token"]["sid"] = coordinator_sid

    def test_the_different_admin_grant_is_approved_and_installed_as_its_context_read_them(self):
        base, target = self.prepared()
        self.grant_as(target, SECOND_ADMIN_SID)
        plan, code, receipt = self.run_update("different-admin", base, target, approvingAdministrator="recoveryapprover")
        self.assertIsNotNone(receipt)
        self.assertEqual({"approver": "second-administrator", "approvingAdminSid": SECOND_ADMIN_SID, "administratorSid": ADMIN_SID},
                         (receipt.get("update") or {}).get("approval"), "who approved, beside the fixture administrator, as the context read them")
        self.assertEqual((0, None, "passed"), (code, receipt["failure"], receipt["result"]))
        context = next(source for kind, source in self.qga.programs if kind == "context")
        self.assertIn("administratorSid=[string](Get-LocalUser -Name 'recoveryadmin').SID.Value;", context)
        self.assertIn("approvingAdministratorSid=[string](Get-LocalUser -Name 'recoveryapprover').SID.Value;", context)
        inputs, hold = self.harness(plan)
        self.assertEqual((SECOND_ADMIN_SID, SID, "returned-cleanup"), (inputs["approvingAdminSid"], inputs["ordinarySid"], hold["stage"]))
        self.assertEqual(["before-install", "authorization", "terminal-actors", "returned-cleanup"],
                         [request["collectorRequest"]["stage"] for request in self.qga.collectors])
        self.assertEqual({SECOND_ADMIN_SID}, {request["collectorRequest"]["context"]["approvingAdminSid"] for request in self.qga.collectors})
        installer = receipt["update"]["installer"]
        self.assertEqual(((SECOND_ADMIN_SID, 1), (SID, 0)), tuple((installer[role]["sid"], installer[role]["elevated"]) for role in ("coordinator", "worker")),
                         "the coordinator elevated as the second administrator, the worker unelevated as the original user")
        self.assertEqual((True, self.packages["targetPackage"]["sha256"]), (receipt["windows"]["installedPackage"], receipt["windows"]["packageSha256"]))
        self.assertLessEqual(len((Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes()), job.RECEIPT_BYTES)

    def test_every_grant_records_who_approved_it_and_no_other_row_does(self):
        base, target = self.prepared()
        self.grant_as(target, ADMIN_SID)
        plan, code, receipt = self.run_update("success-off", base, target)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"approver": "administrator", "approvingAdminSid": ADMIN_SID, "administratorSid": ADMIN_SID}, receipt["update"].get("approval"))
        self.assertNotIn("approvingAdministratorSid=", next(source for kind, source in self.qga.programs if kind == "context"))
        self.qga.programs.clear()
        self.qga.collectors.clear()
        self.qga.needs = []
        self.to_base()
        self.qga.update_effect = None
        _, code, receipt = self.run_update("public-ready", base, target)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertNotIn("approval", receipt["update"], "no prompt, no approval")

    def test_an_approving_account_that_is_not_another_administrator_ends_before_any_task(self):
        base, target = self.prepared()
        for name, sid, reason in (("the-fixture-administrator", ADMIN_SID, "context_approving_administrator"),
                                  ("the-ordinary-user", SID, "context_approving_administrator"),
                                  ("unread", None, "context_unreadable"),
                                  ("not-a-sid", "fixtureapprover", "context_unreadable")):
            with self.subTest(case=name):
                self.grant_as(target, SECOND_ADMIN_SID)
                self.qga.programs.clear()
                self.qga.approving_sid = sid
                plan, code, receipt = self.run_update("different-admin", base, target, approvingAdministrator="recoveryapprover")
                self.assertEqual((1, reason), (code, receipt["failure"]))
                self.assertNotIn("system-run", self.qga.kinds(), "no task ran")
                self.assertEqual([], self.qga.collectors)

    def test_a_plan_and_row_that_disagree_on_the_approver_are_refused(self):
        base, target = self.prepared()
        for variant, changes in (("different-admin", {}), ("success-off", {"approvingAdministrator": "recoveryapprover"})):
            with self.subTest(variant=variant):
                self.grant_as(target, SECOND_ADMIN_SID)
                self.qga.programs.clear()
                plan, code, receipt = self.run_update(variant, base, target, **changes)
                self.assertEqual((2, "approving_administrator_unplanned"), (code, receipt["failure"]))
                self.assertNotIn("context", self.qga.kinds(), "nothing read in the guest")
        session = mock.Mock(powershell_source=lambda user: "[Console]::WriteLine(($result|ConvertTo-Json -Depth 6 -Compress))")
        for administrator, approving in (("recoveryadmin", "RecoveryAdmin"), (None, "recoveryapprover"), ("recoveryadmin", "x';calc")):
            with self.subTest(approving=approving), self.assertRaisesRegex(ValueError, "^windows_context_administrator$"):
                try:
                    job.context_source(session, USER, "", administrator, approving)
                except TypeError as error:
                    self.fail("no approving account: " + str(error))


class DocumentQga(FakeQga):
    """The same wire peer, plus what the document rows ask of it: the guest-made document, one operation-root folder,
    and the LOCAL SERVICE probe the job runs while the run's status names the owner's window."""

    def __init__(self):
        super().__init__()
        self.document_bytes = job.document_input()
        self.window = True  # The run's status names the owner's principal window.
        self.probe_reply = None
        self.probe_exit = None  # The probe program ends with this exit and no reply, as a throw in it does.
        self.probe_terminal = None  # Or with this whole terminal.
        self.probes = []

    def _guest_exec(self, arguments):
        source = base64.b64decode(arguments["input-data"]).decode("ascii")
        m = program_input(source)
        if m is not None and "taskName" in m and m["scenarioId"].startswith("windows-document-"):
            status = {"poll": 1, "lastEventOrdinal": 40, "parkedFiles": [],
                      "pendingKinds": ["document-expiry-pending", job.PRINCIPAL_WINDOW] if self.window else ["document-expiry-pending"]}
            self.files[m["workspace"] + "\\scenario-status.json"] = json.dumps(status).encode()
        return super()._guest_exec(arguments)

    def _publisher(self, m, pid):
        action = m["action"]
        if action not in ("document-input", "principal-probe"):
            return super()._publisher(m, pid)
        reply = {"schemaVersion": 1, "operationId": m["operationId"], "kernelBootIdentifier": m["kernelBootIdentifier"], "systemToken": m["systemToken"],
                 "allHeldAndNamedPinsClosing": True, "productOperation": False, "taskOperation": False, "bootstrapOpening": self._actor(pid),
                 "bootstrapClosing": self._actor(pid), "guestBootClosing": True, "bootstrapActorClosing": True}
        if action == "document-input":
            path = m["workspace"] + "\\" + job.DOCUMENT_INPUT_LEAF
            self.files[path] = self.document_bytes
            reply.update(state="ordinary-document-input", filePin=self._pin(path, raw=self.document_bytes, security=self.file_security()))
        else:
            self.probes.append(m)
            if self.probe_terminal is not None:
                return self.probe_terminal
            if self.probe_exit is not None:
                return {"exited": True, "exitcode": self.probe_exit, "err-data": base64.b64encode(b"Exception calling \"DeleteTask\"").decode()}
            facts = {"exists": True, "sizeBytes": 120, "creationFileTime": FILETIME, "lastWriteFileTime": FILETIME}
            principal = {"endpoint": m["operationRoot"] + "\\workspace\\activation.port", "before": facts, "after": dict(facts),
                         "task": {"registered": True, "principalSid": job.LOCAL_SERVICE, "logonType": 5, "ran": True, "ended": True, "finished": True,
                                  "lastTaskResult": 0, "deleted": True, "resultRemoved": True, "code": None},
                         "probe": {"state": "observed", "actualSid": job.LOCAL_SERVICE, "actualSessionId": 0, "accessDenied": True,
                                   "credentialOpened": False, "credentialBytesRead": 0, "socketOpened": False,
                                   "authenticatedCommandSent": False, "win32Error": 5}}
            if self.probe_reply is not None:
                self.probe_reply(principal)
            reply.update(state="ordinary-principal-probe", principal=principal)
        return {"exited": True, "exitcode": 0, "out-data": out_data(reply)}


class DocumentFamilyBase(FamilyBase):
    def setUp(self):
        super().setUp()
        self.qga = DocumentQga()
        self.rt = FakeRuntime(self.vm, self.qga)
        self.qga.polls_before_exit = 2  # The run's status is read between polls, where the probe is served.


class DocumentFamilyTests(DocumentFamilyBase):
    def captured(self, scenario, prior, calls):
        original = job.assert_closed

        def record(row, requests, expected):
            calls.append(json.loads(json.dumps([row, requests, expected])))
            return original(row, requests, expected)
        with mock.patch.object(job, "assert_closed", record):
            return self.run_family(scenario, prior=prior)

    def test_every_document_row_runs_on_one_installed_base_and_refuses_each_mutated_request(self):
        install, base = self.install_base()
        tree, calls, captures = base["installed"]["treeSha256"], [], {}
        for scenario in DOCUMENT_ROWS:
            with self.subTest(scenario=scenario):
                plan, code, receipt, kinds = self.captured(scenario, install, calls)
                captures[scenario] = calls[-1]
                self.assertEqual((0, None), (code, receipt["failure"]))
                self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
                self.assertEqual(tree, receipt["installed"]["treeSha256"], "a document row leaves the one base as it found it")
                variant = driver.RECIPES[scenario]["document"]["variant"]
                self.assertEqual(variant, receipt["document"]["variant"])
                self.assertLess(kinds.index("document-input"), kinds.index("system-run"), "the document exists before any task")
                worker, workspace = self.qga.requests_seen[-1]["worker"], job.WORKSPACE_PREFIX + plan["operationId"]
                root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
                document = worker["documentAcceptance"]
                self.assertEqual(("document-acceptance", root + "\\workspace", INSTALLED_ROOT + "\\vpn-control-cli.exe", VERSION,
                                  workspace + "\\test_packaged_cli.py"),
                                 (worker["action"], worker["workspace"], worker["cliPath"], worker["productVersion"], worker["harnessPath"]))
                cases = "windows_document_cli_cases.py" if variant is None else "windows_document_cold_cases.py"
                self.assertEqual(workspace + "\\" + cases, worker["casesPath"])
                self.assertEqual({"schemaVersion": 1, "clientPath": workspace + "\\windows_document_client.py",
                                  "windowsPath": workspace + "\\windows_document_native.py", "racePath": workspace + "\\windows_document_export_race.py",
                                  "largeRoutingInputPath": workspace + "\\document-large-routing.json", "spoolTempParent": root + "\\document-temp",
                                  "contexts": job.document_contexts(plan["operationId"]), "endpointPinBeforeObservation": None}, document)
                self.assertEqual(52, len(set(document["contexts"]) - {plan["operationId"]}))
                pins = {pin["path"]: pin for pin in worker["filePins"]}
                self.assertEqual(hashlib.sha256(job.document_input()).hexdigest(), pins[document["largeRoutingInputPath"]]["sha256"])
                self.assertIn(root + "\\document-temp", {pin["path"] for pin in worker["directoryPins"]})
                planner.validate_closure(worker)
                self.assertEqual([], self.pins_under(self.qga.requests_seen[-1]["bootstrap"], INSTALLED_ROOT))
                if variant is None:
                    self.assertEqual({"state": "observed", "reason": None, "principalSid": job.LOCAL_SERVICE, "win32Error": 5},
                                     receipt["document"]["principal"])
                    probe = self.qga.probes[-1]["probeSource"]
                    self.assertIn("'" + job.LOCAL_SERVICE + "'", probe)
                    self.assertIn("'" + root + "\\workspace\\activation.port'", probe)
                else:
                    self.assertIsNone(receipt["document"]["principal"], "only the acceptance row probes a second principal")
                    value = json.loads(self.qga.files[workspace + "\\" + job.DOCUMENT_COLD_INPUT])
                    self.assertEqual((variant, plan["operationId"]), (value["variant"], value["operationId"]))
                    if variant == "gui-picker":
                        # The picker's two modules are bundle files and its two documents the job's own recipe, all held.
                        picked = value["picker"]
                        self.assertEqual((workspace + "\\windows_document_gui_picker.py", workspace + "\\windows_no_tray_desktop.py",
                                          workspace + "\\document-picker-first.json", workspace + "\\document-picker-second.json"),
                                         (picked["modulePath"], picked["desktopPath"], picked["firstInputPath"], picked["secondInputPath"]))
                        for key, label in (("firstInputPath", "first"), ("secondInputPath", "second")):
                            self.assertEqual(hashlib.sha256(job.picker_input(label)).hexdigest(), pins[picked[key]]["sha256"])
                        self.assertTrue({picked["modulePath"], picked["desktopPath"]} <= set(pins))
                        self.assertEqual(job.routing_semantic_sha256(job.picker_suffixes("second")), picked["secondSemanticSha256"])
                        continue
                    self.assertIn(value["routingInputPath"], pins)
                    if variant == "legacy-newline":
                        self.assertEqual(workspace + "\\" + job.DOCUMENT_LEGACY_INPUT, value["routingInputPath"])
                        self.assertEqual(7, value["expectedSuffixCount"])
                    else:
                        self.assertEqual((document["largeRoutingInputPath"], job.DOCUMENT_INPUT_ENTRIES),
                                         (value["routingInputPath"], value["expectedSuffixCount"]))
        self.assertEqual([], self.classify()["unresolved"])
        self.assertEqual(1, len(self.qga.probes), "one probe, for the acceptance row only")
        for scenario, captured in captures.items():
            job.assert_closed(*captured)
            for name, change in self.mutations().items():
                with self.subTest(scenario=scenario, change=name):
                    row, requests, expected = json.loads(json.dumps(captured))
                    change(row, requests, expected)
                    with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                        job.assert_closed(row, requests, expected)

    @staticmethod
    def mutations():
        """Each change a caller might try on a built document request; every one must be refused."""
        def document(change):
            return lambda row, requests, expected: change(requests["worker"]["documentAcceptance"])

        def worker(change):
            return lambda row, requests, expected: change(requests["worker"])
        return {
            "cases-is-harness": worker(lambda w: w.update(casesPath=w["harnessPath"])),
            "responsive-cases": worker(lambda w: w.update(casesPath=w["casesPath"].rsplit("\\", 1)[0] + "\\windows_document_responsive_cli_cases.py")),
            "action": worker(lambda w: w.update(action="disconnected-cli-config")),
            "free-argv": worker(lambda w: w.update(qualificationArgv=["cmd.exe"])),
            "large-input": document(lambda d: d.update(largeRoutingInputPath=d["clientPath"])),
            "temp-parent": document(lambda d: d.update(spoolTempParent=d["spoolTempParent"] + "-other")),
            "context": document(lambda d: d["contexts"].__setitem__(0, "66666666-7777-4888-8999-aaaaaaaaaaaa")),
            "client": document(lambda d: d.update(clientPath=d["racePath"])),
            "responsive-work": worker(lambda w: w.update(responsiveWork={"schemaVersion": 1})),
            "extra-pin": worker(lambda w: w["filePins"].append(dict(w["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
            "bootstrap-mode": lambda row, requests, expected: requests["bootstrap"]["bootstrap"].update(mode="qualification"),
            "no-worker": lambda row, requests, expected: requests.update(worker=None),
        }

    def test_a_guest_document_other_than_the_recipe_is_a_known_failure_before_any_task(self):
        install, _ = self.install_base()
        self.qga.document_bytes = job.document_input(entries=10)
        for scenario in DOCUMENT_ROWS:
            with self.subTest(scenario=scenario):
                plan, code, receipt, kinds = self.run_family(scenario, prior=install)
                self.assertEqual((1, "document_input_recipe"), (code, receipt["failure"]))
                self.assertNotIn("system-run", kinds)
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])

    def test_a_document_row_needs_a_passed_install_of_its_own_package(self):
        foreign = self.run_family("windows-ordinary-qualification")[0]["operationId"]
        for scenario in DOCUMENT_ROWS:
            for prior in (str(uuid.uuid4()), foreign):
                with self.subTest(scenario=scenario, prior=prior):
                    plan, code, receipt, kinds = self.run_family(scenario, prior=prior)
                    self.assertEqual((2, "prior_install_unavailable", []), (code, receipt["failure"], kinds))
                    self.assertFalse(self.fence(plan, ".intent.json").exists(), "a refused job anchors nothing")

    def probe_outcome(self, **changes):
        install, _ = self.install_base()
        for name, value in changes.items():
            setattr(self.qga, name, value)
        return self.run_family("windows-document-acceptance", prior=install)

    def test_a_probe_that_proves_no_denial_by_another_principal_fails_the_row(self):
        def change(path, value):
            def apply(principal):
                target = principal
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
            return apply

        def task(**values):
            def apply(principal):
                principal["task"].update(values)
                if not values.get("finished", True):
                    principal["probe"] = None
            return apply
        nothing = dict(registered=False, principalSid=None, logonType=None, ran=False, ended=False, finished=False, lastTaskResult=None,
                       deleted=False, resultRemoved=False, code="PUB_PROBE_TASK_LEFTOVER")
        cases = {"unserved": ({"window": False}, "document_principal_unserved"),
                 # The publisher refused before registering anything, and says so in its reply.
                 "refused": ({"probe_reply": task(**nothing)}, "document_principal_refused"),
                 # Registered, refused before Run, and then read absent: nothing ran.
                 "never-ran": ({"probe_reply": task(ran=False, ended=False, finished=False, lastTaskResult=None, code="PUB_PROBE_PRINCIPAL")},
                               "document_principal_refused"),
                 # Its instance ended without a readable result; the ended task was deleted and reads absent.
                 "result-missing": ({"probe_reply": task(finished=False, lastTaskResult=1)}, "document_principal_result_missing"),
                 "opened": ({"probe_reply": change(("probe", "accessDenied"), False)}, "document_principal_not_denied"),
                 "same-principal": ({"probe_reply": change(("probe", "actualSid"), SID)}, "document_principal_not_denied"),
                 "other-error": ({"probe_reply": change(("probe", "win32Error"), 2)}, "document_principal_not_denied"),
                 "probe-refused": ({"probe_reply": change(("probe",), {"state": "refused", "code": "DOCUMENT_DIFFERENT_PRINCIPAL_CONTEXT"})},
                                   "document_principal_not_denied"),
                 "window-closed": ({"probe_reply": change(("after", "exists"), False)}, "document_principal_window_closed"),
                 "result-left": ({"probe_reply": change(("task", "resultRemoved"), False)}, "document_principal_result_left")}
        for name, (changes, failure) in cases.items():
            with self.subTest(case=name):
                self.qga = DocumentQga()
                self.rt = FakeRuntime(self.vm, self.qga)
                self.qga.polls_before_exit = 2
                self.qga.registration, self.qga.trees = [], {PYTHON_ROOT: self.qga.python_tree}
                plan, code, receipt, kinds = self.probe_outcome(**changes)
                self.assertEqual((1, failure), (code, receipt["failure"]))
                self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
                self.assertTrue(self.fence(plan, ".terminal.json").exists(), "a known failure closes its fence")

    def test_a_probe_the_job_cannot_render_never_reaches_the_guest(self):
        loaded = job.Job._load

        def load(instance, name):
            module = loaded(instance, name)
            if name == "windows_document_native":
                module.principal_refusal_powershell = lambda *arguments: (_ for _ in ()).throw(RuntimeError("document-principal-probe-actual-distinct-inputs"))
            return module
        with mock.patch.object(job.Job, "_load", load):
            plan, code, receipt, kinds = self.probe_outcome()
        self.assertEqual((1, "document_principal_refused"), (code, receipt["failure"]))
        self.assertNotIn("principal-probe", kinds)
        self.assertTrue(self.fence(plan, ".terminal.json").exists())

    def test_a_probe_reply_of_another_shape_is_unknown(self):
        plan, code, receipt, kinds = self.probe_outcome(probe_reply=lambda principal: principal.update(task=["registered"]))
        self.assertEqual((3, "principal_probe_unreadable"), (code, receipt["failure"]))
        self.assertFalse(self.fence(plan, ".terminal.json").exists())

    def test_a_probe_task_left_registered_is_unknown_and_keeps_the_fence_open(self):
        def left(**values):
            def apply(principal):
                principal["task"].update(values)
                principal["probe"] = None
            return apply
        cases = {"still-running": dict(ended=False, finished=False, deleted=False, lastTaskResult=None, resultRemoved=False),
                 "delete-refused": dict(deleted=False, resultRemoved=False),
                 "run-refused": dict(ended=False, finished=False, lastTaskResult=None, deleted=False, resultRemoved=False,
                                     code="Exception calling \"Run\""),
                 # A reply claiming a deleted task that ran but was never seen to end proves nothing either.
                 "deleted-not-ended": dict(ended=False, finished=False, lastTaskResult=None)}
        for name, values in cases.items():
            with self.subTest(case=name):
                # An UNKNOWN exit blocks every later job on its VM, by design: each case is its own clone.
                self.vm = self.work / ("vm-" + name)
                self.vm.mkdir(mode=0o700)
                self.machine_data = self.work / ("home-" + name) / ".cache/vpn-control-windows-scenarios" / MACHINE
                self.qga = DocumentQga()
                self.rt = FakeRuntime(self.vm, self.qga)
                self.qga.polls_before_exit = 2
                self.qga.registration, self.qga.trees = [], {PYTHON_ROOT: self.qga.python_tree}
                plan, code, receipt, kinds = self.probe_outcome(probe_reply=left(**values))
                self.assertEqual((3, "principal_probe_task_open"), (code, receipt["failure"]))
                self.assertFalse(self.fence(plan, ".terminal.json").exists())
                self.assertNotIn("evidence-zip", kinds, "no copy while the run's own terminal is not saved")

    def test_a_probe_program_that_ends_without_its_reply_is_unknown_and_keeps_the_fence_open(self):
        # A throw anywhere in the program, such as a refused DeleteTask after the task ran, leaves no reply: the
        # task may still be registered, so this can never be a known refusal that closes the fence.
        plan, code, receipt, kinds = self.probe_outcome(probe_exit=1)
        self.assertEqual((3, "principal_probe_unreadable"), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])
        self.assertFalse(self.fence(plan, ".terminal.json").exists(), "the fence stays open for reading the original")
        self.assertNotIn("evidence-zip", kinds)

    def test_the_publishers_own_boot_refusal_runs_nothing_and_is_a_known_refusal(self):
        refusal = {"state": "refused-before-file-effects", "code": "GUEST_BOOT_OR_ACTOR_MISMATCH", "fileEffects": False,
                   "productOperation": False, "taskOperation": False}
        terminal = {"exited": True, "exitcode": 3, "out-data": base64.b64encode(json.dumps(refusal).encode()).decode()}
        plan, code, receipt, kinds = self.probe_outcome(probe_terminal=terminal)
        self.assertEqual((1, "document_principal_refused"), (code, receipt["failure"]))
        self.assertTrue(self.fence(plan, ".terminal.json").exists())

    def test_the_probe_is_served_once_and_never_beside_a_parked_owner(self):
        install, _ = self.install_base()
        self.qga.polls_before_exit = 5
        plan, code, receipt, kinds = self.run_family("windows-document-acceptance", prior=install)
        self.assertEqual((0, 1), (code, kinds.count("principal-probe")))
        original = self.qga._guest_exec

        def parked(arguments):
            reply = original(arguments)
            for path in [path for path in self.qga.files if path.endswith("\\scenario-status.json")]:
                value = json.loads(self.qga.files[path])
                self.qga.files[path] = json.dumps({**value, "parkedFiles": ["owner-parked.json"]}).encode()
            return reply
        self.qga._guest_exec = parked
        plan, code, receipt, kinds = self.run_family("windows-document-acceptance", prior=install)
        self.assertNotIn("principal-probe", kinds)
        self.assertEqual((1, "document_principal_unserved"), (code, receipt["failure"]))

    def test_the_cold_inputs_are_the_rows_own_recipes(self):
        self.assertEqual(["alpha.legacy.invalid", "beta.legacy.invalid", "gamma.legacy.invalid", "delta.legacy.invalid",
                          "epsilon.legacy.invalid", "zeta.legacy.invalid", "eta.legacy.invalid"], job.normalized_suffixes(job.LEGACY_ENTRIES))
        raw = job.document_input()
        self.assertTrue(10 * 1024 * 1024 < len(raw) <= 64 * 1024 * 1024)
        value = json.loads(raw)
        self.assertEqual((job.DOCUMENT_INPUT_ENTRIES, "d0000000.document.invalid", "2026-01-01T00:00:00Z"),
                         (len(value["rules"]["direct_domain_suffixes"]), value["rules"]["direct_domain_suffixes"][0], value["exported_at"]))
        self.assertEqual(value["rules"]["direct_domain_suffixes"], job.normalized_suffixes(value["rules"]["direct_domain_suffixes"]),
                         "the large document is already normalized, so its export compares equal")
        semantic = {key: value[key] for key in ("type", "version", "rules")}
        self.assertEqual(hashlib.sha256(json.dumps(semantic, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                         job.routing_semantic_sha256(value["rules"]["direct_domain_suffixes"]))
        contexts = job.document_contexts("33333333-4444-4555-8666-777777777777")
        self.assertEqual((52, contexts), (len(set(contexts)), job.document_contexts("33333333-4444-4555-8666-777777777777")))


class DocumentPinBoundTests(DocumentFamilyBase):
    """The guest-made document is one of a document row's worker pins, so the joint bound counts it before either tree."""

    def grown(self, python_files):
        self.qga = DocumentQga()
        self.rt = FakeRuntime(self.vm, self.qga)
        self.qga.polls_before_exit = 2
        files, directories = self.qga.python_tree
        self.qga.python_tree = (files + ["Lib/site/m%05d.py" % number for number in range(python_files)], directories + ["Lib/site"])
        self.qga.trees[PYTHON_ROOT] = self.qga.python_tree
        files, directories = self.qga.installed_tree
        self.qga.installed_tree = (files + ["app/lib%04d.jar" % number for number in range(380)], directories)
        install, _ = self.install_base()
        return self.run_family("windows-document-acceptance", prior=install)

    def test_the_document_input_counts_toward_the_joint_bound_before_any_tree_pin(self):
        plan, code, receipt, _ = self.grown(0)
        self.assertEqual((0, None), (code, receipt["failure"]))
        spare = job.FILE_PIN_LIMIT - len(self.qga.requests_seen[-1]["worker"]["filePins"])
        plan, code, receipt, _ = self.grown(spare)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual(job.FILE_PIN_LIMIT, len(self.qga.requests_seen[-1]["worker"]["filePins"]), "exactly at the bound runs")
        plan, code, receipt, kinds = self.grown(spare + 1)
        self.assertEqual((1, "worker_pin_bound"), (code, receipt["failure"]))
        self.assertEqual(["read-pins"], [kind for kind in kinds if kind in {"read-pins", "read-directories"}], "only the fixed OS pins were read")
        self.assertNotIn("system-run", kinds)


RESPONSIVE_ROW = "windows-document-responsive"


class ResponsiveFamilyTests(DocumentFamilyBase):
    """windows-document-responsive on the document peer: the document action with its responsiveWork, whose TLS
    material the job makes as it does the proxy rows'."""

    def setUp(self):
        super().setUp()
        self.material_calls = []
        loaded = job.Job._load

        def load(instance, name):
            module = loaded(instance, name)
            if name == "windows_scenario_proxy":
                module.material = lambda randbits, now: self.material_calls.append((randbits, now)) or proxy_tls()
            return module
        patcher = mock.patch.object(job.Job, "_load", load)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_responsive_row_runs_on_one_installed_base_with_its_work_and_refuses_each_mutated_request(self):
        install, base = self.install_base()
        tls, calls, original = proxy_tls(), [], job.assert_closed

        def record(row, requests, expected):
            calls.append(json.loads(json.dumps([row, requests, expected])))
            return original(row, requests, expected)
        with mock.patch.object(job, "assert_closed", record):
            plan, code, receipt, kinds = self.run_family(RESPONSIVE_ROW, prior=install)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(base["installed"]["treeSha256"], receipt["installed"]["treeSha256"], "the row leaves the one base as it found it")
        self.assertEqual({"variant": "responsive", "principal": None}, receipt["document"])
        self.assertEqual([], self.qga.probes, "only the acceptance row probes a second principal")
        self.assertLess(kinds.index("document-input"), kinds.index("system-run"), "the document and the TLS files exist before any task")
        self.assertEqual(1, len(self.material_calls))
        self.assertIs(job.secrets.randbits, self.material_calls[-1][0], "the key comes from the host's own CSPRNG")
        seen = self.qga.requests_seen[-1]
        worker, workspace = seen["worker"], job.WORKSPACE_PREFIX + plan["operationId"]
        root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
        self.assertEqual(("document-acceptance", workspace + "\\windows_document_responsive_cli_cases.py", workspace + "\\test_packaged_cli.py",
                          root + "\\workspace", INSTALLED_ROOT + "\\vpn-control-cli.exe", VERSION),
                         (worker["action"], worker["casesPath"], worker["harnessPath"], worker["workspace"], worker["cliPath"],
                          worker["productVersion"]))
        document, work = worker["documentAcceptance"], worker["responsiveWork"]
        self.assertEqual({"schemaVersion": 1, "clientPath": workspace + "\\windows_document_client.py",
                          "windowsPath": workspace + "\\windows_document_native.py", "racePath": workspace + "\\windows_document_export_race.py",
                          "largeRoutingInputPath": workspace + "\\document-large-routing.json", "spoolTempParent": root + "\\document-temp",
                          "contexts": job.document_contexts(plan["operationId"]), "endpointPinBeforeObservation": None}, document)
        self.assertEqual({"schemaVersion": 1, "casesPath": workspace + "\\windows_document_responsive_cases.py",
                          "runtimeStagesPath": workspace + "\\windows_lifecycle_runtime_stages.py",
                          "fixtureWorkerPath": workspace + "\\windows_document_gated_https_fixture.py",
                          "socksSourcePath": workspace + "\\socks_http_fixture.py",
                          "httpsSourcePath": workspace + "\\https_subscription_relay_fixture.py",
                          "certificatePath": workspace + "\\document-work-localhost.pem", "privateKeyPath": workspace + "\\document-work-localhost.key",
                          "trustStorePath": workspace + "\\document-work-trust.jks", "contexts": job.responsive_contexts(plan["operationId"]),
                          "largeRoutingInputPath": document["largeRoutingInputPath"]}, work)
        self.assertEqual(2, len(set(work["contexts"]) - set(document["contexts"]) - {plan["operationId"]}), "two contexts of its own")
        pins = {pin["path"]: pin for pin in worker["filePins"]}
        for role, leaf in job.RESPONSIVE_TLS:
            self.assertEqual(tls[role], self.qga.files[workspace + "\\" + leaf])
            self.assertEqual(hashlib.sha256(tls[role]).hexdigest(), pins[workspace + "\\" + leaf]["sha256"])
        # The worker holds the very sources the planner and the owner pin by name and digest.
        self.assertEqual(planner.DOCUMENT_RESPONSIVE_CASE, (worker["casesPath"].rsplit("\\", 1)[1], pins[worker["casesPath"]]["sha256"]))
        for key, expected in planner.DOCUMENT_RESPONSIVE_SOURCES.items():
            self.assertEqual(expected, (work[key].rsplit("\\", 1)[1], pins[work[key]]["sha256"]), key)
        self.assertEqual(hashlib.sha256(job.document_input()).hexdigest(), pins[document["largeRoutingInputPath"]]["sha256"])
        self.assertIn(root + "\\document-temp", {pin["path"] for pin in worker["directoryPins"]})
        planner.validate_closure(worker)
        self.assertEqual([], self.pins_under(seen["bootstrap"], INSTALLED_ROOT), "installed pins live only in the worker request")
        self.assertNotIn(work["privateKeyPath"], {pin["path"] for pin in seen["bootstrap"]["filePins"]}, "only the worker holds the key")
        self.assertEqual([], self.classify()["unresolved"])
        captured = calls[-1]
        job.assert_closed(*captured)
        for name, change in self.mutations().items():
            with self.subTest(change=name):
                row, requests, expected = json.loads(json.dumps(captured))
                change(row, requests, expected)
                with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                    job.assert_closed(row, requests, expected)

    @staticmethod
    def mutations():
        """Each change a caller might try on the built responsive request; every one must be refused."""
        def work(change):
            return lambda row, requests, expected: change(requests["worker"]["responsiveWork"])

        def worker(change):
            return lambda row, requests, expected: change(requests["worker"])
        return {
            "acceptance-cases": worker(lambda w: w.update(casesPath=w["casesPath"].rsplit("\\", 1)[0] + "\\windows_document_cli_cases.py")),
            "no-work": worker(lambda w: w.pop("responsiveWork")),
            "partial-work": worker(lambda w: w.update(responsiveWork={"schemaVersion": 1})),
            "action": worker(lambda w: w.update(action="disconnected-cli-config")),
            "free-argv": worker(lambda w: w.update(qualificationArgv=["cmd.exe"])),
            "work-cases-is-harness": lambda row, requests, expected: requests["worker"]["responsiveWork"].update(
                casesPath=requests["worker"]["harnessPath"]),
            "fixture-is-socks": work(lambda r: r.update(fixtureWorkerPath=r["socksSourcePath"])),
            "certificate-is-key": work(lambda r: r.update(certificatePath=r["privateKeyPath"])),
            "trust-store": work(lambda r: r.update(trustStorePath=r["trustStorePath"] + ".other")),
            "large-input": work(lambda r: r.update(largeRoutingInputPath=r["certificatePath"])),
            "reserved-context": lambda row, requests, expected: requests["worker"]["responsiveWork"]["contexts"].__setitem__(
                0, requests["worker"]["documentAcceptance"]["contexts"][0]),
            "extra-field": work(lambda r: r.update(argv=["cmd.exe"])),
            "temp-parent": lambda row, requests, expected: requests["worker"]["documentAcceptance"].update(
                spoolTempParent=requests["worker"]["documentAcceptance"]["spoolTempParent"] + "-other"),
            "extra-pin": worker(lambda w: w["filePins"].append(dict(w["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
            "bootstrap-mode": lambda row, requests, expected: requests["bootstrap"]["bootstrap"].update(mode="qualification"),
            "no-worker": lambda row, requests, expected: requests.update(worker=None),
        }

    def test_the_responsive_row_needs_a_passed_install_of_its_own_package_before_any_journal(self):
        foreign = self.run_family("windows-ordinary-qualification")[0]["operationId"]
        for name, prior in (("missing", None), ("unknown", str(uuid.uuid4())), ("foreign", foreign)):
            with self.subTest(prior=name):
                plan, code, receipt, kinds = self.run_family(RESPONSIVE_ROW, prior=prior)
                self.assertEqual((2, "prior_install_unavailable", []), (code, receipt["failure"], kinds))
                self.assertFalse(self.fence(plan, ".intent.json").exists(), "a refused job anchors nothing")
        self.assertEqual([], self.material_calls, "a refused row makes no key")

    def test_a_guest_document_other_than_the_recipe_is_a_known_failure_before_any_key_or_task(self):
        install, _ = self.install_base()
        self.qga.document_bytes = job.document_input(entries=10)
        plan, code, receipt, kinds = self.run_family(RESPONSIVE_ROW, prior=install)
        self.assertEqual((1, "document_input_recipe"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)
        self.assertEqual([], self.material_calls, "the document is checked before the TLS material is made")
        self.assertEqual({"installedPackage": False, "packageSha256": None}, receipt["windows"])


CACHE_ROW = "windows-document-cold.cache-bytes"


class CacheFamilyTests(DocumentFamilyBase):
    """windows-document-cold.cache-bytes on the document peer: the cold module with its own subscription source, whose
    TLS material, recipe body and literal input with the expected stored locations the job makes."""

    def setUp(self):
        super().setUp()
        self.material_calls = []
        loaded = job.Job._load

        def load(instance, name):
            module = loaded(instance, name)
            if name == "windows_scenario_proxy":
                module.material = lambda randbits, now: self.material_calls.append((randbits, now)) or proxy_tls()
            return module
        patcher = mock.patch.object(job.Job, "_load", load)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_cache_row_runs_on_one_installed_base_with_its_source_and_refuses_each_mutated_request(self):
        install, base = self.install_base()
        tls, calls, original = proxy_tls(), [], job.assert_closed

        def record(row, requests, expected):
            calls.append(json.loads(json.dumps([row, requests, expected])))
            return original(row, requests, expected)
        with mock.patch.object(job, "assert_closed", record):
            plan, code, receipt, kinds = self.run_family(CACHE_ROW, prior=install)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(base["installed"]["treeSha256"], receipt["installed"]["treeSha256"], "the row leaves the one base as it found it")
        self.assertEqual({"variant": "cache-bytes", "principal": None}, receipt["document"])
        self.assertEqual([], self.qga.probes, "only the acceptance row probes a second principal")
        self.assertLess(kinds.index("document-input"), kinds.index("system-run"), "the document and the source's files exist before any task")
        self.assertEqual(1, len(self.material_calls))
        self.assertIs(job.secrets.randbits, self.material_calls[-1][0], "the key comes from the host's own CSPRNG")
        seen = self.qga.requests_seen[-1]
        worker, workspace = seen["worker"], job.WORKSPACE_PREFIX + plan["operationId"]
        self.assertEqual(("document-acceptance", workspace + "\\windows_document_cold_cases.py"), (worker["action"], worker["casesPath"]))
        self.assertNotIn("responsiveWork", worker, "the cache source is the cold module's, named by its literal input")
        pins = {pin["path"]: pin for pin in worker["filePins"]}
        for role, leaf in job.CACHE_TLS:
            self.assertEqual(tls[role], self.qga.files[workspace + "\\" + leaf])
            self.assertEqual(hashlib.sha256(tls[role]).hexdigest(), pins[workspace + "\\" + leaf]["sha256"])
        self.assertEqual(job.cache_body(), self.qga.files[workspace + "\\" + job.CACHE_BODY_LEAF])
        literal = json.loads(self.qga.files[workspace + "\\" + job.DOCUMENT_COLD_INPUT])
        row = driver.RECIPES[CACHE_ROW]
        paths = job.layout(plan["operationId"], {"localAppData": PROFILE + "\\AppData\\Local"}, row)
        self.assertEqual(json.loads(job.cold_input(row, paths, plan["operationId"])), literal)
        cache = literal["cache"]
        from agent_tools import windows_document_cold_cases as cold
        # The worker holds the very sources the cold module pins by name and digest, and the body its literal names.
        for key, expected in cold.CACHE_SOURCES.items():
            self.assertEqual(expected, (cache[key].rsplit("\\", 1)[1], pins[cache[key]]["sha256"]), key)
        self.assertEqual((cache["bodySha256"], cache["bodyBytes"]), (pins[cache["bodyPath"]]["sha256"],
                                                                     pins[cache["bodyPath"]]["nativeIdentity"]["sizeBytes"]))
        self.assertTrue({cache[key] for key in ("certificatePath", "privateKeyPath", "trustStorePath")} <= set(pins))
        planner.validate_closure(worker)
        self.assertNotIn(cache["privateKeyPath"], {pin["path"] for pin in seen["bootstrap"]["filePins"]}, "only the worker holds the key")
        self.assertEqual([], self.classify()["unresolved"])
        captured = calls[-1]
        job.assert_closed(*captured)
        for name, change in DocumentFamilyTests.mutations().items():
            with self.subTest(change=name):
                row, requests, expected = json.loads(json.dumps(captured))
                change(row, requests, expected)
                with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                    job.assert_closed(row, requests, expected)

    def test_the_cache_row_needs_a_passed_install_of_its_own_package_before_any_key(self):
        foreign = self.run_family("windows-ordinary-qualification")[0]["operationId"]
        for name, prior in (("missing", None), ("unknown", str(uuid.uuid4())), ("foreign", foreign)):
            with self.subTest(prior=name):
                plan, code, receipt, kinds = self.run_family(CACHE_ROW, prior=prior)
                self.assertEqual((2, "prior_install_unavailable", []), (code, receipt["failure"], kinds))
        self.assertEqual([], self.material_calls, "a refused row makes no key")

    def test_a_guest_document_other_than_the_recipe_is_a_known_failure_before_any_key_or_task(self):
        install, _ = self.install_base()
        self.qga.document_bytes = job.document_input(entries=10)
        plan, code, receipt, kinds = self.run_family(CACHE_ROW, prior=install)
        self.assertEqual((1, "document_input_recipe"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds)
        self.assertEqual([], self.material_calls, "the document is checked before the TLS material is made")


# The publisher's probe function under PowerShell, against a fake Task Scheduler. Each fake call does what its
# mode says; the registered action's own encoded program is what a started instance runs. Windows-only .NET
# types (SID translation, the publisher's directory creator) are stand-ins, so nothing here touches a real host.
PROBE_FAKES = r'''
using System;using System.Collections.Generic;using System.IO;using System.Runtime.InteropServices;
public sealed class ProbeFakeSid {readonly string v;public ProbeFakeSid(string value){v=value;}public string Value{get{return v;}}
 public ProbeFakeAccount Translate(Type type){return new ProbeFakeAccount(v=="S-1-5-19"?"NT AUTHORITY\\LOCAL SERVICE":v);}}
public sealed class ProbeFakeAccount {readonly string v;public ProbeFakeAccount(string value){v=value;}public string Value{get{return v;}}
 public ProbeFakeSid Translate(Type type){return new ProbeFakeSid(v=="NT AUTHORITY\\LOCAL SERVICE"?"S-1-5-19":v);}}
public static class VpnCreateArtifactDirectory {public static void CreateExclusive(string path,string sddl){if(Directory.Exists(path)||File.Exists(path))throw new IOException("exists");Directory.CreateDirectory(path);}}
public sealed class ProbeFakeSettings {public string ExecutionTimeLimit;public int MultipleInstances;public bool DisallowStartIfOnBatteries,StopIfGoingOnBatteries;}
public sealed class ProbeFakePrincipal {public int LogonType,RunLevel;public string UserId;}
public sealed class ProbeFakeAction {public string Path,Arguments;}
public sealed class ProbeFakeActions {public List<ProbeFakeAction> Items=new List<ProbeFakeAction>();public ProbeFakeAction Create(int kind){var a=new ProbeFakeAction();Items.Add(a);return a;}}
public sealed class ProbeFakeDefinition {public ProbeFakeSettings Settings=new ProbeFakeSettings();public ProbeFakePrincipal Principal=new ProbeFakePrincipal();public ProbeFakeActions Actions=new ProbeFakeActions();}
public sealed class ProbeFakeInstances {public int Count;}
public sealed class ProbeFakeTask {public string Name;public ProbeFakeDefinition Definition;public int LastTaskResult=267011;public int Running;
 public object Run(object parameters){ProbeFake.Runs++;if(ProbeFake.Mode=="run-throws")ProbeFake.Fail(-2147467259);ProbeFake.OnRun(this);return null;}
 public ProbeFakeInstances GetInstances(int flags){return new ProbeFakeInstances{Count=Running};}}
public sealed class ProbeFakeFolder {
 public ProbeFakeTask[] GetTasks(int flags){return new List<ProbeFakeTask>(ProbeFake.Tasks.Values).ToArray();}
 public ProbeFakeTask RegisterTaskDefinition(string name,ProbeFakeDefinition definition,int flags,string user,object password,int logon,object sddl){
  if(ProbeFake.Mode=="register-throws")ProbeFake.Fail(-2147024891);
  definition.Principal.UserId=ProbeFake.Mode=="other-principal"?"S-1-5-20":"S-1-5-19";ProbeFake.User=user;
  var task=new ProbeFakeTask{Name=name,Definition=definition};ProbeFake.Tasks[name]=task;return task;}
 public void DeleteTask(string name,int flags){
  if(ProbeFake.Mode=="delete-throws")ProbeFake.Fail(-2147024891);
  if(ProbeFake.Mode=="lookup-denied")return;
  if(!ProbeFake.Tasks.Remove(name))ProbeFake.Fail(-2147024894);}
 public ProbeFakeTask GetTask(string name){
  if(ProbeFake.Mode=="lookup-denied")ProbeFake.Fail(-2147024891);
  ProbeFakeTask task;if(ProbeFake.Tasks.TryGetValue(name,out task))return task;ProbeFake.Fail(-2147024894);return null;}}
public sealed class ProbeFakeService {public void Connect(){}public ProbeFakeFolder GetFolder(string path){return ProbeFake.Folder;}public ProbeFakeDefinition NewTask(int flags){return new ProbeFakeDefinition();}}
public static class ProbeFake {public static string Mode,User;public static int Runs;public static Dictionary<string,ProbeFakeTask> Tasks=new Dictionary<string,ProbeFakeTask>();
 public static ProbeFakeFolder Folder=new ProbeFakeFolder();public static Action<ProbeFakeTask> OnRun;
 public static void Reset(string mode){Mode=mode;User=null;Runs=0;Tasks.Clear();if(mode=="leftover")Tasks["VpnControlPrincipalProbe-earlier"]=new ProbeFakeTask{Name="VpnControlPrincipalProbe-earlier"};}
 public static void Fail(int hresult){throw new COMException("fake scheduler",hresult);}}
'''
PROBE_DRIVER = r'''
function New-Object([string]$TypeName,[object[]]$ArgumentList,[string]$ComObject){
 if($ComObject -ceq 'Schedule.Service'){return [ProbeFakeService]::new()}
 if($ComObject){throw 'PROBE_FAKE_COM'}
 return ,(Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList)
}
[ProbeFake]::OnRun=[Action[ProbeFakeTask]]{param($task)
 if([ProbeFake]::Mode -cne 'ended-without-result'){
  $task.Running=1
  $text=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(($task.Definition.Actions.Items[0].Arguments -csplit ' ')[-1]))
  & ([scriptblock]::Create($text))
 }
 $task.Running=0;$task.LastTaskResult=$(if([ProbeFake]::Mode -ceq 'ended-without-result'){1}else{0})
}
$out=[ordered]@{}
foreach($mode in $modes){
 $case=Join-Path $base $mode;$operationRoot=Join-Path $case 'root';$workspace=Join-Path $case 'workspace'
 [void][IO.Directory]::CreateDirectory($operationRoot);[void][IO.Directory]::CreateDirectory($workspace)
 $source=$(if($mode -ceq 'probe-refuses'){"throw 'DOCUMENT_DIFFERENT_PRINCIPAL_CONTEXT'"}else{$probeSource})
 $m=[pscustomobject]@{operationId='33333333-4444-4555-8666-777777777777';operationRoot=$operationRoot;workspace=$workspace;probeSource=$source}
 $endpoint=$m.operationRoot+'\workspace\activation.port';[IO.File]::WriteAllText($endpoint,'{"port":1}')
 $facts=Get-EndpointFacts $endpoint
 $window=[ordered]@{operationId=$m.operationId;value=[ordered]@{endpoint=[ordered]@{path=$endpoint;nativeIdentity=[ordered]@{sizeBytes=$facts.sizeBytes;creationFileTime=$facts.creationFileTime;lastWriteFileTime=$facts.lastWriteFileTime}}}}
 [IO.File]::WriteAllText((Join-Path $operationRoot 'event-000041-document-principal-window.json'),($window|ConvertTo-Json -Depth 6 -Compress))
 [ProbeFake]::Reset($mode);$reply=$null;$threw=$null
 try{$reply=Invoke-PrincipalProbe}catch{$threw=[string]$_.Exception.Message}
 $out[$mode]=[ordered]@{reply=$reply;threw=$threw;tasksLeft=@([ProbeFake]::Tasks.Keys);runs=[ProbeFake]::Runs;user=[ProbeFake]::User;resultFolderLeft=[IO.Directory]::Exists((Join-Path $workspace 'principal-probe'))}
}
[Console]::Out.Write(($out|ConvertTo-Json -Depth 8 -Compress))
'''
PROBE_OBSERVED = ("[ordered]@{state='observed';actualSid='S-1-5-19';actualSessionId=0;accessDenied=$true;credentialOpened=$false;"
                  "credentialBytesRead=0;socketOpened=$false;authenticatedCommandSent=$false;win32Error=5}|ConvertTo-Json -Compress")


PROBE_FUNCTIONS = ("Read-Bounded", "Get-EndpointFacts", "Is-TaskAbsent", "Invoke-PrincipalProbe")


def template_function(template, name):
    """One whole top-level function of a template, selected by its own name.

    It ends where the next top-level statement begins, so nothing added beside it is ever taken with it. A line
    of a here-string is never a statement, whatever it begins with."""
    lines = template.split("\n")
    inside = {number for opened, closed, _ in here_strings(template) for number in range(opened + 1, closed + 1)}
    statements = [index for index, line in enumerate(lines) if index + 1 not in inside and line[:1] not in ("", " ", "\t", "}")]
    named = [index for index in statements if re.match("function " + re.escape(name) + r"(?![A-Za-z0-9_-])", lines[index])]
    if len(named) != 1:
        raise ValueError("template_function_not_one:" + name)
    following = next((index for index in statements if index > named[0]), None)
    text = "\n".join(lines[named[0]:following]) + ("" if following is None else "\n")
    if not text.endswith("}\n"):
        raise ValueError("template_function_open:" + name)
    return text


def principal_probe_program(template, modes, base):
    """The template's own probe function and the three it calls, each selected by its own name, compiled after the stand-ins exist.

    The compiled body sits in a here-string, which cannot hold another of its kind. On run 42656925414 the body
    was every function from Get-EndpointFacts to Get-CollectorObservation: that took the new Add-ObserverType
    with it, whose own terminator ended this here-string."""
    quoted = lambda value: "'" + value.replace("'", "''") + "'"
    body = ("$modes=@(" + ",".join(quoted(mode) for mode in modes) + ");$base=" + quoted(str(base)) + ";$probeSource=" + quoted(PROBE_OBSERVED) + "\n"
            + "".join(template_function(template, name) for name in PROBE_FUNCTIONS) + PROBE_DRIVER)
    return ("$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n" + PROBE_FAKES + "\n'@\n"
            "$accelerators=[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')\n"
            "$accelerators::Add('Security.Principal.SecurityIdentifier',[ProbeFakeSid]);$accelerators::Add('Security.Principal.NTAccount',[ProbeFakeAccount])\n"
            ". ([scriptblock]::Create(@'\n" + body + "\n'@))\n")


class PrincipalProbeProgramTests(unittest.TestCase):
    """What the probe's reply says may still exist, as the job reads it, for each scheduler outcome."""

    @unittest.skipUnless(POWERSHELL and os.name != "nt", "PowerShell with no real Task Scheduler behind it; hosted Linux runners have one")
    def test_the_reply_names_every_task_that_may_still_exist_and_only_an_absent_one_is_known(self):
        name = "VpnControlPrincipalProbe-33333333-4444-4555-8666-777777777777"
        expected = {
            # mode: (tasks left, result folder left, task facts, the job's reading)
            "observed": ([], False, dict(registered=True, ran=True, ended=True, finished=True, deleted=True, resultRemoved=True, code=None),
                         {"state": "observed", "reason": None, "principalSid": job.LOCAL_SERVICE, "win32Error": 5}),
            "probe-refuses": ([], False, dict(registered=True, ran=True, ended=True, finished=True, deleted=True, resultRemoved=True),
                              {"state": "failed", "reason": "not_denied", "principalSid": job.LOCAL_SERVICE, "win32Error": None}),
            # The instance ended without a result: an ended task is deleted, and its outcome is known.
            "ended-without-result": ([], False, dict(ran=True, ended=True, finished=False, lastTaskResult=1, deleted=True, resultRemoved=True),
                                     {"state": "failed", "reason": "result_missing", "principalSid": job.LOCAL_SERVICE, "win32Error": None}),
            # A refused delete, or a lookup that cannot say absent, leaves a task that may exist: never a known outcome.
            "delete-throws": ([name], True, dict(ran=True, ended=True, deleted=False, resultRemoved=False), "principal_probe_task_open"),
            "lookup-denied": ([name], True, dict(ran=True, ended=True, deleted=False, resultRemoved=False), "principal_probe_task_open"),
            # A Run that throws may still have started its instance: nothing is deleted.
            "run-throws": ([name], True, dict(registered=True, ran=True, ended=False, deleted=False), "principal_probe_task_open"),
            # Before any task ran: a leftover refuses before anything is created, and a registered task that never ran is removed.
            "leftover": (["VpnControlPrincipalProbe-earlier"], False, dict(registered=False, ran=False, code="PUB_PROBE_TASK_LEFTOVER"), {"state": "refused"}),
            "register-throws": ([], False, dict(registered=True, ran=False, deleted=True, resultRemoved=True), {"state": "refused"}),
            "other-principal": ([], False, dict(registered=True, ran=False, deleted=True, resultRemoved=True, code="PUB_PROBE_PRINCIPAL"), {"state": "refused"}),
        }
        template = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        with tempfile.TemporaryDirectory(prefix="principal-probe-") as directory:
            program = Path(directory) / "probe.ps1"
            program.write_text(principal_probe_program(template, list(expected), Path(directory) / "cases"), encoding="ascii")
            done = subprocess.run([str(POWERSHELL), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(program)],
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        self.assertEqual(0, done.returncode, done.stderr.decode("utf-8", "replace"))
        observed = json.loads(done.stdout)
        for mode, (left, folder, facts, reading) in expected.items():
            with self.subTest(mode=mode):
                row = observed[mode]
                self.assertIsNone(row["threw"], "the probe always replies")
                task = row["reply"]["task"]
                self.assertEqual((left, folder, facts), (row["tasksLeft"], row["resultFolderLeft"], {key: task.get(key, "absent") for key in facts}))
                if mode not in ("leftover", "register-throws"):
                    self.assertEqual("NT AUTHORITY\\LOCAL SERVICE", row["user"], "registered for LOCAL SERVICE")
                if type(reading) is str:
                    with self.assertRaisesRegex(job.Unknown, reading):
                        job.principal_outcome(row["reply"])
                else:
                    self.assertEqual(reading, job.principal_outcome(row["reply"]))

    def test_the_program_is_two_whole_here_strings_and_compiles_only_what_the_probe_needs(self):
        # What a host without PowerShell can prove of the program above. On run 42656925414 PowerShell stopped at its
        # line 212, the terminator of a here-string the compiled body had brought along.
        template = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        program = principal_probe_program(template, ["observed", "delete-throws"], Path("cases"))
        try:
            found = here_strings(program)
        except ValueError as error:
            raise self.failureException("PowerShell cannot read the probe program as it is written: " + str(error)) from None
        lines = program.split("\n")
        self.assertEqual([("Add-Type -TypeDefinition @'", "'@"), (". ([scriptblock]::Create(@'", "'@))")],
                         [(lines[opened - 1], lines[closed - 1]) for opened, closed, _ in found])
        stand_ins, body = found[0][2], found[1][2]
        self.assertEqual(PROBE_FAKES, stand_ins)
        self.assertEqual([], here_strings(body), "the body is compiled on its own, and holds no here-string")
        self.assertEqual([*PROBE_FUNCTIONS, "New-Object"], re.findall(r"^function ([A-Za-z-]+)", body, re.M))
        self.assertTrue(body.endswith(PROBE_DRIVER))

    def test_every_function_of_the_template_is_selected_whole_by_its_own_name(self):
        template = (ROOT / "agent_tools/windows_scenario_publisher.ps1.template").read_text(encoding="ascii")
        names = re.findall(r"^function ([A-Za-z-]+)", template, re.M)
        self.assertLessEqual(set(PROBE_FUNCTIONS), set(names))
        self.assertEqual(len(names), len(set(names)))
        # Selected one by one and joined again, the functions are the template's own text from the first to the main program.
        self.assertEqual(template[template.index("function " + names[0]):template.index("$r=$null\n")],
                         "".join(template_function(template, name) for name in names))
        # A function is taken with the here-string it holds, and never with the function after it.
        observer = template_function(template, "Add-ObserverType")
        self.assertEqual(["VpnScenarioObserver"], _DECLARED_TYPE.findall(here_strings(observer)[0][2]))
        self.assertTrue(observer.endswith("\n'@ -ReferencedAssemblies @('System','System.Core')\n}\n"))
        self.assertNotIn("Add-ObserverType", "".join(template_function(template, name) for name in PROBE_FUNCTIONS))
        for name in ("Read-Bound", "Invoke-PrincipalProbe2", "VpnScenarioObserver"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, r"\Atemplate_function_not_one:" + name + r"\Z"):
                template_function(template, name)


class TrustStoreTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography verifies the store's MAC and bag here")
    def test_the_store_holds_exactly_the_certificate_and_opens_with_the_fixture_password(self):
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import pkcs12
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "github.com")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(7)
                       .not_valid_before(now).not_valid_after(now + datetime.timedelta(hours=1)).sign(key, hashes.SHA256()))
        store = job.java_truststore(certificate.public_bytes(serialization.Encoding.DER), b"0123456789abcdef")
        loaded = pkcs12.load_pkcs12(store, job.TRUSTSTORE_PASSWORD.encode())
        self.assertEqual((None, None, 1), (loaded.key, loaded.cert, len(loaded.additional_certs)))
        self.assertEqual(certificate, loaded.additional_certs[0].certificate)
        self.assertEqual(job.TRUSTSTORE_ALIAS.encode(), loaded.additional_certs[0].friendly_name)
        with self.assertRaises(ValueError):
            pkcs12.load_pkcs12(store, b"other")

    def test_the_store_carries_the_trusted_key_usage_attribute(self):
        store = job.java_truststore(b"0\x03\x02\x01\x00", b"0123456789abcdef")
        # 2.16.840.1.113894.746875.1.1 with anyExtendedKeyUsage: what makes a JVM read the bag as a trust anchor.
        self.assertIn(bytes.fromhex("060c6086480186f966adca7b0101") + bytes.fromhex("3106") + bytes.fromhex("0604551d2500"), store)


class StageShapeTests(unittest.TestCase):
    def test_the_test_inventory_is_the_bundle_inventory(self):
        self.assertEqual(BUNDLE_FILES, bundles._SCENARIOS["windows-scenario-driver"])

    def test_rows_only_name_closed_stages_in_order(self):
        for name, row in driver.RECIPES.items():
            with self.subTest(name=name):
                order = [stage for stage in job.STAGE_ORDER if stage in row["stages"]]
                self.assertEqual(order, list(row["stages"]))
                self.assertEqual(("anchor", "context"), tuple(row["stages"][:2]))
                # Only a reboot preboot declares, after its evidence and before its receipt.
                ending = ("evidence", "declare", "receipt") if (row.get("reboot") or {}).get("phase") == "pre" else ("evidence", "receipt")
                self.assertEqual(ending, tuple(row["stages"][-len(ending):]))

    def test_module_import_needs_only_the_standard_library(self):
        tree = ast.parse((ROOT / "agent_tools/windows_scenario_host_job.py").read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(0, node.level)
                imported.add(node.module.split(".")[0])
        import sys
        self.assertEqual(set(), imported - set(sys.stdlib_module_names))


@unittest.skipUnless(job.fcntl is not None, "flock is POSIX; the job runs on the Linux VM host")
class HostLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "intent.json"
        self.path.write_text("{}")

    def holder(self):
        descriptor = os.open(self.path, os.O_RDONLY)
        job.fcntl.flock(descriptor, job.fcntl.LOCK_EX)
        return descriptor

    def test_the_lock_is_held_for_one_exchange_and_released_before_returning(self):
        def during():
            probe = os.open(self.path, os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    job.fcntl.flock(probe, job.fcntl.LOCK_EX | job.fcntl.LOCK_NB)
            finally:
                os.close(probe)
            return "reply"
        self.assertEqual("reply", job.locked_exchange(self.path, during))
        probe = os.open(self.path, os.O_RDONLY)
        job.fcntl.flock(probe, job.fcntl.LOCK_EX | job.fcntl.LOCK_NB)
        os.close(probe)

    def test_it_waits_for_a_readiness_holder_and_then_goes_ahead(self):
        descriptor = self.holder()
        ticks = []

        def sleep(seconds):
            ticks.append(seconds)
            if len(ticks) == 3:
                os.close(descriptor)
        self.assertEqual("reply", job.locked_exchange(self.path, lambda: "reply", sleep=sleep, monotonic=lambda: 0.0))
        self.assertEqual(3, len(ticks))

    def test_it_sends_nothing_after_the_wait_bound(self):
        descriptor = self.holder()
        self.addCleanup(os.close, descriptor)
        clock = [0.0]
        performed = []

        def sleep(seconds):
            clock[0] += 60

        with self.assertRaisesRegex(ValueError, "scenario_qga_busy"):
            job.locked_exchange(self.path, lambda: performed.append(1), sleep=sleep, monotonic=lambda: clock[0])
        self.assertEqual([], performed)
        self.assertGreaterEqual(clock[0], job.QGA_LOCK_WAIT_SECONDS)


STUB_DEFINITIONS = r"""
    import json,os,pathlib,time
    root=pathlib.Path(SPEC['root'])
    def require(value,reason):
        if not value:raise ValueError(reason)
    def chain():EVENTS.append('chain')
    def closing():EVENTS.append('closing')
    def instance_intent():EVENTS.append('intent')
    def read(name):return {'qemu-started.json':{'pid':11},'swtpm-started.json':{'pid':12},'mutable-artifacts.json':{'disk.qcow2':[1],'uefi-vars.fd':[1]}}[name]
    def process(row):EVENTS.append('process')
    def owns(pid,path,is_socket=False):EVENTS.append('owns')
    def structure(info):return (1,)
    def private(path):return None
    def save(name,value):
        with open(root/name,'x',encoding='utf-8') as stream:json.dump(value,stream,sort_keys=True)
        (root/name).chmod(0o600)
"""


@unittest.skipUnless(job.fcntl is not None, "the production binding is POSIX; the job runs on the Linux VM host")
class ProductionBindingTests(Base):
    """The real _host_main over stub canonical definitions and the fake agent's call()."""

    def run_program(self, *, hostboot="boot-a", qemu_sockets=True, exchange=None, prepare=None):
        """``exchange(command, arguments, namespace)``, when given, is the call() of every exchange instead of the plain one;
        ``prepare(namespace)`` sees the rendered program's names before it runs."""
        import io
        import sys
        from contextlib import redirect_stdout
        operation = str(uuid.uuid4())
        self.addCleanup(self.forget_modules, operation)
        plan = self.plan(operation)
        spec = {"root": str(self.vm)}
        (self.vm / "intent.json").write_text("{}")
        (self.vm / "qga.sock").touch()
        text = Path(job.__file__).read_text(encoding="utf-8")
        marker = "    _CANONICAL_INSTANCE_DEFINITIONS()\n"
        self.assertEqual(1, text.count(marker))
        payload = gzip.compress(json.dumps({path: base64.b64encode(raw).decode() for path, raw in self.files.items()}).encode(), mtime=0)
        namespace = {"__name__": "__main__"}
        exec(compile(text.replace(marker, STUB_DEFINITIONS), "job", "exec"), namespace)
        events = []
        lock_states = []

        def call(path, command, arguments, _deadline=None, _sync_lost=None):
            self.assertEqual(command == "guest-file-write", callable(_sync_lost))
            namespace["QGA_GUARD"]()
            probe = os.open(self.vm / "intent.json", os.O_RDONLY)
            try:
                try:
                    job.fcntl.flock(probe, job.fcntl.LOCK_EX | job.fcntl.LOCK_NB)
                    lock_states.append("free")
                except BlockingIOError:
                    lock_states.append("held")
            finally:
                os.close(probe)
            if exchange is not None:
                return exchange(command, arguments, namespace)
            os.write(namespace["wire"], b"line\n")
            os.write(namespace["partial_wire"], b"line\n")
            return self.qga.rpc(command, arguments)
        namespace.update(SPEC=spec, SETUP={}, CONTEXT={"hostBootId": "boot-a"}, PLAN=plan, FILES_GZ=base64.b64encode(payload).decode(), EVENTS=events, call=call,
                         wire=-1, partial_wire=-1, QGA_PEER_PID=None, QGA_GUARD=None, _host_boot=lambda: hostboot)
        if prepare is not None:
            prepare(namespace)
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = namespace["_host_main"]()
        for name in ("wire", "partial_wire"):
            if namespace[name] != -1:
                os.close(namespace[name])
        sys.modules.pop("native_scenario_driver", None)
        return plan, code, json.loads(stream.getvalue().strip().splitlines()[-1]), lock_states, namespace

    def test_the_production_binding_runs_the_whole_job(self):
        plan, code, marker, lock_states, namespace = self.run_program()
        self.assertEqual((0, 0, None), (code, marker["scenarioExit"], marker["failure"]))
        self.assertEqual(11, namespace["QGA_PEER_PID"])
        self.assertEqual({"held"}, set(lock_states), "the flock covers every exchange")
        self.assertEqual(9, self.qga.kinds().__len__())
        self.assertEqual([], self.classify()["unresolved"])
        data = Path(plan["dataDirectory"])
        self.assertTrue((data / "qga.wire").exists())
        self.assertLess((data / "qga.wire").stat().st_size, 200, "evidence reads truncate the wire files")
        self.assertTrue((data / "bundle/agent_tools/windows_ordinary_task.py").exists())

    def test_only_evidence_reads_truncate_the_wire_files(self):
        self.qga.polls_before_exit = 3
        at_evidence = {}
        run_original, publisher_original = self.qga._system_run, self.qga._publisher

        def with_status(m, pid):
            self.qga.files[m["workspace"] + "\\scenario-status.json"] = b'{"poll":1}'
            return run_original(m, pid)

        def before_evidence(m, pid):
            if m["action"] == "evidence-zip":
                at_evidence["wire"] = (self.machine_data / m["operationId"] / "qga.wire").stat().st_size
                at_evidence["calls"] = len(self.qga.calls)
            return publisher_original(m, pid)
        self.qga._system_run, self.qga._publisher = with_status, before_evidence
        _, code, _, _, _ = self.run_program()
        self.assertEqual(0, code)
        self.assertGreater(self.qga.count("guest-file-read"), 8, "the status file really was read while the program ran")
        self.assertEqual(len(b"line\n") * at_evidence["calls"], at_evidence["wire"], "every exchange before the evidence read is still on the wire")

    def test_a_setup_reason_is_a_guards_word_or_a_class_name(self):
        self.assertEqual("instance_host_epoch", job._setup_reason(ValueError("instance_host_epoch")))
        self.assertEqual("ValueError", job._setup_reason(ValueError("Expecting value: line 1 column 1 (char 0)")))
        self.assertEqual("FileNotFoundError", job._setup_reason(FileNotFoundError(2, "No such file", "/home/private/qga.sock")))
        self.assertEqual("JSONDecodeError", job._setup_reason(json.JSONDecodeError("instance", "x", 0)))

    def test_a_push_lost_to_a_qga_error_reply_names_it_in_the_receipt_RED_swallowed_GREEN(self):
        """NE2 74e99864, 2026-11-17: QGA answered a guest-file-write with a stray-byte parse error; receipts said only
        guest_file_push_lost. The exchange below writes what the canonical call() writes for that reply, then raises
        as it does on a reply without "return"."""
        failing = {"ordinal": 2}
        writes = []

        def exchange(command, arguments, namespace):
            if command == "guest-file-write":
                writes.append(arguments)
                if len(writes) == failing["ordinal"]:
                    os.write(namespace["wire"], b'{"return":4711}\n' + STRAY_REPLY + b"\n")
                    os.write(namespace["partial_wire"], b'\xff{"return":4711}\n' + STRAY_REPLY + b"\n")
                    raise ValueError()
            os.write(namespace["wire"], b"line\n")
            os.write(namespace["partial_wire"], b"line\n")
            return self.qga.rpc(command, arguments)
        from agent_tools.tests import red_gate
        source = push_before(self, "push_file.before.source")
        if red_gate.red_required(self, source):
            def unfixed(program):  # The rendered program's own Job runs the fd17037c push_file.
                namespace = dict(program)
                exec(compile(source.read_bytes(), str(source), "exec"), namespace)
                program["Job"].push_file = namespace["push_file"]
            plan, code, marker, _, _ = self.run_program(exchange=exchange, prepare=unfixed)
            receipt = json.loads((Path(plan["dataDirectory"]) / "scenario-receipt.json").read_bytes())
            # RED: the receipt names no call, error, chunk or QGA reply, and nothing beside it does either.
            self.assertEqual((1, "guest_file_push_lost"), (code, receipt["failure"]))
            self.assertNotIn("push", receipt)
            self.assertFalse((Path(plan["dataDirectory"]) / "push-failure.json").exists())
            writes.clear()
            self.setUp()  # A fresh VM root and agent for the fixed run.
        plan, code, marker, _, _ = self.run_program(exchange=exchange)
        data = Path(plan["dataDirectory"])
        receipt = json.loads((data / "scenario-receipt.json").read_bytes())
        self.assertEqual((1, 1, "guest_file_push_lost"), (code, marker["scenarioExit"], marker["failure"]))
        earlier = [base64.b64decode(item["buf-b64"]) for item in writes[:-1] if item["handle"] == writes[-1]["handle"]]
        self.assertEqual({"command": "guest-file-write", "errorClass": "ValueError", "error": None, "chunk": len(earlier),
                          "offset": sum(map(len, earlier)), "acknowledgedBytes": sum(map(len, earlier)),
                          "chunkBytes": len(base64.b64decode(writes[-1]["buf-b64"])),
                          "qgaClass": "GenericError", "qgaDesc": "JSON parse error, stray '\\ufffd'",
                          "receivedBytes": len(b'\xff{"return":4711}\n' + STRAY_REPLY + b"\n"), "sentinels": 1, "close": "closed"},
                         receipt["push"])
        record = json.loads((data / "push-failure.json").read_bytes())
        after = record["exchange"]["afterSentinel"]
        self.assertTrue(after.startswith('{"return":4711}\n{"error"'), "the sync reply, then an error where the write's reply belonged")
        self.assertIn("stray '\\\\ufffd'", after, "QGA's own JSON escape, read as text")
        self.assertNotIn("\\xff", after, "no raw 0xFF after the sentinel")
        self.assertEqual("", record["exchange"]["beforeSentinel"])
        self.assertEqual({"receivedBytes": 5, "sentinels": 0}, {key: record["closeExchange"][key] for key in ("receivedBytes", "sentinels")})
        self.assertEqual(failing["ordinal"], len(writes), "the lost chunk is never written again")

    def test_a_changed_host_boot_refuses_before_anything_is_touched(self):
        plan, code, marker, _, _ = self.run_program(hostboot="boot-b")
        self.assertEqual((2, 2, "host_setup:instance_host_epoch"), (code, marker["scenarioExit"], marker["failure"]))
        self.assertEqual([], self.qga.calls)
        self.assertFalse(Path(plan["dataDirectory"]).exists())
        self.assertEqual({"intent.json", "qga.sock"}, {path.name for path in self.vm.iterdir()})


RELAY_ROW = "windows-disconnected-cli-config.ssh-relay-transfer"


class SshRelayFamilyTests(FamilyBase):
    """windows-disconnected-cli-config.ssh-relay-transfer: the disconnected action and its closed inputs, with the relay,
    the pinned SOCKS location fixture and the origin's TLS material the job makes as for the responsive row."""

    def setUp(self):
        super().setUp()
        self.material_calls = []
        loaded = job.Job._load

        def load(instance, name):
            module = loaded(instance, name)
            if name == "windows_scenario_proxy":
                module.material = lambda randbits, now: self.material_calls.append((randbits, now)) or proxy_tls()
            return module
        patcher = mock.patch.object(job.Job, "_load", load)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_relay_row_runs_on_one_installed_base_with_its_files_and_refuses_each_mutated_request(self):
        install, base = self.install_base()
        tls, calls, original = proxy_tls(), [], job.assert_closed

        def record(row, requests, expected):
            calls.append(json.loads(json.dumps([row, requests, expected])))
            return original(row, requests, expected)
        with mock.patch.object(job, "assert_closed", record):
            plan, code, receipt, kinds = self.run_family(RELAY_ROW, prior=install)
        self.assertEqual((0, None), (code, receipt["failure"]))
        self.assertEqual({"installedPackage": True, "packageSha256": self.packages["targetPackage"]["sha256"]}, receipt["windows"])
        self.assertEqual(base["installed"]["treeSha256"], receipt["installed"]["treeSha256"], "the row leaves the one base as it found it")
        self.assertEqual(1, len(self.material_calls))
        self.assertIs(job.secrets.randbits, self.material_calls[-1][0], "the key comes from the host's own CSPRNG")
        seen = self.qga.requests_seen[-1]
        worker, workspace = seen["worker"], job.WORKSPACE_PREFIX + plan["operationId"]
        root = PROFILE + "\\AppData\\Local\\VpnControlOrdinary-" + plan["operationId"]
        # The planner admits it as any disconnected row: exactly the five CLI inputs, nothing the case could steer.
        self.assertEqual({"action": "disconnected-cli-config", "cliPath": INSTALLED_ROOT + "\\vpn-control-cli.exe",
                          "workspace": root + "\\workspace", "productVersion": VERSION,
                          "casesPath": workspace + "\\windows_ssh_relay_cases.py", "harnessPath": workspace + "\\test_packaged_cli.py"},
                         {key: worker[key] for key in ("action", "cliPath", "workspace", "productVersion", "casesPath", "harnessPath")})
        self.assertEqual(set(planner.COMMON_FIELDS) | {"pythonRuntime", "action", "cliPath", "workspace", "productVersion", "casesPath",
                                                       "harnessPath"}, set(worker))
        pins = {pin["path"]: pin for pin in worker["filePins"]}
        for relative in ("agent_tools/windows_ssh_relay_cases.py", "agent_tools/windows_ssh_relay_fixture.py",
                         "scripts/integration/socks_http_fixture.py"):
            leaf = workspace + "\\" + relative.rsplit("/", 1)[1]
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), pins[leaf]["sha256"], relative)
        for role, leaf in job.SSH_RELAY_TLS:
            self.assertEqual(tls[role], self.qga.files[workspace + "\\" + leaf])
            self.assertEqual(hashlib.sha256(tls[role]).hexdigest(), pins[workspace + "\\" + leaf]["sha256"])
        bootstrap = {pin["path"] for pin in seen["bootstrap"]["filePins"]}
        self.assertNotIn(workspace + "\\ssh-relay-localhost.key", bootstrap, "only the worker holds the key")
        self.assertEqual([], self.pins_under(seen["bootstrap"], INSTALLED_ROOT), "installed pins live only in the worker request")
        planner.validate_closure(worker)
        captured = calls[-1]
        job.assert_closed(*captured)
        tls_pin = workspace + "\\ssh-relay-trust.jks"

        def worker_change(change):
            return lambda row, requests, expected: change(requests["worker"])
        for name, change in {
                "import-routing-cases": worker_change(lambda w: w.update(casesPath=w["casesPath"].rsplit("\\", 1)[0] + "\\windows_ssh_import_routing_cases.py")),
                "cases-is-relay": worker_change(lambda w: w.update(casesPath=w["casesPath"].rsplit("\\", 1)[0] + "\\windows_ssh_relay_fixture.py")),
                "action": worker_change(lambda w: w.update(action="streaming-client-interrupt")),
                "no-trust-store": worker_change(lambda w: w.__setitem__("filePins", [pin for pin in w["filePins"] if pin["path"] != tls_pin])),
                "other-trust-store": worker_change(lambda w: next(pin for pin in w["filePins"] if pin["path"] == tls_pin).update(sha256="4" * 64)),
                "extra-input": worker_change(lambda w: w.update(responsiveWork={"schemaVersion": 1})),
                "extra-pin": worker_change(lambda w: w["filePins"].append(dict(w["filePins"][0], path="C:\\Windows\\System32\\cmd.exe"))),
                "no-worker": lambda row, requests, expected: requests.update(worker=None)}.items():
            with self.subTest(change=name):
                row, requests, expected = json.loads(json.dumps(captured))
                change(row, requests, expected)
                with self.assertRaisesRegex(job.KnownFailure, "requests_not_closed"):
                    job.assert_closed(row, requests, expected)

    def test_the_relay_row_needs_a_passed_install_of_its_own_package_before_any_journal(self):
        foreign = self.run_family("windows-ordinary-qualification")[0]["operationId"]
        for name, prior in (("missing", None), ("unknown", str(uuid.uuid4())), ("foreign", foreign)):
            with self.subTest(prior=name):
                plan, code, receipt, kinds = self.run_family(RELAY_ROW, prior=prior)
                self.assertEqual((2, "prior_install_unavailable", []), (code, receipt["failure"], kinds))
                self.assertFalse(self.fence(plan, ".intent.json").exists(), "a refused job anchors nothing")
        self.assertEqual([], self.material_calls, "a refused row makes no key")

    def test_a_row_whose_generated_roles_differ_ends_before_any_task(self):
        install, _ = self.install_base()
        changed = dict(driver.RECIPES[RELAY_ROW], generated=job.SSH_RELAY_TLS[:2])
        with mock.patch.dict(driver.RECIPES, {RELAY_ROW: changed}):
            plan, code, receipt, kinds = self.run_family(RELAY_ROW, prior=install)
        self.assertEqual((1, "ssh_relay_files_not_the_row"), (code, receipt["failure"]))
        self.assertNotIn("system-run", kinds, "no task ran")


if __name__ == "__main__":
    unittest.main()
