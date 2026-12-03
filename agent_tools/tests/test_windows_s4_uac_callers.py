"""Causal regressions for the S4 UAC host callers."""
import ast
from copy import deepcopy
import hashlib
import inspect
import json
import os
import re
import shutil
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest

from agent_tools import windows_vm_instance
from agent_tools.tests import red_gate


FIXTURES = Path(__file__).parent / "fixtures" / "windows_s4_uac_callers"
BEFORE = FIXTURES / "export_caller.before.source"
FIXED = FIXTURES / "export_caller.fixed.source"
PROVENANCE = FIXTURES / "provenance.json"
BOOT = "c5994235-85cf-51d1-a3fb-bc8ed070f866"
NUMERIC_COMMS = {"qemu": "11", "swtpm": "13"}
NAMED_COMMS = {"qemu": "qemu-system-x86", "swtpm": "swtpm"}
ACTORS = {"qemu": (4201, 14726), "swtpm": (4202, 14738)}
EXECUTABLE_PREFIXES = {"qemu": "qemu-system", "swtpm": "swtpm"}
PROC_READ_FLAGS = 0
PROC_NONBLOCK = 1
PROC_NOFOLLOW = 2


def digest(contents):
    return hashlib.sha256(contents).hexdigest()


class ProcFixture:
    """Serve only the temporary files behind the readers' /proc boundary."""

    def __init__(self, root, comms):
        self.root = Path(root)
        self.uid = self.root.stat().st_uid
        self.principals = {}
        self.paths = {"/proc/sys/kernel/random/boot_id": self.root / "boot_id"}
        self.paths["/proc/sys/kernel/random/boot_id"].write_text(BOOT + "\n", encoding="ascii")
        self.comms = comms
        self.argv = {
            "qemu": ["/proc/self/fd/11", "-name", "Windows S4 fixture", "-machine", "q35"],
            "swtpm": [
                "/proc/self/fd/13", "socket", "--tpm2", "--tpmstate", "dir=/fixture/tpm",
                "--ctrl", "type=unixio,path=/fixture/swtpm.sock",
            ],
        }
        for role, (pid, birth) in ACTORS.items():
            proc = f"/proc/{pid}"
            directory = self.root / str(pid)
            directory.mkdir()
            self.paths[proc] = directory
            for leaf in ("stat", "cmdline", "exe"):
                self.paths[f"{proc}/{leaf}"] = directory / leaf
            self.write_stat(role, birth=birth)
            self.file(role, "cmdline").write_bytes(b"\0".join(map(os.fsencode, self.argv[role])) + b"\0")
            self.file(role, "exe").write_bytes(f"{role} inert executable bytes".encode("ascii"))

    def file(self, role, leaf):
        return self.paths[f"/proc/{ACTORS[role][0]}/{leaf}"]

    def write_stat(self, role, *, birth, state="S"):
        pid = ACTORS[role][0]
        # Linux field 3 is state, field 22 is starttime. Linux may include more fields after it.
        tail = " ".join([state] + ["0"] * 18 + [str(birth)] + ["0"] * 30)
        self.file(role, "stat").write_text(f"{pid} ({self.comms[role]}) {tail}\n", encoding="ascii")

    def path(self, name):
        if name not in self.paths:
            raise FileNotFoundError(name)
        return self.paths[name]

    def open(self, name, mode="r"):
        if mode == "r":
            return self.path(name).open(mode, encoding="ascii")
        if mode != "rb":
            raise ValueError("proc fixture only supports reads")
        return self.path(name).open(mode)

    def open_fd(self, name, flags):
        if flags not in (PROC_READ_FLAGS | PROC_NONBLOCK, PROC_READ_FLAGS | PROC_NONBLOCK | PROC_NOFOLLOW):
            raise ValueError("proc fixture only supports the reader's read-only flags")
        return os.open(self.path(name), os.O_RDONLY | getattr(os, "O_BINARY", 0))

    def stat(self, name, *, follow_symlinks=True):
        info = self.path(name).stat(follow_symlinks=follow_symlinks)
        if name in self.principals:
            return types.SimpleNamespace(st_uid=self.principals[name])
        return info

    def namespace(self):
        fixture_os = types.SimpleNamespace(
            O_RDONLY=PROC_READ_FLAGS, O_NONBLOCK=PROC_NONBLOCK, O_NOFOLLOW=PROC_NOFOLLOW, SEEK_SET=os.SEEK_SET,
            open=self.open_fd, stat=self.stat, fstat=os.fstat, fdopen=os.fdopen,
            read=os.read, lseek=os.lseek, close=os.close, fsencode=os.fsencode,
            getuid=lambda: self.uid, geteuid=lambda: self.uid,
        )
        return {
            "os": fixture_os, "stat": stat, "open": self.open, "json": json,
            "hashlib": hashlib, "EXACT_UID": self.uid, "BOOT": BOOT,
        }

    def stock(self):
        source = inspect.getsource(windows_vm_instance._vm_main)
        owner = ast.parse(source).body[0]
        definitions = {node.name: node for node in owner.body if isinstance(node, ast.FunctionDef)}
        needed = ("require", "generation", "birth", "record", "process")
        selected = "\n\n".join(ast.get_source_segment(source, definitions[name]) for name in needed)
        namespace = self.namespace()
        exec(compile(selected, "actual windows_vm_instance._vm_main functions", "exec"), namespace)
        return namespace

    def stock_receipts(self, stock):
        receipts = {}
        for role, (pid, _) in ACTORS.items():
            with self.file(role, "exe").open("rb") as exe:
                receipts[role] = stock["record"](types.SimpleNamespace(pid=pid), self.argv[role], exe.fileno())
        return receipts


class WindowsS4UacExportCallerTests(unittest.TestCase):
    def load_caller(self, path, proc, records, *, swtpm_digest):
        raw = path.read_bytes()
        provenance = json.loads(PROVENANCE.read_bytes())
        self.assertEqual(provenance["files"][path.name]["fragmentSha256"], digest(raw))
        self.assertEqual(NUMERIC_COMMS, provenance["nativeEvidence"]["nativeComm"])
        namespace = proc.namespace()
        exec(compile(raw, str(path), "exec"), namespace)
        if path == BEFORE:
            namespace["ACTORS"] = [(pid, birth, EXECUTABLE_PREFIXES[role]) for role, (pid, birth) in ACTORS.items()]
            return namespace["actor_and_epoch"]

        namespace.update(
            ACTORS=[(role, pid, birth) for role, (pid, birth) in ACTORS.items()],
            QEMU_COMMAND_SHA=records["qemu"]["commandSha256"],
            QEMU_EXECUTABLE_GENERATION=records["qemu"]["executableGeneration"],
            SWTPM_EXECUTABLE_SHA=swtpm_digest,
        )

        def caller():
            namespace["epoch"]()
            return namespace["live_stock_actors"](records)

        return caller

    def require_admitted(self, path, proc):
        stock = proc.stock()
        records = proc.stock_receipts(stock)
        for role, (pid, _) in ACTORS.items():
            self.assertEqual(pid, stock["process"](records[role]))
        caller = self.load_caller(path, proc, records, swtpm_digest=digest(proc.file("swtpm", "exe").read_bytes()))
        actual = caller()
        self.assertEqual(
            [(pid, birth, proc.uid) for pid, birth in ACTORS.values()],
            [(row["pid"], row["startTicks"], row["uid"]) for row in actual],
        )
        return actual

    def test_same_host_export_caller_oracle_red_before_green_fixed(self):
        with tempfile.TemporaryDirectory() as root:
            proc = ProcFixture(root, NUMERIC_COMMS)
            if red_gate.red_required(self, BEFORE, FIXED, PROVENANCE):
                with self.assertRaisesRegex(ValueError, "^original_actor_birth_or_state$"):
                    self.require_admitted(BEFORE, proc)
            actual = self.require_admitted(FIXED, proc)
            self.assertEqual(list(NUMERIC_COMMS.values()), [row["comm"] for row in actual])

    def test_ordinary_executable_names_were_admitted_before(self):
        if red_gate.red_required(self, BEFORE, PROVENANCE):
            with tempfile.TemporaryDirectory() as root:
                self.require_admitted(BEFORE, ProcFixture(root, NAMED_COMMS))

    def test_wrong_actor_facts_refuse_the_fixed_export_caller_and_stock_reader(self):
        controls = {
            "pid": "durable-original-actor-identity",
            "birth": "current-pid-birth",
            "executable": "current-executable-generation",
            "principal": "current-principal",
            "argv": "current-exact-nul-argv",
            "terminal": "current-process-terminal-state",
        }
        for role, (pid, birth) in ACTORS.items():
            for change, predicate in controls.items():
                with self.subTest(role=role, change=change), tempfile.TemporaryDirectory() as root:
                    proc = ProcFixture(root, NUMERIC_COMMS)
                    stock = proc.stock()
                    records = proc.stock_receipts(stock)
                    swtpm_digest = digest(proc.file("swtpm", "exe").read_bytes())
                    if change == "pid":
                        records[role]["pid"] += 1000
                    elif change == "birth":
                        proc.write_stat(role, birth=birth + 1)
                    elif change == "executable":
                        executable = proc.file(role, "exe")
                        replacement = executable.with_name("replacement")
                        replacement.write_bytes(executable.read_bytes())
                        replacement.replace(executable)
                    elif change == "principal":
                        proc.principals[f"/proc/{pid}"] = proc.uid + 1
                    elif change == "argv":
                        cmdline = proc.file(role, "cmdline")
                        cmdline.write_bytes(cmdline.read_bytes().removesuffix(b"\0"))
                    else:
                        proc.write_stat(role, birth=birth, state="Z")

                    with self.assertRaises(ValueError) as refusal:
                        self.load_caller(FIXED, proc, records, swtpm_digest=swtpm_digest)()
                    report = json.loads(str(refusal.exception))
                    self.assertEqual("original_stock_actor_identity_refused", report["state"])
                    self.assertEqual(role, report["role"])
                    self.assertEqual(predicate, report["predicate"])
                    if change == "pid":
                        with self.assertRaises(FileNotFoundError):
                            stock["process"](records[role])
                    else:
                        reason = "instance_process_dead" if change == "terminal" else "instance_process_changed"
                        with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                            stock["process"](records[role])


POWERSHELL_BEFORE = FIXTURES / "powershell_rows.before.source"
POWERSHELL_FIXED = FIXTURES / "powershell_rows.fixed.source"
POWERSHELL_OBSERVED = FIXTURES / "powershell_rows.observed.json"


class WindowsS4UacPowerShellRowsTests(unittest.TestCase):
    def setUp(self):
        self.provenance = json.loads(PROVENANCE.read_bytes())
        raw = POWERSHELL_OBSERVED.read_bytes()
        self.assertEqual(self.provenance["powerShellRowsEvidence"]["fixtureSha256"], digest(raw))
        fixture = json.loads(raw)
        self.observed = fixture["observed"]
        self.proposal = fixture["proposal"]
        self.owner = self.load_source(POWERSHELL_BEFORE, {
            "re": re,
            "OP": "00000000-0000-4000-8000-000000000001",
            "OLD": "00000000-0000-4000-8000-000000000002",
            "VM": "00000000-0000-4000-8000-000000000003",
        })
        self.unbox = self.load_source(POWERSHELL_FIXED, {"deepcopy": deepcopy})["unbox"]

    def load_source(self, path, namespace):
        fragment = path.read_bytes()
        self.assertEqual(self.provenance["files"][path.name]["fragmentSha256"], digest(fragment))
        exec(compile(fragment, str(path), "exec"), namespace)
        return namespace

    def require_accepted(self, observed, *, project):
        # This is the observed caller pipeline: the recovery projects a transport
        # shape first and passes it to the exact original semantic consumer.
        candidate = self.unbox(observed, len(self.owner["CASES"])) if project else observed
        return self.owner["load_envelope"](candidate, self.proposal)

    def test_same_native_wrapped_rows_red_before_green_with_exact_projection(self):
        original = deepcopy(self.observed)
        if red_gate.red_required(self, POWERSHELL_BEFORE, POWERSHELL_FIXED, POWERSHELL_OBSERVED, PROVENANCE):
            with self.assertRaisesRegex(ValueError, "^exact_causal_fixture_rows$"):
                self.require_accepted(self.observed, project=False)

        projected = self.require_accepted(self.observed, project=True)
        self.assertEqual(original, self.observed)
        expected = deepcopy(original)
        for phase in self.owner["PHASES"]:
            box = expected[phase]["rows"]
            self.assertEqual(11, box["Count"])
            expected[phase]["rows"] = box["value"]
        self.assertEqual(expected, projected)

    def test_malformed_power_shell_wrappers_refuse_in_both_phases(self):
        for phase in self.owner["PHASES"]:
            rows = self.observed[phase]["rows"]["value"]
            malformed = {
                "wrong-count": {"value": rows, "Count": 12},
                "boolean-count": {"value": rows, "Count": True},
                "non-list-value": {"value": "invented", "Count": 11},
                "short-list": {"value": rows[:-1], "Count": 11},
                "extra-key": {"value": rows, "Count": 11, "extra": None},
                "naked-list": rows,
            }
            for name, wrapper in malformed.items():
                with self.subTest(phase=phase, kind=name):
                    candidate = deepcopy(self.observed)
                    candidate[phase]["rows"] = wrapper
                    with self.assertRaisesRegex(ValueError, "^exact_windows_powershell_array_wrapper$"):
                        self.require_accepted(candidate, project=True)

    def test_projection_still_requires_original_compiler_semantics(self):
        for phase, accepted in (("red", True), ("green", False)):
            with self.subTest(phase=phase):
                invalid = deepcopy(self.observed)
                invalid[phase]["rows"]["value"][0]["accepted"] = accepted
                with self.assertRaisesRegex(ValueError, f"^causal_{phase}_same_missing_cim_image$"):
                    self.require_accepted(invalid, project=True)


SYSTEM_TEMP_FIXTURES = Path(__file__).parent / "fixtures" / "windows_s4_uac_system_temp"
SYSTEM_TEMP_BEFORE = SYSTEM_TEMP_FIXTURES / "system_temp.before.ps1.source"
SYSTEM_TEMP_FIXED = SYSTEM_TEMP_FIXTURES / "system_temp.fixed.ps1.source"
SYSTEM_TEMP_OBSERVED = SYSTEM_TEMP_FIXTURES / "system_temp.observed.json"
SYSTEM_TEMP_PROVENANCE = SYSTEM_TEMP_FIXTURES / "provenance.json"
SYSTEM_TEMP_HARNESS = SYSTEM_TEMP_FIXTURES / "inert_environment.ps1"


class WindowsS4UacSystemTempTests(unittest.TestCase):
    def setUp(self):
        binary = "powershell.exe" if os.name == "nt" else "pwsh"
        self.engine = shutil.which(binary)
        if self.engine is None:
            reason = f"{binary} is required to run the actual PowerShell wrapper guard"
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail(reason)
            self.skipTest(reason)
        self.provenance = json.loads(SYSTEM_TEMP_PROVENANCE.read_bytes())
        observed = SYSTEM_TEMP_OBSERVED.read_bytes()
        self.assertEqual(self.provenance["nativeEvidence"]["observedFixtureSha256"], digest(observed))
        self.observed = json.loads(observed)

    def run_case(self, source, mode):
        fragment = source.read_bytes()
        self.assertEqual(self.provenance["files"][source.name]["fragmentSha256"], digest(fragment))
        self.assertEqual(1, fragment.count(b"[IO.Path]::GetTempPath()"))
        self.assertIn(b"[Environment]::", fragment)
        fragment = fragment.replace(b"[IO.Path]::GetTempPath()", b"[FixtureTempPath]::GetTempPath()")
        fragment = fragment.replace(b"[Environment]::", b"[FixtureEnvironment]::")
        script = SYSTEM_TEMP_HARNESS.read_bytes()
        marker = b"# __AUTHENTIC_SOURCE_SPANS__"
        self.assertEqual(1, script.count(marker))
        with tempfile.TemporaryDirectory(prefix="uac-system-temp-inert-") as root:
            test_script = Path(root) / "system_temp.ps1"
            test_script.write_bytes(script.replace(marker, fragment))
            command = [self.engine, "-NoLogo", "-NoProfile", "-NonInteractive"]
            if os.name == "nt":
                command.extend(["-ExecutionPolicy", "Bypass"])
            command.extend(["-File", str(test_script), "-ObservedPath", str(SYSTEM_TEMP_OBSERVED), "-Mode", mode])
            environment = {**os.environ, "POWERSHELL_TELEMETRY_OPTOUT": "1", "POWERSHELL_UPDATECHECK": "Off"}
            result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=20, env=environment)
        self.assertEqual(0, result.returncode, result.stderr[-6000:])
        return json.loads(result.stdout)

    def assert_original_environment_restored(self, actual):
        self.assertEqual(actual["before"], actual["after"])
        self.assertTrue(actual["result"]["environmentRestored"])
        self.assertEqual([], actual["result"]["cleanupFailures"])

    def require_admitted(self, actual):
        self.assertIsNone(actual["result"]["failure"], actual)
        self.assertEqual("fixture", actual["result"]["stage"])
        expected = dict.fromkeys(("TEMP", "TMP", "SystemTemp"), actual["scratch"])
        self.assertEqual(expected, actual["entry"])
        self.assert_original_environment_restored(actual)

    def test_system_temp_policy_refuses_exact_old_guard_then_admits_exact_fixed_guard(self):
        self.assertTrue(self.observed["exactPS51"] and self.observed["systemSidVerified"])
        self.assertTrue(self.observed["workspaceClosed"] and self.observed["privateRootAndScratchVerified"])
        self.assertTrue(self.observed["environmentRestored"])
        self.assertFalse(self.observed["testEntrypointInvoked"])
        self.assertFalse(self.observed["tempPolicy"]["originalPredicateMatched"])
        expected_failure = self.observed["tempPolicy"]["originalPredicateFailure"]
        self.assertEqual("leaf_process_temp", expected_failure)
        if red_gate.red_required(
            self, SYSTEM_TEMP_BEFORE, SYSTEM_TEMP_FIXED, SYSTEM_TEMP_OBSERVED,
            SYSTEM_TEMP_PROVENANCE, SYSTEM_TEMP_HARNESS,
        ):
            before = self.run_case(SYSTEM_TEMP_BEFORE, "observed")
            with self.assertRaisesRegex(AssertionError, expected_failure):
                self.require_admitted(before)
            self.assertIsNone(before["entry"])
            self.assertNotIn("bind:SystemTemp", before["events"])
            self.assert_original_environment_restored(before)

        fixed = self.run_case(SYSTEM_TEMP_FIXED, "observed")
        self.require_admitted(fixed)
        for key, expected in self.observed["nativeCorrected"].items():
            self.assertIs(fixed["result"][key], expected, key)
        self.assertEqual(["acl:root", "acl:scratch", "acl:scratch"], fixed["events"][:3])

    def test_fixed_system_temp_deny_controls_restore_environment_without_entry(self):
        cases = {
            "acl-recheck-denied": "leaf_directory_acl",
            "binding-missing": "leaf_bound_system_temp",
            "managed-wrong": "leaf_process_temp",
            "case-mismatch": "leaf_process_temp",
        }
        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                actual = self.run_case(SYSTEM_TEMP_FIXED, mode)
                self.assertEqual(expected, actual["result"]["failure"])
                self.assertIsNone(actual["entry"])
                self.assert_original_environment_restored(actual)
                if mode == "acl-recheck-denied":
                    self.assertEqual(["acl:root", "acl:scratch", "acl:scratch"], actual["events"])

    def test_fixed_system_temp_restores_prior_value_and_cleans_up_after_entry_failure(self):
        present = self.run_case(SYSTEM_TEMP_FIXED, "present")
        self.require_admitted(present)
        self.assertIsNotNone(present["before"]["SystemTemp"])
        self.assertFalse(present["result"]["systemTempOriginalWasAbsent"])
        failed = self.run_case(SYSTEM_TEMP_FIXED, "entry-failure")
        self.assertEqual("leaf_inert_entry", failed["result"]["failure"])
        self.assertEqual(failed["scratch"], failed["entry"]["SystemTemp"])
        self.assert_original_environment_restored(failed)

    def test_fixed_system_temp_restore_error_still_cleans_temp_and_tmp(self):
        actual = self.run_case(SYSTEM_TEMP_FIXED, "restore-failure")
        for alias in ("TEMP", "TMP"):
            self.assertEqual(actual["before"][alias], actual["after"][alias])
        self.assertEqual(actual["scratch"], actual["after"]["SystemTemp"])
        self.assertFalse(actual["result"]["environmentRestored"])
        self.assertEqual(["environment"], actual["result"]["cleanupFailures"])
        self.assertEqual(["restore:SystemTemp", "restore:TEMP", "restore:TMP"], actual["events"][-3:])
