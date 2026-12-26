#!/usr/bin/env python3
"""Fast checks for strict packaged CLI output verification (not native evidence)."""
import json
import io
import os
import ast
import base64
import hashlib
import re
import shutil
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_packaged_cli import (envelope, stream_records, verify_stream_records, interrupt_stream,
                               large_routing_fixture, verify_routing_export, implicit_owner_smoke, smoke,
                               source_mode_smoke, launcher_argument_smoke, linux_perf_lock, linux_locked_rejection)


class SourceModeSmokeTest(unittest.TestCase):
    """The smoke's source-mode walk against the product's start state (not native evidence)."""

    @staticmethod
    def fixture_cli(owner="fixture-owner"):
        # A new workspace starts in subscription mode with nothing selected, as
        # DesktopStateStore and MainUiState default and agent_docs/cli.md describes.
        state = SimpleNamespace(mode="subscription", selected="", revision=3, subscriptions=[])

        def reply(args, code="OK", data=None):
            ok = code == "OK"
            if "--json" in args:
                return subprocess.CompletedProcess([], 0 if ok else 1, json.dumps({
                    "schemaVersion": 1, "ok": ok, "code": code, "controllerId": owner, "final": True,
                    "configurationRevision": state.revision, "data": data or {}}), "")
            if not ok:
                return subprocess.CompletedProcess([], 1, "", code + ": invalid state directory or command.\n")
            lines = ["OK", f"Controller: {owner}", f"Revision: {state.revision}", "Completion: final",
                     *(f"  {key}: {value}" for key, value in (data or {}).items())]
            return subprocess.CompletedProcess([], 0, "\n".join(lines) + "\n", "")

        def invoke(_workspace, *args):
            command = [value for value in args if value != "--json"]
            guards = {}
            while command and command[0] in ("--controller-id", "--if-revision"):
                guards[command[0]] = command[1]
                command = command[2:]
            if "--if-revision" in guards and "--controller-id" not in guards:
                return reply(args, "INVALID_ARGUMENT")
            if guards.get("--controller-id", owner) != owner or int(guards.get("--if-revision", state.revision)) != state.revision:
                if command[:2] != ["source", "set"] or len(command) < 4:
                    return reply(args, "CONFLICT")
            if command == ["status"]:
                return reply(args, data={"runtimeRunning": False})
            if command == ["source", "show"]:
                subscription = state.selected if state.mode == "subscription" else None
                return reply(args, data={"mode": state.mode, "subscriptionId": subscription})
            if command == ["subscriptions", "list"]:
                return reply(args, data={"subscriptions": list(state.subscriptions)})
            if command == ["settings", "show", "refresh.policy"]:
                return reply(args, data={"refresh.policy": "off"})
            if command[:2] == ["subscriptions", "add"]:
                state.subscriptions.append("fixture-subscription")
                state.selected = "fixture-subscription"
                state.revision += 1
                return reply(args, data={"id": "fixture-subscription"})
            if command[:2] == ["subscriptions", "delete"]:
                state.subscriptions.remove(command[2])
                state.selected = ""
                state.revision += 1
                return reply(args)
            target = command[2:]
            if (not target or target[0] not in ("current-locations", "subscription")
                    or len(target) > (1 if target[0] == "current-locations" else 2)):
                return reply(args, "INVALID_ARGUMENT")
            if guards.get("--controller-id", owner) != owner or int(guards.get("--if-revision", state.revision)) != state.revision:
                return reply(args, "CONFLICT")
            if len(target) == 2 and target[1] not in state.subscriptions:
                return reply(args, "NOT_FOUND")
            before = (state.mode, state.selected)
            state.mode = target[0]
            if len(target) == 2:
                state.selected = target[1]
            state.revision += (state.mode, state.selected) != before
            selected = "current-locations" if state.mode == "current-locations" else state.selected or "subscription"
            return reply(args, data={"id": selected})
        return invoke, state, owner

    def test_walk_starts_from_the_new_workspace_subscription_mode(self):
        invoke, state, owner = self.fixture_cli()
        source_mode_smoke(Path("fixture-workspace"), owner, invoke)
        self.assertEqual(("current-locations", []), (state.mode, state.subscriptions))


class LauncherArgumentSmokeTest(unittest.TestCase):
    """The restart-sensitive values against a modeled CLI and owner (not native evidence)."""

    @staticmethod
    def without_recovery(args):
        # What jpackage's Executor and CommandLineToArgvW make of these values when main keeps what it
        # received: the quotes of a value without whitespace toggle quoting and vanish, and an empty
        # value leaves nothing. Only values without backslashes, and without both quotes and whitespace.
        assert not any("\\" in value or ('"' in value and (" " in value or "\t" in value)) for value in args)
        return [value.replace('"', "") for value in args if value]

    @staticmethod
    def fixture_cli(restart=list, owner="fixture-owner"):
        state = SimpleNamespace(revision=0, domains=[], subscriptions={}, received=[])

        def reply(code="OK", data=None):
            ok = code == "OK"
            return subprocess.CompletedProcess([], 0 if ok else 1, json.dumps({
                "schemaVersion": 1, "ok": ok, "code": code, "controllerId": owner, "final": True,
                "configurationRevision": state.revision, "data": data or {}}), "")

        def commit(changed, data=None):
            state.revision += bool(changed)
            return reply(data=data)

        def invoke(_workspace, *typed):
            args = restart(typed)
            state.received.append(args)
            command, guards = [value for value in args if value != "--json"], {}
            while command[:1] in (["--controller-id"], ["--if-revision"]):
                guards[command[0]] = command[1]
                command = command[2:]
            words, rest, options, positional = command[:2], command[2:], {}, []
            while rest:
                token = rest.pop(0)
                if token in ("--source", "--name"):
                    # As ControlCliParser: a valued option needs a value, and only --name may be empty.
                    if not rest or rest[0].startswith("--") or (rest[0] == "" and token != "--name"):
                        return reply("INVALID_ARGUMENT")
                    options[token] = rest.pop(0)
                else:
                    positional.append(token)
            if guards.get("--controller-id", owner) != owner or int(guards.get("--if-revision", state.revision)) != state.revision:
                return reply("CONFLICT")
            if command == ["status"]:
                return reply(data={"runtimeRunning": False})
            if command == ["routing", "show"]:
                return reply(data={"routing": {"rules": {"direct_domain_suffixes": list(state.domains)}}})
            if words == ["routing", "set"] and positional[:1] == ["direct-domains"] and len(positional) == 2:
                text = positional[1]
                if text.lstrip()[:1] in ("[", "{", '"'):
                    # As ControlRoutingLogic: a value opening with [, { or " must be a JSON array of strings.
                    try:
                        entries = json.loads(text)
                    except ValueError:
                        return reply("INVALID_ARGUMENT")
                    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
                        return reply("INVALID_ARGUMENT")
                    text = "\n".join(entries)
                # As RoutingRules.parseDirectDomainSuffixes, without its wildcard and dot trimming.
                domains = list(dict.fromkeys(part.lower() for part in re.split(r"[,\n\r\t ]+", text) if part))
                changed, state.domains = state.domains != domains, domains
                return commit(changed)
            if command == ["subscriptions", "list"]:
                return reply(data={"subscriptions": [{"id": key, "name": name} for key, name in state.subscriptions.items()]})
            if words == ["subscriptions", "add"] and "--source" in options:
                state.subscriptions["fixture-subscription"] = options.get("--name", "")
                return commit(True, {"id": "fixture-subscription"})
            if words[:1] == ["subscriptions"] and len(positional) == 1:
                if positional[0] not in state.subscriptions:
                    return reply("NOT_FOUND")
                if words[1] == "show":
                    return reply(data={"id": positional[0], "name": state.subscriptions[positional[0]]})
                if words[1] == "delete":
                    return commit(state.subscriptions.pop(positional[0]) is not None)
                if words[1] == "update" and "--name" in options:
                    changed = state.subscriptions[positional[0]] != options["--name"]
                    state.subscriptions[positional[0]] = options["--name"]
                    return commit(changed, {"id": positional[0]})
            return reply("INVALID_ARGUMENT")
        return invoke, state, owner

    def test_typed_values_are_committed_and_read_back(self):
        invoke, state, owner = self.fixture_cli()
        launcher_argument_smoke(Path("fixture-workspace"), owner, invoke)
        self.assertEqual((4, ["ci.test"], {}), (state.revision, state.domains, state.subscriptions))
        self.assertIn('["ci.test"]', [args[-1] for args in state.received])
        self.assertIn(["--name", ""], [args[-2:] for args in state.received])

    def test_each_value_a_restart_without_recovery_mangles_fails_the_smoke(self):
        # The failing call: 2 is the routing set of the JSON array, 6 the update with the empty name.
        for name, restart, failing in (
                ("both", self.without_recovery, 2),
                ("json-quotes", lambda args: [value.replace('"', "") for value in args], 2),
                ("empty-value", lambda args: [value for value in args if value], 6)):
            with self.subTest(restart=name):
                invoke, state, owner = self.fixture_cli(lambda args: restart(list(args)))
                with self.assertRaises(AssertionError) as failure:
                    launcher_argument_smoke(Path("fixture-workspace"), owner, invoke)
                self.assertIn("CLI exit 1, expected 0", str(failure.exception))
                self.assertIn('"code": "INVALID_ARGUMENT"', str(failure.exception))
                self.assertEqual(failing, len(state.received))


class StaticLaunchFailureTest(unittest.TestCase):
    def test_unexpected_json_exit_preserves_failure_identity_without_payload(self):
        response = dict(schemaVersion=1, controllerId="fixture-owner", requestId="fixture-request",
                        operationId="fixture-operation", code="OUTCOME_UNKNOWN", final=False,
                        configurationRevision=7, message="PRIVATE_MESSAGE",
                        data={"content": "PRIVATE_DOCUMENT"})
        result = subprocess.CompletedProcess([], 2, json.dumps(response), "")
        with self.assertRaises(AssertionError) as failure:
            envelope(result)
        message = str(failure.exception)
        for expected in ("OUTCOME_UNKNOWN", "fixture-owner", "fixture-request", "fixture-operation"):
            self.assertIn(expected, message)
        self.assertNotIn("PRIVATE", message)

    def test_unexpected_exit_diagnostics_are_bounded_for_malformed_output(self):
        result = subprocess.CompletedProcess([], 2, "PRIVATE_DOCUMENT" * 10000, "failure " * 10000)
        with self.assertRaises(AssertionError) as failure:
            envelope(result)
        message = str(failure.exception)
        self.assertIn("CLI exit 2", message)
        self.assertIn("stdout", message)
        self.assertNotIn("PRIVATE_DOCUMENT", message)
        self.assertLess(len(message), 6000)

    def test_serve_failure_preserves_exit_and_bounded_owner_output(self):
        def invoke(arguments, **kwargs):
            if "--help" in arguments:
                return subprocess.CompletedProcess(arguments, 0, "Usage:", "")
            if "--version" in arguments:
                return subprocess.CompletedProcess(arguments, 0, "2.1.4", "")
            code, status = (1, "INVALID_ARGUMENT") if "--typo" in arguments else (
                (2, "UNAVAILABLE") if "status" in arguments else (0, "OK"))
            return subprocess.CompletedProcess(arguments, code, json.dumps({
                "schemaVersion": 1, "code": status, "ok": code == 0}), "")

        def start(arguments, **kwargs):
            kwargs["stderr"].write(b"owner bootstrap failed " + b"x" * 10000)
            kwargs["stderr"].flush()
            return mock.Mock(poll=mock.Mock(return_value=2))

        with tempfile.TemporaryDirectory() as directory:
            launcher = Path(directory) / "launcher"
            launcher.touch()
            with mock.patch("test_packaged_cli.subprocess.run", side_effect=invoke), \
                    mock.patch("test_packaged_cli.linux_locked_rejection") as locked, \
                    mock.patch("test_packaged_cli.subprocess.Popen", side_effect=start):
                with self.assertRaises(AssertionError) as failure:
                    smoke(launcher, "2.1.4")
        message = str(failure.exception)
        self.assertEqual(int(sys.platform.startswith("linux")), locked.call_count)
        self.assertIn("Serve did not become ready", message)
        self.assertIn("exit=2", message)
        self.assertIn("owner bootstrap failed", message)
        self.assertLess(len(message), 9000)

    def test_windows_failure_collects_admission_evidence_without_replacing_failure(self):
        result = subprocess.CompletedProcess([], 2, "", "UNAVAILABLE\n")
        with tempfile.TemporaryDirectory() as directory:
            launcher = Path(directory) / "launcher"
            launcher.touch()
            with mock.patch("test_packaged_cli.subprocess.run", return_value=result), \
                    mock.patch("test_packaged_cli.sys.platform", "win32"), \
                    mock.patch.dict(os.environ, {"JAVA_HOME": directory}), \
                    mock.patch("windows_install_admission_diagnostic.diagnose", return_value={
                        "schemaVersion": 1, "admission": "rejected", "failure": {"nativeCode": 5}
                    }) as diagnose, mock.patch("test_packaged_cli.sys.stderr", new_callable=io.StringIO) as errors:
                with self.assertRaisesRegex(AssertionError, "Help must exit 0.*exit=2"):
                    smoke(launcher, "2.1.4")
                diagnose.assert_called_once_with(launcher.resolve(), directory)
                self.assertIn('"nativeCode": 5', errors.getvalue())

    def test_diagnostic_failure_keeps_original_launcher_evidence(self):
        result = subprocess.CompletedProcess([], 2, "", "UNAVAILABLE\n")
        with tempfile.TemporaryDirectory() as directory:
            launcher = Path(directory) / "launcher"
            launcher.touch()
            with mock.patch("test_packaged_cli.subprocess.run", return_value=result), \
                    mock.patch("test_packaged_cli.sys.platform", "win32"), \
                    mock.patch.dict(os.environ, {"JAVA_HOME": directory}), \
                    mock.patch("windows_install_admission_diagnostic.diagnose", side_effect=RuntimeError("private detail")), \
                    mock.patch("test_packaged_cli.sys.stderr", new_callable=io.StringIO) as errors:
                with self.assertRaisesRegex(AssertionError, "Help must exit 0.*UNAVAILABLE"):
                    smoke(launcher, "2.1.4")
                self.assertIn("RuntimeError", errors.getvalue())
                self.assertNotIn("private detail", errors.getvalue())

    def test_help_failure_preserves_bounded_launcher_diagnostics(self):
        result = subprocess.CompletedProcess([], 137, "unexpected stdout", "launch failed " + "x" * 10000)
        with tempfile.TemporaryDirectory() as directory:
            launcher = Path(directory) / "launcher"
            launcher.touch()
            with mock.patch("test_packaged_cli.subprocess.run", return_value=result) as run:
                with self.assertRaises(AssertionError) as failure:
                    smoke(launcher, "2.1.3")
        message = str(failure.exception)
        self.assertIn("exit=137", message)
        self.assertIn("unexpected stdout", message)
        self.assertIn("launch failed", message)
        self.assertLess(len(message), 9000)
        self.assertEqual(1, run.call_count)


class ImplicitOwnerTest(unittest.TestCase):
    def test_bootstrap_is_verified_and_only_its_owner_is_quit(self):
        calls = []
        def invoke(workspace, *args):
            calls.append(args)
            data = {"runtimeRunning": False} if args[-1] == "status" else {"validation.batch-size": 9}
            return subprocess.CompletedProcess([], 0, json.dumps({"schemaVersion": 1, "code": "OK",
                "ok": True, "final": True, "controllerId": "owner", "configurationRevision": 1, "data": data}), "")
        with tempfile.TemporaryDirectory() as root:
            implicit_owner_smoke(Path(root), invoke)
        self.assertEqual(("--json", "settings", "set", "validation.batch-size", "9"), calls[0])
        self.assertEqual(("--json", "--controller-id", "owner", "quit"), calls[-1])

    def test_failed_bootstrap_still_attempts_non_starting_cleanup(self):
        calls = []
        def invoke(workspace, *args):
            calls.append(args)
            return subprocess.CompletedProcess([], 2, json.dumps({"schemaVersion": 1,
                "code": "UNAVAILABLE", "ok": False}), "")
        with tempfile.TemporaryDirectory() as root, self.assertRaises(AssertionError):
            implicit_owner_smoke(Path(root), invoke)
        self.assertEqual(("--json", "quit"), calls[-1])


class LargeTransferTest(unittest.TestCase):
    def test_real_fixture_exceeds_ten_mib_and_contains_valid_length_domains(self):
        rules, content = large_routing_fixture()
        self.assertGreater(len(content.encode("utf-8")), 10 * 1024 * 1024)
        self.assertEqual(rules, json.loads(content)["rules"])
        self.assertEqual(56000, len(rules["direct_domain_suffixes"]))
        self.assertTrue(all(len(domain) <= 253 and all(len(label) <= 63 for label in domain.split("."))
                            for domain in rules["direct_domain_suffixes"]))

    def test_export_verifier_checks_content_count_and_private_permissions(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "東京 output.json"
            rules, content = large_routing_fixture(2)
            path.write_text(content, encoding="utf-8")
            path.chmod(0o600)
            size = path.stat().st_size
            self.assertEqual(32, len(verify_routing_export(path, rules, size)))
            with self.assertRaises(AssertionError):
                verify_routing_export(path, rules, size + 1)
            with self.assertRaises(AssertionError):
                verify_routing_export(path, dict(rules, ignore_rules=True), size)
            if os.name != "nt":
                path.chmod(0o644)
                with self.assertRaises(AssertionError):
                    verify_routing_export(path, rules, size)


@unittest.skipUnless(sys.platform.startswith("linux"), "HotSpot Linux launcher")
class LinuxPerfLockTest(unittest.TestCase):
    def setUp(self):
        import pwd
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.directory = self.root / ("hsperfdata_" + pwd.getpwuid(os.getuid()).pw_name)

    def blocked(self):
        return self.stack.enter_context(subprocess.Popen(
            [sys.executable, "-IB", "-c", "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE))

    def test_same_pid_exec_observes_lock_and_rejects_prefixed_json(self):
        launcher = self.root / "probe"
        launcher.write_text("""#!/usr/bin/env python3
import fcntl, json, os, pwd, sys
from pathlib import Path
assert sys.argv[1:] == ["--state-dir", str(Path(__file__).parent / "workspace"),
                        "--json", "settings", "show", "--typo"]
path = Path(__file__).parent / ("hsperfdata_" + pwd.getpwuid(os.getuid()).pw_name) / str(os.getpid())
with path.open("rb") as stream:
    try:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        sys.exit(3)
if os.getenv("NOISE"):
    print("[warning][perf,memops] launcher diagnostic")
print(json.dumps(dict(schemaVersion=1, code="INVALID_ARGUMENT", ok=False, final=True)))
sys.exit(1)
""", encoding="utf-8")
        launcher.chmod(0o700)
        env = {"PATH": os.environ["PATH"]}
        linux_locked_rejection(launcher, self.root / "workspace", env, self.root)
        self.assertFalse(self.directory.exists())
        with self.assertRaisesRegex(AssertionError, "polluted CLI streams"):
            linux_locked_rejection(launcher, self.root / "workspace", dict(env, NOISE="1"), self.root)
        self.assertFalse(self.directory.exists())

    def test_existing_and_indirect_entries_remain_untouched(self):
        child = self.blocked()
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"keep")
        self.directory.symlink_to(self.root)
        with self.assertRaises(OSError), linux_perf_lock(child, self.root):
            self.fail("Followed a directory link")
        self.directory.unlink()
        self.directory.mkdir(mode=0o700)
        path = self.directory / str(child.pid)
        path.symlink_to(sentinel)
        with self.assertRaises(FileExistsError), linux_perf_lock(child, self.root):
            self.fail("Followed a file link")
        self.assertTrue(path.is_symlink())
        path.unlink()
        path.write_bytes(b"existing")
        with self.assertRaises(FileExistsError), linux_perf_lock(child, self.root):
            self.fail("Reused an existing PID entry")
        self.assertEqual(b"existing", path.read_bytes())
        self.assertEqual(b"keep", sentinel.read_bytes())

    def test_replacement_before_cleanup_is_preserved(self):
        child = self.blocked()
        path = self.directory / str(child.pid)
        with self.assertRaisesRegex(AssertionError, "replaced"), linux_perf_lock(child, self.root):
            path.unlink()
            path.write_bytes(b"new")
        self.assertEqual(b"new", path.read_bytes())


class EnvelopeTest(unittest.TestCase):
    def result(self, *, code="OK", ok=True, exit_code=0, stderr="", suffix=""):
        return subprocess.CompletedProcess([], exit_code,
            json.dumps({"schemaVersion": 1, "code": code, "ok": ok}) + suffix, stderr)

    def test_success_and_action_failure_exit_codes(self):
        self.assertEqual("OK", envelope(self.result())["code"])
        failure = self.result(code="NOT_FOUND", ok=False, exit_code=1)
        self.assertEqual("NOT_FOUND", envelope(failure, 1, "NOT_FOUND")["code"])

    def test_rejects_stderr_and_exit_mismatch(self):
        for result in (self.result(stderr="launcher failed"), self.result(exit_code=1),
                       self.result(ok=False), self.result(code="NOT_FOUND")):
            with self.subTest(result=result), self.assertRaises(AssertionError):
                envelope(result)

    def test_rejects_noise_and_multiple_json_documents(self):
        for suffix in ("launcher noise", '\n{"code":"OK"}'):
            with self.subTest(suffix=suffix), self.assertRaises(json.JSONDecodeError):
                envelope(self.result(suffix=suffix))


class StreamTest(unittest.TestCase):
    def row(self, **changes):
        return dict(schemaVersion=1, code="OK", ok=True, final=False, controllerId="owner", **changes)

    def test_ndjson_preserves_unicode_and_waits_for_complete_lines(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "stream.out"
            path.write_bytes('{"message":"東京"}\n{"unfinished":'.encode("utf-8"))
            self.assertEqual([{"message": "東京"}], stream_records(path))

    def test_rejects_unbounded_noise_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "stream.out"
            for content, maximum, error in ((b"12345", 4, AssertionError),
                                             (b"noise\n", 20, json.JSONDecodeError),
                                             (b'"\xff"\n', 20, UnicodeDecodeError)):
                path.write_bytes(content)
                with self.subTest(content=content), self.assertRaises(error):
                    stream_records(path, maximum)

    def test_requires_live_success_from_same_owner(self):
        row = self.row()
        verify_stream_records([row], "owner")
        for changes in ({"final": True}, {"ok": False}, {"controllerId": "replacement"},
                        {"code": "CONFLICT"}, {"schemaVersion": 2}):
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                verify_stream_records([dict(row, **changes)], "owner")

    def test_posix_interrupt_checks_exit130_without_terminating_owner(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 130
        with mock.patch("test_packaged_cli.os.name", "posix"):
            interrupt_stream(process)
        process.send_signal.assert_called_once()
        process.terminate.assert_not_called()
        process.wait.assert_called_once_with(timeout=10)

    def test_windows_interrupt_uses_isolated_helper_for_exact_child(self):
        process = mock.Mock(pid=321)
        process.poll.return_value = None
        process.wait.return_value = 130
        with mock.patch("test_packaged_cli.os", SimpleNamespace(name="nt")), \
                mock.patch.object(subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                mock.patch("test_packaged_cli.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run:
            interrupt_stream(process)
        arguments, options = run.call_args
        self.assertEqual(["--interrupt-test-console", "321"], arguments[0][-2:])
        self.assertEqual(0x08000000, options["creationflags"])
        self.assertEqual(subprocess.DEVNULL, options["stdin"])
        self.assertEqual(10, options["timeout"])
        process.send_signal.assert_not_called()
        process.terminate.assert_not_called()


_PERSISTENT_OBSERVATIONS = []


class _PersistentSourceTest(unittest.TestCase):
    """Execute selected public sources with a real parser and owned inert children."""

    source_stage = "after"
    fixture_root = Path(__file__).resolve().parent / "testdata"

    @classmethod
    def setUpClass(cls):
        names = ("powershell.exe", "powershell") if os.name == "nt" else ("pwsh",)
        cls.runner = next((path for name in names if (path := shutil.which(name))), None)
        if cls.runner is None:
            if os.name == "nt":
                raise AssertionError("Windows PowerShell is required for persistent source checks")
            raise unittest.SkipTest("PowerShell is unavailable on this host")

    @staticmethod
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def generation(value):
        return [value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]

    def asset(self, family, name):
        root = self.fixture_root / family
        pins = json.loads((root / "fixture-pins.json").read_bytes())["files"]
        data = (root / name).read_bytes()
        self.assertEqual(pins[name]["sha256"], self.digest(data))
        self.assertEqual(pins[name]["bytes"], len(data))
        return data

    def parse_bound_sources(self, directory, bodies):
        # All files are created in this test's TempFS. Do not use POSIX-only flags.
        self.asset("windows-persistent-ready-parser", "parser.ps1")
        pins = []
        with ExitStack() as holders:
            opened = []
            for name, data in bodies.items():
                path = directory / name
                path.write_bytes(data)
                self.assertFalse(path.is_symlink())
                stream = holders.enter_context(path.open("rb"))
                held_opening = self.generation(os.fstat(stream.fileno()))
                named_opening = self.generation(path.lstat())
                # Windows may expose change time through fstat and birth time
                # through lstat. Retain both full generations independently.
                self.assertEqual(held_opening[:8], named_opening[:8])
                if os.name != "nt":
                    self.assertEqual(held_opening, named_opening)
                opening_data = stream.read()
                self.assertEqual(data, opening_data)
                self.assertEqual(self.digest(data), self.digest(opening_data))
                stream.seek(0)
                opened.append((path, stream, held_opening, named_opening, self.digest(data)))
            parsed = subprocess.run([self.runner, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                str(self.fixture_root / "windows-persistent-ready-parser" / "parser.ps1"),
                "-FixtureRoot", str(directory)], capture_output=True, timeout=20)
            self.assertEqual(b"", parsed.stderr)
            result = json.loads(parsed.stdout)
            self.assertIn(parsed.returncode, (0, 1))
            errors = [error["errorId"] for row in result["files"] for error in row["errors"]]
            self.assertEqual(int(bool(errors)), parsed.returncode)
            for path, stream, held_opening, named_opening, digest in opened:
                stream.seek(0)
                data = stream.read()
                self.assertEqual(held_opening, self.generation(os.fstat(stream.fileno())))
                self.assertEqual(named_opening, self.generation(path.lstat()))
                self.assertEqual(digest, self.digest(data))
                pins.append({"name": path.name, "generation": named_opening, "sha256": digest,
                             "bytes": len(data)})
        return {"returnCode": parsed.returncode, "pins": pins, "fullClosing": True}, errors, result["PSVersion"]

    def launch_selected(self, family, directory, name):
        self.asset("windows-persistent-ready-parser", "inert-child.py")
        before = ast.parse(self.asset(family, "before/launcher.py.source").decode("utf-8"))
        after = ast.parse(self.asset(family, "after/launcher.py.source").decode("utf-8"))
        boundary = after.body[-1]
        self.assertIsInstance(boundary, ast.Assign)
        self.assertEqual("subprocess.Popen", ast.unparse(boundary.value.func))
        self.assertEqual(ast.dump(before.body[-1], include_attributes=False),
                         ast.dump(boundary, include_attributes=False))
        selected = before if self.source_stage == "before" else after
        guards = compile(ast.fix_missing_locations(ast.Module(body=selected.body[:-1], type_ignores=[])),
                         str(self.fixture_root / family / (self.source_stage + "/launcher.py.source")), "exec")
        popen = compile(ast.fix_missing_locations(ast.Module(body=[boundary], type_ignores=[])),
                        str(self.fixture_root / family / "after/launcher.py.source"), "exec")
        marker = directory / "inert-invocation.json"
        environment = os.environ.copy()
        environment.pop("DYLD_INSERT_LIBRARIES", None)
        namespace = {"OUT": directory, "hashlib": hashlib, "json": json, "base64": base64,
                     "re": re, "subprocess": subprocess, "env": environment,
                     "argv": [sys.executable, str(self.fixture_root / "windows-persistent-ready-parser" /
                     "inert-child.py"), str(marker), name, self.source_stage]}
        refusal = None
        try:
            exec(guards, namespace)
            exec(popen, namespace)
        except AssertionError:
            self.assertNotIn("child", namespace)
            refusal = "AssertionError"
        if "child" in namespace:
            with namespace["child"] as child:
                try:
                    stdout, stderr = child.communicate(b"", timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate()
                    raise
                self.assertEqual(0, child.returncode)
                self.assertEqual(b"", stderr)
                self.assertTrue(json.loads(stdout)["inertChildInvoked"])
            self.assertTrue(marker.exists())
            invoked = json.loads(marker.read_bytes())
            self.assertIs(invoked["invoked"], True)
            self.assertEqual([name, self.source_stage], invoked["argv"])
            self.assertEqual(0, invoked["stdinBytes"])
        self.assertEqual("child" in namespace, marker.exists())
        return {"name": name, "stage": self.source_stage, "invocationCount": int(marker.exists()),
                "blockedBeforePopen": "child" not in namespace, "refusal": refusal}

    def write_inputs(self, directory, bodies, receipt, payload):
        (directory / "parser-bound-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
        (directory / "payload.preserve.json").write_text(json.dumps(payload), encoding="utf-8")

    def payload(self, bodies):
        return {"bootstrapBase64": base64.b64encode(bodies["bootstrap.preserve.ps1"]).decode("ascii"),
                "files": [{"sha256": self.digest(bodies["recovery.task.ps1"]),
                           "base64": base64.b64encode(bodies["recovery.task.ps1"]).decode("ascii")}]}


class PersistentSourceGenerationTest(unittest.TestCase):
    """Replay the measured Windows stat pair against the real source binder.

    Run 38122148673, SHA 4a5181ece7a3a083422afca1e8ff5c653fe52586,
    fixed-parser-and-bound-sources: only ctime_ns differs between the APIs.
    Metadata and parser output are replayed; owned bytes use real file I/O.
    Windows stat behavior and actual parser acceptance remain native checks.
    """

    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    held_generation = (17594508763472084922, 3096224745111478, 33206, 0, 0, 1,
                       35, 1791704588772765200, 1791704588772765200)
    named_generation = (17594508763472084922, 3096224745111478, 33206, 0, 0, 1,
                        35, 1791704588772765200, 1791704588771011300)

    def bind(self, *, held_drift=None, named_drift=None, opening_drift=None,
             content_change=None, windows=True, split_ctime=True):
        state = {"parsed": False}
        with tempfile.TemporaryDirectory(prefix="vpn-parser-generation-") as temp:
            directory = Path(temp)
            path = directory / "recovery.task.ps1"
            data = b"Write-Output 'inert source only'\n\n\n"
            held = list(self.held_generation)
            named = list(self.named_generation)
            if not split_ctime:
                named[-1] = held[-1]
            if opening_drift is not None:
                named[opening_drift] += 1

            def fstat(descriptor):
                values = list(held)
                if state["parsed"] and held_drift is not None:
                    values[held_drift] += 1
                if content_change == "opening":
                    path.write_bytes(b"x" * len(data))
                return SimpleNamespace(**dict(zip(self.fields, values)))

            original_lstat = Path.lstat

            def lstat(subject):
                if subject == path:
                    values = list(named)
                    if state["parsed"] and named_drift is not None:
                        values[named_drift] += 1
                    return SimpleNamespace(**dict(zip(self.fields, values)))
                return original_lstat(subject)

            def parse(arguments, **options):
                self.assertEqual("recorded-parser-boundary", arguments[0])
                state["parsed"] = True
                if content_change == "closing":
                    path.write_bytes(b"x" * len(data))
                return subprocess.CompletedProcess(arguments, 0,
                    json.dumps({"files": [{"errors": []}], "PSVersion": "replayed-output"}).encode(), b"")

            binder = _PersistentSourceTest()
            binder.runner = "recorded-parser-boundary"
            os_api = SimpleNamespace(name="nt" if windows else "posix", fstat=fstat)
            with mock.patch(__name__ + ".os", os_api), \
                    mock.patch.object(Path, "lstat", lstat), \
                    mock.patch.object(subprocess, "run", side_effect=parse):
                return binder.parse_bound_sources(directory, {path.name: data})

    def test_windows_ctime_split_preserves_full_named_receipt(self):
        receipt, errors, _ = self.bind()
        self.assertEqual([], errors)
        self.assertIs(receipt["fullClosing"], True)
        pin = receipt["pins"][0]
        self.assertEqual(list(self.named_generation), pin["generation"])
        self.assertEqual(35, pin["bytes"])
        self.assertEqual(hashlib.sha256(b"Write-Output 'inert source only'\n\n\n").hexdigest(), pin["sha256"])

    def test_every_held_generation_field_remains_authoritative(self):
        for field in range(len(self.fields)):
            with self.subTest(field=self.fields[field]):
                with self.assertRaises(AssertionError):
                    self.bind(held_drift=field)

    def test_every_named_generation_field_remains_authoritative(self):
        for field in range(len(self.fields)):
            with self.subTest(field=self.fields[field]):
                with self.assertRaises(AssertionError):
                    self.bind(named_drift=field)

    def test_each_common_opening_identity_and_metadata_field_must_match(self):
        for field in range(len(self.fields) - 1):
            with self.subTest(field=self.fields[field]):
                with self.assertRaises(AssertionError):
                    self.bind(opening_drift=field)

    def test_same_size_opening_and_closing_content_changes_are_rejected(self):
        for phase in ("opening", "closing"):
            with self.subTest(phase=phase):
                with self.assertRaises(AssertionError):
                    self.bind(content_change=phase)

    def test_nonwindows_ctime_split_remains_rejected(self):
        with self.assertRaises(AssertionError):
            self.bind(windows=False)

    def test_nonwindows_equal_generations_still_bind(self):
        receipt, errors, _ = self.bind(windows=False, split_ctime=False)
        self.assertEqual([], errors)
        self.assertEqual(list(self.held_generation), receipt["pins"][0]["generation"])


class PersistentReadyParserTest(_PersistentSourceTest):
    def test_actual_parser_and_bound_sources_block_before_child_launch(self):
        family = "windows-persistent-ready-parser"
        cases = [("malformed-original-parser", False), ("fixed-parser-and-bound-sources", True),
                 ("changed-source-after-parse", False), ("same-bytes-new-generation", False),
                 ("false-full-closing", False), ("payload-bootstrap-mismatch", False)]
        with tempfile.TemporaryDirectory(prefix="vpn-parser-routine-") as temp:
            for name, expected in cases:
                with self.subTest(case=name):
                    directory = Path(temp) / name
                    directory.mkdir()
                    bootstrap = self.asset(family, ("before" if name == "malformed-original-parser" else
                                                   "after") + "/bootstrap.preserve.ps1")
                    bodies = {"recovery.task.ps1": b"Write-Output 'inert source only'\n",
                              "bootstrap.preserve.ps1": bootstrap,
                              "bootstrap.preserve.consumer.ps1": b"param([string]$Value)\n$null=$Value\n"}
                    receipt, errors, version = self.parse_bound_sources(directory, bodies)
                    self.assertEqual(name == "malformed-original-parser", bool(errors))
                    if errors:
                        self.assertIn("UnexpectedToken", errors)
                    payload = self.payload(bodies)
                    if name == "changed-source-after-parse":
                        with (directory / "bootstrap.preserve.ps1").open("ab") as stream:
                            stream.write(b"\n# changed after the actual parser\n")
                    elif name == "same-bytes-new-generation":
                        replacement = directory / "bootstrap.replacement"
                        replacement.write_bytes(bootstrap)
                        replacement.replace(directory / "bootstrap.preserve.ps1")
                        old = next(pin["generation"] for pin in receipt["pins"]
                                   if pin["name"] == "bootstrap.preserve.ps1")
                        self.assertNotEqual(old, self.generation((directory / "bootstrap.preserve.ps1").lstat()))
                        self.assertEqual(self.digest(bootstrap), self.digest((directory / "bootstrap.preserve.ps1").read_bytes()))
                    elif name == "false-full-closing":
                        receipt["fullClosing"] = False
                    elif name == "payload-bootstrap-mismatch":
                        payload["bootstrapBase64"] = base64.b64encode(b"# different owned source").decode("ascii")
                    self.write_inputs(directory, bodies, receipt, payload)
                    observed = self.launch_selected(family, directory, name)
                    _PERSISTENT_OBSERVATIONS.append(dict(observed, PSVersion=version, parserErrors=errors))
                    self.assertEqual(int(expected), observed["invocationCount"])
                    self.assertEqual(not expected, observed["blockedBeforePopen"])


class PersistentTaskRootTest(_PersistentSourceTest):
    def test_actual_staging_and_durable_status_write_share_root(self):
        family = "windows-persistent-taskroot"
        old_task = self.asset(family, "before/recovery.task.ps1")
        old_bootstrap = self.asset(family, "before/bootstrap.preserve.ps1")
        old_root = re.search(rb"\$root='([^']+)'", old_task).group(1)
        staged_root = re.search(rb"\$root='([^']+)'", old_bootstrap).group(1)
        self.assertEqual(self.asset(family, "before-corrected-one-root.task.ps1"),
                         old_task.replace(old_root, staged_root, 1))
        self.asset(family, "control-write.ps1")
        for name in ("after/recovery.task.ps1", "after/bootstrap.preserve.ps1"):
            self.asset(family, name)
        for stage, expected in (("before", False), ("corrected", True), (self.source_stage, True)):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory(prefix="vpn-root-write-") as temp:
                parsed = subprocess.run([self.runner, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                    str(self.fixture_root / family / "control-write.ps1"), "-Stage", stage,
                    "-WorkRoot", temp], capture_output=True, timeout=20)
                self.assertEqual(b"", parsed.stderr)
                observed = json.loads(parsed.stdout)
                _PERSISTENT_OBSERVATIONS.append(dict(observed, returnCode=parsed.returncode))
                if not expected:
                    self.assertEqual(1, parsed.returncode)
                    self.assertIn("System.IO.DirectoryNotFoundException", observed["errorTypes"])
                    self.assertFalse(observed["statusWriteSucceeded"])
                    self.assertFalse(observed["declaredStatusExists"])
                else:
                    self.assertEqual(0, parsed.returncode)
                    self.assertTrue(observed["pass"])
                    self.assertTrue(observed["statusWriteSucceeded"])
                    self.assertEqual(observed["mappedTaskRoot"], observed["mappedStagedRoot"])

    def test_actual_root_join_blocks_mixed_sources_before_child(self):
        family = "windows-persistent-taskroot"
        cases = [("genuine-old-task-root-mismatch", False), ("genuine-new-coupled-roots", True),
                 ("foreign-params-root", False), ("mixed-bootstrap-root", False), ("foreign-task-root", False)]
        with tempfile.TemporaryDirectory(prefix="vpn-root-join-") as temp:
            for name, expected in cases:
                with self.subTest(case=name):
                    directory = Path(temp) / name
                    directory.mkdir()
                    task = self.asset(family, ("before" if name == "genuine-old-task-root-mismatch" else
                                              "after") + "/recovery.task.ps1")
                    bootstrap = self.asset(family, ("before" if name in ("genuine-old-task-root-mismatch",
                                                                         "mixed-bootstrap-root") else
                                                   "after") + "/bootstrap.preserve.ps1")
                    params = json.loads(self.asset(family, "after/operator-parameters.json"))
                    if name == "genuine-old-task-root-mismatch":
                        params["taskRoot"] = re.search(rb"\$root='([^']+)'", bootstrap).group(1).decode("utf-8")
                    elif name == "foreign-params-root":
                        params["taskRoot"] = params["taskRoot"].replace(
                            "persistent-recovery-owner-a0e4e274-f0a7-4346-a4b1-bee9783beb83",
                            "persistent-recovery-owner-00000000-0000-0000-0000-000000000000")
                    elif name == "foreign-task-root":
                        task = task.replace(b"persistent-recovery-owner-a0e4e274-f0a7-4346-a4b1-bee9783beb83",
                                            b"persistent-recovery-owner-00000000-0000-0000-0000-000000000000", 1)
                    (directory / "operator-parameters.json").write_text(json.dumps(params), encoding="utf-8")
                    bodies = {"recovery.task.ps1": task, "bootstrap.preserve.ps1": bootstrap,
                              "bootstrap.preserve.consumer.ps1": b"param([string]$Value)\n$null=$Value\n"}
                    receipt, errors, version = self.parse_bound_sources(directory, bodies)
                    self.assertEqual([], errors)
                    self.write_inputs(directory, bodies, receipt, self.payload(bodies))
                    observed = self.launch_selected(family, directory, name)
                    _PERSISTENT_OBSERVATIONS.append(dict(observed, PSVersion=version))
                    self.assertEqual(int(expected), observed["invocationCount"])
                    self.assertEqual(not expected, observed["blockedBeforePopen"])


if __name__ == "__main__":
    unittest.main()
