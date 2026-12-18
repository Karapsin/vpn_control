"""Exercise the original CLI wait owner with real pipes and an isolated launcher model."""
import os
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent_tools import windows_ordinary_process_owner as process_owner
from agent_tools.windows_public_updater import update_cases


class WaitClientPipeTests(unittest.TestCase):
    def exercise(self, label, path_key="PATH", app_present=False):
        cli = r"C:\Program Files\vpn-control\vpn-control-cli.exe"
        app = str(PureWindowsPath(cli).parent / "app")
        workspace = r"C:\fixture\private"
        identity = "11111111-1111-4111-8111-111111111111"
        operation = "22222222-2222-4222-8222-222222222222"
        argv = [cli, "--state-dir", workspace, "--json", "--controller-id", identity,
                "operations", "wait", operation]
        # Both processes use this test's interpreter. Keep custody of the second process
        # ourselves, so it is always released and reaped even on a failing assertion.
        children = []
        evidence = {}
        hold = "import sys;sys.stdin.buffer.read(1);sys.exit(int(sys.argv[1]))"

        class Launcher(subprocess.Popen):
            def __init__(self, args, *, env, stdout, stderr, **kwargs):
                self_test.assertEqual(args, tuple(argv))
                self_test.assertEqual((stdout, stderr), (subprocess.PIPE, subprocess.PIPE))
                paths = [v for k, v in env.items() if k.upper() == "PATH"]
                self_test.assertEqual(len(paths), 1)
                evidence["path"] = paths[0]
                streams = (os.pipe(), os.pipe())
                try:
                    opts = dict(stdin=subprocess.PIPE, stdout=streams[0][1], stderr=streams[1][1])
                    super().__init__([sys.executable, "-IB", "-c", hold, "29"], **opts)
                    children.append(self)
                    if not hasattr(self, "_handle"):
                        self._handle = self.pid
                    # Same-image restart modeled by another writer sharing BOTH pipes.
                    # The install cannot finish until a decision is permitted.
                    if app not in paths[0].split(";"):
                        children.append(subprocess.Popen([sys.executable, "-IB", "-c", hold, "0"], **opts))
                    self.stdout, self.stderr = (os.fdopen(fd, "rb", 0) for fd, _ in streams)
                finally:
                    for _, writer in streams:
                        os.close(writer)

        def terminate(handle, code):
            self.assertEqual((handle.value, code), (int(child.process._handle), 29))
            self.assertEqual(events[-1], "update-wait-client-loss-intent")
            child.process.stdin.close()
            self.assertEqual(child.process.wait(timeout=10), 29)
            # A retained writer makes EOF impossible, regardless of scheduler fairness.
            if len(children) > 1:
                self.assertIsNone(children[1].poll())
                evidence["would_block"] = child.observe() is None
                evidence["eof"] = dict(child.eof)
                children[1].stdin.close()
            return True

        self_test = self
        shim = SimpleNamespace(Popen=Launcher, list2cmdline=subprocess.list2cmdline,
                               DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE, CREATE_NO_WINDOW=0)
        events = []
        path = r"C:\Windows\System32" + (";" + app if app_present else "")
        original_env = {path_key: path, "extra": "untouched"}
        with tempfile.TemporaryDirectory() as temp, patch.object(process_owner, "subprocess", shim):
            owner = process_owner.Owner.__new__(process_owner.Owner)
            owner.root = Path(temp)
            owner.request = {"cliPath": cli, "workspace": workspace, "directoryPins": [{"path": app}]}
            owner.environment = dict(original_env)
            owner.by_path = {cli.casefold(): object()}
            owner.children = []
            owner.native = SimpleNamespace(birth=lambda handle: 23, k=SimpleNamespace(TerminateProcess=terminate))
            owner.raw_limit = 4096
            owner.guard = lambda: None
            owner.event = lambda kind, value: events.append(kind)
            owner.park = lambda reason, error=None: self.fail((reason, str(error)))
            try:
                child = owner.child(label, argv)
                update_cases.terminate_exact_wait_client(owner, child, identity, operation)
                self.assertEqual(owner.environment, original_env)
                self.assertEqual(child.terminal["exitCode"], 29)
                self.assertTrue(all(child.terminal["eof"].values()))
                self.assertEqual(events[-1], "child-terminal")
            finally:
                for proc in children:
                    proc.stdin.close()
                    proc.wait(timeout=10)
                    if proc.stdout:
                        proc.stdout.close()
                        proc.stderr.close()
        return evidence, path

    def test_installer_wait_reaches_terminal_before_prompt_decision(self):
        evidence, _ = self.exercise("exact-installer-wait-client")
        self.assertFalse(evidence.get("would_block"), f"original exited 29 but pipes held until release: {evidence}")

    def test_download_wait_reaches_terminal_before_download_completion(self):
        evidence, _ = self.exercise("exact-download-wait-client", "Path")
        self.assertFalse(evidence.get("would_block"), f"original exited 29 but pipes held until release: {evidence}")

    def test_already_configured_path_is_unchanged(self):
        evidence, original = self.exercise("exact-installer-wait-client", app_present=True)
        self.assertEqual(evidence, {"path": original})

    def test_unrelated_launch_retains_the_real_inherited_pipe_control(self):
        evidence, original = self.exercise("unrelated-cli")
        self.assertEqual(evidence, {"path": original, "would_block": True, "eof": {"stdout": False, "stderr": False}})

    def test_exact_wait_requires_pinned_app_and_unambiguous_environment(self):
        cli = r"C:\Fixture\vpn-control-cli.exe"
        app = r"C:\Fixture\app"
        owner = SimpleNamespace(environment={}, request={
            "workspace": "ws", "cliPath": cli, "directoryPins": [{"path": app}]})
        argv = (cli, "--state-dir", "ws", "--json", "--controller-id", "id", "operations", "wait", "op")

        def environment(args=argv):
            return process_owner.child_environment(owner, "exact-installer-wait-client", args)

        self.assertEqual(environment(), {"PATH": app})
        with self.assertRaises(process_owner.Refused):
            environment((*argv[:7], "cancel", "op"))
        owner.environment = {"Path": "one", "PATH": "two"}
        with self.assertRaises(process_owner.Refused):
            environment()
        owner.environment = {"Path": "one;two", "other": "unchanged"}
        self.assertEqual(environment(), {"Path": "one;two;" + app, "other": "unchanged"})
        owner.request["directoryPins"] = []
        with self.assertRaises(process_owner.Refused):
            environment()
        unsafe = cli.replace("Fixture", "Fix;ture")
        owner.request.update(cliPath=unsafe, directoryPins=[{"path": app.replace("Fixture", "Fix;ture")}])
        with self.assertRaises(process_owner.Refused):
            environment((unsafe, *argv[1:]))
