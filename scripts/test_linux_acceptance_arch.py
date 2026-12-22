"""Guest-independent Arch sequencing, custody, and native harness hook checks."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import uuid

from integration import linux_acceptance_arch as guest
from integration import linux_acceptance_arch_gui as gui
import test_linux_public_install as harness


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux guest semantics")
class ArchDiscoveryTest(unittest.TestCase):
    def test_postboot_waits_for_i3bar_before_checking_the_live_display(self):
        class DisplayProbed(Exception):
            pass

        seat = mock.Mock(case="O13", phase="after-reboot")
        with mock.patch.object(guest, "gui", gui, create=True), \
                mock.patch.object(guest, "policy", mock.Mock(PACKAGES=()), create=True), \
                mock.patch.object(gui, "processes", side_effect=[{}, {109: {}}]) as processes, \
                mock.patch.object(gui.time, "sleep"):
            def command(*args):
                if args[0] == "i3-msg":
                    self.assertEqual(processes.call_args_list, [mock.call("i3bar"), mock.call("i3bar")])
                    raise DisplayProbed()
            seat.run.side_effect = command
            with self.assertRaises(DisplayProbed):
                guest.execute(seat)
        seat.install.assert_not_called()
        seat.update.assert_not_called()

    def test_postboot_tray_may_claim_its_selection_after_i3bar_appears(self):
        xlib = mock.Mock()
        screen = xlib.display.Display.return_value.screen.return_value
        screen.width_in_pixels, screen.height_in_pixels = 1280, 800
        seat = mock.Mock(phase="after-reboot")
        with mock.patch.dict(sys.modules, Xlib=xlib), mock.patch.object(gui.time, "sleep"), \
                mock.patch.object(gui, "processes", return_value={109: {}}), \
                mock.patch.object(gui.Desktop, "selection", side_effect=[None, 247]):
            self.assertEqual(gui.Desktop(seat).owner, 247)
        seat.run.assert_called_once_with("i3-msg", "-t", "get_outputs")

    def test_unknown_claim_cannot_be_replayed_or_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uid = str(uuid.uuid4())
            root = guest.claim(home, uid, "run")
            guest.save(root / "intent.json", {"phase": "run"})
            with self.assertRaises(FileExistsError):
                guest.claim(home, uid, "run")
            with self.assertRaises(FileExistsError):
                guest.save(root / "intent.json", {"phase": "replayed"})
            self.assertEqual({"phase": "run"}, json.loads((root / "intent.json").read_bytes()))

    def test_reboot_claims_distinct_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uid = str(uuid.uuid4())
            before = guest.claim(home, uid, "before-reboot")
            after = guest.claim(home, uid, "after-reboot")
            self.assertNotEqual(before, after)
            with self.assertRaises(FileExistsError):
                guest.claim(home, uid, "after-reboot")
            other = str(uuid.uuid4())
            (home / "acceptance" / other).symlink_to(home / "acceptance" / uid)
            with self.assertRaises(ValueError):
                guest.claim(home, other, "after-reboot")

    def test_harness_hooks_observe_off_and_ready_before_any_install(self):
        actions = []
        launcher = Path("/opt/vpn-control/bin/vpn-control")
        keys = {"codeFingerprint": "a"*64, "mainJar": "app.jar", "mainJarSha256": "b"*64}
        fixture = dict(keys, testOnly=True, productionTrustChanged=False, sameSourceBuild=True,
                       sourceFingerprint="c"*64, version="1.1.0")
        def owner(_launcher, workspace, *_):
            workspace.mkdir()
            (workspace / "activation.port").touch()
            return mock.Mock(**{"poll.return_value": None})
        def cli(argv, **kwargs):
            args = argv[argv.index("--json")+1:]
            action = tuple(args[-2:]) if len(args) > 1 else tuple(args)
            actions.append(action)
            data = {"runtimeRunning": False}
            if action == ("updates", "status"):
                data = dict(available=True, compatible=True, availableVersion="1.1.1",
                            phase="ready" if ("updates", "download") in actions else "available")
            kwargs["stdout"].write(json.dumps(dict(schemaVersion=1, final=True, code="OK", data=data)).encode())
            return mock.Mock(returncode=0)
        def checkpoint(ok, workspace):
            self.assertTrue(workspace.is_dir())
            self.assertFalse(ok("status")["data"]["runtimeRunning"])
            actions.append("seed")
        def ready(ok, workspace):
            self.assertTrue(workspace.is_dir())
            self.assertEqual("ready", ok("updates", "status")["data"]["phase"])
            actions.append("verified")
            raise ValueError("stop before installer")
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            for name, value in (("require_human_terminal", mock.Mock()),
                                ("launch_fixture_owner", owner), ("verify_arch_bundle_base", lambda *_: fixture),
                                ("image_identity", lambda *_: keys)):
                stack.enter_context(mock.patch.object(harness, name, value))
            stack.enter_context(mock.patch.object(harness.os, "getuid", return_value=1000))
            stack.enter_context(mock.patch.object(harness.tempfile, "mkdtemp", return_value=tmp))
            stack.enter_context(mock.patch.object(harness.subprocess, "Popen", side_effect=cli))
            stack.enter_context(mock.patch.object(Path, "read_bytes", return_value=b"\x7fELF"))
            original_stat = Path.stat
            def metadata(path, *args, **kwargs):
                if path == launcher or path in launcher.parents:
                    return mock.Mock(st_uid=0, st_mode=0o755)
                return original_stat(path, *args, **kwargs)
            stack.enter_context(mock.patch.object(Path, "stat", metadata))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaisesRegex(ValueError, "stop before installer"):
                harness.run(launcher, "1.1.1", True, True, arch_source_fixture=Path(tmp),
                            before_check=checkpoint, before_install=ready)
        self.assertLess(actions.index("seed"), actions.index(("updates", "check")))
        self.assertLess(actions.index(("updates", "download")), actions.index("verified"))
        self.assertNotIn(("updates", "install"), actions)

    def test_discovery_does_not_claim_an_unknown_or_failed_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            traffic = gui.Traffic.__new__(gui.Traffic)
            traffic.root = root / "traffic"
            traffic.root.mkdir()
            traffic.guest = mock.Mock(root=root)
            traffic.server = mock.Mock(**{"wait.return_value": 0})
            (traffic.root / "ready.json").write_text("{}")
            (traffic.root / "traffic.jsonl").write_text('{"via":"A","path":"/traffic/one"}\n')
            for valid, token in ((False, "one"), (True, "other")):
                (traffic.root / "stop").unlink(missing_ok=True)
                row = dict(via="A", token=token, success=valid)
                (traffic.root / "probes.jsonl").write_text(json.dumps(row) + "\n")
                with self.assertRaisesRegex(ValueError, "Unmatched"):
                    traffic.finish()


if __name__ == "__main__":
    unittest.main()
