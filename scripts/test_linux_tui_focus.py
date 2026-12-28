"""Simulate X11 focus changes and guest-only failure cleanup without a display."""

from contextlib import nullcontext
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The terminal driver requires Linux")

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from linux_tui_acceptance import Workspace
import linux_tui_guest as guest
from linux_tui_xterm import Xterm


class GuiFocusTest(unittest.TestCase):
    def test_delayed_gui_raise_before_input_process(self):
        for gesture in ("ctrl+p", "q", "click", "wheel", "text"):
            with self.subTest(gesture=gesture):
                self.gesture(gesture)

    def gesture(self, gesture):
        terminal = object.__new__(Xterm)
        terminal.env = {}
        terminal.window, terminal.dx, terminal.dy = "100", 6, 12
        foreground = focus = terminal.window
        deliveries = []

        def dispatch(args, **kwargs):
            nonlocal foreground, focus
            self.assertEqual("xdotool", args[0])
            # A pending toFront/requestFocus runs at the subprocess boundary
            # immediately before this gesture. Both windows are visible.
            if any(command in args for command in ("key", "click", "type")):
                foreground = focus = "200"
            tokens = iter(map(str, args[1:]))
            for op in tokens:
                if op == "windowraise":
                    foreground = next(tokens)
                elif op == "windowfocus":
                    target = next(tokens)
                    focus = next(tokens) if target == "--sync" else target
                elif op == "mousemove":
                    self.assertEqual(["--window", "100", "57", "138"], [next(tokens) for _ in range(4)])
                elif op in ("key", "click", "type"):
                    tail = list(tokens)
                    self.assertNotIn("--window", tail)
                    if op == "click":
                        self.assertEqual(["--repeat", "1", "--delay", "20"], tail[:-1])
                    else:
                        self.assertIn("--clearmodifiers", tail)
                    value = kwargs["input"] if op == "type" else tail[-1]
                    deliveries.append((foreground if op == "click" else focus, value))
                else:
                    self.fail(f"Unexpected X11 command {op}")
            return subprocess.CompletedProcess(args, 0, stdout="")

        with patch("linux_tui_xterm.subprocess.run", side_effect=dispatch):
            button = {"click": 1, "wheel": 5}.get(gesture)
            if button:
                terminal.mouse(10, 12, button, 1)
            elif gesture == "text":
                terminal.text("東京")
            else:
                terminal.key(gesture)
        value = "東京".encode() if gesture == "text" else str(button or gesture)
        self.assertEqual([("100", value)], deliveries)

    def test_map_and_show_wait_for_the_terminal_to_keep_focus(self):
        self.window_case("delayed")

    def test_unstable_or_ambiguous_window_never_receives_an_action(self):
        for fault in ("focus", "multiple", "dead", "no-frontend"):
            with self.subTest(fault=fault):
                self.window_case(fault)

    def window_case(self, fault):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            ws = Mock(root=root, state=root, env={})
            pilot = Mock()
            term = pilot.tty.driver
            term.window = "100"
            term.process.poll.return_value = None
            ws.client.return_value = nullcontext(pilot)
            tray, app = Mock(), Mock(pid=45)
            tray.poll.return_value = None
            app.poll.return_value = 1 if fault == "dead" else None
            app.wait.return_value = 0
            clock = Mock()
            now = shown = 0.0
            focused, visible, stolen = "200", True, False
            gestures = []

            def advance(delay):
                nonlocal now, focused, stolen
                now += delay
                if now >= 0.2 and fault != "no-frontend":
                    (root / "frontend.port").touch()
                if visible and not stolen and now - shown >= 0.45:
                    focused, stolen = "200", True

            def search(args, **kwargs):
                self.assertIn("45", args)
                ids = b"200\n201\n" if fault == "multiple" else b"200\n"
                return subprocess.CompletedProcess(args, int(not visible), ids if visible else b"", b"")

            def activate():
                nonlocal focused
                if fault != "focus":
                    focused = "100"

            def act(label, *args, **kwargs):
                nonlocal shown, visible, stolen
                gestures.append(label)
                if label == "Hide window":
                    visible = False
                elif label == "Show window":
                    shown, visible, stolen = now, True, False
                elif label == "Actions" and visible:
                    self.assertTrue(stolen and focused == "100", "Shortcut lost to the mapped GUI")

            def detach():
                self.assertTrue(stolen and focused == "100", "Exit lost after showing the GUI")

            term.focus.side_effect = activate
            term.xdo.side_effect = lambda name: focused if name == "getwindowfocus" else self.fail(name)
            pilot.act.side_effect, pilot.detached.side_effect = act, detach
            clock.monotonic.side_effect, clock.sleep.side_effect = lambda: now, advance
            with patch.object(guest, "time", clock), patch.object(guest.subprocess, "run", side_effect=search), \
                    patch.object(guest.subprocess, "Popen", side_effect=[tray, app]), \
                    patch.object(guest, "active", return_value={"runtimeId": "one"}), \
                    patch.object(guest, "continuous", return_value=nullcontext()), \
                    patch.object(guest, "prepare"), patch.object(guest, "disconnect"):
                args = SimpleNamespace(traffic_dir=root)
                if fault == "delayed":
                    guest.gui(ws, args, None, None, None)
                    self.assertEqual(["Connect", "Actions", "Hide window", "Actions", "Show window"], gestures)
                else:
                    with self.assertRaises(AssertionError):
                        guest.gui(ws, args, None, None, None)
                    self.assertEqual(["Connect"], gestures)
                    self.assertLess(now, 31)

    def test_failed_palette_retires_only_the_original_confirmed_proxy(self):
        for changed in ("", "mode", "location", "runtime", "owner", "unreserved", "unknown-quit"):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as work:
                ws = Workspace(Path(work) / "case", "/unused", "keyboard")
                ws.epoch = "controller"
                ws.installed_guest = changed != "unreserved"
                ws.state.mkdir()
                (ws.state / "frontend.port").touch()
                original = dict(runtimeRunning=True, runtimeId="one", activeLocationId="a", activeMode="proxy-only")
                current = {**original, **{"mode": dict(activeMode="vpn"), "location": dict(activeLocationId="b"),
                                          "runtime": dict(runtimeId="two")}.get(changed, {})}
                owner = {"pid": 65, "startTicks": 678}
                ws.retiring_owner = Mock(return_value=None if changed == "owner" else owner)
                ws.gone = Mock()
                ws.client = Mock(return_value=nullcontext(Mock()))
                calls = []

                def cli(*command):
                    if command == ("status",):
                        return dict(configurationRevision=4, data=current)
                    calls.append(command)
                    if changed == "unknown-quit":
                        raise TimeoutError()

                ws.cli = cli
                tray, app = Mock(), Mock(pid=45)
                app.wait.return_value = 0
                with patch.object(guest, "wait_window", side_effect=AssertionError("lost focus")), \
                        patch.object(guest.subprocess, "Popen", side_effect=[tray, app]), \
                        patch.object(guest, "continuous", return_value=nullcontext()), \
                        patch.object(guest, "prepare"), patch.object(guest, "active", return_value=original):
                    with self.assertRaises((AssertionError, TimeoutError)):
                        guest.gui(ws, SimpleNamespace(traffic_dir=ws.root), None, None, None)
                if changed == "unknown-quit":
                    self.assertTrue(ws.closing)
                    with self.assertRaises(AssertionError):
                        ws.shutdown()
                if not changed:
                    ws.gone.assert_called_once_with(owner)
                    app.wait.assert_called_once()
                else:
                    ws.gone.assert_not_called()
                expected = [("--if-revision", "4", "quit")] if changed in ("", "unknown-quit") else []
                self.assertEqual(expected, calls)
                tray.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
