#!/usr/bin/env python3
"""Fast terminal-driver checks. No installed application, display, or network required."""

from __future__ import annotations

from contextlib import contextmanager, ExitStack, nullcontext
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
import uuid

# Release hygiene also runs directly on native Windows and macOS workers.
# The Linux driver imports termios/fcntl and checks Linux procfs and pidfds.
if sys.platform != "linux":
    reason = "Linux TUI driver tests require Linux PTYs, procfs and pidfds"
    if __name__ == "__main__":
        print("SKIP", reason)
        sys.exit(0)
    raise unittest.SkipTest(reason)

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from linux_tui_acceptance import Workspace
from test_linux_tui_focus import GuiFocusTest
from test_linux_tui_live import LiveEvidenceTest
import linux_tui_guest as guest
from linux_tui_input import Pilot
import linux_tui_install as installer
from linux_tui_scenarios import compare_qr, credentials, extended, file_transfers, operations, preferences, subscriptions
from linux_tui_terminal import ENTER, END, Frame, Pty, Screen, SHELL, Span, Terminal


def paint(text, columns=120, rows=38):
    return (
        f"\033[1;1H\033[0;38;2;4;0;0m\033[2K│\033[1;{columns}H│"
        f"\033[1;3H\033[0;38;2;4;4;4m[Язык]"
        f"\033[4;10H\033[0;1;4;38;2;7;8;9m[ {text} ]"
        f"\033[{rows};1H\033[0;38;2;0;4;0m\033[2K│\033[{rows};{columns}H│"
    ).encode() + END


def modes(active):
    return "".join(f"\033[?{mode}{'h' if value == active else 'l'}" for mode, value in ENTER.items()).encode()


def dummy():
    """Inert peer to exercise the real PTY. No product actions are simulated."""
    import termios
    import tty

    saved = termios.tcgetattr(0)

    def send(name):
        os.write(1, paint(name, *os.get_terminal_size()))

    def expect(data):
        buf = b""
        while len(buf) < len(data):
            chunk = os.read(0, len(data) - len(buf))
            if not chunk:
                raise EOFError()
            buf += chunk
        if buf != data:
            raise ValueError()

    try:
        if os.tcgetpgrp(0) != os.getpgrp():
            raise RuntimeError("Terminal has no private foreground group")
        if "--suspend" in sys.argv:
            # util-linux script writes the quoted command (including the
            # printf format string) before its first byte of terminal data.
            header = "Script started [COMMAND=" + repr(SHELL) + "]\n"
            os.write(1, header.encode())
        tty.setraw(0)
        os.write(1, modes(True))
        send("Start")
        expect(b"\033[<0;11;4M\033[<0;11;4m")
        send("Clicked")
        expect(b"\033[<65;11;4M")
        send("Scrolled")
        expect(b"\t")
        send("Tabbed")
        expect(b"\032")
        termios.tcsetattr(0, termios.TCSANOW, saved)
        os.write(1, modes(False))
        if "--suspend" in sys.argv:
            os.kill(os.getpid(), signal.SIGSTOP)
        tty.setraw(0)
        os.write(1, modes(True))
        send("Resumed")
        expect(b"q")
    finally:
        os.write(1, modes(False))
        termios.tcsetattr(0, termios.TCSANOW, saved)


class Checked(Exception):
    """End a fixture after the decision under test."""


class ScenarioTest(unittest.TestCase):
    def test_tab_ignores_a_repaint_but_follows_a_scrolling_list_at_the_same_cell(self):
        def frame(label, progress=None):
            spans = [Span(3, 5, "[ " + label + " ]", True)]
            if progress:
                spans.extend((Span(3, 8, "▲", False), Span(14, 8, progress, False), Span(35, 8, "▼", False)))
            return Frame(64, 11, tuple(spans))

        for origin, shifted in ((None, None), ("1–4 / 8", "2–5 / 8")):
            with self.subTest(origin=origin):
                tty = Mock(frame=frame("Direct Domains · 0", origin))
                pilot = Pilot(tty, "keyboard", Mock())
                target = frame("Export", shifted)
                if not shifted:
                    target = Frame(64, 11, (Span(3, 6, "[ Export ]", True),))

                def wait(predicate, *_args, **_kwargs):
                    self.assertFalse(predicate(frame("Direct Domains · 1", origin)))
                    self.assertTrue(predicate(target))
                    tty.frame = target

                tty.wait.side_effect = wait
                self.assertEqual(target.focus, pilot.focus("Export"))
                tty.driver.key.assert_called_once_with("Tab")

    def test_custom_interval_steps_require_the_updated_field_after_each_action(self):
        with tempfile.TemporaryDirectory() as work:
            ws, pilot = Mock(files=Path(work)), Mock()
            ws.client.return_value = nullcontext(pilot)
            initial = {"validation.batch-size": 7, "validation.retry-count": 2,
                       "validation.subscription-refresh-concurrency": 4, "validation.active-verification-window-size": 3}
            ws.data.side_effect = [initial, {"validation.batch-size": 8, "validation.retry-count": 1}]
            hours = {"−24:00": "0.08333333333333333", "+1:00": "1.0833333333333333", "+0:01": "1.1"}
            steps = []

            def action(target, expected):
                if target not in hours:
                    return
                steps.append(target)
                # The renderer uses two spaces before the value. Only a field, not help text, counts.
                def matches(text):
                    frame = Frame(120, 38, (Span(3, 4, text, False),))
                    return expected(frame) if callable(expected) else frame.has(expected)
                label = "Custom interval (hours)  " + hours[target]
                self.assertTrue(matches("[ " + label + " ]"))
                self.assertFalse(matches(label))
                self.assertFalse(matches("[ Custom interval (hours)  3.0 ]"))
                if target == "+0:01":
                    raise Checked()

            pilot.act.side_effect = action
            with self.assertRaises(Checked):
                preferences(ws)
            self.assertEqual(list(hours), steps)

    def test_modal_help_needs_no_command_palette_shortcut(self):
        help_frame = Frame(120, 38, (Span(3, 5, "Custom DNS", False), Span(3, 6, "q / Ctrl+C", False)))
        tty = Mock(frame=help_frame)
        pilot = Pilot(tty, "keyboard", Mock())
        tty.wait.side_effect = lambda predicate, *_args, **_kwargs: self.assertTrue(predicate(help_frame))
        pilot.help("Custom DNS")
        tty.driver.key.assert_called_once_with("question")
        with self.assertRaises(AssertionError):
            pilot.help("Unrelated dialog")

    def test_input_methods_cannot_fallback_or_type_without_a_caret(self):
        frame = Frame(120, 38, (Span(3, 5, "[ Label ]", True),))
        tty = Mock(frame=frame)
        keyboard, mouse, mixed = [Pilot(tty, mode, Mock()) for mode in ("keyboard", "mouse", "mixed")]
        with self.assertRaises(AssertionError):
            mouse.key("Tab")
        with self.assertRaises(AssertionError):
            keyboard.point((3, 5))
        with self.assertRaises(AssertionError):
            mouse.text("Label", "text")
        tty.driver.text.assert_not_called()
        mixed.act("Label")
        with self.assertRaises(AssertionError):
            mixed.verify()
        mixed.act("Label")
        mixed.verify()
        self.assertEqual({"keys": 1, "mouse": 1}, mixed.counts)

    @patch("linux_tui_scenarios.socket.socket")
    def test_status_acknowledgement_and_cancelled_result_identity(self, socket):
        gate = socket.return_value.__enter__.return_value
        gate.getsockname.return_value = ("127.0.0.1", 1234)
        peer = MagicMock()
        peer.recv.return_value = b"\x16\x03"
        gate.accept.return_value = (peer, None)
        ws, viewer = Mock(), Mock()
        ws.client.side_effect = lambda: nullcontext(viewer)
        ws.cli.return_value = {"operationId": "original", "data": {}}
        ws.data.return_value = {"operations": [{"operation": "subscriptions.refresh", "completedUnits": 0,
                                                "totalUnits": 1, "id": "original", "cancellable": True, "final": False}]}

        def action(label, expected=None, **kwargs):
            if label != "Status":
                return
            def accepts(notice):
                spans = (Span(3, 2, notice, False), Span(3, 5, "In progress", False))
                frame = Frame(120, 38, spans)
                return expected(frame) if callable(expected) else frame.has(expected)
            self.assertFalse(accepts("In progress"))
            self.assertFalse(accepts("In progress  different"))
            self.assertTrue(accepts("In progress  original"))

        viewer.act.side_effect = action
        operations(ws)
        ws.cli.assert_called_once_with("operations", "wait", "original", code="CANCELLED", rc=130)
        ws.cli.return_value = {"operationId": "different", "data": {"id": "original"}}
        with self.assertRaisesRegex(AssertionError, "Cancellation lost identity"):
            operations(ws)

    @patch("linux_tui_scenarios.subprocess.run")
    def test_credentials_replace_key_in_dirty_editor_before_save(self, generate):
        self.assertIn(credentials, extended)
        with tempfile.TemporaryDirectory() as work:
            ws, p = Mock(files=Path(work), state=Path(work)), Mock()
            ws.client.return_value = nullcontext(p)
            ws.data.side_effect = [{"present": False}, {"present": True}, {"present": True}]
            initial = {"ssh.host": "", "ssh.user": "", "ssh.host-keys": [], "ssh.enabled": False}
            saved = {**initial, "ssh.host": "127.0.0.1", "ssh.user": "fixture", "ssh.host-keys": ["ssh-ed25519 test"]}
            ws.cli.side_effect = [{"configurationRevision": index, "data": data}
                                  for index, data in enumerate((initial, initial, saved), start=1)]
            private = ws.state / "credentials/home-ssh-private-key"
            private.parent.mkdir()
            private.touch(mode=0o600)
            selected = []

            def fixture(command, **kwargs):
                path = Path(command[-1])
                path.touch(mode=0o600)
                path.write_bytes(b"fixture\n" + path.name.encode().hex().encode() + b"\nend\n")
                path.with_suffix(".pub").write_text("ssh-ed25519 test")

            def frame(*labels):
                return Frame(120, 38, tuple(Span(3, row, label, False) for row, label in enumerate(labels, 1)))

            def action(label, expected=None, **kwargs):
                if label in ("fixture key", "replacement key"):
                    selected.append(label)
                    private.write_bytes((ws.files / label).read_bytes())
                if label == "Confirm" and len(selected) == 2:
                    self.assertEqual(3, p.text.call_count)
                    self.assertFalse(expected(frame("Completed")))
                    self.assertFalse(expected(frame("Completed", "[ Save ]")))
                    self.assertTrue(expected(frame("Completed", "[ SSH host  127.0.0.1 ]", "[ SSH user  fixture ]",
                                                   "[ Pinned SSH host key  •••••••• ]", "[ Save ]")))
                if label == "Save":
                    self.assertEqual(["fixture key", "replacement key"], selected)
                    with self.assertRaisesRegex(AssertionError, "invalidated the SSH draft"):
                        expected(frame("This view is out of date. Reopen it before continuing."))
                    self.assertTrue(expected(frame("Completed")))
                if label == "Export Diagnostics":
                    raise Checked

            generate.side_effect = fixture
            p.act.side_effect = action
            with self.assertRaises(Checked):
                credentials(ws)
            self.assertEqual([("settings", "show")] * 3, [call.args for call in ws.cli.call_args_list])

    def test_document_comparison_allows_a_new_timestamp_only(self):
        with tempfile.TemporaryDirectory() as work:
            ws = Mock(files=Path(work))
            p = Mock()
            tui = {"type": "vpn_control_locations", "version": 1,
                   "exported_at": "2026-12-27T17:46:06.114Z", "locations": [{"remarks": "Tokyo"}]}
            for name in ("locations.json", "CLI export.json"):
                (ws.files / name).touch(mode=0o600)
            (ws.files / "locations.json").write_text(json.dumps(tui))
            cli = {**tui, "exported_at": "2026-12-27T17:46:06.415Z"}
            for change in ({}, {"version": 2}, {"locations": []}, {"exported_at": "invalid"}):
                with self.subTest(change=change):
                    (ws.files / "CLI export.json").write_text(json.dumps({**cli, **change}))
                    with self.assertRaises(AssertionError if change else Checked):
                        file_transfers(ws, p, "locations", Mock(side_effect=Checked), Mock())

    def test_qr_comparison_needs_fresh_owner_restoration_and_matching_products(self):
        def result(revision, source):
            return {"configurationRevision": revision, "data": {"source": source}}

        for fault in ("same owner", "lost restart", "no restore", "no edit", None):
            with self.subTest(fault=fault):
                ws, p = Mock(), Mock()
                ws.guard.side_effect = ["old", "old" if fault == "same owner" else "new"]
                ws.client.return_value = nullcontext(p)
                ws.disconnected.return_value = 7
                ws.cli.side_effect = [
                    result(7, "old" if fault == "lost restart" else "qr"),
                    result(8, None), result(8, "qr" if fault == "no restore" else "old"),
                    result(9, None), result(9, "old" if fault == "no edit" else "qr"),
                ]
                with self.assertRaises(AssertionError) if fault else nullcontext():
                    compare_qr(ws, "subscriptions", "id", "source.txt", "scan.png",
                               result(20, "old"), result(21, "qr"), tab=2, selected="Trial")
                ws.shutdown.assert_called_once_with()
                updates = [call.args for call in ws.cli.call_args_list if "update" in call.args]
                expected = [("--if-revision", "7", "subscriptions", "update", "id", "--input", "source.txt"),
                            ("--if-revision", "8", "subscriptions", "update", "id", "--qr-image", "scan.png")]
                count = {"same owner": 0, "lost restart": 0, "no restore": 1}.get(fault, 2)
                self.assertEqual(expected[:count], updates)

    @patch("linux_tui_scenarios.socket.socket")
    @patch("linux_tui_scenarios.subscribe")
    def test_source_actions_use_the_open_subscription_button(self, subscribe, socket):
        socket.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 1234)
        detail = Frame(120, 38, (Span(3, 5, "[ Use this source ]", True),
                                 Span(3, 6, "[ Refresh subscription ]", False)))
        for scenario, name in ((subscriptions, "Trial"), (operations, "Stalled")):
            with self.subTest(scenario=scenario.__name__):
                ws, p = Mock(), Mock()
                ws.client.return_value = nullcontext(p)
                ws.data.side_effect = [{"subscriptions": [{"id": "one", "name": name}]},
                                       {"subscriptionId": "__all_subscriptions__"}]

                def action(target, expected, **kwargs):
                    if target == "All subscriptions":
                        return
                    if isinstance(target, str):
                        self.assertEqual(detail.focus, detail.find(target))
                        raise Checked()
                    self.assertTrue(target.search(name + " · 0 locations"))
                    self.assertTrue(expected(detail))

                p.act.side_effect = action
                with self.assertRaises(Checked):
                    scenario(ws)

    def test_merged_selection_exercises_multiple_distinct_sources(self):
        p = Mock()
        ws = Mock()
        ws.client.return_value = nullcontext(p)
        ws.data.return_value = {"subscriptions": [{"id": "one", "name": "Trial"}]}
        urls = []
        p.text.side_effect = lambda field, value, **kw: urls.append(value) if field == "Subscription URL" else None

        def action(target, *args, **kw):
            if target == "All subscriptions":
                raise Checked()

        p.act.side_effect = action
        with self.assertRaises(Checked):
            subscriptions(ws)
        self.assertEqual(2, len(set(urls)))


@contextmanager
def inert_owner(ws, *args):
    """Keep a private process available until its stdin reaches EOF."""
    command = [sys.executable, "-IB", "-c", "import os; os.write(1, b'R'); os.read(0, 1)", *args]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True) as child:
        # Publish this test endpoint only after the child has entered its
        # own program. An immediate /proc/PID/cmdline read can be empty.
        if not select.select([child.stdout], [], [], 5)[0] or child.stdout.read(1) != b"R":
            raise AssertionError("Guest fixture controller did not start")
        row = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()
        owner = dict(pid=child.pid, uid=os.getuid(), startTicks=int(row[19]))
        ws.epoch = str(uuid.uuid4())
        ws.endpoint.touch(mode=0o600)
        ws.endpoint.write_text(json.dumps(dict(controllerId=ws.epoch, linuxAuthorizationOwner=owner)))
        yield child, owner


class GuestTest(unittest.TestCase):
    """Offline checks for the native guest's admission and evidence boundaries."""

    def setUp(self):
        self.boot = str(uuid.uuid4())
        self.args = SimpleNamespace(tier="guest", guest_case="install", guest_boot_id=self.boot,
                                    evidence=Path("evidence"), cases=None, allow_install=True,
                                    terminal="pty", method="keyboard", update_stage=installer.STAGE / "ubuntu-update",
                                    target_version="2.4.0", target_sha256="b" * 64)

    def test_guest_waits_for_exact_controller_reaping_after_endpoint_removal(self):
        # A pidfd already reports exit while /proc/PID/comm can still
        # reject the next guest pass. Leave this private child unreaped
        # until the first wait after the simulated pinned quit reply.
        with tempfile.TemporaryDirectory() as work:
            ws = Workspace(Path(work) / "case", sys.executable, "keyboard")
            ws.state.mkdir()
            with inert_owner(ws, *ws.command[1:], "serve") as (child, _):
                proc = Path("/proc") / str(child.pid)

                def invoke(*args):
                    self.assertEqual(("--json", "--controller-id", ws.epoch), args[:3])
                    if args[-1] == "quit":
                        self.assertEqual(("--if-revision", "3", "quit"), args[3:])
                        ws.endpoint.unlink()
                        child.stdin.close()
                        fd = os.pidfd_open(child.pid)
                        try:
                            self.assertTrue(select.select([fd], [], [], 5)[0])
                        finally:
                            os.close(fd)
                        self.assertEqual("Z", (proc / "stat").read_text().rsplit(")", 1)[1].split()[0])
                    else:
                        self.assertEqual(("status",), args[3:])
                    reply = dict(schemaVersion=1, controllerId=ws.epoch, configurationRevision=3, ok=True,
                                 final=True, requestId="test", code="OK", data=dict(runtimeRunning=False))
                    return SimpleNamespace(stdout=json.dumps(reply), stderr=b"", returncode=0)

                ws.invoke = Mock(side_effect=invoke)
                args = SimpleNamespace(guest_case="autostart", guest_boot_id=self.boot)
                with patch.object(guest, "admit"), patch.object(guest, "autostart"), \
                        patch("linux_tui_acceptance.time", wraps=time) as clock:
                    clock.sleep.side_effect = lambda _: child.wait(timeout=2)
                    ws.run("pty", guest.scenario(args))
                self.assertFalse(proc.exists(), "Closed was reported while the original controller remained a zombie")
                self.assertEqual(2, ws.invoke.call_count)
                self.assertIsNone(ws.epoch)

    def test_guest_observes_only_the_controller_for_the_current_epoch(self):
        with tempfile.TemporaryDirectory() as work:
            ws = Workspace(Path(work) / "case", sys.executable, "keyboard")
            ws.installed_guest = True
            ws.state.mkdir()
            with inert_owner(ws, *ws.command[1:]) as (gui, original):
                self.assertEqual(original, ws.retiring_owner())
                with inert_owner(ws, *ws.command[1:], "serve") as (service, replacement):
                    self.assertEqual(replacement, ws.retiring_owner())
                    self.assertIsNone(gui.poll())
                    self.assertIsNone(service.poll())

    def test_guest_observes_replacement_only_after_child_startup(self):
        # The PID already exists, but the eventual --state-dir is not yet
        # visible through /proc. Keep the PID and start ticks across exec.
        launch = subprocess.Popen

        def delayed(command, **kwargs):
            script = f"import os,time; time.sleep(0.1); os.execv({command[0]!r}, {command!r})"
            return launch([sys.executable, "-IBS", "-c", script], **kwargs)

        with tempfile.TemporaryDirectory() as work:
            ws = Workspace(Path(work) / "case", sys.executable, "keyboard")
            ws.installed_guest = True
            ws.state.mkdir()
            with inert_owner(ws, *ws.command[1:]) as (gui, original):
                self.assertEqual(original, ws.retiring_owner())
                with patch.object(subprocess, "Popen", side_effect=delayed), \
                        inert_owner(ws, *ws.command[1:], "serve") as (service, replacement):
                    self.assertEqual(replacement, ws.retiring_owner())
                    self.assertIsNone(gui.poll())
                    self.assertIsNone(service.poll())

    def test_guest_shutdown_rejects_stale_identity_and_never_replays_on_timeout(self):
        with tempfile.TemporaryDirectory() as work:
            ws = Workspace(Path(work) / "case", sys.executable, "keyboard")
            ws.installed_guest = True
            ws.epoch = str(uuid.uuid4())
            ws.state.mkdir()
            ws.endpoint.touch(mode=0o600)
            ws.endpoint.write_text(json.dumps(dict(controllerId=ws.epoch)))
            self.assertIsNone(ws.retiring_owner())  # Earlier endpoint without an actor identity.
            ws.disconnected = Mock(return_value=3)
            ws.cli = Mock(side_effect=lambda *args: ws.endpoint.unlink())
            with inert_owner(ws, "--headless-controller", *ws.command[1:]) as (child, owner):
                descriptor = dict(controllerId=ws.epoch, linuxAuthorizationOwner=owner)
                for bad in (dict(uid=os.getuid() + 1), dict(startTicks=owner["startTicks"] + 1), dict(pid=True)):
                    ws.endpoint.write_text(json.dumps(dict(descriptor, linuxAuthorizationOwner=dict(owner, **bad))))
                    with self.assertRaisesRegex(AssertionError, "controller process"):
                        ws.shutdown()
                ws.endpoint.write_text(json.dumps(dict(descriptor, controllerId="other")))
                with self.assertRaisesRegex(AssertionError, "Controller identity"):
                    ws.shutdown()
                ws.endpoint.write_text(json.dumps(descriptor))
                for key, wrong in (("state", Path(work) / "unrelated"), ("command", ["/bin/cat"])):
                    with patch.object(ws, key, wrong), self.assertRaisesRegex(AssertionError, "generation"):
                        ws.shutdown()
                ws.cli.assert_not_called()
                with patch("linux_tui_acceptance.time.monotonic", side_effect=[0, 21]), \
                        self.assertRaisesRegex(AssertionError, "Unresolved"):
                    ws.shutdown()
                self.assertIsNone(child.poll())
                with self.assertRaisesRegex(AssertionError, "reconciliation"):
                    ws.shutdown()
                ws.cli.assert_called_once_with("--if-revision", "3", "quit")

    def test_install_is_explicit_and_never_part_of_a_matrix(self):
        guest.validate_options(self.args)
        for field, value in (("allow_install", False), ("guest_case", "update"), ("guest_case", "runtime"),
                             ("tier", "full"), ("cases", ["locations"]), ("method", "all"), ("terminal", "xterm"),
                             ("guest_boot_id", ""), ("evidence", None), ("target_sha256", "invalid")):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                guest.validate_options(SimpleNamespace(**{**vars(self.args), field: value}))

    @patch("linux_tui_guest.util")
    @patch("linux_tui_guest.pwd.getpwuid")
    @patch("linux_tui_guest.os.geteuid")
    @patch("linux_tui_guest.os.getuid")
    @patch("linux_tui_guest.Path.read_text")
    def test_no_execution_on_another_boot_account_or_host(self, boot, uid, euid, account, util):
        boot.return_value = str(uuid.uuid4())
        with self.assertRaisesRegex(AssertionError, "boot"):
            guest.admit(guest.PUBLIC, self.boot)
        uid.assert_not_called()
        boot.return_value = self.boot
        uid.return_value = euid.return_value = 0
        with self.assertRaisesRegex(AssertionError, "unprivileged"):
            guest.admit(guest.PUBLIC, self.boot)
        uid.return_value = euid.return_value = 1001
        account.return_value.pw_name = "ordinary"
        with self.assertRaisesRegex(AssertionError, "unprivileged"):
            guest.admit(guest.PUBLIC, self.boot)
        util.assert_not_called()
        account.return_value.pw_name = "vpnfixture"
        util.return_value = b"none"
        with self.assertRaisesRegex(AssertionError, "KVM"):
            guest.admit(guest.PUBLIC, self.boot)

    def test_fixture_override_cannot_select_an_external_service(self):
        args = SimpleNamespace(location_file=None, validation_url=None, subscription_url=None)
        self.assertEqual("socks://127.0.0.1:28081#A", guest.fixture_args(args)[2])
        for field in ("subscription_url", "validation_url"):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                guest.fixture_args(SimpleNamespace(**{**vars(args), field: "https://example.invalid/"}))
        with tempfile.TemporaryDirectory() as work:
            args.location_file = Path(work) / "location"
            args.location_file.write_text("socks://127.0.0.1:28081#A\nsocks://example.invalid:1")
            with self.assertRaises(AssertionError):
                guest.fixture_args(args)

    def test_runtime_requires_uninterrupted_correlated_egress(self):
        samples, arrivals = [], []
        for number in range(3):
            start = number * 1_000_000_000
            token = str(number) * 32
            samples.append((start, start + 10, token))
            path = "/traffic/" + token
            arrivals.append(dict(path=path, via="A", method="GET", host="198.51.100.42", port=28443, t=start + 2,
                                 sha256=hashlib.sha256(f"vpn-control-A {path}\n".encode()).hexdigest()))
        guest.validate_traffic(samples, arrivals)
        for bad in (arrivals[1:], [*arrivals, arrivals[0]],
                    *[[{**arrivals[0], **override}, *arrivals[1:]]
                      for override in (dict(t=-1), dict(via="B"), dict(port=80), dict(sha256="wrong"))]):
            with self.assertRaises(AssertionError):
                guest.validate_traffic(samples, bad)
        with self.assertRaises(AssertionError):
            guest.validate_traffic(samples + samples, arrivals)
        with self.assertRaises(AssertionError):
            guest.validate_traffic([samples[0], samples[1], (6_000_000_000, 6_000_000_010, samples[2][2])],
                                   [*arrivals[:2], {**arrivals[2], "t": 6_000_000_001}])

    def test_admission_survives_evidence_change_and_unknown_handoff_never_quits(self):
        with tempfile.TemporaryDirectory() as work:
            home = Path(work)
            installer.reserve(home, self.boot, home / "first")
            with self.assertRaises(FileExistsError):
                installer.reserve(home, self.boot, home / "second")
            ws = Workspace(home / "test", guest.PUBLIC, "keyboard")
            ws.shutdown = Mock()

            def lost(current):
                current.closing = True
                raise TimeoutError()

            with self.assertRaises(TimeoutError):
                ws.run("pty", lost)
            ws.shutdown.assert_not_called()

    def test_update_recheck_waits_for_dismissal_after_the_download_cancels(self):
        # The owner cancels the IO, waits for the job, then dismisses the
        # checked asset. The first idle frame can still show its controls.
        frames = [
            Frame(120, 38, (Span(3, 3, "Operation cancelled", False),
                Span(3, 7, "[ Check for updates ]", True), Span(3, 8, "[ Download update ]", False),
                Span(3, 9, "[ Dismiss update ]", False))),
            Frame(120, 38, (Span(3, 3, "Completed", False), Span(3, 5, "[ Check for updates ]", True))),
        ]
        pilot = SimpleNamespace()

        def act(label, expected, **kwargs):
            if label == "Cancel":
                pilot.frame = next(frame for frame in frames if expected(frame))

        pilot.act = act
        ws = Mock(epoch=self.boot)
        asset = dict(sizeBytes=157777736, displayVersion="2.4.0")
        ws.data.side_effect = [
            dict(phase="downloading", availableVersion="2.4.0", downloadedBytes=1024, installations=[], totalBytes=asset["sizeBytes"]),
            dict(operations=[dict(id="download", controllerId=self.boot, operation="updates.download",
                                  phase="running", final=False, cancellable=True)]),
            dict(phase="idle", installations=[]),
        ]
        ws.cli.return_value = dict(operationId="download")
        with tempfile.TemporaryDirectory() as work, patch.object(installer, "JOBS", Path(work) / "jobs"):
            ws.state = Path(work)
            installer.cancel_transfer(ws, pilot, asset)
        self.assertEqual((4, 5), pilot.frame.find("Check for updates").point)
        ws.cli.assert_called_once_with("operations", "wait", "download", code="CANCELLED", rc=130)

    def test_installer_requires_scoped_same_source_and_pinned_target(self):
        source = "e" * 64
        intent = dict(profile="package-update", distribution="ubuntu", guestRole="ubuntu-update",
                      correlationId=self.boot, sourceSha="a" * 40, sourceFingerprint=source,
                      fixtureReceiptArtifactId="sha256-" + "c" * 64, targetSha256=self.args.target_sha256,
                      targetVersion=self.args.target_version)
        derived = dict(scope="deb-only", sourceSha=intent["sourceSha"],
                       derivedFromArtifactId=intent["fixtureReceiptArtifactId"])
        builds = []
        for name, sha, version in (("base", "a" * 64, "2.3.19"), ("target", "b" * 64, "2.4.0")):
            asset = dict(packageType="deb", platform="linux", fileName=name + ".deb",
                         displayVersion=version, sha256=sha, sizeBytes=123)
            derived[name + "PackageArtifactId"] = "sha256-" + sha
            builds.append(dict(label=name, codeFingerprint="d" * 64, sourceFingerprint=source,
                               version=version, assets=[asset]))
        manifest = {"assets": builds[1]["assets"]}
        receipt = dict(schemaVersion=1, testOnly=True, productionTrustChanged=False, sourceFingerprint=source,
                       derivedFrom=derived, builds=builds, manifest=manifest)
        fixture = dict(port=12345, sourceFingerprint=source,
                       manifestSha256=hashlib.sha256(json.dumps(manifest, separators=(",", ":")).encode()).hexdigest())
        installer.verify_pair(self.args, intent, receipt, fixture)
        for node, change in ((intent, dict(profile="arch-rollback")), (fixture, dict(port=80)),
                             (fixture, dict(manifestSha256="e" * 64)), (receipt, dict(testOnly=False)),
                             (receipt, dict(productionTrustChanged=True)), (builds[0], dict(codeFingerprint="f" * 64)),
                             (derived, dict(sourceSha="b" * 40)), (intent, dict(targetSha256="0" * 64))):
            with self.subTest(change=change), patch.dict(node, change), self.assertRaises(AssertionError):
                installer.verify_pair(self.args, intent, receipt, fixture)

    def test_correlated_pending_install_is_required_before_prompt(self):
        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            original = {key: str(uuid.uuid4()) for key in ("controllerId", "requestId", "operationId", "jobId")}
            original.update(workspaceKey=hashlib.sha256(str(state).encode()).hexdigest(), version=1)
            journal = state / ".install-correlation-test.json"
            journal.touch(mode=0o600)
            journal.write_text(json.dumps(original))
            row = dict(originControllerId=original["controllerId"], originRequestId=original["requestId"],
                       operationId=original["operationId"], jobId=original["jobId"], final=False)
            ws = Mock(state=state, epoch=original["controllerId"])
            ws.data.return_value = {"installations": [row]}
            self.assertEqual(original, installer.binding(ws))
            for key in row:
                with self.subTest(key=key), patch.dict(row, {key: True if key == "final" else str(uuid.uuid4())}), \
                        self.assertRaises(AssertionError):
                    installer.binding(ws)
            other = {**original, "workspaceKey": "0" * 64}
            journal.write_text(json.dumps(other))
            with self.assertRaises(AssertionError):
                installer.binding(ws)


class TerminalTest(unittest.TestCase):
    def test_recorder_rejects_mismatched_and_exited_processes(self):
        from linux_tui_xterm import Recorder

        with tempfile.TemporaryDirectory() as work, patch("linux_tui_xterm.signal.pidfd_send_signal") as send:
            root = Path(work)
            parent = Mock(pid=os.getpid())
            parent.poll.return_value = None
            command = ["/bin/cat"]
            with subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  start_new_session=True) as child:
                marker = root / "recorder"
                marker.write_text(str(child.pid))
                with self.assertRaisesRegex(AssertionError, "parent"):
                    Recorder(Mock(pid=0), marker, command, root)
                for args, cwd in ((command, root.parent), (["/bin/sh"], root), ([*command, "other"], root)):
                    with self.assertRaisesRegex(AssertionError, "identity"):
                        Recorder(parent, marker, args, cwd)
                changed = Recorder(parent, marker, command, root)
                changed.command = [*command, "different"]
                with self.assertRaisesRegex(AssertionError, "identity"):
                    changed.close()
                self.assertIsNone(child.poll())
                original = Recorder(parent, marker, command, root)
                child.stdin.close()
                child.wait(timeout=3)
                original.close()
                send.assert_not_called()

    def test_failed_xterm_releases_private_recorder_and_foreground(self):
        from linux_tui_xterm import Xterm

        # Stand in for the display only. Retain the real recorder, nested
        # PTY, waiting shell and a foreground program that never reads keys.
        foreground = """
import os, signal, time
def detached(signum, frame):
    with open('detached', 'x') as out:
        print(signum, file=out)
    os._exit(0)
signal.signal(signal.SIGHUP, detached)
with open('foreground', 'x') as out:
    print(os.getpid(), os.getppid(), os.tcgetpgrp(0), file=out)
time.sleep(20)
"""
        with tempfile.TemporaryDirectory() as work, ExitStack() as display, ExitStack() as children:
            root = Path(work)
            master, slave = os.openpty()
            display.callback(os.close, master)
            display.callback(os.close, slave)
            env = dict(PATH=os.environ["PATH"], HOME=work, LC_ALL="C.UTF-8", TERM="xterm-256color", SHELL="/bin/sh")
            popen = subprocess.Popen
            outer = Mock(pid=os.getpid())
            outer.poll.return_value = None
            outer.terminate.side_effect = display.close

            def launch(argv, **kwargs):
                self.assertEqual("xterm", argv[0])
                recorder = popen(argv[argv.index("-e") + 1:], cwd=root, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, start_new_session=True)
                children.callback(recorder.wait, timeout=7)
                children.callback(recorder.terminate)
                outer.recorder = recorder
                return outer

            native = [sys.executable, "-IB", "-c", foreground]
            with patch("linux_tui_xterm.subprocess.Popen", side_effect=launch), \
                    patch.object(Xterm, "xdo", side_effect=["1", "WIDTH=720\nHEIGHT=456"]):
                with self.assertRaises(Checked):
                    with Terminal(Xterm, native, root, env, root / "client"):
                        until = time.monotonic() + 5
                        while not (root / "foreground").exists() or not (root / "foreground").stat().st_size:
                            self.assertLess(time.monotonic(), until)
                            time.sleep(.01)
                        app, shell, group = map(int, (root / "foreground").read_text().split())
                        self.assertEqual(group, shell)
                        self.assertEqual(int((root / "client/app").read_text()), app)
                        actors = [os.pidfd_open(pid) for pid in (app, shell, outer.recorder.pid)]
                        for fd in actors:
                            children.callback(os.close, fd)
                        raise Checked()
            self.assertEqual(len(actors), len(select.select(actors, [], [], .5)[0]),
                             "Lost the display but left the foreground client, shell or recorder running")
            self.assertEqual(signal.SIGHUP, int((root / "detached").read_text()))

    def test_fragmented_complete_paints_and_real_focus(self):
        screen = Screen()
        data = modes(True) + paint("▲ 東京") + paint("● ☑ Option")
        for char in data[:-1]:
            screen.feed(bytes([char]))
        self.assertEqual(1, screen.generation)
        self.assertEqual((11, 4), screen.frame.find("▲ 東京").point)
        self.assertFalse(screen.frame.find("Язык").focused)
        screen.feed(data[-1:])
        screen.verify_modes(True)
        self.assertEqual("Option", screen.frame.focus.label)
        self.assertTrue(screen.frame.selected("Option"))
        self.assertIsNone(screen.frame.find("▲ 東京"))
        self.assertEqual((120, 38), (screen.frame.columns, screen.frame.rows))
        with self.assertRaises(AssertionError):
            screen.verify_modes(False)

    def test_malformed_or_sensitive_frame_never_promoted(self):
        for text in ("plain\033]title\007", "private"):
            screen = Screen()
            screen.masked.add("private")
            with self.assertRaises(AssertionError):
                screen.feed(paint(text))
            self.assertEqual(Frame(0, 0, ()), screen.frame)

    def exercise(self, native=False, evidence=None):
        with (nullcontext(evidence) if evidence else tempfile.TemporaryDirectory()) as work:
            root = Path(work)
            env = dict(PATH=os.environ["PATH"], HOME=work, LC_ALL="C.UTF-8", TERM="xterm-256color")
            command = [sys.executable, "-B", str(Path(__file__).resolve()), "--dummy"]
            if native:
                from linux_tui_xterm import display, Xterm
                context, backend = display(root, env), Xterm
            else:
                command.append("--suspend")
                context, backend = nullcontext(env), Pty
            with context as isolated, Terminal(backend, command, root, isolated, root / "client") as tty:
                tty.start(lambda frame: frame.has("Start"))
                tty.driver.mouse(*tty.frame.find("Start").point, 1, 1)
                tty.wait(lambda frame: frame.has("Clicked"), "left click")
                tty.driver.mouse(*tty.frame.find("Clicked").point, 5, 1)
                tty.wait(lambda frame: frame.has("Scrolled"), "wheel")
                tty.driver.resize(74, 19)
                tty.driver.key("Tab")
                tty.wait(lambda frame: frame.has("Tabbed"), "keyboard after resize")
                self.assertEqual((74, 19), (tty.frame.columns, tty.frame.rows))
                if native:
                    tty.driver.key("ctrl+z")
                else:
                    tty.suspend()
                tty.wait(lambda frame: frame.has("Resumed"), "resume")
                tty.driver.key("q")
                tty.finish()

    def test_pty(self):
        self.exercise()


if __name__ == "__main__":
    if "--dummy" in sys.argv:
        dummy()
    elif "--xterm" in sys.argv:
        TerminalTest().exercise(native=True, evidence=sys.argv[2] if len(sys.argv) == 3 else None)
    else:
        unittest.main()
