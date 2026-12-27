#!/usr/bin/env python3
"""Fast terminal-driver checks. No installed application, display, or network required."""

from __future__ import annotations

from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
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
import linux_tui_guest as guest
from linux_tui_input import Pilot
import linux_tui_install as installer
from linux_tui_scenarios import file_transfers, operations, subscriptions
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
        ws.data.return_value = {"operations": [{"operation": "subscriptions.refresh",
                                                "id": "original", "cancellable": True, "final": False}]}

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


class GuestTest(unittest.TestCase):
    """Offline checks for the native guest's admission and evidence boundaries."""

    def setUp(self):
        self.boot = str(uuid.uuid4())
        self.args = SimpleNamespace(tier="guest", guest_case="install", guest_boot_id=self.boot,
                                    evidence=Path("evidence"), cases=None, allow_install=True,
                                    terminal="pty", method="keyboard", update_stage=installer.STAGE / "ubuntu-update",
                                    target_version="2.4.0", target_sha256="b" * 64)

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
