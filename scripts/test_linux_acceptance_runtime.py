"""Fast checks for runtime receipt, continuity and validation probe oracles."""
import copy
from contextlib import nullcontext
import json
from pathlib import Path, PurePosixPath
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts/integration"), str(ROOT / "agent_tools")]
import linux_acceptance_runtime_cases as cases
import linux_acceptance_runtime_contract as runtime
import linux_acceptance_runtime_gui as gui
import linux_acceptance_runtime_service as service
import linux_acceptance_tray as tray
from linux_acceptance_runtime_search import validate_custom
from linux_acceptance_desktop_session import sha


def uid():
    return str(uuid.uuid4())


def request(case):
    return dict(schemaVersion=1, caseId=case, route="direct", family="deb", correlationId=uid(),
                deploymentId=uid(), bootId=uid(), baseSha256="a" * 64, targetSha256="b" * 64,
                runtimeSha256="c" * 64, sourceSha="d" * 40)


def receipt(req, phase):
    before = phase == "before-reboot"
    flags = {"registration", "intent", "package"} if before else set(runtime.FLAGS[req["caseId"]]) | {"package", "quiet"}
    facts = dict.fromkeys(flags, True)
    none = req["caseId"] == "O01" or (req["caseId"] == "O16" and phase == "after-reboot")
    facts.update(epochs=[] if none else [uid()], journalSha256="e" * 64, processCount=7)
    return dict(req, observations=facts, phase=phase, status="reboot_required" if before else "passed",
                observedBootId=uid() if phase == "after-reboot" else req["bootId"], evidenceSha256="f" * 64)


def generation(mode, location, serial, **pending):
    status = dict(runtimeRunning=True, runtimeId=str(serial), configuredMode=mode,
                  activeMode=mode, activeLocationId=location, selectedLocationId=location,
                  restartRequired=False)
    status.update(pending)
    return status, (serial, 1000), "config-" + str(serial), [4000]


class InteractionTests(unittest.TestCase):
    def test_mode_changes_cannot_switch_early_in_either_direction(self):
        for early in (None, "vpn", "proxy-only"):
            with self.subTest(early=early):
                session = object.__new__(cases.RuntimeCases)
                current = generation("proxy-only", "B", 1)
                mode = "proxy-only"

                def command(*args):
                    nonlocal mode, current
                    if args[0] == "settings":
                        mode = args[-1]
                    if args[0] == "restart" or mode == early:
                        current = generation(mode, current[0]["activeLocationId"], current[1][0] + 1)
                    current[0].update(configuredMode=mode, restartRequired=mode != current[0]["activeMode"])

                def selection(kind, first, second):
                    nonlocal current
                    current = generation(mode, second, current[1][0] + 1)
                    return copy.deepcopy(current)

                session.call = Mock(side_effect=command)
                session.selection = selection
                session.status = lambda active: current[0].copy()
                session.generation = lambda *args: copy.deepcopy(current)
                session.probe = Mock()
                session.offline = Mock()
                if early:
                    with self.assertRaises(AssertionError):
                        session.C14()
                else:
                    session.C14()
                    self.assertEqual(sum(c.args == ("restart",) for c in session.call.call_args_list), 2)

    def test_c11_uses_real_frontend_actions_and_cli_reconnect(self):
        session = object.__new__(cases.RuntimeCases)
        session.call = Mock()
        session.display = Mock()
        session.attach = Mock()
        session.gui_action = Mock()
        session.gui_state = Mock()
        session.selection = Mock(return_value=generation("proxy-only", "B", 3))
        session.generation = Mock(return_value=generation("proxy-only", "B", 4))
        session.baseline = {}
        session.network = Mock(return_value={})
        session.no_runtime = Mock()
        session.released = Mock()
        session.C11()
        self.assertEqual([c.args for c in session.gui_action.call_args_list], [("on",), ("off",)])
        session.call.assert_any_call("on")
        session.call.assert_any_call("off")
        session.released.assert_called_with(4000)

    def test_gui_observes_both_sides_of_the_cli_restart(self):
        session = object.__new__(cases.RuntimeCases)
        original = generation("proxy-only", "A", 1)
        pending = generation("proxy-only", "A", 1, selectedLocationId="B", restartRequired=True)
        applied = generation("proxy-only", "B", 2)
        session.locations = lambda: {"A": "A", "B": "B"}
        session.generation = Mock(side_effect=[original, pending, pending, applied])
        session.status = Mock(return_value=pending[0])
        session.rev = Mock(return_value=22)
        commands = Mock()
        session.call = commands.cli
        session.gui_state = commands.home
        self.assertEqual(session.selection("proxy", "A", "B", gui=True), applied)
        self.assertEqual(commands.mock_calls, [
            call.home("A", "A"), call.cli("locations", "select", "B"),
            call.cli("settings", "set", "mode", "impossible", rc=1, code="INVALID_ARGUMENT"),
            call.home("A", "B"), call.cli("restart"), call.home("B", "B"),
        ])

    def test_c16_find_best_exercises_gui_and_cli(self):
        session = Mock()
        session.data.return_value = dict(committed=True, secondaryStatus="ok", secondaryTotalMs=4)
        session.winner.return_value = "B"
        selected = "Dead"

        def command(*args, **kwargs):
            nonlocal selected
            if args[:2] == ("locations", "select"):
                selected = args[-1]
            elif args == ("find-best",) and not kwargs:
                selected = "B"

        session.call.side_effect = command
        session.gui_action.side_effect = command
        session.status.side_effect = lambda active: dict(selectedLocationId=selected)
        session.locations.return_value = {"Dead": "Dead", "B": "B"}
        with tempfile.TemporaryDirectory() as folder:
            session.traffic_dir = Path(folder)
            cases.RuntimeCases.C16(session)
        session.gui_action.assert_called_once_with("find-best")
        session.gui_state.assert_called_once_with("B", "B")
        session.call.assert_any_call("find-best")
        session.call.assert_any_call("find-best", rc=1, code="RUNTIME_FAILED")

    @staticmethod
    def tsv(label, line=1):
        return "".join(f"5\t1\t1\t1\t{line}\t{index}\t{index * 100}\t200\t80\t32\t95\t{word}\n"
                       for index, word in enumerate(label.split(), start=1))

    def test_green_stop_card_is_removed_before_title_recognition(self):
        # The green card survived negation and OCR skipped the entire button.
        # Verify the actual preprocessing pipeline separates title from card.
        session = Mock(left=49, top=70, window="1")
        session.window_owner.poll.return_value = None
        session.window_owner.pid = 100
        session.observe.return_value = Path("screen.png")
        session.x.side_effect = ["100", "", "tsv"]
        gui.RuntimeGUI.home_ocr(session, "off", title=True)
        convert = session.x.call_args_list[1].args
        self.assertIn("-threshold", convert)
        index = convert.index("-threshold")
        self.assertLess(convert.index("-negate"), index)
        threshold = float(convert[index + 1].removesuffix("%")) / 100
        self.assertTrue(0 < threshold < 1 - 140 / 255)  # white lettering over RGB(46,140,98)

    def test_title_is_exact_inside_home_and_unique(self):
        raw = "header\n" + self.tsv("Find Best Location")
        self.assertEqual(gui.button(raw, "Find Best Location"), (148, 108))
        self.assertIsNone(gui.button(raw, "Find Best"))
        self.assertIsNone(gui.button("header\n" + self.tsv("Start or stop the local mixed proxy"), "Stop Proxy"))
        with self.assertRaisesRegex(AssertionError, "Ambiguous"):
            gui.button(raw + self.tsv("Find Best Location", 2), "Find Best Location")
        with self.assertRaisesRegex(AssertionError, "outside"):
            gui.button(raw.replace("\t200\t80", "\t2000\t80"), "Find Best Location")

    def test_home_state_distinguishes_active_and_selected_locations(self):
        pending = "Restart the connection to apply saved changes."
        labels = "Active location: A\nSelected location: B\n"
        self.assertTrue(gui.visible(labels + pending, "A", "B"))
        self.assertFalse(gui.visible(labels + pending, "B", "A"))
        self.assertFalse(gui.visible(labels, "A", "B"))
        labels = labels.replace("location: A", "location: B")
        self.assertFalse(gui.visible(labels + pending, "B", "B"))
        self.assertTrue(gui.visible(labels, "B", "B"))

    def test_gui_click_waits_for_exactly_one_new_owner_operation_without_replay(self):
        row = dict(operation="on", id=uid(), controllerId=uid())
        old = dict(row, id=uid())
        for added in ([row], [dict(row, controllerId=uid())], [dict(row, operation="off")],
                      [row, dict(row, id=uid())], []):
            with self.subTest(added=added):
                session = Mock(ep={"controllerId": row["controllerId"]}, window="34", left=49, top=70)
                session.x.side_effect = ["Absolute upper-left X: 49\nAbsolute upper-left Y: 70\n"
                                         "Width: 790\nHeight: 570", "34"]
                session.home_ocr.return_value = "header\n" + self.tsv("Start Proxy")
                session.data.side_effect = [dict(operations=[old])] + [dict(operations=[old, *added])] * 20
                session.call.return_value = dict(final=True, operationId=row["id"])
                with patch.object(gui.time, "sleep"):
                    if added == [row]:
                        gui.RuntimeGUI.gui_action(session, "on")
                        session.call.assert_called_once_with("operations", "wait", row["id"], code="OK")
                    else:
                        with self.assertRaises(AssertionError if added else gui.Unknown):
                            gui.RuntimeGUI.gui_action(session, "on")
                        session.call.assert_not_called()
                session.click.assert_called_once_with(197, 178)

    def test_pending_edit_cannot_replace_egress_generation_or_lose_committed_mode(self):
        state = generation("proxy-only", "B", 1)
        staged = generation("proxy-only", "B", 1, configuredMode="vpn", restartRequired=True)
        session = Mock()
        session.status.return_value = staged[0]
        session.generation.return_value = staged
        self.assertEqual(cases.RuntimeCases.pending(session, state, "proxy", "B", "vpn", "B"), staged[0])
        for idx, replacement in ((0, dict(staged[0], configuredMode="proxy-only")),
                                 (0, dict(staged[0], restartRequired=False)),
                                 (0, dict(staged[0], activeLocationId="A")), (1, (1, 1001)),
                                 (2, "config-2"), (3, [4001])):
            with self.subTest(changed=replacement):
                changed = list(staged)
                changed[idx] = replacement
                session.generation.return_value = changed
                with self.assertRaises(AssertionError):
                    cases.RuntimeCases.pending(session, state, "proxy", "B", "vpn", "B")


class ScheduledDetachTests(unittest.TestCase):
    """A successful Alt+F4 command can leave the owned Openbox client running."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.session = s = object.__new__(cases.RuntimeCases)
        s.work = s.root = Path(directory.name)
        self.port = s.work / "frontend.port"
        self.port.touch()
        self.env = dict(DISPLAY=":0", XAUTHORITY=str(Path.home() / ".Xauthority"))
        self.front = Mock(pid=20998)
        self.front.poll.return_value = None
        self.xid = 6291463
        self.window = Mock(id=self.xid)
        self.window.get_attributes.return_value.map_state = 2
        self.window.get_wm_name.return_value = "VPN Control"
        self.window.get_wm_protocols.return_value = [103, 104]
        self.window.get_full_property.return_value.value = [self.front.pid]
        self.display = Mock()
        self.clients = self.display.screen.return_value.root.get_full_property.return_value
        self.clients.value = [self.xid]
        self.display.create_resource_object.return_value = self.window
        self.display.intern_atom.side_effect = {
            "_NET_CLIENT_LIST": 100, "_NET_WM_PID": 101, "WM_PROTOCOLS": 102, "WM_DELETE_WINDOW": 103,
        }.__getitem__
        self.errors = Mock()
        self.errors.get_error.return_value = None
        self.xlib = SimpleNamespace(
            X=SimpleNamespace(IsViewable=2, NoEventMask=0, CurrentTime=0),
            Xatom=SimpleNamespace(WINDOW=33, CARDINAL=6),
            display=SimpleNamespace(Display=Mock(return_value=self.display)),
            error=SimpleNamespace(CatchError=Mock(return_value=self.errors), ConnectionClosedError=EOFError),
        )
        self.message = dict(window=self.xid, client_type=102, data=(32, [103, 0, 0, 0, 0]))
        self.modules = {"Xlib": self.xlib, "Xlib.protocol.event": SimpleNamespace(ClientMessage=dict)}
        self.rc = 0
        self.stale = False
        self.hung = False
        self.sent = False
        self.window.send_event.side_effect = self.deliver
        s.locations = Mock(return_value={"A": "a", "B": "b"})
        s.status = Mock(return_value=dict(activeLocationId="a", selectedLocationId="b", restartRequired=True))
        s.guard, s.event, s.call, s.probe = Mock(), Mock(), Mock(), Mock()
        s.start = Mock(side_effect=self.start)
        s.finish = self.finish

    def start(self, command, *, env):
        self.assertIs(env, self.env)
        if command[0] == self.session.exe:
            return self.front
        return command

    def finish(self, command, timeout=None):
        if command is self.front:
            self.assertEqual(timeout, 30)
            if not self.sent or self.hung:
                raise cases.Unknown("op-0044")
            if not self.stale:
                self.port.unlink()
            return self.rc, b"", b""
        if command[:2] == ["xdotool", "search"]:
            return 0, b"6291463\n", b""
        if command[0] == "import" or command[-1] == "alt+F4":
            # The original op-0057 completed successfully without detaching.
            return 0, b"", b""
        self.fail("Unexpected desktop command")

    def deliver(self, message, *, event_mask, propagate, onerror):
        self.assertEqual(message, self.message)
        self.assertEqual((event_mask, propagate), (0, False))
        self.assertIs(onerror, self.errors)
        self.sent = True

    def detach(self):
        def checked_deliver(message, **kwargs):
            self.session.status.assert_called_once_with(True)
            self.deliver(message, **kwargs)

        self.window.send_event.side_effect = checked_deliver
        with (
            patch.dict(sys.modules, self.modules),
            patch.dict(cases.os.environ, {"XAUTHORITY": str(Path.home() / ".Xauthority")}),
            patch.object(cases.time, "sleep"),
            patch.object(cases, "ticks", return_value=123),
            patch.object(tray, "ticks", return_value=123),
            patch.object(cases, "seat_environment", return_value=self.env),
        ):
            self.session.detach_with_pending_selection("proxy")

    def test_lost_shortcut_still_detaches_one_verified_managed_client(self):
        self.detach()
        self.session.status.assert_called_once_with(True)
        self.session.call.assert_called_once_with("locations", "select", "B")
        self.session.probe.assert_called_once_with("proxy", "A")
        self.session.start.assert_any_call(["import", "-window", "root", self.session.root / "attached.png"],
                                           env=self.env)
        self.assertFalse(any("alt+F4" in c.args[0] for c in self.session.start.call_args_list))
        self.xlib.display.Display.assert_called_once_with(":0")
        self.display.screen.return_value.root.get_full_property.assert_called_once_with(100, 33)
        self.display.create_resource_object.assert_called_once_with("window", self.xid)
        self.window.get_full_property.assert_called_once_with(101, 6)
        self.window.send_event.assert_called_once()
        self.display.sync.assert_called_once()
        self.display.close.assert_called_once()
        self.session.guard.assert_called()

    def test_ambiguous_or_changed_receiver_refuses_before_send(self):
        self.clients.value.append(1234)
        other = Mock(id=1234)
        other.get_attributes.return_value.map_state = 2
        other.get_full_property.return_value.value = [self.front.pid]
        other.get_wm_name.return_value = "VPN Control"
        self.display.create_resource_object.side_effect = [self.window, other]
        with self.assertRaises(AssertionError):
            self.detach()
        self.window.send_event.assert_not_called()
        other.send_event.assert_not_called()

    def test_identity_and_protocol_checks_precede_close(self):
        for target, field, wrong in (
            (self.clients, "value", []),
            (self.window, "id", 1234),
            (self.window.get_attributes.return_value, "map_state", 0),
            (self.window.get_full_property.return_value, "value", [1]),
            (self.window.get_wm_name, "return_value", "Other"),
            (self.window.get_wm_protocols, "return_value", [104]),
            (self.front.poll, "side_effect", [None, 0]),
        ):
            with self.subTest(field=field, wrong=wrong), patch.object(target, field, wrong), \
                    self.assertRaises(AssertionError):
                self.detach()
            self.window.send_event.assert_not_called()

    def test_incorrect_pending_state_prevents_send(self):
        for key, wrong in (("activeLocationId", "b"), ("selectedLocationId", "a"), ("restartRequired", False)):
            with self.subTest(key=key), patch.dict(self.session.status.return_value, {key: wrong}), \
                    self.assertRaises(AssertionError):
                self.detach()
            self.window.send_event.assert_not_called()

    def test_x_error_never_resends(self):
        self.errors.get_error.return_value = RuntimeError()
        with self.assertRaises(cases.Unknown):
            self.detach()
        self.window.send_event.assert_called_once()

    def test_untrusted_authority_prevents_opening_display(self):
        self.env["XAUTHORITY"] = "other"
        with self.assertRaisesRegex(AssertionError, "Unexpected X authority"):
            self.detach()
        self.xlib.display.Display.assert_not_called()

    def test_connection_lost_during_sync_never_resends(self):
        self.display.sync.side_effect = EOFError()
        with self.assertRaises(cases.Unknown):
            self.detach()
        self.window.send_event.assert_called_once()

    def test_unresponsive_receiver_stays_unknown_without_resend(self):
        self.hung = True
        with self.assertRaises(cases.Unknown):
            self.detach()
        self.window.send_event.assert_called_once()

    def test_failed_exit_refuses(self):
        self.rc = 1
        with self.assertRaisesRegex(AssertionError, "Not detached"):
            self.detach()
        self.window.send_event.assert_called_once()

    def test_stale_descriptor_refuses(self):
        self.stale = True
        with self.assertRaisesRegex(AssertionError, "Not detached"):
            self.detach()
        self.window.send_event.assert_called_once()

    def tray(self, native=False):
        s = self.session
        seat = object.__new__(tray.Seat)
        seat.front, seat.wid, seat.env = self.front, self.xid, self.env
        seat.born, seat.session, seat.native = 123, s, native
        seat.stream = Mock(runtime=73)
        s.owner = Mock(pid=70)
        seat.host, seat.host_start = Mock(pid=71), 125
        seat.host.poll.return_value = None
        seat.selection = None if native else 80
        seat.owner = Mock(return_value=seat.selection)
        seat.command = Mock(return_value="")  # op-0040 exited zero without hiding the window.
        seat.windows = Mock(side_effect=lambda: ([] if self.sent else [self.xid], [] if native else [81]))
        seat.identity = ("runtime", 4)
        s.data = Mock(return_value=dict(runtimeRunning=True, runtimeId="runtime", runtimeStartedAt=4))
        if native:
            (s.root / "registrations.jsonl").touch()
        self.window.send_event.side_effect = self.deliver
        actors = {70: ("vpn-control", 120), 73: ("sing-box", 121), self.front.pid: ("vpn-control", 123)}
        if not native:
            actors[71] = ("trayer", 125)
        self.enterContext(patch.dict(sys.modules, self.modules))
        self.enterContext(patch.dict(tray.os.environ, {"XAUTHORITY": self.env["XAUTHORITY"]}))
        self.enterContext(patch.object(tray, "ticks", side_effect={71: 125, self.front.pid: 123}.__getitem__))
        self.enterContext(patch.object(tray, "census", return_value=actors))
        self.enterContext(patch.object(tray.time, "sleep"))
        self.enterContext(patch.object(tray.time, "monotonic", side_effect=[0, 0, 21]))
        return seat

    def assert_no_keyboard(self, seat):
        self.assertFalse(any("alt+F4" in c.args for c in seat.command.call_args_list))

    def test_awt_close_hides_original_window_even_if_keyboard_is_ignored(self):
        seat = self.tray()
        seat.close_window()
        row = seat.observe("closed", False)
        self.assertEqual((row["windows"], row["icons"], row["host"]), ([], [81], 80))
        self.assert_no_keyboard(seat)
        self.window.send_event.assert_called_once()
        self.display.sync.assert_called_once()
        self.session.event.assert_any_call("close-intent", dict(
            pid=self.front.pid, window=self.xid, protocol="WM_DELETE_WINDOW"))
        self.session.data.assert_called_once_with("status")

    def test_native_close_keeps_notifier(self):
        seat = self.tray(native=True)
        seat.close_window()
        row = seat.observe("rehidden", False)
        self.assertEqual((row["windows"], row["icons"], row["host"]), ([], [], None))
        self.assert_no_keyboard(seat)
        self.window.send_event.assert_called_once()

    def test_tray_receiver_drift_stops_before_input(self):
        seat = self.tray()
        for obj, attr, wrong in (
            (seat, "born", 0),
            (self.front.poll, "return_value", 0),
            (self.clients, "value", [self.xid, self.xid]),
            (self.window.get_full_property.return_value, "value", [70]),
            (self.window.get_wm_protocols, "return_value", []),
        ):
            with self.subTest(field=attr), patch.object(obj, attr, wrong), self.assertRaises(AssertionError):
                seat.close_window()
            self.window.send_event.assert_not_called()
            seat.command.assert_not_called()

    def test_tray_delivery_uncertainty_does_not_send_again(self):
        seat = self.tray()
        self.display.sync.side_effect = EOFError
        with self.assertRaises(cases.Unknown):
            seat.close_window()
        self.window.send_event.assert_called_once()
        seat.command.assert_not_called()

    def test_tray_timeout_preserves_last_view_and_no_fallback(self):
        seat = self.tray()
        seat.windows.side_effect = None
        seat.windows.return_value = ([self.xid], [81])
        seat.close_window()
        with self.assertRaisesRegex(AssertionError, "Tray state differs at closed"):
            seat.observe("closed", False)
        self.session.event.assert_called()
        event, facts = self.session.event.call_args.args
        self.assertEqual(event, "tray-timeout")
        self.assertEqual((facts["label"], facts["visible"]), ("closed", False))
        self.assertEqual((facts["windows"], facts["icons"], facts["host"]), ([self.xid], [81], 80))
        self.window.send_event.assert_called_once()
        seat.command.assert_not_called()

    def test_service_close_awaits_real_frontend_exit_when_keyboard_is_ignored(self):
        s = self.session
        s.root = s.root.resolve()
        s.work = PurePosixPath("/home/vpnfixture/State")
        s.start_traffic, s.put, s.no_runtime, s._bind_owner, s.seed = (Mock() for _ in range(5))
        s.cli = Mock(return_value="duplicate")
        s.owner = Mock(pid=70)
        s.data = Mock(return_value=dict(runtimeRunning=True))
        s.generation = Mock(return_value=({"runtimeId": "id"}, "generation"))

        class ReachedOffline(Exception):
            pass

        def finish(command, timeout=None):
            if command == "duplicate":
                return 0, b"", b"VPN Control is already running.\n"
            if isinstance(command, list) and command[0] == "systemctl":
                return 0, b"not-found" if "--property=LoadState" in command else b"70", b""
            return self.finish(command, timeout)

        s.finish = finish
        s.offline = Mock(side_effect=ReachedOffline)
        env = dict(self.env, XAUTHORITY=str(s.root / ".Xauthority"))
        self.env = env
        with (
            patch.dict(sys.modules, self.modules),
            patch.dict(tray.os.environ, {"XAUTHORITY": env["XAUTHORITY"]}),
            patch.object(Path, "home", return_value=s.root),
            patch.object(service.os, "getuid", return_value=s.root.stat().st_uid, create=True),
            patch.object(service.time, "sleep"),
            patch.object(service, "seat_environment", return_value=env),
            patch.object(service, "ticks", return_value=123),
            patch.object(tray, "ticks", return_value=123),
            self.assertRaises(ReachedOffline),
        ):
            s.O03()
        self.assertIsNone(s.frontend)
        self.window.send_event.assert_called_once()
        self.assertEqual(s.generation.call_count, 2)
        self.assertFalse(any("alt+F4" in c.args[0] for c in s.start.call_args_list))


class ScheduledWinnerTests(unittest.TestCase):
    """Replay timer observations with no guest, clock delay or local process."""

    def schedule(self, case, fault=None):
        session = object.__new__(cases.RuntimeCases)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        session.work = session.traffic_dir = root = Path(directory.name)
        session.ep = dict(controllerId=uid())
        document = root / "subscription"
        document.write_bytes(cases.traffic.DEFAULT_BODY)
        (root / "traffic.jsonl").touch()
        operations = []
        catalog = {}
        state = list(generation("proxy-only", "a", 1))
        state[0]["runtimeStartedAt"] = 123
        searches = []

        def refresh():
            body = cases.traffic.subscription(root, "A")
            catalog.clear()
            for line in body.decode().splitlines():
                name = line.split("#")[-1]
                catalog[name] = "changed" if "localhost" in line else name.lower()

        def select(name):
            state[0].update(selectedLocationId=catalog[name], restartRequired=name != "A")

        def command(*args, **kwargs):
            if args[:2] == ("subscriptions", "refresh"):
                refresh()
            if args[:2] == ("locations", "select"):
                select(args[-1])
            if args[:3] == ("settings", "set", "mode"):
                state[0].update(configuredMode=args[-1], restartRequired=True)
            if args[:3] == ("settings", "set", "refresh.find-best-after-refresh"):
                searches.append(args[-1])
            if args == ("settings", "set", "refresh.custom-hours", "0.084"):
                refresh()
                operations.append(dict(id=uid(), requestId="scheduled-refresh:" + uid(),
                                       operation="subscriptions.refresh", final=True, code="OK", **session.ep))
                if searches[-1] == "true":
                    via = "B" if case == "O08" else "A"
                    if fault != "missing-probe":
                        cases.traffic.log(root, "traffic.jsonl", via="slow" if fault == "wrong-probe" else via,
                                          path="/traffic", method="GET", host=cases.traffic.HOST,
                                          port=cases.traffic.PORT,
                                          sha256=sha(f"vpn-control-{via} /traffic\n".encode()))
                    if case == "O09" and fault != "stale":
                        state[0].update(activeLocationId="renamed", selectedLocationId="renamed")
                    if fault == "pid":
                        state[1] = (2, 1001)
                    if fault == "config":
                        state[2] = "unrelated"
                    if fault == "consumed":
                        state[0].update(activeLocationId="b", restartRequired=False)
                    if fault == "mode":
                        state[0].update(configuredMode="proxy-only")
                    if fault == "frontend":
                        (root / "frontend.port").touch()
                    if fault == "duplicate":
                        cases.traffic.subscription(root, "A")
            if args[:2] == ("operations", "wait"):
                source = dict(id="sub", ok=True, locationCount=len(catalog))
                if fault == "source" and len(operations) == 2:
                    source["id"] = "other"
                return dict(operationId=args[-1], final=True, code="OK", data=dict(sources=[source]), **session.ep)

        session.call = Mock(side_effect=command)
        session.data = lambda *a: dict(operations=operations[:], subscriptions=[dict(id="sub")])
        session.locations = lambda: catalog.copy()
        session.detach_with_pending_selection = lambda mode: select("B")
        session.generation = lambda *_: copy.deepcopy(tuple(state))
        session.status = lambda _: state[0].copy()
        session.continuous = Mock(side_effect=lambda *_: nullcontext())
        session.offline = Mock()
        session.event = Mock()
        # Only the synthetic input logs need an adapter without POSIX open flags.
        # Keep the real subscription reader and scheduled-interval checks on every OS.
        writer = nullcontext()
        if sys.platform == "win32":
            def append_fixture(directory, name, **fields):
                self.assertEqual(directory, root)
                self.assertIn(name, ("subscription.jsonl", "traffic.jsonl"))
                with (directory / name).open("ab") as out:
                    out.write(json.dumps(dict(t=time.time_ns(), **fields)).encode() + b"\n")

            writer = patch.object(cases.traffic, "log", append_fixture)
        with writer, patch.object(cases.time, "sleep"):
            session.schedule(case)
        return operations, searches, session

    def test_both_original_and_supplemental_intervals_run(self):
        for case in ("O08", "O09"):
            with self.subTest(case=case):
                operations, searches, session = self.schedule(case)
                self.assertEqual(len(operations), 2)
                self.assertEqual(searches, ["false", "true"])
                self.assertEqual(session.continuous.call_args_list, [call("proxy", "A")] * 2)
                session.offline.assert_called_once()
                for operation in operations:
                    session.call.assert_any_call("operations", "wait", operation["id"])

    def test_supplemental_interval_requires_independent_evidence(self):
        for case, faults in (("O08", ("missing-probe", "pid", "consumed", "source", "duplicate")),
                             ("O09", ("wrong-probe", "config", "mode", "stale", "frontend"))):
            for fault in faults:
                with self.subTest(case=case, fault=fault), self.assertRaises(AssertionError):
                    self.schedule(case, fault)

    def test_original_only_receipts_cannot_claim_scheduled_find_best(self):
        for case in ("O08", "O09"):
            req = request(case)
            answer = receipt(req, "run")
            answer["observations"].pop("scheduledFindBest", None)
            with self.subTest(case=case), self.assertRaises(ValueError):
                runtime.validate_result(answer, req, "run")


class RuntimeContractTest(unittest.TestCase):
    def test_scheduled_subscription_names_are_not_preseeded_as_manual_locations(self):
        for case in ("O08", "O09", "O10", "O11", "C11"):
            session = Mock(request=request(case))
            cases.RuntimeCases.seed(session, "proxy-only")
            self.assertEqual(2 if case == "C11" else 0, session.add_link.call_count)
            session.call.assert_any_call("settings", "set", "mode", "proxy-only")

    def test_all_procedures_have_closed_receipts_and_match_boot(self):
        for case in runtime.CASES:
            with self.subTest(case=case):
                req = request(case)
                phases = ("before-reboot", "after-reboot") if case in runtime.REBOOTS else ("run",)
                for phase in phases:
                    answer = receipt(req, phase)
                    self.assertEqual(runtime.validate_result(answer, req, phase), answer)
                    for key, value in (("deploymentId", uid()), ("observedBootId", req["bootId"]
                                       if phase == "after-reboot" else uid()), ("status", "unknown"),
                                       ("extra", True), ("schemaVersion", True), ("phase", "other")):
                        with self.assertRaises(ValueError):
                            runtime.validate_result(dict(answer, **{key: value}), req, phase)
                    answer["observations"]["package"] = 1
                    with self.assertRaises(ValueError):
                        runtime.validate_result(answer, req, phase)
                with self.assertRaises(ValueError):
                    runtime.validate_request(req, "run" if case in runtime.REBOOTS else "before-reboot")

    def test_duplicate_or_relabelled_package_is_refused(self):
        req = request("O11")
        for change in (dict(targetSha256=req["baseSha256"]), dict(command="arbitrary"), dict(caseId="C01"),
                       dict(family="rpm"), dict(bootId=uid().upper()), dict(sourceSha="HEAD")):
            with self.assertRaises(ValueError):
                runtime.validate_request(dict(req, **change), "run")

    def test_pending_selection_cannot_be_lost_on_cache_change(self):
        active = dict(activeLocationId="old", selectedLocationId="b", restartRequired=True, runtimeRunning=True,
                      activeMode="vpn")
        old = dict(A="old", B="b")
        new = dict(A="new", B="b")
        cases.verify_refresh(active, active, old, new, True)
        cases.verify_refresh(active, active, old, old, False)
        for change in (dict(runtimeRunning=False), dict(activeLocationId="new"), dict(activeLocationId="b"),
                       dict(restartRequired=False), dict(selectedLocationId="new"), dict(activeMode="proxy-only")):
            with self.assertRaises(AssertionError):
                cases.verify_refresh(active, dict(active, **change), old, new, True)
        with self.assertRaises(AssertionError):
            cases.verify_refresh(active, active, old, old, True)

    def test_missing_duplicated_crossed_or_unmeasured_traffic_fails(self):
        probes, hits = [], []
        for i in range(5):
            token = str(i)
            path = "/traffic/" + token
            probes.append(dict(token=token, started=i * 10, t=i * 10 + 2, mode="proxy", via="B",
                               success=True, rc=0, err=""))
            hits.append(dict(t=i * 10 + 1, host=cases.traffic.HOST, method="GET", port=28443, via="B",
                             path=path, sha256=sha(f"vpn-control-B {path}\n".encode())))
        cases.verify_continuity(probes, hits, "proxy", "B")
        for variation in (hits[1:], hits + hits[:1], [dict(hits[0], t=3), *hits[1:]],
                          [dict(hits[0], via="A"), *hits[1:]], [dict(hits[0], sha256=""), *hits[1:]]):
            with self.assertRaises(AssertionError):
                cases.verify_continuity(probes, variation, "proxy", "B")
        for change in (dict(success=False), dict(started=4_000_000_000), dict(mode="vpn")):
            with self.assertRaises(AssertionError):
                cases.verify_continuity([*probes[:-1], dict(probes[-1], **change)], hits, "proxy", "B")

    def test_custom_profile_fields_and_separate_benchmark_identity(self):
        state = PurePosixPath("/home/vpnfixture/owned")
        expected = dict(inbounds=[dict(tag="original")], outbounds=[dict(tag="user")],
                        route=dict(final="user", rules=[dict(action="reject")]))
        actual = copy.deepcopy(expected)
        actual["outbounds"].append(dict(type="direct", tag="vpn-control-direct-probe"))
        actual["route"]["rules"].insert(0, dict(outbound="vpn-control-direct-probe",
            process_path=[str(state / "validation/vpn-control-probe-sing-box")]))
        validate_custom(expected, actual, state)
        with self.assertRaises(AssertionError):
            validate_custom(expected, actual, state / "other")
        actual["route"]["rules"][-1] = dict(action="route")
        with self.assertRaises(AssertionError):
            validate_custom(expected, actual, state)


if __name__ == "__main__":
    unittest.main()
