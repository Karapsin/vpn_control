"""Offline checks for the single-use Ubuntu guest probes. No installed app required."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "scripts/integration"), str(REPO / "agent_tools")]
if os.name == "posix":
    import linux_acceptance_desktop as driver
import linux_acceptance_desktop_contract as contract
from linux_acceptance_desktop_cases import (
    Cases,
    large,
    newest_first,
    route,
    routing_payload,
    stored_socks_location,
)
from linux_acceptance_desktop_gui import GraphicalChecks
from linux_acceptance_desktop_session import DesktopSession, Unknown, package_identity
from linux_acceptance_ubuntu_install import verify_plan


def request(case="D01"):
    return dict(
        schemaVersion=1,
        correlationId=str(uuid.uuid4()),
        deploymentId=str(uuid.uuid4()),
        bootId=str(uuid.uuid4()),
        caseId=case,
        route="direct",
        family="deb",
        sourceSha="a" * 40,
        baseSha256="b" * 64,
        targetSha256="c" * 64,
        runtimeSha256="d" * 64,
    )


def receipt(req):
    observations = {key: True for key in contract.FLAGS[req["caseId"]]}
    observations.update(
        quiet=True, package=True, controllerId=str(uuid.uuid4()), processCount=12, journalSha256="f" * 64
    )
    return dict(
        req,
        phase="run",
        status="passed",
        observedBootId=req["bootId"],
        observations=observations,
        evidenceSha256="a" * 64,
    )


class DesktopContract(unittest.TestCase):
    def graphical(self):
        gui = GraphicalChecks()
        for method in ("boot", "attach", "observe", "call", "expect", "click", "type_value",
                       "scroll", "wait_change", "rev", "act", "cold", "rows", "data", "sub", "add"):
            setattr(gui, method, MagicMock())
        gui.base = "https://localhost"
        gui.seen = set()
        return gui

    def test_merged_selection_must_be_committed_with_correct_cache_order(self):
        gui = self.graphical()
        gui.add.return_value = "second"
        gui.sub.return_value = {"cachedLocations": 3}
        gui.rows.return_value = [{"name": f"a-{i:05d}"} for i in range(3)]
        source = iter([{"mode": "current-locations", "subscriptionId": None},
                       {"mode": "subscription", "subscriptionId": "first"},
                       {"subscriptionId": "__all_subscriptions__"}])

        def read(*args):
            if args == ("subscriptions", "list"):
                return {"subscriptions": [{"name": "First", "id": "first"}]}
            self.assertEqual(args, ("source", "show"))
            return next(source)

        gui.data.side_effect = read
        with self.assertRaisesRegex(AssertionError, "merged location order"):
            gui.subscription_actions("C03")

    def test_profile_card_focus_can_scroll_the_selection_out_of_a_fixed_crop(self):
        gui = self.graphical()
        gui.add.return_value = "second"
        gui.data.side_effect = [
            {"mode": "current-locations", "subscriptionId": None},
            {"mode": "subscription", "subscriptionId": "first"},
            {"subscriptionId": "__all_subscriptions__"},
            {"subscriptionId": "second"},
            {"subscriptionId": "__all_subscriptions__"},
        ]
        first, second = [[{"name": f"{group}-{i:05d}"} for i in range(3)] for group in "ab"]
        gui.rows.side_effect = [first + second, second]
        gui.profile_selection("first")
        # The observed profile shifted by 15px on the second selection.
        labels = [c.args for c in gui.expect.call_args_list if c.args[0].startswith("Current selection")]
        self.assertEqual([args[0] for args in labels], [
            "Current selection: First", "Current selection: Second", "Current selection: First",
        ])
        self.assertTrue(all(len(args) == 2 for args in labels))

    def test_delayed_refresh_must_report_running_and_cancellable(self):
        case = MagicMock()
        case.data.return_value = {"operations": [{"id": "pending"}]}
        case.call.side_effect = [
            None,  # source set
            {"operationId": "pending"},
            {"final": False, "data": {
                "id": "pending", "phase": "running", "operation": "subscriptions.refresh",
                "cancellable": False,
            }},
            AssertionError("waited on incorrectly reported progress"),
        ]
        with self.assertRaisesRegex(AssertionError, "operation progress"):
            Cases.longjob(case, False)
        case.release.set.assert_not_called()

    def test_cold_comparison_catches_lost_location_order_or_routing_toggle(self):
        for case in ("C04", "C05"):
            gui = self.graphical()
            gui.location_actions = MagicMock()
            gui.rows.side_effect = [[{"id": x, "name": x} for x in order] for order in ("ab", "ba")]

            def read(*args):
                if args == ("routing", "show"):
                    return {"routing": {"rules": {"ignore_rules": not gui.cold.called}}}
                return {"selectedLocationId": "a"}

            gui.data.side_effect = read
            with self.subTest(case=case), self.assertRaisesRegex(AssertionError, "cold GUI"):
                gui.compare_gui(case)

    def test_restarted_owner_rekeys_locations_without_changing_the_selection(self):
        for selection in ("newA", "newB"):
            gui = self.graphical()
            gui.location_actions = MagicMock()
            gui.rows.side_effect = [[{"id": epoch + name, "name": name} for name in "AB"]
                                    for epoch in ("old", "new")]
            gui.data.side_effect = lambda *args: (
                {"selectedLocationId": selection if gui.cold.called else "oldA"}
                if args == ("status",) else {}
            )
            if selection == "newA":
                gui.compare_gui("C04")
            else:
                with self.assertRaisesRegex(AssertionError, "cold GUI"):
                    gui.compare_gui("C04")

    def location_checks(self):
        gui = self.graphical()
        gui.link = lambda name: name
        gui.seen.add("/probe")
        gui.data.return_value = {"selectedLocationId": "edited"}
        local = [{"name": name} for name in ("Zulu", "Alpha")]
        remote = [{"name": f"c-{i:05d}"} for i in range(3)]
        saved = [{"name": "Location"}]
        edited = [{"name": "Edited", "id": "edited"}]
        gui.rows.side_effect = [[], [], saved, saved, saved, edited, [], local] + [remote] * 7
        gui.call.return_value = {"messageKey": "LOCATION_ALREADY_SAVED", "messageArgs": ["#1"]}
        gui.save_to = lambda path: path.write_text(json.dumps({"locations": local}))
        gui.export = lambda: local
        gui.open_from = MagicMock()
        with tempfile.TemporaryDirectory() as folder:
            gui.root = Path(folder)
            gui.location_actions()
            self.assertEqual([item.args for item in gui.open_from.call_args_list],
                             [(gui.root / "CLI locations.json",)] * 2)
        checks = {item.args[1]: item.args[0] for item in gui.expect.call_args_list}
        self.assertEqual(checks["empty-export"], "No locations to export")
        self.assertEqual(checks["duplicate"], "Location already saved: #1")
        self.assertEqual(checks["read-only-edit"],
                         "Subscription locations are read-only. Switch to Saved Locations to save edits.")
        self.assertEqual(checks["read-only-import"], "Switch to Saved Locations to import locations")
        return gui

    def test_location_errors_read_the_dialog_without_the_underlying_list(self):
        gui = self.location_checks()
        # On the full frame the empty export dialog was missed and list glyphs
        # appeared between the two lines of the subscription edit refusal.
        cases = {
            "empty-export": ("192x32+319+328", "7", "No locations to export",
                             "Saved locations: 0", "Operation failed (NOT_FOUND)"),
            "read-only-edit": ("392x53+240+430", "6",
                               "Subscription locations are read-only. Switch to Saved\nLocations to save edits.",
                               "Subscription locations are read-only. Switch to Saved\no } Locations to save edits.",
                               "Operation failed (READ_ONLY_SOURCE)"),
        }
        for label, (extent, mode, correct, full_page, obsolete) in cases.items():
            with self.subTest(label=label), patch("time.sleep"):
                (check,) = [c for c in gui.expect.call_args_list if c.args[1] == label]
                reader = self.rules_display()
                crops = []
                lines = {(extent, mode): correct, ("790x570+49+70", "6"): full_page}

                def recognize(*args):
                    if args[0] == "convert":
                        crops.append(args[3])
                        return ""
                    return lines.get((crops[-1], args[-1]), "")

                reader.x = recognize
                reader.expect(*check.args, **check.kwargs)
                self.assertEqual(crops, [extent])
                lines[extent, mode] = obsolete
                with self.assertRaisesRegex(AssertionError, "missing GUI text"):
                    reader.expect(*check.args, **check.kwargs)

    def test_location_import_and_restore_read_the_complete_first_row_title(self):
        # Ubuntu frame 020. At y=406 the 31px crop clips Zulu and reads JFulu.
        gui = self.location_checks()
        for label in ("imported-first", "local-restored"):
            with self.subTest(label=label), patch("time.sleep"):
                (check,) = [c.args for c in gui.expect.call_args_list if c.args[1] == label]
                self.assertEqual(check[0], "Zulu")
                # Map the two actual Noble OCR transcripts to their respective crops.
                readings = {"194x31+85+406": "JFulu", "194x31+85+416": "Zulu"}
                reader = self.rules_display()
                crops = []

                def recognize(*args):
                    if args[0] == "convert":
                        crops.append(args[3])
                        return ""
                    return readings[crops[-1]]

                reader.x = recognize
                reader.expect(*check)
                self.assertEqual(crops, ["194x31+85+416"])
                with self.assertRaisesRegex(AssertionError, "missing GUI text Zulu"):
                    readings["194x31+85+416"] = "Alpha"
                    reader.expect(*check)

    def test_stale_validation_save_must_not_overwrite_the_intervening_cli_write(self):
        gui = self.graphical()
        stale = {"validation.batch-size": 8, "validation.retry-count": 1}
        fresh = {"validation.batch-size": 3, "validation.retry-count": 2}
        gui.data.side_effect = lambda *args: (
            fresh if gui.call.call_count > 1 and (612, 593) not in
            [c.args for c in gui.click.call_args_list] else stale
        )
        with self.assertRaisesRegex(AssertionError, "stale validation"):
            gui.compare_gui("C06")

    @staticmethod
    def rules_display(*frames):
        gui = GraphicalChecks()
        gui.left, gui.top = 49, 70
        gui.click, gui.wait_change = MagicMock(), MagicMock()
        gui.rev = lambda: 7
        gui.observe = lambda name: Path("frame.png")
        settled = "50000 direct domains\nattached-00000.example.test"
        observed = iter(frames)
        chip = None

        def read(*args):
            nonlocal chip
            if args[0] != "tesseract":
                return ""
            if args[-1] == "7":
                return chip
            frame = next(observed, settled)
            if isinstance(frame, tuple):
                frame, chip = frame
            else:
                chip = frame.splitlines()[-1]
            return frame

        gui.x = read
        gui.close = MagicMock(side_effect=AssertionError("closed before checking rules"))
        return gui

    def test_large_rules_must_not_show_an_editable_empty_document_while_loading(self):
        for forbidden in ("0 direct domains", "   0  Direct  Domains  "):
            with self.subTest(frame=forbidden), patch("time.sleep"):
                gui = self.rules_display(f"Current Rules\n{forbidden}\nDirect Domains\n+")
                with self.assertRaisesRegex(AssertionError, "unexpected GUI text 0 direct domains"):
                    gui.pickers(large("attached"), "{}")
                gui.click.assert_called_once_with(760, 615)

    def test_loaded_large_rules_edit_must_survive_reopening_before_restore(self):
        gui = self.rules_display("Loading", "50000 direct domains", "attached-00000.example.test",
                                 "49999 direct domains")
        gui.cold, gui.call = MagicMock(), MagicMock()
        gui.verify = MagicMock(side_effect=[None, AssertionError("cold domain mismatch")])
        with patch("time.sleep"), self.assertRaisesRegex(AssertionError, "cold domain mismatch"):
            gui.pickers(large("attached"), "{}")
        gui.cold.assert_called_once_with()
        gui.call.assert_not_called()
        self.assertEqual(gui.verify.call_count, 2)
        for call in gui.verify.call_args_list:
            retained = json.loads(call.args[0])["rules"]["direct_domain_suffixes"]
            self.assertEqual(len(retained), 49999)
            self.assertEqual(retained[0], "attached-00001.example.test")

    def test_last_domain_must_be_removed_on_disk_before_replacing_the_list(self):
        gui = self.rules_display("50000 direct domains", "attached-00000.example.test",
                                 "49999 direct domains", "attached-00000.example.test", "0 direct domains")
        gui.cold, gui.attach = MagicMock(), MagicMock()

        def install(*args, inp):
            self.assertEqual(json.loads(inp)["rules"]["direct_domain_suffixes"],
                             ["attached-00000.example.test"], "restored before single-row check")

        gui.call = MagicMock(side_effect=install)
        gui.verify = MagicMock(side_effect=[None, None, None, AssertionError("last domain still stored")])
        with patch("time.sleep"), self.assertRaisesRegex(AssertionError, "last domain still stored"):
            gui.pickers(large("attached"), "{}")
        gui.call.assert_called_once()
        self.assertEqual(json.loads(gui.verify.call_args.args[0])["rules"]["direct_domain_suffixes"], [])
        self.assertEqual(gui.cold.call_count, 2)

    def test_cli_replacement_requires_the_exact_first_chip_from_the_same_frame(self):
        # Ubuntu D12 frame 025. Page segmentation mistook the first zero for a letter.
        page = "50000 direct domains\nfrom-cli-O0000.example.test x\nfrom-cli-O0001.example.test x"
        expected = "from-cli-00000.example.test"
        old = "attached-00000.example.test"
        doc, second = large("attached"), large("from-cli")
        for full, chip, error in (
            (page, expected, "reached cancel"),
            (page, "from-cli-O0000.example.test", "missing GUI text"),
            (page + "\n" + expected, old, "missing GUI text"),
            (page + "\n" + expected, "from-cli-00001.example.test", "missing GUI text"),
            (page + "\n" + expected, expected + ".invalid", "missing GUI text"),
            ("0 direct domains", expected, "unexpected GUI text"),
        ):
            with self.subTest(chip=chip, page=full), tempfile.TemporaryDirectory() as folder, patch("time.sleep"):
                attached = "50000 direct domains\n" + old
                gui = self.rules_display(attached, attached, "49999 direct domains", old,
                                         "0 direct domains", attached, attached,
                                         (full, chip), *([attached] * 7))
                gui.root = Path(folder)
                gui.x = MagicMock(side_effect=gui.x)
                for name in ("attach", "boot", "call", "close", "cold", "verify"):
                    setattr(gui, name, MagicMock())
                gui.save_to = lambda path: path.write_text(doc)
                gui.wait_picker = MagicMock(side_effect=AssertionError("reached cancel"))
                with self.assertRaisesRegex(AssertionError, error):
                    gui.pickers(doc, second)
                self.assertEqual(gui.wait_picker.call_count, int(error == "reached cancel"))
                if error == "reached cancel":
                    gui.x.assert_any_call(
                        "convert", Path("frame.png"), "-crop", "205x34+86+458", "+repage",
                        "-resize", "200%", "-colorspace", "Gray", "-negate", Path("frame.chip.png"),
                    )
                    gui.x.assert_any_call("tesseract", Path("frame.chip.png"), "stdout", "-l", "eng", "--psm", "7")

    def test_open_editor_must_reflect_each_cli_write_before_the_next_import(self):
        doc, second = large("attached"), large("from-cli")
        attached = "50000 direct domains\nattached-00000.example.test"
        replacement = "50000 direct domains\nfrom-cli-00000.example.test"
        for stale_restore in (False, True):
            with self.subTest(stale_restore=stale_restore), tempfile.TemporaryDirectory() as folder, patch("time.sleep"):
                # A stale initial replacement shows the original. A stale restore keeps showing the replacement.
                stale = replacement if stale_restore else attached
                gui = self.rules_display(attached, attached, "49999 direct domains",
                                         "attached-00000.example.test", "0 direct domains",
                                         attached, attached, *([stale] * 10))
                gui.root = Path(folder)
                for name in ("attach", "boot", "call", "close", "cold", "verify"):
                    setattr(gui, name, MagicMock())
                gui.save_to = lambda path: path.write_text(doc)
                gui.wait_picker = MagicMock(side_effect=AssertionError("unexpected picker"))
                missing = "attached-00000" if stale_restore else "from-cli-00000"
                with self.assertRaisesRegex(AssertionError, "missing GUI text " + missing):
                    gui.pickers(doc, second)
                gui.wait_picker.assert_not_called()

    def test_large_picker_round_trip_must_preserve_independent_location(self):
        gui = self.graphical()
        gui.client = MagicMock()
        gui.put = gui.verify = gui.pickers = MagicMock()
        gui.rows.side_effect = [[{"name": "東京 🌍"}], []]
        with patch("linux_acceptance_desktop_cases.wire.transport_adversaries"), \
                patch("linux_acceptance_desktop_cases.large", return_value=b"doc"):
            with self.assertRaisesRegex(AssertionError, "picker lost"):
                Cases.D12(gui)
        gui.client.upload.assert_called_once()
        context, raw = gui.client.upload.call_args.args
        offset = gui.client.upload.call_args.kwargs["split"]
        with self.assertRaises(UnicodeDecodeError):
            raw[:offset].decode()
        self.assertIn("🌍", raw.decode())
        gui.client.discard.assert_called_once_with(context)

    def test_gui_diagnostics_must_match_the_cli_session_and_log_endpoint(self):
        gui = self.graphical()
        stats = {"running": True, "successfulStarts": 1, "successfulStops": 0}
        log = {"key": "CONNECTION_STARTED_ON_TARGET", "args": ["PROXY_ONLY", "127.0.0.1:39175"]}
        gui.data.side_effect = lambda *args: (
            stats if args == ("stats",) else {"entries": [{"status": log}]}
        )
        valid = ("VPN Control Desktop Diagnostics\napp_mode=PROXY_ONLY\nis_runtime_running=true\n"
                 "current_proxy_port=39175\nsuccessful_starts=1\nsuccessful_stops=0\n")
        with tempfile.TemporaryDirectory() as folder, patch("time.sleep"):
            gui.root = Path(folder)
            for report in (valid.replace("starts=1", "starts=0"), valid.replace("39175", "39176")):
                gui.save_to = lambda path: path.write_text(report)
                with self.subTest(report=report), self.assertRaisesRegex(AssertionError, "diagnostic"):
                    gui.gui_diagnostics("synthetic-token")
            gui.save_to = lambda path: path.write_text(valid)
            gui.gui_diagnostics("synthetic-token")
            observed = [c.args[0] for c in gui.expect.call_args_list]
            self.assertIn("Successful starts: 1", observed)
            self.assertIn("Successful stops: 0", observed)
            self.assertIn("Proxy started on 127.0.0.1", observed)

    @staticmethod
    def picker_with_focus_gap():
        # The first query or the stability check can land in the X11 focus handoff.
        missing = (1, b"", b"XGetWindowProperty[_NET_ACTIVE_WINDOW] failed (code=1)\n"
                           b"xdo_get_active_window reported an error\n")
        gui = GraphicalChecks()
        gui.window = "111"
        gui.window_owner = MagicMock(pid=123)
        gui.window_owner.poll.return_value = None
        gui.xenv = {}
        gui.start = lambda args, env: args
        gui.observe, gui.type_value, gui.act = MagicMock(), MagicMock(), MagicMock()
        return gui, missing

    def test_picker_rechecks_owner_and_type_after_a_missing_active_window(self):
        gui, missing = self.picker_with_focus_gap()
        focus = ("xdotool", "getactivewindow")
        owner = ("xdotool", "getwindowpid", "222")
        kind = ("xprop", "-id", "222", "_NET_WM_WINDOW_TYPE")
        checks = [(focus, (0, b"222\n", b"")), (owner, (0, b"123\n", b"")),
                  (kind, (0, b"_NET_WM_WINDOW_TYPE_DIALOG\n", b""))]
        responses = [(focus, missing), *checks, (focus, missing), *checks, checks[0]]

        def finish(args, timeout):
            expected, result = responses.pop(0)
            self.assertEqual(args, expected)
            gui.act.assert_not_called()
            gui.type_value.assert_not_called()
            return result

        gui.finish = finish
        with patch("time.sleep"):
            gui.open_from("example.json")
        self.assertFalse(responses)
        gui.type_value.assert_called_once_with("example.json")
        self.assertEqual([item.args for item in gui.act.call_args_list], [("key", "ctrl+l"), ("key", "Return")])

    def test_missing_focus_is_bounded_and_only_tolerated_during_picker_wait(self):
        gui, missing = self.picker_with_focus_gap()
        focus = ("xdotool", "getactivewindow")
        with patch("time.sleep"):
            gui.finish = MagicMock(return_value=missing)
            with self.assertRaisesRegex(Unknown, "native picker not focused"):
                gui.open_from("example.json")
            self.assertEqual(gui.finish.call_count, 60)
            with self.assertRaises(AssertionError):
                gui.x(*focus)  # A final check outside the picker wait stays strict.
            gui.window_owner.poll.return_value = 0
            with self.assertRaisesRegex(AssertionError, "picker owner exited"):
                gui.open_from("example.json")
        gui.type_value.assert_not_called()
        gui.act.assert_not_called()

    def test_picker_rejects_other_errors_and_unrelated_windows_without_input(self):
        gui, missing = self.picker_with_focus_gap()
        with patch("time.sleep"):
            for error in ((2, b"", missing[2]), (1, b"222", missing[2]), (1, b"", b"cannot open display")):
                gui.finish = MagicMock(return_value=error)
                with self.subTest(error=error), self.assertRaisesRegex(AssertionError, "display command xdotool"):
                    gui.open_from("example.json")
                gui.finish.assert_called_once()
            gui.finish = MagicMock(side_effect=[missing, (0, b"222\n", b""), (0, b"999\n", b"")])
            with self.assertRaisesRegex(AssertionError, "foreign picker"):
                gui.open_from("example.json")
        gui.act.assert_not_called()
        gui.type_value.assert_not_called()

    def test_save_waits_for_the_native_dialog_before_typing(self):
        gui = GraphicalChecks()
        gui.window = "111"
        gui.window_owner = type("Owner", (), {"pid": 123})()
        focused = iter(["111", "222", "222"])
        checked = []

        def query(*args):
            if args == ("xdotool", "getactivewindow"):
                return next(focused)
            if args == ("xdotool", "getwindowpid", "222"):
                return "123"
            self.assertEqual(args, ("xprop", "-id", "222", "_NET_WM_WINDOW_TYPE"))
            checked.append(True)
            return "_NET_WM_WINDOW_TYPE(ATOM) = _NET_WM_WINDOW_TYPE_DIALOG"

        gui.x = query
        gui.observe = lambda label: None
        gui.type_value = lambda path: self.assertTrue(checked, "typing before dialog focus")
        with tempfile.TemporaryDirectory() as folder, patch("time.sleep"):
            output = Path(folder) / "save.json"

            def submit(*args):
                self.assertEqual(args, ("key", "Return"))
                output.touch(mode=0o600)
                output.write_bytes(b"{}")

            gui.act = submit
            if os.name == "nt":
                # Windows reports group/world mode bits even for a 0600 export.
                with self.assertRaisesRegex(AssertionError, "public GUI export"):
                    gui.save_to(output)
            else:
                gui.save_to(output)

    def test_routing_owner_import_runs_before_the_independent_gui_phase(self):
        case = object.__new__(Cases)
        case.boot = lambda: None
        case.call = lambda *args, **kwargs: None
        rules = {
            "ignore_rules": True,
            "direct_domain_suffixes": ["example.test"],
            "block_quic_udp_443": True,
        }
        case.data = lambda *args: {"routing": {"rules": rules}}
        case.attach = lambda: self.fail("frontend requested before C05 display setup")
        case.put = lambda name, data: name
        verified = []
        case.verify = verified.append
        case.cold = lambda: None
        with tempfile.TemporaryDirectory() as root:
            case.root = Path(root)
            case.C05()
        self.assertEqual(verified, [route(["direct.test"])] * 5)

    def test_ocr_limits_parallelism_without_changing_the_desktop_environment(self):
        gui = GraphicalChecks()
        gui.xenv = {"DISPLAY": ":992", "OMP_THREAD_LIMIT": "4"}
        launches = []
        gui.start = lambda args, env: launches.append(env)
        gui.finish = lambda process, timeout: (0, b"text", b"")
        gui.x("tesseract", "capture.png", "stdout")
        gui.x("xdpyinfo")
        self.assertEqual(launches[0], {"DISPLAY": ":992", "OMP_THREAD_LIMIT": "1"})
        self.assertEqual(launches[1]["OMP_THREAD_LIMIT"], "4")

    def test_each_direct_case_has_a_sealed_body_and_closed_observations(self):
        self.assertEqual(
            set(contract.CASES),
            {f"C{i:02}" for i in range(1, 11)}
            | {f"D{i:02}" for i in range(1, 13)}
            | {"O04", "O05", "O06", "C19", "C20", "I01"},
        )
        for path in contract.PAYLOAD:
            self.assertTrue((REPO / path).is_file(), path)
        for case in contract.CASES:
            with self.subTest(case=case):
                self.assertTrue(callable(getattr(Cases, case)))
                req = request(case)
                result = receipt(req)
                self.assertIs(contract.validate_result(result, req, "run"), result)
                for field in result["observations"]:
                    damaged = receipt(req)
                    del damaged["observations"][field]
                    with self.assertRaises(ValueError):
                        contract.validate_result(damaged, req, "run")

    def test_no_cross_case_boot_or_phase_and_no_success_claim_on_uncertainty(self):
        req = request()
        result = receipt(req)
        for change in (
            dict(bootId=str(uuid.uuid4())),
            dict(schemaVersion=True),
            dict(caseId="D02"),
            dict(phase="before-reboot"),
            dict(route="mcp"),
            dict(runtimeSha256="0" * 64),
            dict(status="unknown"),
            dict(observedBootId=str(uuid.uuid4())),
            dict(evidenceSha256=None),
            dict(unknown=True),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                contract.validate_result(dict(result, **change), req, "run")
        for status in ("failed", "unknown"):
            empty = dict(result, status=status, observations={})
            self.assertIs(contract.validate_result(empty, req, "run"), empty)
        for change in (
            dict(phase="run"),
            dict(correlationId="../escape"),
            dict(targetSha256=req["baseSha256"]),
            dict(family="rpm"),
            dict(sourceSha="HEAD"),
            dict(caseId="D13"),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                contract.validate_request(dict(req, **change), "run")

    def test_fresh_install_requires_xdg_and_only_the_displayed_apt_delta(self):
        initial = "base\t1\tinstalled\n"
        plan = "Inst xdg-utils (1 ubuntu)\nInst vpn-control (2 local)\n"
        delta = "vpn-control\t2\tinstalled\nxdg-utils\t1\tinstalled\n"
        self.assertEqual(verify_plan(initial, plan, initial + delta), ["vpn-control", "xdg-utils"])
        for wrong in (
            initial,
            delta,
            initial + delta + "unrelated\t1\tinstalled\n",
            initial + delta.replace("installed", "unpacked"),
            initial + delta.replace("2", "3"),
        ):
            with self.assertRaises(AssertionError):
                verify_plan(initial, plan, wrong)

    def test_same_launcher_with_other_application_is_not_the_target(self):
        # Tar uses POSIX names. Avoid a Windows drive prefix and backslashes.
        with (tempfile.TemporaryDirectory() as temp,
              contextlib.chdir(temp) if os.name == "nt" else contextlib.nullcontext()):
            base = Path(".") if os.name == "nt" else Path(temp)
            launcher, application = base / "launcher", base / "desktop.jar"
            payload = io.BytesIO()
            with tarfile.open(fileobj=payload, mode="w") as archive:
                for path in (launcher, application):
                    path.write_text(path.name)
                    archive.add(path)
            payload.seek(0)
            self.assertEqual(2, len(package_identity(payload, launcher, application)))
            application.write_text("stale")
            payload.seek(0)
            with self.assertRaises(AssertionError):
                package_identity(payload, launcher, application)

    def test_admission_binds_every_file_package_and_correlation(self):
        # Only the immutable root ownership is specific to the guest.
        with tempfile.TemporaryDirectory() as temp, patch.object(contract, "trusted"):
            req = request()
            stage = Path(temp) / req["correlationId"]
            files = {}

            def add(name, content=b"test"):
                path = stage / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
                files[name] = contract.file_hash(path)
                return path

            for name in contract.PAYLOAD:
                add("source/" + name)
            add("fixture/snapshot.json")
            add("fixture/fixture-receipt.json")
            for kind in ("target", "base"):
                name = f"fixture/packages/{kind}/vpn-control_2.0.1-1_amd64.deb"
                add(name, kind.encode())
                req[kind + "Sha256"] = files[name]
            index = stage / "stage-manifest.json"

            def seal(data):
                add("request.json", json.dumps(data).encode())
                index.write_text(json.dumps(dict(schemaVersion=1, files=files)))

            seal(req)
            self.assertEqual(contract.verify_stage(stage, "run"), req)
            for change in (dict(targetSha256="b" * 64), dict(correlationId=str(uuid.uuid4()))):
                seal(dict(req, **change))
                with self.assertRaises(ValueError):
                    contract.verify_stage(stage, "run")
            seal(req)
            (stage / "source" / contract.PAYLOAD[-1]).write_text("changed")
            with self.assertRaises(ValueError):
                contract.verify_stage(stage, "run")
            add("source/" + contract.PAYLOAD[-1])
            (stage / "source" / contract.PAYLOAD[0]).unlink()
            with self.assertRaises(ValueError):
                contract.verify_stage(stage, "run")
            del files["source/" + contract.PAYLOAD[0]]
            seal(req)
            with self.assertRaises(ValueError):
                contract.verify_stage(stage, "run")

    def test_stage_refuses_repeated_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "data"
            file.write_bytes(b'{"caseId":"C01","caseId":"C01"}')
            with self.assertRaises(ValueError):
                contract.read_json(file)

    @unittest.skipUnless(os.name == "posix", "POSIX link ownership and permissions")
    def test_stage_refuses_links(self):
        # Only the staged owner is synthetic. A local UID would reject the file before checking its links.
        lstat = Path.lstat

        def root_owned(path):
            info = lstat(path)
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink)

        with tempfile.TemporaryDirectory() as temp, patch.object(Path, "lstat", root_owned):
            file = Path(temp) / "data"
            file.write_bytes(b"{}")
            file.chmod(0o600)
            contract.trusted(file)
            link = Path(temp) / "alias"
            link.symlink_to(file)
            with self.assertRaisesRegex(ValueError, "Insecure desktop staging"):
                contract.trusted(link)
            other = Path(temp) / "hardlink"
            other.hardlink_to(file)
            with self.assertRaisesRegex(ValueError, "Unexpected link"):
                contract.trusted(file)

    @unittest.skipUnless(os.name == "posix", "POSIX private directory claim")
    def test_single_use_and_private_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            req = request()
            root = driver.claim(home, req["correlationId"])
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                driver.claim(home, req["correlationId"])

    @unittest.skipUnless(os.name == "posix", "POSIX symlink and directory claim")
    def test_evidence_symlink_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            (home / "target").mkdir(mode=0o700)
            (home / "acceptance").symlink_to(home / "target")
            with self.assertRaises(AssertionError):
                driver.claim(home, request()["correlationId"])
            self.assertEqual(list((home / "target").iterdir()), [])

    def start_child(self, session, args):
        # Keep real child processes and streams even on hosts without Linux process birth ticks.
        if sys.platform != "linux":
            self.enterContext(patch("linux_acceptance_desktop_session.ticks", return_value=123))
        return session.start(args)

    def test_real_child_raw_streams_and_unsettled_reply(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            req = request()
            if os.name == "posix":
                root = driver.claim(home, req["correlationId"])
            else:
                root = home / "run"
                root.mkdir()
            session = DesktopSession(root, req, REPO)
            child = self.start_child(
                session,
                [
                    sys.executable,
                    "-IB",
                    "-c",
                    'import json; print(json.dumps({"code":"OUTCOME_UNKNOWN","final":False,"operationId":"original"}))',
                ]
            )
            with self.assertRaises(Unknown):
                session.read(child)
            self.assertEqual(json.loads((child.folder / "stdout").read_bytes())["operationId"], "original")
            self.assertEqual(session.counter, 1)
            self.assertFalse(session.active)

    @unittest.skipUnless(os.name == "posix", "POSIX endpoint ownership and permissions")
    def test_second_user_checks_cannot_substitute_a_public_endpoint(self):
        with tempfile.TemporaryDirectory() as temp:
            req = request("D08")
            home = Path(temp)
            root = driver.claim(home, req["correlationId"])
            session = DesktopSession(root, req, REPO)
            child = self.start_child(session, [sys.executable, "-IB", "-c", "import time; time.sleep(20)"])
            try:
                session.owner = child
                session.work.mkdir()
                session.ep = {"controllerId": str(uuid.uuid4())}
                session.endpoint.write_text(json.dumps(session.ep))
                session.endpoint.chmod(0o600)
                session.guard()
                session.endpoint.chmod(0o644)
                with self.assertRaises(Unknown):
                    session.second_user()
                self.assertEqual(session.counter, 1)
            finally:
                child.terminate()
                session.finish(child)

    def test_subscription_list_is_newest_first(self):
        # An add prepends, and deleting the oldest leaves the others in that same order.
        ids = ["from-url", "from-stdin", "from-file", "from-qr"]
        rows = [dict(id=x) for x in ["from-qr", "from-file", "from-stdin", "from-url"]]
        newest_first(rows, ids)
        newest_first(rows[:-1], ids[1:])
        with self.assertRaises(AssertionError):
            newest_first(rows[::-1], ids)
        with self.assertRaises(AssertionError):
            newest_first(rows[:-1], ids)

    def test_routing_readback_ignores_only_the_generated_timestamp(self):
        original = route(["first.test", "second.test"])
        reread = dict(json.loads(original), exported_at="2026-12-22")
        self.assertEqual(routing_payload(original), routing_payload(reread))
        reread["rules"]["direct_domain_suffixes"].reverse()
        self.assertNotEqual(routing_payload(original), routing_payload(reread))
        for altered in (dict(reread, extra=True), dict(reread, version=1)):
            with self.assertRaises(AssertionError):
                routing_payload(altered)

    def test_cache_recipe_has_exact_order_and_independent_utf8(self):
        link = "socks://127.0.0.1:28081#東京 🌍"
        stored = stored_socks_location(link)
        self.assertTrue(stored.startswith('{"type":"socks","protocol":"socks","remarks":"東京 🌍",'))
        self.assertTrue(stored.endswith('"raw_link":"' + link + '"}'))
        with self.assertRaises(AssertionError):
            stored_socks_location("socks://other.example:28081#A")


if __name__ == "__main__":
    unittest.main()
