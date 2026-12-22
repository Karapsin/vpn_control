"""Fast checks for runtime receipt, continuity and validation probe oracles."""
import copy
from contextlib import nullcontext
import json
from pathlib import Path, PurePosixPath
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, call, patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts/integration"), str(ROOT / "agent_tools")]
import linux_acceptance_runtime_cases as cases
import linux_acceptance_runtime_contract as runtime
import linux_acceptance_runtime_gui as gui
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
