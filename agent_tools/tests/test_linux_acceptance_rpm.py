"""Closed Fedora inputs, transaction probes and paced update fixtures."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch
import sys
import subprocess

from agent_tools import linux_acceptance_rpm as rpm


def module(name):
    path = Path(__file__).resolve().parents[2] / "scripts/integration" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fixture = module("linux_acceptance_rpm_fixture")
with patch.dict(sys.modules, {"linux_acceptance_rpm_fixture": fixture}):
    variant = module("linux_acceptance_rpm_variant")


def uid():
    return str(uuid.uuid4())


def request(case="I05"):
    return dict(schemaVersion=1, correlationId=uid(), deploymentId=uid(), bootId=uid(),
                sourceSha="e" * 40, family="rpm", route="direct", caseId=case,
                baseSha256="1" * 64, targetSha256="2" * 64, runtimeSha256="3" * 64)


class RpmReceipts(unittest.TestCase):
    def installer(self, case="I06"):
        from unittest.mock import Mock
        with patch.dict(sys.modules, {"linux_fixture_auth": Mock()}):
            gui = module("linux_acceptance_rpm_gui")
        seat = object.__new__(gui.Desktop)
        owner = Mock(pid=801)
        owner.poll.return_value = None
        seat.env, seat.guest, seat.window = {}, Mock(case=case), Mock()
        seat.guest.receipt = {"builds": [{}, {"version": "2.3.14"}]}
        seat.guest.ok.return_value = dict(controllerId="owner", data=dict(
            phase="ready", compatible=True, availableVersion="2.3.14", downloadedBytes=100,
            totalBytes=100, installations=[]))
        seat.x = Mock(return_value="801")
        seat.capture = Mock(return_value=b"frame")
        seat.click = Mock()
        seat.prompt = Mock(side_effect=AssertionError("unexpected authorization"))
        return gui, seat, owner

    def test_ready_owner_with_stale_cancel_never_clicks_install(self):
        # I06. The CLI completed while the last GUI frame was still downloading.
        gui, seat, owner = self.installer()
        seat.click.side_effect = [None, None, AssertionError("clicked on a stale Cancel frame")]
        seat.install_crop = lambda frame: bytes(400 * 260 * 3)
        with patch.object(gui.time, "sleep"), self.assertRaisesRegex(TimeoutError, "Install"):
            seat.install(owner, "owner", None)
        self.assertEqual(seat.click.call_count, 2)
        seat.prompt.assert_not_called()

    def test_install_requires_consecutive_frames_and_keeps_prompt_gate(self):
        from unittest.mock import call
        for case in ("I03", "I06", "I12"):
            gui, seat, owner = self.installer(case)
            seat.capture.side_effect = [False, True, False, True, True]
            seat.install_crop = lambda frame: frame
            seat.x.side_effect = lambda *args: "Authenticate" if args[-1] == "getwindowname" else "801"
            with patch.object(gui, "install_visible", side_effect=bool), patch.object(gui.time, "sleep"), \
                    self.assertRaisesRegex(AssertionError, "unexpected authorization"):
                seat.install(owner, "owner", None)
            self.assertEqual(seat.capture.call_count, 5)
            self.assertEqual(seat.click.call_args_list, [call(781, 119), call(565, 544), call(513, 455)])
            seat.prompt.assert_called_once()
            gui.auth.read_credential_after_prompt.assert_not_called()

    def test_install_refuses_new_controller_focus_or_pending_job(self):
        for cause in ("focus", "owner", "job", "exit", "bytes"):
            gui, seat, owner = self.installer()
            seat.install_crop = lambda frame: frame
            if cause == "focus":
                seat.x.side_effect = ["801", "801", "801", "802"]
            if cause == "owner":
                seat.guest.ok.return_value["controllerId"] = "different"
            if cause == "job":
                seat.guest.ok.return_value["data"]["installations"] = [{"final": False}]
            if cause == "exit":
                owner.poll.return_value = 0
            if cause == "bytes":
                seat.guest.ok.return_value["data"]["downloadedBytes"] = 57
            with self.subTest(cause=cause), patch.object(gui, "install_visible", return_value=True), \
                    patch.object(gui.time, "sleep"), self.assertRaises(ValueError):
                seat.install(owner, "owner", None)
            self.assertEqual(seat.click.call_count, 2)
            seat.prompt.assert_not_called()

    def test_installer_crop_rejects_wrong_size_before_decoding(self):
        import struct
        for case, binary in (("I03", "convert"), ("I06", "magick"), ("I12", "magick")):
            gui, seat, _ = self.installer(case)
            header = b"\x89PNG\r\n\x1a\n" + bytes(8)
            with patch.object(gui.sp, "run") as run:
                with self.assertRaises(ValueError):
                    seat.install_crop(header + struct.pack(">II", 1280, 720))
                run.assert_not_called()
                frame = header + struct.pack(">II", 1280, 800)
                seat.install_crop(frame)
                self.assertEqual(run.call_args.args[0][0], binary)
                self.assertEqual(run.call_args.kwargs["input"], frame)

    def test_install_pixels_require_the_dialog_warning_and_both_controls(self):
        gui, _, _ = self.installer()
        rgb = bytearray((20, 31, 45) * (400 * 260))

        def fill(x, y, w, h, color):
            for j in range(y, y + h):
                i = 3 * ((j - 225) * 400 + x - 244)
                rgb[i:i + 3 * w] = bytes(color) * w

        light = (240, 245, 250)
        fill(250, 241, 195, 6, light)
        fill(250, 314, 285, 2, light)
        fill(250, 334, 300, 2, light)
        fill(567, 453, 44, 3, (140, 194, 230))  # Cancel alone
        self.assertFalse(gui.install_visible(rgb))
        fill(500, 433, 140, 48, (31, 76, 139))
        self.assertFalse(gui.install_visible(rgb))  # Unlabelled blue surface
        fill(425, 454, 36, 3, (140, 194, 230))
        fill(524, 455, 36, 3, light)
        fill(568, 455, 46, 4, light)
        self.assertTrue(gui.install_visible(rgb))
        ready = rgb.copy()
        fill(558, 455, 12, 3, light)
        self.assertFalse(gui.install_visible(rgb))  # fused label
        for region in ((244, 230, 244, 32), (246, 308, 315, 40), (410, 445, 64, 25),
                       (506, 448, 13, 16), (580, 448, 40, 20)):
            rgb[:] = ready
            fill(*region, (20, 31, 45))
            self.assertFalse(gui.install_visible(rgb))
        with self.assertRaises(ValueError):
            gui.install_visible(b"short")


    def test_download_action_requires_progress_track_cancel_and_unmasked_home(self):
        gui, seat, owner = self.installer("C15")
        rgb = bytearray(400 * 260 * 3)

        def paint(x, y, w, h, color):
            for dy in range(h):
                i = ((y - 225 + dy) * 400 + x - 244) * 3
                rgb[i:i + 3 * w] = bytes(color) * w

        white = (230, 230, 230)
        paint(250, 240, 120, 9, white)
        paint(250, 311, 14, 4, (75, 123, 229))
        paint(450, 311, 180, 4, (18, 48, 75))
        paint(250, 330, 54, 6, white)
        self.assertFalse(gui.download_visible(rgb))
        paint(568, 450, 24, 5, (140, 170, 210))
        self.assertTrue(gui.download_visible(rgb))
        self.assertFalse(gui.install_visible(rgb))
        self.assertFalse(gui.home_visible(rgb))
        paint(250, 311, 14, 4, (0, 0, 0))
        self.assertFalse(gui.download_visible(rgb))
        rgb = bytearray(len(rgb))
        paint(250, 330, 26, 5, white)
        paint(248, 470, 382, 10, (29, 78, 140))
        self.assertTrue(gui.home_visible(rgb))
        paint(550, 470, 80, 10, (29, 43, 59))  # open menu
        self.assertFalse(gui.home_visible(rgb))

    def test_window_waits_for_first_active_window_and_exact_frontend(self):
        from unittest.mock import Mock
        with patch.dict(sys.modules, {"linux_fixture_auth": Mock()}):
            gui = module("linux_acceptance_rpm_gui")
        seat = object.__new__(gui.Desktop)
        seat.guest, seat.env, seat.capture = Mock(), {}, Mock()
        states = iter([(1, b""), (0, b"VPN Control"), (0, b"845"), (0, b"VPN Control"), (0, b"849")])

        def run(role, command, env, ok=(0,)):
            self.assertEqual(command[:2], ["xdotool", "getactivewindow"])
            rc, out = next(states)
            if rc not in ok:
                raise ValueError("window exited 1")
            return rc, out

        seat.guest.run.side_effect = run
        with patch.object(gui.time, "sleep"):
            seat.window(Mock(pid=849))
        self.assertEqual(list(states), [])
        seat.capture.assert_called_once()
        seat.guest.run.side_effect = None
        seat.guest.run.return_value = (1, b"")
        with patch.object(gui.time, "sleep"), self.assertRaisesRegex(RuntimeError, "frontend"):
            seat.window(Mock(pid=849))
        seat.capture.assert_called_once()

    def test_fresh_install_keeps_the_exited_owner_until_terminal_evidence(self):
        from unittest.mock import Mock
        guest_driver = module("linux_acceptance_rpm")
        guest = guest_driver.Guest(Path("evidence"), Path("stage"), request(), {})
        guest.event = Mock()
        guest.run = Mock()
        owner = Mock(pid=515)
        reply = dict(data=dict(jobId=uid()), operationId=uid())
        pending = dict(phase="WAITING_FOR_EXIT")
        done = dict(phase="SUCCEEDED")
        public = Mock()
        calls = iter((pending, done))

        def protected(job_id):
            self.assertEqual(job_id, reply["data"]["jobId"])
            owner.wait.assert_not_called()
            owner.poll.assert_not_called()
            return next(calls)

        public.protected_receipt.side_effect = protected
        process = dict(pid=515, ticks=47, ppid=guest_driver.os.getpid(), state="Z")
        with patch.multiple(guest_driver, policy=rpm, public=public, create=True), \
                patch.object(guest_driver, "proc", return_value=process):
            self.assertEqual(guest.dispatched(owner, reply), done)
        owner.wait.assert_called_once()
        self.assertTrue(guest.observations["unreapedOwner"])

    def test_closed_success_and_nonpassing_receipts(self):
        for case in rpm.CASES:
            with self.subTest(case=case):
                req = request(case)
                facts = dict(controllerId=uid(), operationId=uid(), jobId=uid(), verified=True,
                             savedState=True, ready=True, quiet=True, privateState=True)
                facts.update(dict.fromkeys(rpm._EXTRA[case], True))
                if case not in ("I06", "I07"):
                    facts.update(originControllerId=uid(), recovered=True)
                if case == "O17":
                    facts = dict(controllerId=uid(), operationId=uid(), runtimeId=uid(), privateState=True,
                                 verified=True, quiet=True, proxyTraffic=True, unchanged=True, scheduled=True,
                                 benchmarked=True, detached=True)
                result = dict(req, observations=facts, status="passed", phase="run",
                              evidenceSha256="a" * 64, observedBootId=req["bootId"])
                self.assertEqual(result, rpm.validate_result(result, req, "run"))
                for change in (dict(status="unknown"), dict(observedBootId=uid()),
                               dict(family="deb"), dict(route="mcp"), dict(caseId="I13"),
                               dict(observations=dict(facts, quiet=False)),
                               dict(observations=dict(facts, operationId=facts["controllerId"]))):
                    with self.assertRaises(ValueError):
                        rpm.validate_result(dict(result, **change), req, "run")
                for key in facts:
                    with self.assertRaises(ValueError):
                        rpm.validate_result(dict(result, observations={k: v for k, v in facts.items() if k != key}),
                                            req, "run")
                for status in ("failed", "unknown"):
                    rpm.validate_result(dict(result, observations={}, status=status), req, "run")

    def test_reject_unadmitted_input(self):
        req = request()
        for changed in (dict(caseId="O16"), dict(schemaVersion=True), dict(targetSha256=req["baseSha256"]),
                        dict(override=True), dict(correlationId="../bad"), dict(bootId=uid().upper()),
                        dict(route="replay"), dict(runtimeSha256="fake")):
            with self.assertRaises(ValueError):
                rpm.validate_request(dict(req, **changed), "run")
        with self.assertRaises(ValueError):
            rpm.validate_request(req, "after-reboot")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux RPM helper")
    def test_qualified_conflict_and_separately_armed_trigger(self):
        proof = Path("/run/probe")
        conflict = variant.spec_text("I08", "3.0.1", "fixture", proof)
        self.assertIn("Conflicts: vpn-control(x86-64) = 3.0.1-1", conflict)
        self.assertNotIn("%triggerin", conflict)
        trigger = variant.spec_text("I11", "3.0.1", "fixture", proof)
        self.assertIn("%triggerin -p /usr/bin/python3 -- vpn-control = 3.0.1-1", trigger)
        source = trigger.split("3.0.1-1\n", 1)[1]
        with tempfile.TemporaryDirectory() as tmp:
            proof = Path(tmp) / "proof"
            source = source.replace("/run/probe", str(proof))
            result = subprocess.run([sys.executable, "-IB", "-"], input=source.encode(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(result.stdout)
            self.assertFalse(proof.exists())
        for unsafe in ("1\n%post", "1.2", "1.2.3;"):
            with self.assertRaises(ValueError):
                variant.spec_text("I11", unsafe, "fixture", proof)

    def test_update_manifest_from_matching_immutable_pair(self):
        for family in ("deb", "rpm"):
            with self.subTest(family=family), tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp)
                root = stage / "private"
                root.mkdir()
                req = dict(request(), family=family)
                builds = []
                for label, version in (("base", "1.0.1"), ("target", "1.0.2")):
                    assets = []
                    directory = stage / "fixture/packages" / label
                    directory.mkdir(parents=True)
                    for kind in ("rpm", "deb"):
                        name = label + "." + kind
                        data = name.encode()
                        digest = hashlib.sha256(data).hexdigest()
                        assets.append(dict(fileName=name, packageType=kind, sha256=digest,
                                           sizeBytes=len(data), platform="linux", displayVersion=version))
                        if kind == family:
                            (directory / name).write_bytes(data)
                            req[label + "Sha256"] = digest
                    builds.append(dict(assets=assets, label=label, version=version, codeFingerprint="c",
                                       sourceFingerprint="f"))
                receipt = dict(builds=builds, testOnly=True, productionTrustChanged=False,
                               sourceFingerprint="f", manifest=dict(assets=builds[1]["assets"]))
                path = stage / "fixture/fixture-receipt.json"
                path.write_text(json.dumps(receipt))
                derived = fixture.package_pair(root, stage, req)
                self.assertEqual(json.loads(path.read_bytes()), receipt)
                self.assertEqual([a["packageType"] for a in derived["manifest"]["assets"]], [family])
                self.assertEqual(derived["sourceSha"], req["sourceSha"])
                with self.assertRaises(FileExistsError):
                    fixture.package_pair(root, stage, req)
                (directory / ("target." + family)).write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    fixture.package_pair(stage, stage, req)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process evidence")
class RpmDriver(unittest.TestCase):
    def test_command_journal_records_role_and_exit(self):
        runner = module("linux_acceptance_rpm")
        runner.fixture = fixture
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            guest = runner.Guest(directory, directory, request(), {})
            self.assertEqual(guest.run("idle", ["/usr/bin/true"]), (0, b""))
            records = [json.loads(path.read_bytes()) for path in sorted(directory.glob("*.json"))]
            self.assertEqual([row["role"] for row in records], ["idle"] * 3)
            self.assertEqual(records[2]["exit"], 0)

    def test_locked_account_checked_through_pipe(self):
        # Fedora's passwd_t may write a pipe but silently drops direct output
        # to user_home_t files. Keep that confinement in effect.
        runner = module("linux_acceptance_rpm")
        runner.fixture = fixture
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            guest = runner.Guest(directory, directory, request(), {})
            script = directory / "passwd"
            script.write_text("#!/bin/sh\nif test -p /dev/stdout; then echo 'vpnfixture L'; fi\n")
            script.chmod(0o700)
            with patch.dict("os.environ", {"PATH": tmp}), patch.object(guest, "jobs", return_value=[]):
                original = guest.run

                def command(role, *args, **kwargs):
                    return original(role, *args, **kwargs) if role == "account" else (0, b"")

                with patch.object(guest, "run", side_effect=command):
                    guest.quiet()

    def test_public_location_input_is_one_real_line(self):
        runner = module("linux_acceptance_rpm")
        runner.traffic = module("linux_acceptance_traffic")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            guest = runner.Guest(root, root, request(), {})
            with patch.object(guest, "ok"), patch.object(guest, "check_settings"):
                guest.configure(uid())
            self.assertEqual((root / "location.txt").read_text().splitlines(), ["socks://127.0.0.1:28081#A"])


class ScheduledIdentity(unittest.TestCase):
    def test_real_refresh_must_retain_owner_runtime_and_config(self):
        scheduler = module("linux_acceptance_rpm_scheduled")
        row = dict(controllerId=uid(), data=dict(runtimeId=uid(), runtimeStartedAt=101,
                                                selectedLocationId="A", activeLocationId="A"))
        scheduler.assert_continuity(row, row, "original", "original")
        for changed, config in ((dict(row, controllerId=uid()), "original"),
                                (dict(row, data=dict(row["data"], runtimeId=uid())), "original"),
                                (dict(row, data=dict(row["data"], runtimeStartedAt=102)), "original"),
                                (dict(row, data=dict(row["data"], selectedLocationId="B")), "original"),
                                (row, "new ports")):
            with self.assertRaises(ValueError):
                scheduler.assert_continuity(row, changed, "original", config)


@unittest.skipUnless(sys.platform.startswith("linux"), "Fedora frontend journal")
class ScheduledClose(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock
        self.driver = module("linux_acceptance_rpm")
        scheduler = module("linux_acceptance_rpm_scheduled")
        self.enterContext(patch.dict(sys.modules, {"linux_acceptance_rpm_scheduled": scheduler}))
        with patch.dict(sys.modules, {"linux_fixture_auth": Mock()}):
            gui = module("linux_acceptance_rpm_gui")
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.g = g = Mock(case="O17", root=root, workspace=root, traffic=root, env={})
        self.front = Mock(pid=11167)
        self.front.poll.return_value = None
        self.front.wait.side_effect = self.wait
        g.new_owner.return_value = self.front, "owner"
        self.identity = dict(pid=11167, uid=1000, ticks=56136, ppid=11055, state="S")
        (root / "0040-started.json").write_text(json.dumps(dict(role="frontend", process=self.identity)))
        self.driver.proc = Mock(return_value=self.identity)
        self.driver.gui = Mock()
        self.driver.traffic, self.driver.fixture = Mock(), fixture
        seat = self.driver.gui.Desktop.return_value = object.__new__(gui.Desktop)
        seat.window, seat.guest, seat.env = Mock(), g, g.env
        self.descriptor = root / "frontend.port"
        self.descriptor.touch()
        config = root / "runtime/a/config.json"
        config.parent.mkdir(parents=True)
        config.touch()
        (root / "subscription").touch()
        digest = fixture.digest(root / "subscription")
        (root / "subscription.jsonl").write_text(json.dumps(dict(via="A", sha=digest)))
        self.requests = []
        self.exit_code, self.keep, self.pending = 0, False, False
        self.reply = {
            ("xdotool", "getactivewindow"): "4194311",
            ("xdotool", "getwindowpid", "4194311"): "11167",
            ("xdotool", "getwindowname", "4194311"): "VPN Control",
            ("xprop", "-root", "_NET_CLIENT_LIST", "_NET_ACTIVE_WINDOW"):
                "_NET_CLIENT_LIST(WINDOW): window id # 0x400007\n_NET_ACTIVE_WINDOW(WINDOW): window id # 0x400007",
            ("xprop", "-id", "4194311", "WM_PROTOCOLS"): "WM_PROTOCOLS(ATOM): protocols  WM_DELETE_WINDOW, WM_TAKE_FOCUS",
            ("xwininfo", "-id", "4194311"): "  Map State: IsViewable",
        }
        g.run.side_effect = self.command
        g.ok.side_effect = self.cli

    def cli(self, flag, controller, *args):
        self.assertEqual((flag, controller), ("--controller-id", "owner"))
        if args == ("status",) and self.requests:
            raise StopIteration("post-detach continuity")
        return dict(controllerId=controller, data=dict(
            id="a", locations=[dict(name="A", id="a"), dict(name="B")], committed=True, secondaryStatus="ok",
            activeMode="proxy-only", runtimeRunning=True, selectedLocationId="a", activeLocationId="a"))

    def command(self, role, command, env):
        cmd = tuple(command)
        if cmd == ("xdotool", "key", "alt+F4"):
            return 0, b""  # O17 event 0124 succeeded but the same visible client survived.
        if cmd == ("xdotool", "windowquit", "4194311"):
            self.requests.append(cmd)
            if self.pending:
                raise subprocess.TimeoutExpired(command, 90)
            return 0, b""
        return 0, (self.reply[cmd] + "\n").encode()

    def wait(self, timeout):
        if not self.requests:
            raise subprocess.TimeoutExpired("frontend", timeout)
        if not self.keep:
            self.descriptor.unlink()
        return self.exit_code

    def exercise(self):
        self.driver.Guest.execute(self.g)

    def test_ignored_keyboard_still_closes_one_managed_frontend(self):
        with self.assertRaisesRegex(StopIteration, "post-detach continuity"):
            self.exercise()
        self.assertEqual(len(self.requests), 1)
        self.assertFalse(self.descriptor.exists())
        self.front.wait.assert_called_once_with(timeout=20)
        self.g.event.assert_any_call("close-intent", process=self.identity, window=4194311,
                                     protocol="WM_DELETE_WINDOW")
        self.assertFalse(any("alt+F4" in c.args[1] for c in self.g.run.call_args_list))

    def test_wrong_receiver_refused_before_close(self):
        for cmd, text in list(self.reply.items()):
            wrong = "0"
            if cmd[:2] == ("xprop", "-root"):
                wrong = text.replace("0x400007", "0x400007, 0x400008", 1)
            elif cmd[-1] == "WM_PROTOCOLS":
                wrong = text.replace("WM_DELETE_WINDOW", "NOT_WM_DELETE_WINDOW")
            with self.subTest(command=cmd), patch.dict(self.reply, {cmd: wrong}), self.assertRaises(ValueError):
                self.exercise()
        self.driver.proc.return_value = dict(self.identity, ticks=56137)
        with self.assertRaises(ValueError):
            self.exercise()
        self.assertFalse(self.requests)
        self.front.wait.assert_not_called()

    def test_uncertain_close_has_no_fallback(self):
        self.pending = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.exercise()
        self.assertTrue(self.g.uncertain)
        self.assertEqual(len(self.requests), 1)
        self.front.wait.assert_not_called()

    def test_surviving_endpoint_cannot_pass(self):
        self.keep = True
        with self.assertRaises(ValueError):
            self.exercise()
        self.assertTrue(self.g.uncertain)
        self.assertEqual(len(self.requests), 1)

    def test_frontend_crash_is_not_a_detach(self):
        self.exit_code = 1
        with self.assertRaises(ValueError):
            self.exercise()
        self.assertTrue(self.g.uncertain)
        self.assertEqual(len(self.requests), 1)

    def test_focus_change_before_send_blocks_close(self):
        def changed(role, command, env):
            if command == ["xdotool", "getactivewindow"] and self.g.run.call_count > 1:
                return 0, b"4194312"
            return self.command(role, command, env)

        self.g.run.side_effect = changed
        with self.assertRaisesRegex(ValueError, "lost focus"):
            self.exercise()
        self.assertFalse(self.requests)

    def test_still_attached_after_targeted_close_is_unknown(self):
        self.front.wait.side_effect = subprocess.TimeoutExpired("frontend", 20)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.exercise()
        self.g.event.assert_any_call("close-timeout", window=4194311, endpoint=True)
        self.assertTrue(self.g.uncertain)
        self.assertEqual(len(self.requests), 1)
