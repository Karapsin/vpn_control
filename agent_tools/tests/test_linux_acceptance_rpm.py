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
