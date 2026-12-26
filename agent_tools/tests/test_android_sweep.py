"""Exercise the Android operation journal and worker control flow without launching a device."""
import copy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent_tools import android_acceptance_sweep as sweep
from agent_tools.tests.test_android_acceptance import family, request, uid


@unittest.skipUnless(os.name == "posix", "Local Android emulators are managed on Linux")
class AndroidJournalTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name).resolve()
        self.frozen = family()
        self.action = request(self.frozen)
        self.guest = self._guest()
        self.enterContext(patch.object(sweep.freeze, "load", return_value=self.frozen))
        self.enterContext(patch.object(sweep.matrix, "check_conflicts"))
        self.enterContext(patch.object(sweep.freeze.store, "verify_source"))
        self.deploy = self.enterContext(patch.object(sweep.guest, "deployment", return_value=self.guest))
        self.identity = self.enterContext(patch.object(sweep.guest, "identity", return_value=self.guest["main"]))
        self.execute = self.enterContext(patch.object(sweep.runner, "execute", side_effect=self.perform))
        self.review = self.enterContext(patch.object(sweep.runner, "review", side_effect=self.reopen))

    def _guest(self):
        folder = self.repo / uid()
        folder.mkdir()
        return dict(main=dict(lease=dict(binding=dict(deployment=self.action["deploymentId"], root=str(folder)),
                                         actor=dict(pid=42, start=uid()), bootId=uid())))

    def network_device(self, dumps=None, *, api=35):
        from scripts.android_parity import Device

        main = self.guest["main"]
        lease = main["lease"]
        root = Path(lease["binding"]["root"])
        identity = dict(bootId=lease["bootId"], api=api, uid="2000", avd="test", serial="emulator-5600",
                        heapGrowthLimit="48m" if api == 29 else "192m", abi="x86_64")
        lease["binding"]["environment"] = {"HOME": str(root)}
        main["prepared"] = dict(identity=identity, daemon={"pid": 17}, cliSha256="a"*64)
        self.frozen["tooling"] = {"sdkFiles": {"platform-tools/adb": "b"*64}}
        self.frozen["inputs"] = {"scripts/android_parity.py": {"sha256": "c"*64}}
        self.enterContext(patch.object(sweep.guest, "paths", return_value=(self.repo, self.repo / "vpn-control")))

        def shell(command, service, *, timeout):
            self.assertEqual(command, "dumpsys")
            self.assertLessEqual(timeout, 10)
            return dumps[service]

        table = 1003 if api == 29 else 1016
        path = f"10.0.2.2 dev wlan0 table {table} src 10.0.2.16 uid 2000 \n    cache \n"
        route = SimpleNamespace(returncode=0, stdout=path.encode(), stderr=b"")
        device = SimpleNamespace(api=api, verify_identity=lambda: identity.copy(), shell=shell,
                                 adb_run=Mock(return_value=route))

        def open_device(folder, trace, cli, artifacts):
            self.assertEqual((folder, trace.parent, cli, artifacts),
                             (root, root, self.repo / "vpn-control", self.repo / "apk"))
            trace.mkdir(mode=0o700)
            device.root = trace
            sweep.journal(trace / "deployment.json",
                          dict(lease=lease, server={"pid": 17}, cliSha256="a"*64,
                               adbSha256="b"*64, toolSha256="c"*64))
            return device

        self.enterContext(patch.object(Device, "open", side_effect=open_device))
        return device

    def reject_cellular(self, route, dumps):
        self.network_device(dumps)
        origin = None
        if route == "mcp":
            origin = dict(requestId=uid(), server=dict(pid=5, ticks=10, hostBootId=uid()))
            self.enterContext(patch.object(sweep, "_direct_proof"))
            self.enterContext(patch.object(sweep, "_mcp_origin", return_value=origin))
            self.enterContext(patch.object(sweep, "_dispatch_record", return_value={"head": "d"*40}))
        data = dict(self.action, api=35, caseId="R14")
        with self.assertRaisesRegex(AssertionError, "cellular"):
            sweep._reserve(self.repo, self.frozen, data, route, origin)
        self.assertFalse((self.repo / sweep.STORE / data["buildId"] / route / "35/R14").exists())
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_unselected_cellular_subscription_cannot_consume_r14(self):
        self.reject_cellular("direct", {
            "isub": "SubscriptionManagerService:\n  Logical SIM slot 0: subId=1\ndefaultSubId=1\n"
                    "defaultDataSubId=-1\nactiveDataSubId=-1\nareAllSubscriptionsLoaded=true\n"
                    "mSimState[0]=LOADED\nActive subscriptions:",
            "connectivity": "Current Networks:\n\nNetwork Requests:\n  BACKGROUND_REQUEST CELLULAR INTERNET",
        })

    def test_mcp_rejects_r14_before_writing_an_intent_or_claim(self):
        self.reject_cellular("mcp", {"isub": "", "connectivity": ""})

    def test_r14_rejects_a_replaced_daemon_before_any_radio_read(self):
        self.network_device({})
        self.guest["main"]["prepared"]["daemon"] = {"pid": 18}
        with self.assertRaisesRegex(ValueError, "different Android deployment"):
            self.reserve(dict(self.action, api=35, caseId="R14"))
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_r14_qualifies_the_prepared_guest_in_a_private_environment(self):
        device = self.network_device({})
        with patch("scripts.android_parity_runtime_underlay.qualify_cellular") as check:
            folder, intent = self.reserve(dict(self.action, api=35, caseId="R14"))
        main = self.guest["main"]
        check.assert_called_once_with(device, main["prepared"]["identity"])
        device.adb_run.assert_called_once()
        self.assertEqual(device.env, dict(main["lease"]["binding"]["environment"], PATH=os.defpath))
        self.assertEqual(sweep.stage._read(folder / "intent.json"), intent)

    def test_gateway_and_cellular_checks_wait_for_the_previous_job(self):
        from scripts.android_parity import Device
        with patch.object(Device, "open", side_effect=AssertionError("Unexpected device contact")) as opened:
            self.reserve(dict(self.action, api=35, caseId="R01"))
            with self.assertRaisesRegex(ValueError, "reconciliation"):
                self.reserve(dict(self.action, api=35, caseId="R14", correlationId=uid()))
            opened.assert_not_called()

    def test_reused_product_guest_without_gateway_cannot_consume_p04(self):
        # The original guest still showed connected Wi-Fi. Its kernel rejected the route.
        device = self.network_device()
        self.run_job(dict(self.action, api=35, caseId="P03"))
        device.adb_run.return_value = SimpleNamespace(returncode=2, stdout=b"",
                                                     stderr=b"RTNETLINK answers: Network is unreachable\n")
        data = dict(self.action, api=35, caseId="P04", correlationId=uid())
        with patch.object(sweep, "_submit") as launch, self.assertRaisesRegex(AssertionError, "gateway"):
            sweep.start(self.repo, data)
        launch.assert_not_called()
        device.adb_run.assert_called_once_with("shell", "-T", "ip", "-4", "route", "get", "10.0.2.2",
                                              timeout=5, expect=None)
        self.assertFalse((self.repo / sweep.STORE / data["buildId"] / "direct/35/P04").exists())
        self.assertEqual([self.action["correlationId"] + ".json"], os.listdir(self.repo / sweep.CLAIMS))
        self.assertEqual(1, self.execute.call_count)

    def test_mcp_missing_gateway_preserves_the_dispatch_without_claiming_the_case(self):
        from agent_tools import readiness_vm_dispatch as dispatch

        device = self.network_device()
        device.adb_run.return_value = SimpleNamespace(returncode=2, stdout=b"",
                                                     stderr=b"RTNETLINK answers: Network is unreachable\n")
        data = dict(self.action, api=35, caseId="R12")
        sha = self.frozen["build"]["sourceSha"]
        source = dict(reference=sha, head=sha, basis="origin-dev")
        original = dispatch.record_submit(self.repo, "android-acceptance-start", data, source)
        self.assertIsNotNone(original)
        origin = dict(requestId=uid(), server=dict(pid=5, ticks=10, hostBootId=uid()))
        with patch.object(sweep, "_direct_proof"), patch.object(sweep, "_mcp_origin", return_value=origin), \
                patch.object(sweep, "_submit") as launch, self.assertRaisesRegex(AssertionError, "gateway"):
            sweep.start(self.repo, data, mcp=True)
        self.assertEqual(original, dispatch._submit_record(self.repo, data["correlationId"]))
        launch.assert_not_called()
        self.assertFalse((self.repo / sweep.STORE / data["buildId"] / "mcp/35/R12").exists())
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_gateway_snapshot_rejects_other_routes_and_unreliable_observations(self):
        device = self.network_device()
        valid = device.adb_run.return_value.stdout
        for output in (b"", valid + valid, b"unreachable " + valid, valid.replace(b"wlan0", b"lo"),
                       valid.replace(b"wlan0", b"tun0"), valid.replace(b"10.0.2.2 ", b"10.0.2.3 "),
                       valid.replace(b"src ", b"via "), valid.replace(b"src 10.0.2.16", b"src 127.0.0.1"),
                       valid.replace(b"src 10.0.2.16", b"src 10.0.2.999"), valid.replace(b"table 1016 ", b""),
                       valid.replace(b"uid 2000", b"uid 0"), valid.replace(b"uid 2000", b""),
                       valid.replace(b".16 ", b".3 "), valid.splitlines()[0], valid + b"\xff", valid + b"missing\n"):
            with self.subTest(route=output), self.assertRaisesRegex(AssertionError, "gateway"):
                device.adb_run.return_value = SimpleNamespace(returncode=0, stdout=output, stderr=b"")
                self.reserve(dict(self.action, caseId="P09", api=35))
        device.adb_run.return_value = SimpleNamespace(returncode=0, stdout=valid, stderr=b"incomplete")
        with self.assertRaisesRegex(AssertionError, "gateway"):
            self.reserve(dict(self.action, caseId="D11", api=35))
        device.adb_run.return_value = SimpleNamespace(returncode=2, stdout=valid, stderr=b"")
        with self.assertRaisesRegex(AssertionError, "gateway"):
            self.reserve(dict(self.action, caseId="D06", api=35))
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_identity_must_match_before_and_after_the_gateway_lookup(self):
        device = self.network_device()
        identity = self.guest["main"]["prepared"]["identity"]
        other = dict(identity, bootId=uid())
        for observations, calls in (([other], 0), ([identity, other], 1)):
            device.adb_run.reset_mock()
            with patch.object(device, "verify_identity", side_effect=observations), \
                    self.assertRaisesRegex(AssertionError, "identity"):
                self.reserve(dict(self.action, api=35, caseId="I07"))
            self.assertEqual(calls, device.adb_run.call_count)
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_ready_gateway_on_reused_guest_preserves_the_prior_chain(self):
        device = self.network_device()
        self.run_job(dict(self.action, api=35, caseId="P03"))
        data = dict(self.action, api=35, caseId="P04", correlationId=uid())
        _, intent = self.run_job(data)
        self.assertEqual(self.action["correlationId"], intent["previous"])
        with self.assertRaisesRegex(ValueError, "already has an operation"):
            self.reserve(data)
        self.finish(data)
        device.adb_run.assert_called_once()

    def test_only_cases_using_local_peers_check_the_gateway_before_reservation(self):
        expected = {"P04", "P09", "D06", "D11", "I07", "I08"} | {f"R{i:02d}" for i in range(2, 17)}
        for api in sweep.APIS:
            for case in sweep.CASES:
                with self.subTest(api=api, case=case), patch.object(sweep, "_qualify_network") as check, \
                        patch.object(sweep, "private", side_effect=FileExistsError("reservation boundary")), \
                        self.assertRaisesRegex(FileExistsError, "reservation boundary"):
                    self.reserve(dict(self.action, api=api, caseId=case))
                if case in expected:
                    check.assert_called_once_with(self.repo, self.frozen, self.guest["main"], case)
                else:
                    check.assert_not_called()

    def test_api29_r14_checks_gateway_without_api35_cellular_preflight(self):
        device = self.network_device(api=29)
        with patch("scripts.android_parity_runtime_underlay.qualify_cellular") as cellular:
            self.reserve(dict(self.action, api=29, caseId="R14"))
        cellular.assert_not_called()
        device.adb_run.assert_called_once()

    def test_r14_needs_wifi_at_the_start_of_the_handoff_on_both_apis(self):
        device = self.network_device()
        prepared = self.guest["main"]["prepared"]
        device.adb_run.return_value.stdout = device.adb_run.return_value.stdout.replace(b"wlan0", b"eth0")
        with patch("scripts.android_parity_runtime_underlay.qualify_cellular") as cellular:
            for api in (29, 35):
                device.api = prepared["identity"]["api"] = api
                with self.subTest(api=api), self.assertRaisesRegex(ValueError, "Wi-Fi"):
                    self.reserve(dict(self.action, api=api, caseId="R14"))
            cellular.assert_called_once()
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))
        self.reserve(dict(self.action, api=35, caseId="I08"))

    def test_gateway_lookup_honors_the_remaining_network_budget(self):
        device = sweep._NetworkDevice.__new__(sweep._NetworkDevice)
        device.deadline = 12
        with patch.object(sweep.Device, "adb_run") as read, \
                patch.object(sweep.time, "monotonic", side_effect=[11.5, 12]):
            device.adb_run("shell", timeout=5, expect=None)
            with self.assertRaisesRegex(ValueError, "timed out"):
                device.adb_run("shell")
        read.assert_called_once_with("shell", timeout=0.5, expect=None)

    def test_unreachable_gateway_stops_instrumentation_before_installation(self):
        from scripts import android_parity_environment as env, android_parity_instrumentation as instrumentation

        role = "instrument-" + uid()
        root = sweep.guest.directory(self.repo, create=True)
        guest = root / role
        guest.mkdir(mode=0o700)
        cli = self.repo / "vpn-control"
        cli.write_bytes(b"fixture")
        self.frozen["tooling"] = {"sdk": "test"}
        binding = dict(operator=role, root=str(guest), secondaryOf=None, sdk="test", deployment=uid())
        artifacts = {slot + ".apk": row["sha256"] for slot, row in self.frozen["packages"].items()}
        identity = dict(api=35, bootId=uid(), uid="2000")
        sweep.journal(guest / "ready.json", dict(binding=binding))
        sweep.journal(guest / "prepared.json", dict(identity=identity, artifacts=artifacts,
                                                    cliSha256=instrumentation.digest(cli)))
        device = SimpleNamespace(api=35, root=guest / "instrumentation", verify_identity=lambda: identity,
                                 adb_run=Mock(return_value=SimpleNamespace(returncode=2, stdout=b"",
                                              stderr=b"RTNETLINK answers: Network is unreachable\n")))
        device.root.mkdir(mode=0o700)
        self.enterContext(patch.object(sweep.guest, "configure", return_value=(cli, self.repo / "apk")))
        self.enterContext(patch.object(sweep.guest, "_heap"))
        self.enterContext(patch.object(env, "_files", return_value=(binding, {})))
        for name in ("_leases", "_reservation", "_exclusive_transport"):
            self.enterContext(patch.object(env, name))
        self.enterContext(patch.object(sweep.Device, "open", return_value=device))
        with patch.object(instrumentation, "run", side_effect=AssertionError("Attempted installation")) as run, \
                self.assertRaisesRegex(AssertionError, "gateway"):
            instrumentation.campaign(self.repo, self.action["buildId"], role)
        run.assert_not_called()
        self.assertFalse((device.root / "intent.json").exists())
        self.assertFalse((guest / "product-install-intent.json").exists())

    def perform(self, repo, folder, frozen, intent, deployment, previous):
        self.assertEqual(repo, self.repo)
        self.assertEqual(previous, None if intent["previous"] is None else {"owner": intent["previous"]})
        measurement = {"owner": intent["correlationId"]}
        sweep.journal(folder / "measured.json", {"measurements": measurement})
        return measurement

    @staticmethod
    def reopen(folder, frozen, intent, deployment, previous):
        return {"measurementsSha256": sweep.freeze.fingerprint({"owner": intent["correlationId"]})}

    def reserve(self, data):
        return sweep._reserve(self.repo, self.frozen, data, "direct", None)

    def run_job(self, data):
        folder, intent = self.reserve(data)
        key = {"correlationId": intent["correlationId"]}
        self.assertEqual("unknown", sweep.status(self.repo, key, "direct")["state"])
        sweep._publish_job(folder, "worker.json", sweep._process(os.getpid()))
        self.assertEqual("running", sweep.status(self.repo, key, "direct")["state"])
        self.assertEqual(0, sweep._worker(self.repo, key["correlationId"], "direct"))
        self.assertEqual("passed", sweep.status(self.repo, key, "direct")["state"])
        self.assertTrue(sweep.collect(self.repo, key, "direct")["verified"])
        self.assertEqual("passed", sweep.status(self.repo, key, "direct")["state"])
        return folder, intent

    def finish(self, data, auxiliary=False):
        return sweep.finish_guest(self.repo, dict(correlationId=data["correlationId"], route="direct",
                                                   auxiliary=auxiliary))

    def test_worker_reopens_the_previous_case_and_only_the_final_handle_can_close_the_guest(self):
        self.run_job(self.action)
        second = dict(self.action, caseId="C03", correlationId=uid())
        _, intent = self.run_job(second)
        self.assertEqual(self.action["correlationId"], intent["previous"])
        self.assertEqual(2, self.execute.call_count)
        self.assertEqual(5, self.review.call_count)
        with self.assertRaises(ValueError):
            self.finish(self.action)
        with self.assertRaises(ValueError):
            self.finish(second, auxiliary=True)
        terminal = self.finish(second)
        self.assertEqual(terminal["bootId"], self.guest["main"]["lease"]["bootId"])
        self.assertEqual(terminal["installedSha256"], self.frozen["packages"]["target"]["sha256"])
        self.assertTrue(terminal["noPendingJobs"])
        with self.assertRaises(FileExistsError):
            self.finish(second)

    def test_unknown_job_consumes_its_id_and_guest_but_independent_guest_can_continue(self):
        _, intent = self.reserve(self.action)
        with self.assertRaises(ValueError):
            self.reserve(self.action)
        with self.assertRaises(ValueError):
            self.reserve(dict(self.action, correlationId=uid(), caseId="C03"))
        with self.assertRaises(ValueError):
            self.finish(intent)
        other = request(self.frozen)
        self.deploy.return_value = copy.deepcopy(self.guest)
        with self.assertRaises(ValueError):
            self.reserve(dict(other, caseId="C03"))
        self.deploy.return_value = self._guest()
        self.run_job(dict(other, caseId="C03"))
        with self.assertRaises(ValueError):
            sweep.eligibility(self.repo, {"buildId": self.action["buildId"]})

    def test_missing_claim_changed_result_and_reused_id_are_rejected(self):
        folder, intent = self.run_job(self.action)
        other = dict(self.action, caseId="C03")
        with self.assertRaises(ValueError):
            self.reserve(other)
        (folder / "measured.json").write_text('{"measurements":{}}')
        with self.assertRaises(ValueError):
            sweep.collect(self.repo, {"correlationId": intent["correlationId"]}, "direct")
        (self.repo / sweep.CLAIMS / (intent["correlationId"] + ".json")).unlink()
        with self.assertRaises(ValueError):
            self.reserve(dict(other, correlationId=uid()))

    def test_wrong_route_cannot_query_an_existing_operation(self):
        self.reserve(self.action)
        for method in (sweep.status, sweep.collect):
            with self.assertRaises(ValueError):
                method(self.repo, {"correlationId": self.action["correlationId"]}, "mcp")

    def test_raw_direct_campaign_and_stored_terminals_must_produce_the_same_seal(self):
        # A small closed inventory tests both code paths with real claim and worker records.
        with patch.object(sweep, "APIS", (self.action["api"],)), patch.object(sweep, "CASES", ("C01", "C03")):
            self.review.side_effect = lambda folder, frozen, intent, deployment, previous: {
                **self.reopen(folder, frozen, intent, deployment, previous),
                "identitySha256": sweep.freeze.fingerprint(deployment),
                "raw": {"observations": {"sha256": sweep.freeze.fingerprint(intent)}},
            }
            first, _ = self.run_job(self.action)
            data = dict(buildId=self.action["buildId"])
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                sweep.seal_direct(self.repo, data)
            self.run_job(dict(self.action, caseId="C03", correlationId=uid()))
            seal = sweep.seal_direct(self.repo, data)
            self.assertEqual(sweep._direct_proof(self.repo, self.frozen), seal)
            self.assertEqual(sweep.seal_direct(self.repo, data), seal)
            path = first / "terminal.json"
            terminal = sweep.stage._read(path)
            terminal["evidence"]["raw"]["observations"]["sha256"] = "0"*64
            path.unlink()
            sweep.journal(path, terminal)
            with self.assertRaisesRegex(ValueError, "Direct Android results changed"):
                sweep._direct_proof(self.repo, self.frozen)
            with self.assertRaisesRegex(ValueError, "no longer agrees"):
                sweep.seal_direct(self.repo, data)
