"""Exercise the Android operation journal and worker control flow without launching a device."""
import copy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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

    def r14_device(self, dumps):
        from scripts.android_parity import Device

        main = self.guest["main"]
        lease = main["lease"]
        root = Path(lease["binding"]["root"])
        identity = dict(bootId=lease["bootId"], api=35, uid="2000", avd="test", serial="emulator-5600",
                        heapGrowthLimit="192m", abi="x86_64")
        lease["binding"]["environment"] = {"HOME": str(root)}
        main["prepared"] = dict(identity=identity, daemon={"pid": 17}, cliSha256="a"*64)
        self.frozen["tooling"] = {"sdkFiles": {"platform-tools/adb": "b"*64}}
        self.frozen["inputs"] = {"scripts/android_parity.py": {"sha256": "c"*64}}
        self.enterContext(patch.object(sweep.guest, "paths", return_value=(self.repo, self.repo / "vpn-control")))

        def shell(command, service, *, timeout):
            self.assertEqual(command, "dumpsys")
            self.assertLessEqual(timeout, 10)
            return dumps[service]

        device = SimpleNamespace(api=35, verify_identity=lambda: identity.copy(), shell=shell)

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
        self.r14_device(dumps)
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
        self.r14_device({})
        self.guest["main"]["prepared"]["daemon"] = {"pid": 18}
        with self.assertRaisesRegex(ValueError, "different Android deployment"):
            self.reserve(dict(self.action, api=35, caseId="R14"))
        self.assertFalse(list((self.repo / sweep.CLAIMS).iterdir()))

    def test_r14_qualifies_the_prepared_guest_in_a_private_environment(self):
        device = self.r14_device({})
        with patch("scripts.android_parity_runtime_underlay.qualify_cellular") as check:
            folder, intent = self.reserve(dict(self.action, api=35, caseId="R14"))
        main = self.guest["main"]
        check.assert_called_once_with(device, main["prepared"]["identity"])
        self.assertEqual(device.env, dict(main["lease"]["binding"]["environment"], PATH=os.defpath))
        self.assertEqual(sweep.stage._read(folder / "intent.json"), intent)

    def test_qualification_runs_only_after_prior_and_only_for_r14_api35(self):
        from scripts.android_parity import Device
        with patch.object(Device, "open", side_effect=AssertionError("Unexpected device contact")) as opened:
            self.reserve(dict(self.action, api=35, caseId="R13"))
            with self.assertRaisesRegex(ValueError, "reconciliation"):
                self.reserve(dict(self.action, api=35, caseId="R14", correlationId=uid()))
            self.deploy.return_value = self._guest()
            self.reserve(dict(request(self.frozen), api=29, caseId="R14"))
            opened.assert_not_called()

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
