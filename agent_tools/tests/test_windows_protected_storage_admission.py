"""Distinct protected-storage process-admission refusal: causal probes, unchanged state and owned cleanup.

The complete actual consumer runs against declared file/CLI/collector peers; no native acceptance is claimed.
The native origin stays UNKNOWN. Only a new completed native row can establish the new expected outcome.
"""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import types
import unittest
from unittest import mock

from agent_tools.tests import red_gate
from agent_tools.tests import test_windows_update_faults as fixture
from agent_tools.windows_public_updater import update_cases

FIXTURE = Path(__file__).with_name("fixtures") / "windows_protected_storage_admission"


def preserved_consumer():
    path = FIXTURE / "update_cases.before.source"
    row = json.loads((FIXTURE / "provenance.json").read_bytes())["files"][path.name]
    raw = path.read_bytes()
    if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
        raise ValueError("protected-admission-beforeimage-changed")
    module = types.ModuleType("_protected_admission_known_failure_before")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), vars(module))
    return module


def prepared_case():
    case = fixture.CounterfeitCaseTests("runTest")
    case.setUp()
    case.owner.cli.install = subprocess.CompletedProcess([], 2, fixture.NATIVE_ADMISSION_REFUSAL, "")
    return case


def security_refusal_oracle(module):
    class Oracle(unittest.TestCase):
        def runTest(self):
            case = prepared_case()
            self.addCleanup(case.doCleanups)
            with mock.patch.object(fixture, "update_cases", module):
                result = case.run_case()
            self.assertEqual(0, result, "proven process-admission security refusal must pass")
            self.assertIsNone(case.owner.parked)
            self.assertEqual({}, case.volume.entries)
            self.assertTrue(case.fixture.closed)
            proof = case.owner.update_counterfeit_settled["processAdmissionRefusal"]
            self.assertEqual(["before", "during", "after"], [probe["stage"] for probe in proof["probes"]])
            self.assertEqual(["UNSUPPORTED", "UNAVAILABLE", "UNSUPPORTED"], [probe["code"] for probe in proof["probes"]])
            self.assertEqual([1, 2, 1], [probe["exitCode"] for probe in proof["probes"]])
            arguments = [probe["arguments"] for probe in proof["probes"]]
            self.assertTrue(all(args == arguments[0] for args in arguments))
            self.assertEqual(["--json", "--controller-id", "controller-1", "--interactive", "status"], arguments[0])
            self.assertEqual(4, len({proof["installRequestId"], *(probe["requestId"] for probe in proof["probes"])}))
            self.assertTrue(proof["baseRegistrationAndFilesVerified"] and proof["noInstallOperation"])
            self.assertEqual("2.2.15", proof["baseVersion"])
            self.assertEqual([False, True, False], [refused for args, refused in case.owner.cli.calls if "--interactive" in args])
            self.assertIn(["operations", "list"], case.owner.cli.commands)
            self.assertTrue(all(child.terminal is not None for child in case.owner.children))
    return Oracle()


class ProtectedAdmissionRefusalTests(unittest.TestCase):
    def setUp(self):
        self.case = prepared_case()
        self.addCleanup(self.case.doCleanups)

    def assert_parked(self, *, root_kept, no_remove=True):
        result = self.case.run_case()
        self.assertTrue(str(result).startswith("parked:"), result)
        self.assertIsNotNone(self.case.owner.parked)
        self.assertFalse(hasattr(self.case.owner, "update_counterfeit_settled"))
        self.assertFalse(self.case.fixture.closed)
        self.assertEqual(root_kept, fixture.COUNTERFEIT_ROOT in self.case.volume.entries)
        if root_kept and no_remove:
            self.assertNotIn("remove", [call[0] for call in self.case.volume.calls])

    def test_complete_current_consumer_passes_the_security_refusal_oracle(self):
        result = unittest.TestResult()
        security_refusal_oracle(update_cases).run(result)
        self.assertEqual((1, [], []), (result.testsRun, result.failures, result.errors))

    def test_same_security_oracle_is_red_on_complete_preserved_known_fail_consumer(self):
        before = FIXTURE / "update_cases.before.source"
        if red_gate.red_required(self, before, FIXTURE / "provenance.json"):
            result = unittest.TestResult()
            security_refusal_oracle(preserved_consumer()).run(result)
            self.assertEqual((1, 1, 0), (result.testsRun, len(result.failures), len(result.errors)))
            self.assertIn("proven process-admission security refusal must pass", result.failures[0][1])
        current = unittest.TestResult()
        security_refusal_oracle(update_cases).run(current)
        self.assertEqual((1, [], []), (current.testsRun, current.failures, current.errors))

    def test_unavailable_is_not_a_generic_owner_or_local_success_code(self):
        for change in ({"code": "TIMEOUT", "message": "TIMEOUT", "final": False},
                       {"code": "OUTCOME_UNKNOWN", "message": "OUTCOME_UNKNOWN", "final": False},
                       {"warnings": []}, {"operationId": fixture.PRODUCT_OPERATION}, {"data": {"delivered": True}}):
            with self.subTest(change=change):
                if change != {"code": "TIMEOUT", "message": "TIMEOUT", "final": False}:
                    self.setUp()
                reply = json.loads(fixture.NATIVE_ADMISSION_REFUSAL);reply.update(change)
                self.case.owner.cli.install = subprocess.CompletedProcess([], 2, json.dumps(reply), "")
                self.assert_parked(root_kept=True)
        self.setUp()
        self.case.reply("UNAVAILABLE", 2)
        self.assertEqual(1, self.case.run_case(), "an owner UNAVAILABLE is still a known failure")
        self.assertNotIn("processAdmissionRefusal", self.case.owner.update_counterfeit_settled)

    def test_baseline_probe_must_be_exact_local_unsupported_before_any_plant_or_install(self):
        answer = self.case.owner.cli.answer
        def unavailable(arguments):
            return fixture.admission_refusal() if "--interactive" in arguments else answer(arguments)
        self.case.owner.cli.answer = unavailable
        self.assert_parked(root_kept=False)
        self.assertEqual([], self.case.volume.calls)
        self.assertNotIn("update-uac-action-pending", self.case.kinds())

    def test_during_probe_cannot_be_admitted_and_post_removal_probe_must_recover(self):
        for phase in ("during", "after"):
            with self.subTest(phase=phase):
                self.setUp();answer = self.case.owner.cli.answer
                def changed(arguments):
                    root_present = fixture.COUNTERFEIT_ROOT in self.case.volume.entries
                    removed = any(call[0] == "remove" for call in self.case.volume.calls)
                    if "--interactive" in arguments and ((phase == "during" and root_present) or (phase == "after" and removed)):
                        return fixture.admission_refusal() if phase == "after" else self.case.owner.cli.envelope()
                    return answer(arguments)
                self.case.owner.cli.answer = changed
                self.assert_parked(root_kept=phase == "during")

    def test_probe_request_ids_cannot_replay_the_install_reply(self):
        answer = self.case.owner.cli.answer
        def reused(arguments):
            if "--interactive" in arguments and fixture.COUNTERFEIT_ROOT in self.case.volume.entries:
                return subprocess.CompletedProcess([], 2, fixture.NATIVE_ADMISSION_REFUSAL, "")
            return answer(arguments)
        self.case.owner.cli.answer = reused
        self.assert_parked(root_kept=True)

    def test_changed_root_canary_or_owner_is_never_removed(self):
        for change in ("root-entry", "canary-bytes", "root-owner"):
            with self.subTest(change=change):
                self.setUp()
                def mutate(volume):
                    if change == "root-entry":volume.add(fixture.COUNTERFEIT_ROOT + "\\unexpected", True, "O:SYD:P(A;;FA;;;SY)")
                    elif change == "canary-bytes":volume.entries[self.case.binding["canary"]["path"]]["raw"] = b"changed"
                    else:volume.entries[fixture.COUNTERFEIT_ROOT]["security"] = {"ownerSid": "S-1-5-18", "sddl": "O:SYD:P(A;;FA;;;SY)"}
                self.case.system_writes = mutate
                self.assert_parked(root_kept=True)

    def test_live_helper_census_is_held_by_the_actual_terminal_producer(self):
        # These existing actual host-job controls prove the stage cannot be served to this consumer while any
        # installed-helper-image process is listed, including an unopenable one; no mocked success flag is supplied.
        names = ("test_a_helper_process_that_never_leaves_keeps_the_outcome_unknown",
                 "test_a_helper_process_the_census_never_opens_keeps_the_outcome_unknown",
                 "test_a_helper_process_listed_again_at_terminal_actors_leaves_the_outcome_open")
        for name in names:
            result = unittest.TestResult();fixture.CounterfeitJobTests(name).run(result)
            self.assertEqual((1, [], []), (result.testsRun, result.failures, result.errors), name)

    def test_install_ledger_base_registration_bytes_or_version_change_never_passes(self):
        for change in ("ledger", "registration", "bytes", "version"):
            with self.subTest(change=change):
                self.setUp()
                if change == "ledger":self.case.owner.cli.answer = self.case.ledger_with_install(self.case.owner.cli.answer)
                receipts = self.case.owner.modules["C:\\s\\receipts.py"]
                if change == "registration":
                    original = receipts.installed_registration;count = [0]
                    def registration(*args):
                        count[0] += 1
                        if count[0] == 2:raise AssertionError("base-registration-changed")
                        return original(*args)
                    receipts.installed_registration = registration
                if change == "bytes":
                    lease = receipts.InstalledApplicationLease()
                    lease.files[0].digest = lambda: (_ for _ in ()).throw(AssertionError("base-file-changed"))
                if change == "version":self.case.owner.base_version_result = subprocess.CompletedProcess([], 0, "2.3.3\n", "")
                self.assert_parked(root_kept=False)

    def test_changed_owner_or_runtime_and_failed_owned_cleanup_never_passes(self):
        for change in ("owner", "runtime", "cleanup"):
            with self.subTest(change=change):
                self.setUp()
                if change == "cleanup":self.case.native.remove_error = OSError(32, "sharing violation")
                else:
                    answer = self.case.owner.cli.answer
                    def changed(arguments):
                        reply = answer(arguments)
                        if arguments[-1:] == ["status"] and "--interactive" not in arguments and any(call[0] == "remove" for call in self.case.volume.calls):
                            value = json.loads(reply.stdout)
                            if change == "owner":value["controllerId"] = "other-owner"
                            else:value["data"]["runtimeRunning"] = True
                            return subprocess.CompletedProcess([], reply.returncode, json.dumps(value), "")
                        return reply
                    self.case.owner.cli.answer = changed
                self.assert_parked(root_kept=change == "cleanup", no_remove=change != "cleanup")


class ProtectedAdmissionDriverTests(unittest.TestCase):
    def setUp(self):
        case = prepared_case()
        self.addCleanup(case.doCleanups)
        self.assertEqual(0, case.run_case())
        self.proof = copy.deepcopy(case.owner.update_counterfeit_settled)
        self.driver = fixture.CounterfeitDriverTests("runTest")
        self.driver.setUp()
        self.addCleanup(self.driver.doCleanups)
        self.driver.owner.update("protected-storage-rejected", hold=False)
        self.driver.owner.inputs["baseVersion"] = "2.2.15"
        self.driver.owner.harness({"UPDATE_INPUTS": self.driver.owner.inputs, "SYSTEM_COLLECTOR_CLOSE_HOLD": None})
        self.driver.owner.result = 0

    def test_actual_driver_accepts_only_the_complete_consumer_admission_proof(self):
        self.driver.owner.update_counterfeit_settled = self.proof
        self.assertEqual(0, self.driver.run_driver())

    def test_generic_unavailable_and_incomplete_replayed_or_changed_admission_proofs_park(self):
        for change in ("missing", "owner", "operation", "stage", "code", "arguments", "replayed", "unhashable-id",
                       "base-version", "installed-state", "ledger"):
            with self.subTest(change=change):
                if change != "missing":self.setUp()
                proof = copy.deepcopy(self.proof)
                if change == "missing":del proof["processAdmissionRefusal"]
                elif change == "owner":proof["answeredBy"] = "owner"
                elif change == "operation":proof["operationId"] = "some-operation"
                else:
                    nested = proof["processAdmissionRefusal"]
                    if change == "stage":nested["probes"][1]["stage"] = "after"
                    elif change == "code":nested["probes"][2]["code"] = "UNAVAILABLE"
                    elif change == "arguments":nested["probes"][2]["arguments"] = ["status"]
                    elif change == "replayed":nested["probes"][2]["requestId"] = nested["installRequestId"]
                    elif change == "unhashable-id":nested["installRequestId"] = []
                    elif change == "base-version":nested["baseVersion"] = "2.3.3"
                    elif change == "installed-state":nested["baseRegistrationAndFilesVerified"] = False
                    elif change == "ledger":nested["noInstallOperation"] = False
                self.driver.owner.update_counterfeit_settled = proof
                self.assertEqual("parked:dedicated-counterfeit-admission-proof-unproven", self.driver.run_driver())


if __name__ == "__main__":
    unittest.main()
