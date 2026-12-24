import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from agent_tools import native_acceptance_matrix as matrix
from agent_tools.tests import acceptance_matrix_fixture as fixture
from agent_tools import native_artifact_registry as registry


class NativeAcceptanceMatrixTest(unittest.TestCase):
    SHA = "a" * 40
    REQUIREMENT = fixture.REQUIREMENT
    SCENARIOS = ["api29-nondebuggable-build", "authorized-adb-cli", "unauthorized-caller", "consent-denial", "consent-grant", "on-off-runtime", "process-lifecycle", "documents-positive", "documents-negative"]

    def setUp(self):
        fixture.install(self)

    def artifact(self, root, source=SHA, platform="android", name="artifact"):
        path = root / name; path.write_bytes((name + source).encode())
        return registry.register_artifact(root, {"platform": platform, "artifactKind": "package", "localPath": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "size": path.stat().st_size, "evidenceClass": "local-verified", "sourceSha": source})["artifactId"]

    def observation(self, root, artifact, scenarios=None, source=SHA, result="passed", scope="full-native", suffix="one", **changes):
        evidence = root / "evidence" / (suffix + ".json"); evidence.parent.mkdir(exist_ok=True); evidence.write_bytes(("evidence-" + suffix).encode())
        value = {"requirementId": self.REQUIREMENT, "platform": "android", "originalSourceSHA": source, "immutableArtifactIDs": [artifact], "evidencePath": str(evidence.relative_to(root)), "evidenceHash": hashlib.sha256(evidence.read_bytes()).hexdigest(), "environment": "pixel6-api29", "result": result, "scenarioResults": scenarios if scenarios is not None else {scenario: "passed" for scenario in self.SCENARIOS}, "missingEvidence": [], "nextFixedCommand": "none", "reviewerAttestation": "reviewed-native-observation", "evidenceScope": scope}
        value.update(changes); return value

    def row(self, root, source=SHA):
        return next(row for row in matrix.matrix_status(root, source)["requirements"] if row["requirementId"] == self.REQUIREMENT)

    def test_status_with_no_receipt_store_is_open_and_does_not_create_one(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            status = matrix.matrix_status(root, self.SHA)
            self.assertEqual("open", status["gate"])
            self.assertFalse((root / ".rag_index").exists())

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_status_reads_published_receipts_without_creating_a_lockfile(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = self.artifact(root)
            matrix.matrix_record(root, self.observation(root, artifact))
            lock = root / ".rag_index" / "native-acceptance" / ".lock"
            lock.unlink()

            self.assertEqual("passed", self.row(root)["status"])
            self.assertFalse(lock.exists())

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_current_full_observation_covers_requirement_but_not_full_matrix(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root); matrix.matrix_record(root, self.observation(root, artifact))
            self.assertEqual("passed", self.row(root)["status"]); self.assertEqual("open", matrix.matrix_status(root, self.SHA)["gate"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_actual_evidence_bytes_are_stream_hashed_and_changed_file_rejects(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root); observation = self.observation(root, artifact)
            (root / observation["evidencePath"]).write_bytes(b"changed-after-hash")
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "hash does not match"): matrix.matrix_record(root, observation)
            observation = self.observation(root, artifact, suffix="recorded")
            matrix.matrix_record(root, observation)
            (root / observation["evidencePath"]).write_bytes(b"changed-after-recording")
            self.assertEqual("unknown", self.row(root)["status"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_forged_registration_flag_does_not_replace_actual_registry_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); fake = "sha256-" + "b" * 64
            with self.assertRaises(matrix.NativeAcceptanceMatrixError): matrix.matrix_record(root, self.observation(root, fake, artifactRefRegistered=True))

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_two_current_partial_receipts_union_deterministically(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root)
            matrix.matrix_record(root, self.observation(root, artifact, scenarios={s: "passed" for s in self.SCENARIOS[:4]}, suffix="first"))
            matrix.matrix_record(root, self.observation(root, artifact, scenarios={s: "passed" for s in self.SCENARIOS[4:]}, suffix="second"))
            self.assertEqual("passed", self.row(root)["status"]); self.assertEqual(2, self.row(root)["receiptCount"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_current_beats_historical_and_historical_remains_visible(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); old = self.artifact(root, source="c" * 40, name="old"); current = self.artifact(root, name="current")
            recorded = matrix.matrix_record(root, self.observation(root, old, source="c" * 40, suffix="old"))
            self.assertEqual("c" * 40, recorded["originalSourceSHA"])
            self.assertNotIn("historical", recorded)
            matrix.matrix_record(root, self.observation(root, current, suffix="current"))
            self.assertEqual("passed", self.row(root)["status"]); self.assertEqual("historical", self.row(root, "d" * 40)["status"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_conflicting_and_unknown_observations_remain_unresolved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root)
            matrix.matrix_record(root, self.observation(root, artifact, scenarios={"consent-grant": "passed"}, suffix="pass")); matrix.matrix_record(root, self.observation(root, artifact, scenarios={"consent-grant": "failed"}, result="failed", suffix="fail", nextFixedCommand="inspect-evidence"))
            self.assertEqual("conflicting", self.row(root)["status"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root); matrix.matrix_record(root, self.observation(root, artifact, result="unknown", suffix="unknown", nextFixedCommand="inspect-evidence"))
            self.assertEqual("unknown", self.row(root)["status"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_component_scope_and_missing_scenarios_never_close_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root); matrix.matrix_record(root, self.observation(root, artifact, scope="component"))
            row = self.row(root); self.assertEqual("open", row["status"]); self.assertEqual(self.SCENARIOS, row["missingScenarios"])

    def shared_observation(self, root, artifacts, scenarios, scope, suffix):
        value = self.observation(root, artifacts[0], scenarios=scenarios, scope=scope, suffix=suffix)
        value.update(requirementId="document-persistence-transfer", platform="cross-platform", immutableArtifactIDs=artifacts, environment="windows-clone")
        return value

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_limited_single_platform_receipt_records_on_a_shared_row_without_closing_it(self):
        # A shared requirement's Windows proof is a recorded partial, never a pass:
        # only full-native evidence over every platform's artifacts can close a scenario.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); windows = self.artifact(root, platform="windows", name="windows")
            shared = matrix.load_requirements()["document-persistence-transfer"]["requiredScenarios"]
            proved = [scenario for scenario in shared if scenario != "android-48m-heap"]
            scenarios = {scenario: "passed" for scenario in proved}
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "do not cover"):
                matrix.matrix_record(root, self.shared_observation(root, [windows], scenarios, "full-native", "full"))
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "do not cover"):
                matrix.matrix_record(root, self.shared_observation(root, [windows], scenarios, "component", "component"))
            matrix.matrix_record(root, self.shared_observation(root, [windows], scenarios, "limited", "limited"))
            row = next(row for row in matrix.matrix_status(root, self.SHA)["requirements"] if row["requirementId"] == "document-persistence-transfer")
            self.assertEqual("open", row["status"]); self.assertEqual(shared, row["missingScenarios"])
            self.assertEqual(proved, row["limitedPassedScenarios"]); self.assertEqual(1, row["partialReceiptCount"])
            self.assertEqual([], row["verificationFailures"])

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_limited_receipt_on_a_single_platform_row_keeps_its_exact_platform(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); windows = self.artifact(root, platform="windows", name="windows")
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "do not cover"):
                matrix.matrix_record(root, self.observation(root, windows, scope="limited"))

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_duplicate_and_unsafe_path_are_rejected_and_receipts_are_private(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); artifact = self.artifact(root); observation = self.observation(root, artifact); stored = matrix.matrix_record(root, observation)
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "duplicate"): matrix.matrix_record(root, observation)
            self.assertEqual(0o600, Path(stored["receiptPath"]).stat().st_mode & 0o777)
            with self.assertRaises(matrix.NativeAcceptanceMatrixError): matrix.matrix_record(root, self.observation(root, artifact, suffix="bad", evidencePath="../outside"))

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_retract_false_macos_component_claim_preserves_original_but_excludes_aggregation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = self.artifact(root, platform="macos")
            claim = self.observation(root, artifact, scenarios={"authorization-grant-denial": "passed"},
                                     scope="component", suffix="overmarked", requirementId="macos-installer-lifecycle",
                                     platform="macos", environment="macos-disposable")
            recorded = matrix.matrix_record(root, claim)
            receipt_path = Path(recorded["receiptPath"])
            before = receipt_path.read_bytes()
            prior = matrix.matrix_status(root, self.SHA)
            row = next(item for item in prior["requirements"] if item["requirementId"] == "macos-installer-lifecycle")
            self.assertEqual(1, row["receiptCount"])
            correction = {"receiptId": recorded["receiptId"], "reason": "authorization denial was not observed",
                          "reviewer": "maintainer-reviewed-correction"}
            retracted = matrix.matrix_retract(root, correction)
            self.assertEqual(recorded["receiptId"], retracted["receiptId"])
            self.assertEqual(before, receipt_path.read_bytes())
            current = matrix.matrix_status(root, self.SHA)
            self.assertEqual(1, current["retractedCount"])
            self.assertEqual([recorded["receiptId"]], current["retractedReceiptIds"])
            row = next(item for item in current["requirements"] if item["requirementId"] == "macos-installer-lifecycle")
            self.assertEqual("open", row["status"])
            self.assertNotIn("receiptCount", row)
            self.assertTrue(Path(retracted["retractionPath"]).is_file())

    @unittest.skipIf(os.name == "nt", "private registry writes require POSIX")
    def test_bad_foreign_duplicate_and_tampered_retraction_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = self.artifact(root)
            recorded = matrix.matrix_record(root, self.observation(root, artifact))
            good = {"receiptId": recorded["receiptId"], "reason": "review correction", "reviewer": "maintainer"}
            for bad in (dict(good, receiptId="native-acceptance-" + "f" * 32),
                        dict(good, reason=""), dict(good, reviewer=""), dict(good, extra="unexpected")):
                with self.assertRaises(matrix.NativeAcceptanceMatrixError):
                    matrix.matrix_retract(root, bad)
            correction = matrix.matrix_retract(root, good)
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "already retracted"):
                matrix.matrix_retract(root, good)
            path = Path(correction["retractionPath"])
            path.write_text("{}")
            with self.assertRaises(matrix.NativeAcceptanceMatrixError):
                matrix.matrix_status(root, self.SHA)


if __name__ == "__main__": unittest.main()
