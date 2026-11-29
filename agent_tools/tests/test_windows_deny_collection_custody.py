"""ND4 d3f5dd3d: raw original custody survives a UAC join refusal, without deny acceptance.

The real driver/executor run over FakeSsh; the decision reader also executes locally on private fixtures.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import unittest
from unittest import mock
import uuid
import zipfile

from agent_tools import native_scenario_windows as windows
from agent_tools import windows_scenario_host_job as host_job
from agent_tools.tests import test_native_scenario_windows as fixture


class DenyCollectionCustodyTests(fixture.FamilyDriverBase):
    DENY = "windows-scoped-tun.restart-deny"
    FIXTURE = Path(__file__).parent / "fixtures/windows_deny_collection_custody"

    def setUp(self):
        super().setUp()
        self.executor().start(self.family_request(self.DENY))
        self.decision = str(uuid.uuid5(uuid.UUID(self.operation), "windows-uac-decision"))
        self.custody = self.root.joinpath(*windows._EVIDENCE_PARENT, self.operation)

    def original(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("owner-terminal.json", json.dumps({"exitCode": 0, "allOriginalChildrenTerminalAndEof": True,
                                                                "sourceClosing": True, "fullWindowsAcceptance": False}))
        evidence = fixture.evidence_for(self, stream.getvalue())
        plan = {"scenarioId": self.DENY, "operationId": self.operation, "machine": fixture.MACHINE, "bundleHash": self.bundle_hash}
        receipt = host_job.build_receipt(plan, exit_code=0, stage="receipt", failure=None, evidence=evidence,
            task={"state": "task-finished", "ownerExitCode": 0, "terminalExitCode": 0, "taskDeleted": True, "parkedFiles": []},
            windows={"installedPackage": True, "packageSha256": self.msi["artifactId"][len("sha256-"):]})
        self.raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.finished(raw=self.raw)

    def refusal(self):
        return {"state": "refused", "attempts": 1, "reason": "instance_uac_consent_absent"}

    def terminal(self, **changes):
        return {"state": "input-ack-only", "operationId": self.decision, "attempt": 1, "decision": "deny", "prompt": "vpn-broker",
                "promptClosed": True, "approvalSucceeded": False, "productOutcomeProved": False, "replayAllowed": False, **changes}

    @contextlib.contextmanager
    def unfixed(self):
        provenance = json.loads((self.FIXTURE / "provenance.json").read_bytes())
        functions = {}
        for name in ("collect", "_decision_joined"):
            image = self.FIXTURE / (name + ".before.source")
            self.assertEqual(provenance["files"][image.name]["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
            namespace = dict(windows.__dict__)
            exec(compile(image.read_bytes(), str(image), "exec"), namespace)
            functions[name] = namespace[name]
        with mock.patch.object(windows.NativeScenarioWindowsDriver, "collect", functions["collect"]), \
             mock.patch.object(windows.NativeScenarioWindowsDriver, "_decision_joined", functions["_decision_joined"]):
            yield

    def assert_unknown(self, result):
        self.assertEqual(("unknown", "terminal_collection_unverified", "terminal", 0),
                         tuple(result[key] for key in ("state", "reason", "executionState", "executionExitCode")))
        self.assertNotIn("scenarioEvidence", result)
        self.assertEqual({"evidenceClass": "installed-package-unproven", "productAction": True}, windows.public_evidence(result))
        with self.assertRaisesRegex(ValueError, "windows_matrix_row_unsettled:" + self.operation):
            windows._matrix_row(self.root, self.operation)
        record = json.loads((self.journal / (self.operation + ".json")).read_text())
        self.assertEqual(("terminal", 0, "unknown", None),
                         (record["state"], record["exitCode"], record["collection"]["state"], record["collection"]["rawJson"]))
        self.assertEqual(1, self.ssh.submits)

    def assert_custody(self):
        self.assertTrue((self.custody / "scenario-receipt.json").exists(), "original receipt custody missing")
        self.assertEqual(self.raw, (self.custody / "scenario-receipt.json").read_bytes())
        self.assertEqual(self.ssh.evidence, (self.custody / "evidence-1.zip").read_bytes())
        self.assertEqual(self.refusal(), json.loads((self.custody / "uac-input-refusal-0001.json").read_bytes()))
        self.assertEqual(0o700, stat.S_IMODE(self.custody.stat().st_mode))
        for name in ("scenario-receipt.json", "evidence-1.zip", "uac-input-refusal-0001.json"):
            self.assertEqual(0o600, stat.S_IMODE((self.custody / name).stat().st_mode))

    def test_original_denial_refusal_retains_custody_without_acceptance(self):
        self.original()
        self.ssh.decision_reply = self.refusal()
        self.assert_unknown(self.executor().status(self.operation))
        self.assert_custody()
        inode = (self.custody / "scenario-receipt.json").stat().st_ino
        self.assert_unknown(self.executor().resume(self.operation))
        self.assert_custody()
        self.assertEqual(inode, (self.custody / "scenario-receipt.json").stat().st_ino)
        self.assertEqual(1, self.ssh.pulls, "repeat reads the verified original ZIP")

    def test_causal_red_on_preserved_79ed_then_green_on_same_original(self):
        from agent_tools.tests import red_gate
        images = [self.FIXTURE / (name + ".before.source") for name in ("collect", "_decision_joined")]
        self.original()
        self.ssh.decision_reply = self.refusal()
        if red_gate.red_required(self, *images):
            with self.unfixed():
                self.assert_unknown(self.executor().status(self.operation))
            with self.assertRaisesRegex(AssertionError, "original receipt custody missing"):
                self.assert_custody()
            self.assertEqual(0, self.ssh.pulls)
        self.assert_unknown(self.executor().status(self.operation))
        self.assert_custody()

    def test_missing_or_unknown_input_retains_custody_without_refusal_or_acceptance(self):
        self.original()
        for reply in (None, {"state": "unavailable"}, {**self.refusal(), "reason": "instance_uac_prompt_burned"},
                      {**self.refusal(), "reason": "instance_uac_original_input_unknown"}, {**self.refusal(), "attempts": 0},
                      {**self.refusal(), "extra": True}, {"state": "read", "value": self.terminal(state="input-outcome-unknown")},
                      {"state": "read", "value": self.terminal(promptClosed=False)}):
            with self.subTest(reply=reply):
                self.ssh.decision_reply = reply
                self.assert_unknown(self.executor().status(self.operation))
                self.assertEqual(self.raw, (self.custody / "scenario-receipt.json").read_bytes())
                self.assertEqual(self.ssh.evidence, (self.custody / "evidence-1.zip").read_bytes())
                self.assertFalse(list(self.custody.glob("uac-input-refusal-*.json")))

    def test_actual_reader_excludes_missing_open_or_possibly_typed_attempts(self):
        self.original()
        remote = self.work / "original-host"
        directory = remote / "windows-uac" / self.decision
        directory.mkdir(parents=True, mode=0o700)
        terminal = {"state": "input-refused", "operationId": self.decision, "attempt": 1, "inputAttempted": False,
                    "reason": "instance_uac_consent_absent"}
        for variant in ("missing", "open", "input-intent", "typed", "wrong-id", "burned", "unknown", "good"):
            with self.subTest(variant=variant):
                for path in directory.iterdir():
                    path.unlink()
                if variant != "missing":
                    (directory / "attempt-0001.intent.json").write_text("{}")
                    (directory / "attempt-0001.intent.json").chmod(0o600)
                if variant not in ("missing", "open"):
                    value = dict(terminal)
                    if variant == "typed":
                        value["inputAttempted"] = True
                    if variant == "wrong-id":
                        value["operationId"] = str(uuid.uuid4())
                    if variant == "burned":
                        value["reason"] = "instance_uac_prompt_burned"
                    if variant == "unknown":
                        value["reason"] = "instance_uac_original_input_unknown"
                    (directory / "attempt-0001.terminal.json").write_text(json.dumps(value))
                    (directory / "attempt-0001.terminal.json").chmod(0o600)
                if variant == "input-intent":
                    (directory / "input.intent.json").write_text("{}")
                result = subprocess.run([sys.executable, "-I", "-B", "-c", windows._READ_DECISION, str(remote), self.decision],
                                        check=True, capture_output=True, timeout=10)
                self.ssh.decision_reply = json.loads(result.stdout)
                self.assertEqual(self.refusal() if variant == "good" else {"state": "unavailable"}, self.ssh.decision_reply)
                self.assert_unknown(self.executor().status(self.operation))
                self.assertEqual(variant == "good", (self.custody / "uac-input-refusal-0001.json").exists())

    def test_corrupt_zip_never_publishes_zip_or_acceptance(self):
        self.original()
        self.ssh.decision_reply = self.refusal()
        self.ssh.evidence = b"x" * len(self.ssh.evidence)
        self.assert_unknown(self.executor().status(self.operation))
        self.assertEqual(self.raw, (self.custody / "scenario-receipt.json").read_bytes())
        self.assertFalse((self.custody / "evidence-1.zip").exists())

    def test_partial_zip_pull_never_publishes_and_only_collection_retries(self):
        self.original()
        self.ssh.decision_reply = self.refusal()
        self.ssh.lost = {"pull"}
        self.assert_unknown(self.executor().status(self.operation))
        self.assertFalse((self.custody / "evidence-1.zip").exists())
        self.ssh.lost = set()
        self.assert_unknown(self.executor().status(self.operation))
        self.assert_custody()

    def test_invalid_original_receipt_is_not_retained(self):
        self.original()
        self.ssh.collect_reply["jobExit"]["operationId"] = str(uuid.uuid4())
        self.assert_unknown(self.executor().status(self.operation))
        self.assertFalse(self.custody.exists())

    def test_changed_retained_receipt_is_never_overwritten_or_accepted(self):
        self.original()
        self.ssh.decision_reply = self.refusal()
        self.assert_unknown(self.executor().status(self.operation))
        path = self.custody / "scenario-receipt.json"
        path.write_bytes(b"changed original")
        self.assert_unknown(self.executor().status(self.operation))
        self.assertEqual(b"changed original", path.read_bytes())

    def test_acknowledged_deny_still_completes_with_unchanged_original_receipt(self):
        self.original()
        self.ssh.decision = self.terminal()
        result = self.executor().status(self.operation)
        self.assertEqual(("terminal", "complete", "passed", "deny-acknowledged-prompt-closed"),
                         (result["state"], result["collectionState"], result["scenarioEvidence"]["result"],
                          result["scenarioEvidence"]["windows"]["uacDecision"]))
        self.assertEqual("installed-package", windows.public_evidence(result)["evidenceClass"])
        self.assertEqual(self.raw, (self.custody / "scenario-receipt.json").read_bytes())
        self.assertEqual(self.ssh.evidence, (self.custody / "evidence-1.zip").read_bytes())
        self.assertFalse(list(self.custody.glob("uac-input-refusal-*.json")))
        self.assertEqual(1, self.ssh.submits)


if __name__ == "__main__":
    unittest.main()
