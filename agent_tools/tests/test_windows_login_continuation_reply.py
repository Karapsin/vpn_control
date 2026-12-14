"""Captured native refusal remains a finite history result, without input authority."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

from agent_tools import readiness_windows_login as login
from agent_tools import readiness_windows_login_continuation as current

FIXTURE = Path(__file__).parent / "fixtures/windows_login_continuation_reply"


def load_before():
    path = FIXTURE / "before.py"
    provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
    if hashlib.sha256(path.read_bytes()).hexdigest() != provenance["sourceSha256"]:
        raise AssertionError("authenticated continuation beforeimage changed")
    spec = importlib.util.spec_from_file_location("agent_tools._continuation_reply_before", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ContinuationReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.before = load_before()
        provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
        raw = (FIXTURE / "captured-status.json").read_bytes()
        if len(raw) != 184 or hashlib.sha256(raw).hexdigest() != provenance["nativeStdoutSha256"]:
            raise AssertionError("authenticated original native reply changed")
        cls.packet = json.loads(raw)
        cls.operation = cls.packet["operationId"]
        cls.sid = "S-1-5-21-1-2-3-1000"
        cls.expected = {"boot": "inert-boot", "console": 1, "logon": 123, "user": "fixture"}
        cls.profile = {kind: {"width": 320, "height": 200, "crops": [
            {"rect": [0, 0, 1, 1], "sha256": hashlib.sha256(body).hexdigest()}]}
            for kind, body in (("password", b"AAA"), ("lockscreen", b"BBB"))}
        binding = {"provider": "raw-qemu-windows", "spec": {
            "deploymentId": "00000000-0000-0000-0000-000000000001", "host": "inert-lab",
            "root": "/tmp/inert-continuation-reply", "memoryMiB": 6144, "cpus": 4,
            "diskGiB": 96, "vncPort": 5941, "headroomMiB": 8192,
            "assets": {name: {"path": "/inert/" + name, "bytes": 1234, "sha256": "ab" * 32}
                       for name in ("installer", "drivers", "firmwareCode", "firmwareVars")}},
            "setup": {"imageName": "Windows 11 Pro", "locale": "en-US", "user": "fixture",
                      "administrator": "reviewer"}, "context": {"hostBootId": "00000000-0000-0000-0000-000000000003", "pending": []},
            "uri": None, "domain": None, "xmlSha256": None}
        cls.source = login.program(binding, "login-submit", cls.operation, expected_sid=cls.sid,
                                   profile=cls.profile, expected=cls.expected)
        cls.reasons = current._reasons(cls.source)

    def parse(self, value, module=None):
        return (module or current)._sanitize_phase_reply(value, self.operation, self.expected, self.sid, self.reasons)

    def test_complete_beforeimage_rejects_actual_native_refusal(self):
        with self.assertRaisesRegex(ValueError, "windows_login_continuation_reply"):
            self.parse(self.packet, self.before)

    def test_actual_native_refusal_projects_history_without_authority(self):
        original = copy.deepcopy(self.packet)
        value = self.parse(self.packet)
        self.assertEqual(value, {"state": "blocked", "operationId": self.operation,
                                "reason": "instance_login_original_submission_unknown", "replayAllowed": False})
        self.assertEqual(self.packet, original)
        self.assertNotIn("errorClass", value)
        self.assertNotIn("carrierUnsubmitted", value)
        self.assertNotIn("inputAuthority", value)

    def test_only_canonical_value_error_metadata_is_accepted(self):
        for error in ("TypeError", "OSError", "RuntimeError", "ValueError: private detail", "", None, False, 1, [], {}):
            with self.subTest(error=error), self.assertRaises(ValueError):
                self.parse({**self.packet, "errorClass": error})

    def test_identity_reason_replay_and_unknown_field_guards_remain(self):
        changes = ({"operationId": "00000000-0000-0000-0000-000000000002"},
                   {"replayAllowed": True}, {"replayAllowed": 0},
                   {"reason": "untrusted_reason"}, {"reason": []},
                   {"state": "ready"}, {"detail": "untrusted extra"}, {"carrierUnsubmitted": True})
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.parse({**self.packet, **change})

    def test_original_four_field_and_owner_envelopes_still_match_before(self):
        blocked = {key: value for key, value in self.packet.items() if key != "errorClass"}
        for value in (blocked,
                      {"state": "owner-running", "operationId": self.operation, "replayAllowed": False},
                      {"state": "owner-unknown", "operationId": self.operation, "replayAllowed": False},
                      {"state": "owner-terminal", "operationId": self.operation, "loginState": "ready",
                       "boot": self.expected["boot"], "account": self.sid, "console": 1, "logon": 123,
                       "replayAllowed": False}):
            with self.subTest(state=value["state"]):
                self.assertEqual(self.parse(value), self.parse(value, self.before))
        with self.assertRaises(ValueError):
            self.parse({"state": "owner-running", "operationId": self.operation,
                        "replayAllowed": False, "errorClass": "ValueError"})

    def test_host_parser_fix_preserves_full_generated_submit_and_status_bytes(self):
        identity = {"expected": self.expected, "profile": self.profile, "account": self.sid}
        capability = {"operationId": self.operation, "originalIdentity": identity,
                      "originalSourceSha256": hashlib.sha256(self.source).hexdigest(),
                      "continuationProfileSha256": hashlib.sha256(json.dumps(
                          self.profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
        for status_only in (False, True):
            with self.subTest(status_only=status_only):
                actual = current.credential_program(self.source, capability, self.profile, status_only=status_only)
                before = self.before.credential_program(self.source, capability, self.profile, status_only=status_only)
                self.assertEqual(actual, before)
                self.assertIn(b"def block_prior(self):", actual)


if __name__ == "__main__":
    unittest.main()
