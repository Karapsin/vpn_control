import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types
import unittest

from agent_tools.tests import red_gate

FIXTURES = Path(__file__).with_name("fixtures") / "windows_fixture_recipe_binding"

def load(name, file):
    module = types.ModuleType(name)
    module.__file__ = str(FIXTURES / file)
    exec(compile((FIXTURES / file).read_bytes(), module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module

class RecipeFrontierTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads((FIXTURES / "native-snapshot.json").read_bytes())
        self.receipt = json.loads((FIXTURES / "native-recipe-identity.json").read_bytes())
        self.canonical = (FIXTURES / "producer-canonical.source").read_bytes()
        self.source = self.snapshot["sourceHead"]
        self.fixed = load("recipe_fixed", "binding.fixed.source")
        self.effects = []

    def frontier(self, snapshot=None, receipt=None, canonical=None, source=None):
        snapshot = self.snapshot if snapshot is None else snapshot
        receipt = self.receipt if receipt is None else receipt
        canonical = self.canonical if canonical is None else canonical
        source = self.source if source is None else source
        if os.environ.get("RECIPE_CAUSAL_BEFORE") == "1":
            # Mechanical composition of the exact denied original conditional.
            namespace = {"fault": receipt, "producer_sha": hashlib.sha256(canonical).hexdigest(),
                "producer": load("recipe_original", "producer-canonical.source"), "before": None, "after": None}
            exec(compile((FIXTURES / "frontier.before.source").read_bytes(),
                str(FIXTURES / "frontier.before.source"), "exec", dont_inherit=True), namespace)
            raw = canonical
        else:
            raw, binding = self.fixed.bind_producer(snapshot, receipt, canonical, source)
            self.assertEqual(binding["sha256"], receipt["recipeSha256"])
        self.effects.append("registry")
        self.effects.append("freeze")
        return raw

    def denied(self, **changes):
        with self.assertRaises(ValueError):
            self.frontier(**changes)
        self.assertEqual(self.effects, [])

    def test_actual_native_recipe_reaches_registry_and_freeze_with_exact_windows_bytes(self):
        raw = self.frontier()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self.receipt["recipeSha256"])
        self.assertEqual(raw, self.canonical.replace(b"\n", b"\r\n"))
        self.assertEqual(self.effects, ["registry", "freeze"])

    def test_a_receipt_hash_without_the_retained_snapshot_identity_is_denied(self):
        receipt = copy.deepcopy(self.receipt)
        receipt["recipeSha256"] = "a" * 64
        self.denied(receipt=receipt)

    def test_a_changed_snapshot_manifest_is_denied_before_effect(self):
        snapshot = copy.deepcopy(self.snapshot)
        entry = next(x for x in snapshot["files"] if x["path"] == self.fixed.PRODUCER_PATH)
        entry["sha256"] = "b" * 64
        self.denied(snapshot=snapshot)

    def test_a_receipt_from_another_source_fingerprint_is_denied_before_effect(self):
        receipt = copy.deepcopy(self.receipt)
        receipt["sourceFingerprint"] = "c" * 64
        self.denied(receipt=receipt)

    def test_another_source_commit_is_denied_before_effect(self):
        self.denied(source="0" * 40)

    def test_other_recipe_bytes_are_not_whitespace_normalized_into_acceptance(self):
        self.denied(canonical=self.canonical + b" ")


class RecipeCausalProof(unittest.TestCase):
    def test_preserved_frontier_fails_the_same_native_recipe_oracle(self):
        if not red_gate.red_required(self, FIXTURES / "frontier.before.source",
                                     FIXTURES / "producer-canonical.source"):
            return
        command = [sys.executable, "-m", "unittest",
                   "agent_tools.tests.test_windows_fixture_recipe_binding."
                   "RecipeFrontierTests."
                   "test_actual_native_recipe_reaches_registry_and_freeze_with_exact_windows_bytes"]
        result = subprocess.run(
            command, cwd=Path(__file__).resolve().parents[2],
            env={**os.environ, "RECIPE_CAUSAL_BEFORE": "1"},
            capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("ValueError: fault snapshot/recipe hashes differ", result.stderr)
        self.assertIn("Ran 1 test", result.stderr)
        self.assertIn("FAILED (errors=1)", result.stderr)


if __name__ == "__main__":
    unittest.main()
