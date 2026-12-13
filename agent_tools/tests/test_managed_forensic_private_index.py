"""The real forensic capsule routine needs private fixture directories under CI's umask."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from agent_tools.tests import test_managed_forensic_failed_envelope as current


ROOT = Path(__file__).resolve().parents[2]
BEFORE = Path(__file__).parent / "fixtures/managed_forensic_failed_envelope/private-index.test-before.source"
BEFORE_SHA256 = "c3651e8c31f5deee13660f47956a11b1196ad3a5f238e801354a62580d802324"
METHOD = "test_identical_held_capsule_copies_are_inventoried_and_mismatch_refuses"

# A fresh process owns the umask. Both versions run the identical original
# routine, including its actual saved dirfd reader and stock managed commands.
CASE_RUNNER = r'''
import json, os, stat, sys, types, unittest
from pathlib import Path
source, canonical, method, mask = sys.argv[1:]
module = types.ModuleType("_forensic_private_index_case")
module.__file__ = canonical
module.__package__ = "agent_tools.tests"
sys.modules[module.__name__] = module
exec(compile(Path(source).read_bytes(), source, "exec"), module.__dict__)
observed = {}
class Case(module.FailedForensicEnvelopeTests):
    def tearDown(self):
        observed["indexMode"] = stat.S_IMODE((self.root / ".rag_index").stat().st_mode)
        super().tearDown()
previous = os.umask(int(mask, 8))
try:
    result = unittest.TestResult()
    Case(method).run(result)
finally:
    os.umask(previous)
report = dict(observed, testsRun=result.testsRun, successful=result.wasSuccessful(),
              failures=[detail for _, detail in result.failures],
              errors=[detail for _, detail in result.errors], skips=len(result.skipped))
print(json.dumps(report))
raise SystemExit(0 if result.wasSuccessful() else 1)
'''


def run_case(source, mask):
    result = subprocess.run(
        [sys.executable, "-B", "-c", CASE_RUNNER, str(source), current.__file__, METHOD, mask],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    return result.returncode, json.loads(result.stdout)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX private fixture modes")
class ForensicPrivateIndexTests(unittest.TestCase):
    def test_preserved_original_routine_fails_under_ci_umask(self):
        self.assertEqual(BEFORE_SHA256, hashlib.sha256(BEFORE.read_bytes()).hexdigest())
        code, result = run_case(BEFORE, "022")
        self.assertEqual(1, code)
        self.assertEqual((1, 0, 0o755), (result["testsRun"], result["skips"], result["indexMode"]))
        self.assertFalse(result["successful"])
        self.assertEqual([], result["errors"])
        self.assertEqual(1, len(result["failures"]))
        self.assertIn('scope["dirfd"]', result["failures"][0])
        self.assertIn("AssertionError", result["failures"][0])

    def test_current_routine_creates_private_index_under_both_umasks(self):
        for mask in ("022", "077"):
            with self.subTest(mask=mask):
                code, result = run_case(Path(current.__file__), mask)
                self.assertEqual(0, code, result)
                self.assertEqual((1, 0, 0o700), (result["testsRun"], result["skips"], result["indexMode"]))
                self.assertTrue(result["successful"])
                self.assertEqual(([], []), (result["errors"], result["failures"]))
