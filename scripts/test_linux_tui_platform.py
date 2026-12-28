"""Reproduce the Windows release-hygiene boundary before importing the guest helpers."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest


class WindowsDiscovery(unittest.TestCase):
    def test_guest_checks_are_classified_before_unix_imports_or_private_archive_reads(self):
        # Use a clean interpreter. Discover modules just as the Windows hygiene job does.
        # If a receipt suite loads, exercise its original failing test with no POSIX file guard.
        probe = """
import builtins, importlib, os, sys, unittest
from types import SimpleNamespace
from pathlib import Path
sys.path[:0] = [str(Path.cwd() / 'scripts'), str(Path.cwd())]
sys.modules['pwd'] = None
real_import = builtins.__import__
def windows(name, globals=None, locals=None, fromlist=(), level=0):
    if name == 'sys' and (globals or {}).get('__name__', '').startswith('test_linux_tui_'):
        return SimpleNamespace(platform='win32')
    return real_import(name, globals, locals, fromlist, level)
builtins.__import__ = windows
for name in ('O_NOFOLLOW', 'geteuid', 'getuid'):
    if hasattr(os, name):
        delattr(os, name)
receipts = {
    'live_evidence': 'LiveEvidenceTest.test_exact_matrix_redacted_output',
    'update_receipts': 'PublicUpdateReceiptTest.test_complete_guest_methods_and_no_private_payloads_in_result',
}
errors = []
for name in ('live_inputs', 'live_recipe', 'ssh_evidence', 'ssh_pair', 'ssh_retirement', 'traffic_owner', *receipts):
    try:
        module = importlib.import_module('test_linux_tui_' + name)
    except unittest.SkipTest as exc:
        if 'POSIX' not in str(exc):
            errors.append((name, str(exc)))
        continue
    except ImportError as exc:
        errors.append((name, str(exc)))
        continue
    if name in receipts:
        suite = unittest.defaultTestLoader.loadTestsFromName(receipts[name], module)
        result = unittest.TextTestRunner().run(suite)
        if not result.wasSuccessful():
            errors.append((name, 'private receipt read attempted'))
            continue
    errors.append((name, 'unexpected Windows enrollment'))
if errors:
    raise AssertionError(errors)
"""
        result = subprocess.run([sys.executable, "-IB", "-c", probe], cwd=Path(__file__).resolve().parents[1],
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)


@unittest.skipIf(sys.platform == "win32", "Requires private POSIX archives")
class LinkedTemporaryRoot(unittest.TestCase):
    def test_receipt_fixtures_use_real_private_directory_below_macos_style_alias(self):
        # The guest reader deliberately refuses linked paths. Only resolve
        # the scratch directory we created, before placing any evidence.
        with tempfile.TemporaryDirectory() as parent:
            alias = Path(parent).resolve() / "var"
            target = alias.with_name("private-var")
            target.mkdir()
            alias.symlink_to(target, target_is_directory=True)
            result = subprocess.run(
                [sys.executable, "-IB", "-c",
                 "import sys, tempfile, unittest; from pathlib import Path; "
                 "sys.path.insert(0, str(Path.cwd())); tempfile.tempdir = sys.argv.pop(1); "
                 "unittest.main(module=None)", str(alias),
                 "scripts.test_linux_tui_live_evidence.LiveEvidenceTest.test_exact_matrix_redacted_output",
                 "scripts.test_linux_tui_live_recipe.LiveRecipe.test_exact_18_jobs_and_21_cases"],
                cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class PrivateJournal(unittest.TestCase):
    def test_held_probe_fixture_reaches_the_actual_hold_with_the_ci_umask(self):
        # The coordinator uses 0077. CI creates ordinary parents with 0022.
        # Run the same check in a child so the test process keeps its umask.
        result = subprocess.run(
            [sys.executable, "-EBs", "-m", "unittest",
             "scripts.test_linux_tui_runner.RunnerTest."
             "test_original_probe_hold_is_reported_before_loading_an_absent_handoff"],
            cwd=Path(__file__).resolve().parents[1], umask=0o022,
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("skipped", result.stderr)
