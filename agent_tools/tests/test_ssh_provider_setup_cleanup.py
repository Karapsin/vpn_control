"""Provider setup failure must leave unrelated serial tests usable. No SSH or VM."""
import hashlib
from pathlib import Path
import shutil
import tempfile
import time
import types
import unittest
from unittest import mock

from agent_tools.tests import red_gate
from agent_tools.tests import test_ssh_direct_ended_source_transition as current
from agent_tools.tests import test_ssh_direct_original6b_observation as observation

BEFORE = Path(__file__).parent / "fixtures/ssh_provider_setup_cleanup/provider.before.source"


def before():
    raw = BEFORE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != "e2801a7c15f64fd93f90d2b14e2ca264a7b7702982a7cf41d5fda3b612fbb8a0":
        raise ValueError("provider_beforeimage_changed")
    module = types.ModuleType("agent_tools.tests._provider_before")
    module.__file__ = current.__file__
    module.__package__ = "agent_tools.tests"
    exec(compile(raw, str(BEFORE), "exec"), vars(module))
    return module


@unittest.skipUnless(current.fixture_owner.COORDINATOR_CAPABLE, "POSIX private provider required")
class ProviderSetupCleanupTests(unittest.TestCase):
    def check_cleanup(self, history):
        from agent_tools import ssh_nested_socket_owned_home_observation as source

        original = history.direct.__file__, time.sleep
        case = observation.Original6bObservationTests("test_actual_original_ended_status_appends_terminal_only")
        guard = source.frozen.parent_guard
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp).resolve() / "previous.py"
            shutil.copyfile(source.previous.__file__, copy)
            marker = copy.with_name("sibling")

            def change_parent(chain):
                if not marker.exists() and chain[-1][2][1] == copy.parent.stat().st_ino:
                    # Change the same real directory after the guard acquired its pin.
                    marker.mkdir()
                guard(chain)

            result = unittest.TestResult()
            try:
                with (mock.patch.object(observation, "history", history),
                      mock.patch.object(source.previous, "__file__", str(copy)),
                      mock.patch.object(source.frozen, "parent_guard", change_parent)):
                    case.run(result)
                self.assertTrue(marker.is_dir())
                self.assertEqual(len(result.errors), 1, result.errors)
                self.assertIn("ValueError: route_parent_changed", result.errors[0][1])
                self.assertFalse(result.failures)
                self.assertEqual((history.direct.__file__, time.sleep), original, "provider state leaked")
                self.assertFalse(case.f.root.exists())
            finally:
                # Restore even the deliberately broken beforeimage after measuring it.
                if hasattr(case, "f"):
                    case.f.doCleanups()

    def test_refused_nested_setup_restores_source_and_clock(self):
        self.check_cleanup(current)

    def test_whole_beforeimage_leaks_source_and_clock(self):
        if red_gate.red_required(self, BEFORE):
            with self.assertRaisesRegex(AssertionError, "provider state leaked"):
                self.check_cleanup(before())
