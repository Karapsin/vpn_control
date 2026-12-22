"""Regression checks for O02/O03 lifecycle observation boundaries."""

import json
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts/integration"), str(ROOT / "agent_tools")]
from linux_acceptance_runtime_service import (
    check_duplicate,
    check_reconnect,
    fresh_endpoint,
    unit_text,
)


class TestServiceLifecycle(unittest.TestCase):
    def test_reconnect_counts_persist_across_owner_replacement(self):
        check_reconnect(1, dict(running=True, successfulStarts=2))
        for status, starts in ((True, 1), (False, 2), (True, 3)):
            with self.assertRaises(AssertionError):
                check_reconnect(1, dict(running=status, successfulStarts=starts))

    def test_duplicate_serve_reports_adoption_on_stderr(self):
        message = b"VPN Control is already running.\n"
        check_duplicate(0, b"", message)
        for outcome in ((1, b"", message), (0, message, b""), (0, b"", b"OTHER"), (0, b"", b"")):
            with self.assertRaises(AssertionError):
                check_duplicate(*outcome)

    def test_restart_waits_until_old_descriptor_is_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "activation.port"
            prior = {"previous"}
            self.assertIsNone(fresh_endpoint(path, prior))
            path.write_text(json.dumps({"controllerId": "previous"}))
            self.assertIsNone(fresh_endpoint(path, prior))
            new = {"controllerId": "next"}
            path.write_text(json.dumps(new))
            self.assertEqual(fresh_endpoint(path, prior), new)

    def test_service_tracks_the_public_unit_with_only_state_and_display_isolation(self):
        docs = (ROOT / "docs/linux-headless-service.md").read_text(encoding="utf-8")
        public = docs.split("```ini\n")[1].split("```")[0]
        expected = public.replace(
            "ExecStart=", "UnsetEnvironment=DISPLAY WAYLAND_DISPLAY\nExecStart="
        ).replace("vpn-control serve", 'vpn-control --state-dir "/tmp/State 東京 🌍 main" serve')
        self.assertEqual(unit_text(PurePosixPath("/tmp/State 東京 🌍 main")), expected)
        for unsafe in ("/tmp/abc%u", '/tmp/abc"', "/tmp/../x", "relative", "/tmp/new\nunit"):
            with self.assertRaises(AssertionError):
                unit_text(PurePosixPath(unsafe))


if __name__ == "__main__":
    unittest.main()
