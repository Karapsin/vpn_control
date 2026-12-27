"""Offline checks for the installed Linux terminal's live session and refresh evidence."""

from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock, patch

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The terminal driver requires Linux")

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from linux_tui_guest import live_statistics, verify_refresh
from linux_tui_terminal import Frame, Span


class LiveEvidenceTest(unittest.TestCase):
    def test_running_clock_and_correlated_log_entry_are_required(self):
        started = 1_767_121_000_000
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(started / 1000))
        ws, p = Mock(), Mock()
        stats = dict(running=True, startedAtEpochMillis=started, stoppedAtEpochMillis=None,
                     successfulStarts=3, successfulStops=1, elapsedMillis=2000)
        event = dict(createdAtEpochMillis=started, status=dict(key="CONNECTION_STARTED_ON_TARGET", args=["VPN", "tun0"]))
        ws.data.side_effect = [stats, dict(gap=False, entries=[event])]
        mode = dict(activeMode="vpn", runtimeStartedAt=started)
        log = f"{stamp}  VPN started on tun0"
        counts = "Successful starts: 3 • Successful stops: 1"

        def frame(lines):
            return Frame(120, 38, tuple(Span(3, i, text, False) for i, text in enumerate(lines, start=1)))

        def session(clock, summary=counts, entry=log):
            return frame(["Session", f"Started: {stamp}", f"Running for 00:00:{clock}", summary, "Connection Log", entry])

        samples = iter([session("02"), session("03")])

        def wait(predicate):
            for rejected in (frame(["Session", "Running for", "Connection Log"]), session("01"),
                             session("04", entry=""), session("04", entry=f"{stamp}  Proxy started on tun0"),
                             session("04", summary=counts + "0"), session("04", entry=f"{stamp}  VPN started on tun1")):
                self.assertFalse(predicate(rejected))
            if p.frame is not None:
                self.assertFalse(predicate(p.frame), "A frozen timer passed as a live observation")
            p.frame = next(samples)
            self.assertTrue(predicate(p.frame))

        p.frame = None
        p.wait.side_effect = wait
        self.assertEqual(3, live_statistics(ws, p, mode, 2))
        ws.record.assert_called_once_with("live-statistics", mode="vpn", starts=3, stops=1, first=2, last=3)

    def test_refresh_requires_fresh_identity_progress_exact_targets_and_fetches(self):
        ws = Mock()
        job = dict(id="refresh", operation="subscriptions.refresh", phase="succeeded", final=True, code="OK",
                   completedUnits=2, totalUnits=2)
        ws.data.return_value = {"operations": [job]}
        targets = {"active", "other"}
        rows = [dict(id=name, ok=True, locationCount=2, failureReason=None) for name in sorted(targets)]
        result = dict(operationId="refresh", data=dict(code="OK", sources=rows))
        ws.cli.return_value = result
        hits = [dict(via="local", path="/sub", sha="fixture") for _ in rows]
        seen = set()
        verify_refresh(ws, seen, targets, hits, "fixture")
        self.assertEqual({"refresh"}, seen)
        with self.assertRaises(AssertionError):
            verify_refresh(ws, seen, targets, hits, "fixture")
        for record, changes in ((job, {"completedUnits": 1}), (job, {"totalUnits": 3}), (job, {"final": False}),
                                (result, {"operationId": "previous"}), (rows[1], {"id": "active"}),
                                (rows[1], {"ok": False}), (hits[1], {"sha": "wrong"})):
            with self.subTest(changes=changes), patch.dict(record, changes), self.assertRaises(AssertionError):
                verify_refresh(ws, set(), targets, hits, "fixture")
        with self.assertRaises(AssertionError):
            verify_refresh(ws, set(), targets, hits[:1], "fixture")


if __name__ == "__main__":
    unittest.main()
