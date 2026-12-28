"""Offline checks for the installed Linux terminal's live session and refresh evidence."""

from collections import deque
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The terminal driver requires Linux")

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from linux_tui_guest import live_statistics, subscription, verify_refresh
from linux_tui_input import Pilot
from linux_tui_terminal import END, Frame, Span, Terminal


class LiveEvidenceTest(unittest.TestCase):
    def test_mixed_refresh_waits_for_the_focused_mirror_count_before_tabbing(self):
        for stale in (None, 0, 20):
            with self.subTest(stale=stale), tempfile.TemporaryDirectory() as work:
                self.mixed_refresh(Path(work), stale)

    def mixed_refresh(self, root, stale):
        # TuiBuilder binds the eight profile actions before the five tabs and
        # six header/footer actions. Mirror is first in this two-source profile.
        active, all_sources = "Refresh Active", "Refresh All"
        controls = ["Saved Locations", "Subscription", "Add new subscription", active, all_sources,
                    "All subscriptions", "Mirror", "Local", "1 Main", "2 Profile", "3 Locations", "4 Stats",
                    "5 Rules", "Help", "Exit", "Actions", "Search", "Back", "Export Diagnostics"]
        focus = controls.index("Mirror")
        paints, submitted, tabs = deque(), [], []
        ws, setup, driver = Mock(), Mock(), Mock()
        tty = Terminal(lambda *_: driver, [], root, {}, root / "screen")
        pilot = Pilot(tty, "mixed", Mock())
        ws.client.return_value = nullcontext(setup)
        (root / "subscription").write_bytes(b"fixture")
        hit = dict(path="/sub", via="local", sha=hashlib.sha256(b"fixture").hexdigest())

        def paint(labels, index, done=False):
            text = "\033[1;1H" + ("\033[1;3H\033[0mCompleted" if done else "")
            for i, label in enumerate(labels):
                text += f"\033[{i+5};3H\033[0;{4 if i == index else 1}m[ {label} ]"
            return text.encode() + END

        def profile(count):
            labels = [f"Mirror · Locations: {count}" if x == "Mirror" else x for x in controls]
            return paint(labels, focus)

        def close(x, y, button, repeat):
            self.assertEqual((4, 5, 1, 1), (x, y, button, repeat))
            if stale is not None:
                paints.append(profile(stale))
            # The next paint changes the caption but does not acknowledge Tab.
            paints.append(profile(2))

        def key(name):
            nonlocal focus
            if name == "Tab":
                tabs.append(pilot.frame.focus.label)
                focus = (focus + 1) % len(controls)
                paints.append(profile(2))
                return
            self.assertEqual("Return", name)
            action = controls[focus] if submitted else "Refresh subscription"
            submitted.append(action)
            sources = {"Refresh subscription": ["Mirror"], active: ["Local"], all_sources: ["Mirror", "Local"]}[action]
            with (root / "subscription.jsonl").open("a") as out:
                for source in sources:
                    print(json.dumps(hit), file=out)
                    rows[source]["cachedLocations"] = 2
            job = dict(id=action, operation="subscriptions.refresh", phase="succeeded", final=True, code="OK",
                       completedUnits=len(sources), totalUnits=len(sources))
            answers["operations"] = dict(operations=[job])
            results = [dict(id=s, ok=True, locationCount=2, failureReason=None) for s in sources]
            ws.cli.return_value = dict(operationId=action, data=dict(code="OK", sources=results))
            paints.append(paint(["Close"], 0, done=True))

        class VerifiedActive(Exception):
            pass

        def act(label, *args, **kwargs):
            # The scenario owns both refresh requests. Skip unrelated form setup.
            if label == all_sources:
                raise VerifiedActive()
            if label in ("Refresh subscription", active):
                pilot.act(label, *args, **kwargs)

        rows = {s: dict(id=s, name=s, cachedLocations=0) for s in ("Mirror", "Local")}
        answers = dict(subscriptions=dict(subscriptions=list(rows.values())), source=dict(subscriptionId="Local"))
        ws.data.side_effect = lambda group, command: answers[group]
        driver.read.side_effect = lambda timeout: paints.popleft()
        driver.key.side_effect, driver.mouse.side_effect = key, close
        setup.act.side_effect, setup.close = act, pilot.close
        tty.screen.feed(paint(["Refresh subscription"], 0))
        with self.assertRaises(VerifiedActive):
            subscription(ws, SimpleNamespace(traffic_dir=root), None, "fixture", None)
        self.assertEqual("Mirror · Locations: 2", tabs[0])
        self.assertEqual(16, len(tabs))
        self.assertEqual(["Refresh subscription", active], submitted)
        ws.record.assert_called_with("subscription-refresh", scope="active", requests=1, locations=2)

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
        with self.assertRaisesRegex(AssertionError, "Expected 2 subscription requests, observed 1"):
            verify_refresh(ws, set(), targets, hits[:1], "fixture")


if __name__ == "__main__":
    unittest.main()
