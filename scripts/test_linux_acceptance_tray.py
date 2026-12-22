"""Offline regressions for interactive Linux tray measurements and crash custody."""

from contextlib import chdir
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "scripts/integration"), str(REPO / "agent_tools")]
import linux_acceptance_sni as sni
import linux_acceptance_tray as tray


class NotifierTests(unittest.TestCase):
    def watch(self, root, callback):
        # Exercise the actual service handler without a bus or graphical seat.
        class Service:
            def __init__(self, bus, path):
                bus.watcher = self

        bus = Mock()
        dbus = Mock()
        dbus.service.Object = Service
        dbus.service.method.side_effect = dbus.service.signal.side_effect = lambda *a, **kw: lambda fn: fn
        gi = Mock()
        gi.repository.GLib.MainLoop.return_value.run.side_effect = lambda: callback(bus)
        modules = {"dbus": dbus, "dbus.service": dbus.service, "gi": gi, "gi.repository": gi.repository}
        with patch.dict(sys.modules, modules), chdir(root):
            sni.watch(bus)
        self.assertTrue((root / "watching").is_file())
        events = root / "registration-events.jsonl"
        self.assertTrue(events.is_file(), "No record of watcher readiness or callback disposition")
        return list(map(json.loads, events.read_text().splitlines()))

    def test_ready_watcher_without_callback_is_not_a_registration(self):
        # O05 had a live watcher and no run-local registration, despite an
        # unrelated synthetic registration in a separate working directory.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "run"
            root.mkdir()
            (root.parent / "registrations.jsonl").write_text('{"dest":":1.1","path":"/Notifier","pid":1}\n')
            events = self.watch(root, lambda bus: None)
            self.assertEqual([e["event"] for e in events], ["ready"])
            self.assertFalse((root / "registrations.jsonl").exists())
            with self.assertRaises(ValueError):
                sni.unique_registration([], 48980)

    def test_rejected_registration_is_distinct_from_silence(self):
        for stage in ("sender", "pid", "persist"):
            def reject(bus):
                method = bus.watcher.RegisterStatusNotifierItem
                if stage == "sender":
                    bus.get_name_owner.return_value = ":1.99"
                    with self.assertRaisesRegex(ValueError, "sender mismatch"):
                        method("org.example.Item", ":1.13")
                elif stage == "pid":
                    with patch.object(sni, "process_id", side_effect=LookupError("private bus reply")):
                        with self.assertRaises(LookupError):
                            method("/Item", ":1.13")
                else:
                    Path("registrations.jsonl").mkdir()
                    with patch.object(sni, "process_id", return_value=48980), self.assertRaises(OSError):
                        method("/Item", ":1.13")
                self.assertEqual(bus.watcher.items, [])

            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                events = self.watch(root, reject)
                self.assertEqual([e["event"] for e in events], ["ready", "entered", "rejected"])
                self.assertEqual(events[-1]["stage"], stage)
                self.assertEqual(events[-1]["sender"], ":1.13")
                self.assertNotIn("private bus reply", json.dumps(events))
                self.assertFalse((root / "registrations.jsonl").is_file())

    def test_successful_burst_retains_one_distinct_item(self):
        def burst(bus):
            with patch.object(sni, "process_id", return_value=48980):
                for _ in range(7):
                    bus.watcher.RegisterStatusNotifierItem("/Item", ":1.13")
            self.assertEqual(bus.watcher.items, [":1.13/Item"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = self.watch(root, burst)
            self.assertEqual([e["event"] for e in events], ["ready"] + ["entered", "accepted"] * 7)
            rows = list(map(json.loads, (root / "registrations.jsonl").read_text().splitlines()))
            self.assertEqual(len(rows), 7)
            self.assertEqual(sni.unique_registration(rows, 48980), (":1.13", "/Item"))

    def test_unique_dbus_name_and_repeated_registrations(self):
        item = dict(dest=":1.59", path="/org/ayatana/NotificationItem/DBST2365660509999", pid=65414)
        self.assertEqual((item["dest"], item["path"]), sni.unique_registration([item] * 7, 65414))
        for other in [dict(item, dest=":1.60"), dict(item, pid=22), dict(item, path="/Item")]:
            with self.assertRaises(ValueError):
                sni.unique_registration([item, other], 65414)
        with self.assertRaises(ValueError):
            sni.unique_registration([item], 1)

    def test_menu_requires_single_visible_enabled_show(self):
        action = [29, {"label": "_Show window"}, []]
        for actions in [[], [action, action], [[29, dict(action[1], visible=False), []]],
                        [[29, dict(action[1], enabled=False), []]], [[30, {"label": "Exit"}, []]]]:
            with self.assertRaises(ValueError):
                sni.show_item((0, (0, {}, actions)))
        self.assertEqual(29, sni.show_item((0, (0, {}, [action]))))


class InteractiveTests(unittest.TestCase):
    def test_both_routes_reach_the_same_guest_admission(self):
        session = Mock()
        session.util.side_effect = LookupError("admission")
        for route in ("direct", "mcp"):
            session.request = dict(route=route, caseId="O05")
            with self.assertRaisesRegex(LookupError, "admission"):
                tray.exercise(session)
        session.request["route"] = "preview"
        with self.assertRaises(AssertionError):
            tray.exercise(session)
        self.assertEqual(session.util.call_count, 2)

    def test_crash_refuses_changed_generation_or_owner_command(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(tray, "ticks", return_value=100):
            root = Path(tmp)
            if sys.platform == "win32":
                self.enterContext(patch.object(tray.os, "getuid", return_value=root.stat().st_uid, create=True))
            args = ["/opt/vpn-control/bin/vpn-control", "--state-dir", "/tmp/test"]
            (root / "cmdline").write_bytes(("\0".join(args) + "\0").encode())
            tray.crash_target(root, 123, 100, args)
            with patch.object(tray.os, "getuid", return_value=root.stat().st_uid + 1), self.assertRaises(AssertionError):
                tray.crash_target(root, 123, 100, args)
            with self.assertRaises(AssertionError):
                tray.crash_target(root, 123, 99, args)
            (root / "cmdline").write_bytes(("\0".join([*args, "serve"]) + "\0").encode())
            with self.assertRaises(AssertionError):
                tray.crash_target(root, 123, 100, args)

    def test_egress_rejects_gaps_losses_and_wrong_destination(self):
        frames, probes, egress = [], [], []
        for i in range(5):
            path = "/traffic/" + str(i)
            frames.append(dict(start=1, end=4, mono=i * 500_000_000))
            probes.append(dict(started=2, t=3, token=str(i), mode="vpn", via="A", success=True))
            egress.append(dict(t=2, via="A", host=tray.traffic.HOST, port=tray.traffic.PORT,
                               path=path, method="GET", sha256=tray.sha(f"vpn-control-A {path}\n".encode())))
        tray.verify_samples(probes, egress, frames, "vpn")
        for rows, key, wrong in ((frames, "mono", 10**10), (probes, "token", "0"),
                                 (probes, "success", False), (egress, "via", "B"),
                                 (egress, "host", "direct"), (egress, "sha256", "wrong")):
            with patch.dict(rows[3], {key: wrong}), self.assertRaises(AssertionError):
                tray.verify_samples(probes, egress, frames, "vpn")
        with self.assertRaises(AssertionError):
            tray.verify_samples(probes, egress[:-1], frames, "vpn")


if __name__ == "__main__":
    unittest.main()
