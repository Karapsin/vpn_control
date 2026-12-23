"""Offline tests for the paired reboot witness. No display or power operations."""

from pathlib import Path
import json
import os
import sys
import unittest
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "scripts/integration"), str(REPO / "agent_tools")]
from linux_acceptance_runtime_owner import OwnerReboot, desktop_entry, launches, stable_login


def sample(t, app=None, vpn=None):
    actors = {}
    if app:
        actors["100"] = ["vpn-control", app]
    if vpn:
        actors["200"] = ["sing-box", vpn]
    return dict(mono=t, actors=actors, endpoint=bool(app))


def observed_login():
    frames = [sample(0)] + [sample(i * 10**9, 7, 8) for i in range(1, 22)]
    for row in frames[1:]:
        row["actors"]["101"] = ["controller", 8]
        row["details"] = {"101": {"parent": 100}}
    return frames


class OwnerChecks(unittest.TestCase):
    def guest_uid(self):
        if os.name == "nt":
            self.enterContext(patch("linux_acceptance_runtime_owner.os", SimpleNamespace(getuid=lambda: 1000)))
            return 1000
        return os.getuid()

    def login_root(self, tmp):
        if os.name == "nt":
            self.guest_uid()
            # Still require the actual canonical directory and the expected workspace.
            expected = Path(tmp).resolve() / ".login-state"
            self.enterContext(patch("linux_acceptance_runtime_owner.private_directory",
                                    side_effect=lambda path: self.assertEqual(path, expected)))
        # macOS temporary paths can start with the /var symlink. Keep the real no-alias guard.
        if sys.platform != "linux":
            self.enterContext(patch("linux_acceptance_runtime_owner.boot_id", return_value="fixture-boot"))
        return Path(tmp).resolve()

    def test_postboot_waits_for_the_login_watcher_before_validating_the_seat(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = OwnerReboot()
            session.root = self.login_root(tmp) / "after-reboot"
            session.request = dict(caseId="O12", targetSha256="deb", correlationId="owned")
            session.launcher = "launcher"
            session.exe = Path("/opt/vpn-control/bin/vpn-control")
            session.event = lambda *_: None
            session.util = lambda *args: b"kvm"
            root = session.root.parent / ".login-state"
            root.mkdir(mode=0o700)
            marker = root / "watching"

            def validate_seat(_):
                self.assertTrue(marker.exists(), "SSH was available before the login session")
                return {}

            with patch("linux_acceptance_runtime_owner.seat_environment", side_effect=validate_seat) as seat, \
                    patch("linux_acceptance_tray.time.sleep", side_effect=lambda _: marker.touch(exist_ok=False)):
                session.login_setup(False)
            seat.assert_called_once_with(session)

    def test_requires_stable_login_and_controller_parentage(self):
        frames = observed_login()
        stable_login(frames, False, True)
        frames[-5]["details"]["101"]["parent"] = 1
        with self.assertRaises(AssertionError):
            stable_login(frames, False, True)
        frames[-5] = sample(frames[-5]["mono"])
        with self.assertRaises(AssertionError):
            stable_login(frames, False, True)

    def test_persistent_state_used_by_both_desktop_session_and_registration(self):
        with tempfile.TemporaryDirectory() as tmp, patch("linux_acceptance_runtime_owner.seat_environment", return_value={}):
            session = OwnerReboot()
            session.request = dict(caseId="O12", targetSha256="deb", correlationId="owned")
            session.root = self.login_root(tmp) / "before-reboot"
            session.launcher = "launcher"
            session.exe = Path("/opt/vpn-control/bin/vpn-control")
            session.command = [session.exe, "--state-dir", session.root.parent / "scratch"]
            session.event = lambda *_: None
            session.util = lambda *args: b"kvm"
            session.login_setup(True)
            self.assertEqual(session.command, [session.exe, "--state-dir", session.work])
            self.assertEqual(session.endpoint, session.work / "activation.port")

    def test_autostart_uses_only_the_persistent_workspace(self):
        exe = "/opt/vpn-control/bin/vpn-control"
        root = "/tmp/owned state"
        data = (f'[Desktop Entry]\nType=Application\nExec="{exe}" --autostart --state-dir "{root}"\n'
                "X-GNOME-Autostart-enabled=true\n").encode()
        self.assertEqual(desktop_entry(data, exe, root), [exe, "--autostart", "--state-dir", root])
        for damaged in (data.replace(b"owned", b"other"), data + data, data + b"Hidden=true\n",
                        data.replace(b"--autostart", b"--tray")):
            with self.assertRaises(AssertionError):
                desktop_entry(damaged, exe, root)

    def test_exact_reconnection_and_census_integrity(self):
        frames = [sample(1), sample(2, 100), sample(3, 100, 200)]
        self.assertEqual(launches(frames, False, True), ({(100, 100)}, {(200, 200)}))
        for damaged in [frames[1:], frames + [sample(4, 101, 200)], frames + [sample(4, 100, 201)],
                        frames + [sample(4_000_000_000, 100, 200)]]:
            with self.assertRaises(AssertionError):
                launches(damaged, False, True)

    def login_with_child(self, command, *, uid=1000, parent=101, stale=False, second=None, wrong_tool=False):
        """Sample a short process between controller startup and the surviving runtime."""
        import linux_acceptance_runtime_owner as owner
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root / "state"
            tool = work / "runtime/tools/sing-box"
            config = work / "runtime/candidate-123/config.json"
            for path in (tool, config):
                path.parent.mkdir(parents=True)
                path.touch()
            children = {
                100: (1, 7, ["/opt/vpn-control/bin/vpn-control", "--autostart", "--state-dir", work]),
                101: (100, 8, ["/opt/vpn-control/bin/vpn-control", "--headless-controller", "--state-dir", work]),
                150: (parent, 12, [config if wrong_tool else tool, *command]),
                151: (101, 13, [tool, *(second or [])]),
                200: (101, 15, [tool, "run", "-c", config]),
            }
            for pid, (ppid, tick, args) in children.items():
                folder = root / "proc" / str(pid)
                folder.mkdir(parents=True)
                identity = uid if pid == 150 else 1000
                (folder / "status").write_text("Uid:\t" + "\t".join([str(identity)] * 4) + "\n")
                (folder / "stat").write_text(f"{pid} (command) S {ppid} " + "0 " * 17 + str(tick))
                values = [config if arg == "CONFIG" else arg for arg in args]
                (folder / "cmdline").write_bytes(b"".join(os.fsencode(x) + b"\0" for x in values))

            def proc(path):
                self.assertEqual(path, "/proc")
                return root / "proc"

            def frame(second, child=None):
                actors = {100: ("vpn-control", 7), 101: ("vpn-control", 8)}
                if child:
                    actors[child] = ("sing-box", children[child][1])
                if stale and child == 150:
                    actors[child] = ("sing-box", 11)
                with patch.object(owner, "census", return_value=actors), patch.object(owner, "Path", proc), \
                        patch.object(owner.os, "getuid", return_value=1000, create=True):
                    observed, details = owner.login_census(work)
                return dict(mono=second * 10**9, actors=observed, details=details, endpoint=True)

            frames = [dict(sample(0), endpoint=True), frame(1), frame(2, 150), frame(3, 151 if second else None)]
            frames.extend(frame(t, 200) for t in range(4, 22))
            return json.loads(json.dumps(frames))

    def test_reboot_census_distinguishes_preflight_from_a_second_runtime(self):
        for command in (["version"], ["check", "-c", "CONFIG"]):
            with self.subTest(command=command):
                frames = self.login_with_child(command)
                self.assertEqual(launches(frames, False, True), ({(100, 7)}, {(200, 15)}))
                stable_login(frames, False, True)
                frames[3] = dict(frames[2], mono=frames[3]["mono"])
                self.assertEqual(launches(frames, False, True), ({(100, 7)}, {(200, 15)}))

    def test_reboot_census_rejects_unproven_transients(self):
        for command in (["run", "-c", "CONFIG"], ["check", "-c", "/tmp/other/config.json"],
                        ["version", "extra"], ["check", "-c", "CONFIG", "--extra"]):
            with self.subTest(command=command), self.assertRaises(AssertionError):
                launches(self.login_with_child(command), False, True)
        for change in (dict(parent=100), dict(parent=999), dict(uid=1234), dict(stale=True), dict(wrong_tool=True)):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                launches(self.login_with_child(["version"], **change), False, True)
        frames = self.login_with_child(["version"])
        frames[2]["details"].pop("150", None)
        with self.assertRaises(AssertionError):
            launches(frames, False, True)

    def test_reboot_census_requires_one_ordered_preflight_on_the_same_controller(self):
        frames = self.login_with_child(["version"])
        for damaged in (
            self.login_with_child(["version"], second=["version"]),
            frames[:2] + [dict(frames[4], mono=frames[2]["mono"]),
                          dict(frames[2], mono=frames[3]["mono"])] + frames[4:],
        ):
            with self.assertRaises(AssertionError):
                launches(damaged, False, True)
        pair = self.login_with_child(["version"], second=["check", "-c", "CONFIG"])
        self.assertEqual(launches(pair, False, True)[1], {(200, 15)})
        with self.assertRaises(AssertionError):
            launches(self.login_with_child(["check", "-c", "CONFIG"], second=["version"]), False, True)
        checked = self.login_with_child(["check", "-c", "CONFIG"])
        checked[-1]["details"].setdefault("200", {})["configSha256"] = "wrong"
        with self.assertRaises(AssertionError):
            launches(checked, False, True)
        frames[2]["actors"]["101"][1] += 1
        with self.assertRaises(AssertionError):
            launches(frames, False, True)
        with self.assertRaises(AssertionError):
            launches(self.login_with_child(["version"])[:4], False, False)

    def test_disabled_login_rejects_a_transient_owner_or_endpoint(self):
        quiet = [sample(1), sample(2), sample(3)]
        self.assertEqual(launches(quiet, True, False), (set(), set()))
        for noisy in (sample(2, 100), sample(2, vpn=100), dict(sample(2), endpoint=True)):
            with self.assertRaises(AssertionError):
                launches([quiet[0], noisy, quiet[2]], True, False)

    def test_ubuntu_launcher_and_controller_fork_before_endpoint(self):
        frames = [sample(1)]
        for name, parent, child, birth in (("vpn-control", "1021", "1025", 592),
                                           ("controller", "1168", "1169", 642)):
            row = dict(mono=len(frames) + 1, endpoint=False, actors={parent: [name, birth], child: [name, birth]},
                       details={parent: dict(parent=1, argvSha256=name),
                                child: dict(parent=int(parent), argvSha256=name)})
            frames.append(row)
        frames.append(dict(mono=4, endpoint=True,
                           actors={"1021": ["vpn-control", 592], "1168": ["controller", 642]}))
        self.assertEqual(launches(frames, False, False)[0], {(1021, 592)})
        frames[2]["details"]["1169"]["argvSha256"] = "unrelated"
        with self.assertRaises(AssertionError):
            launches(frames, False, False)

    def test_ungraceful_vpn_boot_may_leave_previous_endpoint_until_start(self):
        initial = dict(sample(1), endpoint=True)
        frames = [initial, sample(2, 100), sample(3, 100, 200)]
        self.assertEqual(launches(frames, False, True), ({(100, 100)}, {(200, 200)}))
        with self.assertRaises(AssertionError):
            launches(frames[1:], False, True)
        with self.assertRaises(AssertionError):
            launches(frames[:2], False, False)

    def test_postboot_reads_new_epoch_before_continuing_traffic(self):
        class ProbeReached(Exception):
            pass

        def probe(*_):
            raise ProbeReached()

        with tempfile.TemporaryDirectory() as tmp, patch("linux_acceptance_runtime_owner.boot_id", return_value="post"), \
                patch("linux_acceptance_runtime_owner.generation", return_value=8), \
                patch("linux_acceptance_runtime_owner.ExistingOwner"):
            parent = Path(tmp)
            s = OwnerReboot()
            s.request = {"bootId": "prior"}
            s.login_setup = s.guard = s.put = s.login_window = s.login_registration = lambda *_: None
            s.login_probe = probe
            s.root, s.login_root = parent / "after-reboot", parent
            s.login_case, s.login_identity, s.epochs = "O15", {"boot": "post"}, set()
            s.endpoint, s.entry, s.hook = parent / "endpoint", parent / "entry", parent / "hook"
            s.endpoint.write_text(json.dumps(dict(controllerId="new")))
            prior = parent / "before-reboot"
            prior.mkdir()
            for path in [s.entry, s.hook, prior / "enabled.desktop", prior / "login-hook", parent / "watching"]:
                path.touch()
            status = dict(selectedLocationId="after", activeLocationId="after",
                          runtimeId="new-runtime", runtimeRunning=True, activeMode="vpn")
            s.data = lambda *args: status if args == ("status",) else {"locations": [dict(id="after", name="A")]}
            (prior / "intent.json").write_text(json.dumps(dict(identity=dict(boot="prior"), controller="old",
                status=dict(selectedLocationId="before", runtimeId="old-runtime"))))
            (parent / "watcher.json").write_text(json.dumps(dict(boot="post", uid=self.guest_uid(),
                display=":0", pid=20, ticks=8)))
            frames = observed_login()
            (parent / "frames").write_text("".join(json.dumps(row) + "\n" for row in frames))
            with self.assertRaises(ProbeReached):
                s.reboot_after()

    def test_restored_selection_is_bound_within_each_controller_epoch(self):
        from linux_acceptance_runtime_owner import verify_selection
        state = dict(selectedLocationId="post", activeLocationId="post", runtimeRunning=True)
        verify_selection(state, [{"name": "A", "id": "post"}], True)
        for row in ({"name": "B", "id": "post"}, {"name": "A", "id": "before"}):
            with self.assertRaises(AssertionError):
                verify_selection(state, [row], True)

    def test_off_intent_rejects_even_a_brief_connection(self):
        frames = [sample(1), sample(2, 100), sample(3, 100)]
        launches(frames, False, False)
        with self.assertRaises(AssertionError):
            launches(frames + [sample(4, 100, 200), sample(5, 100)], False, False)


if __name__ == "__main__":
    unittest.main()
