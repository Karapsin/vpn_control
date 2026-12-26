"""Non-native verification of isolated emulator admission and release boundaries."""
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import tempfile
import unittest
from unittest import mock

from agent_tools.native_environment import NativeEnvironmentError
from scripts import android_parity_environment as env


def _receipt(path):
    # Guest responses are portable. Only POSIX hosts have the emulator's uid and mode checks.
    return env._read(path) if os.name == "posix" else json.loads(path.read_bytes())


class AdmissionFailures(unittest.TestCase):
    """Exercise the native discovery failures without touching a host daemon or device."""

    def setUp(self):
        self.binding = dict(api=29, port=5630, serial="emulator-5630", server=15389,
                            avd="vc29_c5a5eaec5bf647", deployment="a0000000-0000-0000-0000-000000000001")

    def test_historical_and_default_ports_role_traversal_and_unknown_api_are_refused(self):
        for change in (dict(port=5682, serial="emulator-5682"), dict(port=5684, serial="emulator-5684"),
                       dict(server=5037), dict(serial="emulator-5594"), dict(api=34)):
            with self.assertRaises(AssertionError):
                env._ports({**self.binding, **change})
        with tempfile.TemporaryDirectory() as root:
            for name in ("..", "../old"):
                with self.assertRaises(AssertionError):
                    env.role_path(Path(root), name)

    def test_invalid_guest_never_allocates_a_home(self):
        args = env.argparse.Namespace(port=5682, api=35, server=15384, secondary_of=None,
                                      sdk=Path("/sdk"), operator="worker")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with mock.patch.object(Path, "home", return_value=root), \
                    mock.patch.object(env, "safe_avd_environment", side_effect=AssertionError):
                with self.assertRaises(AssertionError):
                    env._create(args, root / "guest")
            self.assertEqual(list(root.iterdir()), [])

    def _api29_boot(self, path, user_state):
        binding = dict(self.binding, sdk="/sdk", environment={"ANDROID_AVD_HOME": "/avd"})
        boot = env.Boot(path, binding, {}, {})
        boot.identity = mock.Mock()
        boot.constrain_heap = mock.Mock()

        def invoke(*args, **_):
            avd = Path("/avd") / (binding["avd"] + ".avd")
            return {("devices",): "List of devices attached\nemulator-5630\tdevice",
                    ("emu", "avd", "path"): f"{avd}\nOK"}[args]

        def shell(*args, **_):
            if args == ("cmd", "activity", "get-started-user-state", "0"):
                boot.constrain_heap.assert_called_once_with(binding["deployment"])
                self.assertFalse((path / "ready.json").exists())
                return user_state()
            return {("getprop", "sys.boot_completed"): "1", ("getprop", "ro.build.version.sdk"): "29",
                    ("getprop", "ro.product.cpu.abi"): "x86_64", ("getenforce",): "Enforcing",
                    ("cat", "/proc/sys/kernel/random/boot_id"): binding["deployment"],
                    ("pm", "path", "android"): "package:android"}.get(args, "")

        boot.invoke = invoke
        boot.shell = shell
        return boot

    def test_api29_probe_admission_waits_for_user_unlock_after_heap_restart(self):
        # PackageManager resolved android before the probe activity became available.
        states = ["BOOTING", "RUNNING_LOCKED", "RUNNING_UNLOCKING", "RUNNING_UNLOCKED",
                  "RUNNING_LOCKED", "RUNNING_UNLOCKED", "RUNNING_UNLOCKED"]
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            path = Path(scratch)
            state = mock.Mock(side_effect=states)
            boot = self._api29_boot(path, state)
            boot.admission([self.binding["serial"]])
            self.assertEqual(state.call_count, len(states))
            boot.constrain_heap.assert_called_once_with(self.binding["deployment"])
            boot.identity.assert_called_with("2000", self.binding["deployment"])
            self.assertEqual(_receipt(path / "ready.json")["bootId"], self.binding["deployment"])

    def test_api29_persistent_lock_never_admits_probes(self):
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            path = Path(scratch)
            state = mock.Mock(side_effect=["RUNNING_LOCKED"] * 60)
            boot = self._api29_boot(path, state)
            with self.assertRaisesRegex(AssertionError, "user 0 did not unlock"):
                boot.admission([self.binding["serial"]])
            self.assertEqual(state.call_count, 60)
            boot.constrain_heap.assert_called_once_with(self.binding["deployment"])
            self.assertFalse((path / "ready.json").exists())

    def test_api35_boot_completed_can_precede_low_memory_kills(self):
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            path = Path(scratch)
            binding = dict(self.binding, api=35, avd="vc35_test", sdk="/sdk",
                           environment={"ANDROID_AVD_HOME": "/avd"})
            boot = env.Boot(path, binding, {}, {})
            levels = iter(["NORMAL", "NORMAL", "CRITICAL", "NORMAL", "NORMAL", "NORMAL"])
            elapsed = iter([51, 75, 77, 79, 81, 83])
            observed = []

            def shell(*args, **_):
                if args == ("cat", "/proc/uptime"):
                    return f"{next(elapsed)}.01 3.00"
                if args == ("cmd", "activity", "memory-factor", "show"):
                    self.assertFalse((path / "ready.json").exists())
                    observed.append(next(levels))
                    return observed[-1]
                return {("getprop", "sys.boot_completed"): "1", ("getprop", "ro.build.version.sdk"): "35",
                        ("getprop", "ro.product.cpu.abi"): "x86_64", ("getenforce",): "Enforcing",
                        ("cat", "/proc/sys/kernel/random/boot_id"): binding["deployment"],
                        ("pm", "path", "android"): "package:android"}.get(args, "")

            def invoke(*args, **_):
                return {("devices",): "List of devices attached\nemulator-5630\tdevice",
                        ("emu", "avd", "path"): f"{Path('/avd/vc35_test.avd')}\nOK"}[args]

            with mock.patch.object(boot, "shell", side_effect=shell), mock.patch.object(boot, "identity"), \
                    mock.patch.object(boot, "invoke", side_effect=invoke):
                boot.admission([binding["serial"]])
            self.assertEqual(observed, ["NORMAL", "NORMAL", "CRITICAL", "NORMAL", "NORMAL", "NORMAL"])
            self.assertEqual(_receipt(path / "ready.json")["bootId"], binding["deployment"])

    def test_api35_persistent_memory_pressure_prevents_admission(self):
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            boot = env.Boot(Path(scratch), dict(self.binding, api=35, sdk="/sdk", environment={}), {}, {})
            with mock.patch.object(boot, "shell", side_effect=lambda *args: "180 4" if args[0] == "cat" else "LOW"):
                with self.assertRaisesRegex(AssertionError, "memory pressure"):
                    boot.await_stable_memory()
            self.assertFalse((Path(scratch) / "ready.json").exists())

    def test_adb_daemon_has_an_explicit_localhost_socket_and_a_pinned_actor(self):
        for adb in (PurePosixPath("/sdk/platform-tools/adb"), PureWindowsPath("C:/sdk/platform-tools/adb.exe")):
            with self.subTest(adb=adb):
                command = env.daemon_argv(adb, self.binding)
                self.assertEqual(command, [str(adb), "-L", "tcp:localhost:15389",
                                           "--one-device", "emulator-5630", "server", "nodaemon"])

    def test_emulator_cannot_claim_48mib_by_passing_an_ignored_prop(self):
        command = env.emulator_argv("/sdk/emulator/emulator", self.binding)
        self.assertNotIn("-prop", command)
        self.assertIn("-no-snapshot-load", command)
        self.assertIn("-no-snapshot-save", command)

    def test_pm20_is_transient_only_while_waiting_for_the_new_zygote(self):
        calls = []

        def shell(*args, allowed=(0,)):
            if args == ("pm", "path", "android"):
                calls.append(args)
                if len(calls) == 1:
                    self.assertIn(20, allowed)
                    return ""
                return "package:/system/framework/framework-res.apk"
            return {("pidof", "zygote64"): "852", ("getprop", "sys.boot_completed"): "1"}[args]

        with mock.patch.object(env.time, "sleep"):
            self.assertEqual(env.await_zygote(shell, "781"), "852")
        self.assertEqual(len(calls), 2)

    def test_initial_zygote_must_settle_before_a_single_heap_change(self):
        # During boot pidof can also return a child that has not yet renamed itself.
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            guest = Path(scratch)
            boot = env.Boot(guest, dict(self.binding, sdk="/sdk", environment={}), {}, {})
            pids = iter(["1690 3276", "1690"])

            def observe(*args, **_):
                if args == ("pidof", "zygote64"):
                    return next(pids)
                return {("pm", "list", "packages", env.PACKAGE): "", ("getprop", "sys.boot_completed"): "1",
                        ("pm", "path", "android"): "package:/android.apk"}[args]

            with mock.patch.object(boot, "identity"), mock.patch.object(boot, "shell", side_effect=observe), \
                    mock.patch.object(boot, "_switch", side_effect=RuntimeError("before root")) as switch:
                with self.assertRaisesRegex(RuntimeError, "before root"):
                    boot.constrain_heap("boot")
                self.assertEqual(_receipt(guest / "heap-intent.json")["previousZygote"], "1690")
                switch.assert_called_once_with("boot", elevate=True)

    def test_final_heap_check_waits_only_for_the_same_restarted_zygote(self):
        def observe(final, *, accepted=False, last_heap="48m"):
            pids = iter(("1692", "3772", *final))
            writes = []
            reads = []

            def shell(*args, **_):
                if args == ("pidof", "zygote64"):
                    if len(reads) > 150:
                        raise RuntimeError("Unbounded zygote polling")
                    return next(pids, final[-1])
                if args[0] == "setprop":
                    writes.append(args[1:])
                    return ""
                if args[0] == "getprop" and args[1].startswith("dalvik."):
                    reads.append(args[1])
                    return "48m" if len(reads) <= 4 else last_heap
                return {("pm", "list", "packages", env.PACKAGE): "", ("getprop", "sys.boot_completed"): "1",
                        ("pm", "path", "android"): "package:/android.apk"}[args]

            with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
                guest = Path(scratch)
                boot = env.Boot(guest, dict(self.binding, sdk="/sdk", environment={}), {}, {})
                with mock.patch.object(boot, "identity") as identity, mock.patch.object(boot, "_switch") as switch, \
                        mock.patch.object(boot, "shell", side_effect=shell):
                    if accepted:
                        boot.constrain_heap("boot")
                        self.assertEqual(_receipt(guest / "heap-observed.json"), dict(
                            boot="boot", previousZygote="1692", zygote="3772", uid=2000, growth="48m", maximum="48m"))
                        self.assertEqual(identity.call_args_list, [mock.call("2000", "boot")] * 3)
                        self.assertEqual(reads, ["dalvik.vm.heapgrowthlimit", "dalvik.vm.heapsize"] * 3)
                    else:
                        with self.assertRaises(AssertionError):
                            boot.constrain_heap("boot")
                        self.assertFalse((guest / "heap-observed.json").exists())
                self.assertEqual(switch.call_args_list,
                                 [mock.call("boot", elevate=True), mock.call("boot", elevate=False)])
                self.assertEqual(writes, [("dalvik.vm.heapgrowthlimit", "48m"), ("dalvik.vm.heapsize", "48m"),
                                          ("ctl.restart", "zygote")])

        # The auxiliary emulator reported a second process only on the final read.
        observe(["3772 4327", "3772"], accepted=True)
        observe(["3772 4327"])  # persistent ambiguity
        observe(["3772 4327", "4327", "3772"])
        observe(["3772 4327", "3772"], last_heap="96m")
        for invalid in ("", "4327", "3772 bad", "3772 1692", "4327 4567", "3772 3772"):
            with self.subTest(invalid=invalid):
                observe([invalid, "3772"])

    def test_persistent_zygote_ambiguity_never_acquires_root(self):
        with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env.time, "sleep"):
            boot = env.Boot(Path(scratch), dict(self.binding, sdk="/sdk", environment={}), {}, {})
            with mock.patch.object(boot, "shell", return_value="1690 3276"), mock.patch.object(boot, "_switch") as switch:
                with self.assertRaises(AssertionError):
                    boot.constrain_heap("boot")
                switch.assert_not_called()
                self.assertFalse((Path(scratch) / "heap-intent.json").exists())

    @unittest.skipUnless(os.name == "posix", "Port reservations require O_NOFOLLOW and POSIX ownership")
    def test_known_failed_admission_removes_only_its_new_port_markers(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "port-5628").write_text("another-deployment")
            request = dict(expectedInventorySha256=env.hashlib.sha256(b"").hexdigest())
            with mock.patch.object(env, "REPO", root), \
                    mock.patch.object(env, "reserve_environment", side_effect=NativeEnvironmentError("memory pressure")):
                with self.assertRaises(NativeEnvironmentError):
                    env.claim(root, self.binding, [5630, 5631, 15389], request)
            self.assertEqual(["port-5628"], [p.name for p in root.glob("port-*")])
            self.assertEqual("another-deployment", (root / "port-5628").read_text())

    def test_q_heap_bootstrap_requires_one_switch_and_fresh_identity_after_closed_reply(self):
        """A closed transport is resolved by independent identity, never by another root request."""
        def bootstrap(*, changed=False, unexpected=False):
            uid = "2000"
            zygote = "851"
            calls = []

            def device(argv, **kwargs):
                nonlocal uid, zygote
                self.assertEqual(argv[1:3], ["-s", self.binding["serial"]])
                args = tuple(argv[3:])
                calls.append(args)
                if args in (("root",), ("unroot",)):
                    uid = "0" if args == ("root",) else "2000"
                    error = "denied" if unexpected else "closed"
                    return env.subprocess.CompletedProcess(
                        argv, 1, "", f"adb: unable to connect for {args[0]}: {error}\n")
                if args[:3] == ("shell", "-T", "setprop"):
                    self.assertEqual(uid, "0")
                    if args[-1] == "zygote":
                        zygote = "1278"
                    result = ""
                else:
                    result = {
                        ("wait-for-device",): "",
                        ("emu", "avd", "name"): self.binding["avd"] + "\nOK",
                        ("shell", "-T", "id", "-u"): uid,
                        ("shell", "-T", "cat", "/proc/sys/kernel/random/boot_id"):
                            "other" if changed and uid == "0" else "boot",
                        ("shell", "-T", "pidof", "zygote64"): zygote,
                        ("shell", "-T", "pm", "list", "packages", env.PACKAGE): "",
                        ("shell", "-T", "pm", "path", "android"): "package:/system/framework/framework-res.apk",
                        ("shell", "-T", "getprop", "sys.boot_completed"): "1",
                        ("shell", "-T", "getprop", "ro.build.version.sdk"): "29",
                        ("shell", "-T", "getprop", "dalvik.vm.heapgrowthlimit"): "48m",
                        ("shell", "-T", "getprop", "dalvik.vm.heapsize"): "48m",
                    }[args]
                return env.subprocess.CompletedProcess(argv, 0, result, "")

            with tempfile.TemporaryDirectory() as scratch, mock.patch.object(env, "_verify_actor"), \
                    mock.patch.object(env, "verify_daemon"), mock.patch.object(env.time, "sleep"), \
                    mock.patch.object(env.subprocess, "run", side_effect=device):
                guest = Path(scratch)
                boot = env.Boot(guest, dict(self.binding, sdk="/sdk", environment={}), {}, {})
                if changed or unexpected:
                    with self.assertRaises(AssertionError):
                        boot.constrain_heap("boot")
                    self.assertFalse((guest / "heap-observed.json").exists())
                    self.assertFalse(any("setprop" in argv for argv in calls))
                else:
                    boot.constrain_heap("boot")
                    self.assertEqual(_receipt(guest / "heap-observed.json")["uid"], 2000)
                    self.assertEqual(calls.count(("wait-for-device",)), 2)
                self.assertEqual(calls.count(("root",)), 1)
                self.assertEqual(calls.count(("unroot",)), 0 if changed or unexpected else 1)

        bootstrap()
        bootstrap(changed=True)
        bootstrap(unexpected=True)


@unittest.skipUnless(os.name == "posix", "Guest process ownership requires POSIX uid and file modes")
class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.binding = dict(api=35, port=5618, serial="emulator-5618", server=15384, secondaryOf=None,
                            avd="vc35_f8343f473a1e4f", deployment="f8343f47-3a1e-4fbb-b463-f3b1afb2c99f")
        self.actor = dict(pid=810, uid=env.os.getuid(), start=700, exe="/sdk/emulator", bootId="host")

    def emulator(self, pid, state, args):
        process = self.root / str(pid)
        process.mkdir()
        (process / "comm").write_text("qemu-system-x86\n")
        (process / "cmdline").write_bytes(args)
        (process / "stat").write_text(f"{pid} (qemu-system-x86) {state} 2 " + "0 " * 17 + "700\n")
        return process

    def test_transient_incomplete_proc_entry_requires_an_entire_new_census(self):
        transient = self.emulator(811, "Z", b"")
        guest = self.emulator(810, "S", b"qemu\0-avd\0vc35_owned\0-memory\x002048\0")
        with mock.patch.object(Path, "iterdir", side_effect=[[transient], [guest]]) as scan, \
                mock.patch.object(env.time, "sleep"), mock.patch.object(env, "generation", return_value=self.actor):
            self.assertEqual(env._guests(), [(self.actor, "vc35_owned", 2048 << 20)])
            self.assertEqual(scan.call_count, 2)

    def test_ambiguous_guest_refuses_cleanup_and_preserves_only_bounded_diagnostics(self):
        incomplete = self.emulator(811, "S", b"qemu\0-private\0sensitive\0")
        with mock.patch.object(Path, "iterdir", return_value=[incomplete]), mock.patch.object(env.time, "sleep"):
            with self.assertRaisesRegex(AssertionError, "PID 811 start 700"):
                env._guests(self.root)
        observations = sorted(self.root.glob("census-incomplete-*.json"))
        self.assertEqual([env._read(path) for path in observations], [
            dict(attempt=i, pid=811, start=700, state="S", avdFlags=0, memoryFlags=0) for i in range(1, 21)])

    def test_disappearing_guest_can_outlive_three_consecutive_census_samples(self):
        transient = self.emulator(811, "S", b"qemu\0")
        guest = self.emulator(810, "S", b"qemu\0-avd\0vc35_owned\0-memory\x002048\0")
        with mock.patch.object(Path, "iterdir", side_effect=[[transient]] * 3 + [[guest]]) as scan, \
                mock.patch.object(env.time, "sleep"), mock.patch.object(env, "generation", return_value=self.actor):
            self.assertEqual(env._guests(self.root), [(self.actor, "vc35_owned", 2048 << 20)])
        self.assertEqual(scan.call_count, 4)
        self.assertEqual(len(list(self.root.glob("census-incomplete-*.json"))), 3)

    def test_unknown_reservation_outcome_keeps_every_new_marker(self):
        ports = env._ports(self.binding)
        with mock.patch.object(env, "reserve_environment", side_effect=OSError("outcome unavailable")):
            with self.assertRaises(OSError):
                env.claim(self.root, self.binding, ports, {})
        self.assertTrue(all((self.root / f"port-{port}").read_text() == self.binding["deployment"] for port in ports))
        with self.assertRaises(FileExistsError):
            env.claim(self.root, self.binding, ports, {})

    def test_reservation_save_error_after_rename_cannot_release_ports(self):
        inventory = self.root / ".rag_index/native-environments/reservations.json"
        inventory.parent.mkdir(parents=True)
        request = dict(expectedInventorySha256=env.hashlib.sha256(b"").hexdigest())
        ports = env._ports(self.binding)

        def uncertain_save(*args):
            env.write_once(inventory, dict(reservations=[{"environment": self.binding["avd"]}]))
            raise NativeEnvironmentError("native environment state cannot be saved")

        with mock.patch.object(env, "REPO", self.root), mock.patch.object(env, "reserve_environment", uncertain_save):
            with self.assertRaises(NativeEnvironmentError):
                env.claim(self.root, self.binding, ports, request)
        self.assertTrue(all((self.root / f"port-{port}").exists() for port in ports))

    def test_partial_exclusive_claim_cannot_unlink_a_preexisting_hold(self):
        (self.root / "port-5619").write_text("previous")
        with self.assertRaises(FileExistsError):
            env.claim(self.root, self.binding, env._ports(self.binding), {})
        self.assertFalse((self.root / "port-5618").exists())
        self.assertEqual("previous", (self.root / "port-5619").read_text())

    def test_replaced_marker_with_same_text_blocks_teardown(self):
        with mock.patch.object(env, "reserve_environment", return_value=dict(state="reserved", idempotent=False)):
            _, pins = env.claim(self.root, self.binding, env._ports(self.binding), {})
        new = self.root / "replacement"
        new.write_text(self.binding["deployment"])
        new.chmod(0o600)
        new.replace(self.root / "port-15384")
        with self.assertRaises(AssertionError):
            env._markers(self.root, self.binding["deployment"], pins, remove=True)
        self.assertEqual(3, len(list(self.root.glob("port-*"))))

    def test_symlinked_guest_root_is_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(AssertionError):
            env.role_path(alias, "new")

    def test_generation_includes_uid_start_ticks_executable_and_host_boot(self):
        for change in (dict(uid=self.actor["uid"] + 1), dict(start=701), dict(exe="/other"), dict(bootId="other")):
            with mock.patch.object(env, "generation", return_value={**self.actor, **change}):
                with self.assertRaises(AssertionError):
                    env._verify_actor(self.actor)

    def test_exit_receipt_alone_cannot_release_a_live_or_unrelated_guest(self):
        path = self.root / "exit.json"
        env.write_once(path, dict(exit=0, actor=self.actor))
        with mock.patch.object(env, "generation", return_value=self.actor):
            with self.assertRaises(AssertionError):
                env._wait_exit(path, self.actor)
        with mock.patch.object(env, "generation", side_effect=FileNotFoundError):
            with self.assertRaises(AssertionError):
                env._wait_exit(path, {**self.actor, "start": 701})
            env._wait_exit(path, self.actor)

    def test_empty_guest_requires_no_install_intent_and_exact_terminal_owner(self):
        d = mock.Mock()
        d.boot = "boot"
        d.verify_identity.return_value = {"boot": "boot"}
        d.shell.return_value = ""
        d.cli, d.base_apk, d.prior_apk, d.apk = [self.root / name for name in ("cli", "base", "prior", "target")]
        for path in (d.cli, d.base_apk, d.prior_apk, d.apk):
            path.write_text(path.name)
        prepared = dict(identity=d.verify_identity(), cliSha256=env.digest(d.cli),
                        artifacts={p.name: env.digest(p) for p in (d.base_apk, d.prior_apk, d.apk)})
        env.write_once(self.root / "opening.json", dict(boot=d.boot, package=""))
        terminal = dict(deployment=self.binding["deployment"], bootId=d.boot, noPendingJobs=True, installedSha256=None)
        with mock.patch("scripts.android_parity_installer.idle_guest") as idle:
            with self.assertRaises(FileNotFoundError):
                env._retirement_proof(self.root, d, self.binding, prepared)
            env.write_once(self.root / "terminal.json", terminal)
            with self.assertRaises(AssertionError):
                env._retirement_proof(self.root, d, {**self.binding, "deployment": "other"}, prepared)
            self.assertIsNone(env._retirement_proof(self.root, d, self.binding, prepared)["application"])
            idle.assert_called_once_with(d)
            env.write_once(self.root / "product-install-intent.json", {})
            with self.assertRaises(AssertionError):
                env._retirement_proof(self.root, d, self.binding, prepared)

    def test_secondary_only_owns_its_console_and_transport_ports(self):
        secondary = {**self.binding, "secondaryOf": "primary"}
        self.assertEqual([5618, 5619], env._ports(secondary))
        guest = self.root / "secondary"
        guest.mkdir(mode=0o700)
        env.write_once(guest / "additional-transport.json", dict(guest=str(self.root / "primary")))
        with self.assertRaises(FileNotFoundError):
            env._exclusive_transport(mock.Mock(), self.root / "primary", self.binding)

    def _android_lease(self):
        from agent_tools import readiness_leases, readiness_lease_workflow as workflow
        import uuid

        folder = self.root / ".rag_index/readiness-leases/admissions/fixture"
        folder.mkdir(parents=True)
        operation = str(uuid.uuid4())
        record = dict(operationId=operation, fixtureId="fixture",
            leaseSpec=dict(provider="android-emulator", adb_serial=self.binding["serial"]),
            binding=dict(account="account", target="test", machine="test", boot="host"),
            jobRootKey="a" * 64, jobRootGeneration=[1, 2])
        env.write_once(folder / f"{operation}.json", record)
        binding = readiness_leases.jobs.MachineBinding(**record["binding"])
        target = folder.parents[1] / "jobs" / record["jobRootKey"]
        spec = (record, target, binding, (1, 2), None)
        self.enterContext(mock.patch.object(env, "REPO", self.root))
        self.enterContext(mock.patch.object(workflow, "_admission", return_value=spec))
        return target, operation, binding

    def test_active_or_unresolved_lease_refuses_retirement(self):
        from agent_tools import readiness_leases

        target, operation, binding = self._android_lease()
        for state in ("active", "unknown", "restore_blocked"):
            with mock.patch.object(readiness_leases, "inspect", return_value={"state": state, "reason": state}):
                with self.assertRaises(AssertionError):
                    env._leases(self.binding)
        for state in ("cancelled", "expired"):
            terminal = dict(state=state, jobState="terminal", nextAction="none", restored=True)
            with mock.patch.object(readiness_leases, "inspect", return_value=terminal) as inspect:
                env._leases(self.binding)
                inspect.assert_called_once_with(target, operation, binding, generation=(1, 2))

    def test_retirement_requires_both_terminal_jobs_after_adb_recovery(self):
        from agent_tools import readiness_leases, readiness_lease_reconciliation as recovery

        target, operation, binding = self._android_lease()
        failed = dict(state="restore_blocked", jobState="terminal", restored=False,
                      nextAction="resolve_restoration_blocker")
        resolved = dict(state="terminal", restored=True, restorationOperationId=recovery.restoration_id(operation),
                        reason="original_lease_restored_after_transport_recovery")
        with mock.patch.object(recovery.jobs, "_root", return_value=target), \
                mock.patch.object(readiness_leases, "_lease_record", return_value={"backend": "android"}), \
                mock.patch.object(recovery, "observe", return_value=resolved):
            result = recovery.overlay(failed, target, operation, binding, generation=(1, 2))
        self.assertEqual("restored", result["state"])
        with mock.patch.object(readiness_leases, "inspect", return_value=result):
            env._leases(self.binding)
        for change in (dict(restorationState="running"), dict(restorationState=None), dict(jobState="unknown"),
                       dict(restored=False), dict(nextAction="observe_original"), dict(state="restoring")):
            with self.subTest(change=change), mock.patch.object(
                readiness_leases, "inspect", return_value={**result, **change},
            ), self.assertRaisesRegex(AssertionError, "readiness lease"):
                env._leases(self.binding)


@unittest.skipUnless(os.name == "posix", "Guest disposal checks private POSIX directory identities")
class DisposalTests(unittest.TestCase):
    def setUp(self):
        # A macOS temporary directory may have an aliased parent. Reproduce that
        # layout on every POSIX host, then bind the guest to the physical path.
        parent = Path(self.enterContext(tempfile.TemporaryDirectory()))
        physical = parent / "private"
        physical.mkdir(mode=0o700)
        alias = parent / "tmp"
        alias.symlink_to(physical, target_is_directory=True)
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=alias))).resolve(strict=True)
        # The Android guest host is Linux, even when the test runs on macOS.
        # Supply only its mount table. The real mount parser and tree checks run.
        self.mounts = physical / "mountinfo"
        self.mounts.write_text("24 1 8:1 / / rw - ext4 /dev/root rw\n")
        read_text = Path.read_text

        def read_fixture(path, *args, **kwargs):
            source = self.mounts if path == Path("/proc/self/mountinfo") else path
            return read_text(source, *args, **kwargs)

        self.enterContext(mock.patch.object(Path, "read_text", read_fixture))
        self.enterContext(mock.patch.object(Path, "home", return_value=root))
        self.enterContext(mock.patch.object(env, "REPO", root))
        self.enterContext(mock.patch.object(env, "_guests", return_value=[]))
        self.enterContext(mock.patch.object(env, "generation", side_effect=FileNotFoundError))
        self.args = env.argparse.Namespace(root=root, role="guest")
        guest = self.guest = root / "guest"
        guest.mkdir(mode=0o700)
        deployment = "f8343f47-3a1e-4fbb-b463-f3b1afb2c99f"
        home = self.home = root / (".vc-" + deployment[:12])
        home.mkdir(mode=0o700)
        avd = "vc35_f8343f473a1e4f"
        (home / "avd" / (avd + ".avd")).mkdir(parents=True)
        (home / "avd" / (avd + ".ini")).touch()
        (home / ".android").mkdir()
        self.key = home / ".android/adbkey"
        self.key.touch()
        owner = dict(deployment=deployment, guest=str(guest))
        env.write_once(home / ".android-parity-home.json", owner)
        b = dict(api=35, port=5618, serial="emulator-5618", server=15384, secondaryOf=None,
                 avd=avd, deployment=deployment, root=str(guest), home=str(home), operator="worker",
                 environment=dict(HOME=str(home)))
        actor, daemon = dict(pid=4300), dict(pid=4301)
        terminal = dict(deployment=deployment, bootId="boot", noPendingJobs=True, installedSha256=None)
        identity = dict(reservationId="id", environment=avd, operator="worker")
        records = {
            "binding": b, "home-owner": env._home_identity(guest, b), "terminal": terminal,
            "ready": dict(actor=actor, binding=b, bootId="boot"), "actor": actor, "adb-actor": daemon,
            "retire-intent": dict(terminal=terminal, deployment=deployment, emulator=actor, adb=daemon),
            "retire-ack": dict(exit=0), "exit": dict(exit=0, actor=actor), "stop-adb-ack": dict(exit=0),
            "daemon-exit": dict(exit=0, actor=daemon), "reservation": dict(identity=identity),
            "running": dict(identity=identity),
            "release-intent": dict(reservation="id", actorAbsent=True,
                                   sharedParentServerRetained=False, verifiedPorts=[5618, 5619, 15384]),
            "released": dict(state="released", identity=identity),
        }
        for label, data in records.items():
            env.write_once(guest / (label + ".json"), data)
        inventory = root / ".rag_index/native-environments/reservations.json"
        inventory.parent.mkdir(parents=True)
        env.write_once(inventory, dict(reservations=[]))

    def test_released_home_only_and_no_replay(self):
        env.purge_home(self.args)
        self.assertFalse(self.home.exists())
        self.assertTrue((self.guest / "terminal.json").exists())
        self.assertEqual(env._read(self.guest / "purge-intent.json"), env._read(self.guest / "purged.json"))
        with self.assertRaises(FileNotFoundError):
            env.purge_home(self.args)

    def refuse_before_launch(self):
        binding = env._read(self.guest / "binding.json")
        for path in self.guest.iterdir():
            if path.name not in ("binding.json", "home-owner.json"):
                path.unlink()
        env.write_once(self.guest / "created-home.json", env._created_home(self.home, binding["avd"]))
        observed = dict(expectedInventorySha256=env._inventory()[1])
        error = NativeEnvironmentError("memory pressure")
        with mock.patch.object(env.socket, "socket"), mock.patch.object(env, "_spawn") as launch, \
                mock.patch.object(env, "census", return_value=(observed, [])), \
                mock.patch.object(env, "reserve_environment", side_effect=error):
            with self.assertRaises(NativeEnvironmentError):
                env._start(self.guest, binding, "/sdk/emulator")
            launch.assert_not_called()
        env.write_once(self.guest / "launch-failed.json", dict(reason=type(error).__name__))
        self.assertFalse(list(self.args.root.glob("port-*")))

    def test_verified_refusal_may_dispose_only_the_unchanged_unlaunched_home(self):
        self.refuse_before_launch()
        env.purge_home(self.args)
        self.assertFalse(self.home.exists())
        self.assertIsNone(env._read(self.guest / "purged.json")["reservation"])

    def test_uncertain_launch_or_edits_after_refusal_retain_home(self):
        self.refuse_before_launch()
        env.write_once(self.guest / "launch.json", {})
        with self.assertRaises(AssertionError):
            env.purge_home(self.args)
        (self.guest / "launch.json").unlink()
        self.key.write_text("new")
        with self.assertRaises(AssertionError):
            env.purge_home(self.args)
        self.assertEqual(self.key.read_text(), "new")
        self.assertFalse((self.guest / "purge-intent.json").exists())

    def test_missing_release_preserves_ownership_and_evidence(self):
        (self.guest / "released.json").unlink()
        with self.assertRaises(FileNotFoundError):
            env.purge_home(self.args)
        self.assertTrue(self.key.exists())
        self.assertFalse((self.guest / "purge-intent.json").exists())

    def test_missing_mount_table_and_nested_mount_both_preserve_the_home(self):
        self.mounts.unlink()
        with self.assertRaises(FileNotFoundError):
            env.purge_home(self.args)
        self.assertTrue(self.key.exists())
        self.assertFalse((self.guest / "purge-intent.json").exists())

        nested = self.home / "tmp" / "shared volume"
        nested.mkdir(parents=True)
        escaped = str(nested).replace(" ", r"\040")
        self.mounts.write_text(f"25 24 0:42 / {escaped} rw - tmpfs tmpfs rw\n")
        with self.assertRaisesRegex(AssertionError, "Mounted filesystem under guest HOME"):
            env.purge_home(self.args)
        self.assertTrue(self.key.exists())
        self.assertFalse((self.guest / "purge-intent.json").exists())

    def test_replaced_home_or_aliased_contents_are_retained(self):
        alias = self.key.with_name("foreign")
        alias.symlink_to(self.guest / "terminal.json")
        with self.assertRaises(AssertionError):
            env.purge_home(self.args)
        alias.unlink()
        marker = self.home / ".android-parity-home.json"
        data = env._read(marker)
        marker.rename(self.guest / "original")
        env.write_once(marker, data)
        with self.assertRaises(AssertionError):
            env.purge_home(self.args)
        self.assertTrue(self.key.exists())
        self.assertTrue((self.guest / "terminal.json").exists())
