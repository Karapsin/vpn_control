"""Guest-independent Arch sequencing, custody, and native harness hook checks."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from integration import linux_acceptance_arch as guest
from integration import linux_acceptance_arch_gui as gui
from integration import linux_acceptance_traffic as traffic
import test_linux_public_install as harness


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux guest semantics")
class ArchDiscoveryTest(unittest.TestCase):
    def test_postboot_waits_for_i3bar_before_checking_the_live_display(self):
        class DisplayProbed(Exception):
            pass

        seat = mock.Mock(case="O13", phase="after-reboot")
        with mock.patch.object(guest, "gui", gui, create=True), \
                mock.patch.object(guest, "policy", mock.Mock(PACKAGES=()), create=True), \
                mock.patch.object(gui, "processes", side_effect=[{}, {109: {}}]) as processes, \
                mock.patch.object(gui.time, "sleep"):
            def command(*args):
                if args[0] == "i3-msg":
                    self.assertEqual(processes.call_args_list, [mock.call("i3bar"), mock.call("i3bar")])
                    raise DisplayProbed()
            seat.run.side_effect = command
            with self.assertRaises(DisplayProbed):
                guest.execute(seat)
        seat.install.assert_not_called()
        seat.update.assert_not_called()

    def test_postboot_tray_may_claim_its_selection_after_i3bar_appears(self):
        xlib = mock.Mock()
        screen = xlib.display.Display.return_value.screen.return_value
        screen.width_in_pixels, screen.height_in_pixels = 1280, 800
        seat = mock.Mock(phase="after-reboot")
        with mock.patch.dict(sys.modules, Xlib=xlib), mock.patch.object(gui.time, "sleep"), \
                mock.patch.object(gui, "processes", return_value={109: {}}), \
                mock.patch.object(gui.Desktop, "selection", side_effect=[None, 247]):
            self.assertEqual(gui.Desktop(seat).owner, 247)
        seat.run.assert_called_once_with("i3-msg", "-t", "get_outputs")

    def test_unknown_claim_cannot_be_replayed_or_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uid = str(uuid.uuid4())
            root = guest.claim(home, uid, "run")
            guest.save(root / "intent.json", {"phase": "run"})
            with self.assertRaises(FileExistsError):
                guest.claim(home, uid, "run")
            with self.assertRaises(FileExistsError):
                guest.save(root / "intent.json", {"phase": "replayed"})
            self.assertEqual({"phase": "run"}, json.loads((root / "intent.json").read_bytes()))

    def test_reboot_claims_distinct_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uid = str(uuid.uuid4())
            before = guest.claim(home, uid, "before-reboot")
            after = guest.claim(home, uid, "after-reboot")
            self.assertNotEqual(before, after)
            with self.assertRaises(FileExistsError):
                guest.claim(home, uid, "after-reboot")
            other = str(uuid.uuid4())
            (home / "acceptance" / other).symlink_to(home / "acceptance" / uid)
            with self.assertRaises(ValueError):
                guest.claim(home, other, "after-reboot")

    def test_harness_hooks_observe_off_and_ready_before_any_install(self):
        actions = []
        launcher = Path("/opt/vpn-control/bin/vpn-control")
        keys = {"codeFingerprint": "a"*64, "mainJar": "app.jar", "mainJarSha256": "b"*64}
        fixture = dict(keys, testOnly=True, productionTrustChanged=False, sameSourceBuild=True,
                       sourceFingerprint="c"*64, version="1.1.0")
        def owner(_launcher, workspace, *_):
            workspace.mkdir()
            (workspace / "activation.port").touch()
            return mock.Mock(**{"poll.return_value": None})
        def cli(argv, **kwargs):
            args = argv[argv.index("--json")+1:]
            action = tuple(args[-2:]) if len(args) > 1 else tuple(args)
            actions.append(action)
            data = {"runtimeRunning": False}
            if action == ("updates", "status"):
                data = dict(available=True, compatible=True, availableVersion="1.1.1",
                            phase="ready" if ("updates", "download") in actions else "available")
            kwargs["stdout"].write(json.dumps(dict(schemaVersion=1, final=True, code="OK", data=data)).encode())
            return mock.Mock(returncode=0)
        def checkpoint(ok, workspace):
            self.assertTrue(workspace.is_dir())
            self.assertFalse(ok("status")["data"]["runtimeRunning"])
            actions.append("seed")
        def ready(ok, workspace):
            self.assertTrue(workspace.is_dir())
            self.assertEqual("ready", ok("updates", "status")["data"]["phase"])
            actions.append("verified")
            raise ValueError("stop before installer")
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            for name, value in (("require_human_terminal", mock.Mock()),
                                ("launch_fixture_owner", owner), ("verify_arch_bundle_base", lambda *_: fixture),
                                ("image_identity", lambda *_: keys)):
                stack.enter_context(mock.patch.object(harness, name, value))
            stack.enter_context(mock.patch.object(harness.os, "getuid", return_value=1000))
            stack.enter_context(mock.patch.object(harness.tempfile, "mkdtemp", return_value=tmp))
            stack.enter_context(mock.patch.object(harness.subprocess, "Popen", side_effect=cli))
            stack.enter_context(mock.patch.object(Path, "read_bytes", return_value=b"\x7fELF"))
            original_stat = Path.stat
            def metadata(path, *args, **kwargs):
                if path == launcher or path in launcher.parents:
                    return mock.Mock(st_uid=0, st_mode=0o755)
                return original_stat(path, *args, **kwargs)
            stack.enter_context(mock.patch.object(Path, "stat", metadata))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaisesRegex(ValueError, "stop before installer"):
                harness.run(launcher, "1.1.1", True, True, arch_source_fixture=Path(tmp),
                            before_check=checkpoint, before_install=ready)
        self.assertLess(actions.index("seed"), actions.index(("updates", "check")))
        self.assertLess(actions.index(("updates", "download")), actions.index("verified"))
        self.assertNotIn(("updates", "install"), actions)

    def test_arch_failed_recovery_seals_public_cli_before_unwinding(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "vpn-public-install-evidence-synthetic"
            evidence.mkdir(mode=0o700)
            workspace = evidence / "workspace"
            workspace.mkdir()
            (workspace / "activation.port").write_text("sensitive")
            (evidence / "private-fixture-auth").mkdir()
            (evidence / "lost-wait.stderr.private").write_text("sensitive")
            target = {"version": "1.1.1", "assets": [{"sizeBytes": 5, "sha256": "a" * 64}]}
            seat = guest.Guest({"caseId": "I14"}, "run", root, root, {"builds": [{}, target]}, root)
            seat.start_fixture = mock.Mock(return_value=(None, "synthetic"))
            seat.run = mock.Mock(side_effect=["vpnfixture L", "----- icon"])
            seat.privacy = mock.Mock()
            raw = {"cli-19.json": b'{"code":"UNAVAILABLE"}\n', "cli-19.exit": b"2\n",
                   "cli-19.stderr": b"warning\n", "retained-terminal-observation.json": b"{}"}

            def fail(*args, before_check, **kwargs):
                print(json.dumps({"evidence": str(evidence), "workspace": str(workspace)}))
                answers = [None, None, {"id": "id"}, {"mode": "subscription", "subscriptionId": "id"},
                           {"runtimeRunning": False}]
                before_check(mock.Mock(side_effect=[{"data": result} for result in answers]), workspace)
                for name, data in raw.items():
                    (evidence / name).write_bytes(data)
                raise RuntimeError("owner unavailable")

            moves = mock.Mock()
            moves.MoveTrace.return_value.close.return_value = []
            moves._evidence_path.return_value = evidence
            with mock.patch.object(guest, "moves", moves, create=True), \
                    mock.patch.object(guest, "harness", harness, create=True), \
                    mock.patch.object(harness, "run", side_effect=fail) as run, mock.patch.dict(os.environ):
                with self.assertRaisesRegex(RuntimeError, "owner unavailable"):
                    seat.update({})
            run.assert_called_once()
            moves.MoveTrace.return_value.close.assert_called_once()
            self.assertTrue(seat.pending)
            self.assertEqual({p.name: p.read_bytes() for p in root.glob("public-*")},
                             {"public-" + name: data for name, data in raw.items()})

    def test_arch_harness_rejects_unsafe_inputs_and_preserves_existing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            root = out / "harness"
            root.mkdir(mode=0o700)
            hidden = out / "private"
            hidden.write_bytes(b"private")
            name = root / "cli-1.json"
            for attack in (lambda: name.symlink_to(hidden), lambda: os.link(hidden, name),
                           lambda: os.mkfifo(name), lambda: name.write_bytes(b"x" * (4 << 20))):
                attack()
                with self.assertRaisesRegex(ValueError, "Unsafe Arch harness file"):
                    guest.preserve_harness(root, root.lstat(), out)
                name.unlink()
            original = root.lstat()
            root.rename(out / "old")
            root.mkdir(mode=0o700)
            name.write_bytes(b"untrusted")
            with self.assertRaisesRegex(ValueError, "directory replaced"):
                guest.preserve_harness(root, original, out)
            output = out / "public-cli-1.json"
            output.write_bytes(b"first")
            with self.assertRaises(FileExistsError):
                guest.preserve_harness(root, root.lstat(), out)
            self.assertEqual(output.read_bytes(), b"first")

    def test_arch_replacement_rejects_another_owner_before_saved_state_or_quit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "harness"
            evidence.mkdir(mode=0o700)
            seat = guest.Guest({"caseId": "I14"}, "run", root, root, {"builds": [{}, {}]}, root)
            seat.workspace = evidence / "workspace"
            seat.harness_root = evidence.lstat()
            seat.selection = {"mode": "locations"}
            seat.invoke_harness = mock.Mock()
            (root / "harness.stdout").write_text("{}")
            seat.start_fixture = mock.Mock(return_value=(mock.Mock(**{"poll.return_value": None}), "options"))
            before = {".": {"inode": 1}, str(guest.LAUNCHER): {}, str(guest.DESKTOP): {}}
            seat.verify = mock.Mock(return_value={**before, ".": {"inode": 2}})
            seat.close = mock.Mock()
            other = dict(controllerId=str(uuid.uuid4()), ok=True, code="OK", final=True)
            seat.run = mock.Mock(side_effect=["vpnfixture L", "----- icon", "vpnfixture L", "", "",
                json.dumps(other), json.dumps(dict(other, data=seat.selection)),
                json.dumps(dict(other, data={"validation.batch-size": 9})), json.dumps(dict(other, data={"language": "de"}))])
            loss = dict.fromkeys(("singleDownloadOperation", "ownerUnaffected", "socketConnectedBeforeLoss",
                                  "targetBytesVerified", "runtimeStayedOff"), True)
            recovered = {"controllerId": str(uuid.uuid4())}
            policy = mock.Mock()
            policy.read_json.side_effect = [{"credentialWritten": True, "exit": 0},
                {"replacementRecoveryObservation": recovered, "downloadWaitClientLoss": loss}]
            moves = mock.Mock()
            moves.MoveTrace.return_value.close.return_value = []
            moves._evidence_path.return_value = evidence
            moves._accepted.return_value = {"controllerId": str(uuid.uuid4())}
            public = mock.Mock()
            public.terminal_install_handoff.return_value = ("job", "operation")
            public.protected_receipt.return_value = {"phase": "SUCCEEDED"}
            with mock.patch.object(guest, "moves", moves, create=True), \
                    mock.patch.object(guest, "harness", public, create=True), \
                    mock.patch.object(guest, "policy", policy, create=True):
                with self.assertRaisesRegex(ValueError, "Arch public response differs"):
                    seat.update(before)
            self.assertEqual(seat.run.call_args.args[-3:], ("--controller-id", recovered["controllerId"], "status"))
            seat.close.assert_not_called()

    def test_discovery_does_not_claim_an_unknown_or_failed_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            traffic = gui.Traffic.__new__(gui.Traffic)
            traffic.root = root / "traffic"
            traffic.root.mkdir()
            traffic.guest = mock.Mock(root=root)
            traffic.server = mock.Mock(**{"wait.return_value": 0})
            (traffic.root / "ready.json").write_text("{}")
            (traffic.root / "traffic.jsonl").write_text('{"via":"A","path":"/traffic/one"}\n')
            for valid, token in ((False, "one"), (True, "other")):
                (traffic.root / "stop").unlink(missing_ok=True)
                row = dict(via="A", token=token, success=valid)
                (traffic.root / "probes.jsonl").write_text(json.dumps(row) + "\n")
                with self.assertRaisesRegex(ValueError, "Unmatched"):
                    traffic.finish()


class ArchTrafficTest(unittest.TestCase):
    """Exercise both actual Arch callers and the standalone parser, stopping at OS observations and curl."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.proc = self.base / "proc"
        self.home = self.base / "home/vpnfixture"
        self.run_id = str(uuid.uuid4())
        self.work = self.home / (".vpn-arch-" + self.run_id)
        self.root = self.work / "traffic"
        self.records = self.home / "acceptance" / self.run_id / "run"
        self.stage = self.base / "var/lib/vpn-control-test" / self.run_id
        self.bin = self.base / "opt/vpn-control/bin"
        script = self.stage / "source/scripts/integration/linux_acceptance_traffic.py"
        for path in (self.bin, self.root, self.records, self.proc / "7556", self.proc / "7025",
                     self.proc / "sys/kernel/random", script.parent):
            path.mkdir(parents=True)
        script.touch()
        self.boot = str(uuid.uuid4())
        (self.proc / "sys/kernel/random/boot_id").write_text(self.boot)
        self.runtime = self.bin / "sing-box"
        self.runtime.write_bytes(b"installed")
        (self.bin / "vpn-control").write_bytes(b"launcher")
        self.owner = {"pid": 7025, "start": 33164, "uid": 1000}
        self.write_record("traffic-owner-handle", self.owner)
        self.uid = "Uid:\t1000\t1000\t1000\t1000\n"
        self.ss = b'LISTEN 0 4096 127.0.0.1:43495 0.0.0.0:* users:(("sing-box",pid=7556,fd=9))\n'
        self.bad_mode = None
        self.observed = []
        self.log = []
        self.case = "I13"
        original_stat, original_glob = Path.stat, Path.glob

        def metadata(path, *args, **kwargs):
            info = original_stat(path, *args, **kwargs)
            if not path.is_relative_to(self.base):
                return info
            private = path.is_relative_to(self.home) or path.is_relative_to(self.base / "tmp")
            mode = (0o700 if private else 0o755) if stat.S_ISDIR(info.st_mode) or path.parent == self.bin else (
                0o600 if private else 0o444)
            return SimpleNamespace(st_uid=1000 if private else 0,
                                   st_mode=stat.S_IFMT(info.st_mode) | (0o777 if path == self.bad_mode else mode),
                                   st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink,
                                   st_size=info.st_size, st_ctime_ns=info.st_ctime_ns, st_mtime_ns=info.st_mtime_ns)

        def proc_glob(path, pattern):
            return original_glob(self.proc if path == Path("/proc") else path, pattern)

        stack.enter_context(mock.patch.object(Path, "stat", metadata))
        stack.enter_context(mock.patch.object(Path, "lstat", lambda path: metadata(path, follow_symlinks=False)))
        stack.enter_context(mock.patch.object(Path, "glob", proc_glob))
        stack.enter_context(mock.patch.object(Path, "home", return_value=self.home))
        stack.enter_context(mock.patch.object(traffic, "_ARCH_ROOT", self.base, create=True))
        stack.enter_context(mock.patch.object(traffic, "__file__", str(script)))
        stack.enter_context(mock.patch.object(traffic, "log", side_effect=lambda *a, **kw: self.log.append(kw)))
        for name in ("getuid", "geteuid"):
            stack.enter_context(mock.patch.object(os, name, return_value=1000, create=True))
        stack.enter_context(mock.patch.object(os, "umask"))
        stack.enter_context(mock.patch.object(traffic.subprocess, "check_output", side_effect=self.observe))
        stack.enter_context(mock.patch.object(traffic.subprocess, "run", side_effect=self.invoke))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.configure("I13")

    def write_record(self, name, data):
        (self.records / (name + ".json")).write_text(json.dumps(data))

    def configure(self, case):
        self.case = case
        self.state = self.work / ("custom 東京 workspace" if case == "O07" else "workspace")
        if case == "I15":
            self.state = self.base / "tmp/vpn-public-install-evidence-qw_az123/workspace"
            self.write_record("harness-workspace", {"path": str(self.state)})
        self.config = self.state / "runtime/candidate-13165614684994537296/config.json"
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.mixed = dict(type="mixed", tag="mixed-in", listen="127.0.0.1", listen_port=43495)
        self.config.write_text(json.dumps(dict(inbounds=[self.mixed])))
        self.request = dict(caseId=case, family="arch", bootId=self.boot, correlationId=self.run_id,
                            runtimeSha256=hashlib.sha256(b"installed").hexdigest())
        (self.stage / "request.json").write_text(json.dumps(self.request))
        self.args = [str(self.runtime), "run", "-c", str(self.config), ""]
        self.runtime_process = {7556: dict(start=34369, args=self.args)}
        self.write_record("proxy-process", self.runtime_process)
        self.process(7556, self.args, 7025, 34369)
        self.process(7025, [str(self.bin / "vpn-control"), "--state-dir", str(self.state), "serve", ""], 1, 33164)

    def process(self, pid, args, parent, start):
        root = self.proc / str(pid)
        root.mkdir(exist_ok=True)
        (root / "status").write_text(self.uid)
        (root / "comm").write_text(Path(args[0]).name + "\n")
        (root / "stat").write_text(f"{pid} ({Path(args[0]).name}) S {parent} " + "0 " * 17 + str(start) + "\n")
        (root / "cmdline").write_bytes(b"\0".join(map(os.fsencode, args)))

    def observe(self, argv, **kwargs):
        if argv == ["ip", "-o", "link", "show", "type", "tun"]:
            return b"tun0"
        if argv[3] == "/usr/bin/ss":
            self.assertEqual(argv, ["/usr/bin/sudo", "-n", "--", "/usr/bin/ss", "-Hlnpt", "sport", "=", ":43495"])
            return self.ss
        self.assertEqual(argv, ["/usr/bin/sudo", "-n", "--", "/usr/bin/stat", "-Lc", "%d:%i", "--",
                                str(self.proc / "7556/exe"), str(self.proc / "7025/exe")])
        return "".join(f"{f.stat().st_dev}:{f.stat().st_ino}\n"
                       for f in (self.runtime, self.bin / "vpn-control")).encode()

    def invoke(self, argv, **kwargs):
        if argv[0] == "curl":
            self.observed.append(argv)
            token = argv[-1].rsplit("/", 1)[-1]
            return SimpleNamespace(returncode=0, stdout=f"vpn-control-A /traffic/{token}\n".encode(), stderr=b"")
        self.assertEqual(argv[:2], [sys.executable, "-IB"])
        with mock.patch.object(sys, "argv", list(map(str, argv[2:]))):
            traffic.main()
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def measure(self, mode="proxy", stream=False):
        probe = gui.Traffic.__new__(gui.Traffic)
        probe.root = self.root
        probe.args = [sys.executable, "-IB", traffic.__file__, "--directory", self.root]
        seat = SimpleNamespace(workspace=self.state, observations={}, request=self.request, log=self.write_record)
        seat.run = lambda *a: "" if a[0] == "ip" else self.invoke(list(a))
        active = dict(runtimeRunning=True, activeLocationId="A", selectedLocationId="A",
                      activeMode="proxy-only" if mode == "proxy" else "vpn", runtimeId="one")
        seat.cli = mock.Mock(side_effect=[None, None, {"data": active}, {"data": active}, None,
                                         {"data": {"runtimeRunning": False}}])
        probe.guest = seat
        # Drive exactly ten iterations synchronously with the real production row checks.
        stop = mock.Mock()
        stop.is_set.side_effect = [False] * 10 + [True]

        def worker(target, daemon):
            return SimpleNamespace(start=target, join=lambda timeout: None, is_alive=lambda: False)

        with mock.patch.object(gui, "processes", side_effect=[self.runtime_process, {}]), \
                mock.patch.object(gui, "threading", SimpleNamespace(Event=lambda: stop, Thread=worker)), \
                mock.patch.object(gui.time, "sleep"):
            probe.measure(mock.Mock(controller="controller"), mode, stream)
        return seat.observations

    def test_original_measure_uses_installed_arch_runtime(self):
        self.assertTrue(self.measure()["proxyTraffic"])
        self.assertIn("socks5h://127.0.0.1:43495", self.observed[0])
        self.assertEqual(self.log[0]["mode"], "proxy")

    def test_restored_measure_uses_harness_workspace(self):
        self.configure("I15")
        self.assertTrue(self.measure()["proxyTraffic"])
        self.assertIn("socks5h://127.0.0.1:43495", self.observed[0])

    def test_stream_uses_exact_unicode_workspace_for_every_sample(self):
        self.configure("O07")
        self.assertTrue(self.measure(stream=True)["continuousTraffic"])
        self.assertEqual(len(self.observed), 10)
        self.assertTrue(all("socks5h://127.0.0.1:43495" in row for row in self.observed))
        self.assertEqual([row["mode"] for row in self.log], ["proxy"] * 10)

    def test_vpn_stays_on_real_tunnel_path(self):
        self.assertTrue(self.measure("vpn")["tunTraffic"])
        self.assertNotIn("--proxy", self.observed[0])
        self.assertEqual(self.log[0]["mode"], "vpn")

    def reject(self):
        with self.assertRaises((RuntimeError, ValueError)):
            self.invoke([sys.executable, "-IB", traffic.__file__, "--directory", self.root,
                         "arch-proxy", "A", self.state])
        self.assertEqual(self.observed, [])

    def test_default_lookup_remains_extracted_only(self):
        with self.assertRaisesRegex(RuntimeError, "owned runtime"):
            traffic.proxy(self.state)
        self.args[0] = str(self.state / "runtime/tools/sing-box")
        self.process(7556, self.args, 7025, 34369)
        self.assertEqual(traffic.proxy(self.state), 43495)
        traffic.subprocess.check_output.assert_not_called()
        self.write_record("proxy-process", self.runtime_process)
        self.reject()

    def test_package_and_actual_runtime_digest_are_both_required(self):
        seat = SimpleNamespace(stage=self.stage, request=self.request)
        build = dict(label="base", assets=[{"fileName": "base.tar.gz"}])
        with mock.patch.object(guest, "inspect_tree", return_value={"bin/sing-box": {"sha256": "0" * 64}}):
            with self.assertRaisesRegex(ValueError, "Runtime differs"):
                guest.Guest.verify(seat, "before", build)
        self.runtime.write_bytes(b"replaced")
        self.reject()

    def test_arch_only_stage_paths_boot_and_private_inputs(self):
        for field, value in (("family", "deb"), ("family", "rpm"), ("bootId", str(uuid.uuid4())),
                             ("correlationId", str(uuid.uuid4())), ("caseId", "I14"), ("caseId", "O07")):
            with self.subTest(field=field, value=value):
                (self.stage / "request.json").write_text(json.dumps({**self.request, field: value}))
                self.reject()
        (self.stage / "request.json").write_text(json.dumps(self.request))
        for path in (self.stage, self.stage / "request.json", self.bin, self.runtime,
                     self.records / "proxy-process.json", self.state, self.config.parent, self.config):
            with self.subTest(path=path):
                self.bad_mode = path
                self.reject()
        self.bad_mode = None
        self.configure("I15")
        self.write_record("harness-workspace", {"path": str(self.work / "workspace")})
        self.reject()

    def test_different_command_even_if_recorded(self):
        for index, value in ((0, self.work / "sing-box"), (1, "check"), (2, "--config"),
                             (3, self.work / "other/runtime/candidate-1/config.json"),
                             (3, self.state / "runtime/other/config.json"), (4, "extra")):
            with self.subTest(index=index, value=value):
                self.args[index] = str(value)
                self.write_record("proxy-process", self.runtime_process)
                self.process(7556, self.args, 7025, 34369)
                self.reject()
                self.configure("I13")

    def test_wrong_actor_owner_or_generation(self):
        for pid in (7556, 7025):
            for field, data in (("status", b"Uid:\t1000\t0\t1000\t1000\n"),
                                ("cmdline", b"unrelated\0"), ("stat", b"1 (other) S " + b"1 " * 19)):
                with self.subTest(pid=pid, field=field):
                    (self.proc / str(pid) / field).write_bytes(data)
                    self.reject()
                    self.configure("I13")
        self.process(7556, self.args, 111, 34369)
        self.reject()
        self.configure("I13")
        self.process(7557, self.args, 7025, 34369)
        self.reject()

    def test_stale_executable_or_process_replaced_during_socket_check(self):
        with mock.patch.object(traffic.subprocess, "check_output", return_value=b"1:2\n3:4\n"):
            self.reject()

        def changed(argv, **kwargs):
            if argv[3] == "/usr/bin/ss":
                self.process(7556, self.args, 7025, 34370)
            return self.observe(argv, **kwargs)

        with mock.patch.object(traffic.subprocess, "check_output", side_effect=changed):
            self.reject()

    def test_foreign_ambiguous_or_invalid_listener(self):
        for change in (dict(type="http"), dict(tag="other"), dict(listen="0.0.0.0"),
                       dict(listen_port=True), dict(listen_port=0), dict(listen_port=65536)):
            with self.subTest(change=change):
                self.config.write_text(json.dumps(dict(inbounds=[dict(self.mixed, **change)])))
                self.reject()
        self.config.write_text(json.dumps(dict(inbounds=[self.mixed] * 2)))
        self.reject()
        self.configure("I13")
        for answer in (b"", self.ss * 2, self.ss.replace(b"7556", b"1234"),
                       self.ss.replace(b"127.0.0.1", b"0.0.0.0")):
            with self.subTest(answer=answer):
                self.ss = answer
                self.reject()

    @unittest.skipIf(os.name == "nt", "Creating a real symlink requires Windows privileges")
    def test_linked_candidate(self):
        other = self.work / "config.json"
        self.config.rename(other)
        self.config.symlink_to(other)
        self.reject()

    def test_failed_sample_still_interrupts_stream(self):
        self.configure("O07")

        def one_failure(argv, **kwargs):
            result = self.invoke(argv, **kwargs)
            if argv[0] == sys.executable and len(self.observed) == 5:
                result.returncode = 1
            return result

        with mock.patch.object(traffic.subprocess, "run", side_effect=one_failure):
            with self.assertRaisesRegex(ValueError, "Interrupted Arch traffic stream"):
                self.measure(stream=True)
        self.assertEqual(len(self.observed), 10)


if __name__ == "__main__":
    unittest.main()
