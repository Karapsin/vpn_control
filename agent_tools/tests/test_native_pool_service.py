"""Exercise retained pool custody checks without starting services or storage."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest


FIXTURE = Path(__file__).parent / "fixtures" / "native_pool_service"
UNIT = "0::/system.slice/vcfixturef83baa49.service\n"
CALLER = "0::/user.slice/user-1000.slice/session.scope\n"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux procfs and systemd cgroup controller")
class NativePoolServiceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pool = Path(directory.name)
        self.proc = self.pool / "proc"
        for pid in ("self", 10, 11, 12):
            path = self.proc / str(pid)
            path.mkdir(parents=True)
            (path / "cgroup").write_text(UNIT)
        self.caller = self.proc / "self" / "cgroup"
        self.tunnel = SimpleNamespace(pid=12)
        self.inputs = {
            "localPythonPath": sys.executable,
            "hostBootId": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "files": {},
            "localBinaries": {},
        }
        self.observation = {"localOwner": {"pid": 10}, "files": {}}
        (self.pool / "pool.inputs.json").write_text(json.dumps(self.inputs))
        (self.pool / "observer.inputs.json").write_text(json.dumps(self.observation))
        state = self.pool / "actual-pool"
        state.mkdir()
        (state / "ready.json").write_text(json.dumps({"client": {"pid": 11}, "tunnel": {"pid": 12}}))
        self.owner = self.load("owner.fixed.source")
        self.observer = self.load("observer.source")

    def path(self, name):
        # Only cgroup observations come from the temporary tree. The actual
        # interpreter, boot ID, fixture bytes and file generations are checked.
        if name == "/proc":
            return self.proc
        if name == "/proc/self/cgroup":
            return self.caller
        return Path(name)

    def load(self, name):
        path = FIXTURE / name
        raw = path.read_bytes()
        pins = json.loads((FIXTURE / "provenance.json").read_bytes())["sources"]
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(pins[name]["sha256"], digest)
        inputs = self.pool / ("observer.inputs.json" if name == "observer.source" else "pool.inputs.json")
        scope = dict(__file__=str(path), P=self.path, HERE=self.pool, POOL=self.pool,
                     INPUT=inputs, INPUT_SHA=hashlib.sha256(inputs.read_bytes()).hexdigest(),
                     SELF_SHA=digest, hashlib=hashlib, os=os, stat=stat, json=json)
        exec(compile(raw, str(path), "exec"), scope)
        scope["SELF_ID"] = scope["identity"](path.lstat())
        return SimpleNamespace(**scope)

    def assert_caller_refused(self, owner):
        self.caller.write_text(CALLER)
        with self.assertRaisesRegex(ValueError, "^independent-system-service-required$"):
            owner.guards(self.inputs)

    def test_original_admits_session_but_fixed_requires_exact_unit(self):
        self.caller.write_text(CALLER)
        self.load("owner.before.source").guards(self.inputs)
        self.assert_caller_refused(self.owner)
        for wrong in ("", UNIT + CALLER, UNIT.replace("49.", "48."), UNIT.replace(".service", ".scope")):
            with self.subTest(group=wrong):
                self.caller.write_text(wrong)
                with self.assertRaisesRegex(ValueError, "^independent-system-service-required$"):
                    self.owner.guards(self.inputs)
        self.caller.write_text(UNIT)
        self.owner.guards(self.inputs)
        with self.assertRaisesRegex(ValueError, "^host-boot$"):
            self.owner.guards({**self.inputs, "hostBootId": "changed"})

    def test_tunnel_cannot_leave_service_at_launch_or_during_monitoring(self):
        self.owner.guards(self.inputs)
        self.owner.tunnel_start(self.tunnel)
        self.owner.tunnel_monitor(self.tunnel)
        (self.proc / str(self.tunnel.pid) / "cgroup").write_text(CALLER)
        with self.assertRaisesRegex(ValueError, "^tunnel-control-group$"):
            self.owner.tunnel_start(self.tunnel)
        with self.assertRaisesRegex(ValueError, "^original-tunnel-service$"):
            self.owner.tunnel_monitor(self.tunnel)

    def test_observer_checks_owner_client_and_tunnel_independently(self):
        self.observer.guard(self.observation, self.owner)
        for actor in (10, 11, 12):
            with self.subTest(pid=actor):
                group = self.proc / str(actor) / "cgroup"
                group.write_text(CALLER)
                with self.assertRaisesRegex(ValueError, "^original-actor-cgroup$"):
                    self.observer.guard(self.observation, self.owner)
                group.unlink()
                with self.assertRaises(FileNotFoundError):
                    self.observer.guard(self.observation, self.owner)
                group.write_text(UNIT)
        (self.pool / "actual-pool" / "unknown.json").touch()
        with self.assertRaisesRegex(ValueError, "^pool-unknown$"):
            self.observer.guard(self.observation, self.owner)
