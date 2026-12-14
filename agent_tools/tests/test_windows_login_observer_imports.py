"""Actual rendered barrier with real inert process/file/socket custody."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from agent_tools import readiness_windows_login as login
from agent_tools import readiness_windows_login_continuation as current

FIXTURE = Path(__file__).parent / "fixtures/windows_login_observer_imports"


def generation(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux proc/Unix listener fixture")
class GeneratedObserverImports(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "vm"
        self.root.mkdir(mode=0o700)
        self.children = []
        self.addCleanup(self.close_children)
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.operation, self.machine = str(uuid.uuid4()), str(uuid.uuid4())
        for name in ("disk.qcow2", "uefi-vars.fd"):
            self.save(name, b"inert bytes")
        self.qemu = self.actor(("disk.qcow2", "uefi-vars.fd"), "qmp.sock")
        self.tpm = self.actor((), "swtpm.sock")
        self.binding = {
            "provider": "raw-qemu-windows",
            "spec": {"deploymentId": self.machine, "host": "inert-lab", "root": str(self.root),
                     "memoryMiB": 6144, "cpus": 4, "diskGiB": 96, "vncPort": 5941,
                     "headroomMiB": 8192,
                     "assets": {name: {"path": "/inert/" + name, "bytes": 1234, "sha256": "ab" * 32}
                                for name in ("installer", "drivers", "firmwareCode", "firmwareVars")}},
            "setup": {"imageName": "Windows 11 Pro", "locale": "en-US",
                      "user": "fixture", "administrator": "reviewer"},
            "context": {"hostBootId": self.boot, "pending": []},
            "uri": None, "domain": None, "xmlSha256": None,
        }
        self.profile = {
            kind: {"width": 320, "height": 200, "crops": [
                {"rect": [0, 0, 1, 1], "sha256": hashlib.sha256(body).hexdigest()}]}
            for kind, body in (("password", b"AAA"), ("lockscreen", b"BBB"))
        }
        self.expected = {"actor": self.qemu, "hostBoot": self.boot,
                         "controlConnection": "inert-no-qmp-requests",
                         "boot": "controlled-guest-boot", "console": 1, "logon": 123, "user": "fixture"}
        self.sid = "S-1-5-21-1-2-3-1000"
        self.prepare_original()

    def save(self, name, value):
        p = self.root / name
        p.write_bytes(value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode())
        p.chmod(0o600)

    def actor(self, files, socket_name):
        # These are Python actors, never QEMU. No listener accepts a connection.
        source = ("import json,os,socket,sys\nfrom pathlib import Path\n"
                  "r=Path(sys.argv[1]);files=[open(r/x,'rb')for x in json.loads(sys.argv[2])]\n"
                  "s=socket.socket(socket.AF_UNIX);p=r/sys.argv[3];s.bind(str(p));s.listen(1)\n"
                  "print('READY',flush=True)\nsys.stdin.buffer.read(1)\ns.close();p.unlink()\n"
                  "for f in files:f.close()\nprint('CLOSED',flush=True)\n")
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", source, str(self.root),
                              json.dumps(files), socket_name],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(p)
        self.assertEqual(p.stdout.readline(), b"READY\n")
        raw = Path("/proc", str(p.pid), "cmdline").read_bytes()
        fields = Path("/proc", str(p.pid), "stat").read_text().rsplit(")", 1)[1].split()
        return {"pid": p.pid, "startTicks": int(fields[19]),
                "argv": [os.fsdecode(x) for x in raw[:-1].split(b"\0")],
                "commandSha256": hashlib.sha256(raw).hexdigest(),
                "executableGeneration": generation(os.stat("/proc/" + str(p.pid) + "/exe"))}

    def close_children(self):
        for p in self.children:
            if p.poll() is None:
                p.stdin.close()
                p.stdin = None
            try:
                out, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                out, err = p.communicate(timeout=5)
                self.fail("inert original actor did not close naturally")
            self.assertEqual(p.returncode, 0, err)
            self.assertEqual(out, b"CLOSED\n")
            self.assertEqual(err, b"")
        self.assertFalse((self.root / "qmp.sock").exists())
        self.assertFalse((self.root / "swtpm.sock").exists())

    def prepare_original(self):
        self.save("intent.json", {
            "schemaVersion": 1, "spec": self.binding["spec"], "setup": self.binding["setup"],
            "hostBootId": self.binding["context"].get("epochRecovery", {}).get("previousHostBoot", self.boot),
            "rootIdentity": generation(self.root.stat())[:5],
            "assetIdentities": dict.fromkeys(("firmwareCode", "installer", "drivers"), {})})
        self.save("qemu-started.json", self.qemu)
        self.save("swtpm-started.json", self.tpm)
        self.source = login.program(self.binding, "login-submit", self.operation,
                                    expected_sid=self.sid, profile=self.profile, expected=self.expected)
        self.digest = hashlib.sha256(self.source).hexdigest()
        identity = {"expected": self.expected, "profile": self.profile, "account": self.sid,
                    "machine": self.machine, "hostBoot": self.boot, "user": "fixture"}
        owner = login._ProtectedOwner(self.root, self.operation, identity, self.digest, self.digest)
        lock = os.open(self.root / "intent.json", os.O_RDONLY)
        try:
            # Controlled records use the real writer and a reaped real child.
            p = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                                  "import sys;print(open('/proc/self/stat').read().rsplit(')',1)[1].split()[19],flush=True);sys.stdin.buffer.read(1)"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            birth = int(p.stdout.readline())
            p.stdin.close()
            p.stdin = None
            out, err = p.communicate(timeout=5)
            self.assertEqual(p.returncode, 0, err)
            owner.lock = lock
            owner.intent = {
                "schemaVersion": 2, "operationId": self.operation, "identity": identity,
                "sourceSha256": self.digest, "root": owner._root_pin(),
                "lock": owner._pin(os.fstat(lock)), "hostBoot": self.boot,
                "creator": {"pid": os.getpid(), "birth": owner._birth(os.getpid())},
                "deadlineNs": time.monotonic_ns() + 180_000_000_000, "replayAllowed": False}
            owner.owner = {"operationId": self.operation, "sourceSha256": self.digest,
                           "pid": p.pid, "birth": birth}
            for suffix in (".intent.json", ".owner.json", ".terminal.json",
                           ".phase-wake.terminal.json", ".phase-dismiss.terminal.json"):
                (self.root / (owner.prefix + suffix)).unlink(missing_ok=True)
            owner._save(".intent.json", owner.intent)
            owner._save(".owner.json", owner.owner)
            for phase in ("wake", "dismiss"):
                value = {"operationId": self.operation, "phase": phase,
                         "expected": self.expected, "replayAllowed": False}
                if phase == "dismiss":
                    value["profile"] = self.profile["lockscreen"]
                self.save("login-preparation-" + self.operation + "-" + phase + ".intent.json", value)
                owner.phase(phase)
            previous = getattr(login, "LOGIN_PUBLIC_REASONS", None)
            login.LOGIN_PUBLIC_REASONS = {"instance_login_screen_unrecognized"}
            try:
                owner.finish({"state": "blocked", "reason": "instance_login_screen_unrecognized"})
            finally:
                if previous is None:
                    del login.LOGIN_PUBLIC_REASONS
                else:
                    login.LOGIN_PUBLIC_REASONS = previous
        finally:
            os.close(lock)

    def execute(self, module=current):
        source = module.observation_program(self.source, self.profile)
        p = self.base / ("observe-" + uuid.uuid4().hex + ".py")
        p.write_bytes(source)
        before = {x.name: x.read_bytes() for x in self.root.iterdir() if x.is_file()}
        result = subprocess.run([sys.executable, "-I", "-B", str(p)], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10)
        self.assertEqual(before, {x.name: x.read_bytes() for x in self.root.iterdir() if x.is_file()})
        self.assertTrue(all(x.poll() is None for x in self.children))
        return result

    def before(self):
        raw = (FIXTURE / "before.py").read_bytes()
        provenance = json.loads((FIXTURE / "provenance.json").read_text())
        self.assertEqual(hashlib.sha256(raw).hexdigest(), provenance["sourceSha256"])
        spec = importlib.util.spec_from_file_location("agent_tools._login_observer_before", FIXTURE / "before.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_actual_before_rendered_program_red_current_barrier_green(self):
        red = self.execute(self.before())
        self.assertNotEqual(red.returncode, 0)
        self.assertIn(b"NameError: name 'pathlib' is not defined", red.stderr)
        green = self.execute()
        self.assertEqual(green.returncode, 0, green.stderr)
        value = json.loads(green.stdout)
        self.assertTrue(value["hostOnly"])
        self.assertEqual(value["vmRequests"], 0)
        self.assertFalse(value["inputAuthority"])
        self.assertFalse(value["wholeAttemptUnsubmittedAuthority"])
        self.assertEqual(value["capability"]["operationId"], self.operation)
        self.assertTrue(value["capability"]["credentialOnly"])

    def test_real_existing_credential_admission_still_refuses(self):
        self.save("login-credential-" + self.operation + ".intent.json", {})
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"instance_login_continuation_credential_exists", result.stderr)

    def test_live_original_owner_is_not_a_continuation_barrier(self):
        prefix = "login-owner-" + self.operation
        path = self.root / (prefix + ".owner.json")
        owner = json.loads(path.read_text())
        owner.update(pid=os.getpid(), birth=int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]))
        self.save(path.name, owner)
        terminal = json.loads((self.root / (prefix + ".terminal.json")).read_text())
        terminal["owner"] = owner
        self.save(prefix + ".terminal.json", terminal)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"instance_login_continuation_original_running", result.stderr)

    def test_foreign_original_source_is_refused(self):
        name = "login-owner-" + self.operation + ".intent.json"
        value = json.loads((self.root / name).read_text())
        value["sourceSha256"] = "f" * 64
        self.save(name, value)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"instance_login_owner_identity", result.stderr)

    def test_recovered_actor_helper_reaches_its_real_result_guard(self):
        recovery = {
            "state": "vm-running-observed", "deploymentId": self.machine,
            "operationId": str(uuid.uuid4()), "previousHostBoot": str(uuid.uuid4()),
            "currentHostBoot": self.boot,
            "qemu": {k: self.qemu[k] for k in ("pid", "startTicks", "commandSha256")},
            "swtpm": {k: self.tpm[k] for k in ("pid", "startTicks", "commandSha256")},
            "stockStorageClaim": "windows-" + self.machine, "stockStorageWriterPid": self.qemu["pid"],
            "guestReady": False, "replayAllowed": False,
        }
        self.binding["context"]["epochRecovery"] = recovery
        self.prepare_original()
        d = self.root / ("host-epoch-recovery-" + self.boot)
        d.mkdir(mode=0o700)
        (d / "result.json").write_text("{}")
        (d / "result.json").chmod(0o600)
        result = self.execute()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"instance_recovered_actor_result_changed", result.stderr)
        self.assertNotIn(b"NameError", result.stderr)


if __name__ == "__main__":
    unittest.main()
