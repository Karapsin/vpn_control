"""Direct Android acceptance on one already admitted, disposable local emulator.

Keep private streams apart from the public case summary. Timeouts leave an
unresolved intent, never an implicit second submission.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET

PACKAGE = "com.kardinal.vpncontrol"


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_once(path: Path, value: dict):
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False) + "\n").encode()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def generation(pid):
    """Identify the Linux process generation independently of an adb serial."""
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    return dict(pid=pid, start=int(fields[19]), uid=proc.stat().st_uid,
                exe=os.readlink(proc / "exe"), bootId=Path("/proc/sys/kernel/random/boot_id").read_text().strip())


@dataclass
class Device:
    api: int
    serial: str
    avd: str
    sdk: Path
    cli: Path
    apk: Path
    base_apk: Path
    prior_apk: Path
    root: Path
    env: dict
    boot: str
    actor: dict
    server: dict

    @property
    def adb(self):
        return self.sdk / "platform-tools/adb"

    @classmethod
    def open(cls, guest: Path, root: Path, cli: Path, artifacts: Path):
        lease = json.loads((guest / "ready.json").read_bytes())
        binding = lease["binding"]
        require(guest.resolve() == Path(binding["root"]) and not (guest / "exit.json").exists(),
                "Not an active emulator deployment")
        server = json.loads((guest / "adb-actor.json").read_bytes())
        # Recovery is an explicit, independent observation. Never reconnect or replay on a failed guard.
        recovery = guest / "adb-recovery-1" / "verified.json"
        if recovery.exists():
            observed = json.loads(recovery.read_bytes())
            require(observed["old"] == server and observed["actor"] == lease["actor"]
                    and observed["binding"] == binding and observed["bootId"] == lease["bootId"]
                    and observed["replacement"]["exe"] == server["exe"]
                    and observed["replacement"]["uid"] == server["uid"]
                    and observed["replacement"]["bootId"] == server["bootId"]
                    and observed["replacement"]["start"] > server["start"], "Stale ADB recovery")
            server = observed["replacement"]
        sdk = Path(binding["sdk"])
        env = dict(os.environ)
        env.update(binding["environment"])
        env["PATH"] = str(sdk / "platform-tools") + os.pathsep + env["PATH"]
        require(binding["serial"] == f"emulator-{binding['port']}" and 5586 <= binding["port"] <= 5678
                and binding["port"] % 2 == 0 and binding["api"] in (29, 35)
                and binding["avd"] == f"vc{binding['api']}_" + uuid.UUID(binding["deployment"]).hex[:14]
                and 12000 < binding["server"] < 20000
                and env["ADB_SERVER_SOCKET"] == f"tcp:127.0.0.1:{binding['server']}"
                and env["ANDROID_ADB_SERVER_PORT"] == str(binding["server"])
                and env["ANDROID_SERIAL"] == binding["serial"], "Invalid private device binding")
        root.mkdir(mode=0o700)
        d = cls(binding["api"], binding["serial"], binding["avd"], sdk, cli, artifacts / "target.apk",
                artifacts / "base.apk", artifacts / "prior.apk", root, env,
                lease["bootId"], lease["actor"], server)
        require(Path(shutil.which("adb", path=env["PATH"])).samefile(d.adb) and d.cli.name == "vpn-control",
                "Unexpected executable")
        d.guard()
        write_once(root / "deployment.json", dict(lease=lease, server=server, cliSha256=digest(cli),
                                                   adbSha256=digest(d.adb), toolSha256=digest(Path(__file__))))
        return d

    def guard(self):
        for actor in (self.actor, self.server):
            require(actor["uid"] == os.getuid() and actor == generation(actor["pid"]), "Process generation changed")
        require(Path(self.server["exe"]).samefile(self.adb), "ADB executable changed")

    def command(self, argv, *, data=None, expect=0, timeout=120):
        self.guard()
        job = self.root / f"{time.time_ns()}-{uuid.uuid4().hex}"
        job.mkdir(mode=0o700)
        argv = list(map(str, argv))
        write_once(job / "intent.json", {
            "startedNs": time.time_ns(), "argv": argv, "timeoutSeconds": timeout,
            "input": None if data is None else dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()),
        })
        with (job / "stdout").open("xb") as out, (job / "stderr").open("xb") as err:
            proc = subprocess.Popen(argv, env=self.env, stdin=subprocess.DEVNULL if data is None else subprocess.PIPE,
                                    stdout=out, stderr=err)
            write_once(job / "child.json", dict(pid=proc.pid))
            try:
                proc.communicate(input=data, timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                write_once(job / "unknown.json", dict(endedNs=time.time_ns(), reason="client-timeout"))
                raise
        write_once(job / "exit.json", dict(endedNs=time.time_ns(), returncode=proc.returncode,
                                           stdout=digest(job / "stdout"), stderr=digest(job / "stderr")))
        self.guard()
        if expect is not None:
            allowed = (expect,) if isinstance(expect, int) else expect
            require(proc.returncode in allowed, f"{Path(argv[0]).name} returned {proc.returncode} in {job.name}")
        return subprocess.CompletedProcess(argv, proc.returncode, (job / "stdout").read_bytes(),
                                           (job / "stderr").read_bytes())

    def adb_run(self, *args, **kwargs):
        return self.command([self.adb, "-s", self.serial, *args], **kwargs)

    def shell(self, *args, **kwargs):
        return self.adb_run("shell", "-T", shlex.join(map(str, args)), **kwargs).stdout.decode().strip()

    def public(self, *args, **kwargs):
        return self.command([self.cli, "--android", "--serial", self.serial, *args], **kwargs)

    def json(self, *args, **kwargs):
        proc = self.public("--json", *args, **kwargs)
        result = json.loads(proc.stdout)
        require(isinstance(result, dict), "Missing CLI response envelope")
        return result

    def verify_identity(self):
        names = self.adb_run("emu", "avd", "name").stdout.decode().splitlines()
        require(names == [self.avd, "OK"], "AVD identity changed")
        boot = self.shell("cat", "/proc/sys/kernel/random/boot_id")
        uid = self.shell("id", "-u")
        api = self.shell("getprop", "ro.build.version.sdk")
        abi = self.shell("getprop", "ro.product.cpu.abi")
        limit = self.shell("getprop", "dalvik.vm.heapgrowthlimit")
        require(uid == "2000" and api == str(self.api) and boot == self.boot and abi == "x86_64"
                and (self.api != 29 or limit.lower() == "48m"), "Emulator shell or generation mismatch")
        return dict(bootId=boot, uid=uid, api=self.api, abi=abi, heapGrowthLimit=limit, avd=self.avd, serial=self.serial)

    def verify_apk(self, path):
        from scripts.android_parity_installer_fixture import apk
        original = apk(self, Path(path))
        require(original.package == PACKAGE, "Unexpected application")
        pm = self.shell("pm", "path", PACKAGE)
        require(re.fullmatch(r"package:/data/app/[A-Za-z0-9._~=/+-]+/base\.apk", pm), "Unexpected installed code path")
        device_path = pm.removeprefix("package:")
        installed_digest = self.shell("sha256sum", device_path).split()
        require(installed_digest == [original.digest, device_path], "Installed APK bytes differ")
        dump = self.shell("dumpsys", "package", PACKAGE)
        require(re.search(rf"\bversionCode={original.code}\b", dump)
                and f"versionName={original.version}\n" in dump and "DEBUGGABLE" not in dump
                and "primaryCpuAbi=x86_64" in dump, "PackageManager identity mismatch")
        # Hash equality binds the independently verified signature and ABI to the exact installed bytes.
        return {**original.identity(), "installedSha256": installed_digest[0], "path": device_path}

    def launch(self):
        result = self.shell("am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity")
        require("Status: ok" in result, "Activity did not start")

    def stop_app(self):
        self.shell("am", "force-stop", PACKAGE)
        self.wait(lambda: not self.shell("pidof", PACKAGE, expect=(0, 1)))

    def wait(self, predicate, timeout=15, interval=.3):
        end = time.monotonic() + timeout
        while True:
            result = predicate()
            if result:
                return result
            if time.monotonic() >= end:
                raise TimeoutError("Observation did not converge")
            time.sleep(interval)

    def screen(self):
        raw = self.adb_run("exec-out", "uiautomator", "dump", "/dev/tty", timeout=30).stdout
        start, end = raw.find(b"<?xml"), raw.rfind(b"</hierarchy>")
        require(0 <= start < end, "No UI hierarchy in captured output")
        return ET.fromstring(raw[start:end + len(b"</hierarchy>")])

    def screenshot(self):
        data = self.adb_run("exec-out", "screencap", "-p").stdout
        require(data.startswith(b"\x89PNG\r\n\x1a\n"), "No PNG in capture")
        path = self.root / f"screen-{uuid.uuid4()}.png"
        path.write_bytes(data)
        return path

    def tap(self, text, timeout=15, *, exact=True):
        def find():
            results = [node for node in self.screen().iter("node")
                       if node.get("enabled") == "true" and any(value == text if exact else text in value
                       for value in (node.get("text", ""), node.get("content-desc", "")))]
            require(len(results) < 2, "Ambiguous UI target")
            return results
        node, = self.wait(find, timeout=timeout)
        left, top, right, bottom = map(int, re.findall(r"-?\d+", node.get("bounds", "")))
        require(0 <= left < right and 0 <= top < bottom, "Invalid touch target")
        self.shell("input", "tap", str((left + right) // 2), str((top + bottom) // 2))


def _record(path):
    def distinct(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), "Duplicate evidence key")
        return value
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "Missing or aliased receipt")
    return json.loads(path.read_bytes(), object_pairs_hook=distinct)


def raw_commands(evidence: Path):
    """Reopen the recorded child streams in launch order, rejecting partial or changed commands."""
    require(evidence.is_dir() and not evidence.is_symlink(), "Invalid case evidence")
    for job in sorted(evidence.iterdir()):
        if not re.fullmatch(r"[0-9]{16,21}-[0-9a-f]{32}", job.name):
            continue
        require(job.is_dir() and not job.is_symlink(), "Invalid raw job directory")
        intent = _record(job / "intent.json")
        child = _record(job / "child.json")
        result = _record(job / "exit.json")
        require(isinstance(intent["argv"], list) and intent["argv"] and all(isinstance(i, str) for i in intent["argv"])
                and type(child["pid"]) is int and child["pid"] > 0 and type(intent["startedNs"]) is int
                and type(result["endedNs"]) is int and result["endedNs"] >= intent["startedNs"]
                and type(result["returncode"]) is int and not (job / "unknown.json").exists(), "Invalid child receipt")
        streams = {}
        for key in ("stdout", "stderr"):
            path = job / key
            require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "Missing or aliased stream")
            streams[key] = path.read_bytes()
            require(hashlib.sha256(streams[key]).hexdigest() == result[key], "Stream differs from exit receipt")
        yield dict(path=job, argv=intent["argv"], input=intent["input"], startedNs=intent["startedNs"],
                   endedNs=result["endedNs"], returncode=result["returncode"], **streams)
