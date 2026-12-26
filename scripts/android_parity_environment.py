"""Reserve, launch and retire private Android parity guests on the Linux builder.

Launch remains the emulator's parent. Wait for prepared.json before using
Device.open. A failed or interrupted launch never authorizes another submission
against that guest. Retire requires the coordinator's terminal.json and fresh
OS and controller observations. Purge-home erases only the private disposable
AVD home after release or a proven refusal before launch. Never reuse a role
directory or a port marker.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import time
import uuid

from agent_tools.native_environment import NativeEnvironmentError, release_environment, reserve_environment
from scripts.android_avd_sdk_preflight import safe_avd_environment
from scripts.android_parity import Device, PACKAGE, digest, generation, require, write_once

REPO = Path(__file__).resolve().parents[1]
MEMORY_MIB = 2048
HEADROOM = 12 << 30


def _private(path: Path, *, directory=False):
    st = path.lstat()
    require((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
            and st.st_uid == os.getuid() and not st.st_mode & 0o077, "Expected a private owned path")
    return st


def _read(path: Path):
    _private(path)
    return json.loads(path.read_bytes())


def role_path(root: Path, role: str):
    require(re.fullmatch("[a-z][a-z0-9-]{0,62}", role), "Invalid guest role")
    require(root.is_absolute() and root.resolve(strict=True) == root, "Indirect guest parent")
    _private(root, directory=True)
    return root / role


@contextmanager
def _lock(root):
    import fcntl
    path = root / "admission.lock"
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "wb") as stream:
        _private(path)
        fcntl.flock(stream, fcntl.LOCK_EX)
        require(os.path.samestat(os.fstat(stream.fileno()), path.lstat()), "Admission lock replaced")
        yield


def _pin(path):
    info = _private(path)
    return [info.st_dev, info.st_ino, info.st_ctime_ns, digest(path)]


def _markers(root, deployment, pins, *, remove=False):
    for name, pin in pins.items():
        path = root / name
        require(re.fullmatch("port-[0-9]+", name) and _pin(path) == pin and path.read_text() == deployment,
                "Reservation marker changed")
    if remove:
        for name in pins:
            require(_pin(root / name) == pins[name], "Reservation marker replaced")
            (root / name).unlink()


def _inventory():
    path = REPO / ".rag_index/native-environments/reservations.json"
    if not os.path.lexists(path):
        return [], hashlib.sha256(b"").hexdigest()
    _private(path)
    raw = path.read_bytes()
    return json.loads(raw)["reservations"], hashlib.sha256(raw).hexdigest()


def _refused(binding, request):
    # NativeEnvironmentError can also follow an inventory rename if fsync
    # fails. Release local pins only when the old inventory is still intact.
    records, sha = _inventory()
    return sha == request["expectedInventorySha256"] and all(
        row["environment"] != binding["avd"] for row in records)


def claim(root, binding, ports, request):
    """Roll back new markers only on a known, pre-launch reservation refusal."""
    pins = {}
    deployment = binding["deployment"]
    try:
        for port in ports:
            path = root / f"port-{port}"
            with os.fdopen(
                    os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as output:
                output.write(deployment)
                output.flush()
                os.fsync(output.fileno())
            pins[path.name] = _pin(path)
    except Exception:
        _markers(root, deployment, pins, remove=True)
        raise
    try:
        reservation = reserve_environment(REPO, request)
    except NativeEnvironmentError:
        if _refused(binding, request):
            _markers(root, deployment, pins, remove=True)
        raise
    require(reservation["state"] == "reserved" and not reservation["idempotent"], "Existing reservation")
    return reservation, pins


def _sample():
    mem = {s.split(":")[0]: int(s.split()[1]) * 1024 for s in Path("/proc/meminfo").read_text().splitlines()}
    vm = {k: int(v) for k, v in map(str.split, Path("/proc/vmstat").read_text().splitlines())}
    psi = Path("/proc/pressure/memory").read_text()
    return dict(observedAtUnixMs=time.time_ns() // 1_000_000, availableMemoryBytes=mem["MemAvailable"],
                physical=mem["MemTotal"], swap=mem["SwapTotal"] - mem["SwapFree"], raw=psi,
                psi="normal" if max(float(x) for x in re.findall(r"avg10=([.0-9]+)", psi)) < 1 else "high",
                vmstat=dict(pswpin=vm["pswpin"], pswpout=vm["pswpout"], oomKill=vm["oom_kill"]))


def _guest_sample():
    rows = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            name = (proc / "comm").read_text().strip()
            if not name.startswith(("qemu-system", "emulator", "crosvm", "VirtualBoxVM", "vmware-vmx")):
                continue
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            argv = (proc / "cmdline").read_bytes().decode().split("\0")
            avd = argv.count("-avd")
            memory = argv.count("-memory")
            if (not name.startswith(("qemu-system", "emulator")) or avd != 1 or memory != 1 or
                    fields[0] in ("X", "Z")):
                return [], dict(pid=int(proc.name), start=int(fields[19]), state=fields[0],
                                avdFlags=avd, memoryFlags=memory)
            size = int(argv[argv.index("-memory") + 1])
            actor = generation(int(proc.name))
            require(size > 0 and actor["start"] == int(fields[19]), "Invalid or changed guest memory allocation")
            rows.append((actor, argv[argv.index("-avd") + 1], size << 20))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return rows, None


def _guests(guest=None):
    """Allow up to five seconds for transient actors. Never reuse a partial census."""
    samples = 20
    for attempt in range(samples):
        rows, incomplete = _guest_sample()
        if incomplete is None:
            return rows
        if guest is not None:
            write_once(guest / f"census-incomplete-{time.time_ns()}.json", dict(attempt=attempt + 1, **incomplete))
        if attempt + 1 < samples:
            time.sleep(.25)
    raise AssertionError(f"Unknown guest memory allocation for PID {incomplete['pid']} start {incomplete['start']}")


def census(guest=None):
    samples = [_sample()]
    time.sleep(1.5)
    samples.append(_sample())
    current = samples[-1]
    guests = _guests(guest)
    records, inventory = _inventory()
    running = []
    for record in records:
        if record["hostAlias"] != "archlinux" or record["allocationState"] != "running":
            continue
        require(sum(name == record["environment"] and size == record["requestedMemoryBytes"]
                    for _, name, size in guests) == 1, "Unmatched running reservation")
        running.append(dict(reservationId=record["id"], memoryBytes=record["requestedMemoryBytes"]))
    measurement = dict(platform="linux", physicalMemoryBytes=current["physical"],
                       runningConfiguredMemoryBytes=sum(size for _, _, size in guests),
                       availableMemoryBytes=current["availableMemoryBytes"], pressure=current["psi"],
                       swapUsedBytes=current["swap"], samples=samples)
    return dict(measurement=measurement, runningAllocationMapping=running,
                expectedInventorySha256=inventory), guests


def daemon_argv(adb, binding):
    return [str(adb), "-L", f"tcp:localhost:{binding['server']}", "--one-device", binding["serial"],
            "server", "nodaemon"]


def emulator_argv(emulator, binding):
    return [str(emulator), "-avd", binding["avd"], "-port", str(binding["port"]),
            "-memory", str(MEMORY_MIB), "-cores", "2", "-no-window", "-no-audio", "-no-boot-anim",
            "-no-snapshot-load", "-no-snapshot-save", "-no-metrics", "-gpu", "swiftshader_indirect"]


def _verify_actor(actor):
    require(actor["pid"] > 1 and actor["uid"] == os.getuid() and generation(actor["pid"]) == actor,
            "Process generation changed")


def verify_daemon(actor, binding):
    _verify_actor(actor)
    require(Path(actor["exe"]).samefile(Path(binding["sdk"]) / "platform-tools/adb"),
            "Unexpected ADB executable")
    links = set()
    for fd in (Path("/proc") / str(actor["pid"]) / "fd").iterdir():
        try:
            links.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    sockets = []
    for table in ("tcp", "tcp6"):
        for row in (Path("/proc/net") / table).read_text().splitlines()[1:]:
            fields = row.split()
            address, port = fields[1].split(":")
            if int(port, 16) == binding["server"] and fields[3] == "0A":
                sockets.append(address in {"0100007F", "00000000000000000000000001000000"}
                               and f"socket:[{fields[9]}]" in links)
    require(sockets and all(sockets), "Private ADB socket owner changed")
    _verify_actor(actor)


def await_zygote(shell, old=None):
    for _ in range(70):
        pid = shell("pidof", "zygote64", allowed=(0, 1))
        if pid.isdecimal() and int(pid) > 1 and pid != old and shell("getprop", "sys.boot_completed") == "1":
            # Q can return 20 during the brief interval before package service registration.
            if shell("pm", "path", "android", allowed=(0, 1, 20)).startswith("package:"):
                return pid
        time.sleep(1)
    raise AssertionError("No unambiguous zygote with a working PackageManager")


class Boot:
    """Record pre-install observations before a ready Device may exist."""

    def __init__(self, guest, binding, actor, server):
        self.guest = guest
        self.binding = binding
        self.actor = actor
        self.server = server
        self.adb = str(Path(binding["sdk"]) / "platform-tools/adb")
        self.env = {**os.environ, **binding["environment"]}
        self.log = guest / "boot"
        self.log.mkdir(mode=0o700)

    def invoke(self, *args, allowed=(0,), target=True):
        argv = [self.adb, *(["-s", self.binding["serial"]] if target else []), *args]
        _verify_actor(self.actor)
        verify_daemon(self.server, self.binding)
        job = self.log / str(time.time_ns())
        job.mkdir(mode=0o700)
        write_once(job / "intent.json", dict(argv=argv))
        proc = subprocess.run(argv, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        write_once(job / "exit.json", dict(code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr))
        if args in (("root",), ("unroot",)):
            from scripts.android_parity_installer_tls import require_adbd_reply
            require_adbd_reply(args[0], proc.returncode, proc.stdout.encode(), proc.stderr.encode())
        else:
            require(proc.returncode in allowed, f"Unexpected ADB outcome in {job.name}")
        _verify_actor(self.actor)
        return proc.stdout.strip()

    def shell(self, *args, **kwargs):
        return self.invoke("shell", "-T", *args, **kwargs)

    def identity(self, uid, boot):
        require(self.invoke("emu", "avd", "name").splitlines() == [self.binding["avd"], "OK"]
                and self.shell("getprop", "ro.build.version.sdk") == str(self.binding["api"])
                and self.shell("cat", "/proc/sys/kernel/random/boot_id") == boot
                and self.shell("id", "-u") == uid, "Guest generation or UID changed")

    def _switch(self, boot, *, elevate):
        """Resolve one daemon transition through the independently pinned empty guest."""
        self.identity("2000" if elevate else "0", boot)
        self.invoke("root" if elevate else "unroot")
        time.sleep(2)
        self.invoke("wait-for-device")
        self.identity("0" if elevate else "2000", boot)

    def admission(self, expected):
        for _ in range(90):
            if self.shell("getprop", "sys.boot_completed", allowed=(0, 1, 255)) == "1":
                break
            time.sleep(2)
        else:
            raise AssertionError("No completed device boot")
        devices = self.invoke("devices", target=False).splitlines()
        require(devices[0] == "List of devices attached" and
                sorted(line.split() for line in devices[1:]) == sorted([[s, "device"] for s in expected]),
                "Unexpected transport in private daemon")
        name = self.binding["avd"]
        avd = str(Path(self.binding["environment"]["ANDROID_AVD_HOME"]) / (name + ".avd"))
        boot = self.shell("cat", "/proc/sys/kernel/random/boot_id")
        require(str(uuid.UUID(boot)) == boot, "Malformed boot identity")
        self.identity("2000", boot)
        require(self.invoke("emu", "avd", "path").splitlines() == [avd, "OK"], "Guest AVD path changed")
        data = dict(boot=boot, uid="2000", devices=devices, name=name, path=avd,
                    api=self.shell("getprop", "ro.build.version.sdk"),
                    abi=self.shell("getprop", "ro.product.cpu.abi"), mode=self.shell("getenforce"),
                    heap=self.shell("getprop", "dalvik.vm.heapgrowthlimit"),
                    package=self.shell("pm", "list", "packages", PACKAGE))
        write_once(self.guest / "opening.json", data)
        require(data["api"] == str(self.binding["api"]) and data["abi"] == "x86_64" and
                data["mode"] == "Enforcing" and not data["package"] and
                self.shell("pm", "path", "android").startswith("package:") and
                not self.shell("pm", "path", PACKAGE, allowed=(0, 1)), "Unexpected initial guest state")
        if self.binding["api"] == 29:
            self.constrain_heap(boot)
            self.await_user_unlock()
        else:
            self.await_stable_memory()
        self.identity("2000", boot)
        require(not self.shell("pm", "list", "packages", PACKAGE), "Product present during guest setup")
        write_once(self.guest / "ready.json", dict(binding=self.binding, actor=self.actor, bootId=boot))

    def await_user_unlock(self):
        """After the Q zygote restart, PackageManager can precede the probe apps' user unlock."""
        consecutive = 0
        for attempt in range(60):
            if attempt:
                time.sleep(1)
            state = self.shell("cmd", "activity", "get-started-user-state", "0")
            consecutive = consecutive + 1 if state == "RUNNING_UNLOCKED" else 0
            if consecutive == 2:
                return
        raise AssertionError("API 29 user 0 did not unlock before probe installation")

    def await_stable_memory(self):
        """First boot continues to reclaim idle apps after the boot-completed broadcast."""
        consecutive = 0
        for _ in range(90):
            uptime = float(self.shell("cat", "/proc/uptime").split()[0])
            factor = self.shell("cmd", "activity", "memory-factor", "show")
            consecutive = consecutive + 1 if uptime >= 75 and factor == "NORMAL" else 0
            if consecutive == 3:
                return
            time.sleep(2)
        raise AssertionError("Guest memory pressure did not stabilize before installation")

    def constrain_heap(self, boot):
        """Q ignores non-qemu -prop flags. Restart only the new, empty emulator's zygote."""
        # A newly forked child can share the zygote name for one process listing.
        # Require a complete, unambiguous observation before recording any restart.
        previous = await_zygote(self.shell)
        self.identity("2000", boot)
        require(not self.shell("pm", "list", "packages", PACKAGE), "Unexpected preinstalled product")
        write_once(self.guest / "heap-intent.json", dict(boot=boot, previousZygote=previous))
        self._switch(boot, elevate=True)
        try:
            for name in ("dalvik.vm.heapgrowthlimit", "dalvik.vm.heapsize"):
                self.shell("setprop", name, "48m")
                require(self.shell("getprop", name) == "48m", "Guest property was ignored")
            self.shell("setprop", "ctl.restart", "zygote")
        finally:
            self._switch(boot, elevate=False)
        current = await_zygote(self.shell, previous)
        # A freshly forked child can still share the restarted zygote's name here.
        # Repeat only observations, and never substitute a different process.
        for attempt in range(6):
            if attempt:
                time.sleep(1)
            growth = self.shell("getprop", "dalvik.vm.heapgrowthlimit")
            maximum = self.shell("getprop", "dalvik.vm.heapsize")
            self.identity("2000", boot)
            require(growth == maximum == "48m", "Q heap changed")
            pids = self.shell("pidof", "zygote64").split()
            if pids == [current]:
                break
            require(current in pids and previous not in pids and len(pids) == len(set(pids))
                    and all(pid.isdecimal() and int(pid) > 1 for pid in pids), "Q zygote changed")
        else:
            raise AssertionError("Q zygote remained ambiguous after restart")
        write_once(self.guest / "heap-observed.json", dict(boot=boot, previousZygote=previous,
                    zygote=current, growth=growth, maximum=maximum, uid=2000))


def _prove(guest, cli, artifacts):
    from scripts.android_parity_runtime_probe import installed

    d = Device.open(guest, guest / "memory-proof", cli, artifacts)
    identity = d.verify_identity()
    if d.api == 29:
        with installed(d) as observe:
            for role in ("included", "excluded"):
                measured = observe(role, "network")
                write_once(d.root / (role + ".json"), measured)
                require(measured["memoryClassMiB"] == 48 and measured["maxMemoryBytes"] == 48 << 20,
                        "Ordinary app process did not start with a 48 MiB heap")
    require(not d.shell("pm", "list", "packages", "org.vpncontrol.parity.") and
            not d.shell("pm", "list", "packages", PACKAGE) and d.verify_identity() == identity,
            "Device not clean after memory proof")
    write_once(guest / "prepared.json", dict(identity=identity, readySha256=digest(guest / "ready.json"),
               daemon=d.server, cliSha256=digest(cli), artifacts={path.name: digest(path)
               for path in (d.prior_apk, d.base_apk, d.apk)}))


def _ports(b):
    require(b["api"] in (29, 35) and 5586 <= b["port"] <= 5678 and b["port"] % 2 == 0 and
            12000 < b["server"] < 20000 and b["serial"] == f"emulator-{b['port']}", "Invalid guest ports")
    return [b["port"], b["port"] + 1] + ([] if b.get("secondaryOf") else [b["server"]])


def _files(guest):
    _private(guest, directory=True)
    binding = _read(guest / "binding.json")
    require(binding["root"] == str(guest) and binding["avd"] ==
            f"vc{binding['api']}_{uuid.UUID(binding['deployment']).hex[:14]}", "Guest binding changed")
    pins = _read(guest / "ports.json")
    require(set(pins) == {f"port-{port}" for port in _ports(binding)}, "Unexpected reserved ports")
    _markers(guest.parent, binding["deployment"], pins)
    return binding, pins


def _parent(guest, binding):
    parent = role_path(guest.parent, binding["secondaryOf"])
    original, _ = _files(parent)
    ready = _read(parent / "ready.json")
    prepared = _read(parent / "prepared.json")
    require(not original.get("secondaryOf") and parent != guest
            and not (parent / "retire-intent.json").exists() and not (parent / "exit.json").exists()
            and all(original[k] == binding[k] for k in ("server", "sdk", "operator"))
            and ready["binding"] == original and digest(parent / "ready.json") == prepared["readySha256"],
            "Unexpected C02 primary")
    _verify_actor(ready["actor"])
    verify_daemon(prepared["daemon"], original)
    for path in guest.parent.glob("*/additional-transport.json"):
        if path.parent != guest and _read(path)["guest"] == str(parent):
            _released(path.parent)
    return dict(guest=str(parent), owner=ready, daemon=prepared["daemon"])


def _released(guest):
    release = _read(guest / "released.json")
    require(release["state"] == "released" and release["identity"] == _read(guest / "reservation.json")["identity"],
            "The guest has no matching reservation release")


def _home_identity(guest, binding):
    home = Path(binding["home"])
    require(home == Path.home() / (".vc-" + binding["deployment"][:12]) and home.resolve(strict=True) == home
            and not guest.is_relative_to(home) and home == Path(binding["environment"]["HOME"]),
            "Unexpected private HOME")
    st = _private(home, directory=True)
    marker = home / ".android-parity-home.json"
    require(_read(marker) == dict(deployment=binding["deployment"], guest=str(guest)),
            "Guest home marker does not match this deployment")
    return dict(device=st.st_dev, inode=st.st_ino, marker=_pin(marker))


def _create(args, guest):
    deployment = str(uuid.uuid4())
    avd = f"vc{args.api}_{uuid.UUID(deployment).hex[:14]}"
    home = Path.home() / (".vc-" + deployment[:12])
    serial = f"emulator-{args.port}"
    binding = dict(api=args.api, port=args.port, server=args.server, serial=serial, avd=avd, home=str(home),
                   deployment=deployment, operator=args.operator, root=str(guest), secondaryOf=args.secondary_of)
    _ports(binding)
    _leases(binding)
    require(shutil.disk_usage(home.parent).free > 20 << 30, "Low AVD disk space")
    home.mkdir(mode=0o700)
    for sub in ("avd", "emu", ".android", "tmp"):
        (home / sub).mkdir(mode=0o700)
    image = f"system-images;android-{args.api};google_apis;x86_64"
    tools = safe_avd_environment(str(args.sdk), str(home / "avd"), image)
    environment = dict(tools["environment"], HOME=str(home), TMPDIR=str(home / "tmp"),
                       ANDROID_USER_HOME=str(home / ".android"), ANDROID_EMULATOR_HOME=str(home / "emu"),
                       ANDROID_SERIAL=serial, ANDROID_ADB_SERVER_PORT=str(args.server),
                       ADB_LOCAL_TRANSPORT_MAX_PORT=str(args.port + 1), ADB_SERVER_SOCKET=f"tcp:127.0.0.1:{args.server}")
    binding.update(sdk=tools["sdkRoot"], environment=environment)
    write_once(guest / "binding.json", binding)
    write_once(home / ".android-parity-home.json", dict(deployment=deployment, guest=str(guest)))
    write_once(guest / "home-owner.json", _home_identity(guest, binding))
    command = [tools["avdmanager"], "create", "avd", "-n", avd, "-k", image, "-d", "pixel_6"]
    write_once(guest / "create-intent.json", dict(argv=command))
    proc = subprocess.run(command, input=b"no\n", capture_output=True, env={**os.environ, **environment}, timeout=120)
    (guest / "create.out").write_bytes(proc.stdout)
    (guest / "create.err").write_bytes(proc.stderr)
    proc.check_returncode()
    config = home / "avd" / (avd + ".avd") / "config.ini"
    require(config.is_file() and config.resolve(strict=True) == config and config.stat().st_nlink == 1,
            "Unexpected AVD configuration")
    settings = {"disk.dataPartition.size": "6G", "hw.keyboard": "yes", "hw.ramSize": str(MEMORY_MIB),
                "hw.cpu.ncore": "2", "hw.audioInput": "no", "showDeviceFrame": "no"}
    original = [line for line in config.read_text().splitlines() if line.partition("=")[0].strip() not in settings]
    config.write_text("\n".join([*original, *(f"{key}={value}" for key, value in settings.items())]) + "\n")
    shutil.copyfile(config, guest / "created.ini")
    write_once(guest / "created-home.json", _created_home(home, avd))
    return binding, tools["emulator"]


def _spawn(path, argv, env):
    with path.open("xb") as stream:
        return subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, start_new_session=True)


def _start(guest, binding, emulator):
    ports = _ports(binding)
    root = guest.parent
    with _lock(root):
        _leases(binding)
        for port in ports:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", port))
            require(not (root / f"port-{port}").exists(), "Port already held")
        parent = _parent(guest, binding) if binding["secondaryOf"] else None
        observed, guests = census(guest)
        req = dict(hostAlias="archlinux", environment=binding["avd"], operator=binding["operator"],
                   requestedMemoryBytes=MEMORY_MIB << 20, headroomBytes=HEADROOM, **observed)
        write_once(guest / "request.json", req)
        write_once(guest / "census.json", dict(guests=guests))
        try:
            reservation, pins = claim(root, binding, ports, req)
        except NativeEnvironmentError:
            if _refused(binding, req) and all(not os.path.lexists(root / f"port-{p}") for p in ports):
                write_once(guest / "admission-refused.json", dict(
                    deployment=binding["deployment"], inventory=req["expectedInventorySha256"],
                    created=digest(guest / "created-home.json")))
            raise
        write_once(guest / "reservation.json", reservation)
        write_once(guest / "ports.json", pins)
        expected = [binding["serial"]]
        daemon = None
        adb = Path(binding["sdk"]) / "platform-tools/adb"
        if parent:
            write_once(guest / "additional-transport.json", parent)
            server = parent["daemon"]
            expected.append(parent["owner"]["binding"]["serial"])
        else:
            command = daemon_argv(adb, binding)
            env = dict(PATH=os.defpath, HOME=binding["home"], TMPDIR=binding["environment"]["TMPDIR"],
                       ADB_MDNS_AUTO_CONNECT="", ADB_LOCAL_TRANSPORT_MAX_PORT="5553")
            write_once(guest / "adb-intent.json", dict(argv=command, environment=env))
            daemon = _spawn(guest / "daemon.log", command, env)
            time.sleep(1)
            require(daemon.poll() is None, "Private daemon exited")
            server = generation(daemon.pid)
        write_once(guest / "adb-actor.json", server)
        verify_daemon(server, binding)
        argv = emulator_argv(emulator, binding)
        write_once(guest / "launch.json", dict(argv=argv, launcher=generation(os.getpid()),
                   configSha256=digest(guest / "created.ini"), deployment=binding["deployment"]))
        proc = _spawn(guest / "emulator.log", argv, {**os.environ, **binding["environment"]})
        write_once(guest / "spawn.json", generation(proc.pid))
        time.sleep(2)
        if proc.poll() is not None:
            write_once(guest / "exit.json", dict(exit=proc.returncode))
            raise AssertionError("Emulator exited during startup")
        actor = generation(proc.pid)
        write_once(guest / "actor.json", actor)
        observed, guests = census(guest)
        require((actor, binding["avd"], MEMORY_MIB << 20) in guests, "Emulator missing from host census")
        ident = reservation["identity"]
        observed["runningAllocationMapping"].append(dict(reservationId=ident["reservationId"], memoryBytes=MEMORY_MIB << 20))
        req.update(observed, allocationState="running", reservationIdentity=ident)
        running = reserve_environment(REPO, req)
        require(running["identity"] == ident and running["reservation"]["allocationState"] == "running",
                "Reservation did not become active")
        write_once(guest / "running.json", running)
    return proc, daemon, Boot(guest, binding, actor, server), expected


def launch(args):
    guest = role_path(args.root, args.role)
    guest.mkdir(mode=0o700)
    try:
        binding, emulator = _create(args, guest)
        proc, daemon, boot, expected = _start(guest, binding, emulator)
        boot.admission(expected)
        _prove(guest, args.cli, args.artifacts)
    except Exception as failure:
        write_once(guest / "launch-failed.json", dict(reason=type(failure).__name__))
        raise
    print("Prepared", args.role, binding["serial"], flush=True)
    write_once(guest / "exit.json", dict(exit=proc.wait(), actor=boot.actor))
    if daemon is not None:
        write_once(guest / "daemon-exit.json", dict(exit=daemon.wait(), actor=boot.server))


def _leases(binding):
    from agent_tools import readiness_lease_workflow

    root = REPO / ".rag_index/readiness-leases"
    for path in (root / "admissions").glob("*/*.json"):
        if path.name.endswith(".cancelled.json"):
            continue
        receipt = _read(path)
        spec = receipt.get("leaseSpec", {})
        if spec.get("provider") != "android-emulator" or not (
            spec.get("adb_serial") == binding["serial"] or spec.get("guest_avd") == binding["avd"]
            or spec.get("adb_port") == binding["server"]
        ):
            continue
        operation = receipt["operationId"]
        require(str(uuid.UUID(operation)) == operation == path.stem, "Unbound readiness lease")
        admission = readiness_lease_workflow._admission(path.parent, root / "jobs", path.parent.name, operation)
        require(admission[0] == receipt, "Readiness lease changed during inspection")
        status = readiness_lease_workflow._status(admission)
        if status["state"] == "unsubmitted":
            cancelled = _read(path.with_suffix(".cancelled.json"))
            require(all(receipt[k] == cancelled[k] for k in ("fixtureId", "operationId", "programSha256")),
                    "Unresolved readiness admission")
        else:
            # Transport recovery has a separate owner. Its settings receipt
            # can appear before the restoration job has finished.
            recovered = status["state"] == "restored" and status.get("restorationState") == "terminal"
            require(status.get("restored") is True and status.get("jobState") == "terminal" and
                    status["nextAction"] == "none" and (status["state"] in ("cancelled", "expired") or recovered),
                    "Active or unknown readiness lease")


def _reservation(guest, binding):
    identity = _read(guest / "running.json")["identity"]
    require(identity == _read(guest / "reservation.json")["identity"] and identity["hostAlias"] == "archlinux"
            and all(identity[k] == binding[v] for k, v in (("environment", "avd"), ("operator", "operator"))),
            "Unexpected reservation identity")
    inventory = REPO / ".rag_index/native-environments/reservations.json"
    _private(inventory)
    raw = inventory.read_bytes()
    matching = [r for r in json.loads(raw)["reservations"] if r["id"] == identity["reservationId"]]
    require(len(matching) == 1 and matching[0]["allocationState"] == "running"
            and matching[0]["activeJob"] == "absent" and matching[0]["requestedMemoryBytes"] == MEMORY_MIB << 20
            and all(matching[0][k] == identity[k] for k in ("token", "hostAlias", "operator", "environment")),
            "Reservation is active, unknown or no longer owned")
    return identity, hashlib.sha256(raw).hexdigest()


def _retirement_proof(guest, d, binding, prepared):
    from scripts.android_parity_installer import idle_guest
    from scripts.android_parity_reset import quiescent

    terminal = _read(guest / "terminal.json")
    require(terminal["deployment"] == binding["deployment"] and terminal["bootId"] == d.boot and
            terminal["noPendingJobs"] is True and prepared["identity"] == d.verify_identity(),
            "A matching terminal job receipt is required")
    family = {path.name: digest(path) for path in (d.prior_apk, d.base_apk, d.apk)}
    require(prepared["cliSha256"] == digest(d.cli) and family == prepared["artifacts"],
            "Execution inputs changed before retirement")
    intent = guest / "product-install-intent.json"
    if terminal["installedSha256"] is None:
        opening = _read(guest / "opening.json")
        require(opening["boot"] == d.boot and not opening["package"] and
                not intent.exists() and not intent.is_symlink() and
                not d.shell("pm", "list", "packages", PACKAGE) and not d.shell("pidof", PACKAGE, expect=(0, 1)),
                "An installed or previously submitted package cannot be retired as empty")
        app = None
    else:
        installation = _read(intent)
        require(installation["deployment"] == binding["deployment"] and installation["package"] == PACKAGE,
                "Product installation is not bound to this guest")
        paths = [path for path in (d.prior_apk, d.base_apk, d.apk) if family[path.name] == terminal["installedSha256"]]
        require(len(paths) == 1, "Installed product is not one exact deployment artifact")
        app = quiescent(d, apk=paths[0])
    idle_guest(d)
    require(prepared["identity"] == d.verify_identity() and terminal == _read(guest / "terminal.json"),
            "Guest changed during retirement proof")
    return dict(application=app, terminal=terminal)


def _wait_exit(path, actor):
    for _ in range(150):
        if path.exists() and path.stat().st_size:
            exit_record = _read(path)
            require(exit_record == dict(actor=actor, exit=0), "Unconfirmed actor exit")
            try:
                observed = generation(actor["pid"])
            except (FileNotFoundError, ProcessLookupError):
                return
            require(observed != actor, "Actor still running")
            return
        time.sleep(.2)
    raise TimeoutError(f"No supervisor acknowledgement for {path.name}")


def _exclusive_transport(d, guest, b):
    required = [b["serial"]]
    if b["secondaryOf"]:
        parent = _parent(guest, b)
        require(_read(guest / "additional-transport.json") == parent and parent["daemon"] == d.server,
                "Secondary guest lost its primary transport")
        required.append(parent["owner"]["binding"]["serial"])
    else:
        for path in guest.parent.glob("*/additional-transport.json"):
            if _read(path)["guest"] == str(guest):
                _released(path.parent)
    verify_daemon(d.server, b)
    lines = d.command([d.adb, "devices"]).stdout.decode().strip().splitlines()
    require(lines[0] == "List of devices attached" and
            sorted(line.split() for line in lines[1:]) == sorted([[s, "device"] for s in required]),
            "Unexpected private daemon transport")


def _shutdown(guest, d, binding, proof):
    _exclusive_transport(d, guest, binding)
    _leases(binding)
    _reservation(guest, binding)
    require(_files(guest)[0] == binding and _read(guest / "terminal.json") == proof["terminal"]
            and d.verify_identity() == _read(guest / "prepared.json")["identity"], "Ownership changed")
    d.guard()
    write_once(guest / "retire-intent.json", dict(**proof, deployment=binding["deployment"], adb=d.server,
               emulator=d.actor, evidence=str(d.root)))
    result = subprocess.run([d.adb, "-s", d.serial, "emu", "kill"], env=d.env,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=25)
    write_once(guest / "retire-ack.json", dict(exit=result.returncode, stdout=result.stdout.decode(),
               stderr=result.stderr.decode()))
    result.check_returncode()
    _wait_exit(guest / "exit.json", d.actor)
    verify_daemon(d.server, binding)
    if binding["secondaryOf"]:
        require(_parent(guest, binding) == _read(guest / "additional-transport.json"), "Shared server changed")
        return
    write_once(guest / "stop-adb-intent.json", dict(actor=d.server, server=binding["server"]))
    result = subprocess.run([d.adb, "-H", "127.0.0.1", "-P", str(binding["server"]), "kill-server"],
                            env=d.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    write_once(guest / "stop-adb-ack.json", dict(exit=result.returncode, stdout=result.stdout.decode(),
               stderr=result.stderr.decode()))
    result.check_returncode()
    _wait_exit(guest / "daemon-exit.json", d.server)


def _release(guest, binding, pins):
    import errno

    require(_files(guest) == (binding, pins), "Guest or markers changed")
    submitted = _read(guest / "retire-intent.json")
    require(submitted["deployment"] == binding["deployment"] and submitted["emulator"] == _read(guest / "actor.json")
            and submitted["adb"] == _read(guest / "adb-actor.json") and _read(guest / "retire-ack.json")["exit"] == 0,
            "No confirmed shutdown of this guest generation")
    _wait_exit(guest / "exit.json", submitted["emulator"])
    if binding["secondaryOf"]:
        require(submitted["adb"] == _parent(guest, binding)["daemon"], "Unexpected parent daemon")
    else:
        require(_read(guest / "stop-adb-ack.json")["exit"] == 0 and
                _read(guest / "stop-adb-intent.json") == dict(actor=submitted["adb"], server=binding["server"]),
                "No confirmed shutdown of the private ADB daemon")
        _wait_exit(guest / "daemon-exit.json", submitted["adb"])
    for port in _ports(binding):
        with socket.socket() as sock:
            sock.settimeout(.5)
            require(sock.connect_ex(("127.0.0.1", port)) == errno.ECONNREFUSED, "Port remains bound")
    ident, inventory = _reservation(guest, binding)
    req = _read(guest / "request.json")
    require(req["environment"] == ident["environment"] and req["operator"] == ident["operator"] and
            req["hostAlias"] == ident["hostAlias"] and req["requestedMemoryBytes"] == MEMORY_MIB << 20,
            "Original admission changed")
    req.update(expectedInventorySha256=inventory, allocationState="running", reservationIdentity=ident,
               observations=[dict(kind="active-job", source="owned-terminal", observedAtUnixMs=time.time_ns() // 1_000_000,
                                  outcome="complete", reservationId=ident["reservationId"], reservationToken=ident["token"])])
    final = reserve_environment(REPO, req)
    require(final["identity"] == ident and final["idempotent"], "Reservation generation changed")
    write_once(guest / "release-intent.json", dict(reservation=ident["reservationId"], actorAbsent=True,
               sharedParentServerRetained=bool(binding["secondaryOf"]), verifiedPorts=_ports(binding)))
    release = release_environment(REPO, ident)
    require(release["state"] == "released" and release["identity"] == ident, "Unconfirmed reservation release")
    _markers(guest.parent, binding["deployment"], pins, remove=True)
    write_once(guest / "released.json", release)


def retire(args):
    guest = role_path(args.root, args.role)
    binding, pins = _files(guest)
    prepared = _read(guest / "prepared.json")
    require(prepared["readySha256"] == digest(guest / "ready.json") and
            _read(guest / "ready.json")["binding"] == binding and
            not (guest / "retire-intent.json").exists(), "Stale or already submitted retirement")
    _leases(binding)
    _reservation(guest, binding)
    _verify_actor(_read(guest / "launch.json")["launcher"])
    d = Device.open(guest, guest / ("retirement-" + uuid.uuid4().hex), args.cli, args.artifacts)
    require(d.server == prepared["daemon"] and d.actor == _read(guest / "actor.json"),
            "Unverified retirement generation")
    _exclusive_transport(d, guest, binding)
    proof = _retirement_proof(guest, d, binding, prepared)
    with _lock(args.root):
        _shutdown(guest, d, binding, proof)
        _release(guest, binding, pins)


def _purge_proof(guest, binding):
    """Require original release receipts even if the same process IDs or ports have since been reused."""
    _private(guest, directory=True)
    _released(guest)
    _leases(binding)
    identity = _read(guest / "released.json")["identity"]
    ready = _read(guest / "ready.json")
    terminal = _read(guest / "terminal.json")
    submit = _read(guest / "retire-intent.json")
    release = _read(guest / "release-intent.json")
    require(binding["root"] == str(guest) and ready["binding"] == binding and
            binding["avd"] == f"vc{binding['api']}_{uuid.UUID(binding['deployment']).hex[:14]}" and
            identity["environment"] == binding["avd"] and identity["operator"] == binding["operator"] and
            identity == _read(guest / "running.json")["identity"] and
            release == dict(reservation=identity["reservationId"], actorAbsent=True,
                            sharedParentServerRetained=bool(binding["secondaryOf"]), verifiedPorts=_ports(binding)),
            "Guest release does not match this reservation")
    require(not (guest / "launch-failed.json").exists() and terminal["noPendingJobs"] is True and
            terminal["bootId"] == ready["bootId"] and
            terminal["deployment"] == binding["deployment"] == submit["deployment"] and
            submit["terminal"] == terminal and submit["emulator"] == ready["actor"] == _read(guest / "actor.json") and
            submit["adb"] == _read(guest / "adb-actor.json") and _read(guest / "retire-ack.json")["exit"] == 0,
            "Missing terminal shutdown proof")
    _wait_exit(guest / "exit.json", submit["emulator"])
    if not binding["secondaryOf"]:
        require(_read(guest / "stop-adb-ack.json")["exit"] == 0, "No confirmed private daemon stop")
        _wait_exit(guest / "daemon-exit.json", submit["adb"])
    inventory = _read(REPO / ".rag_index/native-environments/reservations.json")
    require(all(r["id"] != identity["reservationId"] and r["environment"] != binding["avd"]
                for r in inventory["reservations"]) and all(name != binding["avd"] for _, name, _ in _guests(guest)),
            "Guest is still allocated")
    return identity["reservationId"]


def _check_home_tree(home, avd):
    """Do not traverse a foreign mount or erase unrelated files in the private HOME."""
    def unreadable(error):
        raise error

    root = _private(home, directory=True)
    require({p.name for p in home.iterdir()} <= {
        "avd", "emu", ".android", "tmp", ".emulator_console_auth_token", ".android-parity-home.json"
    }, "Unexpected file in guest HOME")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])
        require(not Path(mount).is_relative_to(home), "Mounted filesystem under guest HOME")
    for _, dirs, files, fd in os.fwalk(home, onerror=unreadable):
        for name in dirs + files:
            node = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(node.st_uid == root.st_uid and node.st_dev == root.st_dev and
                    (stat.S_ISDIR(node.st_mode) or (stat.S_ISREG(node.st_mode) and node.st_nlink == 1)),
                    "Unowned or aliased entry in guest HOME")
    require({p.name for p in (home / "avd").iterdir()} == {avd + ".avd", avd + ".ini"},
            "Unexpected guest in AVD directory")
    return root


def _created_home(home, avd):
    """Pin the small, pre-emulator AVD tree so later changes block refusal cleanup."""
    _check_home_tree(home, avd)
    result = {}
    for path in [home, *home.rglob("*")]:
        info = path.lstat()
        directory = stat.S_ISDIR(info.st_mode)
        require(directory or stat.S_ISREG(info.st_mode), "Unexpected pre-launch file")
        result[str(path.relative_to(home))] = [info.st_dev, info.st_ino, info.st_ctime_ns,
                                               None if directory else digest(path)]
    return result


def _refusal_proof(guest, binding):
    """A memory refusal has no release receipt. Require proof that startup never began."""
    _private(guest, directory=True)
    _leases(binding)
    refusal = _read(guest / "admission-refused.json")
    request = _read(guest / "request.json")
    require(binding["root"] == str(guest) and binding["avd"] ==
            f"vc{binding['api']}_{uuid.UUID(binding['deployment']).hex[:14]}" and
            request["environment"] == binding["avd"] and request["operator"] == binding["operator"] and
            _read(guest / "launch-failed.json") == {"reason": "NativeEnvironmentError"} and
            refusal == dict(deployment=binding["deployment"], inventory=request["expectedInventorySha256"],
                            created=digest(guest / "created-home.json")), "Unproven reservation refusal")
    require({p.name for p in guest.iterdir() if not re.fullmatch(r"census-incomplete-[0-9]+\.json", p.name)} <= {
        "admission-refused.json", "launch-failed.json", "created-home.json", "home-owner.json", "binding.json",
        "request.json", "census.json", "create-intent.json", "create.out", "create.err", "created.ini"
    }, "Unexpected guest record after refusal")
    require(all(not os.path.lexists(guest.parent / f"port-{p}") for p in _ports(binding)) and
            all(r["environment"] != binding["avd"] for r in _inventory()[0]) and
            all(name != binding["avd"] for _, name, _ in _guests(guest)), "Unresolved guest allocation")
    require(_read(guest / "created-home.json") == _created_home(Path(binding["home"]), binding["avd"]),
            "Guest HOME changed after admission refusal")


def purge_home(args):
    guest = role_path(args.root, args.role)
    with _lock(args.root):
        binding = _read(guest / "binding.json")
        home = Path(binding["home"])
        pin = _read(guest / "home-owner.json")
        require(shutil.rmtree.avoids_symlink_attacks and pin == _home_identity(guest, binding),
                "Guest HOME generation changed")
        if (guest / "admission-refused.json").exists():
            _refusal_proof(guest, binding)
            reservation = None
        else:
            reservation = _purge_proof(guest, binding)
        root = _check_home_tree(home, binding["avd"])
        report = dict(deployment=binding["deployment"], reservation=reservation, home=str(home), owner=pin)
        write_once(guest / "purge-intent.json", report)
        require(os.path.samestat(root, home.lstat()) and pin == _home_identity(guest, binding),
                "Guest HOME changed before disposal")
        shutil.rmtree(home)
        require(not os.path.lexists(home), "Guest HOME removal was not confirmed")
        write_once(guest / "purged.json", report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    for action in (launch, retire, purge_home):
        command = sub.add_parser(action.__name__.replace("_", "-"))
        command.set_defaults(action=action)
        command.add_argument("--root", required=True, type=Path)
        if action != purge_home:
            command.add_argument("--cli", required=True, type=Path)
            command.add_argument("--artifacts", required=True, type=Path)
        command.add_argument("role")
        if action == launch:
            command.add_argument("--api", type=int, choices=[29, 35], required=True)
            command.add_argument("--port", type=int, required=True)
            command.add_argument("--server", type=int, required=True)
            command.add_argument("--sdk", type=Path, required=True)
            command.add_argument("--operator", required=True)
            command.add_argument("--secondary-of", metavar="PRIMARY", help="Additional C02 selector transport only")
    args = parser.parse_args(argv)
    os.umask(0o077)
    args.root = args.root.absolute()
    if args.action == launch:
        args.root.mkdir(mode=0o700, exist_ok=True)
    if args.action != purge_home:
        require(args.cli.name == "vpn-control" and os.access(args.cli, os.X_OK) and all(
            (args.artifacts / name).is_file() for name in ("prior.apk", "base.apk", "target.apk")),
            "Provide the verified CLI and complete APK family")
    args.action(args)


if __name__ == "__main__":
    main()
