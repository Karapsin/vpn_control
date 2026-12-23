"""Paired installed Ubuntu autostart checks, with a passive login census."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess as sp
import sys
import time

if __name__ == "__main__":
    sys.path.append(str(Path(__file__).resolve().parent))
    sys.path.append(str(Path(__file__).resolve().parents[2] / "agent_tools"))

from linux_acceptance_desktop_session import need, private_directory, sha, ticks
from linux_acceptance_tray import census, grant, seat_environment, until
import linux_acceptance_traffic as traffic


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def argv(pid):
    proc = Path("/proc") / str(pid)
    raw = (proc / "cmdline").read_bytes()
    return raw.split(b"\0")[:-1] if raw.endswith(b"\0") else []


def generation(pid):
    try:
        return ticks(pid) if argv(pid) else None
    except (FileNotFoundError, ProcessLookupError):
        return None


class ExistingOwner:
    """Only supplies the live-generation check used by DesktopSession.guard."""

    def __init__(self, pid, start, expected):
        self.pid, self.start = pid, start
        self.expected = list(map(os.fsencode, expected))
        need(self.poll() is None, "Unexpected autostart command")

    def poll(self):
        if generation(self.pid) != self.start:
            return 1
        proc = Path("/proc") / str(self.pid)
        need(proc.stat().st_uid == os.getuid() and argv(self.pid) == self.expected, "Owner replaced")
        return None


def desktop_entry(entry, launcher, workspace):
    lines = entry.decode().splitlines()
    commands = [line.removeprefix("Exec=") for line in lines if line.startswith("Exec=")]
    expected = [str(launcher), "--autostart", "--state-dir", str(workspace)]
    need(len(commands) == 1 and shlex.split(commands[0]) == expected and
         "Type=Application" in lines and "X-GNOME-Autostart-enabled=true" in lines and
         "Hidden=true" not in lines, "XDG registration differs")
    return expected


def login_hook(root):
    here, location = map(shlex.quote, (str(Path(__file__).resolve()), str(root)))
    # Arm the census before the display manager starts the session. Failures
    # leave the desktop accessible so that collection can diagnose the boot.
    return f"""if [ "$DISPLAY" = :0 ] && [ ! -e {location}/watching ]; then
  (umask 077; exec /usr/bin/python3 -IB {here} --login {location}) </dev/null >{location}/login.log 2>&1 &
  for iteration in $(seq 1 150); do
    [ -e {location}/watching ] && break
    sleep .1
  done
fi
"""


def mark(path, data):
    with path.open("x") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())


def login_command(workspace, args):
    """Only recognize the installed autostart chain and its exact local sing-box commands."""
    for verb, role in ((b"--autostart", "frontend"), (b"--headless-controller", "controller")):
        if args == [b"/opt/vpn-control/bin/vpn-control", verb, b"--state-dir", os.fsencode(workspace)]:
            return dict(command=role)
    runtime = workspace / "runtime"
    tool = runtime / "tools/sing-box"
    if not args or args[0] != os.fsencode(tool) or tool.resolve() != tool or not tool.is_file():
        return {}
    if args[1:] == [b"version"]:
        return dict(command="version")
    if len(args) == 4 and args[1] in (b"check", b"run") and args[2] == b"-c":
        candidate = os.path.basename(os.path.dirname(args[3]))
        if re.fullmatch(rb"candidate-[0-9]+", candidate):
            config = runtime / os.fsdecode(candidate) / "config.json"
            if args[3] == os.fsencode(config) and config.resolve() == config and config.is_file():
                return dict(command=args[1].decode(), configSha256=sha(args[3]))
    return {}


def login_census(workspace):
    actors = census()
    details = {}
    for pid, (name, birth) in list(actors.items()):
        if name not in ("vpn-control", "sing-box"):
            continue
        try:
            path = Path("/proc") / str(pid)
            args = argv(pid)
            # File capabilities can make /proc files root-owned. Check the four actual UIDs.
            uid = os.getuid()
            owned = traffic.owned_process((path / "status").read_text(errors="replace"), uid)
            status = (path / "stat").read_text().rsplit(") ", 1)[1].split()
        except (ProcessLookupError, FileNotFoundError):
            # A generation lost between samples cannot establish ownership.
            details[pid] = {"vanished": True}
            continue
        need(int(status[19]) == birth, "Process replaced during login")
        parent = int(status[1])
        details[pid] = {"parent": parent, "state": status[0], "argvSha256": sha(b"\0".join(args))}
        if owned:
            details[pid].update(uid=uid, birth=birth, **login_command(workspace, args))
        if name == "vpn-control" and args[1:2] == [b"--headless-controller"]:
            need(args == [b"/opt/vpn-control/bin/vpn-control", b"--headless-controller", b"--state-dir",
                          os.fsencode(workspace)], "Unexpected login controller")
            actors[pid] = ("controller", birth)
    return actors, details


def watch(root):
    os.umask(0o077)
    need(os.getuid() != 0 and os.environ["DISPLAY"] == ":0" and root.resolve() == root
         and root.is_relative_to(Path.home()) and root.name == ".login-state", "Unexpected login observer")
    private_directory(root)
    expected = json.loads((root / "identity.json").read_bytes())
    need(boot_id() != expected["boot"], "Not a new boot")
    mark(root / "watcher.json", dict(pid=os.getpid(), ticks=ticks(os.getpid()), boot=boot_id(),
                                     uid=os.getuid(), display=os.environ["DISPLAY"],
                                     session=os.getenv("XDG_SESSION_ID"), desktop=os.getenv("DESKTOP_SESSION")))
    service = None
    if expected["case"] == "O15":
        directory = root / "after-traffic"
        service = sp.Popen([sys.executable, "-IB", traffic.__file__, "--directory", directory, "serve"])
        until((directory / "ready.json").exists, "Login fixture did not start", 10)
    with (root / "frames").open("x") as output:
        while not (root / "stop").exists():
            actors, details = login_census(root / "state")
            frame = dict(mono=time.monotonic_ns(), actors=actors, details=details, endpoint=(root / "state/activation.port").exists())
            print(json.dumps(frame), file=output, flush=True)
            if not (root / "watching").exists():
                (root / "watching").touch(exist_ok=False)
            time.sleep(.12)
    if service:
        need(service.poll() is None, "Traffic server exited early")
        (root / "after-traffic/stop").touch(exist_ok=False)
        need(service.wait(timeout=10) == 0, "Traffic server failed")
    mark(root / "done", dict(boot=boot_id(), pid=os.getpid()))


def verify_preflight(row, final, birth, info):
    """Require a sampled child of the same controller and frontend that survive login."""
    controller = str(info.get("parent"))
    frontend = str(row["details"].get(controller, {}).get("parent"))
    need(info.get("birth") == birth and info.get("argvSha256") and info.get("uid") is not None,
         "Stale preflight child")
    for key, role, name in ((controller, "controller", "controller"), (frontend, "frontend", "vpn-control")):
        parent = row["details"].get(key, {})
        survivor = final.get("details", {}).get(key, {})
        need(row["actors"].get(key) == final["actors"].get(key) == [name, parent.get("birth")]
             and parent.get("command") == survivor.get("command") == role
             and parent.get("uid") == survivor.get("uid") == info["uid"]
             and parent.get("argvSha256") and parent["argvSha256"] == survivor.get("argvSha256"),
             "Unrelated preflight parent")
    need(row["actors"][frontend][1] <= row["actors"][controller][1] <= birth, "Invalid preflight ancestry")
    if info["command"] == "check":
        running = [final.get("details", {}).get(key, {}) for key, actor in final["actors"].items()
                   if actor[0] == "sing-box"]
        need(len(running) == 1 and running[0].get("command") == "run"
             and running[0].get("parent") == info["parent"] and info.get("configSha256")
             and running[0].get("configSha256") == info["configSha256"], "Different preflight configuration")


def launches(frames, disabled, vpn):
    # An interrupted VPN owner can leave its endpoint file behind at shutdown.
    # Require an empty initial process census and a distinct live epoch below.
    need(frames and not frames[0]["actors"] and (vpn or not frames[0]["endpoint"]), "Late observer")
    apps, runtimes, controllers = set(), set(), set()
    forks = {}
    utilities = {}
    last = frames[0]["mono"]
    for row in frames:
        need(0 <= row["mono"] - last < 2_000_000_000, "Login observer gap")
        last = row["mono"]
        for pid, (name, birth) in row["actors"].items():
            info = row.get("details", {}).get(pid, {})
            parent = str(info.get("parent"))
            previous = row["actors"].get(parent)
            # The packaged JVM briefly forks with the parent's original argv.
            # Require the parent, matching arguments, near-simultaneous births
            # and an exit during early startup, before the stable login period.
            if (name in ("vpn-control", "controller") and not disabled
                    and previous and previous[0] == name
                    and (not row["endpoint"] or (vpn and not runtimes)) and row is not frames[-1]
                    and 0 <= birth - previous[1] <= 5 and info.get("argvSha256")
                    and row["details"][parent].get("argvSha256") == info["argvSha256"]):
                forks.setdefault((pid, birth), row["mono"])
                need(row["mono"] - forks[pid, birth] < 2_000_000_000, "Persistent duplicate frontend")
                continue
            # DesktopProxyRuntimeManager probes version and checks the config before run.
            # A transient without positive command and ownership evidence still counts.
            command = info.get("command")
            if vpn and not disabled and name == "sing-box" and command in ("version", "check"):
                verify_preflight(row, frames[-1], birth, info)
                need(not runtimes and sum(a[0] == "sing-box" for a in row["actors"].values()) == 1,
                     "Late or overlapping preflight")
                need(command != "version" or "check" not in utilities, "Reordered preflight")
                identity = (int(pid), birth, info["argvSha256"])
                if command not in utilities:
                    need(all(other[:2] != identity[:2] for other in utilities.values()), "Changed utility command")
                    utilities[command] = identity
                need(utilities[command] == identity, "Repeated preflight")
                continue
            if name == "sing-box":
                need(all((int(pid), birth) != actor[:2] for actor in utilities.values()), "Preflight became runtime")
            need(name in ("vpn-control", "sing-box", "controller"), "Unexpected tray")
            group = {"vpn-control": apps, "sing-box": runtimes, "controller": controllers}[name]
            group.add((int(pid), birth))
        if disabled:
            need(not row["endpoint"], "Unexpected owner endpoint")
    need(len(apps) == int(not disabled) and len(runtimes) == int(vpn), "Unexpected owner or runtime generation")
    need(len(controllers) <= int(not disabled), "Unexpected additional controller")
    return apps, runtimes


def stable_login(frames, disabled, vpn):
    """Verify the launch set remains steady for five seconds before any CLI query."""
    last = frames[-1]
    roles = [] if disabled else ["controller", "vpn-control"] + (["sing-box"] if vpn else [])
    need(sorted(v[0] for v in last["actors"].values()) == sorted(roles), "Incomplete startup")
    limit = last["mono"] - 5_000_000_000
    need(frames[0]["mono"] <= limit, "Short startup census")
    for row in reversed(frames):
        need(row["actors"] == last["actors"] and row["endpoint"] == (not disabled), "Unstable startup")
        if not disabled:
            app, = [p for p, (name, _) in row["actors"].items() if name == "vpn-control"]
            owner, = [p for p, (name, _) in row["actors"].items() if name == "controller"]
            need(row["details"][owner]["parent"] == int(app), "Unrelated login controller")
        if row["mono"] <= limit:
            break


def verify_selection(status, locations, vpn):
    # Location IDs are opaque and scoped to the live controller epoch.
    selected, = locations
    need(selected["name"] == "A" and selected["id"] and selected["id"] == status["selectedLocationId"]
         and status["runtimeRunning"] == vpn and (not vpn or status["activeLocationId"] == selected["id"]),
         "Unexpected selected location")


class OwnerReboot:
    def login_setup(self, before):
        self.login_case = self.request["caseId"]
        self.login_root = root = self.root.parent / ".login-state"
        if before:
            root.mkdir(mode=0o700)
        need(root.is_dir() and root.resolve() == root, "Missing persistent state")
        private_directory(root)
        self.work = root / "state"
        self.workspace = self.work / "workspace.json"
        self.endpoint = self.work / "activation.port"
        if not before:
            # sshd can accept login before LightDM arms the passive observer.
            until((root / "watching").exists, "Missing login census")
        self.login_env = seat_environment(self)
        self.login_env.pop("VPN_CONTROL_LINUX_TRAY_BACKEND", None)
        config = Path.home() / ".config"
        self.entry = config / "autostart/vpn-control.desktop"
        self.legacy = config / "systemd/user/vpn-control.service"
        self.wants = self.legacy.parent / "default.target.wants" / self.legacy.name
        self.hook = Path.home() / ".xsessionrc"
        self.command = [self.exe, "--state-dir", self.work]
        need(self.util("systemd-detect-virt", "--vm").strip() == b"kvm", "Expected guest")
        self.util("loginctl", "list-sessions")
        self.util("dpkg-query", "-W", "openbox", "python3-xdg", "lightdm")
        self.util("ip", "-o", "route", "show", "table", "all")
        disk = self.util("findmnt", "-n", "-o", "UUID", "/").decode().strip()
        need(bool(disk), "Missing root disk identity")
        self.login_identity = dict(boot=boot_id(), disk=disk, launcher=self.launcher, uid=os.getuid(),
                                   case=self.login_case, correlation=self.request["correlationId"],
                                   target=self.request["targetSha256"])
        self.event("boot-attestation", self.login_identity)

    def login_registration(self, enabled):
        need(not any(os.path.lexists(x) for x in (self.legacy, self.wants)), "Legacy unit remains")
        if enabled:
            self.util("desktop-file-validate", self.entry)
            return desktop_entry(self.entry.read_bytes(), self.exe, self.work)
        need(not os.path.lexists(self.entry), "Unexpected XDG registration")

    def set_registration(self, enabled):
        result = self.data("settings", "set", "autostart", str(enabled).lower())
        need(result["autostart"] is enabled, "Autostart setting differs")
        self.login_registration(enabled)

    def login_window(self):
        def find():
            self.guard()
            command = self.start(["xdotool", "search", "--onlyvisible", "--all", "--pid", self.owner.pid,
                                  "--name", "^VPN Control$"], env=self.login_env)
            rc, out, _ = self.finish(command, 5)
            need(rc in (0, 1), "Window search failed")
            return out.strip() if not rc else None
        xid = until(find, "Autostart window missing", 40)
        need(xid.isdigit(), "Duplicate windows")
        for args in (["xwininfo", "-id", xid.decode()], ["import", "-window", "root", self.root / "home.png"]):
            need(self.finish(self.start(args, env=self.login_env), 10)[0] == 0, "Window capture failed")
        self.event("visible", dict(pid=self.owner.pid, window=int(xid)))

    def login_server(self, root):
        root.mkdir(mode=0o700)
        server = self.start([sys.executable, "-IB", traffic.__file__, "--directory", root, "serve"])
        until((root / "ready.json").exists, "Traffic startup")
        need(json.loads((root / "ready.json").read_bytes())["pid"] == server.pid, "Wrong server")
        return server

    def login_probe(self, directory, vpn):
        self.traffic_dir = directory
        ready = json.loads((directory / "ready.json").read_bytes())
        need(ready["boot"] == boot_id() and ready["socks"] == traffic.PORTS
             and generation(ready["pid"]) == int(ready["start"]), "Unexpected traffic generation")
        self.put("traffic-ready.json", (directory / "ready.json").read_bytes())
        mode = "vpn" if vpn else "proxy"
        self.login_active = self.generation(mode, "A")
        for _ in range(2):
            self.probe(mode, "A")
        pid, birth = self.login_active[1]
        need(generation(pid) == birth, "Login runtime changed during probes")
        probes = list(map(json.loads, (directory / "probes.jsonl").read_bytes().splitlines()))
        log = list(map(json.loads, (directory / "traffic.jsonl").read_bytes().splitlines()))
        need(len(probes) == 3 and all(p["success"] and
             sum(r.get("path") == "/traffic/" + p["token"] and r["via"] == "A" for r in log) == 1
             for p in probes), "Unexpected restored egress")
        for path in ("probes.jsonl", "traffic.jsonl"):
            self.put(path, (directory / path).read_bytes())

    def reboot_before(self):
        self.login_setup(True)
        root = self.login_root
        case = self.login_case
        self.login_registration(False)
        need(not census() and not os.path.lexists(self.hook)
             and not self.util("ip", "-o", "link", "show", "type", "tun"), "Busy login seat")
        need(self.login_identity["boot"] == self.request["bootId"], "Unexpected preboot generation")
        if case == "O12":
            self.legacy.parent.mkdir(parents=True, exist_ok=True)
            self.wants.parent.mkdir(exist_ok=True)
            legacy = ("[Unit]\nDescription=VPN Control\n[Service]\n"
                      f"ExecStart={self.exe} --autostart --state-dir {self.work}\n"
                      "[Install]\nWantedBy=default.target\n")
            with self.legacy.open("x") as f:
                f.write(legacy)
            self.wants.symlink_to(self.legacy)
            self.put("legacy.service", self.legacy.read_bytes())
            need(self.wants.samefile(self.legacy), "Legacy fixture")
        self.owner_env = dict(self.login_env)
        server = None
        if case in ("O14", "O15"):
            directory = root / "before-traffic"
            server = self.login_server(directory)
            store = root / "trust.p12"
            self.util("keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", directory / "traffic.crt",
                      "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
            self.owner_env["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={store} "
                                                   "-Djavax.net.ssl.trustStorePassword=fixtureonly")
        vpn = case == "O15"
        if vpn:
            # The owner crosses the phase boundary only up to the verified reboot.
            # Its live output cannot be part of the immutable preboot inventory.
            self.event("persistent-launch", dict(args=list(map(str, self.command))))
            with (root / "persistent.log").open("xb") as log:
                self.owner = sp.Popen(self.command, env=self.owner_env, stdin=sp.DEVNULL, stdout=log,
                                      stderr=sp.STDOUT, start_new_session=True)
            self.event("persistent-start", dict(pid=self.owner.pid, birth=ticks(self.owner.pid)))
            until(self.endpoint.is_file, "Owner did not start")
            self.ep = json.loads(self.endpoint.read_bytes())
            self.guard()
            self.epochs.add(self.ep["controllerId"])
        else:
            self.boot(graphical=True)
        self.login_window()
        need(not self.data("status")["runtimeRunning"], "Unexpected connection")
        if server:
            self.call("settings", "set", "validation.test-url", traffic.URL)
            self.call("routing", "set", "ignore-rules", "true")
            self.call("source", "set", "current-locations")
            self.call("locations", "add", "--input", "-", inp="socks://127.0.0.1:28081#A\n")
            self.call("locations", "select", "A")
            self.call("settings", "set", "mode", "vpn" if vpn else "proxy-only")
            if vpn:
                grant(self)
            self.call("on", code="OK")
            self.login_probe(directory, vpn)
        self.set_registration(True)
        enabled = self.entry.read_bytes()
        self.put("enabled.desktop", enabled)
        if case == "O12":
            self.set_registration(True)
            need(enabled == self.entry.read_bytes(), "Repeated enable changed the registration")
        if case == "O16":
            self.set_registration(False)
        if case == "O14":
            self.offline(self.login_active)
        status = self.data("status")
        need(status["runtimeRunning"] == vpn and (not vpn or
             (status["selectedLocationId"] and status["selectedLocationId"] == status["activeLocationId"]
              and status["activeMode"] == "vpn")), "Unexpected preboot runtime")
        if server:
            verify_selection(status, self.data("locations", "list")["locations"], vpn)
            (directory / "stop").touch(exist_ok=False)
            need(self.finish(server, 15)[0] == 0, "Preboot traffic server exit")
            for port in (*traffic.PORTS.values(), traffic.SUBSCRIPTION[1]):
                self.released(port)
        if vpn:
            (root / "after-traffic").mkdir()
            for name in ("traffic.key", "traffic.crt"):
                (root / "after-traffic" / name).write_bytes((directory / name).read_bytes())
            self.guard()
            need(self.data("status") == status, "Connection changed before reboot")
        else:
            self.close()
            need(not census() and not self.endpoint.exists(), "Owner remained after quit")
        actors = census()
        need(sorted(name for name, _ in actors.values()) == (["sing-box", "vpn-control", "vpn-control"] if vpn else []),
             "Unexpected preboot processes")
        mark(root / "identity.json", self.login_identity)
        self.put("intent.json", json.dumps(dict(identity=self.login_identity, actors=actors,
                                                controller=self.ep["controllerId"], status=status)))
        with self.hook.open("x") as f:
            f.write(login_hook(root))
        self.put("login-hook", self.hook.read_bytes())
        self.event("reboot-ready", dict(boot=boot_id(), persistent=vpn))

    def reboot_after(self):
        self.login_setup(False)
        root = self.login_root
        prior = self.root.parent / "before-reboot"
        intent = json.loads((prior / "intent.json").read_bytes())
        need(dict(self.login_identity, boot=self.request["bootId"]) == intent["identity"]
             and boot_id() != self.request["bootId"], "Unexpected reboot identity")
        need(self.hook.read_bytes() == (prior / "login-hook").read_bytes() and not self.hook.is_symlink(),
             "Login observer changed")
        info = json.loads((root / "watcher.json").read_bytes())
        need(info["boot"] == boot_id() and info["uid"] == os.getuid() and info["display"] == ":0"
             and generation(info["pid"]) == info["ticks"], "Lost login watcher")
        self.put("watcher.json", (root / "watcher.json").read_bytes())
        disabled, vpn = self.login_case == "O16", self.login_case == "O15"
        expected = self.login_registration(not disabled)
        if not disabled:
            need(self.entry.read_bytes() == (prior / "enabled.desktop").read_bytes(), "Startup entry changed")
            until(self.endpoint.is_file, "Autostart did not activate", 45)
        def read_frames():
            data = (root / "frames").read_bytes().split(b"\n")[:-1]
            frames = list(map(json.loads, data))
            if frames and frames[-1]["mono"] - frames[0]["mono"] >= 20_000_000_000:
                return frames
            return None
        frames = until(read_frames, "Incomplete login window", 30)
        self.put("startup.json", json.dumps(frames))
        apps, runtimes = launches(frames, disabled, vpn)
        stable_login(frames, disabled, vpn)
        self.hook.unlink()
        if disabled:
            need(not census() and not self.endpoint.exists(), "Unexpected disabled launch")
            result = self.call("status", pin=False, rc=2, code="UNAVAILABLE")
            need(not result["controllerId"] and not self.endpoint.exists(), "Status created an owner")
        else:
            (pid, start), = apps
            self.owner = ExistingOwner(pid, start, expected)
            self.ep = json.loads(self.endpoint.read_bytes())
            self.guard()
            self.epochs.add(self.ep["controllerId"])
            need(self.ep["controllerId"] != intent["controller"], "Controller epoch reused")
            self.login_window()
            status = self.data("status")
            need(status["runtimeRunning"] == vpn, "Reconnect intent")
            if self.login_case in ("O14", "O15"):
                verify_selection(status, self.data("locations", "list")["locations"], vpn)
            if vpn:
                need(status["activeMode"] == "vpn" and status["runtimeId"] != intent["status"]["runtimeId"]
                     and status["activeLocationId"] == status["selectedLocationId"], "Wrong restored connection")
                need(all(generation(p) == tick for p, tick in runtimes), "Restored runtime changed")
                self.login_probe(root / "after-traffic", True)
                self.put("persistent.log", (root / "persistent.log").read_bytes())
                self.offline(self.login_active)
            self.set_registration(False)
            self.call("quit", code="OK")
            until(lambda: self.owner.poll() is not None and not self.endpoint.exists(), "Autostart exit")
            self.owner = None
            if vpn:
                grant(self, remove=True)
        self.login_registration(False)
        (root / "stop").touch(exist_ok=False)
        until((root / "done").exists, "Login fixture did not exit")
        until(lambda: generation(info["pid"]) != info["ticks"], "Login watcher retained")
        for name in ("login.log", "frames"):
            self.put(name, (root / name).read_bytes())
        self.util("ip", "-o", "route", "show", "table", "all")
        self.util("ss", "-lntp")
        if vpn:
            for port in (*traffic.PORTS.values(), traffic.SUBSCRIPTION[1]):
                self.released(port)
        need(not census() and not self.endpoint.exists() and not (self.work / "frontend.port").exists()
             and not self.util("ip", "-o", "link", "show", "type", "tun"), "Login cleanup incomplete")


if __name__ == "__main__":
    need(sys.flags.isolated and sys.dont_write_bytecode and len(sys.argv) == 3 and sys.argv[1] == "--login",
         "Only the login observer is executable")
    watch(Path(sys.argv[2]))
