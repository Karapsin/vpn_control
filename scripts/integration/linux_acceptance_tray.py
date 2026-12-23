"""O04–O06. Interactive Linux seat, authentic tray actions and uninterrupted egress."""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading
import time
import zipfile

from linux_acceptance_desktop_session import Unknown, need, sha, ticks
import linux_acceptance_traffic as traffic


def close_managed_window(session, frontend, born, env, xid):
    """Address one ICCCM close request to the admitted seat's managed client."""
    from Xlib import X, Xatom, display, error
    from Xlib.protocol.event import ClientMessage

    # The guest runner sets HOME and clears inherited display credentials.
    need(env["DISPLAY"] == ":0", "Unexpected X display")
    need(os.environ.get("XAUTHORITY", str(Path.home() / ".Xauthority")) == env["XAUTHORITY"],
         "Unexpected X authority")
    with closing(display.Display(env["DISPLAY"])) as server:
        atom = server.intern_atom
        clients = server.screen().root.get_full_property(atom("_NET_CLIENT_LIST"), Xatom.WINDOW)
        need(clients is not None, "No managed windows")
        owned = []
        for wid in clients.value:
            window = server.create_resource_object("window", wid)
            pid = window.get_full_property(atom("_NET_WM_PID"), Xatom.CARDINAL)
            if (pid is not None and list(pid.value) == [frontend.pid]
                    and window.get_attributes().map_state == X.IsViewable):
                owned.append(window)
        need(len(owned) == 1 and owned[0].id == xid and owned[0].get_wm_name() == "VPN Control",
             "Ambiguous or changed frontend window")
        window = owned[0]
        delete = atom("WM_DELETE_WINDOW")
        need(delete in (window.get_wm_protocols() or ()), "No window close protocol")
        message = ClientMessage(window=xid, client_type=atom("WM_PROTOCOLS"),
                                data=(32, [delete, X.CurrentTime, 0, 0, 0]))
        errors = error.CatchError()
        session.guard()
        need(frontend.poll() is None and ticks(frontend.pid) == born, "Frontend changed before close")
        session.event("close-intent", dict(pid=frontend.pid, window=xid, protocol="WM_DELETE_WINDOW"))
        try:
            window.send_event(message, event_mask=X.NoEventMask, propagate=False, onerror=errors)
            server.sync()
        except (OSError, error.ConnectionClosedError) as exc:
            raise Unknown("Window close delivery uncertain") from exc
        if errors.get_error() is not None:
            raise Unknown("Window close delivery failed")


def until(sample, message, seconds=20, *, on_timeout=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = sample()
        if result:
            return result
        time.sleep(.15)
    if on_timeout is not None:
        on_timeout()
    raise AssertionError(message)


def census():
    result = {}
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = comm.read_text().strip()
            if name in ("vpn-control", "sing-box", "trayer"):
                pid = int(comm.parent.name)
                result[pid] = (name, ticks(pid))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return result


def seat_environment(session):
    uid = os.getuid()
    runtime = Path(f"/run/user/{uid}")
    authority = Path.home() / ".Xauthority"
    for path in (authority, runtime, runtime / "bus"):
        need(path.resolve(strict=True) == path and path.stat().st_uid == uid, "Seat ownership")
    need(authority.is_file() and not authority.stat().st_mode & 0o077, "Seat authority")
    need(stat.S_ISSOCK((runtime / "bus").stat().st_mode), "Seat bus")
    seat = session.util("loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value").decode().strip()
    need(seat.isalnum(), "No active graphical login")
    fields = session.util("loginctl", "show-session", seat, "-p", "Active", "-p", "Display",
                          "-p", "Service", "-p", "User", "-p", "Type").decode().splitlines()
    need(dict(line.split("=", 1) for line in fields) == dict(
        Active="yes", Display=":0", Service="lightdm-autologin", User=str(uid), Type="x11"), "Physical seat")
    native = session.request["caseId"] == "O05"
    return dict(os.environ, DISPLAY=":0", XAUTHORITY=str(authority), XDG_RUNTIME_DIR=str(runtime),
                DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(runtime / "bus"),
                XDG_CURRENT_DESKTOP="Unity" if native else "Openbox",
                VPN_CONTROL_LINUX_TRAY_BACKEND="native" if native else "awt")


def grant(session, remove=False):
    tool = session.work / "runtime/tools/sing-box"
    if not remove:
        jar, = Path("/opt/vpn-control/lib/app").glob("desktopApp-*.jar")
        with zipfile.ZipFile(jar) as archive:
            payload = archive.read("bin/linux-amd64/sing-box")
        need(sha(payload) == session.request["runtimeSha256"], "Unexpected installed runtime")
        tool.parent.mkdir(parents=True, exist_ok=True)
        need(tool.parent.resolve() == tool.parent, "Unexpected tools path")
        if not tool.exists():
            with tool.open("xb") as output:
                output.write(payload)
            tool.chmod(0o700)
    info = tool.lstat()
    need(tool.resolve() == tool and stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
         and not info.st_mode & 0o077 and info.st_nlink == 1
         and sha(tool.read_bytes()) == session.request["runtimeSha256"], "Runtime changed")
    cap = b" cap_net_admin,cap_net_raw=ep"
    expected = os.fsencode(tool) + cap
    need(session.util("getcap", tool).strip() == (expected if remove else b""), "Unexpected initial capabilities")
    session.util("sudo", "-n", "setcap", "-r" if remove else "cap_net_admin,cap_net_raw+ep", tool)
    need(tool.stat().st_ino == info.st_ino and session.util("getcap", tool).strip() == (b"" if remove else expected),
         "Runtime capabilities differ")


def verify_samples(probes, egress, frames, mode):
    need(len(probes) == len(frames) and len(frames) > 3, "Incomplete continuous traffic")
    keys = {p["token"] for p in probes}
    need(len(keys) == len(frames), "Repeated request")
    arrivals = [r for r in egress if r.get("path", "").removeprefix("/traffic/") in keys]
    need(len(arrivals) == len(frames), "Unexpected egress count")
    prior = frames[0]["mono"]
    for probe, arrival, frame in zip(probes, arrivals, frames):
        path = "/traffic/" + probe["token"]
        need(probe["success"] is True and probe["mode"] == mode and probe["via"] == arrival["via"] == "A"
             and arrival["method"] == "GET" and arrival["host"] == traffic.HOST and arrival["port"] == traffic.PORT
             and arrival["path"] == path and arrival["sha256"] == sha(f"vpn-control-A {path}\n".encode()),
             "Egress differs")
        need(frame["start"] <= probe["started"] <= arrival["t"] <= probe["t"] <= frame["end"]
             and 0 <= frame["mono"] - prior <= 2_000_000_000, "Traffic gap")
        prior = frame["mono"]


class Stream:
    def __init__(self, session, vpn):
        self.session = s = session
        self.mode = "vpn" if vpn else "proxy"
        self.root = s.scratch / "traffic"
        self.root.mkdir()
        self.server = s.start([sys.executable, "-IB", traffic.__file__, "--directory", self.root, "serve"])
        ready = self.root / "ready.json"
        until(ready.exists, "TLS fixture readiness")
        data = json.loads(ready.read_bytes())
        need(data["boot"] == s.request["bootId"] and data["pid"] == self.server.pid
             and int(data["start"]) == ticks(self.server.pid), "Unexpected traffic server")
        store = self.root / "trust.p12"
        s.util("keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", self.root / "traffic.crt",
               "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
        s.owner_env["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={store} "
                                           "-Djavax.net.ssl.trustStorePassword=fixtureonly")
        self.frames = []
        self.stop = threading.Event()
        self.error = None

    def start(self):
        s = self.session
        s.record_runtime()
        actors = census()
        self.runtime, = [pid for pid, (name, _) in actors.items() if name == "sing-box"]
        self.expected = {s.owner.pid: actors[s.owner.pid], self.runtime: actors[self.runtime]}
        self.thread = threading.Thread(target=self.run)
        self.thread.start()
        until(lambda: self.frames or self.error, "Traffic did not begin")
        self.guard()

    def guard(self):
        if self.error:
            raise self.error
        self.session.guard()
        need(self.server.poll() is None, "Lost TLS fixture")

    def run(self):
        s = self.session
        try:
            while not self.stop.is_set():
                frame = dict(start=time.time_ns(), mono=time.monotonic_ns())
                self.guard()
                actors = census()
                need(all(actors.get(pid) == owner for pid, owner in self.expected.items()), "Process replacement")
                if self.mode == "vpn":
                    link = Path("/sys/class/net/vpn-control")
                    frame.update(index=int((link / "ifindex").read_text()),
                                 rx=int((link / "statistics/rx_bytes").read_text()),
                                 tx=int((link / "statistics/tx_bytes").read_text()))
                    if self.frames:
                        need(frame["index"] == self.frames[0]["index"], "Replaced TUN")
                traffic.probe(self.root, self.mode, "A", s.work)
                frame.update(end=time.time_ns(), actors=actors)
                s.event("sample", frame)
                self.frames.append(frame)
                self.stop.wait(.35)
        except BaseException as error:
            self.error = error

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=10)
        need(not self.thread.is_alive(), "Unsettled probe")
        self.guard()
        if self.mode == "vpn":
            need(all(self.frames[0][k] < self.frames[-1][k] for k in ("rx", "tx")), "No TUN traffic")
        rows = []
        for name in ("probes.jsonl", "traffic.jsonl"):
            data = (self.root / name).read_bytes()
            self.session.put(name, data)
            rows.append(list(map(json.loads, data.splitlines())))
        verify_samples(*rows, self.frames, self.mode)

    def close(self):
        (self.root / "stop").touch(exist_ok=False)
        need(self.session.finish(self.server, 15)[0] == 0, "TLS fixture exit")


def crash_target(proc, pid, born, expected):
    need(proc.stat().st_uid == os.getuid() and ticks(pid) == born
         and (proc / "cmdline").read_bytes().split(b"\0") == [*map(os.fsencode, expected), b""],
         "Unexpected crash target")


class Seat:
    def __init__(self, session):
        from Xlib import display
        self.session = session
        self.native = session.request["caseId"] == "O05"
        self.env = seat_environment(session)
        self.sni = [sys.executable, "-IB", Path(__file__).with_name("linux_acceptance_sni.py")]
        os.environ["XAUTHORITY"] = self.env["XAUTHORITY"]
        self.x = display.Display(":0")
        self.root = self.x.screen().root
        session.event("seat", dict(display=self.env["DISPLAY"], desktop=self.env["XDG_CURRENT_DESKTOP"],
                                   backend=self.env["VPN_CONTROL_LINUX_TRAY_BACKEND"],
                                   width=self.x.screen().width_in_pixels, height=self.x.screen().height_in_pixels))
        self.atom = self.x.intern_atom("_NET_SYSTEM_TRAY_S0")
        need(not self.owner() and not census(), "Busy desktop")
        self.command(*self.sni, "absent")
        self.host = None
        self.front = None
        self.launcher = [session.exe, "--state-dir", session.work]

    def owner(self):
        return getattr(self.x.get_selection_owner(self.atom), "id", None)

    def command(self, *args):
        s = self.session
        code, out, _ = s.finish(s.start(args, env=self.env), 15)
        need(code == 0, str(args[0]) + " failed")
        return out.decode().strip()

    def start_host(self):
        args = [*self.sni, "watch"] if self.native else [
            "trayer", "--edge", "top", "--align", "right", "--widthtype", "request", "--height", "28"]
        self.host = self.session.start(args, env=self.env)
        self.host_start = ticks(self.host.pid)
        self.selection = until((self.session.root / "watching").exists if self.native else self.owner,
                               "Tray host did not start")
        need(self.host.poll() is None, "Tray host exited")

    def withdraw(self):
        host = self.host
        need(host.poll() is None and ticks(host.pid) == self.host_start, "Tray host lost")
        self.session.event("withdraw", dict(pid=host.pid, start=self.host_start))
        host.terminate()
        need(self.session.finish(host, 10)[0] in (0, -signal.SIGTERM), "Tray host exit")
        self.host = None
        self.command(*self.sni, "absent")
        need(not self.owner(), "Replacement tray")

    def windows(self):
        from Xlib import X, error

        def prop(node, name):
            item = node.get_full_property(self.x.intern_atom(name), X.AnyPropertyType)
            return [] if item is None else list(map(int, item.value))

        clients = set(prop(self.root, "_NET_CLIENT_LIST"))
        visible, icons = [], []
        todo = [self.root]
        while todo:
            node = todo.pop()
            try:
                todo.extend(node.query_tree().children)
                if not self.front or prop(node, "_NET_WM_PID") != [self.front.pid]:
                    continue
                if node.get_attributes().map_state != X.IsViewable:
                    continue
                if node.id in clients and node.get_wm_name() == "VPN Control":
                    visible.append(node.id)
                if prop(node, "_XEMBED_INFO"):
                    icons.append(node.id)
            except error.BadWindow:
                continue
        return visible, icons

    def observe(self, label, visible):
        s = self.session
        s.guard()
        expected = {s.owner.pid, self.stream.runtime}
        if self.front:
            expected.add(self.front.pid)
        if self.host and not self.native:
            expected.add(self.host.pid)

        last = dict(label=label, visible=visible)

        def sample():
            self.stream.guard()
            if self.host:
                need(self.host.poll() is None and ticks(self.host.pid) == self.host_start, "Tray host lost")
            if self.front:
                need(self.front.poll() is None and ticks(self.front.pid) == self.born, "Frontend lost")
            windows, icons = self.windows()
            actors = census()
            registered = (s.root / "registrations.jsonl").exists() if self.native else None
            host = self.owner()
            last.update(windows=windows, icons=icons, processes=actors, host=host, registered=registered)
            if set(actors) != expected or len(windows) != int(visible):
                return None
            if self.host and self.native and not registered:
                return None
            xembed = self.host and not self.native
            if host != (self.selection if xembed else None) or len(icons) != int(bool(xembed and self.front)):
                return None
            return dict(windows=windows, icons=icons, host=host, processes=actors)

        row = until(sample, "Tray state differs at " + label, on_timeout=lambda: s.event("tray-timeout", last))
        # Registration precedes GTK's asynchronous host confirmation. Observe
        # a second time across the poll interval before submitting GUI input.
        time.sleep(.9)
        need(sample() == row, "Unstable tray state at " + label)
        s.event(label, row)
        self.command("import", "-window", "root", s.root / (label + ".png"))
        data = s.data("status")
        need(data["runtimeRunning"] and (data["runtimeId"], data["runtimeStartedAt"]) == self.identity,
             "Runtime identity differs")
        return row

    def launch(self, label):
        self.session.guard()
        self.front = self.session.start(self.launcher, env=self.env)
        self.born = ticks(self.front.pid)
        self.wid, = self.observe(label, True)["windows"]

    def close_window(self):
        need(self.windows()[0] == [self.wid], "Unexpected target window")
        close_managed_window(self.session, self.front, self.born, self.env, self.wid)

    def restore(self, closed):
        if self.native:
            self.command(*self.sni, "activate", self.front.pid, self.host.pid)
        else:
            icon, = closed["icons"]
            self.command("xdotool", "mousemove", "--window", icon, 9, 9, "sleep", ".3", "click", 3, "sleep", ".55")
            self.command("import", "-window", "root", self.session.root / "popup.png")
            menu = self.command("xdotool", "search", "--onlyvisible", "--name", "^vpn-control-tray-menu$")
            need(menu.isdigit(), "Ambiguous tray menu")
            self.command("xdotool", "mousemove", "--window", menu, 60, 27, "sleep", ".3",
                         "mousedown", 1, "sleep", ".2", "mouseup", 1)
        need(self.observe("restored", True)["windows"] == [self.wid], "Tray restored different window")

    def crash(self):
        s = self.session
        s.guard()
        pid = self.front.pid
        need(self.front.poll() is None and pid not in (s.owner.pid, self.stream.runtime), "Unexpected frontend")
        handle = os.pidfd_open(pid)
        try:
            crash_target(Path("/proc") / str(pid), pid, self.born, self.launcher)
            need(self.windows()[0] == [self.wid], "Frontend lost visible ownership")
            s.event("crash", dict(pid=pid, born=self.born, window=self.wid))
            signal.pidfd_send_signal(handle, signal.SIGKILL)
        finally:
            os.close(handle)
        need(s.finish(self.front, 10)[0] == -signal.SIGKILL, "Unexpected frontend exit")
        self.front = None
        self.withdraw()
        self.observe("crashed", False)
        deadline = time.monotonic() + 16
        while time.monotonic() < deadline:
            self.stream.guard()
            need(not Path(f"/proc/{pid}").exists(), "Frontend reappeared")
            time.sleep(.15)
        self.observe("expired", False)

    def detach(self, label):
        self.close_window()
        need(self.session.finish(self.front, 15)[0] == 0, "Frontend did not detach")
        self.front = None
        self.observe(label, False)

    def transitions(self):
        s = self.session
        self.observe("connected", False)
        self.start_host()
        self.launch("attached")
        s.call("gui", "hide")
        self.observe("hidden", False)
        self.command(*self.launcher)
        need(self.observe("activated", True)["windows"] == [self.wid], "Second launch replaced GUI")
        s.call("gui", "hide")
        self.observe("hidden-again", False)
        s.call("gui", "show")
        self.observe("shown", True)
        self.close_window()
        self.restore(self.observe("closed", False))
        if self.native:
            self.close_window()
            self.observe("rehidden", False)
            self.withdraw()
            until(lambda: self.front.poll() is not None or self.windows()[0],
                  "Hidden frontend after watcher withdrawal")
            if self.front.poll() is not None:
                need(s.finish(self.front, 10)[0] == 0, "Unclean watcher-loss exit")
                self.front = None
                self.observe("watcher-exit", False)
            else:
                self.observe("watcher-lost", True)
                self.detach("detached")
        else:
            self.crash()
            self.launch("without-tray")
            self.detach("detached")
            self.launch("reopened")
            self.detach("detached-again")


def exercise(session):
    """Invoked only by the sealed Ubuntu driver after package admission."""
    s = session
    need(s.request["caseId"] in ("O04", "O05", "O06") and s.request["route"] in ("direct", "mcp"), "Wrong route")
    need(s.util("systemd-detect-virt", "--vm").strip() == b"kvm", "Expected KVM")
    need(not s.util("ip", "-o", "link", "show", "type", "tun"), "Existing tunnel")
    seat = Seat(s)
    vpn = s.request["caseId"] == "O06"
    seat.stream = Stream(s, vpn)
    s.boot()
    need(s.data("status")["runtimeRunning"] is False, "Unexpected automatic connection")
    s.call("settings", "set", "validation.test-url", traffic.URL)
    s.call("routing", "set", "ignore-rules", "true")
    s.call("source", "set", "current-locations")
    s.call("locations", "add", "--input", s.put("location.txt", "socks://127.0.0.1:28081#A\n"))
    mode = "vpn" if vpn else "proxy-only"
    s.call("settings", "set", "mode", mode)
    s.call("locations", "select", "A")
    if vpn:
        grant(s)
    s.call("on", code="OK")
    data = s.data("status")
    need(data["runtimeRunning"] and data["activeMode"] == mode, "Connection mode")
    seat.identity = (data["runtimeId"], data["runtimeStartedAt"])
    seat.stream.start()
    try:
        seat.transitions()
    finally:
        seat.stream.finish()
    s.call("off", code="OK")
    s.close()
    need(not census() and not s.util("ip", "-o", "link", "show", "type", "tun"), "Runtime remains")
    if vpn:
        grant(s, remove=True)
    seat.stream.close()
    seat.x.close()
