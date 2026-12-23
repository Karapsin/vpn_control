"""Arch i3, XEmbed, private traffic, and paired boot assertions."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import sys
import threading
import time


def need(value, message):
    if not value:
        raise ValueError(message)


def until(fn, reason, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.2)
    raise RuntimeError(reason)


def processes(name):
    result = {}
    for entry in Path("/proc").glob("[0-9]*/comm"):
        try:
            if entry.read_text().strip() != name:
                continue
            pid = int(entry.parent.name)
            fields = (entry.parent / "stat").read_text().rsplit(")", 1)[1].split()
            if fields[0] == "Z":
                continue
            result[pid] = {"start": int(fields[19]), "args": (entry.parent / "cmdline").read_bytes().decode().split("\0")}
        except FileNotFoundError:
            continue
    return result


class Desktop:
    def __init__(self, guest):
        from Xlib import display
        self.guest = guest
        self.display = display.Display()
        self.root = self.display.screen().root
        screen = self.display.screen()
        need((screen.width_in_pixels, screen.height_in_pixels) == (1280, 800), "Unexpected Arch display")
        need(len(processes("i3")) == len(processes("i3bar")) == 1, "Expected one i3 session")
        guest.run("i3-msg", "-t", "get_outputs")
        self.selector = self.display.intern_atom("_NET_SYSTEM_TRAY_S0")
        self.owner = until(self.selection, "No i3 tray")
        self.controller = self.runtime = None
        self.frontend = None
        self.expected_pid = None

    def selection(self):
        return getattr(self.display.get_selection_owner(self.selector), "id", None)

    def prop(self, node, name):
        from Xlib import X
        value = node.get_full_property(self.display.intern_atom(name), X.AnyPropertyType)
        return [] if value is None else list(map(int, value.value))

    def windows(self, pid):
        from Xlib import X, error
        clients = set(self.prop(self.root, "_NET_CLIENT_LIST"))
        pending = [self.root]
        icons, visible = [], []
        while pending:
            node = pending.pop()
            try:
                pending.extend(node.query_tree().children)
                if node.get_attributes().map_state != X.IsViewable:
                    continue
                if self.prop(node, "_NET_WM_PID") != [pid]:
                    continue
                geom = node.get_geometry()
                if node.id in clients and geom.width >= 500 and geom.height >= 300:
                    visible.append(node.id)
                embed = self.prop(node, "_XEMBED_INFO")
                if embed and len(embed) == 2 and embed[1] & 1:
                    icons.append([node.id, geom.width, geom.height])
            except error.BadWindow:
                continue
        return visible, icons

    def observe(self, name, *, visible, tray, attached=True):
        pid = self.expected_pid
        def sample():
            windows, icons = self.windows(pid) if pid else ([], [])
            actors = processes("vpn-control")
            if len(actors) != (2 if attached else 1) or (pid in actors) != attached:
                return None
            if bool(self.selection()) != tray or len(windows) != int(visible):
                return None
            if len(icons) != int(tray and attached):
                return None
            if attached and tray and self.selection() != self.owner:
                return None
            return dict(windows=windows, icons=icons, processes=actors, owner=self.selection(),
                        monotonicNs=time.monotonic_ns(), runtime=processes("sing-box"))
        row = until(sample, "Arch GUI state differs at " + name)
        self.guest.log(name + "-x11", row)
        self.guest.run("magick", "import", "-window", "root", self.guest.root / (name + ".png"))
        status = self.guest.cli("status", controller=self.controller)
        need(status["data"]["runtimeId"] == self.runtime and status["data"]["runtimeRunning"] == bool(self.runtime),
             "Arch runtime changed during GUI observation")
        if self.runtime:
            need(row["runtime"] == self.runtime_process, "Arch proxy process changed")
        return row

    def open(self, name, tray=True):
        self.frontend = self.guest.spawn(name, "/usr/local/bin/vpn-control", "--state-dir", self.guest.workspace,
                                         env=self.guest.environment)
        self.expected_pid = self.frontend.pid
        row = self.observe(name, visible=True, tray=tray)
        need(self.frontend.poll() is None, "Arch frontend exited")
        return row["windows"][0]

    def menu(self, icon, *, show):
        # The top two entries are Show and Hide. Verify the actual mapped
        # popup before sending a click, never click the connection controls.
        ident, width, height = icon
        need(5 < width < 100 and 5 < height < 100, "Arch tray geometry differs")
        self.guest.run("xdotool", "mousemove", "--window", str(ident), str(width // 2), str(height // 2),
                       "sleep", ".3", "click", "3", "sleep", ".5")
        matches = self.guest.run("xdotool", "search", "--onlyvisible", "--name", "^vpn-control-tray-menu$")
        menu, = matches.splitlines()
        window = self.display.create_resource_object("window", int(menu))
        geom = window.get_geometry()
        need(self.prop(window, "_NET_WM_PID") == [self.expected_pid] and geom.width >= 140 and geom.height >= 175,
             "Unproven Arch tray popup")
        self.guest.run("xdotool", "mousemove", "--window", menu, "60", "27" if show else "66",
                       "sleep", ".3", "mousedown", "1", "sleep", ".2", "mouseup", "1")

    def smoke(self):
        self.open("gui")
        self.guest.cli("settings", "show", "language", controller=self.controller)
        row = self.observe("smoke-visible", visible=True, tray=True)
        self.menu(row["icons"][0], show=False)
        hidden = self.observe("smoke-hidden", visible=False, tray=True)
        self.menu(hidden["icons"][0], show=True)
        self.observe("smoke-shown", visible=True, tray=True)
        self.guest.observations.update(gui=True, tray=True)

    def exercise(self):
        g = self.guest
        window = self.open("first")
        g.cli("gui", "hide", controller=self.controller)
        self.observe("hidden", visible=False, tray=True)
        g.run("/usr/local/bin/vpn-control", "--state-dir", g.workspace, env=g.environment, mutates=True)
        second = self.observe("second", visible=True, tray=True)
        need(second["windows"] == [window], "Duplicate Arch launch changed frontend")
        g.cli("gui", "hide", controller=self.controller)
        self.observe("hide-again", visible=False, tray=True)
        g.cli("gui", "show", controller=self.controller)
        self.observe("shown", visible=True, tray=True)
        g.run("xdotool", "windowquit", str(window))
        row = self.observe("closed", visible=False, tray=True)
        self.menu(row["icons"][0], show=True)
        self.observe("restored", visible=True, tray=True)
        path = Path.home() / ".config/i3/config"
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1,
             "Unexpected i3 configuration")
        original = path.read_bytes()
        need(original.count(b"tray_output primary") == 1, "Missing dedicated Arch tray")
        disabled = original.replace(b"tray_output primary", b"tray_output none")
        (g.root / "original.i3").write_bytes(original)
        (g.root / "disabled.i3").write_bytes(disabled)
        g.run("i3", "-C", "-c", g.root / "disabled.i3")
        path.write_bytes(disabled)
        try:
            g.run("i3-msg", "reload")
            time.sleep(4)
            self.observe("no-tray", visible=True, tray=False)
            g.cli("gui", "hide", controller=self.controller, code="UNSUPPORTED")
            self.observe("refused", visible=True, tray=False)
            g.run("xdotool", "windowquit", str(window))
            need(self.frontend.wait(timeout=20) == 0, "Arch window did not detach")
            self.observe("detached", visible=False, tray=False, attached=False)
            reopened = self.open("reopened", tray=False)
            g.run("xdotool", "windowquit", str(reopened))
            need(self.frontend.wait(timeout=20) == 0, "Arch reopened window did not detach")
            self.observe("detached-again", visible=False, tray=False, attached=False)
        finally:
            check_i3 = path.lstat()
            need((check_i3.st_dev, check_i3.st_ino) == (info.st_dev, info.st_ino)
                 and path.read_bytes() == disabled, "Arch i3 configuration changed")
            path.write_bytes(original)
            g.run("i3-msg", "reload")
        until(self.selection, "i3 tray not restored")
        g.observations.update(activation=True, tray=True, detach=True, reopen=True, refusedHide=True)


class Traffic:
    def __init__(self, guest):
        self.guest = guest
        self.root = guest.work / "traffic"
        self.root.mkdir()
        self.args = [sys.executable, "-IB", guest.scripts / "integration/linux_acceptance_traffic.py",
                     "--directory", self.root]
        self.server = guest.spawn("traffic", *self.args, "serve")
        until(lambda: (self.root / "ready.json").exists() or self.server.poll() is not None,
              "Traffic service not ready")
        ready = json.loads((self.root / "ready.json").read_text())
        need(ready["pid"] == self.server.pid and ready["boot"] == guest.request["bootId"]
             and ready["socks"]["A"] == 28081 and ready["url"] == "https://198.51.100.42:28443/traffic",
             "Traffic service identity differs")
        guest.run(*self.args, "self", "A")
        store = self.root / "trust.jks"
        guest.run("keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", self.root / "traffic.crt",
                  "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
        guest.headless["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={store} "
                                               "-Djavax.net.ssl.trustStorePassword=fixtureonly")

    def configure(self, controller):
        g = self.guest
        g.cli("settings", "set", "validation.test-url", "https://198.51.100.42:28443/traffic", controller=controller)
        g.cli("routing", "set", "ignore-rules", "true", controller=controller)
        g.cli("source", "set", "current-locations", controller=controller)
        location = g.work / "location.txt"
        location.write_text("socks://127.0.0.1:28081#A\n")
        g.cli("locations", "add", "--input", location, controller=controller)
        g.cli("locations", "select", "A", controller=controller)

    def probe_args(self, mode):
        action = {"proxy": "arch-proxy", "vpn": "vpn"}[mode]
        return [*self.args, action, "A", self.guest.workspace]

    def stream(self, desktop):
        stop = threading.Event()
        rows = []
        def probe():
            while not stop.is_set():
                start = time.monotonic_ns()
                try:
                    result = sp.run(self.probe_args("proxy"),
                                    capture_output=True, timeout=10, text=True)
                    row = dict(start=start, end=time.monotonic_ns(), exit=result.returncode,
                               stdout=result.stdout, stderr=result.stderr)
                except (OSError, sp.TimeoutExpired) as error:
                    row = dict(start=start, end=time.monotonic_ns(), exit=None, error=type(error).__name__)
                rows.append(row)
                stop.wait(.35)
        worker = threading.Thread(target=probe, daemon=True)
        worker.start()
        try:
            until(lambda: rows, "No Arch traffic")
            desktop.exercise()
            time.sleep(1)
        finally:
            stop.set()
            worker.join(timeout=12)
            self.guest.log("stream", rows)
        need(not worker.is_alive() and len(rows) >= 10 and all(row["exit"] == 0 for row in rows)
             and all(b["start"] - a["end"] < 2_000_000_000 for a, b in zip(rows, rows[1:])),
             "Interrupted Arch traffic stream")
        self.guest.observations["continuousTraffic"] = True

    def measure(self, desktop, mode, lifecycle):
        g = self.guest
        cid = desktop.controller
        g.cli("settings", "set", "mode", "proxy-only" if mode == "proxy" else "vpn", controller=cid)
        g.cli("on", controller=cid)
        state = g.cli("status", controller=cid)["data"]
        need(state["runtimeRunning"] and state["activeLocationId"] == state["selectedLocationId"]
             and state["activeMode"] == ("proxy-only" if mode == "proxy" else "vpn"), "Unexpected Arch connection")
        desktop.runtime, desktop.runtime_process = state["runtimeId"], processes("sing-box")
        need(len(desktop.runtime_process) == 1 and desktop.runtime, "Unexpected Arch runtime count")
        g.log(mode + "-process", desktop.runtime_process)
        g.run("ip", "-s", "link")
        if lifecycle:
            self.stream(desktop)
        else:
            g.run(*self.probe_args(mode))
            g.observations["proxyTraffic" if mode == "proxy" else "tunTraffic"] = True
        g.run("ip", "-s", "link")
        need(g.cli("status", controller=cid)["data"]["runtimeId"] == desktop.runtime, "Arch runtime changed")
        g.cli("off", controller=cid)
        until(lambda: not processes("sing-box"), "Arch runtime survived OFF")
        need(not g.run("ip", "-o", "link", "show", "type", "tun").strip(), "Arch tunnel survived OFF")
        need(g.cli("status", controller=cid)["data"]["runtimeRunning"] is False, "Arch OFF not observed")
        desktop.runtime = None

    def finish(self):
        (self.root / "stop").touch(exist_ok=False)
        need(self.server.wait(timeout=15) == 0, "Arch traffic fixture did not stop")
        for name in ("traffic.jsonl", "probes.jsonl", "ready.json"):
            shutil.copyfile(self.root / name, self.guest.root / ("traffic-" + name))
        paths = {r.get("path") for r in map(json.loads, (self.root / "traffic.jsonl").read_text().splitlines())
                 if r.get("via") == "A"}
        probes = list(map(json.loads, (self.root / "probes.jsonl").read_text().splitlines()))
        need(probes and all(r["success"] and r["via"] == "A" and "/traffic/" + r["token"] in paths
                            for r in probes), "Unmatched private Arch traffic probe")


def exercise(guest, *, lifecycle):
    if lifecycle:
        guest.workspace = guest.work / "custom 東京 workspace"
        guest.workspace.mkdir(mode=0o700)
        for env in (guest.environment, guest.headless):
            env["VPN_CONTROL_STATE_DIR"] = str(guest.workspace)
    desktop = Desktop(guest)
    if not lifecycle:
        need("vpn-control" in guest.run("/usr/local/bin/vpn-control", "--help", env=guest.headless),
             "Arch installed help unavailable")
        process = guest.owner("headless")
        baseline = guest.cli("status")
        cid = baseline["controllerId"]
        need(not baseline["data"]["runtimeRunning"], "Arch unexpected startup connection")
        if guest.case == "I13":
            guest.cli("settings", "set", "language", "de", controller=cid)
            guest.cli("settings", "set", "validation.batch-size", "9", controller=cid)
        need(guest.cli("settings", "show", "language", controller=cid)["data"]["language"] == "de"
             and guest.cli("settings", "show", "validation.batch-size", controller=cid)["data"]["validation.batch-size"] == 9,
             "Arch settings did not persist")
        guest.close(cid, process)
        guest.observations["headless"] = True
    traffic = Traffic(guest)
    process = guest.owner("traffic-owner")
    status = guest.cli("status")
    need(not status["data"]["runtimeRunning"], "Arch connection unexpectedly restored")
    desktop.controller = status["controllerId"]
    guest.observations.setdefault("controllerId", desktop.controller)
    if not lifecycle:
        desktop.smoke()
        title = guest.run("xdotool", "search", "--all", "--onlyvisible", "--pid", str(desktop.expected_pid),
                          "--name", "^VPN-Steuerung$")
        need(title.strip(), "Arch GUI did not restore German language")
    traffic.configure(desktop.controller)
    traffic.measure(desktop, "proxy", lifecycle)
    if not lifecycle:
        traffic.measure(desktop, "vpn", False)
    traffic.finish()
    guest.close(desktop.controller, process)
    if desktop.frontend and not lifecycle:
        need(desktop.frontend.wait(timeout=20) == 0, "Arch GUI remained attached")


def autostart(guest):
    desktop = Desktop(guest)
    conf = Path.home() / ".config/i3/config"
    entry = Path.home() / ".config/autostart/vpn-control.desktop"
    log = Path.home() / ".vpn-control-desktop/autostart.log"
    marker = "# VPN Control autostart: "
    if guest.phase == "before-reboot":
        need(not os.path.lexists(entry) and marker not in conf.read_text(), "Pre-existing Arch autostart")
        (guest.root / "before.i3").write_bytes(conf.read_bytes())
        guest.log("log-offset", {"offset": log.stat().st_size if log.exists() else 0})
        response = guest.cli("settings", "set", "autostart", "true", graphical=True)
        cid = response["controllerId"]
        need(response["data"]["autostart"] is True, "Arch autostart not enabled")
        guest.run("desktop-file-validate", entry)
        guest.run("i3", "-C", "-c", conf)
        text = conf.read_text()
        need(text.count(marker + "begin") == text.count(marker + "end") == 1
             and text.startswith((guest.root / "before.i3").read_text().rstrip())
             and all("--autostart" in value and str(guest.workspace) in value and "/usr/local/bin/vpn-control" in value
                     for value in (text, entry.read_text())), "Arch startup registration differs")
        shutil.copyfile(conf, guest.root / "enabled.i3")
        shutil.copyfile(entry, guest.root / "enabled.desktop")
        guest.close(cid)
        guest.observations.update(controllerId=cid, xdg=True, i3=True, unrelatedPreserved=True)
        return

    prior = guest.root.parent / "before-reboot"
    need(conf.read_bytes() == (prior / "enabled.i3").read_bytes()
         and entry.read_bytes() == (prior / "enabled.desktop").read_bytes(), "Startup registration changed")
    until(lambda: (guest.workspace / "activation.port").is_file(), "Arch autostart did not activate")
    offset = json.loads((prior / "log-offset.json").read_text())["offset"]
    tail = log.read_bytes()[offset:].decode()
    (guest.root / "autostart.log").write_text(tail)
    need(tail.count("started app pid=") == 1, "Arch autostart did not run exactly once")
    pid = int(tail.split("started app pid=")[1].split()[0])
    proc = processes("vpn-control")
    need(pid in proc and "--autostart" in proc[pid]["args"] and str(guest.workspace) in proc[pid]["args"],
         "Unexpected autostart frontend")
    desktop.expected_pid = pid
    desktop.controller = guest.cli("status")["controllerId"]
    state = desktop.observe("started", visible=False, tray=True)
    desktop.menu(state["icons"][0], show=True)
    desktop.observe("restored", visible=True, tray=True)
    disabled = guest.cli("settings", "set", "autostart", "false", controller=desktop.controller, graphical=True)
    need(disabled["data"]["autostart"] is False and not os.path.lexists(entry)
         and conf.read_bytes() == (prior / "before.i3").read_bytes(), "Arch registration cleanup differs")
    shutil.copyfile(conf, guest.root / "disabled.i3")
    guest.close(desktop.controller)
    until(lambda: not processes("vpn-control"), "Arch postboot owner remained")
    guest.observations.update(controllerId=desktop.controller, oneLaunch=True, tray=True,
                              removed=True, unrelatedPreserved=True)
