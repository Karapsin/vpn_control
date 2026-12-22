"""O02 query-created controller and O03 dedicated systemd user service."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from linux_acceptance_desktop_session import need, ticks
from linux_acceptance_runtime_owner import ExistingOwner
from linux_acceptance_tray import census, seat_environment, until

UNIT = "vpn-control-headless.service"


def unit_text(work):
    # Keep the documented service, isolating the state and clearing variables
    # that LightDM may already have imported into the user manager.
    need(
        work.is_absolute() and ".." not in work.parts and all(c not in str(work) for c in '"\\$%\n\r'),
        "Unsafe service path",
    )
    return f"""[Unit]
Description=VPN Control headless controller
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
UnsetEnvironment=DISPLAY WAYLAND_DISPLAY
ExecStart=/opt/vpn-control/bin/vpn-control --state-dir "{work}" serve
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
"""


def check_duplicate(rc, out, err):
    # serve is a launcher entry point and reports adoption on stderr.
    need(rc == 0 and not out and err.strip() == b"VPN Control is already running.", "Duplicate serve result")


def check_reconnect(initial, stats):
    need(
        stats["running"] and stats["successfulStarts"] == initial + 1, "Expected exactly one additional start"
    )


def fresh_endpoint(path, prior):
    # A systemd restart may briefly expose the stopped process's descriptor.
    try:
        record = json.loads(path.read_bytes())
    except FileNotFoundError:
        return None
    return None if record["controllerId"] in prior else record


class OwnerLifecycle:
    def _bind_owner(self, pid, command):
        args = ["--state-dir", self.work]
        expected = [self.exe, *args, command] if command == "serve" else [self.exe, command, *args]
        self.owner = ExistingOwner(pid, ticks(pid), expected)
        variables = (Path("/proc") / str(pid) / "environ").read_bytes().split(b"\0")
        need(
            not any(item.startswith((b"DISPLAY=", b"WAYLAND_DISPLAY=")) for item in variables),
            "Service inherited a display",
        )
        self.ep = until(lambda: fresh_endpoint(self.endpoint, self.epochs), "No new controller")
        self.guard()
        epoch = self.ep["controllerId"]
        self.epochs.add(epoch)
        self.event("bind", dict(pid=pid, epoch=epoch, born=self.owner.start, command=command))
        self.no_runtime()

    def _end_owner(self):
        until(lambda: self.owner.poll() is not None and not self.endpoint.exists(), "Owner exit", 50)
        need(not any(name == "sing-box" for name, _ in census().values()), "Runtime survivor")
        self.owner = None

    def _observe_window(self):
        env = seat_environment(self)
        env.pop("VPN_CONTROL_LINUX_TRAY_BACKEND", None)
        self.frontend = self.start([self.exe, "--state-dir", self.work], env=env)

        def visible():
            need(self.frontend.poll() is None, "Frontend ended")
            p = self.start(
                [
                    "xdotool",
                    "search",
                    "--onlyvisible",
                    "--all",
                    "--pid",
                    self.frontend.pid,
                    "--name",
                    "^VPN Control$",
                ],
                env=env,
            )
            rc, out, _ = self.finish(p)
            need(rc in (0, 1), "Window lookup")
            return out.strip().decode()

        window = until(visible, "No frontend window")
        need(window.isdigit(), "Ambiguous frontend")
        time.sleep(2)
        self.guard()
        need(
            self.finish(self.start(["import", "-window", "root", self.root / "home.png"], env=env))[0] == 0,
            "Seat capture",
        )
        need(self.data("status")["runtimeRunning"], "Missing restored connection")
        return env, window

    def _frontend_ended(self):
        need(self.finish(self.frontend, 30)[0] == 0, "Frontend exit")
        self.frontend = None

    def O02(self):
        self.start_traffic()
        self.boot()
        self.seed("proxy-only")
        self.call("on")
        before = self.generation("proxy", "A")
        initial = self.data("stats")["successfulStarts"]
        self.call("quit")
        need(self.finish(self.owner, 45)[0] == 0, "Owner quit")
        self.owner = None
        for port in before[3]:
            self.released(port)
        for first in (True, False):
            need(not self.endpoint.exists(), "Endpoint retained")
            response = self.call("settings", "show", pin=False)
            need(response["data"]["mode"] == "proxy-only", "Readback")
            (pid,) = [pid for pid, (name, born) in census().items() if name == "vpn-control"]
            self._bind_owner(pid, "--headless-controller")
            need(self.ep["controllerId"] == response["controllerId"], "Query epoch")
            if first:
                self._end_owner()
        self._observe_window()
        restored = self.generation("proxy", "A")
        check_reconnect(initial, self.data("stats"))
        self.offline(restored)
        self.call("quit")
        self._frontend_ended()
        self._end_owner()

    def O03(self):
        self.start_traffic()
        unit = Path.home() / ".config/systemd/user" / UNIT
        env = seat_environment(self)

        def ctl(*args):
            rc, out, _ = self.finish(self.start(["systemctl", "--user", *args], env=env))
            need(rc == 0, "systemctl")
            return out.decode().strip()

        def status(key):
            return ctl("show", UNIT, "--property=" + key, "--value")

        need(status("LoadState") == "not-found" and not os.path.lexists(unit), "Existing user unit")
        unit.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        need(
            unit.parent.resolve() == unit.parent and unit.parent.stat().st_uid == os.getuid(),
            "Unexpected service directory",
        )
        content = unit_text(self.work)
        self.put("unit.ini", content)
        self.put(unit, content)
        ctl("daemon-reload")
        ctl("enable", "--now", UNIT)
        self._bind_owner(int(status("MainPID")), "serve")
        time.sleep(34)
        self.no_runtime()
        check_duplicate(*self.finish(self.cli("serve", pin=False, human=True)))
        self.guard()
        self.seed("proxy-only")
        self.call("on")
        before = self.generation("proxy", "A")
        env, window = self._observe_window()
        close = self.start(["xdotool", "windowactivate", "--sync", window, "key", "alt+F4"], env=env)
        need(self.finish(close)[0] == 0, "Detach")
        self._frontend_ended()
        self.guard()
        after = self.generation("proxy", "A")
        need(
            before[1:] == after[1:] and before[0]["runtimeId"] == after[0]["runtimeId"],
            "Detach replaced the runtime",
        )
        need(int(status("MainPID")) == self.owner.pid, "Service replaced")
        self.offline(after)
        ctl("restart", UNIT)
        until(lambda: self.owner.poll() is not None, "Old owner")
        self._bind_owner(int(status("MainPID")), "serve")
        time.sleep(4)
        self.no_runtime()
        self.call("quit")
        self._end_owner()
        ctl("disable", "--now", UNIT)
        need(unit.read_text() == content and not unit.is_symlink(), "Unit changed")
        unit.unlink()
        ctl("daemon-reload")
        need(status("LoadState") == "not-found" and status("MainPID") == "0", "Unit residue")
