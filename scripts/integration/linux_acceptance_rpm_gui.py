"""Private Fedora X11 desktop and single-use graphical authorization."""
from __future__ import annotations

import os
import secrets
import subprocess as sp
import time

import linux_fixture_auth as auth


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Desktop:
    def __init__(self, guest):
        self.guest = guest
        self.env = guest.env
        self.auth = guest.root / "xauth"
        self.auth.touch(mode=0o600, exist_ok=False)
        self.actors = []
        number = next(i for i in range(73, 92) if not os.path.lexists(f"/tmp/.X11-unix/X{i}")
                      and not os.path.lexists(f"/tmp/.X{i}-lock"))
        display = f":{number}"
        sp.run(["xauth", "-f", self.auth, "-q"], check=True,
               input=f"add {display} . {secrets.token_hex(16)}\n".encode())
        self.env.update(DISPLAY=display, XAUTHORITY=str(self.auth), XDG_SESSION_TYPE="x11",
                        LANG="C.UTF-8", SKIKO_RENDER_API="SOFTWARE")
        self.start("xserver", "Xvfb", display, "-screen", "0", "1280x800x24", "-auth", self.auth,
                   "-nolisten", "tcp", "-noreset")
        time.sleep(1)
        guest.run("display", ["xdpyinfo"], self.env)
        self.start("wm", "openbox", "--sm-disable")
        if guest.case in ("I06", "I12"):
            self.agent = self.start("agent", "/usr/libexec/polkit-mate-authentication-agent-1")
        time.sleep(2)
        require(all(p.poll() is None for p in self.actors), "Desktop actor failed")

    def start(self, name, *args):
        process, _, _ = self.guest.spawn(name, args, self.env, start_new_session=True)
        self.actors.append(process)
        return process

    def x(self, *args):
        return self.guest.run("window", ["xdotool", *args], self.env)[1].decode().strip()

    def capture(self):
        self.guest.run("screenshot", ["magick", "import", "-window", "root", "png:-"], self.env)

    def window(self, gui):
        def active(field):
            # Openbox may not yet have a _NET_ACTIVE_WINDOW. Only the
            # readiness probe can tolerate that condition.
            code, text = self.guest.run("window", ["xdotool", "getactivewindow", field], self.env, ok=(0, 1))
            return text.decode().strip() if code == 0 else None

        for _ in range(60):
            if active("getwindowname") == "VPN Control" and active("getwindowpid") == str(gui.pid):
                break
            time.sleep(.25)
        else:
            raise RuntimeError("Expected installed frontend missing")
        time.sleep(2)
        self.capture()

    def click(self, x, y):
        self.x("mousemove", str(x), str(y), "click", "1")
        time.sleep(.7)
        self.capture()

    def prompt(self):
        require(self.agent.poll() is None and self.x("getactivewindow", "getwindowpid") == str(self.agent.pid)
                and self.x("getactivewindow", "getwindowname") == "Authenticate", "Wrong authorization prompt")

    def install(self, gui, controller, credential):
        g = self.guest
        self.window(gui)
        self.click(781, 119)
        self.click(565, 544)
        for _ in range(90):
            data = g.ok("updates", "status")["data"]
            if data["phase"] == "ready":
                break
            require(data["phase"] != "failed", "Graphical download failed")
            time.sleep(.5)
        require(data["phase"] == "ready" and data["compatible"] is True
                and data["availableVersion"] == g.receipt["builds"][1]["version"], "GUI update not ready")
        g.check_private(downloaded=True)
        self.capture()
        self.click(569, 455)
        for _ in range(50):
            if self.x("getactivewindow", "getwindowname") == "Authenticate":
                break
            time.sleep(.1)
        self.prompt()
        self.capture()
        row, = g.ok("updates", "status")["data"]["installations"]
        require(row["originControllerId"] == controller and not row["final"], "Unexpected pending job")
        g.event("prompt", installation=row, agent=self.agent.pid)
        if g.case == "I06":
            self.prompt()
            self.click(679, 553)
        else:
            g.probe("vpn" if g.case == "I03" else "proxy")
            directory, correlation, _, purpose = credential
            self.prompt()
            password = auth.read_credential_after_prompt(credential_dir=directory, correlation=correlation,
                                                         purpose=purpose, prompt_confirmed=True)
            try:
                sp.run(["xdotool", "type", "--delay", "12", "--file", "-"], env=self.env,
                       input=password.encode(), check=True)
            finally:
                del password
            self.prompt()
            self.x("key", "Return")
        return dict(controllerId=controller, requestId=row["originRequestId"], operationId=row["operationId"],
                    data=dict(jobId=row["jobId"]))

    def close(self):
        for process in reversed(self.actors):
            if process.poll() is None:
                process.terminate()
            self.guest.event("desktop-exit", pid=process.pid, exit=process.wait(timeout=15))
        self.auth.unlink()
