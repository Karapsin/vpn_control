"""Private Fedora X11 desktop and single-use graphical authorization."""
from __future__ import annotations

import os
import secrets
import struct
import subprocess as sp
import time

import linux_fixture_auth as auth


def require(ok, message):
    if not ok:
        raise ValueError(message)


def update_pixels(rgb):
    """400x260 update crop from 1280x800 Openbox, English, scale 1."""
    require(len(rgb) == 400 * 260 * 3, "Incomplete update crop")

    def count(x, y, w, h, matches):
        start = ((y - 225) * 400 + x - 244) * 3
        return sum(matches(*rgb[i:i + 3]) for row in range(start, start + h * 1200, 1200)
                   for i in range(row, row + w * 3, 3))

    return count


def light(r, g, b):
    return min(r, g, b) > 170


def accent(r, g, b):
    return 106 < r < 170 and g > 150 and b > 190


def blue(r, g, b):
    return r < 60 and 55 < g < 110 and b > 114


def download_visible(rgb):
    count = update_pixels(rgb)
    # Early progress only. Both the leading fill and remaining track must
    # be present, with the transferred amount and an unmasked Cancel label.
    return (800 <= count(248, 231, 232, 29, light) <= 1600
            and count(248, 302, 200, 21, lambda r, g, b: 60 < r < 90 and 100 < g < 150 and b > 200) >= 20
            and count(450, 302, 180, 21, lambda r, g, b: r < 25 and 40 < g < 55 and 65 < b < 85) >= 670
            and 180 <= count(248, 320, 240, 35, light) <= 520
            and 90 <= count(558, 444, 63, 24, accent) <= 195
            and count(558, 444, 63, 24, blue) < 20)


def home_visible(rgb):
    count = update_pixels(rgb)
    # Unobstructed Home text and full-width blue action, including the
    # right side normally obscured by the menu. A dimmed Home fails too.
    return (count(248, 231, 232, 29, light) < 20
            and 80 <= count(248, 320, 240, 35, light) <= 200
            and count(248, 470, 382, 10, blue) >= 3800)


def install_visible(rgb):
    """Match the ready dialog and both actions across the supported fonts."""
    count = update_pixels(rgb)
    # Filled left cap under the pointer and right cap. Cancel and Retry
    # are narrower, and an intervening modal dims the whole dialog.
    if count(506, 448, 13, 16, blue) < 190 or count(620, 448, 12, 16, blue) < 170:
        return False
    return (800 <= count(248, 231, 232, 29, light) <= 1600  # title
            and 400 <= count(250, 310, 296, 17, light) <= 1000  # ready-only warning
            and 400 <= count(250, 329, 302, 20, light) <= 1000
            and 60 <= count(420, 449, 47, 18, accent) <= 200  # Close
            and any(count(x, 449, 4, 18, light) == 0 for x in range(559, 567))  # gap between words
            and all(40 <= count(x, 449, width, 18, light) <= 190  # Install update text across the button
                    for x, width in ((520, 32), (555, 21), (584, 34))))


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
        return self.guest.run("screenshot", ["magick", "import", "-window", "root", "png:-"], self.env)[1]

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

    def install_crop(self, frame):
        require(frame[:8] == b"\x89PNG\r\n\x1a\n" and frame[16:24] == struct.pack(">II", 1280, 800),
                "Unexpected update display size")
        tool = "convert" if self.guest.case in ("C15", "I03", "I04") else "magick"
        return sp.run([tool, "png:-", "-crop", "400x260+244+225", "+repage", "-depth", "8", "rgb:-"],
                      env=self.env, input=frame, capture_output=True, check=True, timeout=5).stdout

    def wait_update(self, gui, action):
        matches = {"Install": install_visible, "Download": download_visible, "Home": home_visible}[action]
        # Owner state leads the Compose presentation. Never click through
        # an earlier Downloading frame at the overlapping Cancel position.
        def foreground():
            require(gui.poll() is None and self.x("getactivewindow", "getwindowpid") == str(gui.pid),
                    "Update frontend lost focus")

        consecutive = 0
        for _ in range(32):
            foreground()
            visible = matches(self.install_crop(self.capture()))
            foreground()
            consecutive = consecutive + 1 if visible else 0
            if consecutive == 2:
                return
            time.sleep(.25)
        raise TimeoutError(f"{action} update presentation did not stabilize")

    def click_install(self, gui):
        self.wait_update(gui, "Install")
        # Inside Install on both desktops, left of Cancel (x >= 543).
        self.click(513, 455)

    def install(self, gui, controller, credential):
        g = self.guest
        self.window(gui)
        self.click(781, 119)
        self.click(565, 544)
        for _ in range(90):
            status = g.ok("--controller-id", controller, "updates", "status")
            require(status["controllerId"] == controller, "Unexpected update owner")
            data = status["data"]
            if data["phase"] == "ready":
                break
            require(data["phase"] != "failed", "Graphical download failed")
            time.sleep(.5)
        require(data["phase"] == "ready" and data["compatible"] is True and data["installations"] == []
                and data["downloadedBytes"] == data["totalBytes"] > 0
                and data["availableVersion"] == g.receipt["builds"][1]["version"], "GUI update not ready")
        g.check_private(downloaded=True)
        self.click_install(gui)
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
