"""Disposable authenticated X server and real xterm/XTEST input backend."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import select
import shlex
import shutil
import signal
import struct
import subprocess
import time

from linux_tui_terminal import COLUMNS, ROWS, need


@contextmanager
def display(directory, env):
    """Never attach to an inherited display, even if Xvfb fails to start."""
    for tool in ("Xvfb", "xterm", "xdotool", "script"):
        need(shutil.which(tool, path=env["PATH"]), f"Missing native terminal dependency {tool}")
    need(not any(k in env for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")), "Unisolated X environment")
    # FamilyWild, empty address and display number. The file and newly
    # generated cookie are private to this run, including the Xvfb process.
    authority = directory / "Xauthority"
    with authority.open("xb") as output:
        output.write(struct.pack("!HHH", 65535, 0, 0))
        for field in (b"MIT-MAGIC-COOKIE-1", secrets.token_bytes(16)):
            output.write(struct.pack("!H", len(field)) + field)
    read, write = os.pipe()
    fonts = os.getenv("VPN_TUI_X_FONT_PATH")
    native = {**env, "LD_LIBRARY_PATH": os.getenv("LD_LIBRARY_PATH", "")}
    try:
        with (directory / "Xvfb.log").open("xb") as log:
            xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write), "-auth", str(authority),
                                     "-nolisten", "tcp", "-screen", "0", "1920x1080x24", "-noreset",
                                     *(["-fp", fonts] if fonts else [])],
                                    pass_fds=(write,), cwd=directory, env=native,
                                    stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    except BaseException:
        os.close(read)
        raise
    finally:
        os.close(write)
    try:
        need(select.select([read], [], [], 15)[0], "Xvfb failed to allocate its own display")
        number = os.read(read, 32).strip()
        need(number.isdigit() and xvfb.poll() is None, "Invalid Xvfb display receipt")
        yield {**env, "XAUTHORITY": str(authority), "DISPLAY": ":" + number.decode("ascii")}
    finally:
        os.close(read)
        xvfb.terminate()
        xvfb.wait(timeout=10)
        authority.unlink()


class Recorder:
    """Own only the util-linux script process started by this xterm."""

    def __init__(self, process, marker, command, cwd):
        deadline = time.monotonic() + 10
        while not marker.is_file() or not marker.stat().st_size:
            need(process.poll() is None and time.monotonic() < deadline, "Missing private terminal recorder")
            time.sleep(.01)
        pid = int(marker.read_text())
        self.proc = Path("/proc") / str(pid)
        self.command, self.cwd = command, cwd
        self.fd = os.pidfd_open(pid)
        try:
            parent = self.proc.joinpath("stat").read_text().rsplit(")", 1)[1].split()[1]
            need(int(parent) == process.pid and process.poll() is None, "Unexpected terminal recorder parent")
            self.verify()
        except BaseException:
            os.close(self.fd)
            raise

    def verify(self):
        need(self.proc.stat().st_uid == os.getuid() and (self.proc / "cwd").samefile(self.cwd)
             and (self.proc / "exe").samefile(self.command[0])
             and (self.proc / "cmdline").read_bytes() == b"\0".join(map(os.fsencode, [*self.command, ""])),
             "Private terminal recorder identity changed")

    def close(self):
        try:
            if not select.select([self.fd], [], [], 0)[0]:
                try:
                    self.verify()
                    # xterm alone can leave script holding its nested PTY
                    # open. Let the original recorder hang up its own tty.
                    signal.pidfd_send_signal(self.fd, signal.SIGTERM)
                except (ProcessLookupError, FileNotFoundError):
                    pass
                need(select.select([self.fd], [], [], 7)[0], "Private terminal recorder did not exit")
        finally:
            os.close(self.fd)


class Xterm:
    """util-linux script relays bytes unmodified and follows SIGWINCH.

    Only the output stream is recorded. Every input event originates from
    xdotool on the private server. No WriteToWindow or synthetic tty input.
    """

    def __init__(self, command, cwd, env, directory):
        self.env = env
        self.recorder = None
        self.capture = directory / "output.ansi"
        self.offset = 0
        title = "TUI-" + secrets.token_hex(12)
        marker = directory / "recorder"
        script = shutil.which("script", path=env["PATH"])
        need(script, "Missing terminal recorder")
        child = 'echo "$PPID" > ' + shlex.quote(str(marker)) + " && exec " + shlex.join(command)
        relay = [script, "-qef", "-c", child, str(self.capture)]
        terminal = ["xterm", "-u8", "-fn", "fixed", "-b", "0", "+sb", "-T", title,
                    "-geometry", f"{COLUMNS}x{ROWS}+0+0", "-e", "env", "-u", "LD_LIBRARY_PATH", *relay]
        with (directory / "xterm.log").open("xb") as log:
            native = {**env, "LD_LIBRARY_PATH": os.getenv("LD_LIBRARY_PATH", "")}
            self.process = subprocess.Popen(terminal, cwd=cwd, env=native, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=log)
        try:
            self.recorder = Recorder(self.process, marker, relay, cwd)
            self.window = self.xdo("search", "--sync", "--onlyvisible", "--name", "^" + title + "$")
            need(self.window.isdigit(), "Could not identify one private xterm window")
            geom = dict(line.split("=", 1) for line in self.xdo("getwindowgeometry", "--shell", self.window).splitlines())
            width, height = int(geom["WIDTH"]), int(geom["HEIGHT"])
            need(width % COLUMNS == height % ROWS == 0, "Unexpected xterm margins")
            self.dx, self.dy = width // COLUMNS, height // ROWS
            need(self.dx > 0 and self.dy > 0, "Empty xterm cell")
        except BaseException:
            self.close()
            raise

    def xdo(self, *args):
        return subprocess.check_output(["xdotool", *map(str, args)], env=self.env, timeout=12,
                                       text=True, stderr=subprocess.DEVNULL).strip()

    def focus_args(self):
        # A newly mapped GUI can still raise itself after a separate focus
        # process exits. Keep raising, focusing and XTEST input in one call.
        return "windowraise", self.window, "windowfocus", "--sync", self.window

    def focus(self):
        self.xdo(*self.focus_args())

    def resize(self, columns, rows):
        self.xdo("windowsize", "--sync", self.window, columns * self.dx, rows * self.dy)

    def mouse(self, x, y, button, repeat):
        self.xdo(*self.focus_args(), "mousemove", "--window", self.window,
                 (x - 1) * self.dx + self.dx // 2, (y - 1) * self.dy + self.dy // 2,
                 "click", "--repeat", repeat, "--delay", 20, button)

    def key(self, name):
        self.xdo(*self.focus_args(), "key", "--delay", 0, "--clearmodifiers", name)

    def text(self, value):
        subprocess.run(["xdotool", *self.focus_args(), "type", "--delay", "3", "--clearmodifiers", "--file", "-"],
                       env=self.env, input=value.encode(), check=True, timeout=12)

    def read(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if self.capture.is_file():
                with self.capture.open("rb") as source:
                    source.seek(self.offset)
                    data = source.read(65536)
                    if data:
                        self.offset += len(data)
                        return data
            if time.monotonic() >= deadline:
                return b""
            time.sleep(0.01)

    def challenge(self):
        self.text("tty7")
        self.key("Return")

    def close(self):
        try:
            if self.recorder is not None:
                recorder, self.recorder = self.recorder, None
                recorder.close()
        finally:
            if self.process.poll() is None:
                self.process.terminate()
            self.process.wait(timeout=5)
