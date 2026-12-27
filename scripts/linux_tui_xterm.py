"""Disposable authenticated X server and real xterm/XTEST input backend."""

from __future__ import annotations

from contextlib import contextmanager
import os
import secrets
import select
import shlex
import shutil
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


class Xterm:
    """util-linux script relays bytes unmodified and follows SIGWINCH.

    Only the output stream is recorded. Every input event originates from
    xdotool on the private server. No WriteToWindow or synthetic tty input.
    """

    def __init__(self, command, cwd, env, directory):
        self.env = env
        self.capture = directory / "output.ansi"
        self.offset = 0
        title = "TUI-" + secrets.token_hex(12)
        # The relay creates its output file before launching the command.
        relay = ["env", "-u", "LD_LIBRARY_PATH", "script", "-qef", "-c", "exec " + shlex.join(command), str(self.capture)]
        terminal = ["xterm", "-u8", "-fn", "fixed", "-b", "0", "+sb", "-T", title,
                    "-geometry", f"{COLUMNS}x{ROWS}+0+0", "-e", *relay]
        with (directory / "xterm.log").open("xb") as log:
            native = {**env, "LD_LIBRARY_PATH": os.getenv("LD_LIBRARY_PATH", "")}
            self.process = subprocess.Popen(terminal, cwd=cwd, env=native, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=log)
        try:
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

    def focus(self):
        self.xdo("windowraise", self.window, "windowfocus", "--sync", self.window)

    def resize(self, columns, rows):
        self.xdo("windowsize", "--sync", self.window, columns * self.dx, rows * self.dy)

    def mouse(self, x, y, button, repeat):
        self.focus()
        self.xdo("mousemove", "--window", self.window,
                 (x - 1) * self.dx + self.dx // 2, (y - 1) * self.dy + self.dy // 2,
                 "click", "--repeat", repeat, "--delay", 20, button)

    def key(self, name):
        self.focus()
        self.xdo("key", "--clearmodifiers", name)

    def text(self, value):
        self.focus()
        subprocess.run(["xdotool", "type", "--delay", "3", "--clearmodifiers", "--file", "-"],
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
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=5)
