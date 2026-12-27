"""Read the public ANSI screen and operate it through a real Linux tty.

No widget IDs, hard-coded coordinates, app test hooks, or virtual displays
in the PTY path. Both backends run a shell as the parent of the launcher.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import fcntl
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time


def need(condition, message):
    if not condition:
        raise AssertionError(message)


# The line discipline must be restored BEFORE the next command. The input
# challenge is sent only after we see the command has returned to this shell.
SHELL = r'''
d=$1
shift
stty -g > "$d/before" || exit 95
stty size > "$d/size" || exit 96
sh -c 'echo "$$" > "$0/app"; exec "$@"' "$d" "$@"
rc=$?
stty -g > "$d/after" || exit 97
printf '\nSHELL_READY=%s\n' "$rc"
IFS= read -r response && [ "$response" = tty7 ] || exit 98
printf 'SHELL_OK\n'
exit "$rc"
'''
RETURNED = re.compile(rb"\r\nSHELL_READY=(\d+)\r\n")

KEYS = {
    "Tab": b"\t", "shift+Tab": b"\033[Z", "Return": b"\r", "Escape": b"\033",
    "Up": b"\033[A", "Down": b"\033[B", "Right": b"\033[C", "Left": b"\033[D",
    "Page_Up": b"\033[5~", "Page_Down": b"\033[6~", "Home": b"\033[H", "End": b"\033[F",
    "ctrl+p": b"\020", "ctrl+c": b"\003", "ctrl+z": b"\032", "ctrl+u": b"\025",
    "space": b" ", "question": b"?", "slash": b"/", "q": b"q",
    **{str(i): str(i).encode() for i in range(1, 6)},
}
COLUMNS, ROWS = 120, 38


class Pty:
    def __init__(self, command, cwd, env, directory):
        self.master, self.slave = os.openpty()
        try:
            self.resize(COLUMNS, ROWS)
            # A new session leader attaches this slave, never the caller's
            # controlling tty. Exec avoids a Python preexec_fn while another
            # thread may be measuring continuity in the isolated guest.
            attach = ("import fcntl, os, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
                      "os.execv(sys.argv[1], sys.argv[1:])")
            child = [sys.executable, "-IB", "-c", attach, *command]
            self.process = subprocess.Popen(child, cwd=cwd, env=env, stdin=self.slave,
                                            stdout=self.slave, stderr=self.slave, start_new_session=True)
        except BaseException:
            os.close(self.master)
            os.close(self.slave)
            raise

    def resize(self, columns, rows):
        size = struct.pack("HHHH", rows, columns, 0, 0)
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, size)

    def read(self, timeout):
        if not select.select([self.master], [], [], timeout)[0]:
            return b""
        try:
            return os.read(self.master, 65536)
        except OSError as e:
            if e.errno != errno.EIO:
                raise
            return b""

    def write(self, data):
        while data:
            data = data[os.write(self.master, data):]

    def mouse(self, x, y, button, repeat):
        code = {1: 0, 4: 64, 5: 65}[button]
        prefix = f"\033[<{code};{x};{y}".encode()
        # xterm reports a release for button 1 but never for the wheel.
        self.write((prefix + b"M" + (prefix + b"m" if button == 1 else b"")) * repeat)

    def key(self, name):
        self.write(KEYS[name])

    def text(self, value):
        self.write(b"\033[200~" + value.encode() + b"\033[201~")

    def challenge(self):
        self.write(b"tty7\r")

    def close(self):
        os.close(self.master)
        os.close(self.slave)
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=5)


# A paint uses absolute CUP positions, erases each row, and ends by
# resetting the style and parking the hidden cursor. Never derive a target
# from an old screen, an application log, or a half-written paint.
START = b"\033[1;1H"
END = b"\033[0m" + START
RUN = re.compile(r"\033\[(\d+);(\d+)H(?:\033\[([\d;]+)m)?(?:\033\[2K)?([^\033]*)")
MODE = re.compile(rb"\033\[\?(\d+)([lh])")
ENTER = {1049: True, 25: False, 7: False, 2004: True, 1000: True, 1006: True}


@dataclass(frozen=True)
class Span:
    x: int
    y: int
    text: str
    focused: bool

    @property
    def control(self):
        return self.text.startswith(("[", "╭", "╰")) or self.text.strip() in ("▲", "▼")

    @property
    def label(self):
        display = self.text[1:-1] if self.text.startswith(("[", "╭", "╰")) else self.text
        return " ".join(display.strip(" ●☑☐│").split())

    @property
    def point(self):
        # First interior cell. This remains a true hit even for a two-cell
        # glyph, decomposed text or RTL controls. No guessed column widths.
        return self.x + (1 if self.text.startswith(("[", "╭", "╰")) else len(self.text) - len(self.text.lstrip())), self.y

    def matches(self, label):
        return self.control and (self.label == label if isinstance(label, str) else label.search(self.label))


@dataclass(frozen=True)
class Frame:
    columns: int
    rows: int
    spans: tuple[Span, ...]

    @classmethod
    def decode(cls, data):
        spans = []
        columns, rows = 0, 0
        offset = 0
        for match in RUN.finditer(data):
            need(match.start() == offset, "Unexpected terminal control sequence in display text")
            offset = match.end()
            row, col, style, value = match.groups()
            y, x = int(row), int(col)
            need(x >= 1 and y >= 1 and not re.search(r"[\0-\x1f\x7f-\x9f]", value),
                 "Unexpected control character in a rendered span")
            rows = max(y, rows)
            columns = max(x, columns)
            if style and value and x > 1:
                # In truecolor SGR, an RGB component can itself equal 4.
                attrs = style.partition(";38;")[0].split(";")
                spans.append(Span(x, y, value, "4" in attrs))
        need(offset == len(data) and rows > 0, "Incomplete ANSI frame")
        return cls(columns, rows, tuple(spans))

    def has(self, value):
        return any(value in span.text for span in self.spans)

    def find(self, label):
        if isinstance(label, tuple):
            # Adjacent number fields have identical +/- labels. Associate
            # each stepper with the field immediately above its actual row.
            anchor, glyph = label
            field = self.find(anchor)
            if not field:
                return None
            return next((span for span in self.spans if span.y == field.y + 1 and span.matches(glyph)), None)
        matches = [span for span in self.spans if span.matches(label)]
        need(len(matches) <= 1, f"Ambiguous visible control {label!r}")
        return matches[0] if matches else None

    def selected(self, label):
        span = self.find(label)
        return bool(span and "●" in span.text)

    @property
    def focus(self):
        return next((span for span in self.spans if span.focused), None)


class Screen:
    def __init__(self):
        self.partial = bytearray()
        self.tail = b""
        self.generation = 0
        self.frame = Frame(0, 0, ())
        self.modes = {}
        self.masked = set()

    def feed(self, data):
        for mode, change in MODE.findall(self.tail[-12:] + data):
            self.modes[int(mode)] = change == b"h"
        self.tail = (self.tail + data)[-32768:]
        self.partial.extend(data)
        need(len(self.partial) < 2_000_000, "Unbounded terminal output without a complete frame")
        while (stop := self.partial.find(END)) >= 0:
            start = self.partial.find(START)
            need(0 <= start < stop, "Missing ANSI frame start")
            paint = self.partial[start:stop].decode("utf-8", errors="strict")
            del self.partial[:stop + len(END)]
            need(not any(value in paint for value in self.masked), "Private input leaked in a terminal frame")
            self.frame = Frame.decode(paint)
            self.generation += 1

    def verify_modes(self, interactive):
        expected = {mode: enabled == interactive for mode, enabled in ENTER.items()}
        need(all(self.modes.get(mode) == wanted for mode, wanted in expected.items()),
             "Missing or inconsistent alternate-screen, cursor, wrap, paste or mouse settings")


class Terminal:
    def __init__(self, backend, launch, cwd: Path, env, directory: Path):
        self.directory = directory
        directory.mkdir(mode=0o700)
        self.screen = Screen()
        self.driver = backend(["/bin/sh", "-c", SHELL, "sh", str(directory), *launch], cwd, env, directory)

    @property
    def frame(self):
        return self.screen.frame

    def pump(self, seconds):
        self.screen.feed(self.driver.read(max(0, seconds)))

    def wait(self, predicate, purpose, timeout=12, after=-1):
        deadline = time.monotonic() + timeout
        while not (self.screen.generation > after and predicate(self.frame)):
            left = deadline - time.monotonic()
            need(left > 0, "Timed out waiting for " + purpose)
            self.pump(min(0.15, left))
            need(not RETURNED.search(self.screen.tail), "TUI exited while waiting for " + purpose)
        return self.frame

    def start(self, predicate):
        self.wait(predicate, "the first interactive frame", timeout=50)
        self.screen.verify_modes(True)
        need((self.directory / "size").read_text().split() == [str(ROWS), str(COLUMNS)],
             "The terminal did not honor the requested cell geometry")
        return self

    def finish(self, status=0, *, check_modes=True):
        deadline = time.monotonic() + 20
        while not RETURNED.search(self.screen.tail):
            need(time.monotonic() < deadline, "The launcher did not return to its shell")
            self.pump(0.1)
        if check_modes:
            self.screen.verify_modes(False)
        before = (self.directory / "before").read_bytes()
        need(before.strip() and before == (self.directory / "after").read_bytes(), "stty settings changed on exit")
        self.driver.challenge()
        while b"SHELL_OK\r\n" not in self.screen.tail:
            need(time.monotonic() < deadline, "Post-TUI shell input was not accepted")
            self.pump(0.1)
        need(b"\r\ntty7\r\nSHELL_OK\r\n" in self.screen.tail, "Shell echo or output processing was not restored")
        need(f"SHELL_READY={status}\r\n".encode() in self.screen.tail, "Unexpected launcher exit status")
        need(self.driver.process.wait(timeout=5) == status, "Terminal process failed")

    def suspend(self):
        # Inspect only the child whose PID this private shell recorded. A
        # pidfd cannot be reused for a different process after that child dies.
        need(isinstance(self.driver, Pty), "Suspend observation requires direct access to the slave tty")
        pid = int((self.directory / "app").read_text())
        fd = os.pidfd_open(pid)
        try:
            need(os.getsid(pid) == self.driver.process.pid, "Unexpected terminal process session")
            self.driver.key("ctrl+z")
            until = time.monotonic() + 8
            while True:
                self.pump(0.05)
                status = Path(f"/proc/{pid}/status").read_text()
                if re.search(r"^State:\s+T ", status, re.MULTILINE):
                    break
                need(time.monotonic() < until, "TUI failed to suspend")
            self.screen.verify_modes(False)
            current = subprocess.check_output(["stty", "-g"], stdin=self.driver.slave)
            need(current == (self.directory / "before").read_bytes(), "stty settings changed during suspension")
            generation = self.screen.generation
        finally:
            try:
                signal.pidfd_send_signal(fd, signal.SIGCONT)
            finally:
                os.close(fd)
        self.wait(lambda frame: True, "redraw after resume", after=generation)
        self.screen.verify_modes(True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.driver.close()
