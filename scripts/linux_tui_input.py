"""Input policy shared by installed-package scenarios and both terminal backends."""

from __future__ import annotations

from collections import Counter
import re
import time

from linux_tui_terminal import COLUMNS, ROWS, need


def prefix(text):
    return re.compile("^" + re.escape(text) + r"(?:\s|$)")


def visible(label):
    return lambda frame: frame.find(label) is not None


def scroll_range(frame):
    return next((s.text for s in frame.spans if re.fullmatch(r"\d+–\d+ / \d+", s.text)), None)


def focus_position(frame):
    span = frame.focus
    if not span:
        return None
    # A count or selection repaint can change the label without moving
    # focus. Conversely, scrolling can put the next item at the same cell.
    progress = scroll_range(frame)
    if progress:
        offset = int(progress.split("–")[0])
    else:
        # Very narrow scroll bars show only arrows, without a range.
        offset = span.text if frame.find("▼") else None
    return span.x, span.y, offset


class Pilot:
    """One pass uses only its declared inputs. Never fall back to another method."""

    def __init__(self, tty, method, record):
        self.tty, self.method, self.record = tty, method, record
        self.counts = Counter()
        self.actions = 0
        self.last_click = (None, 0)

    @property
    def frame(self):
        return self.tty.frame

    @property
    def generation(self):
        return self.tty.screen.generation

    def wait(self, expected, after=-1, timeout=12):
        predicate = expected if callable(expected) else lambda frame: frame.has(expected)
        reason = expected if isinstance(expected, str) else "the expected control or state"
        return self.tty.wait(predicate, reason, after=after, timeout=timeout)

    def keyboard(self):
        self.actions += 1
        return self.method == "keyboard" or (self.method == "mixed" and self.actions % 2 == 1)

    def key(self, name, expected=None):
        need(self.method in ("keyboard", "mixed"), "Keyboard input in mouse-only pass")
        generation = self.generation
        self.record("key", key=name)
        self.counts["keys"] += 1
        self.tty.driver.key(name)
        if expected is not None:
            self.wait(expected, after=generation)

    def point(self, xy, button=1, repeat=1, expected=None):
        need(self.method in ("mouse", "mixed"), "Mouse input in keyboard-only pass")
        self.record("mouse", point=xy, button=button, repeat=repeat)
        self.counts["mouse"] += repeat
        old, then = self.last_click
        # Give distinct user gestures at the same place separate double-
        # click windows. repeat=2 explicitly tests one rapid pair.
        if old == xy and button == 1:
            time.sleep(max(0, then + 0.32 - time.monotonic()))
        generation = self.generation
        self.tty.driver.mouse(*xy, button, repeat)
        if button == 1:
            self.last_click = xy, time.monotonic()
        if expected is not None:
            self.wait(expected, after=generation)

    def resize(self, columns=COLUMNS, rows=ROWS):
        self.record("resize", columns=columns, rows=rows)
        generation = self.generation
        self.tty.driver.resize(columns, rows)
        self.wait(lambda f: (f.columns, f.rows) == (columns, rows), after=generation)

    def focus(self, label):
        for _ in range(150):
            current = self.frame.focus
            if current and self.frame.find(label) == current:
                return current
            before = focus_position(self.frame)
            self.key("Tab", lambda frame: frame.focus and focus_position(frame) != before)
        raise AssertionError(f"Keyboard could not reach {label!r}")

    def target(self, label):
        for _ in range(100):
            found = self.frame.find(label)
            if found:
                return found
            down = self.frame.find("▼")
            if not down:
                break
            progress = scroll_range(self.frame)
            if not progress:
                break
            _, end, total = map(int, re.findall(r"\d+", progress))
            if end == total:
                break
            self.point(down.point, button=5, expected=lambda frame: not frame.has(progress))
        raise AssertionError(f"No visible mouse target {label!r}")

    def act(self, label, expected=None, *, shortcut=None, repeat=1, timeout=12):
        self.record("action", target=str(label))
        if self.keyboard():
            if not shortcut:
                self.focus(label)
            generation = self.generation
            self.key(shortcut or "Return")
        else:
            target = self.target(label)
            generation = self.generation
            self.point(target.point, repeat=repeat)
        if expected is not None:
            self.wait(expected, after=generation, timeout=timeout)

    def text(self, label, value, *, secret=False):
        # Text is the sole keyboard exception. A visible caret inside the
        # intended focused field is mandatory even when pasting.
        pattern = prefix(label)

        def editing(frame):
            current = frame.focus
            return current and current.matches(pattern) and "│" in current.text

        need(value and value.isprintable(), "Invalid free-text input")
        if not editing(self.frame):
            if self.keyboard():
                self.focus(pattern)
            else:
                self.point(self.target(pattern).point, expected=editing)
        need(editing(self.frame), "Free text sent outside the intended editor")
        self.record("text", field=label, private=secret)
        if secret:
            self.tty.screen.masked.add(value)
        self.counts["text"] += 1
        generation = self.generation
        self.tty.driver.text(value)
        self.wait(lambda f: editing(f) and ("••••••••" if secret else value) in f.focus.text, after=generation)

    def tab(self, index):
        name = ("Main", "Profile", "Locations", "Stats", "Rules")[index - 1]
        label = f"{index} {name}"
        self.act(label, lambda f: f.selected(label) and f.has("VPN Control  ·  " + name), shortcut=str(index))

    def close(self, expected, label="Close"):
        self.act(label, expected, shortcut="Escape")

    def help(self, context):
        self.act("Help", "q / Ctrl+C", shortcut="question")
        need(self.frame.has(context) and self.frame.has("q / Ctrl+C"), "Contextual help did not match its owner")
        need(not self.frame.find("1 Main"), "Primary controls leaked through a help dialog")

    def detached(self):
        self.act("Exit", shortcut="q")
        self.tty.finish()

    def verify(self):
        for name, forbidden in (("keys", "mouse"), ("mouse", "keyboard")):
            need((self.counts[name] == 0) == (self.method == forbidden), "Incomplete input pass")
        self.record("input-counts", **self.counts)
