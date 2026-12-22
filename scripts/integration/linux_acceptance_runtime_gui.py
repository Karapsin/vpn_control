"""Home actions on a disposable X11 display, witnessed by the pinned CLI."""
from __future__ import annotations

import re
import time

from linux_acceptance_desktop_gui import GraphicalChecks
from linux_acceptance_desktop_session import Unknown, need


LABELS = {"on": "Start Proxy", "off": "Stop Proxy", "find-best": "Find Best Location"}


def button(tsv, label):
    """Locate the entire title, excluding icons, body text and partial matches."""
    lines = {}
    for row in tsv.splitlines()[1:]:
        fields = row.split("\t", 11)
        if fields[0] == "5":
            lines.setdefault(tuple(fields[1:5]), []).append(fields)
    hits = []
    for words in lines.values():
        if " ".join(w[11] for w in words).casefold() == label.casefold():
            # 2x OCR crop begins 78 pixels inside the Home client, just
            # before the text column in the Ubuntu 790x570 reference.
            left, top, width, height = map(int, words[0][6:10])
            need(width > 0 and height > 0, "Empty button title")
            x, y = 78 + (2 * left + width) // 4, (2 * top + height) // 4
            need(78 <= x < 700 and 0 < y < 520, "Title outside Home content")
            hits.append((x, y))
    need(len(hits) <= 1, "Ambiguous Home title")
    return hits[0] if hits else None


def visible(text, active, selected):
    lines = {"".join(line.lower().split()) for line in text.splitlines()}
    pending = "restarttheconnectiontoapplysavedchanges." in lines
    return (f"activelocation:{active.lower()}" in lines
            and f"selectedlocation:{selected.lower()}" in lines
            and pending == (active != selected))


class RuntimeGUI(GraphicalChecks):
    def home_ocr(self, name, title=False):
        self.guard()
        need(self.window_owner.poll() is None
             and self.x("xdotool", "getwindowpid", self.window) == str(self.window_owner.pid),
             "Home window ownership changed")
        screen = self.observe(name)
        crop = screen.with_suffix(".ocr.png")
        extent = (f"620x520+{self.left + 78}+{self.top}" if title
                  else f"724x368+{self.left + 32}+{self.top + 152}")
        # Sparse OCR skips the green Stop Proxy card without binarization.
        contrast = ("-threshold", "30%") if title and name == "off" else ()
        self.x("convert", screen, "-crop", extent, "+repage", "-resize", "200%",
               "-colorspace", "Gray", "-negate", *contrast, crop)
        options = ("11", "tsv") if title else ("6",)
        return self.x("tesseract", crop, "stdout", "-l", "eng", "--psm", *options)

    def gui_state(self, active, selected):
        # Return to the Status card after visiting the action buttons.
        self.act("mousemove", self.left + 200, self.top + 250,
                 "click", "--repeat", "9", "--delay", "55", 4)
        for _ in range(8):
            text = self.home_ocr(f"status-{active}-{selected}")
            if visible(text, active, selected):
                return
            time.sleep(.35)
        raise AssertionError("Home does not show the committed and active locations")

    def gui_action(self, operation):
        label = LABELS[operation]
        self.scroll(249, 320)
        existing = {row["id"] for row in self.data("operations", "list")["operations"]}
        for _ in range(8):
            target = button(self.home_ocr(operation, title=True), label)
            if target:
                break
            time.sleep(.35)
        else:
            raise AssertionError("Missing Home button " + label)
        # Do not repeat a click, even if the operation never appears.
        geometry = self.x("xwininfo", "-id", self.window)
        values = {key: int(number) for key, number in
                  re.findall(r"(Absolute upper-left [XY]|Width|Height):\s*(\d+)", geometry)}
        need((values["Absolute upper-left X"], values["Absolute upper-left Y"]) == (self.left, self.top)
             and 785 <= values["Width"] <= 795 and 565 <= values["Height"] <= 575
             and self.x("xdotool", "getactivewindow") == self.window, "Home moved or obscured")
        self.event("gui-intent", dict(operation=operation, window=self.window, target=target))
        self.click(49 + target[0], 70 + target[1])
        for _ in range(20):
            new = [row for row in self.data("operations", "list")["operations"] if row["id"] not in existing]
            if new:
                break
            time.sleep(.35)
        else:
            raise Unknown("No owner record for " + operation)
        need(len(new) == 1 and new[0]["operation"] == operation
             and new[0]["controllerId"] == self.ep["controllerId"], "Unexpected Home operation")
        identity = new[0]["id"]
        end = self.call("operations", "wait", identity, code="OK")
        need(end["final"] and end["operationId"] == identity, "Unsettled Home operation")
        self.event("gui-settled", dict(operation=operation, id=identity))
