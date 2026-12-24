"""Exercise the installed GUI on an authenticated, disposable X display.

Positions refer to the 790x570 client area at 96 DPI. Only a private display
with a verified window owner is eligible for input. Screenshots, OCR and the
owner's independent readbacks are retained even on a failed assertion.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
from pathlib import Path

from linux_acceptance_desktop_session import Unknown, dump, need


class _NoActiveWindow(AssertionError):
    """X11 did not report an active window during this sample."""


class GraphicalChecks:
    def display(self):
        directory = self.scratch / "display"
        directory.mkdir()
        display = ":" + str(500 + secrets.randbelow(12000))
        authority = directory / "auth"
        authority.touch(mode=0o600)
        self.xenv = dict(
            os.environ,
            DISPLAY=display,
            XAUTHORITY=str(authority),
            XDG_CONFIG_HOME=str(directory / "config"),
            XDG_DATA_HOME=str(directory / "data"),
            GDK_BACKEND="x11",
            LC_ALL="C.UTF-8",
        )
        self.xenv.pop("WAYLAND_DISPLAY", None)
        self.xenv.pop("DBUS_SESSION_BUS_ADDRESS", None)
        # Never journal the cookie or place it in process arguments.
        subprocess.run(
            ["xauth", "source", "-"],
            env=self.xenv,
            input=f"add {display} MIT-MAGIC-COOKIE-1 {secrets.token_hex(16)}\n".encode(),
            timeout=5,
            check=True,
        )
        xvfb = self.start(
            ["Xvfb", display, "-screen", "0", "1440x980x24", "-nolisten", "tcp", "-auth", authority],
            env=self.xenv,
        )
        for _ in range(100):
            need(xvfb.poll() is None, "Xvfb unavailable")
            if Path("/tmp/.X11-unix/X" + display[1:]).exists():
                if self.x("xdpyinfo", allowed=(0, 1)):
                    break
            time.sleep(0.05)
        else:
            raise Unknown("Xvfb did not become ready")
        wm = self.start(["openbox"], env=self.xenv)
        time.sleep(0.6)
        need(wm.poll() is None, "window manager unavailable")
        self.owner_env.update(self.xenv)
        self.shot = 0

        def stop_display():
            for p in (wm, xvfb):
                need(p.poll() is None, "display process lost")
                p.terminate()
                self.finish(p, 10)
            authority.unlink()

        self.stop_fixtures.append(stop_display)

    def x(self, *args, allowed=(0,)):
        # Bound OCR on shared guest CPUs without changing the app environment.
        env = dict(self.xenv, OMP_THREAD_LIMIT="1") if args[0] == "tesseract" else self.xenv
        rc, out, err = self.finish(self.start(args, env=env), 30)
        if args == ("xdotool", "getactivewindow") and rc == 1 and not out and err == (
            b"XGetWindowProperty[_NET_ACTIVE_WINDOW] failed (code=1)\n"
            b"xdo_get_active_window reported an error\n"
        ):
            raise _NoActiveWindow("display command xdotool")
        need(rc in allowed, "display command " + args[0])
        return out.decode().strip()

    def attach(self, from_owner=False):
        self.guard()
        if not from_owner:
            need(self.frontend is None, "unexpected frontend")
            self.frontend = self.start([self.exe, "--state-dir", self.work], env=self.xenv)
        self.window_owner = self.owner if from_owner else self.frontend
        for _ in range(100):
            need(self.window_owner.poll() is None, "early GUI exit")
            ids = self.x(
                "xdotool",
                "search",
                "--onlyvisible",
                "--all",
                "--pid",
                self.window_owner.pid,
                "--name",
                "^VPN Control$",
                allowed=(0, 1),
            )
            if ids:
                break
            time.sleep(0.25)
        else:
            raise Unknown("GUI readiness")
        self.window = ids.splitlines()[0]
        need(self.x("xdotool", "getwindowpid", self.window) == str(self.window_owner.pid), "window pid")
        geometry = self.x("xwininfo", "-id", self.window)
        coords = {
            key: int(value)
            for key, value in re.findall(r"(Absolute upper-left [XY]|Width|Height):\s*(\d+)", geometry)
        }
        self.left, self.top = coords["Absolute upper-left X"], coords["Absolute upper-left Y"]
        need(785 <= coords["Width"] <= 795 and 565 <= coords["Height"] <= 575, "window bounds")
        time.sleep(1.5)
        self.expect("VPN Control", "home")

    def observe(self, label):
        self.guard()
        self.shot += 1
        path = self.root / f"{self.shot:03d}-{label}.png"
        self.x("import", "-window", "root", path)
        return path

    def _ocr(self, screen, path, crop, scale, *, multiline=False):
        x, y, w, h = crop or (49, 70, 790, 570)
        extent = f"{w}x{h}+{self.left + x - 49}+{self.top + y - 70}"
        self.x(
            "convert",
            screen,
            "-crop",
            extent,
            "+repage",
            "-resize",
            scale,
            "-colorspace",
            "Gray",
            "-negate",
            path,
        )
        return self.x("tesseract", path, "stdout", "-l", "eng", "--psm", "7" if crop and not multiline else "6")

    def expect(self, text, label, crop=None, *, forbidden_line=None, first_domain=False, multiline=False):
        """Only repeat observation, never a click, write or mutation."""
        for _ in range(7):
            screen = self.observe(label)
            path = screen.with_suffix(".ocr.png")
            found = self._ocr(screen, path, crop, "300%" if crop else "200%", multiline=multiline)
            if forbidden_line is not None:
                lines = {" ".join(line.casefold().split()) for line in found.splitlines()}
                need(forbidden_line.casefold() not in lines, "unexpected GUI text " + forbidden_line)
            if first_domain:
                # Page OCR can misread a leading zero as O. Read the first chip
                # alone, excluding its remove button, on this same checked frame.
                chip = self._ocr(screen, screen.with_suffix(".chip.png"), (86, 458, 205, 34), "200%")
                if chip == text:
                    return
            elif "".join(text.lower().split()) in "".join(found.lower().split()):
                return
            time.sleep(0.45)
        raise AssertionError("missing GUI text " + text)

    def act(self, *args):
        self.guard()
        need(self.window_owner.poll() is None, "frontend lost")
        self.x("xdotool", *args)
        time.sleep(0.45)

    def click(self, x, y):
        # Original Ubuntu discovery frame began at (49,70).
        self.act("mousemove", self.left + x - 49, self.top + y - 70, "click", 1)

    def type_value(self, text):
        self.act("key", "ctrl+a", "type", "--delay", "20", text)

    def scroll(self, x, y):
        self.act(
            "mousemove", self.left + x - 49, self.top + y - 70, "click", "--repeat", "9", "--delay", "55", 5
        )

    def wait_change(self, revision):
        for _ in range(15):
            new = self.rev()
            if new > revision:
                need(new == revision + 1, "unexpected concurrent write")
                return
            time.sleep(0.25)
        raise Unknown("GUI action has no committed readback")

    def wait_picker(self):
        def active_window():
            try:
                return self.x("xdotool", "getactivewindow")
            except _NoActiveWindow:
                # The app may lose focus before its modal dialog gains it.
                # Only repeat the observation inside this bounded wait.
                need(self.window_owner.poll() is None, "picker owner exited")
                return ""

        for _ in range(60):
            window = active_window()
            if window.isdecimal() and window != self.window:
                owner = self.x("xdotool", "getwindowpid", window)
                need(owner == str(self.window_owner.pid), "foreign picker")
                kind = self.x("xprop", "-id", window, "_NET_WM_WINDOW_TYPE")
                if "_NET_WM_WINDOW_TYPE_DIALOG" in kind:
                    time.sleep(0.5)
                    if active_window() == window:
                        return
            time.sleep(0.25)
        raise Unknown("native picker not focused")

    def save_to(self, path):
        need(not path.exists(), "used destination")
        self.wait_picker()
        self.observe("save-dialog")
        self.type_value(str(path))
        self.act("key", "Return")
        for _ in range(80):
            if path.is_file() and path.stat().st_size:
                need(not path.stat().st_mode & 0o077, "public GUI export")
                return
            time.sleep(0.25)
        raise Unknown("GUI export not published")

    def open_from(self, path):
        self.wait_picker()
        self.act("key", "ctrl+l")
        self.type_value(str(path))
        self.observe("open-import")
        self.act("key", "Return")

    def pickers(self, doc, second):
        self.click(760, 615)
        self.expect("50000 direct domains", "attached", forbidden_line="0 direct domains")
        self.expect("attached-00000.example.test", "attached-content")
        # A large read must not expose an editable empty list. Change one row
        # only after loading and prove that the entire remainder was retained.
        edited = json.loads(doc)
        domains = edited["rules"]["direct_domain_suffixes"]
        need(len(domains) == 50000 and domains[0] == "attached-00000.example.test", "first domain")
        del domains[0]
        revision = self.rev()
        self.click(310, 475)
        self.wait_change(revision)
        self.expect("49999 direct domains", "removed", forbidden_line="0 direct domains")
        self.verify(dump(edited))
        self.cold()
        self.verify(dump(edited))

        # Removing the last chip must persist an empty domain list.
        domains[:] = ["attached-00000.example.test"]
        self.call("routing", "import", "--input", "-", inp=dump(edited))
        self.verify(dump(edited))
        self.attach()
        self.click(760, 615)
        self.expect("attached-00000.example.test", "single-domain", forbidden_line="0 direct domains")
        revision = self.rev()
        self.click(310, 475)
        self.wait_change(revision)
        self.expect("0 direct domains", "empty-after-removal")
        self.cold()
        domains.clear()
        self.verify(dump(edited))

        self.call("routing", "import", "--input", "-", inp=doc)
        self.verify(doc)
        self.attach()
        self.click(760, 615)
        self.expect("50000 direct domains", "fresh-frontend", forbidden_line="0 direct domains")
        self.close()
        self.boot(graphical=True)
        self.attach(from_owner=True)
        self.verify(doc)
        self.click(760, 615)
        self.expect("50000 direct domains", "gui-owner", forbidden_line="0 direct domains")
        self.click(220, 112)
        self.click(197, 167)
        time.sleep(1)
        first = self.root / "GUI export.json"
        self.save_to(first)
        need(json.loads(first.read_bytes())["rules"] == json.loads(doc)["rules"], "GUI export")
        self.call("routing", "import", "--input", "-", inp=second)
        self.verify(second)
        self.expect("from-cli-00000.example.test", "cli-replaced",
                    forbidden_line="0 direct domains", first_domain=True)
        output = self.root / "CLI export.json"
        self.call("routing", "export", "--output", output)
        self.call("routing", "import", "--input", first)
        self.verify(doc)
        self.expect("attached-00000.example.test", "cli-restored",
                    forbidden_line="0 direct domains", first_domain=True)
        revision = self.rev()
        self.click(112, 112)
        self.click(94, 169)
        self.wait_picker()
        self.observe("open-cancel")
        self.act("key", "Escape")
        need(self.rev() == revision, "picker cancel")
        self.verify(doc)
        self.click(112, 112)
        self.click(94, 169)
        self.open_from(output)
        self.wait_change(revision)
        self.verify(second)
        self.expect("from-cli", "imported")
        self.close()
        self.boot()
        self.verify(second)

    def gui_diagnostics(self, marker):
        self.attach()
        self.scroll(250, 394)
        self.expect("Export Diagnostics", "export-action", (300, 550, 300, 35))
        self.click(449, 565)
        time.sleep(1)
        output = self.root / "GUI diagnostic.txt"
        self.save_to(output)
        report = output.read_text()
        need(report.startswith("VPN Control Desktop Diagnostics") and marker not in report,
             "missing or unredacted GUI diagnostics")
        stats = self.data("stats")
        logs = self.data("logs", "--limit", "5")["entries"]
        starts, stops = stats["successfulStarts"], stats["successfulStops"]
        fields = report.splitlines()
        need(stats["running"] and all(line in fields for line in (
            "app_mode=PROXY_ONLY", "is_runtime_running=true",
            f"successful_starts={starts}", f"successful_stops={stops}",
        )), "GUI diagnostic session counters")
        ports = re.findall(r"^current_proxy_port=(\d+)$", report, re.MULTILINE)
        need(len(ports) == 1 and any(entry.get("status") == {
            "key": "CONNECTION_STARTED_ON_TARGET", "args": ["PROXY_ONLY", "127.0.0.1:" + ports[0]],
        } for entry in logs), "GUI diagnostic proxy endpoint")
        self.click(603, 615)
        self.expect(f"Successful starts: {starts}", "session-starts")
        self.expect(f"Successful stops: {stops}", "session-stops")
        self.expect("Proxy started on 127.0.0.1", "session-log")

    def subscription_actions(self, case):
        self.click(286, 615)
        self.expect("Add new subscription", "profile")
        self.click(443, 518)
        self.scroll(470, 523)
        self.expect("Save subscription", "create")
        self.click(250, 391)
        self.type_value(self.base + ("/gate" if case == "C10" else "/a"))
        self.click(250, 464)
        self.type_value("First")
        revision = self.rev()
        self.click(164, 556)
        self.wait_change(revision)
        (row,) = self.data("subscriptions", "list")["subscriptions"]
        identifier = row["id"]
        need(row["name"] == "First", "GUI add")
        self.expect("First", "added")
        if case == "C10":
            revision = self.rev()
            self.arrived.clear()
            self.release.clear()
            self.click(663, 485)
            need(self.arrived.wait(10), "GUI refresh did not reach gate")
            pending = [op for op in self.data("operations", "list")["operations"] if not op["final"]]
            need(len(pending) == 1 and pending[0]["operation"] == "subscriptions.refresh", "GUI operation")
            op = pending[0]["id"]
            self.call("operations", "cancel", op)
            self.release.set()
            self.call("operations", "wait", op, rc=130, code="CANCELLED")
            self.expect("Operation cancelled", "cancelled")
            need(self.rev() == revision and self.sub(identifier)["cachedLocations"] == 0,
                 "cancelled cache write")
            return
        revision = self.rev()
        self.click(663, 485)
        self.wait_change(revision)
        need(self.sub(identifier)["cachedLocations"] == 3, "GUI refresh")
        self.expect("3 locations refreshed", "refreshed")
        if case == "C03":
            self.profile_selection(identifier)
            return
        revision = self.rev()
        old = self.sub(identifier)
        self.click(710, 485)
        self.click(363, 312)
        self.type_value("malformed")
        self.click(610, 460)
        self.expect("Invalid subscription URL", "malformed")
        need(self.rev() == revision and self.sub(identifier) == old, "GUI rollback")
        self.click(373, 323)
        self.type_value(self.base + "/b")
        self.click(386, 395)
        self.type_value("Renamed")
        self.click(610, 473)
        self.wait_change(revision)
        self.expect("Renamed", "renamed")
        new = self.sub(identifier)
        need(
            new["name"] == "Renamed" and new["source"] == self.base + "/b" and not new["cachedLocations"],
            "GUI update",
        )
        self.cold()
        self.attach()
        self.click(286, 615)
        self.expect("Renamed", "cold-edit")
        need(self.sub(identifier) == new, "lost GUI edit")
        revision = self.rev()
        self.click(762, 487)
        self.wait_change(revision)
        need(not self.data("subscriptions", "list")["subscriptions"], "GUI delete")

    def profile_selection(self, first):
        for mode, identifier in (("current-locations", None), ("subscription", first)):
            revision = self.rev()
            self.click(777, 339)
            self.wait_change(revision)
            need(self.data("source", "show") == {"mode": mode, "subscriptionId": identifier},
                 "GUI remembered selection")
        second = self.add(self.base + "/b", "Second")
        self.call("subscriptions", "refresh", second)
        self.call("source", "set", "subscription", first)
        self.expect("Current selection: First", "cli-first")
        self.expect("Merged locations: 6", "both-caches")
        revision = self.rev()
        self.click(125, 475)
        self.wait_change(revision)
        need(self.data("source", "show")["subscriptionId"] == "__all_subscriptions__", "GUI all")
        # Individual refreshes appended A before B. Check the desktop list, distinct
        # from the newest-first subscription cards and refresh-all result order.
        need([x["name"] for x in self.rows()] == [f"{g}-{i:05d}" for g in "ab" for i in range(3)],
             "merged location order")
        revision = self.rev()
        self.click(127, 552)
        self.wait_change(revision)
        need(self.data("source", "show")["subscriptionId"] == second, "GUI individual selection")
        need([x["name"] for x in self.rows()] == [f"b-{i:05d}" for i in range(3)],
             "individual location order")
        self.expect("Current selection: Second", "gui-second")
        self.call("source", "set", "subscription", first)
        self.expect("Current selection: First", "cli-restored")
        revision = self.rev()
        self.click(125, 475)
        self.wait_change(revision)
        need(self.data("source", "show")["subscriptionId"] == "__all_subscriptions__", "GUI all restored")

    def location_actions(self):
        self.click(286, 615)
        self.click(779, 339)
        self.click(444, 614)
        self.expect("Add Location", "locations", (318, 283, 260, 34))
        revision = self.rev()
        self.click(219, 361)
        self.click(197, 417)
        self.expect("No locations to export", "empty-export", (319, 328, 192, 32))
        self.act("key", "Escape")
        need(self.rev() == revision and not self.rows(), "GUI exported empty locations")
        empty = self.root / "empty.json"
        self.call("locations", "export", "--output", empty, rc=1, code="NOT_FOUND")
        need(not empty.exists() and self.rev() == revision and not self.rows(), "empty export changed state")

        def add_location():
            self.click(438, 298)
            self.click(430, 295)
            self.type_value(self.link("Location"))
            self.click(612, 499)

        add_location()
        self.expect("127.0.0.1", "added")
        revision = self.rev()
        saved = self.rows()
        need([r["name"] for r in saved] == ["Location"], "GUI added location")
        add_location()
        self.expect("Location already saved: #1", "duplicate", (240, 441, 218, 30))
        self.act("key", "Escape")
        need(self.rev() == revision and self.rows() == saved, "GUI duplicate changed state")
        duplicate = self.call("locations", "add", "--input", "-", inp=self.link("Location"),
                              rc=1, code="INVALID_ARGUMENT")
        need(duplicate.get("messageKey") == "LOCATION_ALREADY_SAVED" and duplicate.get("messageArgs") == ["#1"],
             "missing duplicate row number")
        need(self.rev() == revision and self.rows() == saved, "CLI duplicate changed state")
        self.click(171, 552)
        self.expect("test ok", "benchmarked")
        need("/probe" in self.seen, "GUI benchmark")
        self.click(114, 552)
        self.expect("Selected: Location", "selected")
        self.click(228, 566)
        self.click(388, 276)
        self.type_value(self.link("Edited"))
        self.click(609, 500)
        self.expect("Selected: Edited", "updated")
        (row,) = self.rows()
        need(
            row["name"] == "Edited" and row["id"] == self.data("status")["selectedLocationId"],
            "GUI location edit",
        )
        output = self.root / "GUI locations.json"
        self.click(219, 361)
        self.click(197, 417)
        self.save_to(output)
        need(json.loads(output.read_bytes())["locations"] == self.export(), "GUI location export")
        revision = self.rev()
        self.click(284, 570)
        self.wait_change(revision)
        need(not self.rows(), "GUI deletion")

        for name in ("Zulu", "Alpha"):
            self.call("locations", "add", "--input", "-", inp=self.link(name))
        source = self.root / "CLI locations.json"
        self.call("locations", "export", "--output", source)
        original = self.export()
        for name in ("Zulu", "Alpha"):
            self.call("locations", "delete", name)
        revision = self.rev()
        self.click(114, 361)
        self.click(94, 417)
        self.open_from(source)
        self.wait_change(revision)
        self.expect("Saved locations: 2", "imported-count", (79, 189, 243, 30))
        # Keep the title glyphs inside the crop, above the address line.
        first_title = (85, 416, 194, 31)
        self.expect("Zulu", "imported-first", first_title)
        need([x["name"] for x in self.rows()] == ["Zulu", "Alpha"] and self.export() == original,
             "GUI location import order")

        remote = self.add(self.base + "/c", "Remote")
        self.call("source", "set", "subscription", remote)
        self.call("subscriptions", "refresh", remote)
        self.expect("remote source", "remote-locations")
        self.expect("Saved locations: 3", "cached", (78, 213, 220, 30))
        cached = self.rows()
        need([x["name"] for x in cached] == [f"c-{i:05d}" for i in range(3)], "remote location order")
        revision = self.rev()
        self.click(283, 515)
        self.expect("Subscription locations are read-only. Switch to Saved Locations to delete them.", "gui-read-only")
        self.act("key", "Escape")
        need(self.rev() == revision and self.rows() == cached, "GUI changed subscription")
        self.call("locations", "delete", "1", rc=1, code="READ_ONLY_SOURCE")
        need(self.rev() == revision and self.rows() == cached, "read-only subscription changed")

        self.click(228, 515)
        self.click(388, 276)
        self.type_value(self.link("BlockedRemoteEdit"))
        self.click(609, 500)
        # Limit OCR to the two lines of guidance inside the editor.
        self.expect("Subscription locations are read-only. Switch to Saved Locations to save edits.",
                    "read-only-edit", (240, 430, 392, 53), multiline=True)
        self.act("key", "Escape")
        need(self.rev() == revision and self.rows() == cached, "GUI edited subscription")
        self.call("locations", "update", "1", "--input", "-", inp=self.link("BlockedRemoteCli"),
                  rc=1, code="READ_ONLY_SOURCE")
        need(self.rev() == revision and self.rows() == cached, "CLI edited subscription")

        self.click(114, 325)
        self.click(94, 381)
        self.open_from(source)
        self.expect("Switch to Saved Locations to import locations", "read-only-import", (282, 328, 333, 32))
        self.act("key", "Escape")
        need(self.rev() == revision and self.rows() == cached, "GUI imported to subscription")
        self.call("locations", "import", "--input", source, rc=1, code="READ_ONLY_SOURCE")
        need(self.rev() == revision and self.rows() == cached, "CLI imported to subscription")
        self.call("source", "set", "current-locations")
        self.expect("Zulu", "local-restored", first_title)
        self.call("locations", "select", "Alpha")
        self.expect("Selected: Alpha", "cli-location-selected")
        need(self.export() == original, "saved locations changed")

    def validation_actions(self):
        for stale in (True, False):
            self.click(786, 117)
            self.expect("localhost", "validation-summary", (546, 437, 260, 21))
            self.click(669, 430)
            self.click(315, 295)
            self.type_value("8")
            if stale:
                self.call("settings", "set", "validation.retry-count", "2")
            current = self.data("settings", "show")
            revision = self.rev()
            self.click(612, 593)
            if stale:
                self.expect("CONFLICT", "stale-validation")
                self.expect("8", "retained-validation", (254, 317, 60, 28))
                need(self.rev() == revision and self.data("settings", "show") == current,
                     "stale validation save changed settings")
                self.act("key", "Escape")
            else:
                self.wait_change(revision)
                expected = {**current, "validation.batch-size": 8}
                need(self.data("settings", "show") == expected and expected["validation.retry-count"] == 2,
                     "GUI validation save")
        self.click(786, 117)
        self.expect("localhost", "updated-summary", (546, 437, 260, 21))

    def compare_gui(self, case):
        self.boot()
        if case in ("C02", "C03", "C04", "C10"):
            self.call(
                "settings",
                "apply",
                "--input",
                "-",
                inp=dump(
                    {
                        "refresh.policy": "off",
                        "refresh.find-best-after-refresh": False,
                        "validation.test-url": self.base + "/probe",
                    }
                ),
            )
            self.seen.clear()
        elif case == "C06":
            self.call("settings", "set", "validation.test-url", "https://localhost:28443/probe")
        self.attach()
        if case in ("C02", "C03", "C10"):
            self.subscription_actions(case)
        elif case == "C04":
            self.location_actions()
        elif case == "C05":
            revision = self.rev()
            self.click(786, 117)
            self.click(780, 339)
            self.wait_change(revision)
            need(self.data("routing", "show")["routing"]["rules"]["ignore_rules"], "GUI routing")
        elif case == "C06":
            self.validation_actions()
        else:
            initial = self.data("settings", "show")
            revision = self.rev()
            self.click(786, 117)
            self.click(651, 493)
            self.click(271, 321)
            self.click(382, 452)
            self.type_value("http://localhost")
            self.click(610, 528)
            self.expect("valid custom DoH", "invalid-dns")
            need(self.rev() == revision and self.data("settings", "show") == initial, "GUI DNS rollback")
            self.click(395, 435)
            self.type_value("https://192.0.2.23")
            self.click(609, 539)
            self.wait_change(revision)
            expected = {**initial, "dns.mode": "custom-doh", "dns.endpoint": "https://192.0.2.23/dns-query"}
            need(self.data("settings", "show") == expected, "GUI DNS normalization")
        self.observe("after")

        def snapshot():
            saved = [self.data(*args) for args in (
                ("settings", "show"), ("source", "show"), ("subscriptions", "list")
            )]
            if case in ("C03", "C04"):
                # Row references are controller-scoped. Resolve in each owner
                # before comparing the selected position and ordered contents.
                rows = self.rows()
                selected = self.data("status")["selectedLocationId"]
                ids = [row["id"] for row in rows]
                need(selected is None or selected in ids, "unknown selected location")
                saved.append(([row["name"] for row in rows], None if selected is None else ids.index(selected)))
            if case == "C05":
                saved.append(self.data("routing", "show")["routing"]["rules"])
            return saved

        before = snapshot()
        self.cold()
        need(snapshot() == before, "cold GUI state")
