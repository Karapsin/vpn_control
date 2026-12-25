"""Native Android product checks using public controls and the visible accessibility hierarchy."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import re
from pathlib import Path
import uuid

from scripts.android_parity import Device, PACKAGE, require, write_once
from scripts.android_parity_reset import os_idle, quiescent


CASES = {
    "P01": "Select saved, empty, remembered, explicit and All subscription sources",
    "P02": "Add, deduplicate, rename, edit and delete subscriptions in both frontends",
    "P03": "Import subscriptions, reject stale drafts and preserve cancelled input",
    "P04": "Edit, select and remove saved locations and reject duplicates and read-only writes",
    "P05": "Import and export location documents through the system picker across recreation",
    "P06": "Choose language, normalize validation settings and persist refresh policy",
    "P07": "Change DNS and connection mode and reject stale saves",
    "P08": "Edit routing domains, ignore rules, QUIC and filtered app assignments",
    "P09": "Recover operation records, inspect guards and reopen a committed configuration",
    "P10": "Inspect statistics and logs and verify private diagnostic export and redaction",
}

ALL = "__all_subscriptions__"
ONE = "https://one.example.test/sub"
TWO = "https://two.example.test/sub"
SOCKS = "socks://127.0.0.1:19301#Alpine"
OTHER = "socks://127.0.0.1:19302#Birch"


def bounds(node):
    match = re.fullmatch(r"\[(\d+),(\d+)]\[(\d+),(\d+)]", node.get("bounds", ""))
    require(match, "Missing native input bounds")
    x1, y1, x2, y2 = map(int, match.groups())
    require(x1 < x2 and y1 < y2, "Empty native input bounds")
    return x1, y1, x2, y2


def labels(node):
    values = [value for key in ("text", "content-desc") if (value := node.get(key))]
    # Compose can expose an editor's description on a passive, coextensive child.
    if (node.get("class") == "android.widget.EditText" and node.get("package") == PACKAGE
            and node.get("bounds") and not node.get("content-desc")):
        values.extend(child.get("content-desc") for child in node
                      if child.get("content-desc") and child.get("package") == PACKAGE
                      and child.get("bounds") == node.get("bounds") and child.get("clickable") == "false"
                      and child.get("focusable") == "false")
    return values


def visible(tree, name, *, contains=False, package=PACKAGE):
    return [n for n in tree.iter("node") if (not package or n.get("package") == package)
            and any(name in value if contains else value == name for value in labels(n))]


def unique(nodes, reason):
    require(len(nodes) == 1, reason)
    return nodes[0]


def replace_text(d, package, prior, value):
    """Prove the exact draft contents before any submit can follow an input burst."""
    require(value.isascii() and not any(c.isspace() for c in value), "UI keyboard fixture must use one ASCII token")

    def focused_text():
        nodes = d.wait(lambda: [n for n in d.screen().iter("node") if n.get("package") == package
                                 and n.get("class") == "android.widget.EditText" and n.get("focused") == "true"])
        return unique(nodes, "Ambiguous native input focus").get("text", "")

    current = focused_text()
    require(current == prior, "The editor did not open on the expected input")
    # Android Q can consume only a prefix of a large Delete key burst.
    # A shorter residual is still an unsaved draft. Never append to it.
    for _ in range(6):
        if not current:
            break
        d.shell("input", "keyevent", "KEYCODE_MOVE_END", *(["KEYCODE_DEL"] * (len(current) + 1)))
        remaining = focused_text()
        if remaining == current:
            # A delayed cursor move can leave the caret before the suffix.
            d.shell("input", "keyevent", *(["KEYCODE_FORWARD_DEL"] * (len(current) + 1)))
            remaining = focused_text()
        require(len(remaining) < len(current) and remaining in current, "The native input was not cleared safely")
        current = remaining
    require(not current, "Some previous input remains")
    d.shell("input", "text", value)
    require(focused_text() == value, "Entered text differs from the expected draft")


class Ui:
    def __init__(self, d):
        self.d = d

    def node(self, text, *, contains=False, package=PACKAGE, scroll=False, timeout=12, text_only=False):
        def find():
            found = visible(self.d.screen(), text, contains=contains, package=package)
            return [node for node in found if node.get("text")] if text_only else found

        if scroll:
            nodes = find()
            for _ in range(4):
                if nodes:
                    break
                self.scroll()
                nodes = find()
        else:
            nodes = self.d.wait(find, timeout=timeout)
        return unique(nodes, "Expected a single visible element for " + text)

    def touch(self, node):
        require(node.get("enabled") == "true", "Native control is disabled")
        x1, y1, x2, y2 = bounds(node)
        self.d.shell("input", "tap", (x1 + x2) // 2, (y1 + y2) // 2)

    def tap(self, text, **kwargs):
        self.touch(self.node(text, **kwargs))

    def tab(self, name):
        def items():
            return [n for n in self.d.screen().iter("node")
                    if n.get("package") == PACKAGE and n.get("content-desc") == name]
        self.touch(unique(self.d.wait(items), "Expected one navigation tab"))

    def back(self):
        self.d.shell("input", "keyevent", "KEYCODE_BACK")

    def scroll(self, *, up=False):
        tree = self.d.screen()
        groups = [n for n in tree.iter("node") if n.get("package") == PACKAGE and n.get("scrollable") == "true"
                  and n.get("class") != "android.widget.EditText"]
        require(groups, "The requested control is absent and the screen is not scrollable")
        x1, y1, x2, y2 = max((bounds(n) for n in groups), key=lambda area: area[3] - area[1])
        x = x1 + (x2 - x1) // 3
        low, high = y1 + (y2 - y1) // 5, y2 - (y2 - y1) // 5
        self.d.shell("input", "swipe", x, low if up else high, x, high if up else low, 520)

    def switches(self):
        return [n for n in self.d.screen().iter("node") if n.get("package") == PACKAGE
                and n.get("checkable") == "true" and n.get("class") != "android.widget.CheckBox"]

    def switch(self, checked):
        rows = self.d.wait(self.switches)
        node = unique(rows, "Expected one visible switch")
        require(node.get("checked") == str(checked).lower(), "Switch does not reflect the committed value")
        return node

    def fields(self):
        return sorted([n for n in self.d.screen().iter("node")
                       if n.get("package") == PACKAGE and n.get("class") == "android.widget.EditText"],
                      key=lambda node: bounds(node)[1])

    def field(self, index=0):
        return self.d.wait(lambda: (fields if len(fields := self.fields()) > index else None))[index]

    def edit(self, value, index=0, prior=None):
        field = self.field(index)
        self.touch(field)
        replace_text(self.d, PACKAGE, prior or "", value)
        if "mInputShown=true" in self.d.shell("dumpsys", "input_method"):
            self.back()

    def share(self, raw, *, current=False):
        flags = ["--activity-single-top"] if current else []
        result = self.d.shell("am", "start", "-W", *flags, "-a", "android.intent.action.SEND",
                              "-t", "text/plain", "--es", "android.intent.extra.TEXT", raw,
                              "-n", f"{PACKAGE}/.MainActivity")
        require("Status: ok" in result, "Android text share did not resolve")


def checked(d, *args, code="OK", data=None):
    result = d.json(*args, data=data, expect=0 if code == "OK" else 1)
    require(result.get("schemaVersion") == 1 and result.get("code") == code
            and result.get("ok") is (code == "OK") and result.get("final") is True
            and result.get("controllerId") and result.get("requestId")
            and type(result.get("configurationRevision")) is int, "Unexpected product result")
    return result


def operation(rows, *, owner, name, code, revision):
    row = unique(rows, "The GUI must submit exactly one new owner operation")
    require(row.get("controllerId") == owner and row.get("operation") == name and row.get("requestId")
            and row.get("id") and row.get("final") is True and row.get("configurationRevision") == revision
            and row.get("code") == code and row.get("phase") == ("succeeded" if code == "OK" else "failed"),
            "The terminal owner entry does not match the GUI action")
    return row


class Product:
    def __init__(self, d: Device):
        self.d = d
        self.ui = Ui(d)
        self.actions = []
        self.epochs = []
        initial = checked(d, "source", "show")
        require(initial["configurationRevision"] == 0 and initial["data"] == {"mode": "subscription", "subscriptionId": ""},
                "Product cases require a fresh application")
        self.bind(initial)
        # Serialize incidental AppFuse opens on Q. Deliberate client contention
        # in the operations scenario still uses concurrent public clients.
        with ThreadPoolExecutor(max_workers=1 if d.api == 29 else 3) as readers:
            subscriptions = readers.submit(self.read, "subscriptions", "list")
            locations = readers.submit(self.read, "locations", "list")
            operations = readers.submit(self.read, "operations", "list")
        require(subscriptions.result()["subscriptions"] == [] and locations.result()["locations"] == []
                and operations.result()["operations"] == [], "Unexpected fixture data")
        self.d.launch()

    def bind(self, reply):
        self.owner = reply["controllerId"]
        self.revision = reply["configurationRevision"]
        self.epochs.append(self.owner)
        self.handles = set()

    def read(self, *args):
        result = checked(self.d, *args)
        require(result["controllerId"] == self.owner and result["configurationRevision"] == self.revision,
                "A read observed an unexpected owner or revision")
        return result["data"]

    def command(self, *args, raw=None, code="OK", change=True):
        data = raw.encode() if raw is not None else None
        require(change or args[:2] == ("diagnostics", "export"), "Unexpected operation without revision guard")
        revision = ("--if-revision", str(self.revision)) if change else ()
        result = checked(self.d, "--controller-id", self.owner, *revision, *args, code=code, data=data)
        expected = self.revision + int(change and code == "OK")
        require(result["controllerId"] == self.owner and result["configurationRevision"] == expected,
                "A guarded CLI command observed an unexpected owner or revision")
        self.revision = expected
        if result.get("operationId"):
            self.handles.add(result["operationId"])
        parts = 3 if args[:2] == ("routing", "apps") else 2
        self.actions.append(dict(frontend="cli", command=".".join(args[:parts]), code=code, revision=expected,
                                 request=result["requestId"], operation=result.get("operationId")))
        return result

    def gui(self, name, click, *, code="OK", change=True):
        click()

        def settled():
            result = checked(self.d, "operations", "list")
            require(result["controllerId"] == self.owner, "Application owner changed during a GUI action")
            rows = [row for row in result["data"]["operations"] if row["id"] not in self.handles]
            return rows if rows and all(row["final"] for row in rows) else None

        expected = self.revision + int(change and code == "OK")
        row = operation(self.d.wait(settled, timeout=30), owner=self.owner, name=name, code=code, revision=expected)
        self.revision = expected
        self.handles.add(row["id"])
        self.actions.append(dict(frontend="gui", command=name, code=code, revision=expected,
                                 request=row["requestId"], operation=row["id"]))
        return row

    def source(self, mode, subscription=None):
        require(self.read("source", "show") == {"mode": mode, "subscriptionId": subscription},
                "Source selection did not persist exactly")

    def terminal(self):
        proof = quiescent(self.d)
        require(proof["controllerId"] == self.owner and proof["configurationRevision"] == self.revision
                and proof["receipt"] is None and proof["operations"] == sorted(self.handles),
                "The terminal owner or operation inventory changed")
        return proof

    def cold(self):
        before = self.terminal()
        write_once(self.d.root / "cold-reopen.json", before)
        self.d.stop_app()
        result = checked(self.d, "source", "show")
        require(result["controllerId"] != self.owner, "Application owner survived a cold reopen")
        self.bind(result)
        self.d.launch()

    def subscribe(self, url=ONE, name="First"):
        return self.command("subscriptions", "add", "--source", url, "--name", name)["data"]["id"]


def sources(p):
    ui = p.ui
    ui.tab("Profile")
    ui.node("Profile Source")
    p.gui("source.set", lambda: ui.touch(ui.switch(True)))
    p.source("current-locations")
    ui.node("Saved Locations")
    p.gui("source.set", lambda: ui.touch(ui.switch(False)))
    p.source("subscription", "")
    ui.node("Subscription")
    first = p.subscribe()
    second = p.subscribe(TWO, "Second")
    p.source("subscription", second)
    p.gui("source.set", lambda: ui.tap("First •", contains=True, scroll=True))
    p.source("subscription", first)
    ui.scroll(up=True)
    p.gui("source.set", lambda: ui.tap("All •", contains=True))
    p.source("subscription", ALL)
    p.command("source", "set", "current-locations")
    p.source("current-locations")
    ui.node("Saved Locations")
    p.command("source", "set", "subscription")
    p.source("subscription", ALL)
    ui.node("All •", contains=True)
    p.command("source", "set", "subscription", first)
    p.gui("source.set", lambda: ui.touch(ui.switch(True)))
    p.source("current-locations")
    p.cold()
    ui.tab("Profile")
    ui.node("Saved Locations")
    p.gui("source.set", lambda: ui.touch(ui.switch(False)))
    p.source("subscription", first)
    ui.node("Selected profile: First")
    return dict(remembered=True, empty=True, all=True)


def subscription(p, ident, name, source):
    row = p.read("subscriptions", "show", ident)
    require(row["id"] == ident and row["name"] == name and row["source"] == source,
            "Subscription identity, name or source changed")


def add_subscription(ui, url, name):
    ui.tap("Add new subscription", text_only=True, scroll=True)
    ui.edit(url)
    ui.edit(name, 1)


def subscriptions(p):
    ui = p.ui
    ui.tab("Profile")
    add_subscription(ui, ONE, "First")
    p.gui("subscriptions.add", lambda: ui.tap("Save Remote Source", scroll=True))
    item = unique(p.read("subscriptions", "list")["subscriptions"], "Expected one subscription")
    ident = item["id"]
    subscription(p, ident, "First", ONE)
    p.source("subscription", ident)
    ui.tap("Rename subscription", scroll=True)
    ui.edit(TWO, prior=ONE)
    ui.edit("Changed", 1, prior="First")
    p.gui("subscriptions.update", lambda: ui.tap("Save"))
    subscription(p, ident, "Changed", TWO)

    p.command("subscriptions", "update", ident, "--source", ONE, "--name", "CliName")
    ui.node("CliName •", contains=True, scroll=True)
    ui.tap("Rename subscription")
    require(ONE in ui.field().get("text", "") and "CliName" in ui.field(1).get("text", ""),
            "CLI mutation is missing from the reopened dialog")
    ui.tap("Cancel")
    add_subscription(ui, ONE, "Merged")
    p.gui("subscriptions.add", lambda: ui.tap("Save Remote Source", scroll=True))
    subscription(p, ident, "Merged", ONE)
    require(len(p.read("subscriptions", "list")["subscriptions"]) == 1, "Duplicate source created a second identity")
    p.gui("subscriptions.delete", lambda: ui.tap("Delete subscription", scroll=True))
    require(not p.read("subscriptions", "list")["subscriptions"], "GUI deletion did not remove the only source")
    p.source("subscription", "")
    other = p.subscribe(TWO, "Removable")
    ui.node("Removable •", contains=True, scroll=True)
    p.command("subscriptions", "delete", other)
    ui.node("Add new subscription", text_only=True)
    require(not visible(p.d.screen(), "Removable", contains=True), "CLI deletion left a stale rendered row")
    return dict(stableId=ident, deduplicated=True, deleted=2)


@contextmanager
def downloads_input(d, content, extension):
    require(extension in {"json", "txt"}, "Invalid picker fixture type")
    name = "vpn-" + uuid.uuid4().hex[:12] + "." + extension
    path = d.root / name
    with path.open("xb") as stream:
        stream.write(content)
    remote = "/sdcard/Download/" + name
    sha = hashlib.sha256(content).hexdigest()
    d.shell("test", "!", "-e", remote)
    write_once(d.root / (name + ".intent.json"), dict(path=remote, sha256=sha))
    d.adb_run("push", path, remote)
    try:
        require(d.shell("sha256sum", remote).split() == [sha, remote], "Picker fixture digest differs")
        d.shell("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", "file://" + remote)
        yield name
    finally:
        remove_download(d, remote, sha)


def remove_download(d, remote, sha):
    require(re.fullmatch(r"/sdcard/Download/vpn-[a-f0-9]{12}\.(json|txt)", remote)
            and d.shell("sha256sum", remote).split() == [sha, remote], "Cannot establish ownership of this file")
    d.shell("rm", remote)
    d.shell("test", "!", "-e", remote)
    d.shell("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d", "file://" + remote)
    write_once(d.root / (remote.rsplit("/", 1)[-1] + ".removed.json"), dict(path=remote, sha256=sha))


def documents(d):
    def find():
        tree = d.screen()
        packages = {n.get("package") for n in tree.iter("node")
                    if n.get("package") in {"com.android.documentsui", "com.google.android.documentsui"}}
        if not packages:
            return None
        return tree, unique(list(packages), "Several document pickers are visible")
    return d.wait(find, timeout=22)


def pick_document(ui, name):
    tree, package = documents(ui.d)
    if not visible(tree, name, package=package):
        roots = [n for n in tree.iter("node") if n.get("package") == package
                 and n.get("content-desc") in {"Show roots", "Show navigation drawer"}]
        ui.touch(unique(roots, "No DocumentsUI roots button"))
        ui.tap("Downloads", package=package, text_only=True)
    ui.tap(name, package=package, text_only=True)


def clipboard_import(ui):
    d = ui.d
    ui.touch(ui.field())
    field = d.wait(lambda: next((item for item in ui.fields() if item.get("focused") == "true"), None))
    require(field.get("text") == ONE, "The editor must contain only the synthetic clipboard fixture")
    x1, y1, x2, y2 = bounds(field)
    # Select the complete URL with a native long press and drag on the first line.
    y = y1 + (y2 - y1) // 4
    d.shell("input", "draganddrop", x1 + (x2 - x1) // 13, y, x2 - (x2 - x1) // 25, y, 700)
    d.screen()
    d.screenshot()
    d.shell("input", "keyevent", "KEYCODE_COPY")
    if "mInputShown=true" in d.shell("dumpsys", "input_method"):
        ui.back()
    ui.tap("Clear remote source")
    require(not ui.field().get("text"), "Clipboard destination was not empty")
    ui.tap("Import", text_only=True)
    ui.tap("Clipboard", text_only=True)
    require(ui.field().get("text") == ONE, "The clipboard import changed the synthetic URL")


def decline_camera(ui):
    ui.tap("Import", text_only=True)
    ui.tap("QR", text_only=True)
    packages = {"com.android.permissioncontroller", "com.google.android.permissioncontroller"}

    def prompt():
        tree = ui.d.screen()
        if not any(n.get("package") in packages and "VPN Control" in n.get("text", "")
                   and "pictures" in n.get("text", "") for n in tree.iter("node")):
            return None
        return [n for n in tree.iter("node") if n.get("package") in packages
                and n.get("resource-id", "").endswith(":id/permission_deny_button")]

    ui.touch(unique(ui.d.wait(prompt), "Missing camera permission denial"))
    ui.node("Barcode Scanner")
    ui.tap("OK")
    require(ui.field().get("text") == ONE, "QR denial changed the subscription draft")


def subscriptions_import(p):
    ui, d = p.ui, p.d
    ui.share(ONE)
    require(ONE in ui.field().get("text", ""), "Android share did not open a subscription draft")
    require(not p.read("subscriptions", "list")["subscriptions"], "A shared draft was saved without confirmation")
    ui.edit("Imported", index=1)
    p.command("settings", "set", "validation.retry-count", "2")
    p.gui("subscriptions.add", lambda: ui.tap("Save Remote Source", scroll=True), code="CONFLICT")
    require(ONE in ui.field().get("text", "") and "Imported" in ui.field(1).get("text", ""),
            "Stale submission discarded an unsaved import")
    require(not p.read("subscriptions", "list")["subscriptions"], "A stale import was committed")
    ui.tap("Close subscription editor")
    ui.tap("Add new subscription", text_only=True, scroll=True)
    # Use an entirely synthetic clip. A draft is not implicitly committed by any import source.
    ui.tap("Clear remote source")
    ui.edit(ONE)
    clipboard_import(ui)
    decline_camera(ui)
    ui.tap("Import", text_only=True)
    ui.tap("File", text_only=True)
    documents(d)
    ui.back()
    ui.node("Close subscription editor")
    require(ui.field().get("text") == ONE, "File cancellation changed the clipboard draft")
    with downloads_input(d, TWO.encode(), "txt") as name:
        ui.tap("Import", text_only=True)
        ui.tap("File", text_only=True)
        pick_document(ui, name)
        require(TWO in ui.field().get("text", ""), "File contents did not reach the original subscription editor")
    p.gui("subscriptions.add", lambda: ui.tap("Save Remote Source", scroll=True))
    item = unique(p.read("subscriptions", "list")["subscriptions"], "Expected one imported subscription")
    subscription(p, item["id"], "", TWO)
    return dict(share=True, cancellation=True, file=True, stale=True, clipboard=True, cameraDenied=True)


def add_location(ui, raw):
    ui.tap("Add Location", text_only=True)
    ui.edit(raw)


def locations(p, peers):
    d, ui = p.d, p.ui
    p.command("source", "set", "current-locations")
    ui.tab("Locations")
    add_location(ui, SOCKS)
    p.gui("locations.add", lambda: ui.tap("Save"))
    require(p.read("locations", "list")["locations"] == [{"name": "Saved location: Alpine", "index": 1}],
            "Saved row does not match its GUI position")
    ui.node("Saved location: Alpine")
    add_location(ui, SOCKS)
    p.gui("locations.add", lambda: ui.tap("Save"), code="INVALID_ARGUMENT")
    ui.node("Location already saved: #1")
    ui.tap("OK")
    require(SOCKS in ui.field().get("text", ""), "Duplicate rejection discarded the draft")
    ui.tap("Cancel")
    duplicate = p.command("locations", "add", "--input", "-", raw=SOCKS, code="INVALID_ARGUMENT")
    require(duplicate["messageKey"] == "LOCATION_ALREADY_SAVED" and duplicate["messageArgs"] == ["#1"]
            and "Alpine" not in json.dumps(duplicate), "CLI duplicate did not report just the visible row")
    p.gui("locations.select", lambda: ui.tap("Select this location"))
    initial = p.read("status")["selectedLocationId"]
    require(initial, "The GUI selection is absent from status")
    ui.tap("Edit location")
    require("Alpine" in ui.field().get("text", ""), "Unexpected saved row")
    ui.share(OTHER, current=True)
    require(OTHER in ui.field().get("text", ""), "Sharing into the open editor replaced its target")
    p.gui("locations.update", lambda: ui.tap("Save"))
    changed = p.read("status")["selectedLocationId"]
    require(changed and changed != initial, "Selected location identity was not updated")
    selected = p.read("locations", "show", "Saved location: Birch")
    require(json.loads(selected["configuration"])["raw_link"] == OTHER, "Saved location configuration differs")
    p.command("locations", "update", "1", "--input", "-", raw=SOCKS)
    ui.node("Saved location: Alpine")
    require(p.read("status")["selectedLocationId"] == initial, "CLI update did not restore selected identity")
    p.gui("locations.delete", lambda: ui.tap("Delete location"))
    require(not p.read("locations", "list")["locations"] and p.read("status")["selectedLocationId"] is None,
            "Deleting a selected row retained its selection")

    # Populate the read-only source from a guest-trusted, isolated endpoint.
    peers.subscriptions["primary"] = peers.body("A")
    ident = p.subscribe(peers.url(), "Remote")
    p.command("subscriptions", "refresh", ident)
    require(peers.seen("subscription", name="primary", via="direct"), "The saved endpoint was not fetched directly")
    cached = [{"name": "Subscription: A", "index": 1}]
    require(p.read("locations", "list")["locations"] == cached, "Remote row missing")
    ui.node("Subscription: A")
    ui.tap("Edit location")
    require(peers.location("A") in ui.field().get("text", ""), "Read-only row is not inspectable")
    p.gui("locations.update", lambda: ui.tap("Save"), code="READ_ONLY_SOURCE")
    ui.node("Read-only location")
    ui.node("Subscription locations are read-only. Switch to Saved Locations to save edits.")
    ui.tap("OK")
    ui.tap("Cancel")
    p.gui("locations.delete", lambda: ui.tap("Delete location"), code="READ_ONLY_SOURCE")
    ui.node("Subscription locations are read-only. Switch to Saved Locations to delete them.")
    ui.tap("OK")
    p.command("locations", "delete", "1", code="READ_ONLY_SOURCE")
    p.command("locations", "update", "1", "--input", "-", raw=SOCKS, code="READ_ONLY_SOURCE")
    require(p.read("locations", "list")["locations"] == cached, "Read-only rejection changed the remote source")
    return dict(duplicateOrdinal=1, selectedIdentityRestored=True, readOnlyRows=1)


def resumed(d, orientation):
    from scripts.android_parity_installer_session import activity_identity
    def current():
        identity = activity_identity(d.shell("dumpsys", "activity", "top"), {PACKAGE})
        return identity if identity and identity["orientation"] == orientation else None
    return d.wait(current)


def recreated(original, rotated, restored):
    return (all(row["package"] == PACKAGE and row["record"] == original["record"] and row["pid"] == original["pid"]
                for row in (original, rotated, restored))
            and (original["orientation"], rotated["orientation"], restored["orientation"]) == ("port", "land", "port")
            and len({original["activity"], rotated["activity"], restored["activity"]}) == 3)


def deliver_after_rotation(p, opening, action, deliver):
    from scripts.android_parity_installer_session import landscape
    d = p.d
    documents(d)
    with landscape(d, identity={"case": "P05", "opened": action, "owner": p.owner}):
        documents(d)
        deliver()
        rotated = resumed(d, "land")
    restored = resumed(d, "port")
    require(recreated(opening, rotated, restored), "The picker result did not reach a recreated application Activity")
    write_once(d.root / (action + ".recreated.json"), dict(original=opening, rotated=rotated, restored=restored))


def location_transfer(p):
    from scripts.android_parity_documents import encode_document, private_export, socks_document
    d, ui = p.d, p.ui
    p.command("source", "set", "current-locations")
    ui.tab("Locations")
    initial = socks_document(2, prefix="Shore")
    with downloads_input(d, encode_document(initial), "json") as name:
        opening = resumed(d, "port")
        ui.tap("Import", text_only=True)
        ui.tap("File", text_only=True)
        deliver_after_rotation(p, opening, "locations.import",
                               lambda: p.gui("locations.import", lambda: pick_document(ui, name)))
    expected = [{"index": i, "name": "Saved location: " + row["remarks"]}
                for i, row in enumerate(initial["locations"], 1)]
    require(p.read("locations", "list")["locations"] == expected, "Picker import changed the saved rows")
    raw = private_export(d, d.root / "locations-private.json", "locations", "export", owner=p.owner)
    require(json.loads(raw)["locations"] == initial["locations"], "CLI export differs from the picker document")

    opening = resumed(d, "port")
    ui.tap("Export", text_only=True)
    ui.tap("File", text_only=True)
    tree, package = documents(d)
    name = "vpn-" + uuid.uuid4().hex[:12] + ".json"
    remote = "/sdcard/Download/" + name
    d.shell("test", "!", "-e", remote)
    title = unique([n for n in tree.iter("node") if n.get("package") == package
                    and n.get("class") == "android.widget.EditText"], "Missing DocumentsUI file name")
    prior = title.get("text", "")
    require(prior.startswith("vpn-control-locations-"), "Unexpected exporter file name")
    p.command("locations", "update", "1", "--input", "-", raw=OTHER)
    write_once(d.root / (name + ".intent.json"), dict(path=remote, action="create-document"))

    def save():
        # DocumentsUI restores the original suggested name on recreation.
        title = unique([n for n in d.screen().iter("node") if n.get("package") == package
                        and n.get("class") == "android.widget.EditText" and n.get("text") == prior],
                       "Missing rotated DocumentsUI file name")
        ui.touch(title)
        replace_text(d, package, prior, name)
        if "mInputShown=true" in d.shell("dumpsys", "input_method"):
            ui.back()
        tree = d.screen()
        require(visible(tree, name, package=package), "The system picker changed the proposed file name")
        controls = [n for n in tree.iter("node") if n.get("package") == package
                    and n.get("enabled") == "true" and n.get("text", "").casefold() == "save"]
        ui.touch(unique(controls, "Expected one enabled save button in DocumentsUI"))

    deliver_after_rotation(p, opening, "locations.export", save)
    ui.node("Saved location: Birch")
    data = d.adb_run("exec-out", "cat", remote).stdout
    require(json.loads(data)["locations"] == initial["locations"], "Output was rebased to newer rows during recreation")
    remove_download(d, remote, hashlib.sha256(data).hexdigest())
    ui.share(SOCKS)
    require(SOCKS in ui.field().get("text", ""), "Shared text opened the wrong location draft")
    p.gui("locations.add", lambda: ui.tap("Save"))
    observed = p.read("locations", "list")["locations"]
    require(len(observed) == 3 and {item["name"] for item in observed} ==
            {"Saved location: Alpine", "Saved location: Birch", "Saved location: Shore00001"},
            "Shared location did not join the selected source")
    p.cold()
    require(p.read("locations", "list")["locations"] == observed, "Location import changed during cold reopen")
    return dict(imported=2, afterShare=3, pinnedExport=True, activityRecreations=2)


def menu(ui, name):
    ui.tap("Additional settings")
    ui.tap(name, text_only=True, scroll=True)


def settings(p):
    ui = p.ui
    languages = p.read("settings", "languages")["languages"]
    require({"en", "es", "system"} <= {row["code"] for row in languages}, "Missing language choices")
    menu(ui, "Language")
    ui.edit("English")
    p.gui("settings.apply", lambda: ui.tap("en"))
    require(p.read("settings", "show", "language") == {"language": "en"}, "Language choice was not committed")
    p.command("settings", "set", "language", "es")
    ui.node("Ajustes adicionales")
    ui.node("Perfil")
    p.command("settings", "set", "language", "en")
    menu(ui, "Location Test Settings")
    ui.edit("0", 1, prior="3")
    ui.edit("99", 2, prior="3")
    p.gui("settings.apply", lambda: ui.tap("Save"))
    persisted = p.read("settings", "show")
    require(persisted["validation.batch-size"] == 1 and persisted["validation.subscription-refresh-concurrency"] == 8,
            "GUI validation did not normalize the lower and upper bounds")
    p.command("settings", "apply", "--input", "-", raw=json.dumps({
        "validation.batch-size": 4, "validation.subscription-refresh-concurrency": 5, "validation.retry-count": 2,
    }))
    menu(ui, "Location Test Settings")
    require([node.get("text") for node in ui.fields()][1:4] == ["4", "5", "2"],
            "CLI validation values did not reach the dialog")
    ui.tap("Cancel")
    menu(ui, "Subscription Auto-Refresh")
    ui.tap("Every hour")
    p.gui("settings.apply", lambda: ui.tap("Save"))
    require(p.read("settings", "show", "refresh.policy") == {"refresh.policy": "every-hour"},
            "Refresh policy did not persist")
    p.command("settings", "set", "refresh.policy", "off")
    p.cold()
    persisted = p.read("settings", "show")
    require(persisted["refresh.policy"] == "off" and persisted["validation.batch-size"] == 4
            and persisted["language"] == "en", "Cold reopen changed settings")
    return dict(languageChoices=len(languages), normalized=True, refreshDisabled=True)


def dns(p):
    ui = p.ui
    endpoint = "https://resolver.example.test/dns-query"
    menu(ui, "Custom DNS")
    ui.tap("Custom DNS over HTTPS (DoH)")
    ui.edit(endpoint)
    p.command("settings", "set", "validation.retry-count", "2")
    p.gui("settings.apply", lambda: ui.tap("Save"), code="CONFLICT")
    require(endpoint in ui.field().get("text", "") and p.read("settings", "show", "dns.mode") == {"dns.mode": "automatic"},
            "A stale DNS dialog wrote or discarded input")
    ui.tap("Cancel")
    menu(ui, "Custom DNS")
    ui.tap("Custom DNS over HTTPS (DoH)")
    ui.edit(endpoint)
    p.gui("settings.apply", lambda: ui.tap("Save"))
    persisted = p.read("settings", "show")
    require(persisted["dns.mode"] == "custom-doh" and persisted["dns.endpoint"] == endpoint,
            "Saved endpoint differs from GUI input")
    p.gui("settings.set", lambda: menu(ui, "VPN / Proxy Mode"))
    state = p.read("status")
    require(state["configuredMode"] == "proxy-only" and state["restartRequired"] is False
            and state["runtimeRunning"] is False, "A stopped mode selection started or marked a runtime pending")
    ui.node("Proxy-only mode")
    p.command("settings", "set", "mode", "vpn")
    ui.node("VPN mode")
    ui.back()
    p.cold()
    menu(ui, "Custom DNS")
    require(endpoint in ui.field().get("text", ""), "Endpoint was lost after reopening")
    ui.tap("Automatic secure DNS")
    p.gui("settings.apply", lambda: ui.tap("Save"))
    require(p.read("settings", "show", "dns.mode") == {"dns.mode": "automatic"}, "DNS mode failed to reset")
    return dict(stale=True, persisted=True, stoppedRestartRequired=False)


def routing(p):
    from scripts.android_parity_documents import private_export
    ui, d = p.ui, p.d

    def rules():
        document = p.read("routing", "show")["routing"]
        require(document["version"] == 7, "Unexpected routing document")
        return document["rules"]

    domain = "direct.example.test"
    p.gui("routing.set", lambda: menu(ui, "Use Rules"))
    require(rules()["ignore_rules"] is True, "Home switch did not disable rules")
    ui.node("Rules are off.")
    p.command("routing", "set", "ignore-rules", "false")
    ui.node("Rules are active.")
    ui.back()
    ui.tab("Rules")
    ui.tap("+", scroll=True)

    # A center tap must stay in the editor even though opening it already requests focus.
    def focused_domain():
        return [n for n in ui.fields() if n.get("focused") == "true" and "Direct Domains" in labels(n)]

    ui.touch(unique(d.wait(focused_domain), "Expected one focused domain input"))
    d.wait(focused_domain)
    d.shell("input", "text", domain)
    d.wait(lambda: any(n.get("text") == domain and n.get("focused") == "true" for n in ui.fields()))
    p.gui("routing.import", lambda: d.shell("input", "keyevent", "KEYCODE_ENTER"))
    committed = rules()
    require(committed["direct_domain_suffixes"] == [domain], "Domain was not added")
    exported = private_export(d, d.root / "routing-private.json", "routing", "export", owner=p.owner)
    require(json.loads(exported)["rules"] == committed, "Private export differs from displayed rules")

    def committed_chip():
        tree = d.screen()
        require(not all(visible(tree, label) for label in ("QR", "Clipboard", "File")),
                "Enter opened a transfer menu after saving the domain")
        return visible(tree, domain)

    unique(d.wait(committed_chip), "The committed domain must appear once")
    if not visible(d.screen(), "Export"):
        ui.scroll(up=True)
    ui.tap("Export", text_only=True)
    ui.tap("Clipboard", text_only=True)
    p.gui("routing.import", lambda: ui.tap("x"))
    require(not rules()["direct_domain_suffixes"], "Domain was not removed")
    ui.tap("Import", text_only=True)
    p.gui("routing.import", lambda: ui.tap("Clipboard", text_only=True))
    require(rules()["direct_domain_suffixes"] == [domain], "Clipboard import did not restore the exported rules")
    ui.node(domain)
    ui.node("Force TCP fallback", scroll=True)
    p.gui("routing.import", lambda: ui.touch(ui.switch(False)))
    require(rules()["block_quic_udp_443"] is True, "QUIC handling did not change")

    # Keep a non-matching package selected throughout filtered bulk removal.
    inventory = p.read("routing", "apps", "list")["apps"]
    candidates = sorted(row["package"] for row in inventory if re.fullmatch(r"[a-z][A-Za-z0-9_.]+", row["package"])
                        and sum(row["package"].casefold() in other["package"].casefold()
                                or row["package"].casefold() in other["label"].casefold()
                                for other in inventory) == 1)
    require(len(candidates) >= 2, "Two uniquely filterable installed applications are required")
    chosen, outside = candidates[:2]
    p.command("routing", "apps", "add", outside)
    ui.tab("Main")
    ui.tab("Rules")
    ui.node("Search apps or packages", scroll=True)
    ui.edit(chosen)
    ui.node("1 shown", scroll=True)
    ui.node("1 selected")
    p.gui("routing.import", lambda: ui.tap("Select All"))
    require(set(rules()["proxy_packages"]) == {chosen, outside}, "The bulk command affected hidden applications")
    filtered = unique(p.read("routing", "apps", "list", "--search", chosen)["apps"], "Filtered catalog differs")
    require(filtered["package"] == chosen and filtered["selected"] is True, "CLI missed the filtered GUI assignment")
    p.gui("routing.import", lambda: ui.tap("Clear All"))
    require(rules()["proxy_packages"] == [outside], "Clearing filtered applications removed a hidden assignment")
    p.command("routing", "apps", "select-all", "--search", chosen)
    ui.tab("Main")
    ui.tab("Rules")
    ui.node("2 selected", scroll=True)
    p.command("routing", "apps", "clear", "--search", outside)
    require(rules()["proxy_packages"] == [chosen], "Filtered CLI removal changed the wrong assignment")
    p.command("routing", "apps", "remove", chosen)
    p.command("routing", "apps", "set", "--input", "-", raw=json.dumps([outside]))
    p.cold()
    final = rules()
    require(final["proxy_packages"] == [outside] and final["direct_domain_suffixes"] == [domain]
            and final["ignore_rules"] is False and final["block_quic_udp_443"] is True,
            "Reopened routing rules do not match the committed document")
    return dict(assigned=outside, filtered=chosen, direct=domain, clipboard=True)


def operations(p, peers):
    import threading
    ui, d = p.ui, p.d
    original = peers.url("secondary")
    source = p.subscribe(original, "Prior")
    ui.tab("Profile")
    ui.tap("Rename subscription", scroll=True)
    require(ui.field().get("text") == original, "The opening did not display the original URL")
    p.command("subscriptions", "update", source, "--source", peers.url(), "--name", "Remote")
    p.gui("subscriptions.update", lambda: ui.tap("Save"), code="CONFLICT")
    require(ui.field().get("text") == original, "A conflicting save lost the original draft")
    ui.tap("Cancel")
    subscription(p, source, "Remote", peers.url())
    ui.node("Remote •", contains=True, scroll=True)
    gate = peers.blocks["primary"] = threading.Event()
    busy = []

    def refresh():
        try:
            ui.tap("Refresh Active", scroll=True)
            d.wait(lambda: peers.seen("subscription", name="primary", via="direct"))
            with ThreadPoolExecutor(max_workers=2) as readers:
                pending = readers.submit(p.read, "operations", "list")
                blocked = readers.submit(checked, d, "--controller-id", p.owner, "--if-revision", str(p.revision),
                                         "settings", "set", "validation.retry-count", "2", code="BUSY")
            rows = [row for row in pending.result()["operations"] if row["id"] not in p.handles]
            active = unique(rows, "Missing active refresh")
            require(active["operation"] == "subscriptions.refresh" and active["controllerId"] == p.owner
                    and active["phase"] == "running" and active["final"] is False and active["cancellable"] is True
                    and active["totalUnits"] == 1 and active["completedUnits"] == 0, "Refresh progress is unavailable")
            rejected = blocked.result()
            require(rejected["controllerId"] == p.owner and rejected["configurationRevision"] == p.revision
                    and rejected["operationId"] is None, "Concurrent write was admitted while refresh was active")
            busy.append((active, rejected["requestId"]))
        finally:
            gate.set()

    row = p.gui("subscriptions.refresh", refresh)
    active, rejected = unique(busy, "Missing concurrent operation proof")
    require(active["id"] == row["id"] and active["requestId"] == row["requestId"],
            "Refresh progress and completion refer to different requests")
    with ThreadPoolExecutor(max_workers=2) as readers:
        status = readers.submit(checked, d, "operations", "status", row["id"])
        wait = readers.submit(checked, d, "operations", "wait", row["id"])
    for reply in [status.result(), wait.result()]:
        data = reply["data"]
        require(reply["controllerId"] == p.owner and reply["operationId"] == row["id"]
                and reply["configurationRevision"] == p.revision and data["committed"] is True
                and data["refreshedCount"] == 1 and data["failedCount"] == 0
                and data["subscriptions"][0]["id"] == source and data["subscriptions"][0]["locationCount"] == 2,
                "Terminal refresh differed across independent reads")
    require(status.result()["data"] == wait.result()["data"], "Retained operation changed while being inspected")
    require(not peers.seen("subscription", name="secondary"), "A stale draft triggered an unintended fetch")
    previous = p.owner
    p.cold()
    old = checked(d, "--controller-id", previous, "status", code="CONFLICT")
    missing = checked(d, "operations", "status", row["id"], code="NOT_FOUND")
    require(old["controllerId"] == p.owner == missing["controllerId"], "Previous owner was still authoritative")
    p.source("subscription", source)
    require(len(p.read("locations", "list")["locations"]) == 2
            and p.read("settings", "show", "validation.retry-count") == {"validation.retry-count": 1},
            "Committed refresh or denied mutation changed during cold reopening")
    return dict(blocked=rejected, completed=row["id"], previousRejected=old["requestId"])


SECRET = "PRIVATE_TEST_SENTINEL"


def diagnostics(p):
    from scripts.android_parity_documents import private_export
    d, ui = p.d, p.ui
    p.subscribe(ONE + "?token=" + SECRET, "Report")
    ui.tab("Stats")
    ui.node("Session")
    ui.node("Stopped")
    ui.node("Connection Log", scroll=True)
    stats = p.read("stats")
    logs = p.read("logs", "--limit", "10")
    require(stats["running"] is False and stats["successfulStarts"] == stats["successfulStops"] == 0
            and len(logs["entries"]) <= 10 and SECRET not in json.dumps(logs), "Unexpected idle stats or log disclosure")
    ui.tab("Main")
    row = p.gui("diagnostics.export", lambda: ui.tap("Export Diagnostics", scroll=True), change=False)
    def chooser():
        return [n for n in d.screen().iter("node") if n.get("package") in
                {"android", "com.android.intentresolver", "com.google.android.intentresolver"}
                and any("diagnostics" in value.casefold() for value in labels(n))]
    d.wait(chooser)
    d.screenshot()
    ui.back()
    ui.node("Export Diagnostics")
    status = checked(d, "operations", "status", row["id"])
    require(status["operationId"] == row["id"] and status["controllerId"] == p.owner
            and "content" not in status["data"], "Status exposed diagnostics content")
    retained = [private_export(d, d.root / f"retained-{number}.txt", "operations", "wait", row["id"], owner=p.owner)
                for number in (1, 2)]
    require(retained[0] == retained[1], "Retained GUI export changed on retrieval")
    target = d.root / "cli-report.txt"
    direct = p.command("diagnostics", "export", "--output", str(target), change=False)
    require("content" not in direct["data"] and target.is_file() and not target.is_symlink()
            and target.stat().st_mode & 0o077 == 0, "CLI destination is not private")
    reports = [retained[0], target.read_bytes()]
    for data in reports:
        lines = data.decode().splitlines()
        require(SECRET not in data.decode() and lines[0] == "VPN Control diagnostics"
                and {"package=" + PACKAGE, "debug=false", "subscriptions_count=1", f"android_sdk={d.api}"} <= set(lines),
                "Diagnostics report contains an unredacted secret or incomplete identity")
    return dict(chooserCancelled=True, reports=[hashlib.sha256(data).hexdigest() for data in reports])


def run(case: str, d: Device) -> dict:
    require(d.shell("am", "get-current-user") == "0"
            and not d.shell("pm", "list", "packages", "org.vpncontrol.parity."), "Unexpected user or probe package")
    os_idle(d.shell("ip", "link"), d.shell("dumpsys", "activity", "services", PACKAGE))
    procedures = {"P01": sources, "P02": subscriptions, "P03": subscriptions_import,
                  "P05": location_transfer, "P06": settings, "P07": dns, "P08": routing, "P10": diagnostics}
    if case in {"P04", "P09"}:
        from scripts.android_parity_installer_tls import trusted
        from scripts.android_parity_runtime_peers import Peers
        with trusted(d) as tls, Peers(d.root, tls) as peers:
            p = Product(d)
            summary = locations(p, peers) if case == "P04" else operations(p, peers)
    else:
        p = Product(d)
        summary = procedures[case](p)
    require(p.actions and all(entry["request"] for entry in p.actions), "No correlated product observations")
    return dict(case=case, observations=summary, actions=p.actions, epochs=p.epochs,
                revision=p.revision, terminal=p.terminal())


def validate(case: str, measurements: dict, *, api: int, artifacts: dict, evidence: Path) -> None:
    from scripts.android_parity_product_validation import validate_product
    validate_product(case, measurements, api=api, artifacts=artifacts, evidence=evidence)
