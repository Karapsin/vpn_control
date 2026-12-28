"""Observable workflows shared by keyboard-only, mixed and mouse-only passes."""

from __future__ import annotations

import base64
from datetime import datetime
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile

from linux_tui_input import prefix, scroll_range, visible
from linux_tui_terminal import Pty, need


def scroll_position(frame):
    progress = scroll_range(frame)
    need(progress, "Expected a visible scroll indicator")
    return int(progress.split("–")[0])


def interaction(p):
    """Disabled control, covered action, focus, double click, scroll and resize."""
    need(p.frame.has("Disconnected") and p.frame.selected("1 Main"), "Unexpected startup state")
    covered = p.frame.find("2 Profile").point
    if p.method != "mouse":
        p.key("Down", lambda f: f.focus and f.focus.label == "Find Best Location")
        p.key("shift+Tab", lambda f: f.focus and f.focus.label == "Connect")
        if isinstance(p.tty.driver, Pty):
            p.tty.suspend()
    if p.method != "keyboard":
        p.point(p.target("Restart Now").point)
    p.act("Help", "Ctrl+P", shortcut="question", repeat=2)
    need(not p.frame.find("1 Main") and not p.frame.has("Operation failed"), "Disabled or covered action fired")
    if p.method != "mouse":
        p.key("2")
        p.key("ctrl+p")
    if p.method != "keyboard":
        p.point(covered)
    p.resize(64, 11)
    need(p.frame.has("Help") and p.frame.find("Close"), "Input leaked through the help modal")
    first = scroll_position(p.frame)
    if p.method != "mouse":
        p.key("Page_Down", lambda f: scroll_position(f) > first)
        p.key("Page_Up", lambda f: scroll_position(f) == first)
    if p.method != "keyboard":
        p.point(p.target("▼").point, expected=lambda f: scroll_position(f) == first + 1)
        p.point(p.target("▲").point, expected=lambda f: scroll_position(f) == first)
        p.point(p.target("▼").point, 5, expected=lambda f: scroll_position(f) > first)
        p.point(p.target("▲").point, 4, expected=lambda f: scroll_position(f) == first)
    p.close("Additional settings")
    p.resize()
    need(p.frame.selected("1 Main") and p.frame.find("Actions"), "Modal changed parent page")


def choose(p, group, option):
    p.act(prefix(group + " ·"), visible(prefix(group + " ‹")))
    p.act(prefix(group + " ‹"), visible(option))
    p.act(option, group + "  ‹ " + option + " ›")


def smoke(ws):
    ws.preflight()
    with ws.client() as p:
        before = ws.disconnected()
        interaction(p)
        p.tab(2)
        p.act("Search", visible("Clear"), shortcut="slash")
        p.text("Search", "q?15 /")
        p.act("Clear", lambda f: not f.find("Clear"))
        p.act("Add new subscription", "Subscription URL")
        p.text("Subscription URL", "https://127.0.0.1:1/private", secret=True)
        p.close("Discard unsaved changes?", "Cancel")
        p.act("Cancel", "••••••••")
        p.close("Discard unsaved changes?", "Cancel")
        p.act("Confirm", "Add new subscription")
        select_saved(p)
        p.tab(3)
        p.act("Import · File", visible("↑ Parent directory"))
        p.close(visible("Add Location"))
        p.tab(4)
        need(p.frame.has("Session") and p.frame.has("Connection Log"), "Missing statistics or logs")
        p.act("Operations", visible("Close"))
        p.close("Connection Log")
        p.tab(5)
        expected = not p.frame.selected("Force TCP fallback")
        p.act("Force TCP fallback", lambda f: f.selected("Force TCP fallback") == expected and f.has("Completed"),
              repeat=2)
        p.tab(1)
        p.act("Actions", visible("Capabilities"), shortcut="ctrl+p")
        p.text("Search", "Capabilities")
        p.act("Capabilities", "Supported features")
        p.close("Additional settings")
        p.act("Update", "Current version")
        p.act("Update status", "Completed")
        p.close("Additional settings")
        p.act("Additional settings", visible(prefix("VPN / Proxy Mode ·")))
        choose(p, "VPN / Proxy Mode", "Proxy Only")
        p.act("Save", lambda f: f.find(prefix("VPN / Proxy Mode · Proxy-only mode")) and f.has("Completed"))
        p.close(visible("Connect"), "Back")
        p.detached()
        p.verify()
    # A pinned read after exit cannot start a new owner. Compare committed
    # state, including an effect that distinguishes one click from two.
    need(ws.disconnected() > before, "No durable revision change")
    need(ws.data("settings", "show")["mode"] == "proxy-only", "Mode did not persist")
    rules = ws.data("routing", "show")["routing"]["rules"]
    need(rules.get("block_quic_udp_443", False) == expected, "Toggle did not commit exactly once")
    need((ws.state / "workspace.json").is_file(), "Controller did not write the workspace")


def committed(f):
    return f.has("Completed") and not f.find("Save") and not f.find("Confirm")


def select_saved(p):
    p.act("Saved Locations", lambda f: committed(f) and f.selected("Saved Locations"))


def private_file(path):
    meta = path.lstat()
    need(path.is_file() and not path.is_symlink() and not meta.st_mode & 0o077 and meta.st_size > 0,
         "Expected non-empty, owner-private export")
    return path.read_bytes()


def configuration(content):
    document = json.loads(content)
    timestamp = document.pop("exported_at", None)
    need(isinstance(timestamp, str) and timestamp.endswith("Z"), "Missing UTC export timestamp")
    try:
        datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError as error:
        raise AssertionError("Invalid export timestamp") from error
    return document


def file_transfers(ws, p, kind, remove, verify):
    for button, suffix in (("JSON", "json"), ("QR", "png")):
        name = f"{kind}.{suffix}"
        p.act("Export · " + button, "File name")
        need(p.frame.has(name), "Incorrect default export path")
        p.act("Save", committed)
        content = private_file(ws.files / name)
        if button == "QR":
            need(content.startswith(b"\x89PNG\r\n\x1a\n"), "Missing QR image")
        else:
            oracle = ws.files / "CLI export.json"
            ws.cli(kind, "export", "--output", str(oracle))
            need(configuration(content) == configuration(private_file(oracle)), "CLI and TUI exported different documents")
            p.act("Export · JSON", "File name")
            p.act("Save", "PERSISTENCE_FAILED")
            need(content == private_file(ws.files / name), "An existing document was overwritten")
            p.close(visible("Export · JSON"), "Cancel")
        remove()
        p.act("Import · " + ("QR" if button == "QR" else "File"), visible(name))
        p.act(name, visible("Confirm"))
        p.act("Confirm", committed)
        verify()


def location(name):
    return re.compile(r"^\d+ " + re.escape(name) + r"(?: ·|$)")


def add_location(p, link, name):
    p.act("Add Location", "Location config")
    p.text("Location config (proxy link or JSON)", link, secret=True)
    p.act("Save", visible(location(name)))


# ZXing 3.5.4 QRCodeWriter, UTF-8, four-module border, 148 px, binary PNG.
# Static loopback fixtures keep the installed guest independent of encoders.
LOCATION_QR = ("socks://127.0.0.1:1082#Scanned",
    "iVBORw0KGgoAAAANSUhEUgAAAJQAAACUAQAAAABdRz15AAAAz0lEQVR4Xu2UwQ0DMQgE6YD+u6QDZwfLSXT5hf0kOk4643kY"
    "w4JjfVjFldzsp1lEZNVaiWNgWlP77ThYJDGyHRMDO5mcsLFdgwI4GNK0XXT7lmFVlcedMp3cXYQ5WCl/JFcVLEyJBxK9azRh"
    "bENBqr05C24tX8Feug2Y1Fb2GQVxMJWgqGgPtoF1DGrQjTRnp7dpdQPD6B89Os8ZnLA9g9WD7WBayV/3bZHmrJ8IYvH3sK4B"
    "WrmY6EJ9B2NDBFrTwNBI32KmT4wJu9jN/og9AFzK3MLbOc0BAAAAAElFTkSuQmCC")
SUBSCRIPTION_QR = ("https://127.0.0.1:4/qr-edit",
    "iVBORw0KGgoAAAANSUhEUgAAAJQAAACUAQAAAABdRz15AAAAzklEQVR4Xu2UMQ7DMAwD+QP9/5f8gSsyaVC4W8SlRWQPwnmQ"
    "QMrC+gpiJw/7aQagWAUnAVa6VxJgKF2VqRQjSCch5n5TrC+pnp2PmaxxbL7dZQrRMx0zlIqwFVDLc0agQVvUDwkGyUDXWQnW"
    "7epFc65szixoH+hhzhw95JqgBCuXkUMfGgwYF/UBLW6CqUBvseVRDzCFPT+aHjN9vbZHO+zyfMKkaekXiicYtL2OVfHuecrY"
    "GrhCiPXS7t7t/JwZU7pG2OkR7FOAbfGwP2IvIRHbHjcgYvAAAAAASUVORK5CYII=")


def edit_qr(p, folder, fixture, selected):
    payload, encoded = fixture
    image = folder / "東京 QR.png"
    image.write_bytes(base64.b64decode(encoded, validate=True))
    p.tty.screen.masked.add(payload)
    directory = "▸ " + folder.name + "/"
    p.act("QR", visible(directory))
    p.act(directory, visible(image.name))
    p.act(image.name, lambda f: f.find("Save") and f.has("••••••••"))
    p.act("Save", lambda f: committed(f) and f.selected(selected))
    return image


def compare_qr(ws, kind, selector, original, image, before, edited, *, tab, selected):
    need(edited["configurationRevision"] == before["configurationRevision"] + 1 and
         edited["data"] != before["data"], "QR editor did not change exactly one revision")
    owner = ws.guard()
    ws.shutdown()  # Requires a disconnected runtime and pins quit to the observed revision.
    with ws.client() as p:
        need(ws.guard() != owner and p.frame.has("Disconnected") and p.frame.selected("1 Main"),
             "Expected a new disconnected controller")
        revision = ws.disconnected()
        cold = ws.cli(kind, "show", selector)
        need(cold["configurationRevision"] == revision and cold["data"] == edited["data"],
             "QR edit did not survive a cold restart")
        p.tab(tab)
        p.wait(lambda f: f.selected(selected))
        p.detached()
        p.verify()

    # Restore the original input first so a no-op CLI edit cannot pass.
    for option, path, expected in (("--input", original, before), ("--qr-image", image, edited)):
        saved = ws.cli("--if-revision", str(revision), kind, "update", selector, option, str(path))
        revision += 1
        need(saved["configurationRevision"] == revision, f"{option} did not commit once")
        shown = ws.cli(kind, "show", selector)
        need(shown["configurationRevision"] == revision and shown["data"] == expected["data"],
             f"CLI {option} and TUI saved different records")


def locations(ws):
    folder = ws.files / "Δ directory"
    folder.mkdir()
    original = folder / "東京 edited.txt"
    original.write_text("socks://127.0.0.1:1081#Edited")
    with ws.client() as p:
        p.tab(2)
        select_saved(p)
        p.tab(3)
        add_location(p, "socks://127.0.0.1:1080#First", "First")
        p.act(location("First"), visible("Select this location"))
        p.act("Select this location", lambda f: f.selected(location("First")))
        p.act(location("First"), visible("Edit location"))
        p.act("Edit location", visible("File"))
        p.act("File", visible("▸ Δ directory/"))
        p.act("▸ Δ directory/", visible("東京 edited.txt"))
        p.act("↑ Parent directory", visible("▸ Δ directory/"))
        p.act("▸ Δ directory/", visible("東京 edited.txt"))
        p.act("東京 edited.txt", visible("Save"))
        p.act("Save", visible(location("Edited")))
        row, = ws.data("locations", "list")["locations"]
        need(row["id"] == ws.data("status")["selectedLocationId"], "Edited selection lost")

        def remove():
            p.act(location("Edited"), visible("Delete location"))
            p.act("Delete location", visible("Confirm"))
            p.act("Cancel", visible("Delete location"))
            p.act("Delete location", visible("Confirm"))
            p.act("Confirm", lambda f: committed(f) and not f.find(location("Edited")))
            need(not ws.data("locations", "list")["locations"], "Deletion did not commit")

        def verify():
            row, = ws.data("locations", "list")["locations"]
            need(row["name"] == "Edited" and "1081" in ws.data("locations", "show", "Edited")["configuration"],
                 "Edited location was not preserved")

        verify()
        file_transfers(ws, p, "locations", remove, verify)
        if not p.frame.selected(location("Edited")):
            p.act(location("Edited"), visible("Select this location"))
            p.act("Select this location", lambda f: f.selected(location("Edited")))
        before = ws.cli("locations", "show", "1")
        p.act(location("Edited"), visible("Edit location"))
        p.act("Edit location", visible("QR"))
        image = edit_qr(p, folder, LOCATION_QR, location("Scanned"))
        edited = ws.cli("locations", "show", "1")
        need(json.loads(edited["data"]["configuration"])["raw_link"] == LOCATION_QR[0],
             "Wrong location in the QR editor")
        p.detached()
        p.verify()
    compare_qr(ws, "locations", "1", original, image, before, edited, tab=3, selected=location("Scanned"))
    row, = ws.data("locations", "list")["locations"]
    need(row["name"] == "Scanned" and row["id"] == ws.data("status")["selectedLocationId"],
         "QR edit changed the location selection")


def routing(ws):
    with ws.client() as p:
        p.tab(5)
        need(p.frame.selected("Use Rules"), "Unexpected initial rules state")

        def disabled(f):
            return committed(f) and f.find("Use Rules") and not f.selected("Use Rules")

        if p.method == "keyboard":
            p.focus("Use Rules")
            p.key("space", disabled)
        else:
            p.act("Use Rules", disabled)
        need(ws.data("routing", "show")["routing"]["rules"]["ignore_rules"] is True, "Rules stayed active")
        p.act("Use Rules", lambda f: f.selected("Use Rules") and f.has("Completed"))
        p.act(prefix("Direct Domains ·"), visible("Clear All"))
        p.text("Direct Domains", "*.EXAMPLE.test, second.test")
        p.act("+", visible("− example.test"))
        p.act("− second.test", lambda f: not f.find("− second.test"))
        p.act("Save", lambda f: committed(f) and f.find("Direct Domains · 1"))

        def domains():
            return ws.data("routing", "show")["routing"]["rules"]["direct_domain_suffixes"]

        def remove():
            p.act(prefix("Direct Domains ·"), visible("− example.test"))
            p.act("Clear All", visible("Confirm"))
            p.act("Confirm", "No matches")
            p.act("Save", lambda f: committed(f) and f.find("Direct Domains · 0"))
            need(not domains(), "Direct domains remained after clearing")

        def verify():
            need(domains() == ["example.test"], "Domain normalization or save failed")

        verify()
        file_transfers(ws, p, "routing", remove, verify)
        # Select a document past the first 150 directory entries and edit
        # its 101st rule. Exercise both page controls and the last removal.
        with tempfile.TemporaryDirectory(prefix="Pages-", dir=ws.files) as temp:
            folder = Path(temp)
            for i in range(150):
                (folder / f"empty-{i:03d}").touch()
            entries = [f"site-{i:03d}.test" for i in range(101)]
            rules = json.loads((ws.files / "routing.json").read_bytes())
            rules["rules"]["direct_domain_suffixes"] = entries
            (folder / "zz-routing.json").write_text(json.dumps(rules))
            p.act("Import · File", visible("▸ " + folder.name + "/"))
            p.act("▸ " + folder.name + "/", "1–150 / 151")
            p.act("▶", visible("zz-routing.json"))
            p.act("◀", "1–150 / 151")
            p.act("▶", visible("zz-routing.json"))
            p.act("zz-routing.json", visible("Confirm"))
            p.act("Confirm", committed)
            need(domains() == entries, "Incomplete import from the second directory page")
            p.act(prefix("Direct Domains ·"), "1–100 / 101")
            p.act("▶", visible("− site-100.test"))
            p.act("◀", "1–100 / 101")
            p.act("▶", visible("− site-100.test"))
            p.act("− site-100.test", visible("− site-000.test"))
            p.act("Save", committed)
            need(domains() == entries[:-1], "Wrong rule removed from the second page")
        p.detached()
        p.verify()


def subscribe(p, url, name):
    p.act("Add new subscription", "Subscription URL")
    p.text("Subscription URL", url, secret=True)
    p.text("Optional custom name", name)
    p.act("Save", visible(prefix(name + " ·")))


def use_source(p, name):
    row = prefix(name + " ·")
    p.act(row, visible("Use this source"))
    p.act("Use this source", lambda f: committed(f) and f.selected(row))


def subscriptions(ws):
    with ws.client() as p:
        p.tab(2)
        subscribe(p, "https://127.0.0.1:1/keep-private", "Trial")
        row, = ws.data("subscriptions", "list")["subscriptions"]
        need(row["name"] == "Trial", "Unexpected subscription name")
        subscribe(p, "https://127.0.0.1:3/other", "Second")
        p.act("All subscriptions", lambda f: f.selected("All subscriptions") and f.has("Completed"))
        need(ws.data("source", "show")["subscriptionId"] == "__all_subscriptions__", "Merged source not selected")
        use_source(p, "Trial")
        need(ws.data("source", "show")["subscriptionId"] == row["id"], "Wrong subscription selected")
        p.tab(3)
        need(p.frame.has("Read-only location") and not p.frame.find("Add Location"), "Writable subscription list")
        p.tab(2)
        p.act(prefix("Trial ·"), visible("Edit"))
        p.act("Edit", visible("Clear"))
        p.act("Clear", lambda f: not f.has("••••••••"))
        url = "https://127.0.0.1:2/private-edit"
        p.text("Subscription URL", url, secret=True)
        p.text("Optional custom name", "New")
        p.act("Save", visible(prefix("TrialNew ·")))
        before = ws.cli("subscriptions", "show", row["id"])
        updated = before["data"]
        need(updated["name"] == "TrialNew" and updated["source"] == url, "Subscription edit not durable")
        p.act("Export Diagnostics", "diagnostics.txt")
        p.act("Save", committed)
        need(b"private-edit" not in private_file(ws.files / "diagnostics.txt"), "Diagnostic leaked subscription URL")
        folder = ws.files / "Δ directory"
        folder.mkdir()
        original = folder / "東京 source.txt"
        original.write_text(url)
        selected = prefix("TrialNew ·")
        p.act(selected, visible("Edit"))
        p.act("Edit", visible("QR"))
        image = edit_qr(p, folder, SUBSCRIPTION_QR, selected)
        edited = ws.cli("subscriptions", "show", row["id"])
        need(edited["data"] == {**updated, "source": SUBSCRIPTION_QR[0]}, "Wrong subscription in the QR editor")
        p.detached()
        p.verify()
    compare_qr(ws, "subscriptions", row["id"], original, image, before, edited, tab=2, selected=selected)
    need(ws.data("source", "show")["subscriptionId"] == row["id"], "QR edit changed the subscription selection")
    with ws.client() as p:
        p.tab(2)
        p.wait(lambda f: f.selected(selected))
        for name in ("TrialNew", "Second"):
            p.act(prefix(name + " ·"), visible("Delete subscription"))
            p.act("Delete subscription", visible("Confirm"))
            p.act("Confirm", lambda f: committed(f) and not f.find(prefix(name + " ·")))
        need(not ws.data("subscriptions", "list")["subscriptions"], "Subscription deletion failed")
        p.detached()
        p.verify()


def settings(p):
    p.act("Additional settings", visible(prefix("VPN / Proxy Mode ·")))


def back_home(p):
    p.close(visible("Connect"), "Back")


def preferences(ws):
    patch = {"validation.batch-size": 7, "validation.retry-count": 2,
             "validation.subscription-refresh-concurrency": 4, "validation.active-verification-window-size": 3}
    (ws.files / "settings.json").write_text(json.dumps(patch))
    with ws.client() as p:
        settings(p)
        p.act("Import settings", visible("settings.json"))
        p.act("settings.json", visible("Confirm"))
        p.act("Confirm", committed)
        values = ws.data("settings", "show")
        need(all(values[k] == v for k, v in patch.items()), "Settings import did not preserve validation settings")
        p.act(prefix("Location Test Settings ·"), visible("Save"))
        p.act((prefix("Batch size"), "+"), visible("Batch size 8"))
        p.act((prefix("Retry count"), "−"), visible("Retry count 1"))
        p.act("Save", committed)
        values = ws.data("settings", "show")
        need(values["validation.batch-size"] == 8 and values["validation.retry-count"] == 1,
             "Adjusted the wrong validation field")

        choose(p, "Subscription Auto-Refresh", "Custom interval")
        for step, minutes in (("−24:00", 5), ("+1:00", 65), ("+0:01", 66)):
            p.act(step, visible(f"Custom interval (hours) {minutes / 60}"))
        p.act("Find best after refresh", lambda f: f.selected("Find best after refresh")
              != values["refresh.find-best-after-refresh"])
        p.act("Save", lambda f: committed(f) and f.find("Subscription Auto-Refresh · Custom interval"))
        refresh = ws.data("settings", "show")
        need(refresh["refresh.policy"] == "custom" and refresh["refresh.find-best-after-refresh"]
             != values["refresh.find-best-after-refresh"], "Custom refresh did not persist")
        for option in ("Every hour", "Off"):
            choose(p, "Subscription Auto-Refresh", option)
            p.act("Save", lambda f: committed(f) and f.find("Subscription Auto-Refresh · " + option))
        stored = ws.data("settings", "show")
        need(stored["refresh.policy"] == "off", "Scheduled refresh was not disabled")
        need(refresh["refresh.custom-hours"] == stored["refresh.custom-hours"] == 1.1,
             "Refresh controls or a policy change lost the custom interval")

        for option, value, stored in (
            ("Custom DNS over HTTPS (DoH)", "https://127.0.0.1/dns-query", "custom-doh"),
            ("Custom DNS over TLS (DoT)", "tls://127.0.0.1", "custom-dot"),
        ):
            choose(p, "Custom DNS", option)
            p.help("Custom DNS")
            p.close("Secure DNS endpoint")
            if stored == "custom-doh":
                p.text("Secure DNS endpoint", "bad://localhost", secret=True)
                p.act("Save", "INVALID_ARGUMENT")
                need(ws.data("settings", "show")["dns.mode"] == "automatic", "Invalid DNS committed")
            p.act("Clear", lambda f: not f.has("••••••••"))
            p.text("Secure DNS endpoint", value, secret=True)
            p.act("Save", committed)
            dns = ws.data("settings", "show")
            need(dns["dns.mode"] == stored and dns["dns.endpoint"] == value, "DNS did not persist")
        choose(p, "Custom DNS", "Automatic secure DNS")
        p.act("Save", committed)
        need(ws.data("settings", "show")["dns.mode"] == "automatic", "Automatic DNS did not persist")
        back_home(p)
        p.detached()
        p.verify()


def import_key(ws, p, key, *, restored=committed):
    p.tty.screen.masked.add("PRIVATE KEY-----")
    p.act("SSH private key", visible("Import Private Key"))
    p.act("Import Private Key", visible(key.name))
    p.act(key.name, visible("Confirm"))
    p.act("Confirm", restored)
    status = ws.data("ssh", "key", "status")
    need(status.get("present") is True and len(status) == 1, "Expected only the imported-key indicator")
    private = private_file(ws.state / "credentials/home-ssh-private-key")
    need(private.strip() == key.read_bytes().strip(), "Protected key import did not match selected file")


def credentials(ws):
    key = ws.files / "fixture key"
    replacement = ws.files / "replacement key"
    markers = {b"PRIVATE KEY-----"}
    for path in (key, replacement):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(path)],
                       cwd=ws.files, env=ws.env, check=True, stdin=subprocess.DEVNULL, timeout=15)
        markers.update(line for line in private_file(path).splitlines()[1:-1] if len(line) >= 24)
    public = " ".join(key.with_suffix(".pub").read_text().split()[:2])
    with ws.client() as p:
        p.tty.screen.masked.update(marker.decode("ascii") for marker in markers)
        settings(p)
        need(ws.data("ssh", "key", "status")["present"] is False, "Unexpected saved identity")
        import_key(ws, p, key)
        opening = ws.cli("settings", "show")
        p.act(prefix("SSH Routing ·"), "Route connections through SSH")
        p.act("SSH private key", "A private key is imported")
        p.close("Route connections through SSH")
        p.text("SSH host", "127.0.0.1")
        p.text("SSH user", "fixture")
        p.text("Pinned SSH host key", public, secret=True)

        # A different key forces a revision change while all three fields are dirty.
        # Success returns to the editor, whose Save control must remain reachable.
        def editor_restored(frame):
            return (frame.has("Completed") and not frame.find("Confirm") and
                    all(frame.find(label) for label in ("SSH host 127.0.0.1", "SSH user fixture",
                                                        "Pinned SSH host key ••••••••", "Save")))

        import_key(ws, p, replacement, restored=editor_restored)
        imported = ws.cli("settings", "show")
        need(imported["configurationRevision"] == opening["configurationRevision"] + 1 and
             all(imported["data"][k] == opening["data"][k] for k in ("ssh.host", "ssh.user", "ssh.host-keys", "ssh.enabled")),
             "Nested import must commit only the credential and leave SSH fields pending")

        def parent_saved(frame):
            need(not frame.has("This view is out of date"), "Own key import invalidated the SSH draft")
            return committed(frame)

        p.act("Save", parent_saved)
        saved = ws.cli("settings", "show")
        need(saved["configurationRevision"] == imported["configurationRevision"] + 1,
             "Expected exactly one SSH settings commit after key import")
        values = saved["data"]
        need(values["ssh.host"] == "127.0.0.1" and values["ssh.user"] == "fixture"
             and values["ssh.host-keys"] == [public] and not values["ssh.enabled"], "SSH draft not preserved")
        p.act("Export Diagnostics", visible("Save"))
        p.act("Save", committed)
        for document in (private_file(ws.files / "diagnostics.txt"), (ws.state / "workspace.json").read_bytes(),
                         json.dumps([opening, imported, saved]).encode()):
            need(not any(marker in document for marker in markers), "Private key escaped credential store")
        back_home(p)
        original = private_file(ws.files / "diagnostics.txt")
        prior, = [job for job in ws.data("operations", "list")["operations"]
                  if job["operation"] == "diagnostics.export" and job["final"]]
        job = prior["id"]
        p.act("Operations", job)
        p.act(re.compile(re.escape(job) + "$"), visible("Export Diagnostics"))
        p.act("Export Diagnostics", visible("Save"))
        p.text("File name", ".retained")
        p.act("Save", committed)
        second = private_file(ws.files / "diagnostics.txt.retained")
        output = ws.files / "CLI diagnostics.txt"
        evidence = ws.cli("operations", "wait", job, "--output", str(output))
        need(evidence["operationId"] == job and original == second == private_file(output)
             and original == private_file(ws.files / "diagnostics.txt"),
             "Retained diagnostics differed between controller, CLI and terminal")
        p.close(visible(prefix("diagnostics.export")))
        p.close(visible("Connect"))
        p.detached()
        p.verify()


def language(ws):
    with ws.client() as p:
        settings(p)
        p.act(prefix("Language ·"), visible("English"))
        p.act("Search", visible("Clear"), shortcut="slash")
        p.text("Search", "ar")
        p.act("العربية", visible(prefix("اللغة ·")))
        need(ws.data("settings", "show")["language"] == "ar", "Arabic language did not commit")
        p.resize(58, 20)
        # Native labels, live geometry and the selected marker are all mirrored.
        need(p.frame.find("1 الرئيسية").x > p.frame.find("2 الملف").x, "RTL tabs not mirrored")
        p.act(prefix("اللغة ·"), visible("English"))
        p.act("English", visible(prefix("Language ·")))
        p.resize()
        need(ws.data("settings", "show")["language"] == "en", "English language did not commit")
        back_home(p)
        p.detached()
        p.verify()


def conflict(ws):
    with ws.client() as first:
        original = ws.epoch
        settings(first)
        choose(first, "Custom DNS", "Custom DNS over HTTPS (DoH)")
        first.text("Secure DNS endpoint", "https://127.0.0.1/dns-query", secret=True)
        with ws.client() as second:
            settings(second)
            choose(second, "VPN / Proxy Mode", "Proxy Only")
            second.act("Save", committed)
            saved = ws.disconnected()
            first.act("Save", "This view is out of date")
            need(first.frame.has("••••••••"), "Conflict lost the draft")
            first.close("Discard unsaved changes?", "Cancel")
            first.act("Confirm", visible(prefix("Custom DNS ·")))
            back_home(first)
            need(saved == ws.disconnected(), "Stale settings modified committed state")
            if second.method == "mouse":
                second.detached()
            else:
                second.key("ctrl+c")
                second.tty.finish()
            second.verify()
        need(ws.guard() == original, "Second client changed controller")
        data = ws.data("settings", "show")
        need(data["mode"] == "proxy-only" and data["dns.mode"] == "automatic", "Stale save overwrote settings")
        ws.shutdown()
        first.wait("Reconnect to the controller", timeout=35)
        first.act("Reconnect to the controller", visible("Connect"), timeout=40)
        ws.epoch = json.loads(ws.endpoint.read_bytes())["controllerId"]
        need(ws.guard() != original and ws.data("settings", "show") == data, "Replacement lost persisted settings")
        ws.disconnected()
        for confirm in (False, True):
            first.act("Actions", visible("Stop the controller and disconnect"), shortcut="ctrl+p")
            first.act("Stop the controller and disconnect", visible("Confirm"))
            if not confirm:
                first.act("Cancel", visible("Connect"))
                ws.disconnected()
        ws.closing = True
        first.act("Confirm")
        first.tty.finish()
        ws.gone()
        first.verify()


def operations(ws):
    # The listener deliberately holds a TLS client hello on loopback. No
    # external traffic, trust overrides or timing-based "slow" server.
    with socket.socket() as gate:
        gate.bind(("127.0.0.1", 0))
        gate.listen(1)
        gate.settimeout(8)
        with ws.client() as p:
            p.tab(2)
            subscribe(p, f"https://127.0.0.1:{gate.getsockname()[1]}/hold", "Stalled")
            use_source(p, "Stalled")
            saved = ws.disconnected()
            p.act("Refresh Active", "In progress")
            peer, _ = gate.accept()
            with peer:
                peer.settimeout(5)
                need(peer.recv(2, socket.MSG_PEEK) == b"\x16\x03", "Expected a gated TLS refresh")
                pending, = [job for job in ws.data("operations", "list")["operations"] if not job["final"]]
                job = pending["id"]
                need(pending["operation"] == "subscriptions.refresh" and pending["cancellable"],
                     "Refresh not represented by a cancellable operation")
                need(pending["completedUnits"] == 0 and pending["totalUnits"] == 1,
                     "Held refresh did not report zero of one source to the CLI")
                # Closing the initiating terminal must not cancel or replay
                # the operation. A fresh client observes the original ID.
                p.detached()
                p.verify()
                with ws.client() as other:
                    other.act("Operations", job)
                    other.act(re.compile(re.escape(job) + "$"), visible("Wait for completion"))
                    need(other.frame.has("0%    0 / 1"), "Terminal progress differs from the held refresh")
                    # A pending request and the old job phase both say
                    # "In progress". Only the reply includes the job ID.
                    other.act("Status", "In progress  " + job)
                    other.act("Wait for completion", visible("Cancel"))
                    other.act("Cancel", visible("Confirm"))

                    def cancellation_started(frame):
                        need(not frame.has("Completed"), "Cancellation acknowledgement reported completion")
                        return frame.has("Cancelling") or frame.has("Operation cancelled")

                    other.act("Confirm", cancellation_started)
                    peer.close()
                    done = ws.cli("operations", "wait", job, code="CANCELLED", rc=130)
                    # Wait returns the operation's result. Cancellation
                    # has no payload; identity belongs to the envelope.
                    need(done["operationId"] == job, "Cancellation lost identity")
                    other.wait("Operation cancelled")
                    other.close(visible(prefix("subscriptions.refresh")))
                    other.close(visible("Connect"))
                    other.detached()
                    other.verify()
        need(saved == ws.disconnected(), "Cancelled refresh changed the saved configuration")


extended = (locations, routing, subscriptions, preferences, credentials, language, conflict, operations)
