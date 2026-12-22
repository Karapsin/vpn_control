"""StatusNotifier host fixture for the interactive Ubuntu acceptance seat."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time

WATCHER = "org.kde.StatusNotifierWatcher"
PROPERTIES = "org.freedesktop.DBus.Properties"


def unique_registration(records, pid):
    identities = {(row["dest"], row["path"], row["pid"]) for row in records}
    if len(identities) != 1:
        raise ValueError("Expected one distinct notifier item")
    dest, path, owner = identities.pop()
    if owner != pid or not dest.startswith(":") or not path.startswith("/"):
        raise ValueError("Unexpected notifier owner")
    return dest, path


def show_item(layout):
    matches = [
        key for key, attrs, _ in layout[1][2]
        if attrs.get("label", "").replace("_", "") == "Show window"
        and attrs.get("enabled", True) and attrs.get("visible", True)
    ]
    if len(matches) != 1:
        raise ValueError("Expected a single active Show window action")
    return matches[0]


def process_id(bus, name):
    dbus = "org.freedesktop.DBus"
    return int(bus.get_object(dbus, "/org/freedesktop/DBus").GetConnectionUnixProcessID(
        name, dbus_interface=dbus))


def watch(bus):
    import dbus.service
    from gi.repository import GLib

    def event(state, **fields):
        # Record the bus-assigned sender and fixed stages only. The item
        # argument and D-Bus exception text can contain unrelated seat data.
        print(json.dumps(dict(event=state, time=time.time_ns(), **fields)), file=trace)

    class Watcher(dbus.service.Object):
        def __init__(self):
            super().__init__(bus, "/StatusNotifierWatcher")
            self.items = []

        @dbus.service.method(WATCHER, in_signature="s", out_signature="", sender_keyword="sender")
        def RegisterStatusNotifierItem(self, value, sender):
            event("entered", sender=sender)
            stage = "sender"
            try:
                name, path = (sender, value) if value.startswith("/") else (value, "/StatusNotifierItem")
                dest = name if name.startswith(":") else bus.get_name_owner(name)
                if dest != sender:
                    raise ValueError("Notifier sender mismatch")
                stage = "pid"
                row = dict(dest=dest, path=path, pid=process_id(bus, dest), time=time.time_ns())
                stage = "persist"
                with open("registrations.jsonl", "a") as out:
                    print(json.dumps(row), file=out)
            except Exception:
                event("rejected", sender=sender, stage=stage)
                raise
            event("accepted", sender=sender, pid=row["pid"])
            if dest + path not in self.items:
                self.items.append(dest + path)
                self.StatusNotifierItemRegistered(dest + path)

        @dbus.service.signal(WATCHER, signature="s")
        def StatusNotifierItemRegistered(self, item):
            pass

        @dbus.service.signal(WATCHER, signature="")
        def StatusNotifierHostRegistered(self):
            pass

        @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v")
        def Get(self, interface, key):
            return self.GetAll(interface)[key]

        @dbus.service.method(PROPERTIES, in_signature="s", out_signature="a{sv}")
        def GetAll(self, interface):
            return dict(RegisteredStatusNotifierItems=dbus.Array(self.items, signature="s"),
                        IsStatusNotifierHostRegistered=True, ProtocolVersion=dbus.Int32(0))

    # The watcher normally ends by SIGTERM. Flush each line before continuing.
    # Only registrations.jsonl is used for activation and successful lookup.
    with open("registration-events.jsonl", "x", buffering=1) as trace:
        watcher = Watcher()
        watcher.name = dbus.service.BusName(WATCHER, bus, do_not_queue=True)
        watcher.StatusNotifierHostRegistered()
        event("ready", pid=os.getpid())
        Path("watching").touch(exist_ok=False)
        GLib.MainLoop().run()


def activate(bus, pid, host):
    import dbus

    if process_id(bus, WATCHER) != host:
        raise ValueError("Watcher replaced")
    records = map(json.loads, Path("registrations.jsonl").read_text().splitlines())
    dest, path = unique_registration(records, pid)
    if process_id(bus, dest) != pid:
        raise ValueError("Notifier owner changed")
    icon = bus.get_object(dest, path)
    props = icon.GetAll("org.kde.StatusNotifierItem", dbus_interface=PROPERTIES)
    if props["Status"] != "Active" or not props["IconName"]:
        raise ValueError("Inactive indicator")
    menu = dbus.Interface(bus.get_object(dest, props["Menu"]), "com.canonical.dbusmenu")
    layout = menu.GetLayout(0, -1, ["label", "enabled", "visible", "type"])
    action = show_item(layout)
    print(json.dumps(dict(icon=props, layout=layout, action=action), default=str), flush=True)
    menu.Event(action, "clicked", dbus.String(""), dbus.UInt32(0))


if __name__ == "__main__":
    import dbus.mainloop.glib

    os.umask(0o077)
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    session = dbus.SessionBus()
    if sys.argv[1:] == ["watch"]:
        watch(session)
    elif sys.argv[1:] == ["absent"]:
        if session.name_has_owner(WATCHER):
            raise RuntimeError("Existing StatusNotifier watcher")
    elif len(sys.argv) == 4 and sys.argv[1] == "activate":
        activate(session, int(sys.argv[2]), int(sys.argv[3]))
    else:
        raise ValueError("Unsupported notifier action")
