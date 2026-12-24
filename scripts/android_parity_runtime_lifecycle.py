"""Observable Android service lifecycle using system UI, activity and service records."""
from __future__ import annotations

from contextlib import contextmanager
import re

from scripts.android_parity import PACKAGE, require, write_once


def _notification_access(d, enable):
    if d.api < 33:
        return
    action = d.shell("am", "start", "-W", "-a", "android.settings.APP_NOTIFICATION_SETTINGS",
                     "--es", "android.provider.extra.APP_PACKAGE", PACKAGE)
    require("Status: ok" in action and "com.android.settings/" in action, "Expected Android Settings")

    def preference():
        nodes = [n for n in d.screen().iter("node") if n.get("package") == "com.android.settings"]
        if not any(n.get("text") == "All VPN Control notifications" for n in nodes):
            return None
        matches = [n for n in nodes if n.get("resource-id") == "android:id/switch_widget"
                   and n.get("checkable") == "true" and n.get("enabled") == "true"]
        require(matches, "Notification switch unavailable")
        return matches[0].get("checked")

    require(d.wait(preference) == str(not enable).lower(), "Unexpected initial system notification permission")
    d.screenshot()
    d.tap("All VPN Control notifications")
    d.wait(lambda: preference() == str(enable).lower())
    d.screenshot()


def _active_notice(d):
    service = d.shell("dumpsys", "activity", "services", PACKAGE)
    require(PACKAGE + "/.vpn.AndroidVpnService" in service and
            re.search(r"isForeground=true foregroundId=1001.*?Notification\(channel=vpn_control", service),
            "Service has no foreground notification")
    records = d.shell("dumpsys", "notification", "--noredact")
    notices = [s for s in re.split(r"(?m)^\s*NotificationRecord\(", records)[1:]
               if ("pkg=" + PACKAGE + " ") in s.splitlines()[0] and "id=1001 " in s.splitlines()[0]]
    return any("android.title=String (VPN Control)" in s and "android.text=String (VPN running)" in s
               for s in notices)


def _absent(d):
    require(PACKAGE + "/.vpn.AndroidVpnService" not in d.shell("dumpsys", "activity", "services", PACKAGE),
            "VPN service survived terminal stop")
    records = d.shell("dumpsys", "notification", "--noredact")
    require(not re.search(r"(?m)^\s*NotificationRecord\(.*?pkg=" + re.escape(PACKAGE) + r" .*?id=1001 ", records),
            "Foreground notification survived terminal stop")


def activity(d):
    details = d.shell("dumpsys", "activity", PACKAGE + "/.MainActivity")
    pid = d.shell("pidof", PACKAGE)
    require(pid.isdecimal() and f"pid={pid}" in details and "mResumed=true mStopped=false" in details,
            "MainActivity is not visibly resumed")
    local, = re.findall(r"Local Activity ([0-9a-f]+) State:", details)
    return dict(pid=pid, instance=local)


@contextmanager
def rotated(d):
    from scripts.android_parity_installer_session import landscape
    with landscape(d, {"package": PACKAGE}):
        d.screenshot()
        yield


def _idle_operations(r):
    operations = r.call("operations", "list")
    require(all(x["final"] is True and x["code"] not in {"ACCEPTED", "OUTCOME_UNKNOWN", "TIMEOUT"}
                for x in operations["data"]["operations"]),
            "Process-loss drill requires terminal operations")


def _successor(d, previous_pid):
    def replaced():
        pid = d.shell("pidof", PACKAGE, expect=(0, 1))
        return pid if pid.isdecimal() and pid != previous_pid else None

    # Observe an automatic restart without starting a provider or launcher.
    # A shell-induced crash can instead leave a detached FGS record. Its
    # isForeground bit alone does not identify a live service.
    origin = "sticky"
    try:
        successor = d.wait(replaced, timeout=35)
    except TimeoutError:
        service = d.shell("dumpsys", "activity", "services", PACKAGE)
        links = d.shell("ip", "link")
        require(PACKAGE + "/.vpn.AndroidVpnService" in service and "app=null" in service and
                "startRequested=true" in service and "restartCount=0" in service and
                "nextRestartTime=--" in service and "crashCount=1" in service and
                ": lo: " in links and not re.search(r"(?m)^\d+: tun\d+: ", links) and
                not d.shell("pidof", PACKAGE, expect=(0, 1)), "Crash did not leave a known dead service")
        origin = "launcher"
        write_once(d.root / "relaunch-intent.json", dict(pid=previous_pid))
        d.launch()
        successor = d.wait(replaced, timeout=20)

    def live():
        state = d.shell("dumpsys", "activity", "services", PACKAGE)
        return f" {successor}:{PACKAGE}/" in state and "isForeground=true" in state

    d.wait(live, timeout=45)
    return successor, origin


def lifecycle(r):
    d = r.d
    r.seed()
    _notification_access(d, True)
    original = r.start("vpn")
    r.traffic("vpn", "A")
    d.launch()
    first = activity(d)
    d.wait(lambda: _active_notice(d), timeout=25)
    with rotated(d):
        second = activity(d)
        require(second["pid"] == first["pid"] and second["instance"] != first["instance"],
                "Rotation did not recreate the activity in the original process")
        r.traffic("vpn", "A")
        require(r.status("vpn") == original, "Activity recreation replaced the runtime")
    d.shell("input", "keyevent", "KEYCODE_HOME")
    d.wait(lambda: all(n.get("package") != PACKAGE for n in d.screen().iter("node")))
    r.traffic("vpn", "A")
    require(r.status("vpn") == original and _active_notice(d), "Backgrounding changed the runtime")
    d.launch()
    r.call("locations", "select", r.saved("B"))
    r.call("settings", "set", "mode", "proxy-only")
    pending = r.status("vpn")
    require(pending["runtimeId"] == original["runtimeId"] and pending["restartRequired"] and
            pending["selectedLocationId"] != pending["activeLocationId"] and pending["configuredMode"] == "proxy-only",
            "Staging a new mode replaced the active configuration")
    r.traffic("vpn", "A")
    _idle_operations(r)
    d.shell("input", "keyevent", "KEYCODE_HOME")
    require(d.shell("pidof", PACKAGE) == first["pid"], "Unexpected process replacement before drill")
    write_once(d.root / "loss-intent.json", dict(pid=first["pid"], runtimeId=original["runtimeId"]))
    d.shell("am", "crash", "--user", "0", PACKAGE)

    successor, origin = _successor(d, first["pid"])
    active = r.status("vpn")
    require(active["runtimeId"] != original["runtimeId"] and active["configuredMode"] == "proxy-only"
            and active["restartRequired"] and active["activeLocationId"]
            and active["activeLocationId"] != active["selectedLocationId"],
            "Cold service recovery confused staged settings with the activated configuration")
    require(d.shell("pidof", PACKAGE) == successor, "Recovered application process replaced again")
    d.wait(lambda: _active_notice(d), timeout=25)
    r.traffic("vpn", "A")
    d.launch()
    r.ui("Active location: A", "Restart the connection to apply saved changes.")
    # A force-stop leaves no live native handle to stop. Explicit OFF still
    # needs to durably disarm the old process's reconnect intent.
    _idle_operations(r)
    d.stop_app()
    _absent(d)
    r.off()
    # This cold owner's ledger disappears at the next process boundary.
    _idle_operations(r)
    d.stop_app()
    d.launch()
    r.status()
    _absent(d)
    r.traffic(None, "direct")
    _notification_access(d, False)
    return dict(portrait=first, landscape=second, successorPid=successor, recovery=origin)
