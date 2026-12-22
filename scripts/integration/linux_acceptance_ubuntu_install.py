"""I01 fresh DEB installation, then seat provisioning and real dual-mode smoke."""

from __future__ import annotations

import difflib
import json
import os
import platform
import re
import stat
from pathlib import Path

from linux_acceptance_desktop_contract import staged_package
from linux_acceptance_desktop_session import Unknown, need
from linux_acceptance_tray import census, grant, seat_environment

DESKTOP_DIRECTORIES = Path("/usr/share/desktop-directories")


def verify_plan(before, plan, after):
    def packages(text):
        names = {}
        for line in text.splitlines():
            name, version, status = line.split("\t")
            key = name.removesuffix(":amd64")
            need(key not in names, "Ambiguous package inventory")
            names[key] = (version, status)
        return names

    first, last = packages(before), packages(after)
    actual = {key: value for key, value in last.items() if first.get(key) != value}
    planned = {}
    for line in plan.splitlines():
        if not line.startswith("Inst "):
            continue
        entry = re.match(r"Inst (\S+) (?:\[[^\]]+\] )?\(([^\s)]+)", line)
        need(entry, "Malformed apt plan")
        key = entry[1].removesuffix(":amd64")
        need(key not in planned, "Duplicate apt action")
        planned[key] = (entry[2], "installed")
    need(
        not set(first) - set(last) and actual == planned and {"vpn-control", "xdg-utils"} <= actual.keys(),
        "Unexpected apt changes",
    )
    return sorted(actual)


def install(session):
    s = session
    info = platform.freedesktop_os_release()
    need(
        info["ID"] == "ubuntu"
        and info["VERSION_ID"] == "24.04"
        and platform.machine() == "x86_64"
        and s.util("systemd-detect-virt", "--vm").strip() == b"kvm"
        and not census(),
        "Unexpected fresh guest",
    )
    need(
        not any(os.path.lexists(path) for path in (s.work, s.exe.parents[1], DESKTOP_DIRECTORIES)),
        "Not a pristine DEB target",
    )
    need(not s.util("dpkg", "--audit"), "Pre-install audit")
    query = ("dpkg-query", "-W", "--showformat=${binary:Package}\\t${Version}\\t${db:Status-Status}\\n")
    before = s.util(*query).decode()
    need(
        not any(
            line.split("\t")[0].split(":")[0] in ("vpn-control", "xdg-utils") for line in before.splitlines()
        ),
        "Pre-existing package",
    )
    package = staged_package(s.source.parent, "target")
    apt = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
    args = ["--no-install-recommends", "install", package]
    plan = s.util(*apt, "-s", *args).decode()
    need(not any(line.startswith("Remv ") for line in plan.splitlines()), "Destructive apt plan")
    installer = s.start([*apt, "-y", *args])
    if s.finish(installer, 600)[0] != 0:
        raise Unknown("Inspect original package transaction")
    after = s.util(*query).decode()
    s.put(
        "packages.diff",
        "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), "before", "after")),
    )
    changed = verify_plan(before, plan, after)
    need(
        not s.util("dpkg", "--audit")
        and DESKTOP_DIRECTORIES.is_dir()
        and not DESKTOP_DIRECTORIES.is_symlink(),
        "Package audit or desktop directory",
    )
    s.event("installation", dict(changed=changed))


def check_off(s):
    need(not s.data("status")["runtimeRunning"], "Unexpected active connection")
    need(not s.util("ip", "-o", "link", "show", "type", "tun"), "Stale tunnel")
    need(not any(name == "sing-box" for name, _ in census().values()), "Runtime still alive")


def read_language(s):
    need(s.data("settings", "show")["language"] == "en", "Saved language")


def smoke(s):
    need(not any(name in s.owner_env for name in ("DISPLAY", "WAYLAND_DISPLAY")), "Unexpected display")
    for option in ("--help", "--version"):
        need(s.call(option, pin=False, human=True).strip(), "Empty " + option)
    s.call("status", pin=False, rc=2, code="UNAVAILABLE")
    need(not s.work.exists(), "Static query created state")
    s.boot()
    check_off(s)
    s.data("settings", "show")
    s.call("settings", "set", "language", "en")
    read_language(s)
    s.close()
    s.call("status", pin=False, rc=2, code="UNAVAILABLE")
    for path in (s.work, s.workspace):
        meta = path.lstat()
        need(
            path.resolve() == path
            and meta.st_uid == os.getuid()
            and not meta.st_mode & 0o077
            and (stat.S_ISDIR(meta.st_mode) if path == s.work else stat.S_ISREG(meta.st_mode)),
            "Workspace privacy",
        )

    seat = s.source / "scripts/integration/linux_acceptance_ubuntu_seat.sh"
    provision = s.start(["/bin/bash", seat, s.request["bootId"]])
    if s.finish(provision, 1200)[0] != 0:
        raise Unknown("Inspect original seat provisioning")
    need(not s.util("dpkg", "-V", "vpn-control"), "Installation changed during provisioning")
    s.xenv = seat_environment(s)
    s.xenv.pop("VPN_CONTROL_LINUX_TRAY_BACKEND", None)
    s.shot = 0
    s.owner_env = s.xenv.copy()
    s.boot(graphical=True)
    s.attach(from_owner=True)
    read_language(s)
    s.click(786, 117)
    s.expect("English", "saved-language", (543, 198, 180, 22))
    s.close()

    s.owner_env = os.environ.copy()
    _, tool, ready = s.start_traffic()
    s.boot()
    s.call("source", "set", "current-locations")
    s.call("locations", "add", "--input", "-", inp="socks://127.0.0.1:28081#A")
    s.call("locations", "select", "A")
    s.call("routing", "set", "ignore-rules", "true")
    s.call("settings", "set", "validation.test-url", ready["url"])
    s.call("settings", "set", "mode", "vpn")
    check_off(s)
    denied = s.call("on", rc=(1, 2), code="RUNTIME_FAILED")
    need(
        denied["final"] and (s.work / "runtime/tools/sing-box").is_file(), "Expected ungranted VPN preflight"
    )
    check_off(s)
    s.close()
    grant(s)
    s.boot()
    for mode in ("proxy-only", "vpn"):
        s.call("settings", "set", "mode", mode)
        s.call("on")
        need(s.data("status")["runtimeRunning"], "Start")
        s.record_runtime()
        devices = json.loads(s.util("ip", "-json", "link", "show", "type", "tun"))
        need(len(devices) == int(mode == "vpn"), "Unexpected tunnel count")
        interface = devices[0]["ifname"] if devices else "lo"

        def counters():
            (row,) = json.loads(s.util("ip", "-json", "-s", "link", "show", "dev", interface))
            traffic = row.get("stats64") or row["stats"]
            return [traffic[key]["bytes"] for key in ("rx", "tx")]

        before = counters()
        for _ in range(3):
            s.util(*tool, "vpn" if devices else "proxy", "A", s.work)
        after = counters()
        s.event("counters", dict(mode=mode, interface=interface, before=before, after=after))
        need(all(b < a for b, a in zip(before, after)), "Traffic counters")
        s.call("stats")
        s.call("off")
        check_off(s)
    grant(s, remove=True)
    read_language(s)
    need(not s.util("dpkg", "--audit"), "Final package audit")
