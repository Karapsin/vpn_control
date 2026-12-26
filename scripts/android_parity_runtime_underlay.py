"""Verify an authenticated tunnel across loss and restoration of emulator Wi-Fi."""
from __future__ import annotations

import hashlib
import re
import time

from scripts.android_parity import PACKAGE, require, write_once
from scripts.android_parity_runtime_probe import PACKAGES


def qualify_gateway(d, expected_identity):
    """Read the kernel's route to the local test peer without opening a socket."""
    from scripts.android_parity_runtime_peers import GATEWAY

    require(d.api in (29, 35) and isinstance(expected_identity, dict) and expected_identity.get("api") == d.api
            and expected_identity.get("uid") == "2000" and d.verify_identity() == expected_identity,
            "Unexpected Android gateway guest identity")
    route = d.adb_run("shell", "-T", "ip", "-4", "route", "get", GATEWAY, timeout=5, expect=None)
    require(d.verify_identity() == expected_identity, "Changed Android gateway guest identity")
    require(route.returncode == 0 and not route.stderr, "No route to the Android fixture gateway")

    # ConnectivityService can advertise IPv4 while the selected kernel table contains only IPv6.
    lines = [line.strip() for line in route.stdout.decode("ascii", errors="replace").splitlines()]
    require(len(lines) == 2 and lines[1] == "cache", "Incomplete Android fixture gateway route")
    match = re.fullmatch(rf"{re.escape(GATEWAY)} dev (?P<device>wlan0|eth0) table [1-9][0-9]* "
                         r"src (?P<source>10\.0\.2\.(?P<host>[1-9][0-9]{0,2})) uid 2000", lines[0])
    require(match and 6 < int(match["host"]) < 255, "Invalid Android fixture gateway route")
    return dict(interface=match["device"], source=match["source"])


def qualify_cellular(d, expected_identity):
    """Observe the API 35 handoff prerequisite without touching Wi-Fi, mobile data or the product."""
    require(d.api == 35 and isinstance(expected_identity, dict) and expected_identity.get("api") == 35
            and expected_identity.get("uid") == "2000" and d.verify_identity() == expected_identity,
            "Unexpected cellular guest identity")
    subscriptions = d.shell("dumpsys", "isub", timeout=5)
    networks = d.shell("dumpsys", "connectivity", timeout=5)
    require(d.verify_identity() == expected_identity, "Changed cellular guest identity")

    # A loaded SIM with a generic default can still have no data subscription.
    # Only the live service header is authoritative, never a historical change.
    header, marker, _ = subscriptions.partition("\nActive subscriptions:")
    mappings = re.findall(r"^  Logical SIM slot ([0-9]+): subId=([1-9][0-9]*)$", header, re.MULTILINE)
    require(marker and header.startswith("SubscriptionManagerService:\n") and len(mappings) == 1,
            "Missing or ambiguous cellular subscription")
    slot, sub = mappings[0]
    for key, value in (("areAllSubscriptionsLoaded", "true"), (f"mSimState[{slot}]", "LOADED"),
                       ("defaultDataSubId", sub), ("activeDataSubId", sub)):
        require(re.findall("^" + re.escape(key) + "=(.*)$", header, re.MULTILINE) == [value],
                "No loaded, selected and active cellular data subscription")

    # Inspect physical agents only. A standing request can outlive a failed data selection.
    lines = networks.splitlines()
    require(lines.count("Current Networks:") == 1, "Missing current cellular network inventory")
    matches = []
    for line in lines[lines.index("Current Networks:") + 1:]:
        if line and not line[0].isspace():
            break
        agent = re.match(r"  NetworkAgentInfo\{network\{([0-9]+)\}\s+handle\{[0-9]+\}\s+"
                         r"ni\{MOBILE(?:\[[^]]+\])? CONNECTED ", line)
        if not agent:
            continue
        caps = re.search(r" nc\{\[ Transports: CELLULAR Capabilities: ([A-Z_&]+) (.*?)\]\}", line)
        if (caps and {"INTERNET", "NOT_VPN"} <= set(caps[1].split("&"))
                and re.findall(r"mSubId = ([0-9]+)\]", caps[2]) == [sub]
                and re.findall(r"SubscriptionIds: \{([^}]*)\}", caps[2]) == [sub]):
            matches.append(int(agent[1]))
    require(len(matches) == 1, "Missing or ambiguous connected cellular Internet network")
    return dict(subscriptionId=int(sub), networkId=matches[0])


def interface_updates(data):
    return re.findall(r"updated default interface ([a-z0-9]+), index [0-9]+, type ([a-z]+)",
                      data.decode(errors="replace"))


def authentication(log, key, size):
    require(0 < size <= len(log), "Missing SSH connection log")
    prefix = log[:size]
    accepted = [line for line in prefix.decode().splitlines() if "Accepted publickey for " in line and key in line]
    return dict(bytes=size, digest=hashlib.sha256(prefix).hexdigest(), count=len(accepted))


def verify_paths(paths):
    before, outside, mobile, moved, restored, wifi = paths
    require(all(x["package"] == PACKAGES["included"] and x["check"] == "vpn" and x["via"] == "A"
                and x["interface"].startswith("tun") and x["networkHandle"] == before["networkHandle"]
                and x["uid"] == before["uid"] for x in (before, moved, restored)), "The active VPN was replaced")
    require(all(x["package"] == PACKAGES["excluded"] and x["check"] == "direct" and x["via"] == "direct"
                and x["uid"] == outside["uid"] != before["uid"] for x in (outside, mobile, wifi))
            and outside["interface"] == wifi["interface"] == "wlan0"
            and mobile["interface"] not in ("wlan0", before["interface"])
            and len({x["networkHandle"] for x in (outside, mobile, wifi)}) == 3,
            "Unproven loss or restoration of Wi-Fi")


def handoff(r, ssh, active):
    """Only the disposable emulator changes networks. The private ADB transport stays connected."""
    d = r.d

    def wifi():
        return d.shell("settings", "get", "global", "wifi_on")

    def connected(wireless):
        link = r.observe("excluded", "network")
        return not link["vpn"] and (link["interface"] == "wlan0") == wireless

    def interface():
        export = d.public("diagnostics", "export", "--output", "-").stdout
        ssh.verify_private(export)
        links = interface_updates(export)
        return links[-1] if links else None

    def capture():
        raw = ssh.capture.log_path.read_bytes()
        return authentication(raw, ssh.client["old"], len(raw))

    initial = d.verify_identity()
    require(initial["uid"] == "2000" and wifi() == "1" and
            d.shell("settings", "get", "global", "airplane_mode_on") == "0", "Unexpected emulator network state")
    pid = d.shell("pidof", PACKAGE)
    require(pid.isdecimal(), "Missing initial application owner")
    first = len(r.samples)
    ssh.routed(r, "vpn", "A", "old")
    outside = r.traffic(None, "direct", "excluded")
    require(outside["interface"] == "wlan0" and interface() == ("wlan0", "wifi"), "Expected Wi-Fi before loss")
    original = capture()
    require(original["count"] >= 1, "Missing original SSH login")
    root = d.root
    write_once(root / "wifi-disable.json", dict(identity=initial, timeNs=time.time_ns(), authenticated=original))
    try:
        d.shell("svc", "wifi", "disable")
        d.wait(lambda: wifi() == "0", timeout=25)
        d.wait(lambda: connected(False), timeout=45)
        mobile = r.traffic(None, "direct", "excluded")
        d.wait(lambda: interface() == (mobile["interface"], "cellular"), timeout=40, interval=1)
        ssh.routed(r, "vpn", "A", "old")
        fresh = capture()
        require(fresh["count"] > original["count"], "Wi-Fi departure did not establish a new SSH connection")
        require(r.status("vpn") == active and pid == d.shell("pidof", PACKAGE),
                "Physical network handoff replaced the VPN or the process")
        write_once(root / "wifi-down.json", dict(identity=d.verify_identity(), timeNs=time.time_ns(), authenticated=fresh))
    finally:
        require(d.verify_identity() == initial, "Guest identity changed before Wi-Fi restoration")
        if wifi() == "0":
            write_once(root / "wifi-enable.json", dict(identity=initial, timeNs=time.time_ns()))
            d.shell("svc", "wifi", "enable")
        d.wait(lambda: wifi() == "1", timeout=25)
        d.wait(lambda: connected(True), timeout=60)
        require(d.shell("settings", "get", "global", "airplane_mode_on") == "0", "Airplane mode changed")
        write_once(root / "wifi-restored.json", dict(identity=d.verify_identity(), timeNs=time.time_ns()))

    ssh.routed(r, "vpn", "A", "old")
    require(r.status("vpn") == active and pid == d.shell("pidof", PACKAGE), "Wi-Fi restore replaced the VPN")
    r.traffic(None, "direct", "excluded")
    verify_paths(r.samples[first:])
    return dict(pid=pid, original=original, fresh=fresh, first=first)


def verify_pid_reads(pid, reads):
    # The guest CA preflight stops the package and polls until pidof
    # observes an empty process list. The three live samples follow it.
    require(pid.isdecimal() and reads[-4:] == ["", pid, pid, pid]
            and all(value.isdecimal() for value in reads[:-4]), "Application owner changed")


def validate_handoff(trace, result, active, key):
    from scripts.android_parity import _record
    proof = result["handoff"]
    require(proof["first"] == 2 and len(active) >= 3 and active[0] == active[1] == active[2]
            and not active[0]["restartRequired"] and active[0]["activeMode"] == "vpn",
            "Missing active A across the handoff")
    paths = result["probes"][2:8]
    verify_paths(paths)
    pid = proof["pid"]
    verify_pid_reads(pid, trace.texts("pidof", PACKAGE))
    assigned, = trace.rows("routing", "apps", "set", "--input", "-")
    require(assigned["data"]["proxyPackages"] == [PACKAGES["included"]], "Unverified package filters")
    wifi = trace.texts("settings", "get", "global", "wifi_on")
    require(wifi[0] == wifi[-1] == "1" and "0" in wifi and
            trace.texts("settings", "get", "global", "airplane_mode_on") == ["0", "0"],
            "Missing network state or restoration")
    transitions = [(args[-1], command) for args, _, command in trace.shell if args[:2] == ["svc", "wifi"]]
    require([what for what, _ in transitions] == ["disable", "enable"]
            and all(cmd["returncode"] == 0 for _, cmd in transitions), "Ambiguous Wi-Fi transition")
    disable, enable = [command for _, command in transitions]
    cold, before, during, after = [cmd for args, _, cmd in trace.shell if args == ["pidof", PACKAGE]][-4:]
    require(cold["returncode"] == 1 and cold["endedNs"] < before["startedNs"]
            and all(cmd["returncode"] == 0 for cmd in (before, during, after))
            and before["endedNs"] < disable["startedNs"] < disable["endedNs"] < during["startedNs"]
            and during["endedNs"] < enable["startedNs"] < enable["endedNs"] < after["startedNs"],
            "Missing owner process read across the handoff")
    marks = [_record(trace.root / ("wifi-" + name + ".json")) for name in ("disable", "down", "enable", "restored")]
    initial = _record(trace.root / "runtime-before.json")["device"]
    require(all(mark["identity"] == initial for mark in marks)
            and marks[0]["timeNs"] < disable["startedNs"] < disable["endedNs"] < marks[1]["timeNs"]
            < marks[2]["timeNs"] < enable["startedNs"] < enable["endedNs"] < marks[3]["timeNs"],
            "Unproven link change or guest identity")
    log = (trace.root / "ssh.log").read_bytes()
    for name, mark in zip(("original", "fresh"), marks):
        saved = proof[name]
        require(mark["authenticated"] == saved == authentication(log, key, saved["bytes"]),
                "SSH handoff evidence changed")
    require(proof["fresh"]["count"] > proof["original"]["count"] >= 1, "No fresh SSH session")
    commands = [next(cmd for args, _, cmd in trace.shell if p["nonce"] in args) for p in paths]
    require(commands[1]["endedNs"] < disable["startedNs"]
            and disable["endedNs"] < commands[2]["startedNs"] < commands[3]["endedNs"] < marks[1]["timeNs"]
            and commands[4]["startedNs"] > marks[3]["timeNs"], "No authenticated traffic during Wi-Fi loss")
    reports = [cmd for cmd in trace.commands if cmd["argv"][4:] == ["diagnostics", "export", "--output", "-"]]
    require(len(reports) >= 2 and reports[0]["endedNs"] < disable["startedNs"]
            and disable["endedNs"] < reports[-1]["startedNs"] < enable["startedNs"]
            and interface_updates(reports[0]["stdout"])[-1] == ("wlan0", "wifi")
            and interface_updates(reports[-1]["stdout"])[-1] == (paths[2]["interface"], "cellular"),
            "Missing independent application network switch")
