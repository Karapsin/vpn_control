"""Connected and scheduled subscription refresh with observable source contents."""
from __future__ import annotations

import hashlib
import re
import threading
import time

from scripts.android_parity import PACKAGE, require, write_once


def _selector(r, name):
    rows = r.call("locations", "list")["data"]["locations"]
    row, = [x for x in rows if x["name"] == name or x["name"].endswith(": " + name)]
    return str(row["index"])


def _counts(r):
    return {x["id"]: (x["cachedLocations"], x["refreshStatus"])
            for x in r.call("subscriptions", "list")["data"]["subscriptions"]}


def _arrivals(peers, since, names, via):
    events = [e for e in peers.seen("subscription") if e["timeNs"] >= since]
    if not events:
        return []
    require(sorted(x["name"] for x in events) == sorted(names) and all(
            x["via"] == via and x["sha256"] == hashlib.sha256(peers.subscriptions[x["name"]]).hexdigest()
            for x in events), "Unexpected source, repeated request or route fallback")
    return events


def subscribe(r, names=("primary",)):
    ids = {}
    r.call("settings", "set", "refresh.find-best-after-refresh", "false")
    for name in names:
        row = r.call("subscriptions", "add", "--name", name, "--input", "-", data=r.peers.url(name).encode())
        ids[name] = row["data"]["id"]
    r.call("source", "set", "subscription", ids["primary"])
    since = time.monotonic_ns()
    data = r.call("subscriptions", "refresh", "all")["data"]
    require(data["committed"] and data["refreshedCount"] == len(names) and
            not data["failedCount"] and _arrivals(r.peers, since, names, "direct"),
            "Initial direct refresh did not commit all fixture sources")
    expected = {ids[name]: (len(r.peers.subscriptions[name].splitlines()), "OK") for name in names}
    require(_counts(r) == expected, "Initial subscription readback mismatch")
    return ids


def refresh(r):
    peers = r.peers
    ids = subscribe(r, ("primary", "secondary"))
    primary, secondary = ids["primary"], ids["secondary"]
    r.call("locations", "select", _selector(r, "A"))
    r.start("vpn")
    r.traffic("vpn", "A")
    r.call("locations", "select", _selector(r, "B"))
    pending = r.status("vpn")
    require(pending["restartRequired"] and pending["activeLocationId"] != pending["selectedLocationId"],
            "Connected refresh requires a staged, different location")

    peers.subscriptions["primary"] = peers.body("A", "B", "slow")
    peers.fail.add("secondary")
    since = time.monotonic_ns()
    partial = r.call("subscriptions", "refresh", "all", code="RUNTIME_FAILED", expect=1)
    peers.fail.clear()
    events = _arrivals(peers, since, ids, "A")
    data = partial["data"]
    require({x["name"]: x["status"] for x in events} == {"primary": 200, "secondary": 503} and
            "PARTIAL_REFRESH" in partial["warnings"] and data["committed"] and data["failedCount"] == 1 and
            data["refreshedCount"] == 1 and {s["id"]: s["committed"] for s in data["subscriptions"]} ==
            {primary: True, secondary: False}, "Partial refresh did not distinguish failed and committed sources")
    expected = {primary: (3, "OK"), secondary: (1, "FAILED")}
    require(_counts(r) == expected and r.status("vpn") == pending,
            "Partial refresh replaced active A, staged B or the last good failed cache")
    r.traffic("vpn", "A")

    peers.subscriptions["primary"] = peers.body("B")
    gate = peers.blocks["primary"] = threading.Event()
    try:
        since = time.monotonic_ns()
        accepted = r.call("--async", "subscriptions", "refresh", primary, code="ACCEPTED")
        r.d.wait(lambda: _arrivals(peers, since, ["primary"], "A"), timeout=15)
        r.traffic("vpn", "A")
        result = r.cancel(accepted)
    finally:
        gate.set()
        del peers.blocks["primary"]
    require("REFRESH_NOT_COMMITTED" in result["warnings"] and result["data"]["committed"] is False and
            _counts(r) == expected and r.status("vpn") == pending, "Cancelled fetch changed staged data")
    r.traffic("vpn", "A")

    peers.subscriptions["primary"] = peers.body("A", "B")
    since = time.monotonic_ns()
    repaired = r.call("subscriptions", "refresh", "all")
    require(_arrivals(peers, since, ids, "A") and repaired["data"]["refreshedCount"] == 2 and
            _counts(r) == {primary: (2, "OK"), secondary: (1, "OK")} and r.status("vpn") == pending,
            "Recovery refresh did not preserve live A and pending B")
    r.traffic("vpn", "A")
    r.off()
    return dict(partial=partial["operationId"], cancelled=result["operationId"], repaired=repaired["operationId"])


def _jobs(d):
    return workmanager_jobs(d.shell("dumpsys", "jobscheduler", PACKAGE))


def workmanager_jobs(snapshot):
    """Read registered jobs, ignoring other packages and historical JobStatus entries."""
    service = PACKAGE + "/androidx.work.impl.background.systemjob.SystemJobService"
    pattern = (r"(?m)^[ \t]*JOB ((?:#|androidx\.work\.systemjobscheduler:)u0a\d+/\d+):[ \t]+[0-9a-f]+"
               r"[ \t]+(?:@androidx\.work\.systemjobscheduler@)?" + re.escape(service) + r"(?=\s|$)")
    return sorted(set(re.findall(pattern, snapshot)))


def _scheduled(r, primary, *, cold):
    d, peers = r.d, r.peers
    mode, via = (None, "direct") if cold else ("vpn", "A")
    before = r.status(mode)
    if cold:
        r.traffic(mode, via)
    else:
        r.probe_routes("included", "excluded")
    require(not _jobs(d), "Unexpected pre-existing WorkManager job")
    pending = r.call("operations", "list")
    old = {x["id"] for x in pending["data"]["operations"]}
    previous_pid = d.shell("pidof", PACKAGE)
    require(previous_pid.isdecimal(), "Expected a single application owner")
    peers.subscriptions["primary"] = peers.body("A", "B") if cold else peers.body("A", "B", "slow")
    since = time.monotonic_ns()
    r.settings({"refresh.policy": "custom", "refresh.custom-hours": 5 / 60,
                "refresh.find-best-after-refresh": False})
    scheduled, = d.wait(lambda: _jobs(d), timeout=20)
    write_once(d.root / f"schedule-{via}.json", dict(job=scheduled, since=since, pid=previous_pid, mode=mode))
    d.shell("input", "keyevent", "KEYCODE_HOME")
    d.wait(lambda: all(n.get("package") != PACKAGE for n in d.screen().iter("node")))
    if cold:
        require(all(row["final"] for row in r.call("operations", "list")["data"]["operations"]),
                "Pending operation before scheduled process-loss check")
        require(d.shell("pidof", PACKAGE) == previous_pid, "Application was replaced before background removal")
        # am kill is deliberately restricted to cached/background processes.
        # A force-stop would also discard scheduled jobs.
        d.shell("am", "kill", "--user", "0", PACKAGE)
        d.wait(lambda: not d.shell("pidof", PACKAGE, expect=(0, 1)), timeout=20)
        require(_jobs(d) == [scheduled], "Process loss discarded the original scheduled job")

    # No manual refresh, provider poll, scheduler force or clock change is
    # allowed between backgrounding the app and observing the real request.
    arrivals = d.wait(lambda: _arrivals(peers, since, ["primary"], via), timeout=660, interval=1)
    elapsed = (arrivals[0]["timeNs"] - since) / 1_000_000_000
    require(elapsed >= 298, "Request predated the requested five-minute delay")
    current_pid = d.shell("pidof", PACKAGE)
    require(current_pid.isdecimal() and (current_pid != previous_pid) == cold,
            "Scheduled refresh ran in an unexpected process")
    r.traffic(mode, via)
    d.wait(lambda: (jobs := _jobs(d)) and scheduled not in jobs, timeout=40)
    following, = _jobs(d)
    listing = r.call("operations", "list")
    operation, = [row for row in listing["data"]["operations"]
                  if row["operation"] == "subscriptions.refresh" and row["id"] not in old]
    require(operation["code"] == "OK" and operation["final"] and operation["phase"] == "succeeded" and
            (listing["controllerId"] != pending["controllerId"]) == cold,
            "No independently observed WorkManager refresh receipt")
    result = r.call("operations", "status", operation["id"])
    require(result["operationId"] == operation["id"] and result["data"]["committed"] and
            result["data"]["refreshedCount"] == 1 and _counts(r) == {primary: (2 if cold else 3, "OK")},
            "Scheduled subscription cache did not persist")
    after = r.status(mode)
    require(cold or after == before, "Scheduled refresh replaced the running VPN")
    r.call("settings", "set", "refresh.policy", "off")
    d.wait(lambda: not _jobs(d), timeout=25)
    r.traffic(mode, via)
    return dict(operation=operation["id"], job=scheduled, following=following, elapsedSeconds=elapsed,
                oldPid=previous_pid, pid=current_pid, controllerId=listing["controllerId"])


def scheduled(r):
    primary = subscribe(r)["primary"]
    r.call("locations", "select", _selector(r, "A"))
    # Unrelated system app retries can overwhelm the closed SOCKS fixture.
    # Keep the worker's management proxy and the ordinary VPN probe independent.
    r.assign_probe("included")
    r.start("vpn")
    connected = _scheduled(r, primary, cold=False)
    r.off()
    r.d.launch()
    cold = _scheduled(r, primary, cold=True)
    r.history()
    r.d.stop_app()
    r.d.launch()
    require(_counts(r) == {primary: (2, "OK")} and not _jobs(r.d), "Cold cache or OFF policy changed")
    source = r.call("subscriptions", "show", primary)["data"]
    require(source["id"] == primary and source["name"] == "primary" and source["source"] == r.peers.url(),
            "Scheduled refresh changed the source identity")
    return dict(connected=connected, cold=cold, subscription=primary)
