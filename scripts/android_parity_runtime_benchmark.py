"""Find Best and location benchmarking against measured, closed validation endpoints."""
from __future__ import annotations

from contextlib import contextmanager
import time

from scripts.android_parity import require
from scripts.android_parity_installer_fixture import apk, _transport


@contextmanager
def _offline(r):
    # Android's optional user and candidate country lookups otherwise use a
    # public endpoint. Deliberately deny all global HTTP proxy requests. The
    # application's explicit validation proxy must still reach our local TLS peer.
    d, peers = r.d, r.peers
    root = d.root / "country-policy"
    root.mkdir(mode=0o700)
    with _transport(d, root, peers.listen("offline"), apk(d, d.apk)):
        yield


def _configure(r, names):
    r.settings({"validation.test-url": r.peers.validation_url, "validation.retry-count": 0,
                "validation.active-verification-window-size": 1, "validation.batch-size": 1})
    r.seed("proxy-only", names=names)
    r.d.launch()


def _cancel(r, mode, original, names):
    peers = r.peers
    # A window of one plus multiple candidates ensures the asynchronous
    # operation remains cancellable through the packaged client's startup.
    peers.delays = dict.fromkeys(names, 7.)
    since = time.monotonic_ns()
    accepted = r.call("--async", "find-best", code="ACCEPTED")
    r.d.wait(lambda: any(x["timeNs"] >= since for x in peers.seen("benchmark")), timeout=45)
    r.traffic(mode, "A" if mode else "direct")
    cancellation = None
    if mode is None:
        stopped = r.gui("operations.cancel", lambda: r.d.tap("Cancel"))
        cancellation = stopped["operationId"]
        require(stopped["controllerId"] == accepted["controllerId"] and
                stopped["data"]["operation"]["id"] == accepted["operationId"] != cancellation,
                "The native cancel button targeted a different operation")
        result = r.terminal(accepted, code="CANCELLED", expect=130)
    else:
        result = r.cancel(accepted)
    require(result["data"]["committed"] is False and r.status(mode) == original,
            "Preflight cancellation changed active or selected configuration")
    r.traffic(mode, "A" if mode else "direct")
    return result["operationId"], cancellation


def _failed_activation(r, mode, original, names):
    peers = r.peers
    peers.delays = {}
    # The first HTTPS transaction is a candidate benchmark. Reject only the
    # second, made through the newly started service's verification inbound.
    failures = {(name, peers.benchmark_attempts.get(name, 0) + 2) for name in names}
    peers.benchmark_failures = failures
    since = time.monotonic_ns()
    result = r.call("find-best", code="RUNTIME_FAILED", expect=1, timeout=240)
    peers.benchmark_failures = set()
    events = [x for x in peers.seen("benchmark") if x["timeNs"] >= since]
    require({(x["via"], x["attempt"]) for x in events if x["status"] == 503} == failures and
            all([x["status"] for x in events if x["via"] == name] == [200, 503] for name in names),
            "Every candidate must pass preflight and fail active verification")
    restored = r.status(mode)
    require(result["data"]["committed"] is False and all(restored[key] == original[key] for key in
            ("selectedLocationId", "activeLocationId", "configuredMode", "activeMode", "restartRequired")),
            "Failed active verification changed the committed or active location")
    if mode:
        require("RUNTIME_RESTORED" in result["warnings"] and restored["runtimeId"] != original["runtimeId"],
                "Expected a real replacement followed by restoration of A")
        r.traffic(mode, "A")
    else:
        # Each failed candidate is already closed before final recovery.
        require("RUNTIME_NOT_CHANGED" in result["warnings"], "Disconnected recovery had to alter runtime state")
        r.traffic(None, "direct")
    return result["operationId"]


def _winner(r, mode, names, *, gui):
    # Keep only one reachable winner. TCP connect alone remains successful for
    # every endpoint and cannot establish a successful benchmark.
    peers = r.peers
    peers.fail = set(names) - {"A"}
    since = time.monotonic_ns()
    if gui:
        r.ui("Find Best Location")
        result = r.gui("find-best", lambda: r.d.tap("Find Best Location"))
    else:
        result = r.call("find-best", timeout=240)
    peers.fail.clear()
    seen = [x for x in peers.seen("benchmark", via="A", status=200) if x["timeNs"] >= since]
    require(len(seen) == 2 and result["data"]["committed"] is True, "Missing measured selection or verification")
    active = r.status(mode)
    require(not active["restartRequired"] and active["selectedLocationId"] and
            active["selectedLocationId"] == active["activeLocationId"], "Winner did not become the selected runtime")
    r.traffic(mode, "A")
    return result["operationId"]


def search(r, connected=False):
    names = ("A", "B", "slow", "late", "last")
    for name in names[3:]:
        r.peers.listen(name)
    evidence = {}
    with _offline(r):
        _configure(r, names)
        for mode in (("proxy-only", "vpn") if connected else (None,)):
            if mode:
                if mode == "vpn":
                    r.call("settings", "set", "mode", mode)
                    r.call("locations", "select", r.saved("A"))
                r.start(mode)
                r.d.launch()
                r.traffic(mode, "A")
                r.call("locations", "select", r.saved("B"))
            original = r.status(mode)
            require(original["restartRequired"] is bool(mode), "Expected A active with staged B only while connected")
            cancelled, gui_cancel = _cancel(r, mode, original, names)
            failed = _failed_activation(r, mode, original, names)
            succeeded = _winner(r, mode or "proxy-only", names, gui=not connected)
            require(len({cancelled, failed, succeeded}) == 3, "Search reused a prior attempt")
            evidence[mode or "disconnected"] = dict(cancelled=cancelled, failed=failed, succeeded=succeeded)
            if gui_cancel:
                evidence["disconnected"]["guiCancel"] = gui_cancel
            r.off()
        require(r.peers.seen("denied-proxy", country=True), "Did not observe the offline country policy")
    return dict(searches=evidence)


def _recheck_b(ui):
    from scripts.android_parity_product import bounds, unique, visible
    title = "Saved location: B"
    ui.node(title, scroll=True)
    tree = ui.d.screen()
    current = unique(visible(tree, title), "Missing saved location B")
    start = bounds(current)[3]
    following = [bounds(n)[1] for n in visible(tree, "Saved location: ", contains=True)
                 if bounds(n)[1] >= start]
    end = min(following, default=float("inf"))
    button = unique([n for n in visible(tree, "Recheck this location") if start <= bounds(n)[1] < end],
                    "No unique benchmark button in the requested row")
    ui.d.screenshot()
    ui.touch(button)


def benchmark(r):
    from scripts.android_parity_product import Ui
    with _offline(r):
        _configure(r, ("A", "B"))
        before = r.start("proxy-only")
        r.traffic("proxy-only", "A")
        r.peers.delays["B"] = .35
        selector = r.saved("B")
        since = time.monotonic_ns()
        result = r.call("locations", "benchmark", selector)
        elapsed = (time.monotonic_ns() - since) / 1_000_000
        data = result["data"]
        measured = data.get("secondaryTotalMs")
        events = [x for x in r.peers.seen("benchmark") if x["timeNs"] >= since]
        require(len(events) == 1 and events[0]["via"] == "B" and events[0]["status"] == 200 and
                data["committed"] is True and data["id"] and data["secondaryStatus"] == "ok"
                and type(measured) in (int, float) and 350 <= measured <= elapsed,
                "Benchmark was not measured through the requested delayed candidate")
        require(r.status("proxy-only") == before, "Benchmark changed the running or selected profile")
        r.traffic("proxy-only", "A")
        r.peers.fail.add("B")
        # Ranking changes the visible indexes. Resolve the row again, then
        # compare the committed location ID across measurements.
        failure = r.call("locations", "benchmark", r.saved("B"), code="RUNTIME_FAILED", expect=1)
        r.peers.fail.clear()
        require(failure["data"]["committed"] is True and failure["data"]["id"] == data["id"] and
                failure["data"]["secondaryStatus"] != "ok" and r.peers.seen("rejected", via="B"),
                "Failed validation was reported as a working endpoint")
        require(r.status("proxy-only") == before, "Failed benchmark changed the running or selected profile")
        r.traffic("proxy-only", "A")
        ui = Ui(r.d)
        ui.tab("Locations")
        recovered = r.gui("locations.benchmark", lambda: _recheck_b(ui))
        require(recovered["data"]["id"] == data["id"] and recovered["data"]["secondaryStatus"] == "ok"
                and recovered["data"]["secondaryTotalMs"] >= 350 and len(r.peers.seen("benchmark", via="B")) == 2,
                "Native recheck did not remeasure the original B after failure")
        require(r.status("proxy-only") == before, "Native recheck changed the selected runtime")
        r.traffic("proxy-only", "A")
        r.off()
        return dict(measuredMs=measured, totalMs=elapsed, success=result["operationId"],
                    failed=failure["operationId"], recovered=recovered["operationId"])
