"""Fedora scheduled refresh with the real GUI gone and both upstreams eligible."""
import json
import os
import subprocess
import time


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def assert_continuity(before, after, initial_config, config):
    if (before["controllerId"] != after["controllerId"] or before["data"] != after["data"]
            or initial_config != config):
        raise ValueError("Scheduled refresh replaced the owner, runtime, selection or config")


def detach(g, desktop, frontend, born, xid, proc, need):
    """Address one WM_DELETE_WINDOW to the original managed Xvfb client."""
    def query(*args):
        return g.run("window", list(args), desktop.env)[1].decode().strip()

    desktop.window(frontend)
    # This private Openbox seat must have just one managed window. A
    # separate unmanaged tray helper can also have the VPN Control title.
    clients = query("xprop", "-root", "_NET_CLIENT_LIST", "_NET_ACTIVE_WINDOW")
    need(clients.splitlines() == [f"{key}(WINDOW): window id # {xid:#x}"
                                  for key in ("_NET_CLIENT_LIST", "_NET_ACTIVE_WINDOW")],
         "Ambiguous or changed Fedora desktop")
    target = str(xid)
    need(desktop.x("getwindowpid", target) == str(frontend.pid)
         and desktop.x("getwindowname", target) == "VPN Control", "Wrong managed frontend")
    info = query("xwininfo", "-id", target)
    need("Map State: IsViewable" in (line.strip() for line in info.splitlines()), "Frontend no longer visible")
    protocols = query("xprop", "-id", target, "WM_PROTOCOLS")
    need(protocols.startswith("WM_PROTOCOLS(ATOM):") and "WM_DELETE_WINDOW" in protocols.replace(",", " ").split(),
         "Window close protocol unavailable")
    endpoint = g.workspace / "frontend.port"
    need(endpoint.is_file() and not endpoint.is_symlink(), "Missing frontend descriptor")
    need(desktop.x("getactivewindow") == target and frontend.poll() is None, "Frontend lost focus or exited")
    now = proc(frontend.pid)
    need(now["pid"] == frontend.pid and now["state"] != "Z"
         and all(now[k] == born[k] for k in ("pid", "ticks", "uid", "ppid")), "Frontend generation changed")
    g.event("close-intent", process=now, window=xid, protocol="WM_DELETE_WINDOW")
    # windowquit requests a normal close. Never destroy, kill or retry.
    desktop.x("windowquit", target)
    try:
        code = frontend.wait(timeout=20)
    except subprocess.TimeoutExpired:
        g.event("close-timeout", window=xid, endpoint=os.path.lexists(endpoint))
        raise
    present = os.path.lexists(endpoint)
    g.event("frontend-exit", window=xid, exit=code, endpoint=present)
    need(code == 0 and not present, "Frontend did not detach cleanly")


def scheduled(g, gui, traffic, fixture, proc):
    need = fixture.require
    g.quiet()
    g.verify(0)
    g.start_traffic()
    desktop = gui.Desktop(g)
    g.uncertain = True
    frontend, controller = g.new_owner(gui=True)
    started = (json.loads(path.read_bytes()) for path in g.root.glob("*-started.json"))
    born, = (row["process"] for row in started if row["role"] == "frontend")
    need(born["pid"] == frontend.pid, "Unexpected frontend journal")
    desktop.window(frontend)
    xid = int(desktop.x("getactivewindow"))
    need(xid > 0, "No active frontend")

    def cli(*args):
        return g.ok("--controller-id", controller, *args)

    sub = cli("subscriptions", "add", "--source", "https://127.0.0.1:28444/sub",
              "--name", "owned-scheduled")["data"]["id"]
    cli("source", "set", "subscription", sub)
    cli("subscriptions", "refresh", sub)
    first, second = cli("locations", "list")["data"]["locations"]
    need((first["name"], second["name"]) == ("A", "B"), "Two eligible upstreams required")
    cli("locations", "select", "1")
    cli("settings", "set", "mode", "proxy-only")
    cli("routing", "set", "ignore-rules", "true")
    for key, value in (("validation.test-url", traffic.URL), ("refresh.find-best-after-refresh", "true"),
                       ("refresh.custom-hours", "1"), ("refresh.policy", "custom")):
        cli("settings", "set", key, value)
    cli("on")
    g.probe("proxy")
    benchmark = cli("locations", "benchmark", "1")["data"]
    need(benchmark["id"] == first["id"] and benchmark["committed"]
         and benchmark["secondaryStatus"] == "ok", "Benchmark not committed")
    cli("find-best")
    before = cli("status")
    status = before["data"]
    need(status["activeMode"] == "proxy-only" and status["runtimeRunning"]
         and status["selectedLocationId"] == status["activeLocationId"] == first["id"], "Wrong active location")
    config, = g.workspace.glob("runtime/*/config.json")
    original = fixture.digest(config)
    requests = g.traffic / "subscription.jsonl"
    initial = rows(requests)
    need(initial[-1]["via"] == "A" and initial[-1]["sha"] == fixture.digest(g.traffic / "subscription"),
         "Unexpected manual refresh")
    cli("settings", "set", "refresh.custom-hours", "0.084")
    cli("settings", "set", "refresh.policy", "custom")
    detach(g, desktop, frontend, born, xid, proc, need)
    start = time.time_ns()
    deadline = time.monotonic() + 410
    while True:
        assert_continuity(before, cli("status"), original, fixture.digest(config))
        g.probe("proxy")
        operations = cli("operations", "list")["data"]["operations"]
        matches = [r for r in operations if r["requestId"].startswith("scheduled-refresh:")]
        if matches and matches[0]["final"]:
            break
        need(time.monotonic() < deadline, "Scheduled refresh did not settle")
        time.sleep(4)
    result, = matches
    need(result["controllerId"] == controller and result["operation"] == "subscriptions.refresh"
         and result["code"] == "OK", "Wrong scheduler outcome")
    done = cli("operations", "wait", result["id"])
    source, = done["data"]["sources"]
    need(done["operationId"] == result["id"] and source["ok"] and source["id"] == sub
         and source["locationCount"] == 2, "Incorrect scheduled subscription result")
    final = rows(requests)
    need(len(final) == len(initial) + 1 and final[:-1] == initial and final[-1]["t"] > start
         and final[-1]["via"] == "A" and final[-1]["sha"] == initial[-1]["sha"], "Subscription trace mismatch")
    tested = {r["via"] for r in rows(g.traffic / "traffic.jsonl")
              if r["t"] >= final[-1]["t"] and r.get("path") == "/traffic" and r.get("method") == "GET"}
    need(tested == {"A", "B"}, "Missing scheduled benchmarks")
    assert_continuity(before, cli("status"), original, fixture.digest(config))
    need(not os.path.lexists(g.workspace / "frontend.port"), "Unexpected frontend restart")
    g.event("scheduled", before=before, configSha256=original, after=cli("status"),
            currentSha256=fixture.digest(config), operation=done, baselineRequests=len(initial))
    g.probe("proxy")
    g.off()
    g.quit()
    desktop.close()
    g.stop_traffic()
    g.retire()
    g.verify(0)
    g.quiet()
    g.observations.update(controllerId=controller, operationId=result["id"], runtimeId=status["runtimeId"],
                          verified=True, quiet=True, privateState=True, proxyTraffic=True, unchanged=True,
                          scheduled=True, benchmarked=True, detached=True)
    g.uncertain = False
