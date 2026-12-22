"""Fedora scheduled refresh with the real GUI gone and both upstreams eligible."""
import json
import time


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def assert_continuity(before, after, initial_config, config):
    if (before["controllerId"] != after["controllerId"] or before["data"] != after["data"]
            or initial_config != config):
        raise ValueError("Scheduled refresh replaced the owner, runtime, selection or config")


def scheduled(g, gui, traffic, fixture):
    need = fixture.require
    g.quiet()
    g.verify(0)
    g.start_traffic()
    desktop = gui.Desktop(g)
    g.uncertain = True
    frontend, controller = g.new_owner(gui=True)
    desktop.window(frontend)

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
    desktop.window(frontend)
    desktop.x("key", "alt+F4")
    frontend.wait(timeout=20)
    need(not (g.workspace / "frontend.port").exists(), "GUI survived window close")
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
    need(not (g.workspace / "frontend.port").exists(), "Unexpected frontend restart")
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
