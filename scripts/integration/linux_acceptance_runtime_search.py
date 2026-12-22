"""Positive and negative Find Best checks using distinct TLS egress witnesses."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time

from linux_acceptance_desktop_session import dump, need, sha, ticks
from linux_acceptance_tray import until
import linux_acceptance_traffic as traffic


def validate_custom(expected, effective, work):
    need(effective["inbounds"][0] == expected["inbounds"][0]
         and effective["outbounds"][0] == expected["outbounds"][0]
         and effective["route"]["rules"][-1:] == expected["route"]["rules"]
         and effective["route"]["final"] == expected["route"]["final"], "Custom route fields changed")
    probe = "vpn-control-direct-probe"
    need(effective["outbounds"][-1] == {"type": "direct", "tag": probe} and any(
        rule.get("outbound") == probe
        and str(work / "validation/vpn-control-probe-sing-box") in rule.get("process_path", [])
        for rule in effective["route"]["rules"]), "Direct validation bypass missing")


class FindBest:
    def rank(self):
        self.call("settings", "set", "validation.retry-count", "0")
        self.add_link("Dead", 28089)
        self.released(28089)

    def winner(self, candidates):
        by_id = {v: k for k, v in self.locations().items()}
        state = self.status(True)
        name = by_id[state["activeLocationId"]]
        need(name in candidates and not state["restartRequired"]
             and state["selectedLocationId"] == state["activeLocationId"], "No eligible winner")
        return name

    def C16(self):
        self.rank()
        self.call("locations", "select", "Dead")
        for name in ("A", "B"):
            result = self.data("locations", "benchmark", name)
            need(result["committed"] and result["secondaryStatus"] == "ok"
                 and result["secondaryTotalMs"] > 0, "Missing latency sample")
        self.call("locations", "benchmark", "Dead", rc=1, code="RUNTIME_FAILED")
        self.no_runtime()
        self.call("find-best")
        self.offline(self.generation("proxy", self.winner(("A", "B"))))
        self.call("locations", "select", "Dead")
        need(self.status(False)["selectedLocationId"] == self.locations()["Dead"], "Wrong search start")
        self.display()
        self.attach()
        self.gui_action("find-best")
        winner = self.winner(("A", "B"))
        active = self.generation("proxy", winner)
        self.gui_state(winner, winner)
        self.offline(active)
        prior = self.status(False)
        down = [self.traffic_dir / ("down-" + via) for via in ("A", "B")]
        for path in down:
            path.touch(exist_ok=False)
        try:
            self.call("find-best", rc=1, code="RUNTIME_FAILED")
            self.no_runtime()
            need(self.status(False)["selectedLocationId"] == prior["selectedLocationId"], "Failed rollback")
        finally:
            for path in down:
                path.unlink()

    def C17(self):
        self.rank()
        self.add_link("slow", traffic.PORTS["slow"])
        self.call("locations", "select", "B")
        self.call("on")
        previous = self.generation("proxy", "B")
        with self.continuous("proxy", "B"):
            accepted = self.call("--async", "find-best", code="ACCEPTED")
            operation = accepted["operationId"]
            time.sleep(.48)
            live = self.data("operations", "status", operation, code="ACCEPTED")
            need(live["id"] == operation and live["cancellable"] and not live["final"], "Not active")
            self.call("operations", "cancel", operation)
            end = self.call("operations", "wait", operation, rc=130, code="CANCELLED")
            need(end["operationId"] == operation and end["final"], "Cancellation settlement")
            after = self.status(True)
            need(all(previous[0][k] == after[k] for k in ("runtimeId", "selectedLocationId", "activeLocationId")),
                 "Cancellation lost active selection")
        need(previous[1:] == self.generation("proxy", "B")[1:], "Cancelled search restarted proxy")
        self.call("find-best")
        self.offline(self.generation("proxy", self.winner(("A", "B", "slow"))))

    def validation_peer(self):
        peer = self.scratch / "validation-peer"
        peer.mkdir()
        for filename in ("traffic.key", "traffic.crt"):
            shutil.copyfile(self.traffic_dir / filename, peer / filename)
        ns = "vctest"
        need(not self.util("sudo", "-n", "ip", "netns", "list").strip()
             and not Path("/sys/class/net/vctest0").exists(), "Unexpected test network")
        for args in (("netns", "add", ns), ("link", "add", "vctest0", "type", "veth", "peer",
                                          "name", "vctest1", "netns", ns),
                     ("addr", "add", "192.0.2.1/30", "dev", "vctest0"),
                     ("link", "set", "vctest0", "up"),
                     ("-n", ns, "addr", "add", "192.0.2.2/30", "dev", "vctest1"),
                     ("-n", ns, "link", "set", "lo", "up"),
                     ("-n", ns, "link", "set", "vctest1", "up")):
            self.util("sudo", "-n", "ip", *args)
        server = self.start(["sudo", "-n", "ip", "netns", "exec", ns, "runuser", "-u", "vpnfixture",
                             "--", sys.executable, "-IB", traffic.__file__, "--directory", peer, "serve-peer"])
        until((peer / "ready.json").is_file, "Validation peer")
        ready = json.loads((peer / "ready.json").read_bytes())
        need(ready["boot"] == self.request["bootId"] and ticks(ready["pid"]) == int(ready["start"])
             and self.util("sudo", "-n", "ip", "netns", "pids", ns).split().count(str(ready["pid"]).encode()) == 1,
             "Wrong validation peer")

        def remove():
            need(server.poll() is None and ticks(ready["pid"]) == int(ready["start"]), "Peer lost")
            (peer / "stop").touch(exist_ok=False)
            need(self.finish(server, 20)[0] == 0, "Validation peer shutdown")
            need(not self.util("sudo", "-n", "ip", "netns", "pids", ns).strip(), "Validation peer still active")
            self.util("sudo", "-n", "ip", "netns", "del", ns)
            until(lambda: not Path("/sys/class/net/vctest0").exists(), "Validation link leaked")
            self.put("validation-peer.jsonl", (peer / "traffic.jsonl").read_bytes())

        self.stop_fixtures.append(remove)
        return peer

    def observe_probes(self, stop):
        probe = self.work / "validation/vpn-control-probe-sing-box"
        seen = set()
        while not stop.is_set():
            for path in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    if path.parent.name in seen:
                        continue
                    cmd = path.read_bytes().split(b"\0")
                    if cmd[:3] == [bytes(probe), b"run", b"-c"]:
                        pid = int(path.parent.name)
                        tick = ticks(pid)
                        payload = sha(probe.read_bytes())
                        if ticks(pid) == tick and payload == self.request["runtimeSha256"]:
                            self.event("validation-worker", dict(pid=pid, ticks=tick, digest=payload))
                            seen.add(path.parent.name)
                            self.saw_validator.set()
                except (PermissionError, FileNotFoundError, ProcessLookupError):
                    continue
            stop.wait(.01)

    def C18(self):
        self.call("settings", "set", "validation.retry-count", "0")
        expected = dict(
            log=dict(level="warn", timestamp=True),
            inbounds=[dict(type="tun", tag="owned-in", interface_name="vctest18", address=["172.23.0.1/30"],
                           mtu=1350, auto_route=True, strict_route=True, stack="system")],
            outbounds=[dict(type="socks", tag="customTraffic", server="127.0.0.1", server_port=28082, version="5")],
            route=dict(auto_detect_interface=True, final="customTraffic",
                       rules=[dict(ip_cidr=["192.0.2.0/24"], action="reject")]))
        profile = dict(type="custom", remarks="Original", custom_config_json=dump(expected))
        self.call("locations", "add", "--input", "-", inp=dump(profile))
        self.call("locations", "select", "Original")
        self.call("on")
        live = self.generation("vpn", "B")
        config, = (self.work / "runtime").glob("candidate-*/config.json")
        validate_custom(expected, json.loads(config.read_bytes()), self.work)
        peer = self.validation_peer()
        self.add_link("DirectPeer", traffic.PORTS["A"], "192.0.2.2")
        self.call("locations", "benchmark", "DirectPeer")
        self.call("locations", "benchmark", "Original", rc=1, code="RUNTIME_FAILED")
        for name in ("A", "B"):
            self.call("locations", "delete", name)
        names = self.locations()
        need(set(names) == {"Original", "DirectPeer"}, "Unexpected Find Best candidates")
        block = peer / "down-A"
        block.touch(exist_ok=False)
        try:
            self.call("find-best", rc=1, code="RUNTIME_FAILED")
            restored = self.generation("vpn", "B")
            need(restored[0]["selectedLocationId"] == restored[0]["activeLocationId"]
                 == live[0]["activeLocationId"] == names["Original"], "Custom profile not restored")
        finally:
            block.unlink()
        start = (peer / "traffic.jsonl").stat().st_size
        stop, self.saw_validator = threading.Event(), threading.Event()
        watcher = threading.Thread(target=self.observe_probes, args=(stop,), daemon=True)
        watcher.start()
        try:
            self.call("find-best")
        finally:
            stop.set()
            watcher.join(10)
        need(not watcher.is_alive() and self.saw_validator.is_set(), "Direct benchmark worker not observed")
        self.winner(("DirectPeer",))
        current = self.generation("vpn", "A")
        hits = [json.loads(line) for line in (peer / "traffic.jsonl").read_bytes()[start:].splitlines()]
        need(any(row.get("path") == "/traffic" and row["via"] == "A" for row in hits), "Missing direct probe")
        need(json.loads(self.data("locations", "show", "Original")["configuration"]) == expected,
             "Custom profile changed")
        self.offline(current)
