"""Installed Ubuntu CLI, TUN, proxy and scheduled refresh discovery."""
from __future__ import annotations

from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time

from linux_acceptance_desktop_session import DesktopSession, Unknown, dump, need, sha, ticks
from linux_acceptance_runtime_contract import REBOOTS
from linux_acceptance_runtime_gui import RuntimeGUI
from linux_acceptance_runtime_owner import OwnerReboot
from linux_acceptance_runtime_service import OwnerLifecycle
from linux_acceptance_runtime_search import FindBest
from linux_acceptance_tray import census, grant, seat_environment, until
import linux_acceptance_traffic as traffic


def close_scheduled_window(session, frontend, env, xid):
    """Address one ICCCM close request to the admitted seat's managed client."""
    from Xlib import X, Xatom, display, error
    from Xlib.protocol.event import ClientMessage

    # The guest runner sets HOME and clears inherited display credentials.
    need(os.environ.get("XAUTHORITY", str(Path.home() / ".Xauthority")) == env["XAUTHORITY"],
         "Unexpected X authority")
    with closing(display.Display(env["DISPLAY"])) as server:
        atom = server.intern_atom
        clients = server.screen().root.get_full_property(atom("_NET_CLIENT_LIST"), Xatom.WINDOW)
        need(clients is not None, "No managed windows")
        owned = []
        for wid in clients.value:
            window = server.create_resource_object("window", wid)
            pid = window.get_full_property(atom("_NET_WM_PID"), Xatom.CARDINAL)
            if (pid is not None and list(pid.value) == [frontend.pid]
                    and window.get_attributes().map_state == X.IsViewable):
                owned.append(window)
        need(len(owned) == 1 and owned[0].id == xid and owned[0].get_wm_name() == "VPN Control",
             "Ambiguous or changed frontend window")
        window = owned[0]
        delete = atom("WM_DELETE_WINDOW")
        need(delete in (window.get_wm_protocols() or ()), "No window close protocol")
        message = ClientMessage(window=xid, client_type=atom("WM_PROTOCOLS"),
                                data=(32, [delete, X.CurrentTime, 0, 0, 0]))
        errors = error.CatchError()
        session.guard()
        need(frontend.poll() is None, "Frontend exited before close")
        session.event("close-intent", dict(pid=frontend.pid, window=xid, protocol="WM_DELETE_WINDOW"))
        try:
            window.send_event(message, event_mask=X.NoEventMask, propagate=False, onerror=errors)
            server.sync()
        except (OSError, error.ConnectionClosedError) as exc:
            raise Unknown("Window close delivery uncertain") from exc
        if errors.get_error() is not None:
            raise Unknown("Window close delivery failed")


def rows(path, start=0):
    with path.open("rb") as stream:
        stream.seek(start)
        return [json.loads(row) for row in stream]


def verify_refresh(before, after, previous, current, changed):
    """Selection B must stay staged. A refresh alone cannot apply it."""
    active, selected = before["activeLocationId"], before["selectedLocationId"]
    need(active and selected and active != selected and after["runtimeRunning"]
         and before["restartRequired"] and after["restartRequired"]
         and after["activeLocationId"] == active and after["selectedLocationId"] == selected
         and before["activeMode"] == after["activeMode"], "A/B state lost during refresh")
    need(previous["A"] == active and previous["B"] == current["B"] == selected
         and (previous["A"] != current["A"]) == changed, "Wrong refreshed selection")


def verify_continuity(samples, arrivals, mode, via):
    expected = {}
    previous = None
    need(len(samples) > 2, "Insufficient traffic")
    for sample in samples:
        token = sample["token"]
        need(token not in expected and sample["success"] is True and sample["rc"] == 0
             and not sample["err"] and sample["via"] == via and sample["mode"] == mode
             and sample["started"] <= sample["t"] and (previous is None or
                 0 <= sample["started"] - previous <= 3_000_000_000), "Lost traffic or sampling gap")
        previous = sample["started"]
        expected[token] = sample
    seen = set()
    for item in arrivals:
        token = item.get("path", "").removeprefix("/traffic/")
        if token in expected:
            probe = expected[token]
            need(token not in seen and item["via"] == via and item["method"] == "GET"
                 and item["path"] == "/traffic/" + token and item["host"] == traffic.HOST
                 and item["port"] == traffic.PORT and probe["started"] <= item["t"] <= probe["t"]
                 and item["sha256"] == sha(f"vpn-control-{via} /traffic/{token}\n".encode()),
                 "Incorrect egress")
            seen.add(token)
    need(seen == expected.keys(), "Missing egress records")


def _routes(items):
    # Expiry and route cache counters can change without a route mutation.
    return sorted(dump({k: row[k] for k in sorted(row) if k not in ("expires", "cache", "used", "lastuse")})
                  for row in items)


class RuntimeCases(OwnerReboot, OwnerLifecycle, FindBest, RuntimeGUI, DesktopSession):
    def network(self, label):
        routes = json.loads(self.util("ip", "-j", "route", "show", "table", "all"))
        rules = json.loads(self.util("ip", "-j", "rule"))
        links = json.loads(self.util("ip", "-j", "link"))
        tun = json.loads(self.util("ip", "-j", "link", "show", "type", "tun"))
        destination = json.loads(self.util("ip", "-j", "route", "get", traffic.HOST))
        self.util("ss", "-lntup")
        self.util("resolvectl", "status")
        self.util("cat", "/etc/resolv.conf")
        self.event("network", dict(label=label, interfaces=[x["ifname"] for x in links],
                                   tun=tun, route=destination, processes=census()))
        return dict(routes=_routes(routes), rules=_routes(rules), tun=tun,
                    links=sorted((i["ifindex"], i["ifname"]) for i in links))

    def start_traffic(self):
        self.traffic_dir = root = self.scratch / "traffic"
        root.mkdir(mode=0o700)
        server = self.start([sys.executable, "-IB", traffic.__file__, "--directory", root, "serve"])
        ready = root / "ready.json"
        until(ready.is_file, "TLS fixture readiness")
        identity = json.loads(ready.read_bytes())
        need(server.poll() is None and identity["pid"] == server.pid and identity["socks"] == traffic.PORTS
             and identity["boot"] == self.request["bootId"] and int(identity["start"]) == ticks(server.pid),
             "Unexpected TLS fixture")
        store = self.scratch / "trust.p12"
        self.util("keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", root / "traffic.crt",
                  "-keystore", store, "-storetype", "PKCS12", "-storepass", "fixtureonly")
        self.owner_env["JAVA_TOOL_OPTIONS"] = (f"-Djavax.net.ssl.trustStore={store} "
                                               "-Djavax.net.ssl.trustStorePassword=fixtureonly")

        def end():
            need(server.poll() is None and ticks(server.pid) == int(identity["start"]), "Lost TLS server")
            (root / "stop").touch(exist_ok=False)
            need(self.finish(server, 15)[0] == 0, "Traffic fixture exit")
            for name in ("ready.json", "traffic.jsonl", "probes.jsonl", "subscription.jsonl", "subscription"):
                if (root / name).exists():
                    self.put("fixture-" + name, (root / name).read_bytes())
            for port in [*traffic.PORTS.values(), traffic.SUBSCRIPTION[1]]:
                self.released(port)

        self.stop_fixtures.append(end)
        self.probe("self", "A")

    def probe(self, mode, via):
        self.util(sys.executable, "-IB", traffic.__file__, "--directory", self.traffic_dir, mode, via, self.work)

    @contextmanager
    def continuous(self, mode, via):
        stop = threading.Event()
        errors = []
        probes = self.traffic_dir / "probes.jsonl"
        endpoints = self.traffic_dir / "traffic.jsonl"
        start, egress = probes.stat().st_size, endpoints.stat().st_size

        def sample():
            while not stop.is_set():
                try:
                    traffic.probe(self.traffic_dir, mode, via, self.work)
                except Exception as exc:
                    errors.append(dict(at=time.time_ns(), error=type(exc).__name__))
                stop.wait(.36)

        thread = threading.Thread(target=sample, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(10)
            if thread.is_alive():
                raise Unknown("Unsettled traffic sampler")
            self.event("sample-errors", errors)
        need(not errors, "Failed traffic sampling")
        verify_continuity(rows(probes, start), rows(endpoints, egress), mode, via)

    def add_link(self, name, port, host="127.0.0.1"):
        self.call("locations", "add", "--input", "-", inp=f"socks://{host}:{port}#{name}\n")

    def seed(self, mode):
        # The CLI lists both manual and subscribed profiles. Each label must
        # identify exactly one candidate even after a scheduled replacement.
        if self.request["caseId"] not in ("O08", "O09", "O10", "O11"):
            self.call("source", "set", "current-locations")
            for name in ("A", "B"):
                self.add_link(name, traffic.PORTS[name])
            self.call("locations", "select", "A")
        self.call("routing", "set", "ignore-rules", "true")
        self.call("settings", "set", "validation.test-url", traffic.URL)
        self.call("settings", "set", "mode", mode)

    def locations(self):
        items = self.data("locations", "list")["locations"]
        result = {item["name"]: item["id"] for item in items}
        need(len(result) == len(items), "Ambiguous fixture locations")
        return result

    def status(self, active):
        value = self.data("status")
        need(value["runtimeRunning"] is active and bool(value["runtimeId"]) == active, "Runtime state")
        return value

    def generation(self, mode, via):
        state = self.status(True)
        need(state["activeMode"] == ("proxy-only" if mode == "proxy" else "vpn"), "Wrong runtime mode")
        self.record_runtime()
        (pid, start), = [(p, t) for p, (comm, t) in census().items() if comm == "sing-box"]
        config, = (self.work / "runtime").glob("candidate-*/config.json")
        payload = config.read_bytes()
        inputs = json.loads(payload)["inbounds"]
        ports = [item["listen_port"] for item in inputs if item.get("listen") == "127.0.0.1"
                 and item.get("listen_port")]
        need(ports, "Missing loopback runtime listener")
        for port in ports:
            listener = self.util("sudo", "-n", "ss", "-Hlnpt", "sport", "=", ":" + str(port))
            need(f"pid={pid},".encode() in listener, "Unexpected listener owner")
        net = self.network("active")
        if mode == "vpn":
            tun, = net["tun"]
            need("UP" in tun["flags"] and any(tun["ifname"] in row for row in net["routes"]),
                 "No routed TUN")
            need(b"cap_net_admin" in self.util("getcap", self.work / "runtime/tools/sing-box"), "Lost capability")
        else:
            need(not net["tun"] and traffic.proxy(self.work) in ports, "Mixed proxy binding")
        self.probe(mode, via)
        need(ticks(pid) == start, "Runtime changed during probe")
        self.event("active", dict(runtime=state["runtimeId"], pid=pid, started=start, ports=ports,
                                  configSha256=sha(payload), egress=via))
        return state, (pid, start), sha(payload), ports

    @staticmethod
    def released(port):
        with socket.socket() as client:
            client.settimeout(1)
            need(client.connect_ex(("127.0.0.1", port)) != 0, "Leaked runtime listener")

    def no_runtime(self):
        self.status(False)
        need(not any(name == "sing-box" for name, _ in census().values()), "Runtime remains")
        need(not self.util("ip", "-o", "link", "show", "type", "tun"), "TUN remains")

    def offline(self, previous, gui=False):
        if gui:
            self.gui_action("off")
        else:
            self.call("off")
        self.no_runtime()
        for port in previous[3]:
            self.released(port)

    def pending(self, previous, mode, via, target, selected):
        status, *identity = self.generation(mode, via)
        before = previous[0]
        need(status["restartRequired"] is True and status["configuredMode"] == target
             and status["selectedLocationId"] == selected
             and all(status[k] == before[k] for k in ("activeMode", "activeLocationId", "runtimeId"))
             and identity == list(previous[1:]), "Pending edit changed the active runtime")
        need(self.status(True) == status, "Pending state changed during probe")
        return status

    def apply_pending(self, previous, mode, via, pending):
        self.call("restart")
        current = self.generation(mode, via)
        state = current[0]
        need(state["runtimeId"] != previous[0]["runtimeId"] and current[1] != previous[1]
             and state["restartRequired"] is False
             and state["activeMode"] == state["configuredMode"] == pending["configuredMode"]
             and state["activeLocationId"] == state["selectedLocationId"] == pending["selectedLocationId"],
             "Restart did not apply the committed settings")
        return current

    def selection(self, mode, first, second, gui=False):
        ids = self.locations()
        original = self.generation(mode, first)
        state = original[0]
        need(state["selectedLocationId"] == state["activeLocationId"] == ids[first] != ids[second]
             and state["configuredMode"] == state["activeMode"] and not state["restartRequired"],
             "Unexpected initial configuration")
        if gui:
            self.gui_state(first, first)
        self.call("locations", "select", second)
        pending = self.pending(original, mode, first, state["activeMode"], ids[second])
        revision = self.rev()
        self.call("settings", "set", "mode", "impossible", rc=1, code="INVALID_ARGUMENT")
        need(self.status(True) == pending and self.rev() == revision, "Invalid edit mutated state")
        if gui:
            self.gui_state(first, second)
        need(self.pending(original, mode, first, state["activeMode"], ids[second]) == pending,
             "Pending selection drifted")
        changed = self.apply_pending(original, mode, second, pending)
        if gui:
            self.gui_state(second, second)
        return changed

    def reconnect(self, mode, gui=False):
        if gui:
            self.display()
            self.attach()
            self.gui_action("on")
        else:
            self.call("on")
        changed = self.selection(mode, "A", "B", gui=gui)
        self.offline(changed, gui=gui)
        need(self.network("off") == self.baseline, "Route leak on disconnect")
        self.call("on")
        restored = self.generation(mode, "B")
        need(changed[0]["runtimeId"] != restored[0]["runtimeId"] and changed[1] != restored[1]
             and changed[0]["activeLocationId"] == restored[0]["activeLocationId"], "Reconnect identity")
        if gui:
            self.gui_state("B", "B")
        self.offline(restored)

    def C11(self):
        self.reconnect("proxy", gui=True)

    def C12(self):
        self.reconnect("vpn")

    def switch_mode(self, previous, mode, via, target):
        configured = "proxy-only" if target == "proxy" else "vpn"
        self.call("settings", "set", "mode", configured)
        pending = self.pending(previous, mode, via, configured, previous[0]["activeLocationId"])
        return self.apply_pending(previous, target, via, pending)

    def C14(self):
        self.call("on")
        previous = self.selection("proxy", "A", "B")
        self.switch_mode(previous, "proxy", "B", "vpn")
        current = self.selection("vpn", "B", "A")
        self.offline(self.switch_mode(current, "vpn", "A", "proxy"))

    def start(self, args, *other, **kwargs):
        if getattr(self, "tunless", False) and args[0] == self.exe and args[-1] == "serve":
            self.tunless = False
            args = ["sudo", "-n", "systemd-run", "--unit=" + self.unit, "--uid=vpnfixture", "--collect",
                    "--wait", "--pipe", "--property=TemporaryFileSystem=/dev/net:ro",
                    "--property=WorkingDirectory=" + str(self.scratch),
                    "--setenv=JAVA_TOOL_OPTIONS=" + self.owner_env["JAVA_TOOL_OPTIONS"], *args]
        return super().start(args, *other, **kwargs)

    def C13(self):
        tool = self.work / "runtime/tools/sing-box"
        grant(self, True)
        need(not self.util("getcap", tool) and Path("/dev/net/tun").is_char_device(), "Capability negative")
        self.call("on", code="RUNTIME_FAILED", rc=1)
        self.no_runtime()
        need(self.network("no-caps") == self.baseline, "Capability refusal leaked routes")
        grant(self)
        self.close()
        self.unit = "vpn-no-tun-" + self.request["correlationId"]
        self.tunless = True
        self.boot()
        pid = int(self.util("systemctl", "show", "-p", "MainPID", "--value", self.unit))
        need(pid > 1 and (Path("/proc") / str(pid)).stat().st_uid == os.getuid(), "Isolated owner")
        self.util("sudo", "-n", "nsenter", "-t", str(pid), "-m", "--", "test", "!", "-e", "/dev/net/tun")
        self.call("on", code="RUNTIME_FAILED", rc=1)
        self.no_runtime()
        need(self.network("no-device") == self.baseline, "Missing-device refusal leaked routes")
        self.close()
        need(Path("/dev/net/tun").is_char_device()
             and self.finish(self.start(["systemctl", "is-active", self.unit]))[0] != 0, "Leaked unit")
        self.boot()
        self.call("on")
        self.offline(self.generation("vpn", "A"))

    def O01(self):
        need(not self.work.exists() and not ({"DISPLAY", "WAYLAND_DISPLAY"} & os.environ.keys()), "Fresh workspace")
        for action in ("--help", "--version", "capabilities"):
            need(self.call(action, pin=False, human=True), "No discovery output")
            need(not self.work.exists() and not census(), "Discovery started the application")
        response = self.call("status", pin=False, rc=2, code="UNAVAILABLE")
        need(response["controllerId"] is None and not self.work.exists() and not census(), "Owner created")

    def detach_with_pending_selection(self, mode):
        env = seat_environment(self)
        p = self.start([self.exe, "--state-dir", self.work], env=env)

        def window():
            need(p.poll() is None, "Frontend exited")
            rc, out, _ = self.finish(self.start(["xdotool", "search", "--onlyvisible", "--all", "--pid",
                                                str(p.pid), "--name", "^VPN Control$"], env=env))
            need(rc in (0, 1), "Failed window query")
            return out.strip()

        xid = until(window, "GUI attachment", 40).decode()
        need(xid.isdecimal(), "Ambiguous window")
        time.sleep(1.5)
        catalog = self.locations()
        self.call("locations", "select", "B")
        self.probe(mode, "A")
        state = self.status(True)
        need(catalog["A"] != catalog["B"] and state["selectedLocationId"] == catalog["B"]
             and state["activeLocationId"] == catalog["A"]
             and state["restartRequired"] is True, "Selection is not pending before detach")
        screenshot = self.start(["import", "-window", "root", self.root / "attached.png"], env=env)
        need(self.finish(screenshot)[0] == 0, "attached")
        close_scheduled_window(self, p, env, int(xid))
        need(self.finish(p, 30)[0] == 0 and not (self.work / "frontend.port").exists(), "Not detached")
        self.guard()

    def schedule(self, case):
        vpn, changed = case in ("O10", "O11"), case in ("O09", "O11")
        mode = "vpn" if vpn else "proxy"
        self.call("subscriptions", "add", "--source", "https://127.0.0.1:28444/sub", "--name", "scheduled")
        sub, = self.data("subscriptions", "list")["subscriptions"]
        self.call("source", "set", "subscription", sub["id"])
        self.call("subscriptions", "refresh", sub["id"])
        previous = self.locations()
        self.call("locations", "select", "A")
        self.call("settings", "set", "refresh.find-best-after-refresh", "false")
        self.call("settings", "set", "refresh.custom-hours", "1")
        self.call("settings", "set", "refresh.policy", "custom")
        self.call("on")
        live = self.generation(mode, "A")
        self.detach_with_pending_selection(mode)
        pending = self.generation(mode, "A")
        need(live[1:] == pending[1:], "GUI caused runtime replacement")
        body = traffic.DEFAULT_BODY
        if changed:
            body = body.replace(b"127.0.0.1:28081", b"localhost:28081")
        event, current, after, running = self.scheduled_interval(mode, sub["id"], body)
        verify_refresh(pending[0], after, previous, current, changed)
        need(running[0]["runtimeId"] == pending[0]["runtimeId"] and running[1:] == pending[1:]
             and running[0]["runtimeStartedAt"] == pending[0]["runtimeStartedAt"],
             "Unnecessary runtime replacement")
        self.event("scheduled", dict(operation=event, body=sha(body), changed=changed))
        if not vpn:
            running = self.scheduled_winner(case, sub["id"], previous, running, event["id"])
        self.offline(running)

    def set_subscription(self, body):
        updated = self.traffic_dir / "next"
        updated.write_bytes(body)
        updated.replace(self.traffic_dir / "subscription")

    def scheduled_interval(self, mode, subscription, body, benchmark=None):
        """Arm the real owner clock only after selecting the exact next payload."""
        old = {item["id"] for item in self.data("operations", "list")["operations"]}
        fetches = self.traffic_dir / "subscription.jsonl"
        marker = fetches.stat().st_size
        if (self.traffic_dir / "subscription").read_bytes() != body:
            self.set_subscription(body)
        with self.continuous(mode, "A"):
            armed = time.time_ns()
            deadline = time.monotonic() + 480
            self.call("settings", "set", "refresh.custom-hours", "0.084")
            for _ in range(95):
                need(not (self.work / "frontend.port").exists(), "Unexpected frontend during refresh")
                events = [item for item in self.data("operations", "list")["operations"]
                          if item["id"] not in old and str(item.get("requestId")).startswith("scheduled-refresh:")]
                if events and events[0]["final"]:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(4)
            if not events or not events[0]["final"]:
                raise Unknown("Scheduled refresh did not settle")
            need(len(events) == 1, "Extra scheduled operation")
            event, = events
            need(event["operation"] == "subscriptions.refresh" and event["code"] == "OK"
                 and event["controllerId"] == self.ep["controllerId"], "Unexpected scheduled operation")
            result = self.call("operations", "wait", event["id"])
            need(result["operationId"] == event["id"] and result["final"] and result["code"] == "OK",
                 "Scheduled terminal")
            source, = result["data"]["sources"]
            need(source["id"] == subscription and source["ok"] is True
                 and source["locationCount"] == len(body.splitlines()), "Wrong scheduled source")
            settled = time.time_ns()
            self.call("settings", "set", "refresh.custom-hours", "1")
            current = self.locations()
            after = self.status(True)
            time.sleep(2)
        hits = rows(fetches, marker)
        need(len(hits) == 1, "Expected a single scheduled fetch")
        hit, = hits
        need(hit["sha"] == sha(body) and hit["via"] == "A" and hit["path"] == "/sub"
             and armed <= hit["t"] <= settled, "Scheduled payload/route mismatch")
        if benchmark:
            # Continuous egress uses /traffic/<token>. Only the search uses /traffic.
            probes = [r for r in rows(self.traffic_dir / "traffic.jsonl")
                      if hit["t"] <= r["t"] <= settled and r.get("path") == "/traffic" and r["method"] == "GET"]
            need(probes and all(r["via"] == benchmark and r["host"] == traffic.HOST and r["port"] == traffic.PORT
                 and r["sha256"] == sha(f"vpn-control-{benchmark} /traffic\n".encode()) for r in probes),
                 "Missing or unrelated automatic verification")
            self.event("scheduled-benchmark", dict(id=event["id"], candidate=benchmark, probes=probes))
        running = self.generation(mode, "A")
        need(not (self.work / "frontend.port").exists() and running[0] == after, "Lost headless state")
        return event, current, after, running

    def scheduled_winner(self, case, subscription, original, running, first):
        if case == "O08":
            # B is pending and the only eligible winner. A still carries real traffic.
            body = b"socks://127.0.0.1:28082#B\n"
            candidate, configured = "B", "proxy-only"
        else:
            # Undo the first interval's host change using the public catalog refresh.
            # Only the mode should be pending when the timer sees the cosmetic rename.
            self.set_subscription(traffic.DEFAULT_BODY)
            self.call("subscriptions", "refresh", subscription)
            need(self.locations() == original, "Initial subscription did not return")
            self.call("locations", "select", "A")
            need(self.status(True)["restartRequired"] is False, "Selection still pending")
            self.call("settings", "set", "mode", "vpn")
            body = b"socks://127.0.0.1:28081#Renamed\n"
            candidate, configured = "A", "vpn"
        self.call("settings", "set", "refresh.find-best-after-refresh", "true")
        pending = self.pending(running, "proxy", "A", configured, original[candidate])
        event, catalog, after, current = self.scheduled_interval("proxy", subscription, body, candidate)
        need(first != event["id"] and current[1:] == running[1:]
             and after["runtimeStartedAt"] == pending["runtimeStartedAt"] == running[0]["runtimeStartedAt"]
             and after["runtimeId"] == pending["runtimeId"] and after["activeMode"] == "proxy-only"
             and after["configuredMode"] == configured and after["restartRequired"] is True,
             "Automatic winner applied a pending edit or replaced the runtime")
        if case == "O08":
            need(catalog == {"B": original["B"]} and after["activeLocationId"] == original["A"]
                 and after["selectedLocationId"] == original["B"], "Automatic winner consumed B")
        else:
            need(set(catalog) == {"Renamed"} and catalog["Renamed"] not in original.values()
                 and after["activeLocationId"] == after["selectedLocationId"] == catalog["Renamed"],
                 "Equivalent winner not rebound")
        self.event("scheduled-winner", dict(first=first, operation=event, before=pending, after=after,
                                            catalog=catalog, body=sha(body), configSha256=current[2]))
        return current

    def conduct(self, phase):
        case = self.request["caseId"]
        self.admit()
        if case in REBOOTS:
            if phase == "before-reboot":
                self.reboot_before()
            else:
                self.reboot_after()
            self.admit()
            return
        self.baseline = self.network("before")
        need(not self.baseline["tun"] and not census(), "Guest is not idle")
        if case in ("O01", "O02", "O03"):
            getattr(self, case)()
        else:
            self.start_traffic()
            vpn = case in {"C12", "C13", "C14", "C18", "O10", "O11"}
            if vpn:
                grant(self)
            self.boot()
            self.seed("vpn" if vpn and case != "C14" else "proxy-only")
            if case in ("O08", "O09", "O10", "O11"):
                self.schedule(case)
            else:
                getattr(self, case)()
            self.no_runtime()
            self.close()
            if vpn:
                grant(self, True)
        while self.stop_fixtures:
            self.stop_fixtures.pop()()
        need(not census() and self.network("after") == self.baseline, "Network or process leak")
        self.admit()
