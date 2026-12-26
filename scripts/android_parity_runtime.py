"""Native Android runtime cases on a prequalified, disposable local emulator."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import json
import re
import time

from scripts.android_parity import Device, PACKAGE, require, write_once
from scripts.android_parity_runtime_peers import Peers, TARGET, confirm_traffic
from scripts.android_parity_runtime_probe import installed, PACKAGES

CASES = {
    "R01": "Reject ordinary app control calls and descriptors",
    "R02": "VPN consent, foreground admission, lock, denial, grant and revocation",
    "R03": "Proxy selection, pending settings, explicit restart and OFF",
    "R04": "VPN ingress and package inclusion, exclusion and changes",
    "R05": "Automatic DNS, custom DoH and DoT and invalid endpoints",
    "R06": "SOCKS, VLESS, Shadowsocks, VMess, Trojan and custom profiles",
    "R07": "Activity, background, notification, process recreation and OFF intent",
    "R08": "Find Best while disconnected, failed search and recovery",
    "R09": "Find Best cancellation and recovery on live proxy and VPN",
    "R10": "Measured single-location benchmark without selection changes",
    "R11": "Connected refresh, partial failure, cancellation and pending selection",
    "R12": "WorkManager scheduled refresh and process recreation",
    "R13": "SSH key replacement, validation, pin and privacy",
    "R14": "SSH routing, relay loss, no fallback and recovery",
    "R15": "Live status, statistics and log streams",
    "R16": "ADB client loss, timeout, original operation and owner replacement",
}


def checked(d, *args, code="OK", expect=0, data=None, timeout=120):
    result = d.json(*args, data=data, expect=expect, timeout=timeout)
    require(result.get("schemaVersion") == 1 and result.get("code") == code
            and result.get("ok") == (code in ("OK", "ACCEPTED")) and result.get("final") is (code != "ACCEPTED")
            and (code != "ACCEPTED" or result.get("operationId"))
            and result.get("controllerId") and result.get("requestId")
            and type(result.get("configurationRevision")) is int, "Unexpected public result")
    return result


def _authorization(d):
    from scripts.android_parity_cli import capabilities
    before = checked(d, "status")
    require(before["data"]["runtimeRunning"] is False, "Authorization requires a stopped app")
    uid = d.shell("pm", "list", "packages", "-U", PACKAGE)
    app = re.fullmatch("package:" + re.escape(PACKAGE) + r" uid:(1[0-9]{4})", uid)
    require(app and d.shell("id", "-u") == "2000", "Product or ADB identity unavailable")
    seen = {}
    with installed(d) as observe:
        for role in PACKAGES:
            sample = observe(role, "denied")
            require(sample["uid"] != int(app.group(1)), "Probe shares the application UID")
            if d.api == 29:
                require(sample["memoryClassMiB"] == 48 and sample["maxMemoryBytes"] == 48 * 1024 ** 2,
                        "Ordinary app does not see a 48 MiB heap")
            seen[role] = sample
    authorized = checked(d, "capabilities")
    require(authorized["controllerId"] == before["controllerId"], "Owner changed during denied probes")
    after = checked(d, "status")
    require(all(before[k] == after[k] for k in ("controllerId", "configurationRevision", "data")),
            "Unauthorized calls changed application state")
    require(before["requestId"] != after["requestId"], "Expected independent readback")
    return dict(observations=seen, productUid=int(app.group(1)), shellUid=2000,
                revision=after["configurationRevision"], capabilities=capabilities(authorized))


def run(case: str, d: Device) -> dict:
    require(case in CASES, "Unsupported Android runtime procedure")
    write_once(d.root / "runtime-before.json", dict(case=case, device=d.verify_identity(), artifact=d.verify_apk(d.apk)))
    result = _authorization(d) if case == "R01" else _scenario(case, d)
    write_once(d.root / "runtime-after.json", dict(case=case, device=d.verify_identity(), artifact=d.verify_apk(d.apk)))
    return result


def validate(case, measurements, *, api, artifacts, evidence, frozen=None):
    from scripts.android_parity_runtime_evidence import verify
    require(case in CASES, "Unknown Android runtime procedure")
    verify(case, measurements, api=api, artifacts=artifacts, evidence=evidence, frozen=frozen)


def verify_probe_assignment(role, changed, listed):
    package = PACKAGES[role]
    require(changed["code"] == listed["code"] == "OK" and
            changed["controllerId"] == listed["controllerId"] and
            changed["configurationRevision"] == listed["configurationRevision"] and
            isinstance(changed.get("data"), dict) and changed["data"].get("proxyPackages") == [package],
            "Android package routing commit mismatch")
    apps = listed["data"].get("apps") if isinstance(listed.get("data"), dict) else None
    require(isinstance(apps, list) and len(apps) == len(PACKAGES) and
            all(isinstance(a, dict) and a.get("package") in PACKAGES.values() and
                type(a.get("selected")) is bool for a in apps) and
            {a["package"]: a["selected"] for a in apps} == {name: name == package for name in PACKAGES.values()},
            "Routing assignment is not independently visible")


class Runtime:
    """One direct runtime case, exclusively owned and initially disconnected."""
    def __init__(self, d, observe, peers):
        self.d = d
        self.observe = observe
        self.peers = peers
        self.samples = []
        self.generations = []
        self.prompts = []

    def call(self, *args, **kwargs):
        return checked(self.d, *args, **kwargs)

    def settings(self, patch, **kwargs):
        return self.call("settings", "apply", "--input", "-", data=json.dumps(patch).encode(), **kwargs)

    def terminal(self, accepted, code="OK", expect=0):
        operation = accepted["operationId"]
        outcome = self.call("operations", "wait", operation, code=code, expect=expect)
        require(outcome["operationId"] == operation and outcome["controllerId"] == accepted["controllerId"],
                "Owner or operation changed while observing terminal outcome")
        listed = self.call("operations", "list")
        item, = [row for row in listed["data"]["operations"] if row["id"] == operation]
        require(listed["controllerId"] == item["controllerId"] == accepted["controllerId"]
                and item["requestId"] == accepted["requestId"] and item["code"] == code
                and item["final"] is True, "Terminal outcome does not belong to the original request")
        return outcome

    def gui(self, name, click):
        """Require one new owner receipt for the exact native action just taken."""
        before = self.call("operations", "list")
        previous = {item["id"] for item in before["data"]["operations"]}
        click()

        def observed():
            listing = self.call("operations", "list")
            require(listing["controllerId"] == before["controllerId"], "Owner changed after native input")
            return [row for row in listing["data"]["operations"] if row["id"] not in previous]

        item, = self.d.wait(observed, timeout=40)
        require(item["operation"] == name and item["controllerId"] == before["controllerId"],
                "Unexpected operation after native input")
        return self.terminal(dict(operationId=item["id"], requestId=item["requestId"],
                                  controllerId=item["controllerId"]))

    def cancel(self, accepted):
        stopped = self.call("--controller-id", accepted["controllerId"], "operations", "cancel",
                            accepted["operationId"], timeout=90)
        require(stopped["operationId"] and stopped["operationId"] != accepted["operationId"]
                and stopped["controllerId"] == accepted["controllerId"], "Cancellation receipt is not independent")
        return self.terminal(accepted, code="CANCELLED", expect=130)

    def status(self, mode=None):
        result = self.call("status")
        data = result["data"]
        require(data["runtimeRunning"] is (mode is not None) and data["activeMode"] == mode
                and data["runtimeObservation"] == ("running" if mode else "stopped")
                and bool(data["runtimeId"]) is bool(mode)
                and result["restartRequired"] == data["restartRequired"],
                "Inconsistent runtime state")
        self.generations.append(dict(controllerId=result["controllerId"], revision=result["configurationRevision"],
                                     **data))
        return data

    def traffic(self, mode, via, role="included"):
        started = time.monotonic_ns()
        operation = {"vpn": "vpn", "proxy-only": "proxy", None: "direct"}[mode]
        sample = self.observe(role, operation, self.peers.ports["direct"])
        finished = time.monotonic_ns()
        confirm_traffic(sample, self.peers.events, via, started, finished)
        self.samples.append(dict(startedNs=started, finishedNs=finished, via=via, **sample))
        return sample

    def assign_probe(self, role):
        changed = self.call("routing", "apps", "set", "--input", "-", data=json.dumps([PACKAGES[role]]).encode())
        listed = self.call("routing", "apps", "list", "--search", "org.vpncontrol.parity")
        verify_probe_assignment(role, changed, listed)

    def probe_routes(self, allowed, excluded):
        inside = self.traffic("vpn", "A", allowed)
        outside = self.traffic(None, "direct", excluded)
        require(inside["networkHandle"] != outside["networkHandle"] and inside["uid"] != outside["uid"],
                "Ordinary apps did not identify separate transports")

    def prepare(self):
        self.status()
        require(not self.call("locations", "list")["data"]["locations"]
                and not self.call("subscriptions", "list")["data"]["subscriptions"],
                "Runtime case requires a fresh product workspace")
        for role in PACKAGES:
            self.traffic(None, "direct", role)

    def seed(self, mode="vpn", names=("A", "B")):
        self.call("source", "set", "current-locations")
        for name in names:
            self.call("locations", "add", "--input", "-", data=self.peers.location(name).encode())
        self.call("locations", "select", self.saved(names[0]))
        self.call("settings", "set", "mode", mode)
        status = self.status()
        require(status["selectedLocationId"] and status["configuredMode"] == mode, "Selection missing")
        return status

    def saved(self, name):
        rows = self.call("locations", "list")["data"]["locations"]
        index, = [row["index"] for row in rows if row["name"] == f"Saved location: {name}"]
        require(type(index) is int and index > 0, "Missing visible index for saved location")
        return str(index)

    def ui(self, *texts):
        self.d.wait(lambda: set(texts) <= {x.get("text") for x in self.d.screen().iter("node")
                                          if x.get("package") == PACKAGE})
        self.d.screenshot()

    def consent(self, *, grant, required=True):
        """Observe the OS consent dialog and complete one original interactive request."""
        code, exit_status = ("OK", 0) if grant else ("PERMISSION_DENIED", 1)
        with ThreadPoolExecutor(max_workers=1) as client:
            request = client.submit(self.call, "--interactive", "on", code=code, expect=exit_status)

            def pending():
                if request.done():
                    return True
                nodes = [n for n in self.d.screen().iter("node") if n.get("package") == "com.android.vpndialogs"]
                return nodes or request.done()

            dialog = self.d.wait(pending, timeout=45)
            if dialog is not True:
                button = consent_button(dialog, grant)
                proof = self.d.screenshot()
                require(not request.done(), "Consent request already terminal")
                self.prompts.append(dict(granted=grant, screen=proof.name, button=button.get("resource-id")))
                _tap_node(self.d, button)
            result = request.result(timeout=100)
            require(not required or dialog is not True, "Expected a fresh system VPN dialog")
            require(result["operationId"], "Missing interaction operation identity")
            return result

    def start(self, mode):
        self.d.launch()
        if mode == "vpn":
            self.consent(grant=True, required=False)
        else:
            self.call("on")
        data = self.status(mode)
        require(data["activeLocationId"] and data["activeLocationId"] == data["selectedLocationId"]
                and not data["restartRequired"], "Active configuration differs from selection")
        return data

    def off(self):
        self.call("off")
        self.status()
        self.traffic(None, "direct")

    def history(self):
        history = self.call("operations", "list")
        require(all(entry["final"] is True and entry["code"] not in ("ACCEPTED", "TIMEOUT", "OUTCOME_UNKNOWN")
                    for entry in history["data"]["operations"]), "Operation still active after runtime case")
        return history["data"]["operations"]

    def finish(self):
        self.status()
        self.traffic(None, "direct")
        return dict(probes=self.samples, states=self.generations, prompts=self.prompts,
                    operations=self.history())


def consent_button(nodes, grant):
    require(all(n.get("package") == "com.android.vpndialogs" for n in nodes)
            and any("VPN Control" in n.get("text", "") for n in nodes), "Unexpected VPN consent principal")
    button_id = "android:id/button1" if grant else "android:id/button2"
    buttons = [n for n in nodes if n.get("resource-id") == button_id and n.get("enabled") == "true"
               and n.get("clickable") == "true"]
    require(len(buttons) == 1, "Missing or ambiguous VPN consent target")
    return buttons[0]


def _tap_node(d, node):
    left, top, right, bottom = map(int, re.findall(r"-?\d+", node.get("bounds", "")))
    require(0 <= left < right and 0 <= top < bottom, "Invalid Android touch bounds")
    d.shell("input", "tap", str((left + right) // 2), str((top + bottom) // 2))


def _revoke(d):
    """The system VPN settings app owns revocation, never an appops write."""
    settings = "com.android.settings"
    d.shell("am", "start", "-W", "-a", "android.settings.VPN_SETTINGS")

    def screen():
        nodes = [n for n in d.screen().iter("node") if n.get("package") == settings]
        return nodes if any("VPN Control" in n.get("text", "") for n in nodes) else []

    page = d.wait(screen)
    d.screenshot()
    buttons = [n for n in page if n.get("enabled") == "true" and
               (n.get("resource-id") or "").split("/")[-1] in ("settings_button", "settings")]
    require(len(buttons) == 1, "Expected a single owned VPN in system settings")
    _tap_node(d, buttons[0])

    for label in ("Forget VPN", "Forget"):
        def action():
            return [n for n in d.screen().iter("node") if n.get("package") == settings and
                    n.get("enabled") == "true" and n.get("text", "").casefold() == label.casefold()]

        button, = d.wait(action)
        d.screenshot()
        _tap_node(d, button)
    d.wait(lambda: not screen())
    d.screenshot()


def _stale_consent(r, label):
    """A system result cannot admit work for a newer configuration."""
    d = r.d
    d.launch()
    r.ui("Connect", "Find Best Location")
    before = r.history()
    d.tap(label)

    def dialog():
        return [n for n in d.screen().iter("node") if n.get("package") == "com.android.vpndialogs"]

    consent_button(d.wait(dialog), True)
    require(r.history() == before, "An operation was admitted before VPN consent")
    mutation = r.call("settings", "set", "mode", "proxy-only")
    staged = r.history()
    require(staged == before + [staged[-1]] and staged[-1]["id"] == mutation["operationId"],
            "Unexpected operation during the system permission prompt")
    button = consent_button(d.wait(dialog), True)
    r.prompts.append(dict(granted=True, screen=d.screenshot().name, button=button.get("resource-id")))
    _tap_node(d, button)
    r.ui("Start Proxy")
    require(r.history() == staged and r.status()["configuredMode"] == "proxy-only",
            "Stale consent dispatched a connection or benchmark")
    r.traffic(None, "direct")
    _revoke(d)
    return mutation["operationId"]


def _after_revocation(r):
    from scripts.android_parity_reset import os_idle

    def retired():
        links = r.d.shell("ip", "link")
        services = r.d.shell("dumpsys", "activity", "services", PACKAGE)
        try:
            os_idle(links, services)
        except AssertionError:
            return False
        return True

    # Forget dismisses the settings row before VpnService.onRevoke completes.
    # A DOWN link is still owned, even after Android has unbound the service.
    r.d.wait(retired, timeout=15)
    r.status()
    r.traffic(None, "direct")


def _permission(r):
    from scripts.android_parity_installer_session import locked
    # Clearing application data need not revoke the system-owned VPN grant.
    def granted_by_os():
        state = r.d.shell("cmd", "appops", "get", PACKAGE, "ACTIVATE_VPN")
        return bool(re.search(r"(?m)^ACTIVATE_VPN: allow(?:;|$)", state))

    if granted_by_os():
        _revoke(r.d)
        require(not granted_by_os(), "System VPN authorization survived Forget VPN")
    # Exercise the foreground gate independently of VpnService consent.
    r.seed(mode="proxy-only", names=("A",))
    r.d.launch()
    r.ui("Start Proxy")
    r.d.shell("input", "keyevent", "KEYCODE_HOME")
    r.d.wait(lambda: all(n.get("package") != PACKAGE for n in r.d.screen().iter("node")))
    r.call("on", code="INTERACTION_REQUIRED", expect=1)
    r.status()
    r.d.launch()
    with locked(r.d):
        r.call("on", code="INTERACTION_REQUIRED", expect=1)
        r.status()
        r.traffic(None, "direct")
    r.d.launch()
    r.call("settings", "set", "mode", "vpn")
    r.ui("Connect")
    r.call("on", code="INTERACTION_REQUIRED", expect=1)
    denied = r.consent(grant=False)
    r.status()
    r.traffic(None, "direct")
    granted = r.consent(grant=True)
    require(denied["operationId"] != granted["operationId"], "Consent operation ID reused")
    r.status("vpn")
    r.traffic("vpn", "A")
    _revoke(r.d)
    _after_revocation(r)
    r.d.launch()
    r.ui("Connect")
    r.call("on", code="INTERACTION_REQUIRED", expect=1)
    r.off()
    stale = [_stale_consent(r, "Connect")]
    r.call("settings", "set", "mode", "vpn")
    stale.append(_stale_consent(r, "Find Best Location"))
    # Permission is absent again. Staging VPN mode must leave the active
    # proxy's OFF action available without another trip through consent.
    proxy = r.start("proxy-only")
    r.traffic("proxy-only", "A")
    r.call("settings", "set", "mode", "vpn")
    pending = r.status("proxy-only")
    require(pending["runtimeId"] == proxy["runtimeId"] and pending["restartRequired"]
            and pending["configuredMode"] == "vpn", "Expected live proxy with pending VPN")
    r.ui("Stop Proxy")
    r.traffic("proxy-only", "A")
    stopped = r.gui("off", lambda: r.d.tap("Stop Proxy"))
    r.ui("Connect")
    r.status()
    r.traffic(None, "direct")
    return dict(denied=denied["operationId"], granted=granted["operationId"], stale=stale,
                stopProxy=stopped["operationId"])


@contextmanager
def connected(d):
    """Install ordinary probes and keep an independently measurable VPN through I08."""
    with installed(d) as observe, Peers(d.root) as peers:
        r = Runtime(d, observe, peers)
        r.prepare()
        r.seed(names=("A",))
        r.start("vpn")

        def probe():
            def restored():
                read = r.call("status")
                data = read["data"]
                if data["runtimeObservation"] == "stopped":
                    return None
                require(data["runtimeRunning"] and data["runtimeObservation"] == "running"
                        and data["activeMode"] == "vpn" and data["runtimeId"] and data["activeLocationId"]
                        and data["activeLocationId"] == data["selectedLocationId"]
                        and not data["restartRequired"], "Installer restored an unexpected runtime")
                return dict(controllerId=read["controllerId"], runtimeId=data["runtimeId"],
                            activeLocationId=data["activeLocationId"])

            info = d.wait(restored, timeout=65)
            return dict(**info, sample=r.traffic("vpn", "A"))

        yield probe
        r.off()
        r.call("locations", "delete", r.saved("A"))
        require(not r.call("locations", "list")["data"]["locations"], "Installer probe profile remains")
        write_once(d.root / "connected-runtime.json", r.finish())


def _package_routing(r):
    r.seed(names=("A",))

    r.assign_probe("included")
    initial = r.start("vpn")
    r.probe_routes("included", "excluded")
    r.d.launch()
    r.assign_probe("excluded")
    pending = r.status("vpn")
    require(pending["runtimeId"] == initial["runtimeId"] and pending["restartRequired"],
            "Package changes replaced an active tunnel")
    r.probe_routes("included", "excluded")
    r.call("restart")
    applied = r.status("vpn")
    require(applied["runtimeId"] != initial["runtimeId"] and not applied["restartRequired"],
            "VPN restart did not apply package routing")
    r.probe_routes("excluded", "included")
    r.off()
    r.traffic(None, "direct", "excluded")
    r.call("routing", "apps", "clear")
    return {}


def _dns(r):
    def resolve(kind):
        begin = time.monotonic_ns()
        sample = r.observe("included", "dns")
        end = time.monotonic_ns()
        events = r.peers.seen("dns", nonce=sample["nonce"])
        require(sample.get("resolved") == TARGET and any(x["qtype"] == 1 for x in events) and
                all(x["transport"] == kind and x["via"] == "A" and begin <= x["timeNs"] <= end
                    for x in events), "No matching secure DNS query and answer through the active VPN")
        r.samples.append(dict(startedNs=begin, finishedNs=end, via="A", transport=kind, **sample))

    r.seed(names=("A",))
    active = r.start("vpn")
    r.d.launch()
    current = "automatic"
    resolve(current)
    r.traffic("vpn", "A")
    for kind, endpoint, invalid in (
        ("custom-doh", "https://192.0.2.23/dns-query", "http://192.0.2.23/plain"),
        ("custom-dot", "tls://192.0.2.24", "tls://192.0.2.24/not-allowed"),
    ):
        original = r.call("settings", "show")
        r.settings({"dns.mode": kind, "dns.endpoint": invalid}, code="INVALID_ARGUMENT", expect=1)
        unchanged = r.call("settings", "show")
        require(unchanged["configurationRevision"] == original["configurationRevision"] and
                unchanged["data"] == original["data"], "Invalid endpoint changed committed DNS settings")
        r.settings({"dns.mode": kind, "dns.endpoint": endpoint})
        pending = r.status("vpn")
        require(pending["runtimeId"] == active["runtimeId"] and pending["restartRequired"],
                "DNS commit changed the active runtime")
        resolve(current)
        r.traffic("vpn", "A")
        r.call("restart")
        active = r.status("vpn")
        require(active["runtimeId"] != pending["runtimeId"] and not active["restartRequired"],
                "New DNS settings not applied on restart")
        resolve(kind)
        r.traffic("vpn", "A")
        current = kind
    r.off()
    return {}


def _proxy(r):
    initial = r.seed("proxy-only")
    r.d.launch()
    r.ui("Start Proxy")
    r.d.tap("Start Proxy")
    r.ui("Stop Proxy")
    a = r.status("proxy-only")
    require(a["activeLocationId"] == initial["selectedLocationId"] and not a["restartRequired"],
            "GUI started a different configuration")
    r.traffic("proxy-only", "A")
    r.call("locations", "select", r.saved("B"))
    pending = r.status("proxy-only")
    require(pending["runtimeId"] == a["runtimeId"] and pending["activeLocationId"] == a["activeLocationId"]
            and pending["selectedLocationId"] != a["activeLocationId"] and pending["restartRequired"],
            "A staged selection replaced the active proxy")
    r.ui("Active location: A", "Restart the connection to apply saved changes.")
    r.traffic("proxy-only", "A")
    r.call("on")
    require(r.status("proxy-only") == pending, "Idempotent ON changed the active runtime")
    r.call("restart")
    b = r.status("proxy-only")
    require(b["runtimeId"] != a["runtimeId"] and b["activeLocationId"] == pending["selectedLocationId"]
            and not b["restartRequired"], "Explicit restart did not apply B")
    r.traffic("proxy-only", "B")
    r.d.tap("Stop Proxy")
    r.ui("Start Proxy")
    r.status()
    r.call("off")
    r.history()
    r.d.stop_app()
    r.d.launch()
    r.ui("Start Proxy")
    cold = r.status()
    require(cold["selectedLocationId"] and not cold["restartRequired"], "Explicit OFF lost across restart")
    return {}


def _scenario(case, d):
    from scripts.android_parity_installer_tls import trusted
    from scripts.android_parity_runtime_protocols import protocols
    from scripts.android_parity_runtime_lifecycle import lifecycle
    from scripts.android_parity_runtime_benchmark import search, benchmark
    from scripts.android_parity_runtime_refresh import refresh, scheduled
    from scripts.android_parity_runtime_ssh import credentials, interrupted
    from scripts.android_parity_runtime_observers import streams, interrupted_wait
    cert = trusted(d) if case in {"R05", "R06", "R08", "R09", "R10", "R11", "R12", "R14", "R16"} else nullcontext()
    with cert as tls, installed(d) as observe, Peers(d.root, tls) as peers:
        runtime = Runtime(d, observe, peers)
        runtime.prepare()
        result = {"R02": _permission, "R03": _proxy, "R04": _package_routing,
                  "R05": _dns, "R06": protocols, "R07": lifecycle, "R08": search,
                  "R09": lambda r: search(r, connected=True), "R10": benchmark,
                  "R11": refresh, "R12": scheduled, "R13": credentials, "R14": interrupted,
                  "R15": streams, "R16": interrupted_wait}[case](runtime)
        return {**result, **runtime.finish()}
