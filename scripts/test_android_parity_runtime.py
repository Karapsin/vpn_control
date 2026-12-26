"""Fast Android runtime fixture checks. No device, host VPN or external service."""
from __future__ import annotations

import base64
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import android_parity_runtime_probe as probe
from scripts.android_parity_runtime_peers import Peers, TARGET, confirm_traffic, dns_reply, read_exact
from scripts.integration.android_benchmark_fixture import socks5_connect_frame


class StandbyDevice:
    """API 29 standby denies networking to the two newly installed, unlaunched apps."""
    def __init__(self, root, blocked=False):
        self.root = root
        self.sdk = root
        self.env = {"VPN_CONTROL_PARITY_PROBES": str(root)}
        self.installed = set()
        self.started = set()
        self.trace = []
        self.blocked = blocked
        self.reviving = False
        self.transports = []
        self.uids = {"included": 10146, "excluded": 10147}
        self.names = {package: role for role, package in probe.PACKAGES.items()}
        record = {"inputs": {f: probe._digest(probe.SOURCE / f) for f in
                              ["Probe.java", "Launcher.java", "AndroidManifest.xml"]}, "packages": {}}
        for role, package in probe.PACKAGES.items():
            apk = root / f"{role}.apk"
            apk.write_bytes(role.encode())
            record["packages"][role] = dict(package=package, sha256=probe._digest(apk), signer="a" * 64)
        (root / "probes.json").write_text(json.dumps(record))

    def command(self, args):
        if args[0].name == "apksigner":
            return SimpleNamespace(stdout=b"certificate SHA-256 digest: " + b"a" * 64)
        package = probe.PACKAGES[args[-1].stem]
        return SimpleNamespace(stdout=(f"package: name='{package}'\nuses-permission: name='android.permission.INTERNET'"
                                       "\nuses-permission: name='android.permission.ACCESS_NETWORK_STATE'").encode())

    def adb_run(self, *args):
        if args[0] == "install":
            self.installed.add(probe.PACKAGES[Path(args[-1]).stem])
        elif args[0] == "uninstall":
            self.installed.remove(args[1])
        else:
            raise AssertionError(args)
        return SimpleNamespace(stdout=b"Success\n")

    def shell(self, *args, **kwargs):
        if args[:3] == ("pm", "list", "packages"):
            package = args[-1]
            if package not in self.installed:
                return ""
            return f"package:{package} uid:{self.uids[self.names[package]]}"
        if args[:2] == ("pm", "path"):
            return "package:/data/app/" + self.names[args[-1]] + "/base.apk"
        if args[0] == "sha256sum":
            role = Path(args[1]).parent.name
            return f"{probe._digest(self.root / (role + '.apk'))}  {args[1]}"
        if args[:2] == ("am", "start"):
            package, activity = args[3].split("/")
            if args[2] != "-n" or activity != "org.vpncontrol.parity.Launcher":
                raise AssertionError("Unexpected probe activation")
            self.started.add(package)
            self.trace.append((package, "launch"))
            return f"Starting: Intent {{ cmp={args[3]} }}"
        if args[:2] != ("am", "broadcast"):
            raise AssertionError(args)
        package = args[args.index("-n") + 1].split("/")[0]
        nonce = args[args.index("nonce") + 1]
        check = args[args.index("check") + 1]
        self.trace.append((package, check))
        if self.reviving:
            self.reviving = False
            return 'Broadcast completed: result=211, data="MissingActiveNetwork"'
        if check != "memory" and (package not in self.started or self.blocked):
            return 'Broadcast completed: result=211, data="IOException"'
        result = {"check": check, "uid": self.uids[self.names[package]], "package": package, "nonce": nonce,
                  "maxMemoryBytes": 48 * 1024 ** 2, "memoryClassMiB": 48, "dump": False}
        if check != "memory":
            result.update(vpn=False, interface="wlan0", networkHandle="101")
        if check == "network" and self.transports:
            vpn = self.transports.pop(0)
            if vpn:
                result.update(vpn=True, interface="tun0", networkHandle="450082295821")
        if check == "direct":
            result.update(elapsedMicros=2222, body=f"direct {nonce} " + "9" * 32)
        encoded = base64.urlsafe_b64encode(json.dumps(result).encode()).decode().rstrip("=")
        return f'Broadcast completed: result=210, data="{encoded}"'

    def wait(self, test, **kwargs):
        result = test() or test()
        if not result:
            raise TimeoutError()
        return result


class StandbyTests(unittest.TestCase):
    def test_api29_published_off_can_precede_the_default_network_transition(self):
        with TemporaryDirectory() as tmp:
            d = StandbyDevice(Path(tmp))
            with probe.installed(d) as observe:
                d.transports = [True, False]
                observe("included", "direct", 28443)
                self.assertEqual([check for _, check in d.trace], ["launch", "network", "network", "direct"])
                d.transports = [True, True]
                with self.assertRaises(TimeoutError):
                    observe("included", "direct", 28443)
                self.assertEqual(sum(action == "direct" for _, action in d.trace), 1)

    def test_api35_cached_receivers_reacquire_network_before_every_traffic_attempt(self):
        with TemporaryDirectory() as tmp:
            d = StandbyDevice(Path(tmp))
            with probe.installed(d) as observe:
                observe("included", "direct", 28443)
                d.reviving = True
                observe("included", "direct", 28443)
                self.assertEqual([check for _, check in d.trace],
                                 ["launch", "network", "direct", "network", "network", "direct"])

    def test_both_launch_before_their_first_network_probe_and_confirm_connectivity(self):
        with TemporaryDirectory() as tmp:
            d = StandbyDevice(Path(tmp))
            with probe.installed(d) as observe:
                for role, package in probe.PACKAGES.items():
                    self.assertEqual(observe(role, "direct", 28443)["uid"], d.uids[role])
                    self.assertEqual(d.trace[-3:], [(package, "launch"), (package, "network"), (package, "direct")])
            self.assertFalse(d.installed)

    def test_launch_receipt_alone_is_not_network_readiness(self):
        with TemporaryDirectory() as tmp:
            d = StandbyDevice(Path(tmp), blocked=True)
            with probe.installed(d) as observe:
                with self.assertRaises(AssertionError):
                    observe("included", "direct", 28443)
                self.assertNotIn((probe.PACKAGES["included"], "direct"), d.trace)

    def test_memory_observation_is_independent_of_connectivity(self):
        with TemporaryDirectory() as tmp:
            d = StandbyDevice(Path(tmp), blocked=True)
            with probe.installed(d) as observe:
                self.assertEqual(observe("included", "memory")["maxMemoryBytes"], 48 * 1024 ** 2)
                self.assertEqual(d.trace, [(probe.PACKAGES["included"], "memory")])


class SelectorTests(unittest.TestCase):
    def test_saved_location_is_selected_by_its_observed_visible_index(self):
        from scripts.android_parity_runtime import Runtime
        # Android prefixes saved locations. A subscription can have the same short name.
        r = Runtime(None, None, SimpleNamespace(location=lambda name: "socks://10.0.2.2:8001#" + name))
        r.status = lambda: {"configuredMode": "vpn", "selectedLocationId": "a"}
        selected = []

        def call(*args, **kwargs):
            if args == ("locations", "list"):
                return {"data": {"locations": [{"index": 1, "name": "Saved location: B"},
                                               {"index": 2, "name": "Saved location: A"}]}}
            if args[:2] == ("locations", "select"):
                selected.append(args[-1])
            return {"data": {}}

        r.call = call
        r.seed()
        self.assertEqual(selected, ["2"])

    def test_pending_active_name_is_the_gui_label_without_cli_source_prefix(self):
        from scripts.android_parity_runtime import _proxy
        from unittest.mock import Mock
        r = Mock()
        initial = dict(runtimeId="a", activeLocationId="A", selectedLocationId="A", restartRequired=False)
        pending = dict(initial, selectedLocationId="B", restartRequired=True)
        stopped = dict(initial, runtimeId=None, activeLocationId=None, selectedLocationId="B")
        r.seed.return_value = initial
        r.status.side_effect = [initial, pending, pending,
                                dict(initial, runtimeId="b", selectedLocationId="B", activeLocationId="B"),
                                stopped, stopped]
        _proxy(r)
        r.ui.assert_any_call("Active location: A", "Restart the connection to apply saved changes.")


class ProbeProofTests(unittest.TestCase):
    def test_only_complete_denials_from_the_exact_app_nonce_uid_and_permissions_are_accepted(self):
        nonce = "8" * 32
        sample = dict(uid=10541, nonce=nonce, check="denied", package=probe.PACKAGES["included"], dump=False,
                      maxMemoryBytes=50331648, memoryClassMiB=48, outcomes=dict.fromkeys(probe.PROVIDER_ACTIONS, "denied"))

        def parse(changes=None, extra="", duplicate=False):
            raw = json.dumps({**sample, **(changes or {})})
            if duplicate:
                raw = '{"uid":10541, ' + raw[1:]
            wire = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
            return probe.parse_observation(f'Broadcast completed: result=210, data="{wire}"' + extra,
                                           "included", 10541, nonce, "denied")

        self.assertEqual(parse(), sample)
        for change in (dict(dump=True), dict(uid=2000), dict(nonce="a" * 32),
                       dict(package=probe.PACKAGES["excluded"]), dict(outcomes={"status": "denied"}),
                       dict(outcomes={**sample["outcomes"], "results": "allowed"})):
            with self.assertRaises(AssertionError):
                parse(change)
        with self.assertRaises(AssertionError):
            parse(duplicate=True)
        with self.assertRaises(AssertionError):
            parse(extra='\nBroadcast completed: result=211, data="IOException"')

    def test_consent_requires_the_system_dialog_exact_package_and_requested_action(self):
        from scripts.android_parity_runtime import consent_button
        nodes = [dict(package="com.android.vpndialogs", text="VPN Control wants to set up a VPN connection")]
        nodes += [dict(package="com.android.vpndialogs", clickable="true", enabled="true",
                       **{"resource-id": "android:id/button" + str(button)}) for button in (1, 2)]
        self.assertIs(consent_button(nodes, True), nodes[1])
        self.assertIs(consent_button(nodes, False), nodes[2])
        for bad in (nodes + [nodes[1]], nodes[1:], [dict(nodes[0], package="other"), *nodes[1:]],
                    [nodes[0], dict(nodes[1], enabled="false"), nodes[2]]):
            with self.assertRaises(AssertionError):
                consent_button(bad, True)

    def test_independent_response_proof_rejects_replay_inconsistent_and_out_of_window_arrivals(self):
        sample = dict(body="A a1 " + "9" * 32, nonce="a1")
        event = dict(nonce="a1", kind="traffic", via="A", timeNs=12,
                     sha256=hashlib.sha256(sample["body"].encode()).hexdigest())
        confirm_traffic(sample, [event], "A", 10, 15)
        for invalid in ([], [event, event], [dict(event, via="B")], [dict(event, nonce="other")],
                        [dict(event, timeNs=9)], [dict(event, timeNs=16)], [dict(event, sha256="fake")]):
            with self.assertRaises(AssertionError):
                confirm_traffic(sample, invalid, "A", 10, 15)


class _LoopbackPeers(Peers):
    """Keep real sockets and use a volatile journal on hosts without safe append."""
    def __enter__(self):
        # Winsock can reject MSG_WAITALL on a timeout socket. Keep the SOCKS
        # parser and read each frame in a loop until all its bytes arrive.
        if os.name == "nt" or not hasattr(socket, "MSG_WAITALL"):
            self.leases.enter_context(patch("scripts.integration.linux_acceptance_traffic._take", read_exact))
        return super().__enter__()

    def record(self, kind, **fields):
        if hasattr(os, "O_NOFOLLOW"):
            return super().record(kind, **fields)
        with self.lock:
            self.events.append(dict(kind=kind, timeNs=time.monotonic_ns(), wallNs=time.time_ns(), **fields))


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Requires Linux process custody")
class SshTeardownTests(unittest.TestCase):
    """An SSH session can outlive the listener and write when the guest retires."""

    def exercise(self, *, startup_failure):
        from scripts import android_parity_runtime_ssh as route
        from scripts.android_ssh_fixture import start_task_sshd
        root = Path(self.enterContext(TemporaryDirectory()))
        fake = root / "listener.py"
        fake.write_text("""
import os, signal, sys, time
from pathlib import Path

log = Path(sys.argv[3])
barrier = log.with_name("guest-retired")
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
if os.fork():
    while True:
        signal.pause()
os.setsid()
with log.open("ab", buffering=0) as output:
    try:
        output.write(b"Server listening on loopback\\n")
        deadline = time.monotonic() + 15
        while not barrier.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        output.write(b"Closing connection\\n")
""")
        python = Path(sys.executable).resolve()

        def command(args):
            if args[1] == "-q":
                args[-1].with_suffix(".pub").write_text("ssh-ed25519 YQ==")

        def start(*, spawn, **options):
            def listener(argv, **kwargs):
                return spawn([argv[0], str(fake), *argv[1:]], **kwargs)
            capture = start_task_sshd(spawn=listener, **options)
            if startup_failure:
                raise RuntimeError("receipt failed after spawn")
            return capture

        device = SimpleNamespace(root=root, command=command)
        peers = SimpleNamespace(ports={"relay": 44002})
        sibling = subprocess.Popen([python, "-I", "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        try:
            with patch.object(route, "_executable", return_value=python), \
                    patch.object(route, "_config", return_value=""), \
                    patch.object(route, "reserved", return_value=nullcontext([44001])), \
                    patch.object(route, "_listeners", return_value=[44001]), \
                    patch.object(route, "start_task_sshd", side_effect=start), \
                    self.assertRaisesRegex(RuntimeError, "receipt failed") if startup_failure else nullcontext():
                with route.relay(device, peers):
                    self.assertFalse((root / "ssh-exit.json").exists())
            self.assertIsNone(sibling.poll())
            receipt = json.loads((root / "ssh-exit.json").read_bytes())
            log = root / "ssh.log"
            collected = log.read_bytes()
            self.assertTrue(collected.endswith(b"Closing connection\n"), "SSH writer outlived collection")
            self.assertEqual(receipt["returncode"], 0)
            self.assertEqual(receipt["logSha256"], hashlib.sha256(collected).hexdigest())
            self.assertGreaterEqual(receipt["reapedSessions"], 1)
            self.assertFalse(list(root.glob("private-ssh-*")))
        finally:
            (root / "guest-retired").touch()
            sibling.communicate(timeout=5)
        self.assertEqual(log.read_bytes(), collected)

    def test_collects_the_detached_session_before_guest_retirement(self):
        self.exercise(startup_failure=False)

    def test_session_does_not_survive_a_failed_startup_receipt(self):
        self.exercise(startup_failure=True)


class CellularAdmissionTests(unittest.TestCase):
    # Synthetic API 35 guest. The R14 failure had one loaded SIM but neither data id selected.
    subscription = ("SubscriptionManagerService:\n  Logical SIM slot 0: subId=3\ndefaultSubId=3\n"
                    "defaultDataSubId=3\nactiveDataSubId=3\nareAllSubscriptionsLoaded=true\n"
                    "mSimState[0]=LOADED\nActive subscriptions:\n")
    agent = ("  NetworkAgentInfo{network{105}  handle{12345}  ni{MOBILE[HSPA] CONNECTED extra: test} "
             "nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_VPN&NOT_SUSPENDED "
             "Specifier: <TelephonyNetworkSpecifier [mSubId = 3]> SubscriptionIds: {3} ]}}\n")
    connectivity = ("Current Networks:\n" + agent + "\nNetwork Requests:\n"
                    "  BACKGROUND_REQUEST Transports: CELLULAR Capabilities: INTERNET\n")

    def qualify(self, *, subscription=None, networks=None, drift=False):
        from scripts.android_parity_runtime_underlay import qualify_cellular
        expected = dict(api=35, bootId="initial", uid="2000", avd="test", serial="emulator-5600",
                        heapGrowthLimit="192m", abi="x86_64")
        observations = {"isub": self.subscription if subscription is None else subscription,
                        "connectivity": self.connectivity if networks is None else networks}
        identities = iter([expected.copy(), dict(expected, bootId="other") if drift else expected.copy()])

        def shell(command, service, *, timeout):
            self.assertEqual(command, "dumpsys")
            self.assertLessEqual(timeout, 10)
            return observations.pop(service)

        device = SimpleNamespace(api=35, shell=shell, verify_identity=lambda: next(identities))
        result = qualify_cellular(device, expected)
        self.assertFalse(observations)
        self.assertIsNone(next(identities, None))
        return result

    def test_one_live_cellular_internet_agent_matches_the_active_data_subscription(self):
        self.assertEqual(self.qualify(), {"subscriptionId": 3, "networkId": 105})

    def test_loaded_sim_and_generic_default_are_insufficient(self):
        stale = self.subscription.replace("defaultDataSubId=3", "defaultDataSubId=-1")
        for text in (stale, stale + self.subscription,
                     self.subscription.replace("activeDataSubId=3", "activeDataSubId=-1"),
                     self.subscription.replace("subId=3", "subId=4"), self.subscription.replace("LOADED", "PRESENT"),
                     self.subscription.replace("Loaded=true", "Loaded=false"), ""):
            with self.subTest(text=text), self.assertRaisesRegex(AssertionError, "cellular"):
                self.qualify(subscription=text)

    def test_only_current_matching_connected_cellular_internet_can_qualify(self):
        for agent in ("", self.agent.replace("CONNECTED", "DISCONNECTED"),
                      self.agent.replace("CELLULAR", "WIFI"), self.agent.replace("CELLULAR", "CELLULAR|VPN"),
                      self.agent.replace("INTERNET", "MMS"), self.agent.replace("{3}", "{4}"),
                      self.agent.replace("SubscriptionIds: {3}", ""), self.agent.replace("mSubId = 3", "mSubId = 4"),
                      self.agent * 2):
            text = self.connectivity.replace(self.agent, agent) + self.agent
            with self.subTest(agent=agent), self.assertRaisesRegex(AssertionError, "cellular"):
                self.qualify(networks=text)

    def test_missing_identity_stops_before_any_radio_read(self):
        from scripts.android_parity_runtime_underlay import qualify_cellular
        device = SimpleNamespace(api=35, verify_identity=lambda: None)
        for expected in (None, {"api": 35, "uid": "2000"}):
            with self.assertRaisesRegex(AssertionError, "identity"):
                qualify_cellular(device, expected)

    def test_identity_cannot_change_during_the_snapshot(self):
        with self.assertRaisesRegex(AssertionError, "identity"):
            self.qualify(drift=True)


class EndpointTests(unittest.TestCase):
    def test_country_proxy_cannot_block_android_wifi_validation_during_ssh_handoff(self):
        from scripts import android_parity_runtime_ssh as route
        events = []

        @contextmanager
        def country_policy(r):
            events.append("deny")
            try:
                yield
            finally:
                events.append("release")

        def call(*args, **kwargs):
            if args[:2] == ("subscriptions", "add"):
                return {"data": {"id": "primary"}}
            if args[:2] == ("routing", "apps"):
                return {"data": {"proxyPackages": [probe.PACKAGES["included"]]}}
            if args[:2] == ("locations", "select"):
                events.append("search setup")
                raise StopIteration
            return {"data": {"present": True}}

        ssh = SimpleNamespace(private=lambda _: b"", settings={})
        peers = SimpleNamespace(url=lambda: "https://fixture.test/", validation_url="https://fixture.test/check")
        runtime = SimpleNamespace(peers=peers, d=SimpleNamespace(launch=lambda: None), call=call,
                                  settings=lambda _: None, seed=lambda: None, start=lambda _: {},
                                  saved=lambda _: "B")
        with patch.object(route, "_offline", country_policy), patch.object(route, "relay", return_value=nullcontext(ssh)), \
                patch.object(route, "handoff", side_effect=lambda *a: events.append("Wi-Fi restored")):
            with self.assertRaises(StopIteration):
                route.interrupted(runtime)
        self.assertEqual(events, ["Wi-Fi restored", "deny", "search setup", "release"])

    def test_underlay_process_evidence_includes_preflight_before_the_first_start(self):
        from scripts.android_parity_runtime_underlay import verify_pid_reads
        expected = "27561"
        verify_pid_reads(expected, ["", expected, expected, expected])
        for readings in ([expected] * 3, ["", expected, "", expected],
                         ["", expected, "20576", expected], ["unused", expected, expected, expected]):
            with self.subTest(readings=readings), self.assertRaises(AssertionError):
                verify_pid_reads(expected, readings)

    def test_physical_network_change_requires_same_tunnel_and_fresh_wifi(self):
        from scripts.android_parity_runtime_underlay import verify_paths
        inside = dict(package=probe.PACKAGES["included"], uid=10141, interface="tun0", networkHandle="102",
                      check="vpn", via="A")
        outside = dict(package=probe.PACKAGES["excluded"], uid=10142, interface="wlan0", networkHandle="101",
                       check="direct", via="direct")
        mobile = dict(outside, interface="radio0", networkHandle="100")
        paths = [inside, outside, mobile, inside, inside, dict(outside, networkHandle="103")]
        verify_paths(paths)
        for index, change in ((2, {"interface": "wlan0"}), (5, {"networkHandle": "101"}),
                              (2, {"uid": inside["uid"]}), (3, {"networkHandle": "104"}),
                              (4, {"via": "direct"}), (3, {"package": outside["package"]})):
            with self.subTest(index=index, change=change), self.assertRaises(AssertionError):
                altered = list(paths)
                altered[index] = dict(altered[index], **change)
                verify_paths(altered)

    def test_reauthentication_is_scoped_to_the_expected_ssh_key_and_log_prefix(self):
        from scripts.android_parity_runtime_underlay import authentication, interface_updates
        line = b"Accepted publickey for fixture from local ssh2 ED25519 SHA256:expected\n"
        prefix = b"Accepted publickey for fixture from local ssh2 ED25519 SHA256:other\n" + line
        log = prefix + line
        self.assertEqual(authentication(log, "SHA256:expected", len(prefix)),
                         dict(bytes=len(prefix), digest=hashlib.sha256(prefix).hexdigest(), count=1))
        self.assertEqual(authentication(log, "SHA256:expected", len(log))["count"], 2)
        with self.assertRaises(AssertionError):
            authentication(prefix, "SHA256:expected", len(log))
        self.assertEqual(interface_updates(
            b"network: updated default interface wlan0, index 3, type wifi\n"
            b"network: updated default interface radio0, index 10, type cellular, expensive\n"),
            [("wlan0", "wifi"), ("radio0", "cellular")])

    def test_disconnected_observer_keeps_the_original_download_moving_until_release(self):
        with TemporaryDirectory() as work:
            peers = _LoopbackPeers(Path(work))
            packet, intervals = bytearray(), []
            secure = SimpleNamespace(sendall=packet.extend)
            peers.http = SimpleNamespace(wrap_socket=lambda *a, **kw: nullcontext(secure))
            body = b"one location\nanother location\n"
            peers.subscriptions["primary"] = body
            peers.progressive = {"primary"}

            def wait(seconds):
                # The observed API 35 waiter takes over ten seconds. Until
                # release, the socket must make progress within each read
                # timeout without delivering a complete subscription.
                self.assertLess(seconds, 10)
                self.assertIn(b"\r\n\r\n", packet)
                partial = packet.split(b"\r\n\r\n", 1)[1]
                self.assertTrue(body.startswith(partial))
                self.assertLess(len(partial), len(body))
                if intervals:
                    self.assertGreater(len(partial), intervals[-1][1])
                intervals.append((seconds, len(partial)))
                return sum(n for n, _ in intervals) >= 12

            peers.blocks["primary"] = SimpleNamespace(wait=wait)
            with patch("scripts.android_parity_runtime_peers._request",
                       return_value=("GET", "/sub/primary", b"")):
                peers._https(None, "A")
            self.assertEqual(len(peers.seen("subscription")), 1)
            self.assertGreater(len(intervals), 1)
            self.assertEqual(packet.split(b"\r\n\r\n", 1)[1], body)

    def test_socks_peer_never_opens_unrecognized_destinations(self):
        with TemporaryDirectory() as work, _LoopbackPeers(Path(work)) as peers:
            with socket.create_connection(("127.0.0.1", peers.ports["A"]), timeout=2) as sock:
                sock.sendall(socks5_connect_frame("invalid.test", 443))
                self.assertEqual(read_exact(sock, 12)[:4], b"\x05\x00\x05\x02")
            self.assertEqual(len(peers.seen("rejected", via="A")), 1)
            self.assertFalse(peers.seen("traffic"))

    def test_nested_ssh_role_is_bound_to_the_inner_socket_nonce(self):
        from scripts.android_parity_runtime_peers import GATEWAY
        with TemporaryDirectory() as work, _LoopbackPeers(Path(work)) as peers:
            nonce = "a" * 32
            start = time.monotonic_ns()
            with socket.create_connection(("127.0.0.1", peers.ports["relay"]), timeout=2) as sock:
                for host, role in [(GATEWAY, "A"), (TARGET, "direct")]:
                    sock.sendall(socks5_connect_frame(host, peers.ports[role]))
                    self.assertEqual(read_exact(sock, 12)[:4], b"\x05\x00\x05\x00")
                sock.sendall(f"GET /traffic/{nonce} HTTP/1.1\r\nHost: fixture\r\n\r\n".encode())
                body = sock.makefile("rb").read().decode().split("\r\n\r\n")[1].strip()
            confirm_traffic(dict(nonce=nonce, body=body), peers.events, "A", start, time.monotonic_ns())
            self.assertEqual(len(peers.seen("traffic", nonce=nonce, relayed=True)), 1)
            peers.drop_relay = True
            with socket.create_connection(("127.0.0.1", peers.ports["relay"]), timeout=2) as sock:
                self.assertEqual(sock.recv(4), b"")
            self.assertEqual(len(peers.seen("relay-drop")), 1)
            self.assertEqual(len(peers.seen("traffic")), 1)

    def test_dns_response_is_limited_to_the_exact_nonce_and_address_family(self):
        header = struct.pack(">6H", 659, 0x100, 1, 0, 0, 0)
        name = b"\x20" + b"1" * 32 + b"\x05route\x04test\x00"
        query = header + name + struct.pack(">HH", 1, 1)
        nonce, record, reply = dns_reply(query)
        self.assertEqual((nonce, record), ("1" * 32, 1))
        self.assertEqual(reply[-4:], socket.inet_aton(TARGET))
        self.assertEqual(struct.unpack(">6H", reply[:12]), (659, 0x8180, 1, 1, 0, 0))
        self.assertIsNone(dns_reply(query.replace(b"route", b"other"))[0])
        self.assertEqual(dns_reply(header + name + struct.pack(">HH", 28, 1))[2][6:8], bytes(2))
        for bad in (query[:-2], header + b"\xc0\x00" + query[-4:], query[:4] + b"\x00\x02" + query[6:]):
            with self.assertRaises(ValueError):
                dns_reply(bad)


class ObserverTests(unittest.TestCase):
    def test_only_the_exact_public_status_poll_can_be_interrupted(self):
        from scripts.android_parity_runtime_observers import _status_reader
        serial = "emulator-5614"
        args = ["adb", "-s", serial, "shell", "-T", "content", "call", "--uri",
                "content://com.kardinal.vpncontrol.control", "--method", "status", "--arg",
                "7c16d7e2-1711-424c-9b7f-517b6fbfa3f2"]
        self.assertTrue(_status_reader(args, serial))
        for method in ("document-status", "document-result"):
            self.assertTrue(_status_reader([*args[:10], method, *args[11:]], serial))
        for invalid in (["adb", "devices"], [*args, "extra"], args[:-1], [*args[:-1], "unknown"],
                        [*args[:10], "create", *args[11:]], [*args[:2], "emulator-5616", *args[3:]],
                        [*args[:10], "document-submit", *args[11:]],
                        [*args[:10], "document-discard", *args[11:]],
                        [*args[:10], "document-result-status", *args[11:]]):
            self.assertFalse(_status_reader(invalid, serial))

    def test_live_log_rows_are_owner_scoped_ordered_and_never_redelivered(self):
        from scripts.android_parity_runtime_observers import stream_checks

        def output(request, sequence, entries):
            return dict(requestId=request, controllerId="owner", code="OK", ok=True, final=False, operationId=None,
                        warnings=[], data=dict(entries=entries, nextCursor="log-owner-" + str(sequence), gap=False))

        entry = dict(id="log-owner-2", createdAtEpochMillis=100, message="started")
        head, second = output("a", 1, []), output("b", 2, [entry])
        self.assertEqual(stream_checks({"logs": [head, second]}, "owner"), ["log-owner-2"])
        for bad in ([head, second, output("c", 2, [entry])], [head, dict(second, controllerId="successor")],
                    [head, output("b", 3, [entry])], [head, dict(second, final=True)]):
            with self.assertRaises(AssertionError):
                stream_checks({"logs": bad}, "owner")

    def test_simultaneous_watches_must_stay_live_before_on(self):
        from scripts import android_parity_runtime_observers as route

        def watch(kind):
            data = dict(entries=[], nextCursor="log-owner-1", gap=False) if kind == "logs" else dict(
                runtimeId=None, runtimeObservation="stopped")
            return dict(requestId=kind, controllerId="owner", code="OK", ok=True, final=False,
                        operationId=None, warnings=[], data=data)

        class Started(Exception):
            pass

        for fault in ("terminal", "rebound", "exited", "closed", "cursor", "late", "healthy"):
            with self.subTest(fault=fault):
                launched, calls = [], []
                records = {kind: [watch(kind)] for kind in ("status", "stats", "logs")}
                terminal = dict(watch("logs"), code="UNAVAILABLE", controllerId=None, ok=False,
                                data=None, warnings=["OWNER_METADATA_UNAVAILABLE"], final=True)
                if fault == "terminal":
                    records["logs"] = [terminal]
                if fault == "rebound":
                    records["logs"][0]["controllerId"] = "other"
                if fault == "cursor":
                    records["logs"][0]["data"]["nextCursor"] = None

                def observe(device, kind, *options):
                    launched.append(kind)

                    def read():
                        self.assertEqual(launched, ["status", "stats", "logs"])
                        return records[kind]

                    child = SimpleNamespace(poll=lambda: 2 if kind == "logs" and fault == "exited" else None)
                    reader = SimpleNamespace(is_alive=lambda: kind != "logs" or fault != "closed")
                    return nullcontext(SimpleNamespace(read=read, child=child, reader=reader))

                def call(*args):
                    calls.append(args)
                    if args == ("on",):
                        raise Started()
                    self.assertEqual(args, ("operations", "list"))
                    if len(calls) == 2 and fault == "late":
                        records["logs"].append(terminal)
                    return dict(controllerId="owner", data={}, configurationRevision=0)

                def wait(predicate, timeout):
                    self.assertTrue(predicate())

                device = SimpleNamespace(launch=lambda: None, wait=wait)
                run = SimpleNamespace(d=device, seed=lambda mode: None, call=call)
                with patch.object(route, "client", observe):
                    if fault == "healthy":
                        with self.assertRaises(Started):
                            route.streams(run)
                        self.assertEqual(calls.count(("on",)), 1)
                    else:
                        with self.assertRaisesRegex(AssertionError, "logs"):
                            route.streams(run)
                        self.assertNotIn(("on",), calls)
                self.assertEqual(launched, ["status", "stats", "logs"])

    def test_terminal_observer_cannot_hide_behind_another_pending_stream(self):
        from scripts import android_parity_runtime_observers as route

        def observe(device, kind, *options):
            failed = dict(code="UNAVAILABLE", controllerId=None, ok=False, final=True)
            return nullcontext(SimpleNamespace(read=lambda: [failed] if kind == "logs" else [],
                                               child=SimpleNamespace(poll=lambda: None),
                                               reader=SimpleNamespace(is_alive=lambda: True)))

        def wait(predicate, timeout):
            if not predicate():
                raise TimeoutError("Observer was already terminal")

        device = SimpleNamespace(launch=lambda: None, wait=wait)
        run = SimpleNamespace(d=device, seed=lambda mode: None, call=lambda *args: dict(controllerId="owner"))
        with patch.object(route, "client", observe), self.assertRaisesRegex(AssertionError, "logs"):
            route.streams(run)


class ProbeRoutingFixture(unittest.TestCase):
    def setUp(self):
        self.inside, self.outside = probe.PACKAGES["included"], probe.PACKAGES["excluded"]
        self.changed = dict(controllerId="owner", configurationRevision=5, code="OK",
                            data=dict(proxyPackages=[self.inside]))
        self.listed = dict(self.changed, data=dict(apps=[dict(package=self.outside, selected=False),
                                                       dict(package=self.inside, selected=True)]))

    def runtime(self, device=None):
        from scripts.android_parity_runtime import Runtime
        run = Runtime(device, None, None)
        calls = self.calls = []

        def call(*args, **kwargs):
            if args[:2] == ("locations", "select"):
                return
            if args == ("routing", "apps", "set", "--input", "-"):
                calls.append(("assign", json.loads(kwargs["data"])))
                return self.changed
            self.assertEqual(args, ("routing", "apps", "list", "--search", "org.vpncontrol.parity"))
            calls.append("readback")
            return self.listed

        def traffic(mode, via, role="included"):
            calls.append((mode, via, role))
            return dict(uid=role, networkHandle=via)

        run.call = call
        run.start = lambda mode: calls.append(("start", mode))
        run.status = lambda mode: None
        run.traffic = traffic
        return run


class ScheduledRoutingTests(ProbeRoutingFixture):
    def exercise(self):
        from scripts import android_parity_runtime_refresh as refresh
        run = self.runtime()
        with patch.object(refresh, "subscribe", return_value={"primary": "s"}), \
                patch.object(refresh, "_selector", return_value="1"), \
                patch.object(refresh, "_jobs", side_effect=StopIteration):
            with self.assertRaises(StopIteration):
                refresh.scheduled(run)
        return self.calls

    def test_scheduled_vpn_isolates_the_ordinary_probe_before_background_traffic_can_join(self):
        self.assertEqual(self.exercise(), [("assign", [self.inside]), "readback", ("start", "vpn"),
                                          ("vpn", "A", "included"), (None, "direct", "excluded")])

    def test_unconfirmed_package_selection_stops_before_scheduled_activation(self):
        outside, inside = self.listed["data"]["apps"]
        for change in (dict(controllerId="other"), dict(configurationRevision=6), dict(data=None),
                       dict(data={"apps": []}), dict(data={"apps": [inside, inside]}),
                       dict(data={"apps": [outside, dict(inside, selected=1)]}),
                       dict(data={"apps": [dict(outside, selected=True), inside]})):
            with self.subTest(change=change), patch.dict(self.listed, change):
                with self.assertRaises(AssertionError):
                    self.exercise()
                self.assertNotIn(("start", "vpn"), self.calls)

    def test_scheduled_evidence_requires_matching_selection_activation_and_probe_order(self):
        from scripts import android_parity_runtime_evidence as evidence
        from scripts.android_parity import PACKAGE
        trace = evidence.Trace.__new__(evidence.Trace)
        trace.case = "R12"
        raw = json.dumps([self.inside]).encode()
        assigned = dict(startedNs=1, endedNs=2, input=dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
        listed = dict(startedNs=3, endedNs=4)
        activation = dict(self.changed, data={})
        details = dict(id="s", name="primary", source="https://10.0.2.2:11111/sub/primary")
        trace.public = [
            (["routing", "apps", "set", "--input", "-"], self.changed, assigned),
            (["routing", "apps", "list", "--search", "org.vpncontrol.parity"], self.listed, listed),
            (["--interactive", "on"], activation, dict(startedNs=5, endedNs=6)),
            (["settings", "apply", "--input", "-"], {}, dict(startedNs=11)),
            (["subscriptions", "show", "s"], dict(data=details), {})]
        trace.shell = [(["am", "kill", "--user", "0", PACKAGE], "", {})]
        live = dict(package=self.inside, check="vpn", via="A", uid=10112, networkHandle="2", nonce="live")
        direct = dict(package=self.outside, check="direct", via="direct", uid=10113, networkHandle="1", nonce="other")
        states = [dict(runtimeRunning=True, runtimeObservation="running", runtimeId="id",
                       activeMode="vpn", activeLocationId="A")]
        result = dict(subscription="s", states=states, connected={}, cold={},
                      probes=[dict(check="direct"), dict(check="direct"), live, direct])
        events = [dict(kind="ready", ports={"https": 11111}),
                  dict(kind="traffic", nonce="live", wallNs=7), dict(kind="traffic", nonce="other", wallNs=9)]
        events.extend(dict(kind="subscription", via=via) for via in ("direct", "A", "direct"))
        with patch.object(evidence, "_worker"):
            evidence._special(trace, result, events)
            for row, changed in ((assigned, dict(input=None)), (listed, dict(startedNs=2)),
                                 (activation, dict(controllerId="other")), (activation, dict(configurationRevision=4)),
                                 (self.changed, dict(data=None)), (self.changed, dict(data=dict(proxyPackages=[]))),
                                 (self.listed, dict(data=dict(apps=[]))), (direct, dict(networkHandle="2")),
                                 (direct, dict(package=self.inside)), (events[1], dict(wallNs=5)),
                                 (events[2], dict(wallNs=12)), (events[2], dict(nonce="missing"))):
                with self.subTest(change=changed), patch.dict(row, changed), self.assertRaises(AssertionError):
                    evidence._special(trace, result, events)
            trace.public.pop(0)
            with self.assertRaises(AssertionError):
                evidence._special(trace, result, events)


class RuntimeEvidenceTests(unittest.TestCase):
    def test_cold_worker_requires_original_job_process_loss_and_unassisted_delivery(self):
        from scripts.android_parity import PACKAGE
        from scripts.android_parity_runtime_evidence import _worker
        service = PACKAGE + "/androidx.work.impl.background.systemjob.SystemJobService"

        def command(second, code=0):
            start = second * 1_000_000_000
            return dict(startedNs=start, endedNs=start + 1, returncode=code)

        def jobs(index):
            return f" JOB #u0a120/{index}: 123ab {service}\n"

        desired = {"refresh.policy": "custom", "refresh.custom-hours": 5 / 60,
                   "refresh.find-best-after-refresh": False}
        receipt = dict(code="OK", controllerId="new", operationId="refresh", data=dict(committed=True, refreshedCount=1))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "schedule-direct.json").write_text(json.dumps(dict(job="#u0a120/2", since=10, pid="55", mode=None)))
            trace = SimpleNamespace(
                root=root, rows=lambda *args: [receipt] if args == ("operations", "status", "refresh") else [],
                public=[(["settings", "apply", "--input", "-"], dict(controllerId="old", data=desired), command(2)),
                        (["settings", "set", "refresh.policy", "off"], {}, command(308))],
                shell=[(["input", "keyevent", "KEYCODE_HOME"], "", command(3)),
                       (["pidof", PACKAGE], "55", command(4)),
                       (["am", "kill", "--user", "0", PACKAGE], "", command(5)),
                       (["pidof", PACKAGE], "", command(6, 1)),
                       (["dumpsys", "jobscheduler", PACKAGE], jobs(2), command(7)),
                       (["pidof", PACKAGE], "61", command(304)),
                       (["dumpsys", "jobscheduler", PACKAGE], jobs(3), command(305))])
            row = dict(job="#u0a120/2", following="#u0a120/3", oldPid="55", pid="61", controllerId="new",
                       operation="refresh", elapsedSeconds=300)
            event = dict(via="direct", timeNs=300_000_000_010, wallNs=303_000_000_000)
            _worker(trace, "cold", row, event)
            for changed in (dict(pid="55"), dict(following="#u0a120/4"), dict(controllerId="old")):
                with self.assertRaises(AssertionError):
                    _worker(trace, "cold", dict(row, **changed), event)
            for source, action in ((trace.public, (["status"], {}, command(116))),
                                   (trace.shell, (["cmd", "jobscheduler", "run", PACKAGE, "2"], "", command(300)))):
                source.append(action)
                with self.assertRaises(AssertionError):
                    _worker(trace, "cold", row, event)
                source.pop()

    def test_ssh_relay_outage_must_block_benchmark_as_well_as_management_and_user_traffic(self):
        from scripts.android_parity_runtime_ssh import reject_relay_fallback
        events = [dict(kind="benchmark", timeNs=3, via="B", relayed=False),
                  dict(kind="benchmark", timeNs=5, via="A", relayed=False)]
        reject_relay_fallback(events, 6, 7)
        with self.assertRaises(AssertionError):
            reject_relay_fallback(events, 2, 6)
        for kind in ("traffic", "subscription"):
            with self.assertRaises(AssertionError):
                reject_relay_fallback([dict(kind=kind, timeNs=4)], 2, 6)

    def test_forget_does_not_assume_permission_removal_has_released_the_tunnel(self):
        from unittest.mock import Mock
        from scripts.android_parity_runtime import _after_revocation
        r = Mock()
        base = "1: lo: <UP,LOOPBACK> mtu 65536\n    link/loopback 00:00:00:00:00:00"
        down = base + "\n48: tun0: <POINTOPOINT> mtu 1400 state DOWN"
        services = "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n  (nothing)"
        r.d.shell.side_effect = [down, services, base, services]

        def wait(probe, **kwargs):
            self.assertFalse(probe())
            self.assertFalse(r.status.called)
            self.assertTrue(probe())
        r.d.wait.side_effect = wait
        _after_revocation(r)
        r.d.wait.assert_called_once()
        r.status.assert_called_once_with()
        r.traffic.assert_called_once_with(None, "direct")

    def test_workmanager_job_is_scoped_to_the_app_and_android_scheduler_namespace(self):
        from unittest.mock import Mock
        from scripts.android_parity import PACKAGE
        from scripts.android_parity_runtime_refresh import _jobs
        service = PACKAGE + "/androidx.work.impl.background.systemjob.SystemJobService"
        d = Mock()
        for identity, tag in (("androidx.work.systemjobscheduler:u0a255/0", "@androidx.work.systemjobscheduler@"),
                              ("#u0a198/37", "")):
            d.shell.return_value = (f"Registered 166 jobs:\n  JOB {identity}: 2506e6f {tag}{service}\n"
                                    f"  JOB #u0a35/0: abc45 other.{service}\n"
                                    f"  JOB #u0a35/1: abc45 {PACKAGE}/unrelated.Service\n"
                                    f"  JobStatus{{24999 #u0a101/10 {service} inactive}}")
            self.assertEqual(_jobs(d), [identity])

    def test_clean_app_data_can_retain_system_vpn_consent_across_scenarios(self):
        from unittest.mock import Mock, patch
        from scripts.android_parity_runtime import _permission
        for original, revoked in (("ACTIVATE_VPN: allow; time=+27s727ms ago", True), ("No operations.", False)):
            r = Mock()
            r.d.shell.side_effect = [original, "ACTIVATE_VPN: ignore; rejectTime=+1s ago"]
            r.seed.side_effect = StopIteration()
            with patch("scripts.android_parity_runtime._revoke") as revoke:
                with self.assertRaises(StopIteration):
                    _permission(r)
                self.assertEqual(revoke.called, revoked)
                if revoked:
                    revoke.assert_called_once_with(r.d)

    def test_next_benchmark_resolves_b_again_after_measurement_reorders_the_rows(self):
        from contextlib import nullcontext
        from unittest.mock import Mock, patch
        from scripts import android_parity_runtime_benchmark as driver
        r = Mock()
        r.start.return_value = r.status.return_value = {}
        r.peers.delays = {}
        r.saved.side_effect = ["2", "1"]
        r.call.side_effect = [dict(data=dict(id="b", committed=True, secondaryStatus="ok",
                                             secondaryTotalMs=384.41765)), StopIteration()]
        r.peers.seen.return_value = [dict(timeNs=1_000_000, via="B", status=200)]
        with patch.object(driver, "_offline", return_value=nullcontext()), patch.object(driver, "_configure"), \
                patch.object(driver.time, "monotonic_ns", side_effect=[0, 500_000_000]):
            with self.assertRaises(StopIteration):
                driver.benchmark(r)
        self.assertEqual([call.args for call in r.call.call_args_list],
                         [("locations", "benchmark", "2"), ("locations", "benchmark", "1")])

    def test_disconnected_candidates_already_stopped_before_recovery_leave_original_state_unchanged(self):
        from unittest.mock import Mock
        import time
        from scripts.android_parity_runtime_benchmark import _failed_activation
        r = Mock()
        r.peers.benchmark_attempts = {}
        r.peers.seen.side_effect = lambda event: [
            dict(via="A", attempt=index, status=status, timeNs=time.monotonic_ns())
            for index, status in ((1, 200), (2, 503))]
        original = dict(selectedLocationId="a", activeLocationId=None, configuredMode="proxy-only",
                        activeMode=None, restartRequired=False)
        r.status.return_value = original
        r.call.return_value = dict(data=dict(committed=False), operationId="failed", warnings=["RUNTIME_NOT_CHANGED"])
        self.assertEqual(_failed_activation(r, None, original, ["A"]), "failed")
        r.traffic.assert_called_once_with(None, "direct")
        r.call.return_value["warnings"] = ["RUNTIME_OUTCOME_UNKNOWN"]
        with self.assertRaises(AssertionError):
            _failed_activation(r, None, original, ["A"])

    def test_stale_consent_must_observe_one_real_intervening_revision_and_no_activation(self):
        from unittest.mock import Mock
        from scripts.android_parity_runtime_evidence import Trace
        trace = Trace.__new__(Trace)
        trace.tap = Mock()
        old = dict(controllerId="owner", configurationRevision=1, data=dict(operations=[]))
        mutation = dict(controllerId="owner", configurationRevision=2, operationId="changed",
                        requestId="original", code="OK")
        item = dict(id="changed", final=True, phase="succeeded", **mutation)
        staged = dict(controllerId="owner", configurationRevision=2, data=dict(operations=[item]))
        status = dict(staged, data=dict(configuredMode="proxy-only", runtimeRunning=False))
        history = ["operations", "list"]
        trace.public = [
            (history, old, {}), (history, old, {}),
            (["settings", "set", "mode", "proxy-only"], mutation, {}),
            (history, staged, {}), (history, staged, {}), (["status"], status, {}),
        ]
        trace.stale("changed", "Connect")
        self.assertEqual(trace.tap.call_count, 2)
        for index, invalid in ((1, staged), (4, old), (4, dict(staged, controllerId="replaced")),
                               (4, dict(staged, data=dict(operations=[item, dict(item, id="other")]))),
                               (5, dict(status, data=dict(configuredMode="proxy-only", runtimeRunning=True)))):
            original = trace.public[index]
            trace.public[index] = (original[0], invalid, {})
            with self.assertRaises(AssertionError):
                trace.stale("changed", "Connect")
            trace.public[index] = original

    def test_native_action_needs_a_visible_target_and_one_new_matching_owner_operation(self):
        from scripts.android_parity import PACKAGE
        from scripts.android_parity_runtime_evidence import Trace
        trace = Trace.__new__(Trace)
        name = "Find Best Location"
        row = dict(id="new", operation="find-best", controllerId="owner", requestId="first")
        prior = dict(controllerId="owner", data=dict(operations=[]))
        later = dict(controllerId="owner", data=dict(operations=[row]))
        trace.public = [
            (["operations", "list"], prior, dict(endedNs=1)),
            (["operations", "list"], later, dict(startedNs=6)),
            (["operations", "wait", "new"], dict(code="OK"), {}),
        ]

        def check(package=PACKAGE, x=20):
            xml = (f'<?xml version="1.0"?><hierarchy><node text="{name}" package="{package}" '
                   'bounds="[10,20][30,40]" enabled="true"/></hierarchy>').encode()
            trace.commands = [
                dict(argv=["adb", "-s", "serial", "exec-out", "uiautomator", "dump", "/dev/tty"],
                     startedNs=2, endedNs=3, stdout=xml),
                dict(argv=["adb", "-s", "serial", "shell", "-T", f"input tap {x} 30"],
                     startedNs=4, endedNs=5, returncode=0),
            ]
            trace.gui("new", "find-best", name)

        check()
        with self.assertRaises(AssertionError):
            check(package="another.package")
        with self.assertRaises(AssertionError):
            check(x=30)
        row["operation"] = "locations.benchmark"
        with self.assertRaises(AssertionError):
            check()

    def test_recheck_stays_in_the_requested_row_after_benchmark_reordering(self):
        from scripts.android_parity import PACKAGE
        from scripts.android_parity_runtime_benchmark import _recheck_b
        from unittest.mock import Mock
        import xml.etree.ElementTree as ET
        ui = Mock()
        for titles in (["A", "B"], ["B", "A"]):
            tree = ET.Element("hierarchy")
            for index, title in enumerate(titles):
                top = index * 200
                ET.SubElement(tree, "node", package=PACKAGE, text=f"Saved location: {title}",
                              bounds=f"[20,{top}][310,{top+40}]")
                button = ET.SubElement(tree, "node", package=PACKAGE, text="Recheck this location",
                                       bounds=f"[20,{top+50}][146,{top+176}]")
                if title == "B":
                    expected = button
            ui.d.screen.return_value = tree
            _recheck_b(ui)
            ui.touch.assert_called_with(expected)

    def test_failed_persistence_is_a_known_terminal_failure_only(self):
        from scripts.android_parity_runtime_evidence import _EXITS, _valid_history
        item = dict(id="op", requestId="request", controllerId="owner", final=True,
                    operation="locations.import", code="PERSISTENCE_FAILED", phase="failed")
        _valid_history([item])
        self.assertEqual(_EXITS[item["code"]], 1)
        with self.assertRaises(AssertionError):
            _valid_history([dict(item, phase="succeeded")])

    def test_unknown_outcomes_and_duplicate_handles_do_not_close_a_case(self):
        from scripts.android_parity_runtime_evidence import _valid_history
        known = dict(id="op", requestId="request", controllerId="owner", final=True, code="OK", phase="succeeded")
        _valid_history([known])
        for invalid in ([known, known], [dict(known, phase="cancelled")], [dict(known, final=False)],
                        [dict(known, code="ACCEPTED", phase="failed")],
                        [dict(known, code="TIMEOUT", phase="failed")],
                        [dict(known, code="OUTCOME_UNKNOWN", phase="failed")]):
            with self.assertRaises(AssertionError):
                _valid_history(invalid)

    def test_async_receipt_needs_distinct_readback_and_the_same_request_and_owner(self):
        from scripts.android_parity_runtime_evidence import Trace
        trace = Trace.__new__(Trace)
        initial = dict(controllerId="owner", configurationRevision=1, data=dict(runtimeObservation="stopped"))
        trace.status = [initial]
        state = dict(controllerId="owner", revision=1, runtimeObservation="stopped")
        accepted = dict(operationId="op", controllerId="owner", requestId="first", code="ACCEPTED")
        completed = dict(id="op", controllerId="owner", requestId="first", code="OK", phase="succeeded", final=True)

        def verify(records, states):
            history = dict(code="OK", data=dict(operations=records))
            trace.public = [(["--async", "find-best"], accepted, {}), (["operations", "list"], history, {})]
            trace.verify_results(dict(states=states, operations=records))

        verify([completed], [state])
        for invalid in ([], [dict(completed, requestId="second")], [dict(completed, controllerId="successor")],
                        [dict(completed, id="other")]):
            with self.assertRaises(AssertionError):
                verify(invalid, [state])
        with self.assertRaises(AssertionError):
            verify([completed], [state, state])

    def test_a_staged_selection_cannot_be_claimed_as_a_successful_switch(self):
        from scripts.android_parity_runtime_evidence import _state_transitions
        active = dict(runtimeRunning=True, runtimeObservation="running", runtimeId="first",
                      activeMode="proxy-only", activeLocationId="A", selectedLocationId="A", restartRequired=False)
        pending = dict(active, selectedLocationId="B", restartRequired=True)
        restarted = dict(active, activeLocationId="B", selectedLocationId="B", runtimeId="second")
        _state_transitions("R03", [active, pending, restarted])
        for invalid in ([active, pending], [active, restarted], [active, pending, dict(restarted, runtimeId="first")],
                        [active, dict(pending, activeLocationId="B"), restarted]):
            with self.assertRaises(AssertionError):
                _state_transitions("R03", invalid)

    def test_journal_rejects_truncated_duplicated_or_aliased_records(self):
        from scripts.android_parity_runtime_evidence import _lines
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(b'{"nonce":"a"}\n')
            self.assertEqual(_lines(path), [{"nonce": "a"}])
            alias = path.with_name("alias")
            alias.symlink_to(path)
            with self.assertRaises(AssertionError):
                _lines(alias)
            for invalid in (b'{"nonce":"a"}', b'{"nonce":"a","nonce":"b"}\n'):
                path.write_bytes(invalid)
                with self.assertRaises(AssertionError):
                    _lines(path)


class RuntimeTranscriptTests(unittest.TestCase):
    def setUp(self):
        from scripts.android_parity_runtime_evidence import Trace
        self.trace = Trace.__new__(Trace)
        self.trace.case = "R07"
        self.trace.commands = []
        self.trace.status = [dict(controllerId="owner", configurationRevision=1,
                                  data=dict(runtimeObservation="stopped"))]
        self.submission = dict(operationId="id", controllerId="owner", requestId="request", code="OK",
                               final=True, configurationRevision=1, restartRequired=False)
        self.item = dict(self.submission, id="id", operation="off", phase="succeeded")
        del self.item["operationId"]
        self.write = (["off"], self.submission, {})

    def listing(self, *items, owner="owner", request="read"):
        return (["operations", "list"], dict(code="OK", controllerId=owner, requestId=request,
                operationId=None, data=dict(operations=list(items))), {})

    def verify(self, *calls, **fields):
        self.trace.public = calls
        self.trace.verify_runtime(dict(states=[dict(controllerId="owner", revision=1,
                                      runtimeObservation="stopped")],
                                      operations=calls[-1][1]["data"]["operations"], **fields))

    def test_every_admission_has_one_matching_action_and_request(self):
        final = self.listing(self.item)
        self.verify(self.write, final)
        for changes in [(), (self.write, self.write)]:
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                self.verify(*changes, final)
        with self.subTest(action="on"), self.assertRaises(AssertionError):
            self.verify((["on"], self.submission, {}), final)
        for key, value in dict(controllerId="other", operationId="other", requestId="other",
                               code="CONFLICT", configurationRevision=2, restartRequired=True).items():
            changed = dict(self.submission, **{key: value})
            with self.subTest(key=key), self.assertRaises(AssertionError):
                self.verify((["off"], changed, {}), final)
        extra = dict(self.submission, requestId="extra", code="CONFLICT", operationId=None)
        with self.assertRaises(AssertionError):
            self.verify(self.write, (["off"], extra, {}), final)

    def test_a_clean_successor_never_substitutes_for_the_original_ledger(self):
        history = self.listing(self.item)
        empty = self.listing(owner="new", request="successor")
        self.verify(self.write, history, empty)
        for replacements in [(), (self.listing(),), (history, self.listing(request="later")),
                             (history, self.listing(dict(self.item, requestId="changed"), request="later"))]:
            with self.subTest(replacements=replacements), self.assertRaises(AssertionError):
                self.verify(self.write, *replacements, empty)

    def test_async_completion_is_bound_to_an_independent_terminal_wait(self):
        accepted = (["--async", "find-best"], dict(self.submission, code="ACCEPTED", final=False), {})
        history = self.listing(dict(self.item, operation="find-best"))
        wait = (["operations", "wait", "id"], dict(self.submission, requestId="wait"), {})
        self.verify(accepted, wait, history)
        for replacement in [(), ((wait[0], dict(wait[1], requestId="request"), {}),),
                            ((["operations", "wait", "other"], wait[1], {}),)]:
            with self.subTest(replacement=replacement), self.assertRaises(AssertionError):
                self.verify(accepted, *replacement, history)

    def test_permission_refusals_leave_no_operation_and_retain_the_original_stream(self):
        self.trace.case = "R02"
        entries = []
        for n in range(4):
            row = dict(self.submission, requestId=str(n), code="INTERACTION_REQUIRED", operationId=None)
            stream = json.dumps(row).encode()
            path = Path(self.enterContext(TemporaryDirectory()))
            (path / "exit.json").write_text(json.dumps(dict(stdout=hashlib.sha256(stream).hexdigest())))
            entries.append((["on"], row, dict(path=path, stdout=stream)))
        final = self.listing(self.item)
        self.verify(*entries, final, stopProxy="id")
        changed = dict(entries[0][1], requestId="changed")
        altered = (["on"], changed, dict(entries[0][2], stdout=json.dumps(changed).encode()))
        for calls in (entries[1:], [altered, *entries[1:]], [*entries, entries[0]]):
            with self.subTest(count=len(calls)), self.assertRaises(AssertionError):
                self.verify(*calls, final, stopProxy="id")

    def test_cold_worker_identity_must_come_from_the_first_post_wake_inventory(self):
        self.trace.case = "R12"
        warm = dict(self.item, operation="subscriptions.refresh")
        cold = dict(warm, id="cold", controllerId="next", requestId="scheduled")
        fields = dict(connected={"operation": "id"}, cold={"operation": "cold"})
        def observed(item):
            answer = dict(self.submission, operationId=item["id"], controllerId=item["controllerId"],
                          requestId="status-" + item["id"])
            return (["operations", "status", item["id"]], answer, {})
        def check(*first):
            self.verify(self.listing(warm), observed(warm), self.listing(*first, owner="next", request="first"),
                        observed(cold), self.listing(cold, owner="next", request="later"), **fields)
        check(cold)
        with self.assertRaises(AssertionError):
            check()

    def test_every_diagnostic_export_has_its_own_owner_receipt(self):
        self.trace.case = "R14"
        report = dict(argv=["vpn-control", "--android", "--serial", "guest", "diagnostics", "export", "--output", "-"])
        self.trace.commands = [report, report]
        entry = dict(self.item, operation="diagnostics.export")
        self.verify(self.listing(entry, dict(entry, id="second", requestId="second-request")))
        with self.assertRaises(AssertionError):
            self.verify(self.listing(entry))


class FrozenRuntimeProofTests(unittest.TestCase):
    """An internally consistent journal must also identify the enrolled build."""
    def setUp(self):
        from scripts.android_parity_runtime_evidence import verify_frozen
        self.check = verify_frozen
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.pair = self.root / "probes"
        self.pair.mkdir()
        StandbyDevice(self.pair)
        manifest = self.root / "probe-manifest.json"
        manifest.write_bytes((self.pair / "probes.json").read_bytes())
        pair = json.loads(manifest.read_bytes())
        self.files = {p.name: dict(sha256=probe._digest(p)) for p in self.pair.iterdir()}
        sdk = self.root / "sdk"
        tools = sdk / "build-tools" / "35.0.0"
        self.bin = self.root / "bin"
        self.frozen = dict(
            inputs={"scripts/android_parity_probe/" + name: dict(sha256=h) for name, h in pair["inputs"].items()},
            packages={"target": {"signerSha256": "b" * 64}},
            tooling=dict(family=str(self.root), sdk=str(sdk), files=dict(probes=self.files), peerSha256="e" * 64,
                         sshTools={n: dict(path=str(self.bin / n), sha256=h * 64)
                                   for n, h in (("sshd", "a"), ("ssh-keygen", "b"))}))
        self.steps = []
        self.adb = [str(sdk / "platform-tools" / "adb"), "-s", "emulator-5654"]
        self.record("deployment.json", dict(lease=dict(binding=dict(serial=self.adb[-1]))))
        for role, package in probe.PACKAGES.items():
            path = str(self.pair / (role + ".apk"))
            self.job([str(tools / "apksigner"), "verify", "--print-certs", path],
                     "Signer #1 certificate SHA-256 digest: " + "a" * 64)
            self.job([str(tools / "aapt"), "dump", "badging", path],
                     f"package: name='{package}'\nuses-permission: name='android.permission.INTERNET'\n"
                     "uses-permission: name='android.permission.ACCESS_NETWORK_STATE'\n")
        for role in probe.PACKAGES:
            self.job([*self.adb, "install", "--no-streaming", str(self.pair / (role + ".apk"))], "Success\n")
        for package in probe.PACKAGES.values():
            self.job([*self.adb, "uninstall", package], "Success\n")

    def record(self, path, value):
        (self.root / path).write_text(json.dumps(value))

    def job(self, args, output=""):
        number = len(self.steps) + 1
        path = self.root / f"{number:016d}-{number:032x}"
        path.mkdir()
        self.steps.append(path)
        self.record(path / "intent.json", dict(argv=args, startedNs=number * 2, input=None))
        self.record(path / "child.json", dict(pid=number))
        (path / "stdout").write_text(output)
        (path / "stderr").write_bytes(b"")
        self.record(path / "exit.json", dict(returncode=0, endedNs=number * 2 + 1,
                    stdout=probe._digest(path / "stdout"), stderr=probe._digest(path / "stderr")))

    def test_self_consistent_pair_must_use_frozen_source_manifest_and_apk_digests(self):
        self.check("R01", self.root, self.frozen)
        for obj in [*self.files.values(), *self.frozen["inputs"].values()]:
            with self.subTest(obj=obj), patch.dict(obj, sha256="0" * 64), self.assertRaises(AssertionError):
                self.check("R01", self.root, self.frozen)

    def test_installing_a_same_named_apk_from_another_family_is_refused(self):
        self.check("D06", self.root, self.frozen)
        path = self.steps[4] / "intent.json"
        change = json.loads(path.read_bytes())
        change["argv"][-1] = str(self.root.parent / "another" / "included.apk")
        self.record(path, change)
        for case in ("R01", "D06", "I07", "I08"):
            with self.subTest(case=case), self.assertRaises(AssertionError):
                self.check(case, self.root, self.frozen)

    def test_protocol_process_and_binary_must_belong_to_the_frozen_family(self):
        peer = self.root / "protocol-peer"
        peer.mkdir()
        binary = str(self.root / "sing-box")
        ports = [31521, 31522, 31523, 31524]
        intent = dict(argv=[binary, "run", "-c", "stdin"], ports=ports, sha256="e" * 64,
                      inputSha256="3" * 64, startNs=100)
        self.record(peer / "intent.json", intent)
        self.record(peer / "actor.json", dict(exe=binary, pid=42, uid=1000, bootId="host", start=5))
        self.record(peer / "ready.json", dict(readyNs=120, ports=ports))
        for name in ("stdout", "stderr"):
            (peer / name).write_bytes(b"")
        empty = hashlib.sha256(b"").hexdigest()
        self.record(peer / "exit.json", dict(returncode=0, endNs=200, stdout=empty, stderr=empty))
        self.check("R06", self.root, self.frozen)
        other = str(self.root.parent / "other" / "sing-box")
        for patching in (dict(sha256="1" * 64), dict(argv=[other, "run", "-c", "stdin"])):
            self.record(peer / "intent.json", dict(intent, **patching))
            with self.subTest(patching=patching), self.assertRaises(AssertionError):
                self.check("R06", self.root, self.frozen)

    def ssh_server(self):
        private = self.root / "private-ssh-test"
        for name in ("host", "old", "new", "other"):
            self.job([str(self.bin / "ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f",
                      str(private / name)])
        self.job([str(self.bin / "sshd"), "-t", "-f", str(private / "sshd_config")])
        self.record("ssh-intent.json", dict(server="a" * 64, keygen="b" * 64))
        self.record("ssh-startup.json", dict(logPath=str(self.root / "ssh.log"), pid=23, readiness="ready"))
        self.record("ssh-actor.json", dict(pid=23, exe=str(self.bin / "sshd"), uid=1000, bootId="host", start=5))
        log = self.root / "ssh.log"
        log.write_bytes(b"Server listening on loopback\n")
        self.record("ssh-exit.json", dict(pid=23, returncode=0, endedNs=200,
                                           logSha256=probe._digest(log), reapedSessions=0))

    def test_frozen_ssh_rejects_a_disconnect_appended_after_exit(self):
        self.ssh_server()
        self.check("R14", self.root, self.frozen)
        with (self.root / "ssh.log").open("ab") as out:
            out.write(b"Closing connection\n")
        with self.assertRaisesRegex(AssertionError, "SSH session"):
            self.check("R14", self.root, self.frozen)

    def test_ssh_server_and_key_generator_are_both_pinned(self):
        self.ssh_server()
        pins = self.frozen["tooling"]["sshTools"]
        self.check("R13", self.root, self.frozen)
        for name in pins:
            for field in ("sha256", "path"):
                with self.subTest(name=name, field=field), patch.dict(pins[name], {field: "0" * 64}), \
                        self.assertRaises(AssertionError):
                    self.check("R13", self.root, self.frozen)


class ServiceBindingTests(unittest.TestCase):
    header = "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n"
    empty = header + "  (nothing)"
    vpn = "com.kardinal.vpncontrol/.vpn.AndroidVpnService"
    binding = (header + "  Connection bindings to services:\n"
               "  * ConnectionRecord{ba0376a u0 CR FGS " + vpn + ":@d25d155}\n"
               "    binding=AppBindRecord{57eb9c5 " + vpn + ":system}\n"
               "    conn=android.app.LoadedApk$ServiceDispatcher$InnerConnection@d25d155 flags=0x4000001")
    notices = "Current Notification Manager state:\n  Notification List:\n    (none)"

    class Device:
        def __init__(self, *states, api=29):
            self.api = api
            self.states = list(states)
            self.reads = self.pid_checks = self.notice_checks = 0
            self.notifications = ServiceBindingTests.notices
            self.process = subprocess.CompletedProcess([], 1, b"", b"")

        def shell(self, *args, **kwargs):
            if args == ("dumpsys", "activity", "services", "com.kardinal.vpncontrol"):
                self.reads += 1
                return self.states.pop(0) if len(self.states) > 1 else self.states[0]
            if args == ("dumpsys", "notification", "--noredact"):
                self.notice_checks += 1
                return self.notifications
            raise ValueError(args)

        def adb_run(self, *args, **kwargs):
            if args != ("shell", "-T", "pidof com.kardinal.vpncontrol"):
                raise ValueError(args)
            self.pid_checks += 1
            return self.process

        def wait(self, predicate, *, timeout, interval):
            if not 0 < interval < timeout <= 5:
                raise ValueError("Unbounded wait")
            for _ in range(3):
                if predicate():
                    return True
            raise TimeoutError("Observation did not converge")

    def test_system_binding_must_clear_before_cold_off(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        d = self.Device(self.binding, self.binding, self.empty)
        _absent(d)
        self.assertEqual((d.reads, d.pid_checks, d.notice_checks), (3, 3, 1))

    def test_binding_that_never_clears_blocks_cold_off(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        d = self.Device(self.binding)
        with self.assertRaises((AssertionError, TimeoutError)):
            _absent(d)
        self.assertEqual((d.reads, d.notice_checks), (3, 0))

    def test_live_or_detached_service_and_foreign_binding_fail_immediately(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        record = self.header + "  User 0 active services:\n  * ServiceRecord{7050be3 u0 " + self.vpn + "}\n"
        for state in (record + "    isForeground=true", record + "    app=null",
                      record + self.binding, self.binding.replace(":system", ":other"),
                      self.binding.replace("InnerConnection@d25d155", "InnerConnection@deaf")):
            with self.subTest(state=state):
                d = self.Device(state, self.empty)
                with self.assertRaises(AssertionError):
                    _absent(d)
                self.assertEqual((d.reads, d.notice_checks), (1, 0))

    def test_missing_inventory_and_process_errors_do_not_prove_shutdown(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        for data in ("", self.header, self.header + "  Error retrieving services"):
            with self.assertRaises(AssertionError, msg=data):
                _absent(self.Device(data))
        for code, out, err in ((0, b"901\n", b""), (0, b"", b""), (1, b"", b"pidof failed")):
            d = self.Device(self.empty)
            d.process = subprocess.CompletedProcess([], code, out, err)
            with self.assertRaises(AssertionError, msg=str(d.process)):
                _absent(d)

    def test_clean_inventory_requires_a_complete_notification_check(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        for api in (29, 35):
            d = self.Device(self.empty, api=api)
            _absent(d)
            self.assertEqual((d.reads, d.notice_checks), (1, 1))
        for notices in ("", self.notices + "\n    NotificationRecord(0 pkg=com.kardinal.vpncontrol id=1001 tag=null)"):
            d = self.Device(self.empty)
            d.notifications = notices
            with self.assertRaises(AssertionError, msg=notices):
                _absent(d)

    def test_api_35_keeps_the_immediate_service_check(self):
        from scripts.android_parity_runtime_lifecycle import _absent
        d = self.Device(self.binding, self.empty, api=35)
        with self.assertRaises(AssertionError):
            _absent(d)
        self.assertEqual((d.reads, d.pid_checks, d.notice_checks), (1, 0, 0))


class LifecycleRoutingTests(ProbeRoutingFixture):
    def exercise(self, api):
        from scripts import android_parity_runtime_lifecycle as routine

        class BackgroundReached(Exception):
            pass

        def status(mode):
            if ("input", "keyevent", "KEYCODE_HOME") in self.calls:
                raise BackgroundReached

        device = SimpleNamespace(api=api, launch=lambda: self.calls.append("launch"),
                                 shell=lambda *args: self.calls.append(args), wait=lambda check, **_: check(),
                                 screen=lambda: SimpleNamespace(iter=lambda *_: []))
        run = self.runtime(device)
        run.seed = lambda: self.calls.append("seed")
        run.status = status
        screens = iter([dict(pid="101", instance=n) for n in ("1", "2")])
        with patch.multiple(routine, activity=lambda _: next(screens), rotated=lambda _: nullcontext(),
                            _active_notice=lambda _: True, _notification_access=lambda *_: None):
            with self.assertRaises(BackgroundReached):
                routine.lifecycle(run)
        return self.calls

    def test_lifecycle_isolates_vpn_before_rotation_and_background_traffic(self):
        vpn = ("vpn", "A", "included")
        for api in (29, 35):
            with self.subTest(api=api):
                self.assertEqual(self.exercise(api), ["seed", ("assign", [self.inside]), "readback",
                                 ("start", "vpn"), vpn, (None, "direct", "excluded"), "launch", vpn,
                                 ("input", "keyevent", "KEYCODE_HOME"), vpn])

    def test_unconfirmed_assignment_stops_before_lifecycle_activation(self):
        for change in (dict(controllerId="other"), dict(configurationRevision=4), dict(data=dict(apps=[]))):
            with self.subTest(change=change), patch.dict(self.listed, change):
                with self.assertRaises(AssertionError):
                    self.exercise(35)
                self.assertEqual(self.calls, ["seed", ("assign", [self.inside]), "readback"])

    def test_lifecycle_evidence_requires_isolated_routes_before_recreation(self):
        from scripts import android_parity_runtime_evidence as evidence
        from scripts.android_parity import PACKAGE
        trace = evidence.Trace.__new__(evidence.Trace)
        trace.case = "R07"
        payload = json.dumps([self.inside]).encode()
        assigned = dict(endedNs=2, input=dict(size=len(payload), sha256=hashlib.sha256(payload).hexdigest()))
        listed = dict(startedNs=3, endedNs=4)
        started = dict(self.changed, data={})
        status = dict(self.changed, data=dict(runtimeRunning=True, activeMode="vpn"))
        trace.public = [
            (["routing", "apps", "set", "--input", "-"], self.changed, assigned),
            (["routing", "apps", "list", "--search", "org.vpncontrol.parity"], self.listed, listed),
            (["--interactive", "on"], started, dict(startedNs=5, endedNs=6)),
            (["status"], status, dict(startedNs=7, endedNs=8))]
        activity = PACKAGE + "/.MainActivity"
        trace.shell = [(["am", "start", "-W", "-n", activity], "", dict(startedNs=12)),
                       (["dumpsys", "activity", activity], "Local Activity a State:", {}),
                       (["dumpsys", "activity", activity], "Local Activity b State:", {}),
                       (["am", "crash", "--user", "0", PACKAGE], "", {}),
                       (["dumpsys", "notification", "--noredact"], "VPN running", {}),
                       (["dumpsys", "notification", "--noredact"], "VPN running", {})]
        live = dict(package=self.inside, check="vpn", via="A", uid=10112, networkHandle="2", nonce="live")
        direct = dict(package=self.outside, check="direct", via="direct", uid=10113, networkHandle="1", nonce="other")
        first = dict(runtimeRunning=True, runtimeObservation="running", runtimeId="first", activeMode="vpn",
                     activeLocationId="A", controllerId="owner", restartRequired=False)
        second = dict(first, runtimeId="next", controllerId="next", configuredMode="proxy-only", restartRequired=True)
        baseline = [dict(check="direct"), dict(check="direct")]
        samples = [*baseline, live, direct] + [dict(live, nonce=str(i)) for i in range(4)]
        result = dict(states=[first, second], portrait=dict(pid="101", instance="a"), successorPid="102",
                      landscape=dict(pid="101", instance="b"), probes=samples)
        events = [dict(kind="traffic", nonce="live", wallNs=9), dict(kind="traffic", nonce="other", wallNs=10)]
        with patch.object(evidence, "_recovery"):
            evidence._special(trace, result, events)
            for row, change in ((assigned, dict(input=None)), (listed, dict(startedNs=2)), (listed, dict(endedNs=5)),
                                (self.changed, dict(data=dict(proxyPackages=[]))), (self.listed, dict(data=None)),
                                (started, dict(controllerId="other")), (started, dict(configurationRevision=6)),
                                (status, dict(controllerId="other")), (status, dict(configurationRevision=6)),
                                (status, dict(data=dict(runtimeRunning=False, activeMode=None))),
                                (direct, dict(package=self.inside)), (direct, dict(uid=10112)),
                                (samples[-1], dict(package=self.outside)),
                                (direct, dict(networkHandle="2")), (events[0], dict(wallNs=7)),
                                (events[1], dict(wallNs=9)), (events[1], dict(wallNs=12))):
                with self.subTest(change=change), patch.dict(row, change), self.assertRaises(AssertionError):
                    evidence._special(trace, result, events)
            setup = trace.public
            for rows in (setup[1:], setup[:1] + setup[2:], setup[:2] + setup[3:], setup[:3],
                         [setup[0], *setup], [(["--async", "on"], started, {}), *setup]):
                trace.public = rows
                with self.subTest(commands=[row[0] for row in rows]), self.assertRaises(AssertionError):
                    evidence._special(trace, result, events)


class LifecycleTests(unittest.TestCase):
    def test_system_can_keep_a_dead_foreground_record_without_scheduling_a_restart(self):
        from scripts import android_parity_runtime_lifecycle as routine
        from scripts.android_parity import PACKAGE

        with TemporaryDirectory() as tmp:
            def shell(*args, **kwargs):
                if args[0] == "pidof":
                    return device.pid
                if args[:2] == ("am", "crash"):
                    device.pid = ""
                if args[:3] == ("dumpsys", "activity", "services"):
                    if device.pid == "":
                        return (PACKAGE + "/.vpn.AndroidVpnService\n    app=null\n"
                                "    isForeground=true foregroundId=1001\n    startRequested=true\n"
                                "    restartCount=0 restartDelay=-- nextRestartTime=-- crashCount=1")
                    return f"app=ProcessRecord{{1 {device.pid}:" + PACKAGE + "/u0a202}\n    isForeground=true"
                if args == ("ip", "link"):
                    return "1: lo: <LOOPBACK,UP> mtu 65536\n    link/loopback 00:00\n"
                return ""

            def wait(check, **kwargs):
                answer = check()
                if not answer:
                    raise TimeoutError("Android did not restart the process")
                return answer

            def launch():
                if device.pid == "":
                    device.pid = "102"
                    device.cold_launches += 1

            sequence = []

            def stop():
                sequence.append("stop")
                device.pid = ""

            def call(*args):
                sequence.append(" ".join(args))
                return dict(data={"operations": []})

            device = SimpleNamespace(root=Path(tmp), pid="101", shell=shell, launch=launch, wait=wait,
                                     screen=lambda: SimpleNamespace(iter=lambda *_: []), cold_launches=0,
                                     stop_app=stop)
            original = dict(runtimeId="first")
            pending = dict(original, configuredMode="proxy-only", selectedLocationId="B",
                           activeLocationId="A", restartRequired=True)
            observations = iter([original, original, pending, dict(pending, runtimeId="second"), {}])
            runtime = SimpleNamespace(d=device, seed=lambda: None, start=lambda _: original,
                                      assign_probe=lambda _: None, probe_routes=lambda *_: None,
                                      status=lambda *_: next(observations), ui=lambda *_: None,
                                      traffic=lambda *_: None, off=lambda: sequence.append("off"), saved=str, call=call)
            instances = iter([dict(pid="101", instance="1"), dict(pid="101", instance="2")])
            absence = []
            with patch.multiple(routine, activity=lambda _: next(instances), rotated=lambda _: nullcontext(),
                                _active_notice=lambda _: True, _notification_access=lambda *_: None,
                                _absent=lambda _, **options: absence.append(options)):
                result = routine.lifecycle(runtime)
            self.assertEqual(absence, [{}, {"after_launch": True}])
            self.assertEqual(result["successorPid"], "102")
            self.assertEqual(result["recovery"], "launcher")
            self.assertEqual(device.cold_launches, 2)
            self.assertEqual(sequence[-4:], ["stop", "off", "operations list", "stop"])

    def test_device_with_automatic_rotation_is_restored_even_if_recreation_fails(self):
        from scripts import android_parity_installer_session as session
        from scripts.android_parity_runtime_lifecycle import rotated
        writer = session.record if hasattr(os, "O_NOFOLLOW") else None
        journal = self.enterContext(patch.object(session, "record", wraps=writer))
        with TemporaryDirectory() as tmp:
            initial = {"accelerometer_rotation": "1", "user_rotation": "0"}
            settings = dict(initial)
            writes = []

            def command(*words):
                if words[:3] == ("settings", "get", "system"):
                    return settings[words[3]]
                self.assertEqual(words[:3], ("settings", "put", "system"))
                writes.append(words[3:])
                settings[words[3]] = words[4]

            device = SimpleNamespace(root=Path(tmp), shell=command, screenshot=lambda: None,
                                     screen=lambda: dict(rotation=settings["user_rotation"]),
                                     wait=lambda test, **_: self.assertTrue(test()))
            with self.assertRaisesRegex(RuntimeError, "recreation"):
                with rotated(device):
                    self.assertEqual(settings, {"accelerometer_rotation": "0", "user_rotation": "1"})
                    raise RuntimeError("recreation")
            self.assertEqual(settings, initial)
            self.assertEqual([call.args[1] for call in journal.call_args_list],
                             ["rotation-intent", "rotation-restored"])
            self.assertEqual(writes, [("accelerometer_rotation", "0"), ("user_rotation", "1"),
                                      ("user_rotation", "0"), ("accelerometer_rotation", "1")])
