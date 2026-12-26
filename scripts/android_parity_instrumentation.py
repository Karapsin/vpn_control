"""Run signed test APKs on a fresh disposable guest. Never supplies production acceptance results."""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import re

from scripts.android_fixture_preflight import require_terminal_operation_history
from scripts.android_parity import Device, PACKAGE, digest, require, write_once
from scripts.android_parity_installer import idle_guest
from scripts.android_parity_installer_session import keyguard
from scripts.android_parity_installer_tls import trusted
from scripts.android_parity_reset import os_idle
from scripts.android_parity_runtime_peers import Peers, _request, _respond, destination
from scripts.android_parity_runtime_protocols import LOOPBACK, local_process


TEST = PACKAGE + ".test"
PORTS = {"socks": 18081, "shadowsocks": 18082, "vmess": 18083, "trojan": 18084}
COLD = PACKAGE + ".AndroidColdLauncherInstrumentedTest"
PROTOCOL = PACKAGE + ".data.LocalProtocolSmokeInstrumentedTest"
VPN = PACKAGE + ".data.FullVpnLifecycleInstrumentedTest"
VISUAL = PACKAGE + ".ui.VisualCaptureInstrumentedTest#captureRequestedScenes"


def selectors(repo):
    groups = {key: [] for key in ("cold", "ordinary", "vpn", "protocol", "visual")}
    for path in sorted((repo / "app/src/androidTest/java").rglob("*.kt")):
        source = path.read_text()
        if "@Test" not in source:
            continue
        package = re.search(r"(?m)^package ([\w.]+)$", source)[1]
        require(package.startswith(PACKAGE) and re.search(r"\bclass " + path.stem + r"\b", source),
                "Unknown instrumentation class")
        name = package + "." + path.stem
        methods = re.findall(r"@Test\s+fun\s+(\w+)\(", source)
        require(len(methods) == len(set(methods)) == source.count("@Test"), "Unclassified instrumentation selector")
        for method in methods:
            selector = name + "#" + method
            group = {COLD: "cold", PROTOCOL: "protocol", VPN: "vpn"}.get(name, "ordinary")
            groups["visual" if selector == VISUAL else group].append(selector)
    require(all(groups.values()) and groups["visual"] == [VISUAL] and len(groups["protocol"]) == len(PORTS),
            "Incomplete test assignment")
    return groups


def completed(output, assigned):
    """Require one terminal pass for every selected test, even when the runner itself exits zero."""
    runs, active, fields, final = [], None, {}, []
    for line in output.splitlines():
        if line.startswith("INSTRUMENTATION_STATUS: "):
            key, _, value = line.partition(": ")[2].partition("=")
            if key in {"class", "test"}:
                require(key not in fields, "Duplicate instrumentation identity")
                fields[key] = value
        elif line.startswith("INSTRUMENTATION_STATUS_CODE: "):
            code = int(line.partition(": ")[2])
            require(set(fields) == {"class", "test"} and not final, "Missing instrumentation identity")
            current = fields["class"] + "#" + fields["test"]
            if code == 1:
                require(not active and current in assigned and current not in runs, "Unknown or repeated selector")
                active = current
            else:
                require(code == 0 and active == current, f"Skipped, failed or incomplete selector {current}")
                runs.append(current)
                active = None
            fields = {}
        elif line.startswith("INSTRUMENTATION_CODE: "):
            final.append(line.partition(": ")[2])
    require(not fields and not active and final == ["-1"] and sorted(runs) == sorted(assigned),
            "Incomplete instrumentation results")
    return runs


class SmokePeers(Peers):
    """Terminate the hard-coded benchmark URL behind the test proxy. No forwarding or external DNS."""

    def serve(self, sock, via, *, relayed=False):
        if via not in PORTS or destination(sock) != ("1.0.0.1", 443):
            self.record("denied", via=via)
            return
        sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
        with self.http.wrap_socket(sock, server_side=True) as stream:
            method, path, body = _request(stream)
            if method not in ("HEAD", "GET") or path != "/cdn-cgi/trace" or body:
                raise ValueError("Unexpected local protocol target")
            _respond(stream, b"ok\n", head=method == "HEAD")
            self.record("delivered", via=via, method=method)


def peer_config(destinations, certificate):
    # Static credentials match the instrumented test's private loopback listeners.
    leaf, key = certificate
    options = {
        "socks": dict(users=[dict(username="alice", password="secretpass")]),
        "shadowsocks": dict(network="tcp", method="aes-128-gcm", password="ss-secret-123"),
        "vmess": dict(users=[dict(uuid="b831381d-6324-4d53-ad4f-8cda48b30811")]),
        "trojan": dict(users=[dict(password="trojan-secret-123")],
                       tls=dict(enabled=True, certificate_path=str(leaf), key_path=str(key))),
    }
    return dict(log=dict(level="error"),
                inbounds=[dict(type=name, tag=name, listen=LOOPBACK, listen_port=port, **options[name])
                          for name, port in PORTS.items()],
                outbounds=[dict(type="socks", tag="test-" + name, server=LOOPBACK,
                                server_port=destinations[name], version="5") for name in PORTS],
                route=dict(rules=[dict(inbound=[name], action="route", outbound="test-" + name)
                                  for name in PORTS], final="test-socks"))


@contextmanager
def endpoints(d):
    from agent_tools.android_acceptance_freeze import PEER
    binary = Path(d.env["VPN_CONTROL_PARITY_SING_BOX"]).resolve(strict=True)
    require(digest(binary) == PEER, "Unqualified local protocol binary")
    with trusted(d) as certificate, SmokePeers(d.root, certificate) as peers:
        destinations = {name: peers.listen(name) for name in PORTS}
        config = peer_config(destinations, certificate)
        with local_process(d, "instrumentation-peer", [binary, "run", "-c", "stdin"],
                           PORTS.values(), json.dumps(config).encode()):
            yield peers


def _home_input(d, home):
    """WindowManager may name HOME while InputDispatcher still cannot focus it."""
    windows = re.findall(r"(?m)^\s*mCurrentFocus=Window\{([0-9a-f]+) u0 ([^ }\n]+)\}", d.shell("dumpsys", "window"))
    if len(windows) != 1 or not windows[0][1].startswith(home + "/"):
        return None
    name = " ".join(windows[0])
    entry = f"displayId=0, name='{name}'"
    data = [line.strip() for line in d.shell("dumpsys", "input").splitlines()]
    required = ("DispatchEnabled: true", "DispatchFrozen: false", "FocusedDisplayId: 0", "FocusRequests:")
    if any(data.count(line) != 1 for line in required):
        return None
    index = data.index("FocusRequests:")
    if index < 2 or index + 1 >= len(data):
        return None
    if data[index - 2:index] == ["FocusedWindows:", entry] and data[index + 1] == entry + " result='OK'":
        return "ready"
    if data[index - 1] == "FocusedWindows: <none>" and data[index + 1] == entry + " result='NOT_VISIBLE'":
        return "invisible"
    return None


def _after_cold_launch(d):
    """Recover a persistently invisible API 35 launcher once, before submitting any ordinary tests."""
    resolved = d.shell("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN",
                       "-c", "android.intent.category.HOME").splitlines()
    require(resolved and re.fullmatch(r"[\w.]+/[\w.$]+", resolved[-1]), "Cannot identify the test launcher")
    home = resolved[-1].partition("/")[0]
    invisible = 0

    def settled():
        nonlocal invisible
        state = _home_input(d, home)
        invisible = invisible + 1 if state == "invisible" else 0
        return state == "ready" or invisible >= 4

    try:
        d.wait(settled, timeout=10, interval=.5)
    except TimeoutError as error:
        raise TimeoutError("Launcher input focus did not settle after cold launch") from error
    if not invisible:
        return
    identity = d.verify_identity()
    require(d.shell("am", "get-current-user") == "0" and d.shell("locksettings", "get-disabled") == "true"
            and keyguard(d, showing=False) and "mWakefulness=Awake" in d.shell("dumpsys", "power")
            and _home_input(d, home) == "invisible", "Unsafe to cycle the test display after cold launch")
    write_once(d.root / "display-recovery-intent.json", dict(identity=identity, home=home))
    d.shell("input", "keyevent", "KEYCODE_SLEEP")
    try:
        d.wait(lambda: "mWakefulness=Asleep" in d.shell("dumpsys", "power"), timeout=10)
    finally:
        require(d.verify_identity() == identity, "Test display changed while asleep")
        d.shell("input", "keyevent", "KEYCODE_WAKEUP")
    try:
        d.wait(lambda: "mWakefulness=Awake" in d.shell("dumpsys", "power") and _home_input(d, home) == "ready",
               timeout=15)
    except TimeoutError as error:
        raise TimeoutError("Launcher still has no input focus after waking the test display") from error
    require(d.verify_identity() == identity and keyguard(d, showing=False)
            and d.shell("locksettings", "get-disabled") == "true", "Test display did not recover safely")
    write_once(d.root / "display-recovery-complete.json", dict(identity=identity, home=home))


def suite(d, group, selected, *options):
    if group == "ordinary" and d.api == 35:
        _after_cold_launch(d)
    classes = sorted({name.partition("#")[0] if name.partition("#")[0] != VISUAL.partition("#")[0]
                      else name for name in selected})
    args = ["am", "instrument", "-w", "-r", "-e", "class", ",".join(classes), *options,
            TEST + "/androidx.test.runner.AndroidJUnitRunner"]
    write_once(d.root / (group + "-intent.json"), dict(assigned=selected, arguments=args))
    output = d.shell(*args, timeout=1200)
    runs = completed(output, selected)
    write_once(d.root / (group + "-complete.json"), dict(passed=runs, skipped=[]))
    return runs


def installed(d, package, expected):
    path = d.shell("pm", "path", package).removeprefix("package:")
    require(re.fullmatch(r"/data/app/[A-Za-z0-9._~=/+-]+/base\.apk", path)
            and d.shell("sha256sum", path).split() == [expected, path], "Unexpected installed test package")


def signatures(d, files):
    tools = d.sdk / "build-tools/35.0.0"
    signers = set()
    proof = {}
    for package, path in files.items():
        before = digest(path)
        info = d.command([tools / "aapt", "dump", "badging", path]).stdout.decode()
        signed = d.command([tools / "apksigner", "verify", "--print-certs", path]).stdout.decode()
        fingerprints = re.findall(r"(?m)^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]{64})$", signed)
        require(len(fingerprints) == 1 and info.startswith(f"package: name='{package}' ")
                and (package == TEST or "application-debuggable" in info) and digest(path) == before,
                "Wrong instrumentation APK identity")
        signers.add(fingerprints[0])
        proof[package] = before
    require(len(signers) == 1, "Instrumentation APK signer mismatch")
    write_once(d.root / "signatures.json", dict(signerSha256=signers.pop(), files=proof))
    return proof


def stopped(d):
    d.verify_identity()
    status = d.json("status")
    require(status["ok"] and status["final"] and status["data"]["runtimeRunning"] is False
            and status["data"]["runtimeObservation"] == "stopped", "Runtime still active after instrumentation")
    require_terminal_operation_history(d.json("operations", "list"), status["controllerId"])
    os_idle(d.shell("ip", "link"), d.shell("dumpsys", "activity", "services", PACKAGE))


def run(d: Device, source: Path, artifacts: Path):
    """One-shot instrumentation. Any uncertain test or cleanup retains the original deployment for inspection."""
    groups = selectors(source)
    initial = d.verify_identity()
    idle_guest(d)
    require(not d.shell("pm", "list", "packages", PACKAGE), "Instrumentation requires an empty guest")
    files = {PACKAGE: artifacts / "debug.apk", TEST: artifacts / "test.apk"}
    proof = signatures(d, files)
    for package, path in files.items():
        require(d.adb_run("install", path, timeout=180).stdout.strip().endswith(b"Success"), "Install failed")
        installed(d, package, proof[package])
    require(not d.shell("pidof", PACKAGE, expect=(0, 1)), "Cold selector requires a fresh process")
    results = {"cold": suite(d, "cold", groups["cold"])}
    results["ordinary"] = suite(d, "ordinary", groups["ordinary"])
    stopped(d)
    require(d.shell("pm", "clear", "--user", "0", PACKAGE) == "Success", "Test reset failed")
    with endpoints(d) as peers:
        d.shell("cmd", "appops", "set", PACKAGE, "ACTIVATE_VPN", "allow")
        require(re.search(r"(?m)^ACTIVATE_VPN: allow(?:;|$)", d.shell("cmd", "appops", "get", PACKAGE, "ACTIVATE_VPN")),
                "Missing disposable VPN consent")
        results["vpn"] = suite(d, "vpn", groups["vpn"], "-e", "vpncontrol.fullVpn", "1",
                               "-e", "vpncontrol.ownerBypass", "1")
        stopped(d)
        d.shell("cmd", "appops", "set", PACKAGE, "ACTIVATE_VPN", "default")
        results["protocol"] = suite(d, "protocol", groups["protocol"], "-e", "vpncontrol.trojan.smoke", "1")
        require(all(peers.seen("delivered", via=protocol) for protocol in PORTS), "Missing benchmark response")
        stopped(d)
        d.stop_app()
    require(d.verify_identity() == initial, "Instrumentation guest changed")
    for package in (TEST, PACKAGE):
        installed(d, package, proof[package])
        require(d.adb_run("uninstall", package).stdout.strip() == b"Success", "Unconfirmed test cleanup")
    idle_guest(d)
    require(not d.shell("pm", "list", "packages", PACKAGE), "Unexpected product after cleanup")
    result = dict(identity=initial, signed=proof, passed=results, visual=groups["visual"], skipped=[])
    write_once(d.root / "instrumentation-complete.json", result)
    return result


def check_result(result, identity, frozen, groups):
    expected = {PACKAGE: frozen["artifacts"]["debug"]["sha256"], TEST: frozen["artifacts"]["test"]["sha256"]}
    require(result["identity"] == identity and result["signed"] == expected and result["skipped"] == []
            and result["visual"] == groups["visual"] == [VISUAL], "Unbound instrumentation result")
    require(set(result["passed"]) == set(groups) - {"visual"} and
            all(sorted(runs) == sorted(groups[key]) for key, runs in result["passed"].items()),
            "Incomplete instrumentation result")


def campaign(repo, build_id, role):
    """Use a dedicated guest. A partial attempt leaves its installation intent and raw output for inspection."""
    from agent_tools import android_acceptance_freeze as freeze, android_acceptance_guest as guest
    from agent_tools.android_acceptance_runner import first_install
    from scripts import android_parity_environment as environment
    from scripts.android_parity_reset import quiescent
    from scripts.android_parity_runtime_underlay import qualify_gateway

    require(role == "instrument-" + freeze.identifier(role.removeprefix("instrument-")), "Unexpected guest role")
    frozen = freeze.load(repo, build_id, published=True)
    cli, apk = guest.configure(repo, frozen)
    path = environment.role_path(guest.directory(repo), role)
    binding, _ = environment._files(path)
    ready = environment._read(path / "ready.json")
    prepared = environment._read(path / "prepared.json")
    require(binding == ready["binding"] and binding["operator"] == role and binding["root"] == str(path)
            and binding["secondaryOf"] is None and binding["sdk"] == frozen["tooling"]["sdk"]
            and prepared["cliSha256"] == digest(cli) and prepared["artifacts"] ==
            {slot + ".apk": frozen["artifacts"][slot]["sha256"] for slot in ("prior", "base", "target")},
            "Instrumentation guest does not belong to this build")
    environment._leases(binding)
    environment._reservation(path, binding)
    guest._heap(path, prepared, ready, frozen=frozen)
    d = Device.open(path, path / "instrumentation", cli, apk)
    environment._exclusive_transport(d, path, binding)
    qualify_gateway(d, prepared["identity"])
    write_once(d.root / "intent.json", dict(buildId=build_id, deployment=binding["deployment"],
               sourceSha=frozen["build"]["sourceSha"], manifestSha256=frozen["artifacts"]["manifest"]["sha256"]))
    write_once(path / "product-install-intent.json", dict(deployment=binding["deployment"], package=PACKAGE))
    result = run(d, repo, apk)
    check_result(result, prepared["identity"], frozen, selectors(repo))
    # Recheck the release-derived target after removing the test applications.
    installed_target = first_install(d)
    proof = quiescent(d)
    target = frozen["packages"]["target"]["sha256"]
    require(not proof["operations"] and proof["configurationRevision"] == 0 and
            installed_target["installedSha256"] == proof["installed"]["installedSha256"] == target,
            "Unconfirmed release-derived installation after instrumentation")
    write_once(d.root / "target.json", proof)
    freeze.store.verify_source(repo, frozen["build"])
    terminal = dict(deployment=binding["deployment"], bootId=d.boot, noPendingJobs=True, installedSha256=target,
                    buildId=build_id, resultSha256=digest(d.root / "instrumentation-complete.json"),
                    targetSha256=digest(d.root / "target.json"))
    write_once(path / "terminal.json", terminal)
    return dict(terminal, api=d.api, passed={name: len(rows) for name, rows in result["passed"].items()})


if __name__ == "__main__":
    import argparse
    import os

    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--role", required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(Path(__file__).resolve().parents[1], args.build_id, args.role)))
