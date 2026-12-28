"""Additional installed acceptance ONLY on a reserved, otherwise idle vpnfixture KVM.

Use a root-owned, read-only, SHA-256 verified source tree. Preserve
repository paths for scripts/linux_tui_*.py and the existing desktop
payload listed in scripts/integration/linux_acceptance_desktop_contract.py
(PAYLOAD, including agent_tools/windows_document_client.py). For the
update cases include scripts/integration/linux_acceptance_terminal_contract.py
PAYLOAD as well. Use Python 3.11+, keytool, openssl, curl, iproute2 and
the terminal dependencies in linux_tui_acceptance.py. GUI also needs
trayer. The reserved runtime VM needs getcap and noninteractive sudo
for setcap on the verified disposable copy of sing-box only.

On the fresh guest as vpnfixture, record the boot ID, installed package
and bundled sing-box hashes from the qualified package receipt. Start the
closed loopback fixture as a separate process in a fresh mode-0700 DIR.

    umask 077
    mkdir DIR
    python3 -IB scripts/integration/linux_acceptance_traffic.py --directory DIR serve

Keep its original PID and wait for ready.json. This serves only synthetic
subscription and TLS responses. Use the public launcher and a fresh
private evidence path on each invocation.

    python3 -EBs scripts/linux_tui_acceptance.py --tier guest --guest-case runtime \\
      --launcher /opt/vpn-control/bin/vpn-control --guest-boot-id BOOT_UUID \\
      --runtime-sha256 SHA256 --traffic-dir DIR --terminal pty --method all \\
      --evidence NEW_DIRECTORY

For each other case retain the same --launcher, --tier guest,
--guest-boot-id, --method all and a new --evidence. Replace the case,
terminal and runtime-specific options with the corresponding arguments below.

    --guest-case subscription --terminal pty --traffic-dir DIR
    --guest-case gui --terminal xterm --traffic-dir DIR
    --guest-case autostart --terminal pty
    --guest-case ssh-drop --terminal pty --traffic-dir DIR --session-port PORT \\
      --session-key PRIVATE_KEY --session-known-hosts PINNED_KNOWN_HOSTS

Repeat PTY cases with --terminal xterm and separate evidence when
exercising native mouse input. Optional --validation-url, --subscription-url and --location-file
must match the fixture. Pass --trust-store for an existing fixtureonly
PKCS12 trust store or install keytool on the guest. Stop the fixture by
creating DIR/stop and collect the original process exit and probe logs.
Do not start a new fixture over an unknown prior instance.

ssh-drop requires the guest's dedicated, pre-authorized vpnfixture
loopback SSH session at 127.0.0.1:PORT (PORT >= 1024). Both files must
be absolute, private and guest-user-owned. The driver never edits sshd
or login authorization. Autostart uses the fresh per-pass XDG directory.

The independent SSH routing test uses the C20 fixture in its own idle
Ubuntu 24.04 guest. In the retained C20 guest supervisor use the
qualified DesktopSession and linux_acceptance_ssh.Peer before launching
any owner. Keep peer.start() alive, set PEER to peer.root, run with
these arguments and finish with peer.guard() and peer.close() only
after a confirmed disconnected, closed controller.

    --guest-case ssh --terminal pty --traffic-dir PEER --ssh-host 192.0.2.2 \\
      --ssh-port 28722 --ssh-user vpnfixture --ssh-key PEER/profile \\
      --ssh-host-key-file PEER/host.pub --ssh-relay-port 28888 --trust-store PEER/trust.p12

Preserve the original guest, evidence and fixture on an uncertain
runtime or controller outcome. Never publish private state or raw logs.
For update/installation see linux_tui_install.py.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import uuid

from linux_tui_input import prefix, visible
from linux_tui_scenarios import (add_location, back_home, choose, committed, import_key, location, select_saved,
                                 settings, subscribe, use_source)
from linux_tui_terminal import Pty, RETURNED, Terminal, need

SCRIPTS = Path(__file__).resolve().parent
INTEGRATION = SCRIPTS / "integration"
AGENT_TOOLS = SCRIPTS.parent / "agent_tools"
TRAFFIC = INTEGRATION / "linux_acceptance_traffic.py"
CASES = ("runtime", "gui", "subscription", "ssh", "ssh-drop", "autostart", "update", "install")
PUBLIC = Path("/opt/vpn-control/bin/vpn-control")


def arguments(parser):
    group = parser.add_argument_group("reserved disposable guest only")
    group.add_argument("--guest-case", choices=CASES)
    for key in ("guest-boot-id", "runtime-sha256", "subscription-url", "validation-url", "ssh-host", "ssh-user",
                "target-version", "target-sha256"):
        group.add_argument("--" + key)
    for key in ("location-file", "traffic-dir", "ssh-key", "ssh-host-key-file", "session-key", "session-known-hosts",
                "trust-store", "update-stage"):
        group.add_argument("--" + key, type=Path)
    for key in ("session-port", "ssh-port", "ssh-relay-port"):
        group.add_argument("--" + key, type=int)
    group.add_argument("--allow-install", action="store_true")


def validate_options(args):
    if args.tier != "guest":
        need(not args.guest_case and not args.allow_install, "Guest actions require --tier guest")
        return
    case = args.guest_case
    need(case in CASES and args.guest_boot_id and args.evidence and not args.cases,
         "Guest runs require one case, boot ID and fresh evidence path")
    need(args.allow_install == (case == "install"), "Installation requires a separate explicit invocation")
    if case == "install":
        need(args.method != "all" and args.terminal == "pty", "Installation is one-shot in a single private PTY")
    if case in ("update", "install"):
        need(args.update_stage and args.target_version and re.fullmatch("[a-f0-9]{64}", args.target_sha256 or ""),
             "Bind the prepared update stage and target version/asset digest")
    elif case != "autostart":
        need(args.traffic_dir, "Missing private traffic fixture")
    if case == "runtime":
        need(re.fullmatch("[a-f0-9]{64}", args.runtime_sha256 or ""), "Missing qualified sing-box digest")
    if case == "gui":
        need(args.terminal == "xterm", "GUI acceptance requires isolated xterm")
    if case == "ssh-drop":
        need(args.session_port and 1024 <= args.session_port <= 65535 and args.session_key and args.session_known_hosts,
             "Missing loopback session fixture")
    if case == "ssh":
        need(args.ssh_key and args.ssh_host_key_file and args.ssh_host == "192.0.2.2" and
             args.ssh_port == 28722 and args.ssh_relay_port == 28888 and args.ssh_user == "vpnfixture",
             "Expected the dedicated C20 SSH routing fixture")


def util(*args):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL, timeout=30)


def admit(launcher, boot_id):
    need(str(uuid.UUID(boot_id)) == boot_id == Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
         "Guest boot identity changed")
    need(os.geteuid() == os.getuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == "vpnfixture",
         "Requires the unprivileged disposable fixture account")
    need(util("/usr/bin/systemd-detect-virt", "--vm").strip() == b"kvm", "Expected an isolated KVM guest")
    need(launcher.resolve() == PUBLIC, "Expected installed public launcher")
    for path in (PUBLIC, *PUBLIC.parents):
        info = path.lstat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, "Untrusted installed launcher")
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = path.read_text().strip()
        except (FileNotFoundError, ProcessLookupError):
            continue
        need(name not in ("sing-box", "vpn-control", "trayer"), "Existing guest runtime or desktop")
    need(not util("ip", "-o", "link", "show", "type", "tun").strip(), "Existing tunnel")


def fixture_args(args):
    """Reject URL overrides or arbitrary profile content before any owner launch."""
    validation = "https://198.51.100.42:28443/traffic"
    source = "https://127.0.0.1:28444/sub"
    profile = "socks://127.0.0.1:28081#A"
    need(args.validation_url in (None, validation) and args.subscription_url in (None, source),
         "Only the dedicated closed test service is accepted")
    if args.location_file:
        need(args.location_file.is_file() and args.location_file.stat().st_size < 1024
             and args.location_file.read_text().strip() == profile, "Unexpected fixture location")
    return validation, source, profile


def traffic_setup(ws, args):
    root = args.traffic_dir
    validation, source, profile = fixture_args(args)
    need(root.is_absolute() and root.resolve(strict=True) == root and root.stat().st_uid == os.getuid()
         and not root.stat().st_mode & 0o077 and not (root / "stop").exists(), "Untrusted traffic directory")
    info = json.loads((root / "ready.json").read_bytes())
    if args.guest_case != "ssh":
        process = Path("/proc") / str(int(info["pid"]))
        started = (process / "stat").read_text().rsplit(")", 1)[1].split()[19]
        need(info["boot"] == args.guest_boot_id and int(started) == int(info["start"])
             and process.stat().st_uid == os.getuid() and info["socks"] == {"A": 28081, "B": 28082, "slow": 28083}
             and info["url"] == validation and info["subscription"] == source, "Closed traffic service changed")
        probe(ws, root, "self")
    trust = args.trust_store
    if not trust:
        trust = ws.root / "trust.p12"
        subprocess.run(["keytool", "-importcert", "-noprompt", "-alias", "traffic", "-file", root / "traffic.crt",
                        "-keystore", trust, "-storetype", "PKCS12", "-storepass:env", "FIXTURE_PUBLIC_STORE_PASSWORD"],
                       env={**ws.env, "FIXTURE_PUBLIC_STORE_PASSWORD": "fixtureonly"},
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=30)
    need(trust.is_file() and not trust.is_symlink() and '"' not in str(trust), "Missing guest trust store")
    ws.env["JAVA_TOOL_OPTIONS"] += (f' -Djavax.net.ssl.trustStore="{trust.resolve()}"'
                                    ' -Djavax.net.ssl.trustStorePassword=fixtureonly')
    return validation, source, profile


def probe(ws, root, mode):
    output = util(sys.executable, "-IB", TRAFFIC, "--directory", root, mode, "A", ws.state)
    observed, via, token = output.decode("ascii").split()
    need((observed, via) == (mode, "A") and re.fullmatch("[a-f0-9]{32}", token), "Missing traffic result")
    return token


def validate_traffic(samples, arrivals):
    need(len(samples) >= 3, "Too few traffic witnesses")
    seen = set()
    previous = None
    for start, end, token in samples:
        path = "/traffic/" + token
        matches = [a for a in arrivals if a.get("path") == path]
        need(len(matches) == 1, "Missing or duplicated traffic token")
        row, = matches
        need(re.fullmatch(r"[a-f0-9]{32}", token) and token not in seen
             and (previous is None or 0 <= start - previous < 3_000_000_000)
             and row.get("via") == "A" and row.get("host") == "198.51.100.42" and row.get("port") == 28443
             and row.get("method") == "GET" and start <= row["t"] <= end and end - start < 5_000_000_000
             and row["sha256"] == hashlib.sha256(f"vpn-control-A {path}\n".encode()).hexdigest(),
             "Lost or misrouted traffic during client transition")
        previous = start
        seen.add(token)


@contextmanager
def continuous(ws, root, mode):
    stop = threading.Event()
    witnesses, failures = [], []
    arrivals = root / "traffic.jsonl"
    offset = arrivals.stat().st_size

    def sample():
        start = time.time_ns()
        token = probe(ws, root, mode)
        witnesses.append((start, time.time_ns(), token))

    def measure():
        try:
            while not stop.is_set():
                sample()
                stop.wait(0.25)
        except Exception as error:
            failures.append(error)

    sample()
    worker = threading.Thread(target=measure, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=35)
        need(not worker.is_alive() and not failures, "Interrupted live traffic monitor")
        sample()
        with arrivals.open("rb") as stream:
            stream.seek(offset)
            records = [json.loads(line) for line in stream]
        ws.record("traffic", mode=mode, witnesses=witnesses)
        validate_traffic(witnesses, records)


def active(ws, mode):
    result = ws.data("status")
    need(result["runtimeRunning"] is True and result["activeMode"] == mode
         and result["activeLocationId"] and result["runtimeId"], "Runtime did not activate the requested mode")
    return result


def connected(f):
    return f.has("Completed") and f.find("Disconnect") and f.has("● Connected")


def disconnect(ws, p):
    p.act("Disconnect", lambda f: f.has("Completed") and f.find("Connect") and f.has("Disconnected"), timeout=90)
    ws.disconnected()


def prepare(ws, p, validation, link):
    (ws.files / "settings.json").write_text(json.dumps(
        {"mode": "proxy-only", "validation.test-url": validation, "refresh.policy": "off"}))
    settings(p)
    p.act("Import settings", visible("settings.json"))
    p.act("settings.json", visible("Confirm"))
    p.act("Confirm", lambda f: committed(f) and f.find("VPN / Proxy Mode · Proxy-only mode"))
    back_home(p)
    p.tab(2)
    select_saved(p)
    p.tab(3)
    add_location(p, link, "A")
    p.act(location("A"), visible("Select this location"))
    p.act("Select this location", lambda f: f.selected(location("A")) and committed(f))
    p.tab(1)
    ws.disconnected()


def live_statistics(ws, p, current, previous_starts=0):
    """Correlate the displayed session with the pinned CLI and its actual typed start event."""
    p.tab(4)
    stats = ws.data("stats")
    started = stats["startedAtEpochMillis"]
    starts, stops = stats["successfulStarts"], stats["successfulStops"]
    need(stats["running"] is True and started == current["runtimeStartedAt"] and started > 0
         and stats["stoppedAtEpochMillis"] is None and stats["elapsedMillis"] >= 0
         and starts > previous_starts and starts >= 2 and stops >= 1, "Wrong running session statistics")
    mode = current["activeMode"]
    wire, display = {"proxy-only": ("PROXY_ONLY", "Proxy"), "vpn": ("VPN", "VPN")}[mode]
    logs = ws.data("logs", "--limit", "20")
    events = [row for row in logs["entries"] if row["createdAtEpochMillis"] >= started
              and row.get("status", {}).get("key") == "CONNECTION_STARTED_ON_TARGET"]
    need(not logs["gap"] and len(events) == 1, "Missing or ambiguous live start event")
    event = events[0]
    args = event["status"]["args"]
    need(len(args) == 2 and args[0] == wire and args[1], "Wrong start event for active mode")

    def stamp(millis):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(millis / 1000))

    summary = f"Successful starts: {starts} • Successful stops: {stops}"
    log = f'{stamp(event["createdAtEpochMillis"])} {display} started on {args[1]}'

    def seconds(frame):
        lines = [span.label for span in frame.spans if not span.control]
        if (f"Started: {stamp(started)}" not in lines or summary not in lines or "Connection Log" not in lines
                or log not in lines[lines.index("Connection Log") + 1:]):
            return -1
        for line in lines:
            match = re.fullmatch(r"Running for (\d{2,}):([0-5]\d):([0-5]\d)", line)
            if match:
                h, m, s = map(int, match.groups())
                return (h * 60 + m) * 60 + s
        return -1

    p.wait(lambda frame: seconds(frame) >= stats["elapsedMillis"] // 1000)
    first = seconds(p.frame)
    p.wait(lambda frame: seconds(frame) > first)
    ws.record("live-statistics", mode=mode, starts=starts, stops=stops, first=first, last=seconds(p.frame))
    return starts


def runtime(ws, args, validation, source, link):
    # Reuse the repository's verified runtime extraction and scoped
    # capability grant. An uncertain or active runtime is never torn down.
    sys.path.extend((str(INTEGRATION), str(AGENT_TOOLS)))
    from linux_acceptance_tray import grant

    session = SimpleNamespace(work=ws.state, request={"runtimeSha256": args.runtime_sha256}, util=util)
    grant(session)
    with ws.client() as p:
        prepare(ws, p, validation, link)
        p.tab(3)
        before = p.frame.find(location("A")).label
        p.act(location("A"), visible("Recheck this location"))
        p.act("Recheck this location", "Completed", timeout=90)
        p.close(lambda f: f.selected(location("A")) and f.find(location("A")).label != before)
        p.tab(1)
        ws.disconnected()
        p.act("Find Best Location", connected, timeout=180)
        winner = active(ws, "proxy-only")
        need(winner["selectedLocationId"] == winner["activeLocationId"], "Find Best did not commit the winner")
        probe(ws, args.traffic_dir, "proxy")
        disconnect(ws, p)
        p.act("Connect", connected, timeout=90)
        prior = active(ws, "proxy-only")
        with continuous(ws, args.traffic_dir, "proxy"):
            with ws.client() as second:
                starts = live_statistics(ws, second, prior)
                second.detached()
                second.verify()
            p.detached()
            p.verify()
    with ws.client() as p:
        current = active(ws, "proxy-only")
        need(current["runtimeId"] == prior["runtimeId"], "Detachment replaced the runtime")
        settings(p)
        choose(p, "VPN / Proxy Mode", "VPN Mode")
        p.act("Save", committed)
        p.close("Restart the connection to apply saved changes.", "Back")
        pending = active(ws, "proxy-only")
        need(pending["runtimeId"] == prior["runtimeId"] and pending["restartRequired"]
             and pending["configuredMode"] == "vpn", "Pending mode applied early")
        p.act("Restart Now", lambda f: connected(f) and not f.has("Restart the connection"), timeout=120)
        changed = active(ws, "vpn")
        need(changed["runtimeId"] != prior["runtimeId"] and not changed["restartRequired"], "Restart ineffective")
        with continuous(ws, args.traffic_dir, "vpn"):
            live_statistics(ws, p, changed, starts)
            p.tab(1)
            with ws.client() as other:
                other.tab(2)
                other.detached()
                other.verify()
        need(active(ws, "vpn")["runtimeId"] == changed["runtimeId"], "Second client changed the tunnel")
        disconnect(ws, p)
        p.detached()
        p.verify()
    ws.shutdown()
    grant(session, remove=True)
    need(not util("ip", "-o", "link", "show", "type", "tun").strip(), "Residual tunnel after disconnect")


def verify_refresh(ws, seen, targets, witnesses, digest):
    count = len(targets)
    need(len(witnesses) == count, f"Expected {count} subscription requests, observed {len(witnesses)}")
    need(all(row["sha"] == digest and row["via"] == "local" and row["path"] == "/sub" for row in witnesses),
         "Wrong closed-source fetch response")
    jobs = [job for job in ws.data("operations", "list")["operations"]
            if job["operation"] == "subscriptions.refresh" and job["id"] not in seen]
    need(len(jobs) == 1, "Expected exactly one new subscription refresh")
    job = jobs[0]
    need(job["final"] is True and job["phase"] == "succeeded" and job["code"] == "OK"
         and job["completedUnits"] == job["totalUnits"] == count, "Wrong refresh completion or progress")
    result = ws.cli("operations", "status", job["id"])
    sources = result["data"]["sources"]
    need(result["operationId"] == job["id"] and result["data"]["code"] == "OK"
         and len(sources) == count and {item["id"] for item in sources} == targets
         and all(item["ok"] is True and item["locationCount"] == 2 and item["failureReason"] is None
                 for item in sources), "Wrong subscription refresh targets or outcomes")
    seen.add(job["id"])


def subscription(ws, args, validation, source, link):
    from linux_tui_scenarios import configuration, private_file

    log = args.traffic_dir / "subscription.jsonl"
    with ws.client() as p:
        p.tab(2)
        # Fragments distinguish the persisted sources without changing the one HTTPS request target.
        subscribe(p, source, "Local")
        subscribe(p, source + "#mirror", "Mirror")
        rows = ws.data("subscriptions", "list")["subscriptions"]
        ids = {row["name"]: row["id"] for row in rows}
        need(len(rows) == len(set(ids.values())) == 2 and set(ids) == {"Local", "Mirror"}
             and all(row["cachedLocations"] == 0 for row in rows), "Expected two independent empty sources")
        use_source(p, "Local")
        seen = set()
        digest = hashlib.sha256((args.traffic_dir / "subscription").read_bytes()).hexdigest()
        for kind, action, targets in (("one", "Refresh subscription", {ids["Mirror"]}),
                                      ("active", "Refresh Active", {ids["Local"]}),
                                      ("all", "Refresh All", set(ids.values()))):
            if kind == "one":
                p.act(prefix("Mirror ·"), visible(action))
            offset = log.stat().st_size if log.is_file() else 0
            p.act(action, committed, timeout=90)
            if kind == "one":
                # Completion can precede the new count. A late repaint of the
                # focused Mirror row would look like a response to the next Tab.
                p.close(lambda f: f.find("Refresh All") and f.find("Mirror · Locations: 2"))
            with log.open("rb") as stream:
                stream.seek(offset)
                witnesses = [json.loads(line) for line in stream]
            verify_refresh(ws, seen, targets, witnesses, digest)
            rows = ws.data("subscriptions", "list")["subscriptions"]
            need(len(rows) == 2 and {row["id"]: row["cachedLocations"] for row in rows} ==
                 {ids["Mirror"]: 2, ids["Local"]: 0 if kind == "one" else 2}, "Wrong per-source cache")
            need(ws.data("source", "show")["subscriptionId"] == ids["Local"], "Refresh switched source")
            ws.record("subscription-refresh", scope=kind, requests=len(witnesses), locations=2 * len(targets))
        # Both endpoints serve identical links. Keep one fixture for the unambiguous row actions below.
        p.act(prefix("Mirror ·"), visible("Delete subscription"))
        p.act("Delete subscription", visible("Confirm"))
        p.act("Confirm", lambda f: committed(f) and not f.find(prefix("Mirror ·")))
        need([item["name"] for item in ws.data("locations", "list")["locations"]] == ["A", "B"],
             "Subscription refresh did not commit the supplied locations")
        p.tab(3)
        need(p.frame.find("Export · QR") and not any(p.frame.find(label) for label in
             ("Add Location", "Import · File", "Import · QR")), "Wrong read-only subscription actions")
        before = ws.cli("source", "show")
        p.act("Export · JSON", "File name")
        p.act("Save", committed)
        oracle = ws.files / "CLI subscription.json"
        ws.cli("locations", "export", "--output", str(oracle))
        need(configuration(private_file(ws.files / "locations.json")) == configuration(private_file(oracle)),
             "Subscription export differed from the CLI")
        after = ws.cli("source", "show")
        need(before["configurationRevision"] == after["configurationRevision"] and before["data"] == after["data"],
             "Export changed subscription selection or configuration")
        p.act(location("A"), visible("Show private data"))
        need(not p.frame.find("Delete location") and not p.frame.find("Edit location"), "Subscription editable")
        p.act("Show private data", lambda f: f.has("28081") and not f.find("Select this location"))
        p.close(visible("Show private data"))
        p.act("Select this location", lambda f: f.selected(location("A")))
        p.detached()
        p.verify()


def autostart(ws):
    path = Path(ws.env["XDG_CONFIG_HOME"]) / "autostart/vpn-control.desktop"
    need(not path.exists(), "Unexpected initial autostart state")
    with ws.client() as user:
        settings(user)
        for expected in (True, False):
            user.act("Start on Login", lambda f: f.selected("Start on Login") == expected and committed(f))
            need(ws.data("settings", "show", "autostart")["autostart"] is expected and path.is_file() == expected,
                 "Autostart did not apply to this isolated user")
            if expected:
                text = path.read_text()
                need("Exec=" in text and "--autostart" in text and "--state-dir" in text
                     and str(ws.state) in text, "Unbound login command")
        user.detached()
        user.verify()


def wait_window(ws, app, tray, pilot, visible):
    """Wait for the requested window state and a stable handoff to the terminal."""
    term = pilot.tty.driver
    until = time.monotonic() + 30
    since = window = None
    while True:
        need(app.poll() is None and tray.poll() is None and term.process.poll() is None,
             "Lost GUI, tray or terminal during visibility change")
        need(time.monotonic() < until, "Unconfirmed GUI visibility or terminal focus")
        check = subprocess.run(["xdotool", "search", "--onlyvisible", "--all", "--pid", str(app.pid),
                                "--name", "^VPN Control"], env=ws.env, capture_output=True, timeout=5)
        current = check.stdout.strip()
        matched = (check.returncode == 0 and current.isdigit() if visible
                   else check.returncode == 1 and not check.stdout)
        if not matched or check.stderr or not (ws.state / "frontend.port").is_file():
            window = since = None
        elif current != window or term.xdo("getwindowfocus") != term.window:
            # Compose can request focus after the X window first becomes
            # visible and again after Show. Only repeat focus, never input.
            term.focus()
            window, since = current, None
        elif since is None:
            since = time.monotonic()
        elif time.monotonic() - since >= 0.75:
            # Include a full 500 ms AWT tray visibility check before Hide.
            return
        time.sleep(0.1)


def gui(ws, args, validation, source, link):
    ws.env.update(VPN_CONTROL_LINUX_TRAY_BACKEND="awt", SKIKO_RENDER_API="SOFTWARE")
    with (ws.root / "desktop.log").open("xb") as log:
        def start(command):
            return subprocess.Popen(command, env=ws.env, cwd=ws.files,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        tray = start(["trayer", "--edge", "top", "--widthtype", "request", "--height", "25"])
        app = running = None
        try:
            with ws.client() as p:
                prepare(ws, p, validation, link)
                p.act("Connect", connected, timeout=90)
                running = active(ws, "proxy-only")
                with continuous(ws, args.traffic_dir, "proxy"):
                    app = start(ws.command)
                    ws.record("gui-launched", pid=app.pid)
                    wait_window(ws, app, tray, p, True)
                    for show in (False, True):
                        label = "Show window" if show else "Hide window"
                        p.act("Actions", visible(label), shortcut="ctrl+p")
                        p.act(label, "Completed", timeout=30)
                        wait_window(ws, app, tray, p, show)
                    p.detached()
                    p.verify()
                    with ws.client() as other:
                        need(active(ws, "proxy-only")["runtimeId"] == running["runtimeId"], "GUI replaced runtime")
                        other.tab(4)
                        other.tab(1)
                        other.detached()
                        other.verify()
                running = None  # Never attempt recovery across a disconnect request.
                with ws.client() as last:
                    disconnect(ws, last)
                    last.detached()
                    last.verify()
            ws.shutdown()
            need(app.wait(timeout=30) == 0, "GUI failed to exit after explicit shutdown")
        except Exception:
            # The terminal saved the failing frame. Preserve the failure and
            # close only a positively identified guest proxy before tray teardown.
            if app is not None and running is not None:
                ws.shutdown(failed_proxy=running)
                app.wait(timeout=30)
            raise
        finally:
            tray.terminate()
            tray.wait(timeout=10)


def ssh(ws, args, validation, source, link):
    root = args.traffic_dir
    need(args.ssh_key.resolve(strict=True) == root / "profile"
         and args.ssh_host_key_file.resolve(strict=True) == root / "host.pub"
         and root.name == "ssh" and root.parent.name == ".desktop-state",
         "Unexpected SSH fixture inputs")
    host_key = " ".join(args.ssh_host_key_file.read_text().split()[:2])
    with ws.client() as p:
        prepare(ws, p, validation, link)
        settings(p)
        key = ws.files / "peer"
        shutil.copyfile(args.ssh_key, key)
        try:
            import_key(ws, p, key)
        finally:
            key.unlink()
        config = {"ssh.port": args.ssh_port, "ssh.relay-port": args.ssh_relay_port}
        (ws.files / "ports.json").write_text(json.dumps(config))
        p.act("Import settings", visible("ports.json"))
        p.act("ports.json", visible("Confirm"))
        p.act("Confirm", committed)
        p.act(prefix("SSH Routing ·"), "Route connections through SSH")
        p.text("SSH host", args.ssh_host)
        p.text("SSH user", args.ssh_user)
        p.text("Pinned SSH host key", host_key, secret=True)
        p.act("Route connections through SSH", lambda f: f.selected("Route connections through SSH"))
        p.act("Save", committed)
        configured = ws.data("settings", "show")
        expected = {**config, "ssh.host": args.ssh_host, "ssh.user": args.ssh_user,
                    "ssh.host-keys": [host_key], "ssh.enabled": True}
        need(all(configured[k] == value for k, value in expected.items()), "Wrong SSH endpoint or pin")
        back_home(p)
        p.act("Connect", connected, timeout=90)
        active(ws, "proxy-only")
        config, = (ws.state / "runtime").glob("candidate-*/config.json")
        out = {entry["tag"]: entry for entry in json.loads(config.read_bytes())["outbounds"]}
        endpoint, relay = "vpn-control-home-ssh", "vpn-control-home-egress"
        need(out["proxy"]["detour"] == relay and out[relay]["detour"] == endpoint
             and out[endpoint]["type"] == "ssh" and out[endpoint]["server"] == args.ssh_host
             and out[endpoint]["server_port"] == args.ssh_port, "SSH chain not active")
        probe(ws, root, "proxy")
        disconnect(ws, p)
        p.detached()
        p.verify()


def ssh_drop(ws, args, validation, source, link):
    # A second client crosses a real, pinned loopback SSH transport. Only
    # that transport's owned child may receive the hangup.
    for path in (args.session_key, args.session_known_hosts):
        need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
             and path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077, "Session input not private")
    client = ["/usr/bin/ssh", "-F", "/dev/null", "-tt", "-p", str(args.session_port),
              "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oIdentitiesOnly=yes",
              "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oConnectTimeout=10",
              "-oUserKnownHostsFile=" + str(args.session_known_hosts), "-oGlobalKnownHostsFile=/dev/null",
              "-i", str(args.session_key), "vpnfixture@127.0.0.1", shlex.join([*ws.command, "tui"])]
    with ws.client() as p:
        prepare(ws, p, validation, link)
        p.act("Connect", connected, timeout=90)
        previous = active(ws, "proxy-only")
        with continuous(ws, args.traffic_dir, "proxy"):
            with Terminal(Pty, client, ws.files, ws.env, ws.root / "ssh-client") as tty:
                tty.start(lambda f: f.find("Disconnect") and f.has("● Connected"))
                pid = int((tty.directory / "app").read_text())
                fd = os.pidfd_open(pid)
                try:
                    need(os.getsid(pid) == tty.driver.process.pid
                         and Path(f"/proc/{pid}/exe").samefile("/usr/bin/ssh"), "Not the owned SSH transport")
                    ws.record("ssh-disconnect", pid=pid)
                    signal.pidfd_send_signal(fd, signal.SIGHUP)
                finally:
                    os.close(fd)
                deadline = time.monotonic() + 20
                while not (returned := RETURNED.search(tty.screen.tail)):
                    need(time.monotonic() < deadline, "SSH transport did not disconnect")
                    tty.pump(0.1)
                status = int(returned[1])
                need(status in (129, 255), "Unexpected SSH hangup")
                # The remote client cannot write mode transitions over
                # the broken transport. Check the local SSH shell and tty.
                tty.finish(status, check_modes=False)
            p.tab(4)
            p.tab(1)
            need(active(ws, "proxy-only")["runtimeId"] == previous["runtimeId"], "SSH detach interrupted runtime")
        disconnect(ws, p)
        p.detached()
        p.verify()


def scenario(args):
    def run(ws):
        admit(Path(ws.command[0]), args.guest_boot_id)
        ws.installed_guest = True
        ws.record("guest", boot=args.guest_boot_id, case=args.guest_case)
        if args.guest_case == "autostart":
            autostart(ws)
        elif args.guest_case in ("update", "install"):
            from linux_tui_install import update
            update(ws, args)
        else:
            flow = {"gui": gui, "runtime": runtime, "subscription": subscription, "ssh": ssh, "ssh-drop": ssh_drop}
            flow[args.guest_case](ws, args, *traffic_setup(ws, args))

    run.__name__ = args.guest_case
    return run
