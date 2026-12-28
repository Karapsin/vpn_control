"""Synthetic fixtures only. No target, device, launcher, command or network is used."""
from collections import Counter
import copy
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shlex
import tarfile
import tempfile
import sys
import unittest
import uuid

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("Private receipt checks require POSIX ownership and no-follow descriptors")

if __package__:
    from .integration import linux_tui_live_evidence as live
else:
    from integration import linux_tui_live_evidence as live


# Independent fixture expectations. Changes to the reader cannot change the producer.
CASES = {"autostart": ("autostart",), "live": ("subscription", "gui", "runtime")}
MODULES = ("acceptance", "guest", "input", "install", "scenarios", "terminal", "xterm")
BIN = "/opt/vpn-control/bin/vpn-control"
STATE = "TUI Москва/"
DOCS = "Files 東京/"
URL = "https://198.51.100.42:28443/traffic"
SUB = "https://127.0.0.1:28444/sub"
BODY = b"socks://127.0.0.1:28081#A\nsocks://127.0.0.1:28082#B\n"
OTHER_ID = str(uuid.UUID(int=42, version=4))
ENTER = b"\033[?1049h\033[?25l\033[?7l\033[?2004h\033[?1000h\033[?1006h"
LEAVE = b"\033[?1000l\033[?1006l\033[?2004l\033[?7h\033[0m\033[?25h\033[?1049l"
SHELL = b"\r\nSHELL_READY=0\r\ntty7\r\nSHELL_OK\r\n\nScript done on "
# Inert text in the recorder header, never passed to a shell.
HEADER = r"""
d=$1
shift
stty -g > "$d/before" || exit 95
stty size > "$d/size" || exit 96
sh -c 'echo "$$" > "$0/app"; exec "$@"' "$d" "$@"
rc=$?
stty -g > "$d/after" || exit 97
printf '\nSHELL_READY=%s\n' "$rc"
IFS= read -r response && [ "$response" = tty7 ] || exit 98
printf 'SHELL_OK\n'
exit "$rc"
"""


def layout(part):
    for case in CASES[part]:
        for endpoint in (("xterm",) if case == "gui" else ("pty", "xterm")):
            root = f"case-{case}-{endpoint}/"
            for method in ("keyboard", "mixed", "mouse"):
                yield root, root + f"{endpoint}-{method}-{case}/", case, endpoint, method


def digest(body):
    return hashlib.sha256(body).hexdigest()


def raw(value):
    return json.dumps(value, separators=(",", ":")).encode()


def rows(events):
    return b"".join(raw(e) + b"\n" for e in events)


def stamp(ns):
    return datetime.fromtimestamp(ns // 10**9, timezone.utc).isoformat(" ")


class Sample:
    """One deterministic boot, two sealed projections and 21 ordered cases."""

    def uid(self):
        self.counter += 1
        return str(uuid.UUID(int=self.counter, version=4))

    def put(self, suffix, data):
        self.files[self.prefix + suffix] = data if type(data) is bytes else raw(data)

    def event(self, event, **data):
        self.time += 20_000_000
        self.events.append(dict(event=event, time=self.time, **data))

    def opened(self):
        self.clients += 1
        self.pid += 10
        client = "tty-" + str(self.clients)
        self.event("open", client=client, pid=self.pid)
        self.active.append([client, self.time, Counter(), [], self.pid])
        self.event("attached", client=client, controller=self.owner)

    def act(self, *targets):
        hot = {"1 Main": "1", "2 Profile": "2", "3 Locations": "3", "4 Stats": "4",
               "Exit": "q", "Actions": "ctrl+p", "Close": "Escape", "Back": "Escape"}
        for label in targets:
            counts, paints = self.active[-1][2:4]
            target = label
            if label == "1 A":
                target = str(re.compile(r"^\d+ A(?: ·|$)"))
            if label.endswith((" ·", " ‹")):
                target = str(re.compile("^" + re.escape(label) + r"(?:\s|$)"))
            self.event("action", target=target)
            paints.append(f"\033[10;3H[ {label} ]")
            if self.method == "keyboard" or self.method == "mixed" and len(paints) % 2:
                counts["keys"] += 1
                self.event("key", key=hot.get(label, "Return"))
            else:
                counts["mouse"] += 1
                self.event("mouse", point=[4, 10], button=1, repeat=1)

    def text(self, field):
        self.event("text", field=field, private=field != "Optional custom name")
        self.active[-1][2]["text"] += 1

    def restored(self):
        self.event("restored", client=self.active.pop()[0])

    def exit(self, nested=False):
        self.act("Exit")
        name, start, counts, paints, pid, *timers = self.active[-1]
        self.event("input-counts", **counts)
        prefix = name + "/"
        mode = (b"4500" if self.xterm else b"500") + b":5:bf:8a3b" + b":0" * 32 + b"\n"
        self.put(prefix + "after", mode)
        self.put(prefix + "before", mode)
        self.put(prefix + "size", b"38 120\n")
        self.put(prefix + "app", f"{pid + 2}\n".encode())
        if self.xterm:
            self.put(prefix + "recorder", f"{pid + 1}\n".encode())
            home = "/home/vpnfixture/" + self.prefix
            tty = home + name
            header = (f'Script started on {stamp(start)} [COMMAND="echo "$PPID" > {tty}/recorder'
                      f"{self.shell} sh {tty} /opt/vpn-control/bin/vpn-control --state-dir '{home}TUI Москва' tui"
                      '" TERM="xterm" TTY="/dev/pts/1" COLUMNS="120" LINES="38"]\n'
                      f'Picked up JAVA_TOOL_OPTIONS: -Duser.home="{home}home"\r\n')
            body = "\033[1;1HVPN Control"
            if self.prefix.endswith("-autostart/"):
                paints[1:3] = [f"\033[10;3H[ {icon} Start on Login ]" for icon in ("☐", "☑", "☐")]
            if self.prefix.endswith(("-gui/", "-runtime/")):
                body += "\033[3;3H● Connected"
                if self.prefix.endswith("-runtime/") and name == "tty-3":
                    body += "\033[4;3HRestart the connection to apply saved changes.\033[3;3H● Connected"
            body += "".join(paints) + "\033[0m\033[1;1H" + "".join(timers)
            tail = stamp(self.time) + ' [COMMAND_EXIT_CODE="0"]\n'
            self.put(prefix + "output.ansi", header.encode() + ENTER + body.encode() + LEAVE + SHELL + tail.encode())
        if not nested:
            self.restored()

    def cli(self, revision, *cmd, operation=None):
        request = self.uid()
        self.event("cli", command=["--json", "--controller-id", self.owner, *cmd], status=0,
                   stdoutSha256=digest(request.encode()), stderrSha256=digest(b""))
        self.event("reply", controllerId=self.owner, requestId=request, configurationRevision=revision,
                   operationId=operation, code="OK", final=True)

    def log(self, name):
        self.logs.append(dict(created_at_epoch_millis=self.time // 10**6, message="vpn-control-status:v1:" + name))

    def arrival(self, start, path):
        self.arrivals.append(dict(t=start, path=path, host="198.51.100.42", port=28443, via="A", method="GET",
                                  sha256=hashlib.sha256(f"vpn-control-A {path}\n".encode()).hexdigest()))

    def probe(self, mode, start):
        token = self.uid().replace("-", "")
        self.arrival(start + 2, "/traffic/" + token)
        self.probes.append(dict(started=start + 1, t=start + 3, token=token, mode=mode,
                                via="A", rc=0, success=True, err=""))
        return [start, start + 4, token]

    def continuous(self, mode, start):
        samples = [self.probe(mode, begin) for begin in (start + 1, start + 10, self.time + 1)]
        self.event("traffic", mode=mode, witnesses=samples)

    def validation(self, action):
        self.act(action)
        self.arrivals.append(dict(t=self.time + 1, via="A", stage="greeting", error="EOFError", command="none"))
        self.arrival(self.time + 2, "/traffic")

    def runtime_or_gui(self, gui):
        self.put(DOCS + "settings.json", {"mode": "proxy-only", "validation.test-url": URL, "refresh.policy": "off"})
        self.act("Additional settings", "Import settings", "settings.json", "Confirm", "Back", "2 Profile",
                 "Saved Locations", "3 Locations", "Add Location")
        self.text("Location config (proxy link or JSON)")
        self.act("Save", "1 A", "Select this location", "1 Main")
        self.cli(4, "status")
        start_proxy = "CONNECTION_STARTED_ON_TARGET:PROXY_ONLY|127.0.0.1%3A40222"
        if not gui:
            self.act("3 Locations", "1 A")
            self.validation("Recheck this location")
            self.act("Close", "1 Main")
            self.cli(4, "status")
            self.validation("Find Best Location")
            self.log(start_proxy)
            self.log("CONNECTION_STARTED_ON_TARGET:PROXY_ONLY|A")
            self.cli(4, "status")
            self.probe("proxy", self.time + 1)
            self.act("Disconnect")
            self.log("CONNECTION_STOPPED:PROXY_ONLY")
            self.cli(4, "status")
        self.act("Connect")
        self.log(start_proxy)
        self.begun = self.time // 10**6
        self.cli(4, "status")
        start = self.time
        if gui:
            self.event("gui-launched", pid=self.pid + 6)
            self.put(STATE + "frontend.lock", str(self.pid + 6).encode())
            self.act("Actions", "Hide window", "Actions", "Show window")
            self.exit(True)
            self.opened()
            self.cli(4, "status")
            self.act("4 Stats", "1 Main")
            self.exit()
        else:
            self.opened()
            self.stats("proxy-only", 2, 4)
            self.exit()
            self.exit(True)
        self.continuous("proxy", start)
        if not gui:
            self.restored()
        self.opened()
        if not gui:
            self.cli(4, "status")
            self.act("Additional settings", "VPN / Proxy Mode ·", "VPN / Proxy Mode ‹", "VPN Mode", "Save", "Back")
            self.cli(5, "status")
            self.act("Restart Now")
            self.log("CONNECTION_STARTED_ON_TARGET:VPN|vpn-control")
            self.begun = self.time // 10**6
            self.cli(5, "status")
            start = self.time
            self.stats("vpn", 3, 5)
            self.act("1 Main")
            self.opened()
            self.act("2 Profile")
            self.exit()
            self.continuous("vpn", start)
            self.cli(5, "status")
        self.act("Disconnect")
        self.stopped = self.time // 10**6
        self.log("CONNECTION_STOPPED:" + ("PROXY_ONLY" if gui else "VPN"))
        self.cli(4 if gui else 5, "status")
        self.exit()
        if gui:
            self.restored()

    def stats(self, mode, starts, revision):
        self.act("4 Stats")
        self.cli(revision, "stats")
        self.cli(revision, "logs", "--limit", "20")
        self.time += 1_000_000_000
        self.event("live-statistics", starts=starts, stops=1, mode=mode, first=0, last=1)
        minute = stamp(self.begun * 10**6)[:16]
        target = "Proxy started on 127.0.0.1:40222" if mode == "proxy-only" else "VPN started on vpn-control"
        for count in (0, 1):
            self.active[-1].append(f"\033[1;1HStarted: {minute}\033[2;1HRunning for 00:00:0{count}"
                f"\033[3;1HSuccessful starts: {starts} • Successful stops: 1\033[4;1HConnection Log"
                f"\033[5;1H{minute}  {target}\033[0m\033[1;1H")

    def subscription(self):
        self.act("2 Profile")
        for _ in range(2):
            self.act("Add new subscription")
            self.text("Subscription URL")
            self.text("Optional custom name")
            self.act("Save")
        self.cli(2, "subscriptions", "list")
        self.act("Local ·", "Use this source", "Mirror ·")
        for scope, revision, names, action in (
            ("one", 4, ["Mirror"], "Refresh subscription"),
            ("active", 5, ["Local"], "Refresh Active"),
            ("all", 5, ["Local", "Mirror"], "Refresh All"),
        ):
            self.act(action)
            for idx, name in enumerate(names):
                self.log("REFRESHING_SUBSCRIPTION_NAMED:" + name)
                self.fetches.append(dict(t=self.time + 1 + idx, path="/sub", via="local", sha=digest(BODY)))
            if scope == "one":
                self.act("Close")
            self.cli(revision, "operations", "list")
            op = self.uid()
            self.cli(revision, "operations", "status", op, operation=op)
            self.cli(revision, "subscriptions", "list")
            self.cli(revision, "source", "show")
            self.event("subscription-refresh", scope=scope, requests=len(names), locations=2 * len(names))
        self.act("Mirror ·", "Delete subscription", "Confirm")
        self.cli(6, "locations", "list")
        self.act("3 Locations")
        self.cli(6, "source", "show")
        self.act("Export · JSON", "Save")
        export = "/home/vpnfixture/" + self.prefix + DOCS + "CLI subscription.json"
        self.cli(6, "locations", "export", "--output", export)
        self.cli(6, "source", "show")
        self.act("1 A", "Show private data", "Close", "Select this location")
        self.exit()

    def workspace(self, case):
        sub = case == "subscription"
        active = case in ("gui", "runtime")
        url = SUB if sub else ""
        labels = "AB" if sub else "A" if active else ""
        profiles = [dict(remarks=name, type="socks", protocol="socks", server="127.0.0.1",
                         server_port=28081 + n, raw_link=f"socks://127.0.0.1:{28081+n}#{name}")
                    for n, name in enumerate(labels)]
        links = [raw(x).decode() for x in profiles]
        locs = [dict(name=name, server="127.0.0.1", source_url=url, raw_link=links[n], is_valid=True,
                     is_selected=n == 0) for n, name in enumerate(labels)]
        identifier = self.uid() if sub else ""
        subscriptions = []
        if sub:
            subscriptions.append(dict(
                id=identifier, url=url, custom_name="Local", cached_locations=links,
                last_refreshed_at_epoch_millis=self.time // 10**6,
                last_refresh_status="vpn-control-status:v1:LOCATIONS_REFRESHED_COUNT:2",
            ))
            for name in ("locations.json", "CLI subscription.json"):
                self.put(DOCS + name, dict(type="vpn_control_locations", version=1, locations=profiles,
                                                exported_at=stamp(self.time).replace("+00:00", "Z")))
        starts, stops = {"runtime": (3, 2), "gui": (1, 1)}.get(case, (0, 0))
        selected = links[0] if labels else ""
        data = dict(is_vpn_running=False, profile_url=url, selected_profile_source_url=url,
                    profile_source_mode="CURRENT_LOCATIONS" if active else "SUBSCRIPTION",
                    app_mode="PROXY_ONLY" if case == "gui" else "VPN", subscription_refresh_policy="OFF",
                    current_locations=links, saved_locations=links if active else [],
                    selected_profile_name=labels[:1], selected_profile_server="127.0.0.1" if labels else "",
                    selected_profile_raw_link=selected, selected_profile_json=selected,
                    subscriptions=subscriptions,
                    active_subscription_id=identifier, successful_starts=starts, successful_stops=stops,
                    validation_settings=dict(test_url=URL), connection_log_json=json.dumps(self.logs),
                    session_started_at_epoch_millis=self.begun, session_stopped_at_epoch_millis=self.stopped)
        self.put(STATE + "workspace.json", dict(format=1, resume_connection_on_launch=False,
                                                     locations=locs, persisted_state=data))

    def case(self, case, endpoint, method):
        self.logs, self.events, self.active = [], [], []
        self.begun = self.stopped = self.clients = 0
        self.method, self.xterm = method, endpoint == "xterm"
        self.owner = self.uid()
        self.event("guest", boot=self.pins["boot"], case=case)
        if case != "autostart":
            self.probe("self", self.time + 1)
        self.opened()
        pid = self.pid + 4
        self.put(STATE + "vpn-control.lock", str(pid).encode())
        if case == "autostart":
            self.act("Additional settings")
            for r in (1, 2):
                self.act("Start on Login")
                self.cli(r, "settings", "show", "autostart")
            self.exit()
        elif case == "subscription":
            self.subscription()
        else:
            self.runtime_or_gui(case == "gui")
        revision = dict(autostart=2, subscription=7, gui=4, runtime=5)[case]
        self.cli(revision, "status")
        self.event("retiring", controller=self.owner, pid=pid, startTicks=pid * 2)
        self.cli(revision, "--if-revision", str(revision), "quit", operation=self.uid())
        self.log("APP_CLOSED_CONNECTION_WAS_OFF")
        self.workspace(case)
        self.event("closed", controller=self.owner)
        self.event("passed")
        self.put("events.jsonl", rows(self.events))

    def __init__(self):
        self.time, self.pid, self.counter = 1_779_000_000_000_000_000, 5000, 100000
        self.shell = " && exec /bin/sh -c " + shlex.quote(HEADER).replace("\n", " ")
        self.probes, self.fetches, self.arrivals = [], [], []
        files = [BIN, "/opt/vpn-control/lib/app/desktopApp-a2b4.jar"]
        files.extend("/opt/tui-drivers-a/scripts/linux_tui_" + k + ".py" for k in MODULES)
        self.pins = dict(boot=self.uid(), source="9" * 40, runtimeSha256="2" * 64, runtimeBytes=57667840,
                         archiveSha256={}, traffic=dict(pid=197, start="123"),
                         inputSha256={k: digest(k.encode()) for k in files})
        self.parts = {}
        for part in CASES:
            self.files = self.parts[part] = {}
            omitted = []
            for root, prefix, case, endpoint, method in layout(part):
                self.files[root + "inputs.json"] = raw(self.pins["inputSha256"])
                self.prefix = prefix
                self.case(case, endpoint, method)
                paths = ["runtime/tools/sing-box"] if case in ("gui", "runtime") else []
                if case == "runtime":
                    paths += ["validation/tools/sing-box", "validation/vpn-control-probe-sing-box"]
                omitted.extend(dict(path=prefix + STATE + k, size=57667840, mode=0o100700,
                                    sha256=self.pins["runtimeSha256"]) for k in paths)
            copies = dict(boot=self.pins["boot"], count=len(omitted), files=omitted)
            self.files["verified-runtime-copies.json"] = raw(copies)
        self.parts["live"]["traffic/ready.json"] = raw(dict(
            boot=self.pins["boot"], url=URL, subscription=SUB,
            socks={"A": 28081, "B": 28082, "slow": 28083}, **self.pins["traffic"],
        ))
        for key, events in (("traffic", self.arrivals), ("probes", self.probes), ("subscription", self.fetches)):
            self.parts["live"][f"traffic/{key}.jsonl"] = rows(events)


def archive(files, extra=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as t:
        for name, body in files.items():
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(body), 0o600
            t.addfile(item, io.BytesIO(body))
        if extra is not None:
            t.addfile(extra)
    return gzip.compress(output.getvalue(), compresslevel=1, mtime=0)


class LiveEvidenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sample = Sample()
        cls.parts, cls.pins = sample.parts, sample.pins
        cls.archives = {k: archive(v) for k, v in sample.parts.items()}
        cls.pins["archiveSha256"] = {k: digest(v) for k, v in cls.archives.items()}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.paths = {}
        self.expected = copy.deepcopy(self.pins)
        for key, body in self.archives.items():
            self.paths[key] = Path(temp.name).resolve(strict=True) / key
            self.paths[key].write_bytes(body)
            self.paths[key].chmod(0o600)

    def verify(self, **kw):
        independently_pinned = {"source": self.pins["source"], "boot": self.pins["boot"]}
        return live.verify(self.paths, self.expected, **(independently_pinned | kw))

    def invalid(self, **kw):
        with self.assertRaisesRegex(ValueError, "^Invalid live TUI receipt$"):
            self.verify(**kw)

    def replace_archive(self, part, body):
        # Recompute the digest so each rejection exercises the semantic checks.
        self.paths[part].write_bytes(body)
        self.expected["archiveSha256"][part] = digest(body)

    def repin(self, body, part="live", *, historical=False):
        self.replace_archive(part, body)
        try:
            self.invalid()
            if historical:
                self.invalid(original=True)
        finally:
            self.replace_archive(part, self.archives[part])

    def alter(self, name, mutate):
        part = "autostart" if name.startswith("case-autostart-") else "live"
        files = dict(self.parts[part])
        before = files[name]
        files[name] = mutate(before)
        self.assertNotEqual(before, files[name])
        self.repin(archive(files), part)

    def change_event(self, folder, tag, *, occurrence=0, **changes):
        def mutate(data):
            events = list(map(json.loads, data.splitlines()))
            matches = [event for event in events if event["event"] == tag]
            matches[occurrence].update(changes)
            return rows(events)

        self.alter(folder + "events.jsonl", mutate)

    def test_exact_matrix_redacted_output(self):
        result = self.verify()
        counts = dict(cases=21, clients=45, controllers=21, keyboardCases=7, mixedCases=7, mouseCases=7,
                      ptyCases=9, xtermCases=12, monitors=15, liveTimers=12, refreshes=18, fetches=24,
                      replies=252, keys=231, mouse=225, text=33, selfProbes=15, proxyProbes=33, vpnProbes=18)
        commitment = json.dumps([self.pins, counts], sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(result, dict(counts=counts, proofSha256=digest(commitment)))
        self.assertNotIn(self.pins["boot"], repr(result))
        self.assertNotIn("vpnfixture", repr(result))
        self.assertEqual({k: len(v) for k, v in self.parts.items()}, {"autostart": 51, "live": 283})
        for part, files in self.parts.items():
            self.assertEqual(live.receipt_names(part), sorted(files))

    def test_subscription_source_and_refresh_actions_are_distinct(self):
        updates = {
            name: data for name, data in self.parts["live"].items()
            if name.startswith("case-subscription-") and name.endswith(("events.jsonl", "output.ansi"))
        }
        self.assertEqual(9, len(updates))
        labels = (b"Use this source", b"Refresh subscription", b"Refresh Active", b"Refresh All")
        for data in updates.values():
            self.assertEqual([data.count(k) for k in labels], [1, 1, 1, 1])
            self.assertEqual([data.index(k) for k in labels], sorted(data.index(k) for k in labels))

        # Relabel every journal and matching screen together to avoid a simple transcript mismatch.
        for source, refresh in ((b"Tap to use this source", labels[1]), (labels[0], labels[2]),
                                (b"Tap to use this source", labels[2])):
            with self.subTest(source=source, single=refresh):
                changed = {k: v.replace(labels[0], source).replace(labels[1], refresh) for k, v in updates.items()}
                self.repin(archive(self.parts["live"] | changed))
        screen = "case-subscription-xterm/xterm-mouse-subscription/tty-1/output.ansi"
        self.alter(screen, lambda data: data.replace(labels[1], labels[2]))

    def test_each_subscription_operation_matches_its_scope_fetches_and_final_selection(self):
        folder = "case-subscription-pty/pty-mixed-subscription/"
        self.change_event(folder, "subscription-refresh", scope="active")
        self.change_event(folder, "subscription-refresh", occurrence=1, locations=4)
        self.change_event(folder, "subscription-refresh", occurrence=2, requests=1)
        self.change_event(folder, "text", private=False)
        events = list(map(json.loads, self.parts["live"][folder + "events.jsonl"].splitlines()))
        operations = [e["operationId"] for e in events if e["event"] == "reply" and e["operationId"]]
        self.assertEqual(4, len(operations))  # Three refreshes and quit.
        self.alter(folder + "events.jsonl", lambda data: data.replace(operations[1].encode(), operations[0].encode()))
        workspace = folder + STATE + "workspace.json"
        self.alter(workspace, lambda data: data.replace(b'"custom_name":"Local"', b'"custom_name":"Mirror"'))
        refreshed = b"LOCATIONS_REFRESHED_COUNT:"
        self.alter(workspace, lambda data: data.replace(refreshed + b"2", refreshed + b"1"))
        for filename in ("locations.json", "CLI subscription.json"):
            with self.subTest(export=filename):
                self.alter(folder + DOCS + filename, lambda data: data.replace(b"28082", b"28089"))

    def test_gui_and_runtime_clients_keep_the_original_controller_and_restore_in_order(self):
        for case, clients in (("gui", 3), ("runtime", 4)):
            folder = f"case-{case}-xterm/xterm-mixed-{case}/"
            with self.subTest(case=case):
                self.change_event(folder, "attached", occurrence=clients - 1, controller=OTHER_ID)
                self.change_event(folder, "restored", client="tty-1")
                self.change_event(folder, "open", occurrence=1, client="tty-1")
                self.alter(folder + f"tty-{clients}/app", lambda _: self.parts["live"][folder + "tty-1/app"])
                self.alter(folder + f"tty-{clients}/after", lambda data: data[:-1])

        gui = "case-gui-xterm/xterm-keyboard-gui/"
        self.change_event(gui, "gui-launched", pid=97)
        self.alter(gui + "events.jsonl", lambda data: data.replace(b"Show window", b"Hide window"))
        self.alter(gui + "tty-1/output.ansi", lambda data: data.replace(b"Hide window", b"Show window"))

    def test_default_transfer_allows_no_unrequested_members(self):
        for extra in ("case-gui-pty/pty-keyboard-gui/events.jsonl", "traffic/extra.json",
                      "case-runtime-pty/pty-mouse-runtime/tty-5/app", "case-gui-xterm/xterm-mouse-gui/desktop.log"):
            with self.subTest(extra=extra):
                self.repin(archive(self.parts["live"] | {extra: b"OTHER"}))
        for name in ("case-gui-xterm/xterm-keyboard-gui/events.jsonl",
                     "case-runtime-xterm/xterm-mixed-runtime/tty-4/output.ansi", "verified-runtime-copies.json"):
            with self.subTest(missing=name):
                files = dict(self.parts["live"])
                del files[name]
                self.repin(archive(files))

    def test_projected_runtime_identity_and_per_case_pins(self):
        name = "verified-runtime-copies.json"
        copies = json.loads(self.parts["live"][name])
        self.assertEqual(copies["count"], 21)
        for changes in ({"mode": 0o100777}, {"sha256": "0" * 64}, {"path": copies["files"][1]["path"]}):
            with self.subTest(fields=tuple(changes)):
                wrong = copy.deepcopy(copies)
                wrong["files"][0].update(changes)
                self.alter(name, lambda _: raw(wrong))
        inputs = "case-subscription-pty/inputs.json"
        for component in ("guest", "scenarios"):
            item = f"/opt/tui-drivers-a/scripts/linux_tui_{component}.py"
            self.alter(inputs, lambda data: raw(json.loads(data) | {item: "0" * 64}))

    def test_traffic_cannot_be_borrowed_or_left_unaccounted(self):
        for ledger in ("traffic", "probes", "subscription"):
            name = f"traffic/{ledger}.jsonl"
            items = list(map(json.loads, self.parts["live"][name].splitlines()))
            with self.subTest(ledger=ledger):
                self.alter(name, lambda _: rows(items + [dict(items[-1], t=items[-1]["t"] + 10**12)]))
                self.alter(name, lambda _: rows(items[1:]))
        self.alter("traffic/traffic.jsonl", lambda data: data.replace(b'"via":"A"', b'"via":"B"', 1))
        self.alter("traffic/traffic.jsonl", lambda data: data.replace(b"EOFError", b"TimeoutError", 1))
        self.alter("traffic/probes.jsonl", lambda data: data.replace(b'"rc":0', b'"rc":1', 1))

    def test_vpn_rejected_udp_associations_are_separate_from_https_probes(self):
        files = self.parts["live"]
        events = list(map(json.loads, files["case-runtime-pty/pty-mixed-runtime/events.jsonl"].splitlines()))
        restart, disconnect = (max(events[i + 1]["time"] for i, e in enumerate(events) if e.get("target") == label)
                               for label in ("Restart Now", "Disconnect"))
        first = next(e["witnesses"][0] for e in events if e.get("mode") == "vpn" and e["event"] == "traffic")
        name = "traffic/traffic.jsonl"
        arrivals = list(map(json.loads, files[name].splitlines()))
        rejected = dict(t=restart + 1, via="A", stage="command", command="udp-associate", error="ValueError")
        in_flight = dict(rejected, t=first[0] + 1)

        def receipt(*extra, ledger=arrivals):
            ordered = sorted([*ledger, *extra], key=lambda row: row["t"])
            return archive(files | {name: rows(ordered)})

        expected = self.verify()["counts"]
        for extra in ([rejected], [rejected, in_flight]):
            self.replace_archive("live", receipt(*extra))
            counts = expected | {"vpnRejectedUdpAssociations": len(extra)}
            stamp = json.dumps([self.expected, counts], sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(self.verify(), dict(counts=counts, proofSha256=digest(stamp)))

        for changes in (dict(via="B"), dict(command="connect"), dict(command="bind"), dict(stage="address"),
                        dict(error="EOFError"), dict(port=53), dict(t=restart - 1), dict(t=restart),
                        dict(t=disconnect), dict(t=disconnect + 1), dict(t=arrivals[0]["t"] + 1)):
            with self.subTest(changes=changes):
                self.repin(receipt(rejected | changes))
        self.repin(receipt(rejected, rejected))
        hit = next(row for row in arrivals if row.get("path") == "/traffic/" + first[2])
        missing = [row for row in arrivals if row != hit]
        self.repin(receipt(dict(rejected, t=hit["t"]), ledger=missing))
        self.repin(receipt(rejected, dict(hit, t=hit["t"] + 1)))
        self.repin(receipt(rejected, dict(hit, via="B"), ledger=missing))
        workspace = "case-runtime-pty/pty-mixed-runtime/" + STATE + "workspace.json"
        for transition in ("started", "stopped"):
            record = json.loads(files[workspace])
            record["persisted_state"]["session_" + transition + "_at_epoch_millis"] -= 1
            self.repin(archive(files | {workspace: raw(record)}))

    def test_focus_and_scroll_must_reach_a_target_before_exhaustion(self):
        for method, counter, move, limit in (
            ("keyboard", "keys", dict(event="key", key="Tab"), 150),
            ("mouse", "mouse", dict(event="mouse", point=[4, 10], repeat=1, button=5), 100),
        ):
            name = f"case-autostart-pty/pty-{method}-autostart/events.jsonl"
            for steps in (limit - 1, limit):
                with self.subTest(method=method, steps=steps):
                    events = list(map(json.loads, self.parts["autostart"][name].splitlines()))
                    index = next(i for i, row in enumerate(events) if row["event"] == "action")
                    start = events[index]["time"]
                    events[index + 1:index + 1] = [dict(move, time=start + i + 1) for i in range(steps)]
                    next(e for e in events if e["event"] == "input-counts")[counter] += steps
                    body = archive(self.parts["autostart"] | {name: rows(events)})
                    if steps == limit:
                        self.repin(body, "autostart")
                    else:
                        self.replace_archive("autostart", body)
                        base = {"keys": 231, "mouse": 225}[counter]
                        self.assertEqual(self.verify()["counts"][counter], base + steps)
                        self.replace_archive("autostart", self.archives["autostart"])

    def test_mouse_tracking_stops_before_the_emulator_leaves_sgr_encoding(self):
        path = "case-gui-xterm/xterm-mouse-gui/tty-1/output.ansi"
        self.verify()
        current = b"\033[?1000l\033[?1006l"
        for wrong in (b"\033[?1006l\033[?1000l", b"\033[?1006l", b"\033[?1000l",
                      current + b"\033[<0;114;1m"):
            self.alter(path, lambda data: data.replace(current, wrong))

    def test_external_pins_and_archive_swap(self):
        self.invalid(source="0" * 40)
        self.invalid(boot=OTHER_ID)
        self.invalid(original=1)
        self.expected["traffic"]["start"] = "124"
        self.invalid()
        self.expected = copy.deepcopy(self.pins)
        self.expected["inputSha256"][BIN] = "1" * 64
        self.invalid()
        self.expected = copy.deepcopy(self.pins)
        self.paths["autostart"], self.paths["live"] = self.paths["live"], self.paths["autostart"]
        self.invalid()

    def test_alias_or_nonprivate_archive(self):
        path = self.paths["live"]
        other = path.with_suffix(".other")
        other.symlink_to(path)
        self.paths["live"] = other
        self.invalid()
        self.paths["live"] = path
        other.unlink()
        other.hardlink_to(path)
        self.invalid()
        other.unlink()
        path.chmod(0o644)
        self.invalid()

    def test_missing_truncated_duplicate_or_link_member(self):
        original = self.archives["live"]
        for body in (original[:-1], original[:100], original + b"x", original + original):
            self.repin(body)
        files = self.parts["live"]
        for name, kind in (("traffic/probes.jsonl", tarfile.REGTYPE), ("traffic/../probe", tarfile.REGTYPE),
                           ("traffic/alias", tarfile.SYMTYPE), ("traffic/alias", tarfile.LNKTYPE)):
            member = tarfile.TarInfo(name)
            member.type = kind
            self.repin(archive(files, member))
        subset = dict(files)
        del subset["traffic/probes.jsonl"]
        self.repin(archive(subset))
        self.alter("traffic/probes.jsonl", lambda body: body[:-1])
        self.alter("traffic/ready.json", lambda body: body.replace(b"{", b'{"pid":1,', 1))

    def test_rebound_input_and_restoration(self):
        folder = "case-gui-xterm/xterm-mouse-gui/"
        screen = folder + "tty-1/output.ansi"
        self.alter(folder + "tty-1/after", lambda data: data[:-1])
        self.alter(folder + "tty-1/size", lambda _: b"38 121\n")
        self.alter(screen, lambda data: data.replace(LEAVE, b""))
        self.alter(screen, lambda data: data.replace(b"\r\ntty7", b"\r\n\033[<0;114;1mtty7"))
        self.alter(screen, lambda data: data.replace(b"Hide window", b"Other window"))
        self.alter(screen, lambda _: self.parts["live"][folder + "tty-2/output.ansi"])
        other = folder.replace("mouse", "mixed") + "events.jsonl"
        self.alter(folder + "events.jsonl", lambda _: self.parts["live"][other])
        self.alter(folder + STATE + "frontend.lock", lambda _: b"200")
        self.change_event(folder, "mouse", point=[5, 10])

    def test_disagreeing_visual_outcomes(self):
        screen = "case-autostart-xterm/xterm-mouse-autostart/tty-1/output.ansi"
        self.alter(screen, lambda data: data.replace("☑".encode(), "☐".encode()))
        screen = "case-gui-xterm/xterm-keyboard-gui/tty-1/output.ansi"
        self.alter(screen, lambda data: data.replace("● Connected".encode(), b"offline"))
        screen = "case-runtime-xterm/xterm-mixed-runtime/tty-3/output.ansi"
        self.alter(screen, lambda data: data.replace(b"apply saved changes", b"apply other changes"))

    def test_edited_controller_actions_replies_and_prohibited_inputs(self):
        folder = "case-runtime-pty/pty-keyboard-runtime/"
        for tag, change in (
            ("guest", dict(case="subscription")), ("open", dict(pid=True)),
            ("attached", dict(controller="unbound")), ("cli", dict(status=1)),
            ("cli", dict(stderrSha256="e" * 64)), ("reply", dict(final=False)),
            ("reply", dict(requestId=123)), ("reply", dict(configurationRevision=5)),
            ("reply", dict(controllerId=OTHER_ID)), ("action", dict(target="Disconnect")),
            ("key", dict(key="ctrl+c")), ("key", dict(event="mouse", point=[4, 10], repeat=1, button=1)),
            ("text", dict(private=False)), ("input-counts", dict(keys=2_000)),
            ("restored", dict(client="tty-4")), ("retiring", dict(startTicks=0)),
            ("closed", dict(controller=OTHER_ID)), ("passed", dict(event="failed")),
        ):
            with self.subTest(tag=tag, change=change):
                self.change_event(folder, tag, **change)
        events = list(map(json.loads, self.parts["live"][folder + "events.jsonl"].splitlines()))
        first = next(e for e in events if e["event"] == "cli")
        self.change_event(folder, "cli", occurrence=1, stdoutSha256=first["stdoutSha256"])

    def test_workspace_and_traffic_mutations(self):
        prefix = "case-runtime-xterm/xterm-mixed-runtime/"
        workspace = prefix + STATE + "workspace.json"
        other = workspace.replace("mixed", "mouse")
        self.alter(workspace, lambda _: self.parts["live"][other])
        self.alter(workspace, lambda data: data.replace(b'"is_vpn_running":false', b'"is_vpn_running":true'))
        self.alter(workspace, lambda data: data.replace(b'"selected_profile_json"', b'"missing"'))
        self.alter("verified-runtime-copies.json", lambda data: data.replace(b"57667840", b"1", 1))
        self.alter("traffic/probes.jsonl", lambda data: data.replace(b'"proxy"', b'"vpn"', 1))
        self.alter("traffic/probes.jsonl", lambda data: data.replace(b'"success":true', b'"success":false', 1))
        self.alter("traffic/traffic.jsonl", lambda data: data.replace(b"198.51.100.42", b"127.0.0.1", 1))
        self.alter("traffic/traffic.jsonl", lambda data: data.replace(b"GET", b"HEAD", 1))
        self.alter("traffic/subscription.jsonl", lambda data: data.replace(b"local", b"A", 1))
        self.alter("traffic/subscription.jsonl", lambda data: data.split(b"\n", 1)[1])
        self.change_event(prefix, "live-statistics", last=0)
        self.change_event(prefix, "live-statistics", occurrence=1, mode="proxy-only")
        self.alter(prefix + "events.jsonl", lambda data: data.replace(b'"--if-revision","5"', b'"--if-revision","4"'))
        self.alter("case-subscription-pty/pty-mouse-subscription/Files 東京/locations.json",
                   lambda data: data.replace(b"28082", b"28089"))

    def test_frame_evidence_and_incomplete_timing(self):
        prefix = "case-runtime-xterm/xterm-keyboard-runtime/"
        proxy, vpn = (prefix + f"tty-{n}/output.ansi" for n in (2, 3))
        self.alter(vpn, lambda b: b.replace(b"VPN started on vpn-control", b"VPN started on other"))
        self.alter(proxy, lambda b: b.replace(b"Connection Log", b"Closed"))
        self.alter(proxy, lambda b: b.replace(b"Running for 00:00:01", b"Running for 00:00:00"))
        self.alter(proxy, lambda b: b.replace(b"Successful starts: 2", b"Successful starts: 4"))
        events = list(map(json.loads, self.parts["live"][prefix + "events.jsonl"].splitlines()))
        samples = next(e["witnesses"] for e in events if e["event"] == "traffic")
        self.change_event(prefix, "traffic", witnesses=samples[:-1])
        reused = copy.deepcopy(samples)
        reused[1][2] = reused[0][2]
        self.change_event(prefix, "traffic", witnesses=reused)
        samples[1][1] = samples[1][0]
        self.change_event(prefix, "traffic", witnesses=samples)

    def test_diagnostic_log_not_accepted_as_client_evidence(self):
        extra = tarfile.TarInfo("case-gui-xterm/xterm-mouse-gui/failure.txt")
        self.repin(archive(self.parts["live"], extra), historical=True)
        name = "case-gui-xterm/xterm-mouse-gui/events.jsonl"
        data = list(map(json.loads, self.parts["live"][name].splitlines()))
        i = next(i for i, e in enumerate(data) if e["event"] == "mouse")
        data[i] = dict(time=data[i]["time"], event="key", key="Return")
        counts = next(e for e in data if e["event"] == "input-counts")
        counts["mouse"] -= 1
        counts["keys"] = 1
        self.alter(name, lambda _: rows(data))


if __name__ == "__main__":
    unittest.main()

