"""Offline proof of the fixed installed Ubuntu TUI live matrix. No native dispatch."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import zlib

METHODS = ("keyboard", "mixed", "mouse")
CLIENTS = {"autostart": 1, "subscription": 1, "gui": 3, "runtime": 4}
PARTS = {"autostart": ("autostart",), "live": ("subscription", "gui", "runtime")}
MODULES = "acceptance guest input install scenarios terminal xterm".split()
BIN = "/opt/vpn-control/bin/vpn-control"
HOME = "/home/vpnfixture/"
STATE = "TUI Москва/"
DOCS = "Files 東京/"
SUB = "https://127.0.0.1:28444/sub"
URL = "https://198.51.100.42:28443/traffic"
BODY = b"socks://127.0.0.1:28081#A\nsocks://127.0.0.1:28082#B\n"
EMPTY = hashlib.sha256(b"").hexdigest()
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}").fullmatch
DIGEST = re.compile(r"[0-9a-f]{64}").fullmatch
SHELL_SHA = "1d08ecae9f13ee00debe2550409d93a4c728c39967a2ad13fbc85429995f6807"
ENTER = b"\033[?1049h\033[?25l\033[?7l\033[?2004h\033[?1000h\033[?1006h"
LEAVE = b"\033[?1000l\033[?1006l\033[?2004l\033[?7h\033[0m\033[?25h\033[?1049l"
SHELL = b"\r\nSHELL_READY=0\r\ntty7\r\nSHELL_OK\r\n\nScript done on "
LOCATION = re.compile(r"^\d+ A(?: ·|$)")
SHORTCUTS = {"1 Main": "1", "2 Profile": "2", "3 Locations": "3", "4 Stats": "4",
             "Back": "Escape", "Close": "Escape", "Actions": "ctrl+p", "Exit": "q"}


def need(value):
    if not value:
        raise ValueError("Invalid live TUI receipt")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def number(n, minimum=0):
    return type(n) is int and minimum <= n < 2**63


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def decode(raw, kind=dict):
    def checked(pairs):
        value = dict(pairs)
        need(len(value) == len(pairs))
        return value

    value = json.loads(raw, object_pairs_hook=checked, parse_constant=lambda _: need(False))
    need(type(value) is kind)
    return value


def lines(raw, key):
    need(raw.endswith(b"\n") and b"\r" not in raw)
    rows = [decode(s) for s in raw[:-1].split(b"\n")]
    prior = 0
    for row in rows:
        need(number(row[key], prior + 1))
        prior = row[key]
    return rows


def layout(part):
    for case in PARTS[part]:
        for endpoint in (("xterm",) if case == "gui" else ("pty", "xterm")):
            root = f"case-{case}-{endpoint}/"
            for method in METHODS:
                yield root, root + f"{endpoint}-{method}-{case}/", case, endpoint, method


def receipt_names(part):
    """Fixed private regular-file projection for the orchestrator's bounded collector."""
    names = {"verified-runtime-copies.json"}
    if part == "live":
        names.update("traffic/" + k for k in ("ready.json", "subscription.jsonl", "traffic.jsonl", "probes.jsonl"))
    for root, folder, case, endpoint, _ in layout(part):
        names.add(root + "inputs.json")
        names.update(folder + k for k in ("events.jsonl", STATE + "workspace.json", STATE + "vpn-control.lock"))
        if case in ("gui", "runtime"):
            names.add(folder + DOCS + "settings.json")
        if case == "gui":
            names.add(folder + STATE + "frontend.lock")
        if case == "subscription":
            names.update(folder + DOCS + k for k in ("locations.json", "CLI subscription.json"))
        for client in range(1, CLIENTS[case] + 1):
            files = ("app", "before", "after", "size")
            if endpoint == "xterm":
                files += ("output.ansi", "recorder")
            names.update(folder + f"tty-{client}/" + k for k in files)
    return sorted(names)


class _Reader:
    """One bounded gzip stream. Check the trailer, EOF and both tar end blocks."""
    def __init__(self, source, limit):
        self.source, self.limit = source, limit
        self.dec = zlib.decompressobj(31)
        self.total = 0
        self.tail = b""

    def read(self, size):
        need(0 < size <= 65536)
        out = b""
        while len(out) < size and not self.dec.eof:
            block = self.dec.unconsumed_tail or self.source.read(32768)
            need(block)
            out += self.dec.decompress(block, size - len(out))
        self.total += len(out)
        need(self.total <= self.limit)
        self.tail = (self.tail + out)[-32768:]
        return out

    def finish(self, end):
        # tarfile's stream reader can prefetch one record past its last member.
        self.read(10753)
        n = self.total - end
        need(self.dec.eof and not self.dec.unused_data and not self.source.read(1)
             and 1024 <= n <= 10752 and self.total % 10240 == 0 and not self.tail[-n:].strip(b"\0"))


def _read(path, part, expected, original):
    wanted, files, seen = set(receipt_names(part)), {}, set()
    roots = {k.split("/")[0] for k in wanted}
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        info = os.fstat(source.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= (160 if original else 24) << 20)
        need(hashlib.file_digest(source, "sha256").hexdigest() == expected)
        source.seek(0)
        stream = _Reader(source, (640 if original else 64) << 20)
        with tarfile.open(fileobj=stream, mode="r|", bufsize=10240) as archive:
            pos = total = 0
            owners = set()
            for m in archive:
                name, rel = m.name, PurePosixPath(m.name)
                need(len(seen) < 2000 and 0 < len(name) <= 512 and name == str(rel)
                     and name not in seen and not rel.is_absolute() and ".." not in rel.parts
                     and rel.parts[0] in roots and not re.search(r"[\\\x00-\x1f\x7f]", name)
                     and m.type in (tarfile.DIRTYPE, tarfile.REGTYPE) and m.sparse is None and not m.linkname
                     and m.pax_headers.keys() <= {"mtime", "path"} and m.offset == pos and 0 <= m.size <= 64 << 20)
                pos = m.offset_data + (m.size + 511) // 512 * 512
                seen.add(name)
                if name not in wanted:
                    need(original and (m.isdir() and m.size == 0 or _baggage(name)))
                    continue
                need(m.isreg() and m.mode == 0o600 and 0 < m.size <= (2 << 20 if name.endswith("output.ansi")
                                                                       else 1 << 20))
                if name != "verified-runtime-copies.json":
                    owners.add((m.uid, m.gid))
                    need(len(owners) == 1)
                total += m.size
                need(total <= 48 << 20)
                files[name] = archive.extractfile(m).read()
                need(len(files[name]) == m.size)
            stream.finish(pos)
        final = path.lstat()
        need(files.keys() == wanted and os.path.samestat(info, final)
             and info.st_ctime_ns == final.st_ctime_ns == os.fstat(source.fileno()).st_ctime_ns)
    return files


def _baggage(name):
    """Only direct discovery tarballs may include unrelated private bytes. Never extract these."""
    if name in {"traffic/traffic.crt", "traffic/traffic.key", "traffic/stop", "traffic/subscription"}:
        return True
    return re.fullmatch(r"case-(?:autostart|subscription|runtime|gui)-(?:pty|xterm)/[^/]+/"
        r"(?:home/\.rpmdb/rpmdb\.sqlite(?:-shm|-wal)?|trust\.p12|(?:Xvfb|desktop)\.log|tty-[1-4]/xterm\.log|"
        r"TUI Москва/(?:headless\.log|runtime/runtime-sing-box\.log|validation/vpn-control-probe-sing-box))", name)


def _identity(pins, source, boot):
    need(pins.keys() == {"source", "boot", "runtimeSha256", "runtimeBytes", "inputSha256", "traffic", "archiveSha256"}
         and pins["traffic"].keys() == {"pid", "start"})
    need(re.fullmatch("[0-9a-f]{40}", source) and UUID(boot)
         and (pins["source"], pins["boot"]) == (source, boot))
    manifest = pins["inputSha256"]
    need(type(manifest) is dict and all(DIGEST(v) for v in manifest.values()))
    jar, = [name for name in manifest if re.fullmatch(r"/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+\.jar", name)]
    driver, = [name for name in manifest if name.endswith("/linux_tui_guest.py")]
    prefix = driver.removesuffix("guest.py")
    need(re.fullmatch("/opt/tui-drivers-[a-z0-9-]+/scripts/linux_tui_", prefix)
         and manifest.keys() == {BIN, jar, *(prefix + mod + ".py" for mod in MODULES)})
    need(DIGEST(pins["runtimeSha256"]) and number(pins["runtimeBytes"], 1))
    return manifest


def _omitted(raw, pins, part):
    record = decode(raw)
    expected = set()
    for _, folder, case, _, _ in layout(part):
        if case in ("gui", "runtime"):
            expected.add(folder + STATE + "runtime/tools/sing-box")
        if case == "runtime":
            expected.add(folder + STATE + "validation/tools/sing-box")
            expected.add(folder + STATE + "validation/vpn-control-probe-sing-box")
    need(record.keys() == {"boot", "count", "files"} and record["boot"] == pins["boot"]
         and number(record["count"]) and record["count"] == len(record["files"]) == len(expected))
    for f in record["files"]:
        expected.remove(f["path"])
        need(same(f, dict(path=f["path"], size=pins["runtimeBytes"], sha256=pins["runtimeSha256"],
                          mode=stat.S_IFREG | 0o700)))


def _stamp(value):
    stamp = datetime.fromisoformat(value.decode("ascii"))
    need(stamp.utcoffset() is not None and stamp.utcoffset().total_seconds() == 0)
    return int(stamp.timestamp())


def _screen(raw, folder, client, start, end):
    home = (HOME + folder).encode()
    tty = home + client.encode()
    header, rest = raw.split(b"\n", 1)
    stamp, command = header.removeprefix(b"Script started on ").split(b' [COMMAND="', 1)
    need(header.startswith(b"Script started on ") and abs(_stamp(stamp) - start // 10**9) <= 1)
    shell, tail = command.split(b" sh " + tty, 1)
    prefix = b'echo "$PPID" > ' + tty + b"/recorder"
    launch = b" " + BIN.encode() + b" --state-dir '" + home + STATE[:-1].encode() + b"' tui"
    need(shell.startswith(prefix) and digest(shell[len(prefix):]) == SHELL_SHA
         and tail.startswith(launch) and re.fullmatch(
             rb'" TERM="xterm" TTY="/dev/pts/[0-9]+" COLUMNS="120" LINES="38"\]', tail[len(launch):]))
    banner, screen = rest.split(ENTER)
    body, result = screen.split(LEAVE)
    need(banner.startswith(b'Picked up JAVA_TOOL_OPTIONS: -Duser.home="' + home + b'home"')
         and banner.endswith(b"\r\n") and banner.count(b"\n") == 1 and b"\033" not in banner
         and body.startswith(b"\033[1;1H") and body.endswith(b"\033[0m\033[1;1H")
         and b"VPN Control" in body and b"\033[?" not in body and b"\033[<" not in body
         and b"SHELL_" not in body and result.startswith(SHELL))
    ending = b' [COMMAND_EXIT_CODE="0"]\n'
    need(result.endswith(ending) and abs(_stamp(result[len(SHELL):-len(ending)]) - end // 10**9) <= 1)
    return body


def label(text):
    return re.compile("^" + re.escape(text) + r"(?:\s|$)")


def _hits(body, hits):
    """Match real target cells, in order, against the independently recorded xterm frames."""
    runs = re.finditer(r"\033\[(\d+);(\d+)H(?:\033\[[\d;]+m)?(?:\033\[2K)?([^\033]*)", body.decode("utf8"))
    for pattern, point in hits:
        for m in runs:
            y, x, text = m.groups()
            if text.startswith(("[", "╭", "╰")):
                cell = (int(x) + 1, int(y))
                display = " ".join(text[1:-1].strip(" ●☑☐│").split())
            elif text.strip() in ("▲", "▼"):
                cell = (int(x) + len(text) - len(text.lstrip()), int(y))
                display = text.strip()
            else:
                continue
            if (point is None or point == cell) and (pattern == display if type(pattern) is str else pattern.search(display)):
                break
        else:
            need(False)


def _pid(raw, newline):
    need(re.fullmatch(rb"[1-9]\d{0,7}" + (b"\n" if newline else b""), raw))
    return int(raw)


class _Proof:
    def __init__(self, boot):
        self.boot, self.ids = boot, {boot}
        self.totals = Counter()
        self.windows = []
        self.outputs = {EMPTY}

    def unique(self, value, *, pid=False):
        need((number(value, 2) and value < 2**23 if pid else type(value) is str and UUID(value))
             and value not in self.ids)
        self.ids.add(value)
        return value


class _Flow:
    def __init__(self, proof, files, folder, case, endpoint, method):
        self.proof, self.case, self.endpoint, self.method = proof, case, endpoint, method
        self.folder, self.files = folder, files
        self.events = lines(self.file("events.jsonl"), "time")
        self.at = self.n = 0
        self.stack, self.monitors, self.refreshes = [], [], []
        self.start = self.take("guest", boot=proof.boot, case=case)["time"]
        self.end = self.events[-1]["time"]
        self.controller = self.lock = None
        self.revision = 0

    def file(self, suffix):
        return self.files[self.folder + suffix]

    def take(self, tag, *dynamic, **fixed):
        e = self.events[self.at]
        self.at += 1
        self.now = e["time"]
        need(e.keys() == {"time", "event", *dynamic, *fixed} and e["event"] == tag
             and all(same(e[k], v) for k, v in fixed.items()))
        return e

    def open(self):
        self.n += 1
        name = f"tty-{self.n}"
        row = self.take("open", "pid", client=name)
        pid = self.proof.unique(row["pid"], pid=True)
        owner = self.take("attached", "controller", client=name)["controller"]
        if self.controller is None:
            self.controller = self.proof.unique(owner)
        need(owner == self.controller)
        folder = name + "/"
        before = self.file(folder + "before")
        need(self.file(folder + "size") == b"38 120\n" and self.file(folder + "after") == before
             and re.fullmatch((b"4500" if self.endpoint == "xterm" else b"500") + rb":5:bf:8a3b(:[0-9a-f]+){32}\n", before))
        app = self.proof.unique(_pid(self.file(folder + "app"), True), pid=True)
        need(pid < app)
        if self.endpoint == "xterm":
            need(pid < self.proof.unique(_pid(self.file(folder + "recorder"), True), pid=True) < app)
        if self.n == 1:
            self.lock = self.proof.unique(_pid(self.file(STATE + "vpn-control.lock"), False), pid=True)
            need(self.lock > app)
        else:
            need(self.lock < pid)
        self.stack.append(dict(name=name, start=row["time"], counts=Counter(), actions=0, hits=[]))
        return row["time"]

    @property
    def user(self):
        return self.stack[-1]

    def _keyboard(self):
        self.user["actions"] += 1
        return self.method == "keyboard" or self.method == "mixed" and self.user["actions"] % 2 == 1

    def _key(self, name):
        self.take("key", key=name)
        self.user["counts"]["keys"] += 1

    def _mouse(self, button, pattern):
        point = self.take("mouse", "point", button=button, repeat=1)["point"]
        need(type(point) is list and len(point) == 2 and
             all(number(v, 1) and v <= lim for v, lim in zip(point, (120, 38))))
        self.user["counts"]["mouse"] += 1
        self.user["hits"].append((pattern, tuple(point)))

    def _input(self, pattern, shortcut=None, text=False):
        if self._keyboard():
            if shortcut:
                self._key(shortcut)
                return
            # Pilot.focus and Pilot.target check success before each navigation step.
            for _ in range(149):
                if self.events[self.at].get("key") != "Tab":
                    break
                self._key("Tab")
            if not text:
                self._key("Return")
            self.user["hits"].append((pattern, None))
        else:
            for _ in range(99):
                if self.events[self.at].get("button") != 5:
                    break
                self._mouse(5, "▼")
            self._mouse(1, pattern)

    def act(self, *targets):
        for target in targets:
            self.take("action", target=str(target))
            self._input(target, SHORTCUTS.get(target))

    def text(self, field):
        if self.events[self.at]["event"] != "text":
            self._input(re.compile("^" + re.escape(field) + r"(?:\s|$)"), text=True)
        self.take("text", field=field, private=field != "Optional custom name")
        self.user["counts"]["text"] += 1

    def leave(self, restore=True):
        self.act("Exit")
        user = self.user
        counts = user["counts"]
        need((counts["keys"] == 0) == (self.method == "mouse")
             and (counts["mouse"] == 0) == (self.method == "keyboard"))
        self.take("input-counts", **counts)
        self.proof.totals.update(counts)
        if self.endpoint == "xterm":
            body = _screen(self.file(user["name"] + "/output.ansi"), self.folder, user["name"], user["start"], self.now)
            _hits(body, user["hits"])
            if self.case == "autostart":
                off, on = "☐ Start on Login".encode(), "☑ Start on Login".encode()
                need(0 <= body.find(off) < body.find(on) < body.rfind(off))
            if self.case in ("gui", "runtime"):
                connected = "● Connected".encode()
                need(connected in body)
                if self.case == "runtime" and user["name"] == "tty-3":
                    restart = b"Restart the connection to apply saved changes."
                    need(body.find(connected) < body.find(restart) < body.rfind(connected))
        if restore:
            self.restore()

    def restore(self):
        self.take("restored", client=self.stack.pop()["name"])

    def cli(self, revision, *command, operation=None):
        value = self.take("cli", "stdoutSha256", command=["--json", "--controller-id", self.controller, *command],
                          status=0, stderrSha256=EMPTY)
        output = value["stdoutSha256"]
        need(DIGEST(output) and output not in self.proof.outputs and revision >= self.revision)
        self.proof.outputs.add(output)
        self.revision = revision
        result = self.take("reply", "requestId", "operationId", controllerId=self.controller,
                           configurationRevision=revision, code="OK", final=True)
        self.proof.unique(result["requestId"])
        if operation is True:
            self.proof.unique(result["operationId"])
        else:
            need(result["operationId"] == operation)
        self.proof.totals["replies"] += 1

    def close(self):
        need(not self.stack and self.n == CLIENTS[self.case])
        self.cli(self.revision, "status")
        owner = self.take("retiring", "startTicks", controller=self.controller, pid=self.lock)
        need(number(owner["startTicks"], 1))
        self.ticks = owner["startTicks"]
        self.cli(self.revision, "--if-revision", str(self.revision), "quit", operation=True)
        self.take("closed", controller=self.controller)
        self.take("passed")
        need(self.at == len(self.events))
        self.proof.totals.update(cases=1, clients=self.n, controllers=1)
        self.proof.windows.append(self)

    def statistics(self, mode, starts):
        self.act("4 Stats")
        self.cli(self.revision, "stats")
        self.cli(self.revision, "logs", "--limit", "20")
        row = self.take("live-statistics", "first", "last", mode=mode, starts=starts, stops=1)
        need(number(row["first"]) and number(row["last"], row["first"] + 1))
        self.proof.totals["liveTimers"] += 1
        return row

    def monitor(self, mode, after, before, statistics=None):
        last = self.now
        samples = self.take("traffic", "witnesses", mode=mode)["witnesses"]
        need(type(samples) is list and len(samples) >= 3 and samples[0][1] <= before <= last <= samples[-1][0])
        self.monitors.append((mode, samples, after, self.now, statistics))

    def prepare(self):
        need(same(decode(self.file(DOCS + "settings.json")),
             {"mode": "proxy-only", "validation.test-url": URL, "refresh.policy": "off"}))
        self.act("Additional settings", "Import settings", "settings.json", "Confirm", "Back",
                 "2 Profile", "Saved Locations", "3 Locations", "Add Location")
        self.text("Location config (proxy link or JSON)")
        self.act("Save", LOCATION, "Select this location", "1 Main")
        self.cli(4, "status")

    def runtime(self):
        self.prepare()
        self.act("3 Locations", LOCATION)
        self.validation = []
        self.validate_link("Recheck this location")
        self.act("Close", "1 Main")
        self.cli(4, "status")
        self.validate_link("Find Best Location")
        self.cli(4, "status")
        self.best = self.now, self.events[self.at]["time"]
        self.act("Disconnect")
        self.cli(4, "status")
        self.act("Connect")
        self.cli(4, "status")
        after = self.now
        before = self.open()
        stats = self.statistics("proxy-only", 2)
        self.leave()
        self.leave(False)
        self.monitor("proxy", after, before, stats)
        self.restore()
        self.open()
        self.cli(4, "status")
        self.act("Additional settings", label("VPN / Proxy Mode ·"), label("VPN / Proxy Mode ‹"),
                 "VPN Mode", "Save", "Back")
        self.cli(5, "status")
        self.act("Restart Now")
        self.vpn_restart = self.now
        self.cli(5, "status")
        after, before = self.now, self.events[self.at]["time"]
        stats = self.statistics("vpn", 3)
        self.act("1 Main")
        self.open()
        self.act("2 Profile")
        self.leave()
        self.monitor("vpn", after, before, stats)
        self.cli(5, "status")
        self.act("Disconnect")
        self.vpn_disconnect = self.now
        self.cli(5, "status")
        self.leave()

    def validate_link(self, target):
        begin = self.events[self.at]["time"]
        self.act(target)
        self.validation.append((begin, self.events[self.at]["time"]))

    def gui(self):
        self.prepare()
        self.act("Connect")
        self.cli(4, "status")
        after = self.now
        launched = self.take("gui-launched", "pid")
        need(self.proof.unique(launched["pid"], pid=True) == _pid(self.file(STATE + "frontend.lock"), False) > self.lock)
        self.act("Actions", "Hide window", "Actions", "Show window")
        self.leave(False)
        self.open()
        self.cli(4, "status")
        self.act("4 Stats", "1 Main")
        self.leave()
        self.monitor("proxy", after, launched["time"])
        self.open()
        self.act("Disconnect")
        self.cli(4, "status")
        self.leave()
        self.restore()

    def autostart(self):
        self.act("Additional settings", "Start on Login")
        self.cli(1, "settings", "show", "autostart")
        self.act("Start on Login")
        self.cli(2, "settings", "show", "autostart")
        self.leave()

    def subscription(self):
        self.act("2 Profile")
        for _ in range(2):
            self.act("Add new subscription")
            self.text("Subscription URL")
            self.text("Optional custom name")
            self.act("Save")
        self.cli(2, "subscriptions", "list")
        self.act(label("Local ·"), "Use this source", label("Mirror ·"))
        for scope, revision, count, label_text in (("one", 4, 1, "Refresh subscription"),
                                                   ("active", 5, 1, "Refresh Active"),
                                                   ("all", 5, 2, "Refresh All")):
            start = self.events[self.at]["time"]
            self.act(label_text)
            if scope == "one":
                self.act("Close")
            self.refreshes.append((start, self.events[self.at]["time"], count))
            self.cli(revision, "operations", "list")
            operation = self.proof.unique(self.events[self.at]["command"][-1])
            self.cli(revision, "operations", "status", operation, operation=operation)
            self.cli(revision, "subscriptions", "list")
            self.cli(revision, "source", "show")
            self.take("subscription-refresh", scope=scope, requests=count, locations=count * 2)
        self.act(label("Mirror ·"), "Delete subscription", "Confirm")
        self.cli(6, "locations", "list")
        self.act("3 Locations")
        self.cli(6, "source", "show")
        self.act("Export · JSON", "Save")
        self.cli(6, "locations", "export", "--output", HOME + self.folder + DOCS + "CLI subscription.json")
        self.cli(6, "source", "show")
        self.act(LOCATION, "Show private data", "Close", "Select this location")
        self.leave()
        self.revision = 7


def _timer(raw, stats, moment, target, begun):
    def minute(ms):
        return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%d %H:%M")

    mode = "VPN" if stats["mode"] == "vpn" else "Proxy"
    started = [minute(begun)] if mode == "VPN" else [minute(moment), minute(moment - 999)]
    entry = f'{minute(moment)}  {mode} started on {target.replace("%3A", ":")}'.encode()
    counts = f'Successful starts: {stats["starts"]} • Successful stops: 1'.encode()
    frames = iter(raw.split(ENTER)[1].split(LEAVE)[0].split(b"\033[0m\033[1;1H"))
    for secs in (stats["first"], stats["last"]):
        timer = f"Running for {secs // 3600:02}:{secs // 60 % 60:02}:{secs % 60:02}".encode()
        need(any(counts in f and timer in f and entry in f.partition(b"Connection Log")[2]
                 and any(("Started: " + t).encode() in f for t in started) for f in frames))


def _workspace(flow):
    record = decode(flow.file(STATE + "workspace.json"))
    case, start, end = flow.case, flow.start // 10**6, flow.end // 10**6
    need(record.keys() == {"format", "resume_connection_on_launch", "persisted_state", "locations"}
         and same(record["format"], 1) and record["resume_connection_on_launch"] is False)
    d, locations = record["persisted_state"], record["locations"]
    active = case in ("gui", "runtime")
    sub = case == "subscription"
    source = SUB if sub else ""
    expected = {"autostart": "", "subscription": "AB", "gui": "A", "runtime": "A"}[case]
    need(d["is_vpn_running"] is False and d["profile_url"] == d["selected_profile_source_url"] == source
         and d["profile_source_mode"] == ("CURRENT_LOCATIONS" if active else "SUBSCRIPTION")
         and d["app_mode"] == ("PROXY_ONLY" if case == "gui" else "VPN")
         and d["subscription_refresh_policy"] == "OFF" and type(locations) is list and len(locations) == len(expected)
         and d["current_locations"] == [x["raw_link"] for x in locations]
         and d["saved_locations"] == (d["current_locations"] if active else [])
         and d["selected_profile_name"] == expected[:1] and d["selected_profile_server"] == ("127.0.0.1" if expected else "")
         and d["selected_profile_json"] == d["selected_profile_raw_link"] == (locations[0]["raw_link"] if expected else ""))
    profiles = []
    for n, (row, label) in enumerate(zip(locations, expected)):
        cfg = decode(row["raw_link"])
        need(row["is_selected"] is (n == 0) and row["is_valid"] is True and row["source_url"] == source
             and row["name"] == cfg["remarks"] == label and cfg["protocol"] == cfg["type"] == "socks"
             and row["server"] == cfg["server"] == "127.0.0.1" and cfg["server_port"] == 28081 + n
             and cfg["raw_link"] == f"socks://127.0.0.1:{28081 + n}#{label}")
        profiles.append(cfg)
    if sub:
        local, = d["subscriptions"]
        need(flow.proof.unique(local["id"]) == d["active_subscription_id"] and local["url"] == SUB
             and local["custom_name"] == "Local" and local["cached_locations"] == d["current_locations"]
             and local["last_refresh_status"] == "vpn-control-status:v1:LOCATIONS_REFRESHED_COUNT:2"
             and start <= local["last_refreshed_at_epoch_millis"] <= end)
        for filename in ("locations.json", "CLI subscription.json"):
            export = decode(flow.file(DOCS + filename))
            stamp = export.pop("exported_at")
            need(stamp.endswith("Z") and start // 1000 <= _stamp(stamp.encode()) <= end // 1000
                 and same(export, dict(type="vpn_control_locations", version=1, locations=profiles)))
    else:
        need(d["subscriptions"] == [] and d["active_subscription_id"] == "")
    starts, stops = {"runtime": (3, 2), "gui": (1, 1)}.get(case, (0, 0))
    need(same([d["successful_starts"], d["successful_stops"]], [starts, stops]))
    log = decode(d["connection_log_json"], list)
    previous, actual, starts = start, [], []
    for event in log:
        moment = event["created_at_epoch_millis"]
        need(number(moment, previous) and moment <= end)
        previous = moment
        message = event["message"].removeprefix("vpn-control-status:v1:")
        if message.startswith("CONNECTION_STARTED_ON_TARGET:"):
            starts.append((moment, message.split("|", 1)[1]))
        if message.startswith(("CONNECTION_STARTED_ON_TARGET:", "CONNECTION_STOPPED:")):
            actual.append(re.sub(r"127\.0\.0\.1%3A[1-9][0-9]{3,4}$", "proxy", message))
    need(log[-1]["message"] == "vpn-control-status:v1:APP_CLOSED_CONNECTION_WAS_OFF")
    start_proxy = "CONNECTION_STARTED_ON_TARGET:PROXY_ONLY|proxy"
    stop_proxy = "CONNECTION_STOPPED:PROXY_ONLY"
    need(actual == {"runtime": [start_proxy, "CONNECTION_STARTED_ON_TARGET:PROXY_ONLY|A", stop_proxy, start_proxy,
                               "CONNECTION_STARTED_ON_TARGET:VPN|vpn-control", "CONNECTION_STOPPED:VPN"],
                    "gui": [start_proxy, stop_proxy]}.get(case, []))
    begun, stopped = d["session_started_at_epoch_millis"], d["session_stopped_at_epoch_millis"]
    if active:
        # Typed log creation follows the start/stop transition on a separate clock read.
        need(d["validation_settings"]["test_url"] == URL and start <= begun <= starts[-1][0] < stopped <= end
             and starts[-1][0] - begun < 1000 and stopped <= log[-2]["created_at_epoch_millis"] < stopped + 1000)
        if case == "runtime":
            need(flow.vpn_restart // 10**6 <= begun and flow.vpn_disconnect // 10**6 <= stopped)
        for (moment, target), monitor in zip(starts[-len(flow.monitors):], flow.monitors):
            _, samples, _, _, stats = monitor
            need(moment <= samples[0][0] // 10**6 <= samples[-1][1] // 10**6 <= stopped)
            if stats:
                elapsed = (stats["time"] // 10**6 - moment) // 1000
                need(stats["last"] - 1 <= elapsed <= stats["last"] + 2)
                if flow.endpoint == "xterm":
                    _timer(flow.file(f'tty-{stats["starts"]}/output.ansi'), stats, moment, target, begun)
    else:
        need(same([begun, stopped], [0, 0]))
    if sub:
        names = [e["message"].split(":")[-1] for e in log if ":REFRESHING_SUBSCRIPTION_NAMED:" in e["message"]]
        # The simultaneous all-source progress labels can coalesce. The fetch ledger
        # and verified operation must still provide both responses.
        need(names[:2] == ["Mirror", "Local"] and sorted(names[2:]) in (["Local"], ["Mirror"], ["Local", "Mirror"]))


def _fixture(files, pins):
    ready = decode(files["traffic/ready.json"])
    pid, start = pins["traffic"]["pid"], pins["traffic"]["start"]
    need(number(pid, 2) and re.fullmatch("[1-9][0-9]{0,18}", start)
         and same(ready, dict(boot=pins["boot"], pid=pid, start=start, url=URL, subscription=SUB,
                              socks=dict(A=28081, B=28082, slow=28083))))
    return [lines(files["traffic/" + name + ".jsonl"], "t") for name in ("subscription", "probes", "traffic")]


def _arrival(row, path):
    return same(row, dict(t=row["t"], via="A", method="GET", path=path, host="198.51.100.42", port=28443,
                          sha256=digest(f"vpn-control-A {path}\n".encode())))


def _traffic_window(flow, records):
    hits, probes, arrivals = [[x for x in group if flow.start < x["t"] < flow.end] for group in records]
    counts = [len(hits), len(probes), len(arrivals)]
    ids = flow.proof.ids
    if flow.case == "runtime":
        # TUN can catch guest UDP during startup, before the first status reply.
        # The TCP fixture rejects this exact command before reading any address.
        # Account for it inside the verified VPN actions, never as probe traffic.
        def refused(row):
            return (flow.vpn_restart < row["t"] < flow.vpn_disconnect and
                    same(row, dict(t=row["t"], via="A", stage="command", command="udp-associate", error="ValueError")))

        arrivals = [row for row in arrivals if not refused(row)]
        if rejected := counts[2] - len(arrivals):
            flow.proof.totals["vpnRejectedUdpAssociations"] += rejected

    def probe(mode, start, end, token=None):
        row, hit = probes.pop(), arrivals.pop()
        if token is None:
            token = row["token"]
        need(re.fullmatch("[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", token) and token not in ids
             and number(row["started"], start) and row["started"] <= hit["t"] <= row["t"] <= end
             and row["t"] - row["started"] < 5_000_000_000 and _arrival(hit, "/traffic/" + token)
             and same(row, dict(t=row["t"], started=row["started"], mode=mode, via="A", token=token,
                                rc=0, err="", success=True)))
        ids.add(token)
        flow.proof.totals[mode + "Probes"] += 1

    hits.reverse()
    probes.reverse()
    arrivals.reverse()
    if flow.case != "autostart":
        probe("self", flow.start, flow.events[1]["time"])
    for begin, end, count in flow.refreshes:
        for _ in range(count):
            hit = hits.pop()
            need(begin < hit["t"] < end and same(hit, dict(t=hit["t"], via="local", path="/sub", sha=digest(BODY))))
            flow.proof.totals["fetches"] += 1
        flow.proof.totals["refreshes"] += 1
    if flow.case == "runtime":
        for begin, end in flow.validation:
            # The TCP latency check closes before the SOCKS greeting. It must
            # precede the matching successful HTTPS validation in that action.
            tcp, http = arrivals.pop(), arrivals.pop()
            need(begin < tcp["t"] < http["t"] < end and _arrival(http, "/traffic")
                 and same(tcp, dict(t=tcp["t"], via="A", stage="greeting", error="EOFError", command="none")))
        probe("proxy", *flow.best)
    for mode, samples, begin, end, _ in flow.monitors:
        previous, finished = None, begin
        for start, stop, token in samples:
            need(number(start, finished) and number(stop, start + 1) and stop <= end
                 and stop - start < 5_000_000_000 and (previous is None or start - previous < 3_000_000_000))
            probe(mode, start, stop, token)
            previous, finished = start, stop
        flow.proof.totals["monitors"] += 1
    need(not hits and not probes and not arrivals)
    return counts


def _check(parts, pins, source, boot):
    manifest = _identity(pins, source, boot)
    proof = _Proof(boot)
    proof.unique(pins["traffic"]["pid"], pid=True)
    for part in PARTS:
        files = parts[part]
        need(files.keys() == set(receipt_names(part)))
        _omitted(files["verified-runtime-copies.json"], pins, part)
        last = {}
        for root, folder, case, endpoint, method in layout(part):
            need(decode(files[root + "inputs.json"]) == manifest)
            flow = _Flow(proof, files, folder, case, endpoint, method)
            need(flow.start > last.get(root, 0))
            last[root] = flow.end
            flow.open()
            getattr(flow, case)()
            flow.close()
            _workspace(flow)
            proof.totals[method + "Cases"] += 1
            proof.totals[endpoint + "Cases"] += 1
    records = _fixture(parts["live"], pins)
    used = [0, 0, 0]
    prior = ticks = 0
    for flow in sorted(proof.windows, key=lambda x: x.start):
        need(flow.start > prior and flow.ticks > ticks)
        if flow.case != "autostart":
            need(flow.ticks > int(pins["traffic"]["start"]))
        prior, ticks = flow.end, flow.ticks
        used = [a + b for a, b in zip(used, _traffic_window(flow, records))]
    need(used == list(map(len, records)))
    summary = dict(proof.totals)
    stamp = json.dumps([pins, summary], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return dict(counts=summary, proofSha256=digest(stamp))


def verify(paths, pins, *, source, boot, original=False):
    """Fixed orchestrator only. Supply independent source, guest and intake pins.

    The default transfer is the exact receipt_names() projection. Only a
    coordinator's archived discovery set may opt into the wider original tar.
    No untrusted receipt value is included in exceptions or the public result.
    """
    try:
        need(type(original) is bool and paths.keys() == pins["archiveSha256"].keys() == PARTS.keys()
             and len(set(pins["archiveSha256"].values())) == len(PARTS))
        _identity(pins, source, boot)
        parts = {k: _read(paths[k], k, pins["archiveSha256"][k], original) for k in PARTS}
        return _check(parts, pins, source, boot)
    except Exception:
        raise ValueError("Invalid live TUI receipt") from None

