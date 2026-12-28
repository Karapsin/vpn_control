"""Private installed Linux package receipts, checked offline without unpacking."""
import gzip
import hashlib
import json
import os
import re
import stat
import tarfile
from collections import Counter
from pathlib import PurePosixPath

HOME = "/home/vpnfixture/tui/"
STAGE = "/opt/tui-input/"
BIN = "/opt/vpn-control/bin/vpn-control"
WRAPPER = "/usr/local/bin/vpn-control"
SETTING = "validation.batch-size"
BACKENDS = ("pty", "xterm")
METHODS = ("keyboard", "mixed", "mouse")
MODULES = ("acceptance", "input", "terminal", "scenarios", "xterm")
# The journal contains CLI digests. The reviewed driver checks persisted settings,
# all 101 and 100 rule values and equality of the three diagnostic exports.
SCENARIOS_SHA256 = "7ae1160484635c389a1897f3acf6b6cd574dd6e6e2260ab919e87fe277914e12"
REFRESH_STEPS = ("−24:00", "+1:00", "+0:01")
INSTALL = {"deb": "metadata audit-before plan install owner identity audit-after verify",
           "rpm": "metadata install owner verify", "arch": "install capabilities"}
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}").fullmatch
DIGEST = re.compile("[0-9a-f]{64}").fullmatch
EMPTY = hashlib.sha256(b"").hexdigest()
KEYS = "Page_Up ctrl+c Escape slash Page_Down Return 1 Tab 3 shift+Tab 4 5 2 Down q ctrl+p space question".split()

# Full workflow action counts and event order. A public CLI command is paired
# with the exact returned configuration revision. A new owner resets it to 0.
OPEN = "open attached"
DETACH = "input-counts restored"
LOCATIONS = ("locations-list=4 status=4 locations-list=4 locations-show-Edited=4 locations-export=4 "
             "locations-list=5 locations-list=6 locations-show-Edited=6 locations-list=7 "
             "locations-list=8 locations-show-Edited=8")
SUBSCRIPTIONS = "subscriptions-list=1 source-show=3 source-show=4 subscriptions-show=5"
ANCHORS = {"QR": "QR", "東京 QR.png": "image", "fixture key": "import", "replacement key": "replace",
           "Reconnect to the controller": "reconnect", "Wait for completion": "wait"}
CASES = {
    "smoke": (33, f"{OPEN} status=0 {DETACH} status=3 settings-show=3 routing-show=3 status=3 quit=3 closed"),
    "locations": (49, f"{OPEN} {LOCATIONS} locations-show-1=9 QR image locations-show-1=10 {DETACH} "
                  f"status=10 quit=10 closed {OPEN} status=0 locations-show-1=0 {DETACH} "
                  "input=1 locations-show-1=1 qr-image=2 locations-show-1=2 locations-list=2 "
                  "status=2 status=2 quit=2 closed"),
    "routing": (41, f"{OPEN} routing-show=1 routing-show=3 routing-export=3 routing-show=4 routing-show=5 "
                f"routing-show=6 routing-show=7 routing-show=8 routing-show=9 {DETACH} status=9 quit=9 closed"),
    "subscriptions": (33, f"{OPEN} {SUBSCRIPTIONS} QR image subscriptions-show=6 {DETACH} status=6 quit=6 closed "
                      f"{OPEN} status=0 subscriptions-show=0 {DETACH} input=1 subscriptions-show=1 qr-image=2 "
                      f"subscriptions-show=2 source-show=2 {OPEN} subscriptions-list=4 {DETACH} "
                      "status=4 quit=4 closed"),
    "preferences": (45, f"{OPEN} settings-show=1 settings-show=2 settings-show=3 settings-show=5 "
                    f"settings-show=5 settings-show=6 settings-show=7 settings-show=8 {DETACH} status=8 quit=8 closed"),
    "credentials": (23, f"{OPEN} ssh-key-status=0 import ssh-key-status=1 settings-show=1 replace "
                    "ssh-key-status=2 settings-show=2 settings-show=3 operations-list=3 diagnostics-download=3 "
                    f"{DETACH} status=3 quit=3 closed"),
    "language": (8, f"{OPEN} settings-show=1 settings-show=2 {DETACH} status=2 quit=2 closed"),
    "conflict": (20, f"{OPEN} {OPEN} status=1 status=1 {DETACH} settings-show=1 status=1 quit=1 closed "
                 f"reconnect settings-show=0 status=0 status=0 closed {DETACH}"),
    "operations": (16, f"{OPEN} status=1 operations-list=1 input-counts {OPEN} wait operations-wait=1 "
                   f"{DETACH} restored status=1 status=1 quit=1 closed"),
}


def need(valid):
    if not valid:
        raise ValueError("Invalid installed TUI evidence")


def _json(raw):
    def checked(pairs):
        data = dict(pairs)
        need(len(data) == len(pairs))
        return data

    return json.loads(raw, object_pairs_hook=checked)


def _layout(p):
    need(p["mode"] in ("fresh", "upgrade") and re.fullmatch("pass-[a-z_0-9]{8}", p["passName"]))
    for label in (("base", "target") if p["mode"] == "upgrade" else ("target",)):
        edits = " save reread" if label == "base" or p["mode"] == "fresh" else ""
        yield label, (INSTALL[p["family"]] + " version status read" + edits + " check-off quit").split()
    yield p["passName"], BACKENDS


def _clients(case):
    return [f"tty-{n + 1}" for n in range(CASES[case][1].split().count("open"))]


def receipt_names(pins):
    """Literal paths relative to /home/vpnfixture. Send only these regular files."""
    names = {"tui/intent.json", "tui/installed.json"}
    for label, commands in _layout(pins):
        root = f"tui/{label}/"
        names.add(root + "result.json")
        if label != pins["passName"]:
            names.add(root + "controller.pid")
        for cmd in commands:
            suffixes = ["intent", "pid", "exit"] + ([] if cmd == "install" else ["out"])
            if cmd in BACKENDS:
                suffixes.append("err")
                names.add(root + cmd + "/inputs.json")
                for method in METHODS:
                    for case in CASES:
                        prefix = f"{root}{cmd}/{cmd}-{method}-{case}/"
                        names.add(prefix + "events.jsonl")
                        for client in _clients(case):
                            names.update(prefix + client + "/" + item for item in ("before", "after", "size", "app"))
            names.update(root + cmd + "." + suffix for suffix in suffixes)
    return sorted(names)


class _Gzip(gzip.GzipFile):
    def read(self, size=-1):
        need(0 <= size <= 65536 and self.tell() + size <= self.limit)
        block = super().read(size)
        if size == tarfile.BLOCKSIZE:
            self.header = block
        return block


def _read(path, p, original):
    names, files, seen = set(receipt_names(p)), {}, set()
    remaining = 2 << 20
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as raw:
        info = os.fstat(raw.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
             and info.st_nlink == 1 and 0 < info.st_size <= (256 if original else 4) << 20)
        need(hashlib.file_digest(raw, "sha256").hexdigest() == p["archiveSha256"])
        raw.seek(0)
        with _Gzip(fileobj=raw, mode="rb") as stream:
            stream.limit = (1024 if original else 4) << 20
            with tarfile.open(fileobj=stream, mode="r:") as archive:
                for m in archive:
                    name, relative = m.name, PurePosixPath(m.name)
                    need(len(seen) < 3000 and name not in seen and len(name) <= 512 and str(relative) == name
                         and not relative.is_absolute() and ".." not in relative.parts and "\\" not in name
                         and m.type in (tarfile.REGTYPE, tarfile.DIRTYPE) and m.sparse is None
                         and 0 <= m.size <= 64 << 20 and m.offset_data + m.size <= stream.limit)
                    seen.add(name)
                    if name not in names:
                        need(original and not (name.startswith("tui/")
                                               and name.endswith(("/events.jsonl", "/failure.txt"))))
                        continue
                    need(m.isfile() and not m.linkname and m.mode == 0o600 and m.size <= min(65536, remaining))
                    need(original or m.pax_headers.keys() <= {"mtime"})
                    files[name] = archive.extractfile(m).read()
                    remaining -= m.size
                # tarfile can treat a bad header after a good one as end of input.
                need(stream.header == bytes(tarfile.BLOCKSIZE))
                tail = stream.read(10241)
                need(512 <= len(tail) <= 10240 and not tail.strip(b"\0"))
        need(os.fstat(raw.fileno()).st_ctime_ns == info.st_ctime_ns and names == files.keys())
    return files


def _paired(cli, reply, case, epoch, folder, selector, unique):
    need(cli["event"] == "cli" and cli["command"][:3] == ["--json", "--controller-id", epoch])
    need(reply["controllerId"] == epoch and reply["final"] is True)
    unique(reply["requestId"])
    cmd = cli["command"][3:]
    revision, operation = reply["configurationRevision"], reply["operationId"]
    need(type(revision) is int and revision >= 0)
    wait = cmd[:2] == ["operations", "wait"]
    expected = (130, "CANCELLED") if wait and case == "operations" else (0, "OK")
    need(type(cli["status"]) is int and (cli["status"], reply["code"]) == expected)
    if cmd[0] == "--if-revision":
        unique(operation)
        if cmd[-1] == "quit":
            need(cmd == ["--if-revision", str(revision), "quit"])
            cmd = ["quit"]
        else:
            original = "東京 edited.txt" if case == "locations" else "東京 source.txt"
            option = cmd[-2]
            filename = {"--input": original, "--qr-image": "東京 QR.png"}[option]
            need(cmd == ["--if-revision", str(revision - 1), case, "update", selector, option,
                         folder + "Δ directory/" + filename])
            cmd = [option[2:]]
    elif wait:
        unique(operation)
        if case == "credentials":
            need(cmd == ["operations", "wait", operation, "--output", folder + "CLI diagnostics.txt"])
            cmd = ["diagnostics-download"]
        else:
            need(case == "operations" and cmd == ["operations", "wait", operation])
            cmd = cmd[:2]
    else:
        need(operation is None)
        if cmd[:2] == ["subscriptions", "show"]:
            need(cmd == ["subscriptions", "show", selector])
            cmd = cmd[:2]
        elif cmd[1:2] == ["export"]:
            need(cmd == [case, "export", "--output", folder + "CLI export.json"])
            cmd = cmd[:2]
        else:
            need(all(part.isalnum() for part in cmd) and cmd not in (["quit"], ["input"]))
    return "-".join(cmd) + "=" + str(revision)


def _refresh(events, method, targets):
    """Bind the custom save and the two policy changes to their own CLI reads."""
    need([t for t in targets if t in REFRESH_STEPS] == list(REFRESH_STEPS))
    menu = [repr(re.compile("^" + re.escape("Subscription Auto-Refresh " + suffix) + r"(?:\s|$)"))
            for suffix in ("·", "‹")]
    custom = [*menu, "Custom interval", *REFRESH_STEPS, "Find best after refresh", "Save"]
    policy = [*menu, "Every hour", "Save", *menu, "Off", "Save"]
    # The validated CLI trace starts with settings reads at 1, 2, 3 and 5.
    before, saved, disabled = [i for i, e in enumerate(events) if e["event"] == "reply"][1:4]
    for start, end, expected in ((before, saved, custom), (saved, disabled, policy)):
        # Skip the preceding reply and the following CLI invocation.
        rows = iter(events[start + 1:end - 1])
        for index, target in enumerate(expected):
            action = next(rows, {})
            need(action.get("event") == "action" and action["target"] == target)
            event = next(rows, {})
            if method == "mouse" or (method == "mixed" and index % 2 == 1):
                need(event.get("event") == "mouse" and event["button"] == event["repeat"] == 1)
            else:
                while event.get("event") == "key" and event["key"] == "Tab":
                    event = next(rows, {})
                need(event.get("event") == "key" and event["key"] == "Return")
        need(next(rows, None) is None)


def _gestures(span, method, targets, *, mouse_first=False):
    """Consume exactly one activation per control. None denotes the filename text field."""
    events = iter(span)
    for index, target in enumerate(targets):
        if target is not None:
            action = next(events, {})
            need(action.get("event") == "action" and action["target"] == target)
        current = next(events, {})
        mixed_mouse = mouse_first if index % 2 == 0 else not mouse_first
        if method == "mouse" or (method == "mixed" and mixed_mouse):
            need(current.get("event") == "mouse" and current["button"] == current["repeat"] == 1)
            if target is not None:
                continue
            current = next(events, {})
        else:
            shortcut = {"Back": "Escape", "Close": "Escape", "Exit": "q"}.get(target)
            if shortcut is None:
                while current.get("event") == "key" and current["key"] == "Tab":
                    current = next(events, {})
            if target is not None:
                need(current.get("event") == "key" and current["key"] == (shortcut or "Return"))
                continue
        need(current.get("event") == "text" and current["field"] == "File name" and current["private"] is False)
    need(next(events, None) is None)


def _history_and_pages(events, names, targets, method, case):
    """Bind the final controls to the matching reads, after checking the complete CLI trace."""
    fields = {
        "action": {"target"}, "key": {"key"}, "mouse": {"button", "repeat", "point"},
        "cli": {"command", "status", "stdoutSha256", "stderrSha256"},
        "reply": {"code", "configurationRevision", "controllerId", "final", "operationId", "requestId"},
    }
    # These three cases use serial clients. Totals cannot be moved between them.
    inputs = Counter()
    for e in events:
        tag = e["event"]
        if tag in fields:
            need(set(e) == fields[tag] | {"event", "time"})
        if tag == "mouse":
            need(all(type(v) is int for v in (e["button"], e["repeat"], *e["point"])))
            inputs["mouse"] += e["repeat"]
        elif tag in ("key", "text"):
            inputs["keys" if tag == "key" else "text"] += 1
        elif tag == "input-counts":
            need(e == dict(inputs, event=tag, time=e["time"]))
            inputs.clear()
    need(not inputs)
    replies = [i for i, tag in enumerate(names) if tag == "reply"]
    # Each changed window ends at the next CLI invocation. The final window
    # ends at the client's input-counts record, before restoration and shutdown.
    before, saved, last = replies[-5:-2]
    if case == "routing":
        folder, = [v for v in targets if re.fullmatch(r"▸ Pages-[a-z0-9_]{8}/", v)]
        need([v for v in targets if v in ("▶", "◀", "zz-routing.json", "− site-100.test")] ==
             ["▶", "◀", "▶", "zz-routing.json", "▶", "◀", "▶", "− site-100.test"])
        direct = repr(re.compile("^" + re.escape("Direct Domains ·") + r"(?:\s|$)"))
        _gestures(events[before+1:saved-1], method,
                  ["Import · File", folder, "▶", "◀", "▶", "zz-routing.json", "Confirm"])
        _gestures(events[saved+1:last-1], method,
                  [direct, "▶", "◀", "▶", "− site-100.test", "Save"], mouse_first=True)
    else:
        if case == "operations":
            last = replies[-4]
        job = events[last]["operationId"]
        need(isinstance(job, str) and UUID(job) and events[last-1]["command"][3:6] == ["operations", "wait", job])
        selector = repr(re.compile(re.escape(job) + "$"))
        need(targets.count(selector) == 1)
        if case == "credentials":
            need(targets.count("Export Diagnostics") == 2 and
                 sum(e["event"] == "text" and e["field"] == "File name" for e in events) == 1)
            _gestures(events[before+1:saved-1], method, ["Export Diagnostics", "Save", "Back"])
            _gestures(events[saved+1:last-1], method,
                      ["Operations", selector, "Export Diagnostics", None, "Save"], mouse_first=True)
        else:
            attached = max(i for i, tag in enumerate(names) if tag == "attached")
            _gestures(events[attached+1:last-1], method,
                      ["Operations", selector, "Status", "Wait for completion", "Cancel", "Confirm"])
    end = names.index("input-counts", last+1)
    _gestures(events[last+1:end], method, ["Exit"] if case == "routing" else ["Close", "Close", "Exit"],
              mouse_first=case == "routing")


def _events(files, prefix, method, case, start, end, unique):
    for client in _clients(case):
        root = prefix + client + "/"
        before = files[root + "before"]
        need(re.fullmatch(rb"[0-9a-f]+(:[0-9a-f]+){35}\n", before) and before == files[root + "after"])
        need(files[root + "size"] == b"38 120\n" and re.fullmatch(rb"[1-9][0-9]{0,7}\n", files[root + "app"]))
        unique(int(files[root + "app"]), pid=True)
    folder = HOME + prefix.removeprefix("tui/") + "Files 東京/"
    return _trace(files[prefix + "events.jsonl"], folder, method, case, start, end, unique)


def _trace(raw, folder, method, case, start, end, unique):
    """Validate only the event stream. The installed archive also requires each client's physical records."""
    need(method in METHODS and 0 < len(raw) <= 65536 and raw.endswith(b"\n"))
    events = [_json(line) for line in raw.splitlines()]
    names = [e["event"] for e in events]
    clients = _clients(case)
    for tag in ("open", "attached", "restored"):
        reverse = tag == "restored" and case in ("conflict", "operations")
        need([e["client"] for e in events if e["event"] == tag] == (clients[::-1] if reverse else clients))
    controllers = [e["controller"] for e in events if e["event"] == "closed"]
    for owner in controllers:
        unique(owner)
    selector = "1"
    if case == "subscriptions":
        selector = next(e["command"][5] for e in events if e.get("command", [])[3:5] == ["subscriptions", "show"])
        unique(selector)
    probes = [(["tui", "--help"], 0), (["tui"], 2)] if case == "smoke" else []
    actual, logged, trace = Counter(), Counter(), []
    epoch = controllers[0]
    for i, e in enumerate(events):
        tag = e["event"]
        need(type(e["time"]) is int and start < e["time"] < end)
        start = e["time"]
        if tag in ("open", "attached", "restored", "closed", "input-counts", "passed"):
            trace.append(tag)
        if tag == "open":
            unique(e["pid"], pid=True)
        elif tag in ("attached", "closed"):
            need(e["controller"] == epoch)
            if tag == "closed":
                epoch = controllers[-1] if epoch != controllers[-1] else None
        elif tag == "input-counts":
            for key, excluded in (("keys", "mouse"), ("mouse", "keyboard"), ("text", None)):
                value = e.get(key, 0)
                need(type(value) is int and value >= 0 and (excluded is None or (value == 0) == (method == excluded)))
                logged[key] += value
        elif tag == "action":
            need(e["target"] and names[i + 1] in ("key", "mouse"))
            if e["target"] in ANCHORS:
                trace.append(ANCHORS[e["target"]])
        elif tag == "mouse":
            need(e["button"] in (1, 4, 5) and e["repeat"] in (1, 2) and len(e["point"]) == 2
                 and all(0 < v <= limit for v, limit in zip(e["point"], (120, 38))))
            actual["mouse"] += e["repeat"]
        elif tag == "key":
            need(e["key"] in KEYS)
            actual["keys"] += 1
        elif tag == "text":
            need(set(e) == {"event", "time", "field", "private"} and type(e["private"]) is bool)
            actual["text"] += 1
        elif tag == "cli":
            need(DIGEST(e["stdoutSha256"]) and DIGEST(e["stderrSha256"]))
            need((e["stdoutSha256"] == EMPTY) == (e["status"] == 2) == (e["stderrSha256"] != EMPTY))
            if probes:
                need(i < 2 and (e["command"], e["status"]) == probes.pop(0))
            else:
                need(names[i + 1] == "reply")
        elif tag == "reply":
            trace.append(_paired(events[i - 1], e, case, epoch, folder, selector, unique))
            if e["code"] == "CANCELLED":
                pattern = repr(re.compile(re.escape(e["operationId"]) + "$"))
                need(any(a.get("target") == pattern for a in events[:i]))
        else:
            need(tag in ("resize", "restored", "passed"))
    actions, order = CASES[case]
    actions += (case == "routing" and method != "keyboard") or (case == "conflict" and method == "mouse")
    targets = [e["target"] for e in events if e["event"] == "action"]
    if "QR" in targets:
        index = targets.index("QR")
        need(targets[index:index + 5] == ["QR", "▸ Δ directory/", "東京 QR.png", "Save", "Exit"])
    if case == "operations":
        need(targets[-6:] == ["Wait for completion", "Cancel", "Confirm", "Close", "Close", "Exit"])
    sizes = {"smoke": [(64, 11), (120, 38)], "language": [(58, 20), (120, 38)]}
    need([(e["columns"], e["rows"]) for e in events if e["event"] == "resize"] == sizes.get(case, []))
    need(not probes and actual == logged and names.count("action") == actions)
    need(names[-1] == "passed" and trace == order.split() + ["passed"])
    if case == "preferences":
        _refresh(events, method, targets)
    if case in ("routing", "credentials", "operations"):
        _history_and_pages(events, names, targets, method, case)
    return start, Counter(names)


def _journal(files, root, commands, last, unique):
    argv, output, windows = {}, {}, {}
    for cmd in commands:
        prefix = root + cmd + "."
        entry, child, exit_ = [_json(files[prefix + key]) for key in ("intent", "pid", "exit")]
        unique(child["pid"], pid=True)
        need(all(type(row["time"]) is int for row in (entry, child, exit_)))
        need(last < entry["time"] < child["time"] < exit_["time"] and type(exit_["rc"]) is int and exit_["rc"] == 0)
        last = exit_["time"]
        argv[cmd], windows[cmd] = entry["argv"], (child["time"], last)
        if cmd == "version":
            owner = _json(files[root + "controller.pid"])
            unique(owner["pid"], pid=True)
            need(last < owner["time"])
            last = owner["time"]
        if cmd != "install":
            output[cmd] = files[prefix + "out"].decode().strip()
    return last, argv, output, windows


def _installer(family, label, version, package, replace, argv, output):
    if family == "arch":
        bundle = HOME + label + "/"
        initial = ["bash", bundle + "build-input/scripts/arch_install.sh", "--skip-deps", "--skip-build", "--no-start"]
        update = ["sudo", "-n", "bash", STAGE + "target/install_arch_desktop_update.sh",
                  bundle + "vpn-control-arch-update"]
        need(argv["install"] == (update if replace else initial))
        need(argv["capabilities"] == ["getcap", "/opt/vpn-control/bin/sing-box"])
        need(output["capabilities"] == "/opt/vpn-control/bin/sing-box cap_net_admin,cap_net_raw=ep")
    elif family == "deb":
        apt = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
        args = ["--no-install-recommends", "install", package]
        need(argv["metadata"] == ["dpkg-deb", "-f", package, "Package", "Version", "Architecture"])
        need(argv["plan"] == apt + ["-s"] + args and argv["install"] == apt + ["-y"] + args)
        need(argv["owner"] == ["dpkg-query", "-S", BIN])
        need(argv["audit-before"] == argv["audit-after"] == ["dpkg", "--audit"])
        need(argv["identity"] == ["dpkg-query", "-W", "-f=${Version}", "vpn-control"])
        need(argv["verify"] == ["dpkg", "--verify", "vpn-control"] and not output["verify"])
        need(output["metadata"] == f"Package: vpn-control\nVersion: {version}-1\nArchitecture: amd64"
             and output["owner"] == "vpn-control: " + BIN and output["identity"] == version + "-1"
             and re.search("^Inst vpn-control ", output["plan"], re.M) and not re.search("^Remv ", output["plan"], re.M)
             and not output["audit-before"] and not output["audit-after"])
    else:
        fmt = "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{SHA256HEADER} %{SHA1HEADER}"
        need(argv["metadata"] == ["rpm", "-qp", "--qf", fmt, package])
        need(argv["owner"] == ["rpm", "-qf", "--qf", fmt, BIN])
        need(argv["install"] == ["sudo", "-n", "dnf", "-y", "install", package])
        need(argv["verify"] == ["rpm", "-V", "vpn-control"] and not output["verify"])
        fields = output["owner"].split()
        need(output["owner"] == output["metadata"] and fields[:4] == ["vpn-control", version, "1", "x86_64"]
             and len(fields) == 6 and DIGEST(fields[4]) and re.fullmatch(r"[0-9a-f]{40}|\(none\)", fields[5]))


def _roundtrip(launcher, commands, report, previous, argv, output, unique):
    args = [launcher, "--state-dir", HOME + "Migration 東京"]
    need(argv["version"] == args + ["--version"] and output["version"] == report["version"])
    epoch, sentinel, revision = report["controller"], previous, 0
    unique(epoch)
    for name in commands[commands.index("status"):]:
        reply = _json(output[name])
        unique(reply["requestId"])
        need(reply["schemaVersion"] == 1 and reply["controllerId"] == epoch and reply["final"] is True
             and reply["ok"] is True and reply["code"] == "OK")
        prefix = args + ["--json"] + ([] if name == "status" else ["--controller-id", epoch])
        if name in ("save", "quit"):
            unique(reply["operationId"])
            prefix.extend(["--if-revision", str(revision)])
        else:
            need(reply["operationId"] is None)
        if name in ("status", "check-off"):
            need(reply["data"]["runtimeRunning"] is False and argv[name] == prefix + ["status"])
        elif name == "quit":
            need(argv[name] == prefix + ["quit"])
        else:
            value = reply["data"][SETTING]
            if name == "save":
                need(argv[name] == prefix + ["settings", "set", SETTING, str(value)])
                revision += 1
            else:
                need(argv[name] == prefix + ["settings", "show", SETTING])
            if name == "read" and previous is None:
                sentinel = 9 if value == 7 else 7
            else:
                need(value == sentinel)
        need(reply["configurationRevision"] == revision)
    need(report["sentinel"] == sentinel)
    return sentinel


def _exercise(files, root, run, launcher, inputs, argv, output, windows, unique):
    methods = {}
    for backend in BACKENDS:
        folder = root + backend + "/"
        need(argv[backend] == ["/usr/bin/python3", "-EBs", STAGE + "scripts/linux_tui_acceptance.py",
             "--launcher", launcher, "--tier", "full", "--method", "all", "--terminal", backend,
             "--evidence", HOME + run + "/" + backend] and not files[root + backend + ".err"])
        need(_json(files[folder + "inputs.json"]) == inputs)
        start, end = windows[backend]
        rows = []
        for method in METHODS:
            stats = Counter(key=0, mouse=0, text=0)
            for case in CASES:
                row = f"{backend}-{method}-{case}"
                rows.append("[linux-tui] " + row)
                start, counts = _events(files, folder + row + "/", method, case, start, end, unique)
                stats.update(counts)
            methods[backend + "-" + method] = dict(stats)
        need(output[backend].splitlines() == rows + ["[linux-tui] 27 cases passed"])
    return methods


def _stage(data, p):
    canonical = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
    need(hashlib.sha256(canonical).hexdigest() == p["manifestSha256"])
    family = data["family"]
    need(family == p["family"] and p["source"] != p["baseSource"] and p["targetVersion"] != p["baseVersion"])
    expected = {"base/SHA256SUMS.txt", "base/update-manifest.json", "scripts/integration/linux_tui_package.py"}
    expected.update(f"scripts/linux_tui_{name}.py" for name in MODULES)
    for label, source in [("base", "baseSource"), ("target", "source")]:
        need(re.fullmatch("[0-9a-f]{40}", p[source]) and data[label + "Sha"] == p[source])
        version, package = data[label + "Version"], data["packages"][label]
        need(re.fullmatch(r"[0-9]{1,2}(\.[0-9]{1,2}){2}", version) and version == p[label + "Version"])
        need(re.fullmatch(label + "/vpn-control[-_][a-zA-Z0-9_.+-]+", package) and version in package)
        need(package.endswith(".tar.gz" if family == "arch" else "." + family))
        expected.add(package)
        if family == "arch":
            expected.update(label + "/" + s for s in ("arch_install.sh", "install_arch_desktop_update.sh"))
    need(data["files"].keys() == expected)
    need(data["files"]["scripts/linux_tui_scenarios.py"]["sha256"] == SCENARIOS_SHA256)
    need(all(DIGEST(v["sha256"]) and type(v["size"]) is int and v["size"] > 0 for v in data["files"].values()))
    need(data["files"][data["packages"]["target"]]["sha256"] == p["targetSha256"])
    return {k: v["sha256"] for k, v in data["files"].items()}


def _check(files, p):
    def unique(value, pid=False):
        need((type(value) is int and 1 < value < 2**23 if pid else UUID(value)) and value not in ids)
        ids.add(value)

    family, mode, run = p["family"], p["mode"], p["passName"]
    launcher = WRAPPER if family == "arch" else BIN
    identity = dict(boot=p["boot"], evidence=HOME[:-1], manifestSha256=p["manifestSha256"])
    ids, reports = set(), {}
    unique(p["boot"])
    intent = _json(files["tui/intent.json"])
    data = intent.pop("input")
    need(intent == dict(identity, mode=mode))
    stage = _stage(data, p)
    scripts = [f"scripts/linux_tui_{name}.py" for name in MODULES]
    inputs = {STAGE + k: stage[k] for k in scripts}
    last, sentinel = 0, None
    for label, commands in _layout(p):
        root = f"tui/{label}/"
        report = _json(files[root + "result.json"])
        last, argv, output, windows = _journal(files, root, commands, last, unique)
        if label == run:
            need(report == dict(identity, tier="full", method="all", results=dict.fromkeys(BACKENDS, "passed")))
            tree = reports["target"]["tree"]
            inputs.update({launcher: tree[launcher]} if family == "arch" else tree)
            methods = _exercise(files, root, run, launcher, inputs, argv, output, windows, unique)
            continue
        tree = report["tree"]
        jars = [k for k in tree if re.fullmatch("/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+[.]jar", k)]
        paths = {BIN, *jars}
        if family == "arch":
            paths.update((WRAPPER, "/opt/vpn-control/bin/sing-box", "/usr/share/applications/vpn-control.desktop"))
        need(len(jars) == 1 and tree.keys() == paths and all(map(DIGEST, tree.values())))
        need(DIGEST(report["workspaceSha256"]))
        version, package = data[label + "Version"], data["packages"][label]
        need(report["version"] == version and report["packageSha256"] == stage[package])
        need(not reports or reports["base"]["tree"] != tree)
        _installer(family, label, version, STAGE + package, bool(reports), argv, output)
        sentinel = _roundtrip(launcher, commands, report, sentinel, argv, output, unique)
        reports[label] = report
    need(_json(files["tui/installed.json"]) == dict(identity, mode=mode, installations=reports))
    return dict(methods=methods, stageSha256=stage, installedSha256={k: v["tree"] for k, v in reports.items()},
                workspaceSha256={k: v["workspaceSha256"] for k, v in reports.items()},
                receiptSha256={k: hashlib.sha256(files[k]).hexdigest() for k in sorted(files)},
                **{k: p[k] for k in ("family", "mode", "source", "baseSource", "manifestSha256",
                                      "targetSha256", "archiveSha256", "baseVersion", "targetVersion")})


def verify(path, pins, *, original=False):
    """Check trusted independent pins. Only archived discovery inputs may opt into the broader original format."""
    try:
        need(type(original) is bool)
        p = dict(pins)
        return _check(_read(path, p, original), p)
    except Exception:
        raise ValueError("Invalid installed TUI evidence") from None
