"""Read the six updater cancellations before admitting a protected install.

The guest receives this standalone source and a private, prevalidated JSON
request. Only the exact PTY and Xterm cancellation receipts may be read.
No installer transcript or operation is available to this program.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from types import SimpleNamespace

_UUID = re.compile("[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_SHA = re.compile("[0-9a-f]{64}")
_DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_METHODS = ("keyboard", "mixed", "mouse")
UpdateEvidenceError = ValueError


def _need(ok, *_):
    if not ok:
        raise ValueError("Unverified updater cancellations")


# Same descriptor and identity checks as linux_tui_collect. This isolated
# program runs before any collector is present in the guest.
def _stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _stat(parent, name):
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _own(info, parent, mode):
    _need(info.st_uid == os.getuid() and info.st_gid == os.getgid()
          and info.st_dev == os.fstat(parent).st_dev and info.st_mode == mode)


@contextmanager
def _directory(parent, name):
    original = _stat(parent, name)
    _own(original, parent, stat.S_IFDIR | 0o700)
    fd = os.open(name, _DIR, dir_fd=parent)
    try:
        _need(_stamp(os.fstat(fd)) == _stamp(original))
        yield fd
        current = _stat(parent, name)
        _need(os.path.samestat(original, current))
        _own(current, parent, stat.S_IFDIR | 0o700)
    finally:
        os.close(fd)


@contextmanager
def _parent(root, name):
    first, separator, rest = name.partition("/")
    if not separator:
        yield root, first
    else:
        with _directory(root, first) as child:
            with _parent(child, rest) as value:
                yield value


def _absent(root, path):
    with _parent(root, path) as (parent, leaf):
        try:
            _stat(parent, leaf)
        except FileNotFoundError:
            return
        _need(False)


def _snapshot(root, path, *, executable=False):
    with _parent(root, path) as (parent, leaf):
        info = _stat(parent, leaf)
        _own(info, parent, stat.S_IFREG | (0o700 if executable else 0o600))
        _need(info.st_nlink == 1)
        return _stamp(info)


def _read(root, path, limit, *, executable=False):
    with _parent(root, path) as (parent, leaf):
        original = _stat(parent, leaf)
        _own(original, parent, stat.S_IFREG | (0o700 if executable else 0o600))
        _need(original.st_nlink == 1 and 0 <= original.st_size <= limit)
        before = _stamp(original)
        with os.fdopen(os.open(leaf, _FILE, dir_fd=parent), "rb") as stream:
            _need(_stamp(os.fstat(stream.fileno())) == before)
            if executable:
                # The only non-receipt observations are the pinned runtime copies.
                _need(original.st_size == limit)
                sha = hashlib.sha256()
                remaining = limit
                while remaining:
                    block = stream.read(min(remaining, 65536))
                    _need(block)
                    sha.update(block)
                    remaining -= len(block)
                _need(not stream.read(1))
                data = sha.hexdigest()
            else:
                data = stream.read(original.st_size + 1)
                _need(len(data) == original.st_size)
            _need(before == _stamp(os.fstat(stream.fileno())) == _stamp(_stat(parent, leaf)))
    return data, before


# Same journal as linux_tui_update_receipts, excluding the installation.
def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _positive(value):
    return type(value) is int and value > 0


def _uuid(value):
    return isinstance(value, str) and _UUID.fullmatch(value) and value != "00000000-0000-0000-0000-000000000000"


def _object(data):
    def unique(pairs):
        result = dict(pairs)
        _need(len(pairs) == len(result), "Repeated JSON field")
        return result

    def invalid_number(_):
        raise UpdateEvidenceError("Invalid JSON number")

    result = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
    _need(isinstance(result, dict), "Receipt must be a JSON object")
    return result


def _terminal(files, root, version, xterm):
    tty = root + "tty-1/"
    before = files[tty + "before"]
    _need(before == files[tty + "after"] and re.fullmatch(rb"[0-9a-f]{1,8}(?::[0-9a-f]{1,8}){35}\n", before),
          "Invalid or changed shell settings")
    _need(files[tty + "size"] == b"38 120\n", "Unexpected terminal geometry")
    if not xterm:
        return
    # Only update/dismiss has an Xterm transcript. No installation transcript is admitted.
    output = files[tty + "output.ansi"]
    _need(all(output.count(marker) == 1 for marker in
              (b"\x1b[?1049h", b"\x1b[?1049l", b"\x1b[?1006h", b"\x1b[?1006l", b"SHELL_READY=0")),
          "Unexpected terminal session count")
    position = 0
    for marker in (b"\x1b[?1049h", b"\x1b[?1006h", b"Check for updates", version.encode(), b"Download update",
                   b"Cancel", b"Check for updates", b"Download update", b"Install update", b"Confirm",
                   b"Dismiss update", b"\x1b[?1006l", b"\x1b[?1049l", b"SHELL_READY=0"):
        index = output.find(marker, position)
        _need(index >= 0, "Incomplete Xterm lifecycle")
        position = index + len(marker)
    returned = output[output.index(b"\x1b[?1049l"):]
    _need(b"\x1b[<" not in returned and b"^[[<" not in returned, "Pointer event reached the restored shell")


class _Journal:
    """Consume the exact workflow, including the read that resolves each mutation."""

    def __init__(self, data, method, ids, after):
        lines = data.splitlines()
        _need(0 < len(lines) <= 256 and data.endswith(b"\n"), "Invalid journal size")
        self.rows = [_object(line) for line in lines]
        self.method = method
        self.ids = ids
        self.time = after
        self.index = self.queries = self.actions = 0
        self.counts = {}
        self.controller = None
        self.revision = None

    def take(self, event, fields=""):
        row = self.rows[self.index]
        self.index += 1
        _need(row["event"] == event and set(row) == {"time", "event", *fields.split()},
              "Unexpected event or journal fields")
        _need(type(row["time"]) is int and row["time"] > self.time, "Non-causal event time")
        self.time = row["time"]
        return row

    def fresh(self, value):
        _need(_uuid(value) and value not in self.ids, "Repeated or invalid identity")
        self.ids.add(value)
        return value

    def action(self, label, *, shortcut=None):
        _need(self.take("action", "target")["target"] == label, "Unexpected interactive action")
        self.actions += 1
        by_mouse = self.method == "mouse" or (self.method == "mixed" and self.actions % 2 == 0)
        if by_mouse:
            mouse = self.take("mouse", "button point repeat")
            x, y = mouse["point"]
            _need(_positive(x) and _positive(y) and x <= 120 and y <= 38
                  and _positive(mouse["button"]) and mouse["button"] == 1
                  and _positive(mouse["repeat"]) and mouse["repeat"] == 1, "Invalid pointer action")
            self.counts["mouse"] = self.counts.get("mouse", 0) + 1
        else:
            # Pilot.focus can succeed after at most 149 Tabs. Shortcuts bypass focus traversal.
            keys = []
            while self.rows[self.index]["event"] == "key":
                keys.append(self.take("key", "key")["key"])
            if shortcut:
                _need(keys == [shortcut], "Unexpected keyboard shortcut")
            else:
                _need(1 <= len(keys) <= 150 and keys[-1] == "Return" and all(k == "Tab" for k in keys[:-1]),
                      "Invalid keyboard navigation")
            self.counts["keys"] = self.counts.get("keys", 0) + len(keys)

    def cli(self, *args, operation=None, cancelled=False, successor=False):
        command = self.take("cli", "command status stderrSha256 stdoutSha256")
        reply = self.take("reply", "controllerId requestId code final configurationRevision operationId")
        self.queries += 1
        if successor:
            self.controller = self.fresh(reply["controllerId"])
            self.revision = None
        expected = ["--json", "--controller-id", self.controller, *args]
        _need(command["command"] == expected and reply["controllerId"] == self.controller,
              "CLI query or controller mismatch")
        _need(type(command["status"]) is int and command["status"] == (130 if cancelled else 0)
              and command["stderrSha256"] == _sha(b"") and _SHA.fullmatch(command["stdoutSha256"])
              and command["stdoutSha256"] != _sha(b""), "Unsuccessful or invalid CLI receipt")
        revision = reply["configurationRevision"]
        _need(type(revision) is int and revision >= 0 and self.revision in (None, revision),
              "Unexpected workspace revision")
        self.revision = revision
        self.fresh(reply["requestId"])
        if args[-1] == "quit":
            operation = self.fresh(reply["operationId"])
        _need(reply["final"] is True and reply["operationId"] == operation
              and reply["code"] == ("CANCELLED" if cancelled else "OK"), "CLI result mismatch")

    def start(self, pins, task, source, target):
        guest = self.take("guest", "boot case")
        fixture = self.take("update-fixture", "correlation source target digest")
        _need(guest["boot"] == pins.boot and guest["case"] == task
              and fixture["correlation"] == pins.request["correlationId"]
              and fixture["source"] == source and fixture["digest"] == target
              and fixture["target"] == pins.target_version, "Wrong guest or package fixture")
        opened = self.take("open", "client pid")
        attached = self.take("attached", "client controller")
        _need(opened["client"] == attached["client"] == "tty-1" and _positive(opened["pid"]), "Invalid frontend")
        self.controller = self.fresh(attached["controller"])
        self.cli("status")
        self.action("Update")
        self.download()

    def download(self):
        self.action("Check for updates")
        self.cli("updates", "status")
        self.action("Download update")
        self.cli("updates", "status")

    def cancel_and_dismiss(self):
        self.cli("operations", "list")
        self.action("Cancel")
        op = self.fresh(self.rows[self.index]["command"][-1])
        self.cli("operations", "wait", op, operation=op, cancelled=True)
        self.cli("updates", "status")
        self.download()
        self.action("Install update")
        self.action("Cancel", shortcut="Escape")
        self.cli("updates", "status")
        self.action("Dismiss update")
        self.cli("updates", "status")
        self.cli("operations", "list")
        self.action("Close", shortcut="Escape")
        self.action("Exit", shortcut="q")
        return {"cancelledOperation": op}

    def finish(self):
        counts = self.take("input-counts", " ".join(self.counts))
        _need(all(_positive(counts[k]) and counts[k] == v for k, v in self.counts.items()),
              "Input totals do not match actions")
        _need(self.take("restored", "client")["client"] == "tty-1", "Shell was not restored")
        self.cli("status")
        retiring = self.take("retiring", "controller pid startTicks")
        _need(retiring["controller"] == self.controller and _positive(retiring["pid"])
              and _positive(retiring["startTicks"]), "Wrong retiring owner")
        self.cli("--if-revision", str(self.revision), "quit")
        _need(self.take("closed", "controller")["controller"] == self.controller, "Wrong closed owner")
        self.take("passed")
        _need(self.index == len(self.rows), "Trailing activity")
        return {"keys": self.counts.get("keys", 0), "mouse": self.counts.get("mouse", 0),
                "actions": self.actions, "queries": self.queries, "restored": True}


def inventory():
    names = {}
    for terminal in ("pty", "xterm"):
        group = f"case-update-{terminal}/"
        names[group + "inputs.json"] = 8192
        for method in _METHODS:
            case = f"{group}{terminal}-{method}-update/"
            names[case + "events.jsonl"] = 65536
            for key in ("before", "after", "size"):
                names[case + "tty-1/" + key] = 512
            if terminal == "xterm":
                names[case + "tty-1/output.ansi"] = 4 << 20
                names[case + "tty-1/xterm.log"] = names[case + "Xvfb.log"] = 65536
    return names


def witness(home, request):
    names = inventory()
    _need(request.keys() == {"boot", "correlation", "names", "admitted", "inputs", "fingerprint", "target"}
          and request["names"] == names and _positive(request["admitted"])
          and _uuid(request["boot"]) and _uuid(request["correlation"])
          and request["boot"] != request["correlation"]
          and all(_SHA.fullmatch(request[key]) for key in ("fingerprint", "target")))
    pins = SimpleNamespace(boot=request["boot"], request={"correlationId": request["correlation"]},
                           target_version="2.4.0")
    files, stamps = {}, {}
    for name, limit in names.items():
        files[name], stamps[name] = _read(home, name, limit)
        if name.endswith("/events.jsonl"):
            _absent(home, name.removesuffix("events.jsonl") + "failure.txt")
    ids = {pins.boot, request["correlation"]}
    cases = {}
    after = request["admitted"]
    for terminal in ("pty", "xterm"):
        group = f"case-update-{terminal}/"
        _need(_object(files[group + "inputs.json"]) == request["inputs"])
        for method in _METHODS:
            case = f"{terminal}-{method}-update"
            root = group + case + "/"
            _terminal(files, root, pins.target_version, terminal == "xterm")
            journal = _Journal(files[root + "events.jsonl"], method, ids, after)
            journal.start(pins, "update", request["fingerprint"], request["target"])
            row = dict(controller=journal.controller)
            row.update(journal.cancel_and_dismiss())
            row.update(journal.finish())
            cases[case] = row
            after = journal.time
    _need(all(_snapshot(home, path) == stamps[path] for path in files))
    return dict(boot=pins.boot, correlation=request["correlation"], cases=cases,
                members={name: _sha(data) for name, data in files.items()})


def main():
    _need(sys.argv[0] == "-c" and len(sys.argv) == 2 and sys.flags.isolated and sys.flags.no_site
          and sys.dont_write_bytecode and sys.flags.optimize == 0 and sys.executable == "/usr/bin/python3")
    target = "/home/vpnfixture"
    home = os.open(target, _DIR)
    try:
        before = os.fstat(home)
        _need(before.st_uid == before.st_gid == os.getuid() == os.getgid() == 1000 and not before.st_mode & 0o022)
        data = witness(home, _object(sys.argv[1].encode()))
        _need(os.path.samestat(before, os.stat(target, follow_symlinks=False)))
        print(json.dumps(data, sort_keys=True, separators=(",", ":")))
    finally:
        os.close(home)


if __name__ == "__main__":
    main()
