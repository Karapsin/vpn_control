"""Seal one fixed, private installed Linux TUI receipt set in its original disposable VM.

Issue the plan on the host from the independent offline validator's literal
inventory. Stage just this file and plan.json as read-only root-owned files.
The guest accepts no paths and never starts a scenario or installer.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import platform
import pwd
import re
import stat
import subprocess
import sys
import tarfile
from contextlib import contextmanager
from pathlib import Path

_HOME = Path("/home/vpnfixture")
_BOOT = Path("/proc/sys/kernel/random/boot_id")
_SCRIPT = "scripts/integration/linux_tui_collect.py"
_UUID = re.compile(r"(?!00000000-0000-0000-0000-000000000000)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_SHA = re.compile("[0-9a-f]{64}")
_PACKAGES = {
    "deb": "metadata audit-before plan install owner identity audit-after verify",
    "rpm": "metadata install owner verify",
    "arch": "install capabilities",
}
_CLIENTS = {"smoke": 1, "locations": 2, "routing": 1, "subscriptions": 3, "preferences": 1,
            "credentials": 1, "language": 1, "conflict": 2, "operations": 2}
_LIVE = {"subscription": 1, "gui": 3, "runtime": 4}
_METHODS = ("keyboard", "mixed", "mouse")
_TERMINALS = ("pty", "xterm")
_STATE = "TUI Москва/"
_DOCS = "Files 東京/"
_COPIES = "verified-runtime-copies.json"
_MIB = 1024 * 1024
_LIMITS = {"package": (2 * _MIB, 4 * _MIB), "live": (48 * _MIB, 8 * _MIB),
           "package-update": (14 * _MIB, 8 * _MIB)}
_DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW


def _need(value):
    if not value:
        raise ValueError("Unverified TUI evidence")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def _json(raw):
    def checked(pairs):
        data = dict(pairs)
        _need(len(pairs) == len(data))
        return data

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=checked, parse_constant=lambda _: _need(False))
    _need(type(data) is dict)
    return data


def _profile(family, kind):
    _need(family in _PACKAGES)
    if kind in ("fresh", "upgrade"):
        return "package"
    if kind in ("autostart", "live"):
        _need(family == "deb")
        return "live"
    _need(kind in {"update-" + method for method in _METHODS})
    return "package-update"


def _package(family, mode, run):
    _need(re.fullmatch("pass-[a-z_0-9]{8}", run))
    files = {"tui/intent.json", "tui/installed.json", f"tui/{run}/result.json"}
    for label in (("base", "target") if mode == "upgrade" else ("target",)):
        folder = f"tui/{label}/"
        files.update((folder + "result.json", folder + "controller.pid"))
        commands = _PACKAGES[family].split() + ["version", "status", "read", "check-off", "quit"]
        if label == "base" or mode == "fresh":
            commands.extend(("save", "reread"))
        for command in commands:
            files.update(folder + command + "." + suffix for suffix in ("intent", "pid", "exit"))
            if command != "install":
                files.add(folder + command + ".out")
    for terminal in _TERMINALS:
        path = f"tui/{run}/{terminal}"
        files.update(path + "." + suffix for suffix in ("intent", "pid", "exit", "out", "err"))
        files.add(path + "/inputs.json")
        for method in _METHODS:
            for case, clients in _CLIENTS.items():
                root = f"{path}/{terminal}-{method}-{case}/"
                files.add(root + "events.jsonl")
                for i in range(1, clients + 1):
                    files.update(f"{root}tty-{i}/{item}" for item in ("app", "before", "after", "size"))
    return dict.fromkeys(files, 65536), []


def _live(kind):
    files, copies = {_COPIES}, []
    if kind == "live":
        for item in ("ready.json", "traffic.jsonl", "subscription.jsonl", "probes.jsonl"):
            files.add("traffic/" + item)
    for case, clients in (_LIVE if kind == "live" else {"autostart": 1}).items():
        for terminal in (("xterm",) if case == "gui" else _TERMINALS):
            top = f"case-{case}-{terminal}/"
            files.add(top + "inputs.json")
            for method in _METHODS:
                root = f"{top}{terminal}-{method}-{case}/"
                files.update(root + item for item in ("events.jsonl", _STATE + "workspace.json",
                                                       _STATE + "vpn-control.lock"))
                if case == "subscription":
                    files.update(root + _DOCS + item for item in ("locations.json", "CLI subscription.json"))
                if case in ("gui", "runtime"):
                    files.add(root + _DOCS + "settings.json")
                    copies.append(root + _STATE + "runtime/tools/sing-box")
                if case == "gui":
                    files.add(root + _STATE + "frontend.lock")
                if case == "runtime":
                    copies.extend(root + _STATE + "validation/" + item
                                  for item in ("tools/sing-box", "vpn-control-probe-sing-box"))
                for i in range(1, clients + 1):
                    names = ("app", "before", "after", "size")
                    if terminal == "xterm":
                        names += ("output.ansi", "recorder")
                    files.update(f"{root}tty-{i}/{item}" for item in names)
    return {path: 2 * _MIB if path.endswith("output.ansi") else _MIB for path in files}, sorted(copies)


def _update(method):
    files = {}
    for case, terminal in (("update", "pty"), ("update", "xterm"), ("install", "pty")):
        top = f"case-{case}-{terminal}/"
        files[top + "inputs.json"] = 8192
        for mode in _METHODS if case == "update" else (method,):
            folder = f"{top}{terminal}-{mode}-{case}/"
            files[folder + "events.jsonl"] = 65536
            for name in ("before", "after", "size"):
                files[folder + "tty-1/" + name] = 512
            if terminal == "xterm":
                files[folder + "tty-1/output.ansi"] = 4 * _MIB
                files[folder + "tty-1/xterm.log"] = 65536
                files[folder + "Xvfb.log"] = 65536
    return files, []


def _layout(plan):
    family, kind = plan["family"], plan["kind"]
    profile = _profile(family, kind)
    _need(plan["profile"] == profile)
    if profile == "package":
        return _package(family, kind, plan["passName"])
    _need(plan["passName"] is None)
    if profile == "live":
        return _live(kind)
    return _update(kind.removeprefix("update-"))


def issue_plan(*, family, kind, boot, token, source_sha, manifest_sha256, names, pass_name=None,
               runtime_sha256=None, runtime_bytes=None, update=None):
    """Host only. Supply names from receipt_names() or inventory(), never a guest listing."""
    plan = dict(version=1, family=family, kind=kind, profile=_profile(family, kind),
                token=token, boot=boot, sourceSha=source_sha, manifestSha256=manifest_sha256,
                passName=pass_name, names=sorted(names), update=update,
                collectorSha256=digest(Path(__file__).read_bytes()))
    _, omitted = _layout(plan)
    if omitted:
        plan["runtime"] = dict(sha256=runtime_sha256, size=runtime_bytes, paths=omitted)
    else:
        _need(runtime_sha256 is None and runtime_bytes is None)
        plan["runtime"] = None
    raw = canonical(plan)
    _validate(raw, digest(raw), token, boot, plan["collectorSha256"])
    return raw


def _validate(raw, expected, token, boot, script):
    _need(len(raw) <= 65536 and digest(raw) == expected and _UUID.fullmatch(token)
          and _UUID.fullmatch(boot) and boot != token)
    plan = _json(raw)
    _need(canonical(plan) == raw and plan.keys() == {
        "version", "family", "kind", "profile", "token", "boot", "sourceSha", "manifestSha256",
        "passName", "names", "update", "runtime", "collectorSha256"})
    _need(type(plan["version"]) is int and plan["version"] == 1 and plan["boot"] == boot
          and plan["token"] == token and plan["collectorSha256"] == script
          and _SHA.fullmatch(plan["manifestSha256"]) and re.fullmatch("[0-9a-f]{40}", plan["sourceSha"]))
    allowed, omitted = _layout(plan)
    _need(plan["names"] == sorted(allowed))
    runtime = plan["runtime"]
    if omitted:
        _need(type(runtime) is dict and runtime.keys() == {"paths", "size", "sha256"} and runtime["paths"] == omitted
              and type(runtime["size"]) is int and 0 < runtime["size"] <= 128 * _MIB
              and isinstance(runtime["sha256"], str) and _SHA.fullmatch(runtime["sha256"]))
    else:
        _need(runtime is None)
    update = plan["update"]
    if plan["profile"] == "package-update":
        _need(type(update) is dict and update.keys() == {"correlationId", "sourceFingerprint", "targetSha256"}
              and _UUID.fullmatch(update["correlationId"]) and _SHA.fullmatch(update["sourceFingerprint"])
              and _SHA.fullmatch(update["targetSha256"]))
    else:
        _need(update is None)
    return plan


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


def _sources(home, plan):
    allowed, copies = _layout(plan)
    _need(sorted(allowed) == plan["names"])
    names = (set(allowed) - {_COPIES}) | set(copies)
    return digest(canonical({path: _snapshot(home, path, executable=path in copies) for path in names}))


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


def _write(parent, name, data):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        _need(stream.write(data) == len(data))
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(parent)
    stored, stamp = _read(parent, name, len(data))
    _need(stored == data)
    return stamp


def _copies(plan):
    runtime = plan["runtime"]
    copies = [dict(path=path, size=runtime["size"], sha256=runtime["sha256"], mode=stat.S_IFREG | 0o700)
              for path in runtime["paths"]] if runtime else []
    return canonical(dict(boot=plan["boot"], count=len(copies), files=copies))


def _package_identity(plan, path, raw):
    if path.endswith(".exit"):
        rc = _json(raw)["rc"]
        _need(type(rc) is int and rc == 0)
    if path in ("tui/intent.json", "tui/installed.json", f'tui/{plan["passName"]}/result.json'):
        data = _json(raw)
        _need(data["boot"] == plan["boot"] and data["evidence"] == str(_HOME / "tui")
              and data["manifestSha256"] == plan["manifestSha256"])
        if path.endswith("result.json"):
            _need(data["method"] == "all" and data["tier"] == "full"
                  and data["results"] == {"pty": "passed", "xterm": "passed"})
        else:
            _need(data["mode"] == plan["kind"])
        if path == "tui/intent.json":
            stage = data["input"]
            manifest = (json.dumps(stage, sort_keys=True, indent=2) + "\n").encode()
            _need(digest(manifest) == plan["manifestSha256"] and stage["family"] == plan["family"]
                  and stage["targetSha"] == plan["sourceSha"])


def _journals(plan, path, raw):
    rows = [_json(line) for line in raw.splitlines()]
    names = [e["event"] for e in rows]
    _need(names[-1] == "passed" and names.count("passed") == 1 and "failed" not in names)
    if plan["profile"] == "package":
        return
    case = path.split("/")[0].split("-")[1]
    _need(names[0] == "guest" and rows[0]["boot"] == plan["boot"] and rows[0]["case"] == case)
    if plan["profile"] == "package-update":
        pins = plan["update"]
        fixture = rows[1]
        _need(names[1] == "update-fixture" and fixture["correlation"] == pins["correlationId"]
              and fixture["source"] == pins["sourceFingerprint"] and fixture["digest"] == pins["targetSha256"])
        markers = ("install-binding", "native-authorized-input", "protected", "replacement")
        observed = [name for name in names if name in markers]
        _need(observed == (list(markers) if case == "install" else []))
        if case == "install":
            protected = rows[names.index("protected")]
            _need(protected["phase"] == "SUCCEEDED" and protected["code"] == "OK"
                  and protected["job"] == rows[names.index("replacement")]["job"]
                  and rows[names.index("native-authorized-input")].keys() == {"event", "time", "identitySelected"}
                  and type(rows[names.index("native-authorized-input")]["identitySelected"]) is bool)


def _check(plan, path, raw):
    _need(b"\x00" not in raw and not re.search(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", raw))
    if path == _COPIES:
        _need(raw == _copies(plan))
    if path.endswith("/events.jsonl"):
        _journals(plan, path, raw)
    if plan["profile"] == "package":
        _package_identity(plan, path, raw)
    elif path.endswith("/inputs.json"):
        inputs = _json(raw)
        _need(len(inputs) == 9 and all(_SHA.fullmatch(x) for x in inputs.values())
              and digest(canonical(inputs)) == plan["manifestSha256"])
    elif path.endswith("/workspace.json"):
        # Only the closed fixture profiles are allowed in live workspace receipts.
        doc = _json(raw)
        state = doc["persisted_state"]
        _need(doc["resume_connection_on_launch"] is False and state["is_vpn_running"] is False
              and state["profile_url"] in ("", "https://127.0.0.1:28444/sub"))
        for row in doc["locations"]:
            profile = json.loads(row["raw_link"])
            _need(profile["raw_link"] in ("socks://127.0.0.1:28081#A", "socks://127.0.0.1:28082#B"))
    elif path.endswith(".lock"):
        _need(re.fullmatch(rb"[1-9][0-9]{0,7}", raw))


def _clean(home, plan):
    # lstat only. Never open a credential directory or failure transcript.
    for path in plan["names"]:
        if path.endswith("/events.jsonl"):
            root = path.removesuffix("events.jsonl")
            _absent(home, root + "failure.txt")
            _absent(home, root + "private-fixture-auth")


class _Buffer(io.BytesIO):
    def write(self, data):
        _need(self.tell() + len(data) <= self.limit)
        return super().write(data)


def _compress(plan, read):
    caps, copies = _layout(plan)
    _need(sorted(caps) == plan["names"] and copies == (plan["runtime"] or {}).get("paths", []))
    limit, compressed = _LIMITS[plan["profile"]]
    result = _Buffer()
    result.limit = compressed
    total = 0
    with gzip.GzipFile(filename="", fileobj=result, mode="wb", mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode="w:", format=tarfile.USTAR_FORMAT, encoding="utf-8") as archive:
            for path in plan["names"]:
                data = read(path, caps[path])
                _need(len(data) <= caps[path])
                _check(plan, path, data)
                total += len(data)
                _need(total <= limit)
                item = tarfile.TarInfo(path)
                item.size = len(data)
                item.uid, item.gid, item.mode = os.getuid(), os.getgid(), 0o600
                archive.addfile(item, fileobj=io.BytesIO(data))
    return result.getvalue(), total


def _pack(home, plan):
    stamps = {}

    def read(path, limit):
        if path == _COPIES:
            runtime = plan["runtime"]
            if runtime:
                for name in runtime["paths"]:
                    fingerprint, stamps[name] = _read(home, name, runtime["size"], executable=True)
                    _need(fingerprint == runtime["sha256"])
            return _copies(plan)
        data, stamps[path] = _read(home, path, limit)
        return data

    _clean(home, plan)
    archive, raw_size = _compress(plan, read)
    _clean(home, plan)
    sources = digest(canonical(stamps))
    _need(_sources(home, plan) == sources)
    return archive, raw_size, sources


def _summary(plan, archive, raw_size, sources):
    _need(type(raw_size) is int and 0 < raw_size <= _LIMITS[plan["profile"]][0])
    return dict(state="sealed", token=plan["token"], boot=plan["boot"], planSha256=digest(canonical(plan)),
                archiveSha256=digest(archive), bytes=len(archive), rawBytes=raw_size, members=len(plan["names"]),
                sourceIdentitiesSha256=sources)


def _readback(home, directory, plan):
    record, seal_stamp = _read(directory, "seal.json", 2048)
    seal = _json(record)
    data, stamp = _read(directory, "private.tar.gz", _LIMITS[plan["profile"]][1])
    summary = _summary(plan, data, seal["rawBytes"], _sources(home, plan))
    _need(data and record == canonical(dict(summary, archiveStamp=stamp)))
    # A same-user file named seal.json alone must never authorize an arbitrary
    # byte stream. Reproduce the exact canonical archive from its allowed rows.
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
        def read(path, limit):
            item = tarfile.TarInfo.frombuf(stream.read(512), "utf-8", "strict")
            _need(item.name == path and item.type == tarfile.REGTYPE and 0 <= item.size <= limit)
            body = stream.read(item.size)
            _need(len(body) == item.size and stream.read(-item.size % 512) == bytes(-item.size % 512))
            return body

        _need(_compress(plan, read) == (data, seal["rawBytes"]))
    _need(_snapshot(directory, "seal.json") == seal_stamp and _snapshot(directory, "private.tar.gz") == stamp)
    _need(_sources(home, plan) == summary["sourceIdentitiesSha256"])
    return summary, data


def _session(home, plan, action, expected_archive, check_identity):
    """Never fill, replace or retry an existing partial token directory."""
    _need(_UUID.fullmatch(plan["token"]) and action in ("seal", "status", "collect"))
    token_dir = ".tui-collect-" + plan["token"]
    created = False
    check_identity()
    if action == "seal":
        try:
            os.mkdir(token_dir, 0o700, dir_fd=home)
        except FileExistsError:
            pass
        else:
            os.fsync(home)
            created = True
    with _directory(home, token_dir) as directory:
        if created:
            data, raw_size, sources = _pack(home, plan)
            check_identity()
            stamp = _write(directory, "private.tar.gz", data)
            summary = _summary(plan, data, raw_size, sources)
            _write(directory, "seal.json", canonical(dict(summary, archiveStamp=stamp)))
        summary, data = _readback(home, directory, plan)
        _clean(home, plan)
    check_identity()
    if action == "collect":
        _need(expected_archive == summary["archiveSha256"])
        return data
    return canonical(summary) + b"\n"


def _root_file(path):
    before = path.lstat()
    _need(before.st_uid == 0 and before.st_mode == (stat.S_IFREG | 0o444)
          and before.st_nlink == 1 and 0 < before.st_size <= 65536)
    with os.fdopen(os.open(path, _FILE), "rb") as stream:
        _need(_stamp(os.fstat(stream.fileno())) == _stamp(before))
        data = stream.read(before.st_size + 1)
        _need(len(data) == before.st_size
              and _stamp(before) == _stamp(os.fstat(stream.fileno())) == _stamp(path.lstat()))
        return data


def _guest(token, boot, plan_sha):
    _need(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode
          and platform.machine() == "x86_64" and _BOOT.read_text().strip() == boot)
    account = pwd.getpwuid(os.getuid())
    _need((os.getuid(), os.geteuid(), os.getgid(), os.getegid(), account.pw_name, account.pw_dir)
          == (1000, 1000, 1000, 1000, "vpnfixture", str(_HOME)))
    _need(subprocess.check_output(["/usr/bin/systemd-detect-virt", "--vm"], timeout=5, stdin=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL).strip() == b"kvm")
    for path in (Path("/"), Path("/home"), Path("/opt")):
        info = path.lstat()
        _need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    stage = Path("/opt") / ("tui-collect-" + token)
    _need(Path(__file__) == stage / _SCRIPT)
    for path in (stage, stage / "scripts", stage / "scripts/integration"):
        info = path.lstat()
        _need(info.st_uid == 0 and info.st_mode == (stat.S_IFDIR | 0o555))
    plan = _validate(_root_file(stage / "plan.json"), plan_sha, token, boot, digest(_root_file(stage / _SCRIPT)))
    distro, version = {"deb": ("ubuntu", "24.04"), "rpm": ("fedora", "44"), "arch": ("arch", None)}[plan["family"]]
    release = platform.freedesktop_os_release()
    _need(release.get("ID") == distro and (version is None or release.get("VERSION_ID") == version)
          and (distro != "fedora" or release.get("VARIANT_ID") == "cloud"))
    return plan


def _run(args):
    _need(args and args[0] in ("seal", "status", "collect"))
    action = args[0]
    keys = {"--token", "--boot", "--plan-sha256"}
    if action == "collect":
        keys.add("--archive-sha256")
    _need(len(args) == 2 * len(keys) + 2 and args.count("--confirm-owned-disposable-guest") == 1)
    args = [v for v in args[1:] if v != "--confirm-owned-disposable-guest"]
    options = dict(zip(args[::2], args[1::2]))
    _need(options.keys() == keys)
    token, boot, plan_sha = (options[k] for k in ("--token", "--boot", "--plan-sha256"))
    _need(_UUID.fullmatch(token) and _UUID.fullmatch(boot) and _SHA.fullmatch(plan_sha))
    archive = options.get("--archive-sha256")
    _need(action != "collect" or _SHA.fullmatch(archive))
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(HOME=str(_HOME), USER="vpnfixture", LANG="C.UTF-8", PATH="/usr/bin:/bin")
    plan = _guest(token, boot, plan_sha)
    home = os.open(_HOME, _DIR)
    try:
        initial = os.fstat(home)

        def check_identity():
            current = _HOME.lstat()
            _need(os.path.samestat(initial, current) and current.st_uid == current.st_gid == 1000
                  and not current.st_mode & 0o022 and _BOOT.read_text().strip() == boot)

        data = _session(home, plan, action, archive, check_identity)
        _need(plan == _guest(token, boot, plan_sha))
        return data
    finally:
        os.close(home)


if __name__ == "__main__":
    try:
        response = _run(sys.argv[1:])
    except Exception:
        print('{"state":"unverified"}', file=sys.stderr)
        raise SystemExit(1) from None
    sys.stdout.buffer.write(response)
