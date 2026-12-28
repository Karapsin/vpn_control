"""Guest-only owner of one loopback traffic fixture on disposable Ubuntu.

The direct live recipe supplies the complete file to isolated Python. A separate
waiter records the child's natural exit. Only that original generation can
receive an exclusive empty stop marker. There is no signal or retry path.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import stat
import subprocess as sp
import sys
import threading
import time

HOME = Path("/home/vpnfixture")
ROOT = HOME / "traffic"
DRIVER = "/opt/tui-drivers-a/scripts/integration/linux_acceptance_traffic.py"
PYTHON = "/usr/bin/python3"
SERVER = [PYTHON, "-IB", DRIVER, "--directory", str(ROOT), "serve"]
PROC = Path("/proc")
PORTS = {28081, 28082, 28083, 28444}
URL = "https://198.51.100.42:28443/traffic"
SUB = "https://127.0.0.1:28444/sub"
LIMIT = 4096
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}").fullmatch


def need(test):
    if not test:
        raise ValueError("unqualified fixture")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stamp(path, mode):
    info = path.lstat()
    need(info.st_uid == os.getuid() and info.st_mode == mode and path.resolve(strict=True) == path)
    return info


def read(path, limit=LIMIT):
    before = stamp(path, stat.S_IFREG | 0o600)
    need(before.st_nlink == 1 and before.st_size <= limit)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        need(os.path.samestat(before, os.fstat(f.fileno())))
        raw = f.read(limit + 1)
        after = stamp(path, before.st_mode)
        need(len(raw) == before.st_size and os.path.samestat(before, after)
             and before.st_ctime_ns == after.st_ctime_ns and after.st_nlink == 1)
    return raw


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def store(name, raw):
    need(len(raw) <= LIMIT)
    with (ROOT / name).open("xb") as file:
        need(file.write(raw) == len(raw))
        file.flush()
        os.fsync(file.fileno())
    sync(ROOT)
    need(read(ROOT / name) == raw)


def absent(name):
    return not os.path.lexists(ROOT / name)


def directory():
    info = stamp(ROOT, stat.S_IFDIR | 0o700)
    return [info.st_dev, info.st_ino]


def quiet():
    def output(*args):
        return sp.check_output(args, stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15).decode().strip()

    actors = set(output("/usr/bin/ps", "-eo", "comm=").split())
    need(actors and not actors.intersection({
        "vpn-control", "sing-box", "pkexec", "pkttyagent", "apt", "apt-get", "dpkg", "dnf", "dnf5",
        "rpm", "pacman", "packagekitd", "trayer", "xterm", "Xvfb", "script", "polkit-mate-aut"}))
    need(not output("/usr/sbin/ip", "-o", "link", "show", "type", "tun"))
    need(not os.path.lexists("/var/lib/vpn-control-install-jobs"))
    need(output("/usr/bin/passwd", "-S", "vpnfixture").split()[:2] == ["vpnfixture", "L"])

    def fail(error):
        raise error

    for folder in HOME.glob("case-*"):
        stamp(folder, stat.S_IFDIR | 0o700)
        for _, dirs, files in os.walk(folder, onerror=fail):
            need(not {"activation.port", "private-fixture-auth", "failure.txt"}.intersection(dirs + files))


def actor(pid, argv, session, parent=None, ticks=None):
    need(type(pid) is int and pid > 1)
    root = PROC / str(pid)

    def identity():
        fields = (root / "stat").read_bytes().rsplit(b") ", 1)[1].split()
        need(fields[0] not in (b"X", b"Z", b"x") and int(fields[3]) == session
             and (parent is None or int(fields[1]) == parent)
             and int(fields[19]) > 0 and (ticks is None or int(fields[19]) == ticks))
        ids = [row.split()[1:] for row in (root / "status").read_text().splitlines() if row.startswith("Uid:")]
        need(root.stat().st_uid == os.getuid() and ids == [[str(os.getuid())] * 4]
             and (root / "exe").samefile(PYTHON))
        return int(fields[19])

    before = identity()
    need((root / "cmdline").read_bytes() == b"\0".join(map(os.fsencode, argv)) + b"\0"
         and identity() == before)
    return before


def listeners(pid=None):
    active = {}
    for family in ("tcp", "tcp6"):
        for line in (PROC / "net" / family).read_text().splitlines()[1:]:
            row = line.split()
            address, port = row[1].split(":")
            port = int(port, 16)
            if row[3] == "0A" and port in PORTS | {28443}:
                need(pid is not None and family == "tcp" and address == "0100007F"
                     and port not in active and int(row[7]) == os.getuid())
                active[port] = "socket:[" + row[9] + "]"
    if pid is not None:
        owned = set()
        for fd in (PROC / str(pid) / "fd").iterdir():
            try:
                owned.add(os.readlink(fd))
            except FileNotFoundError:
                continue
        need(set(active) == PORTS and len(set(active.values())) == 4 and set(active.values()) <= owned)


def drain(pipe, name, results):
    # The fixture normally emits no bytes. Preserve at most 4 KiB per pipe on an error.
    sample, count = bytearray(), 0
    with pipe:
        while chunk := pipe.read(65536):
            count += len(chunk)
            sample.extend(chunk[:LIMIT - len(sample)])
    store(name, sample)
    results[name] = count


def wait_child(request, wait_argv):
    intent = read(ROOT / "owner-intent.json")
    need(intent == encode(request) and all(absent(x) for x in ("ready.json", "stop", "owner-exit.json")))
    pid = os.getpid()
    born = actor(pid, wait_argv, pid)
    generation = dict(root=directory(), intent=sha(intent), waiterPid=pid, waiterTicks=born)
    store("owner-launch.json", encode(generation))
    child = sp.Popen(SERVER, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, close_fds=True)
    observed = {}
    workers = [threading.Thread(target=drain, args=(pipe, name, observed))
               for pipe, name in ((child.stdout, "owner-out"), (child.stderr, "owner-err"))]
    for worker in workers:
        worker.start()
    try:
        generation.update(pid=child.pid, ticks=actor(child.pid, SERVER, pid, pid))
        store("owner-child.json", encode(generation))
        store("owner-started", b"")
    finally:
        code = child.wait()
        for worker in workers:
            worker.join()
        receipt = dict(exit=code, bytes=observed, generation=sha(encode(generation)),
                       stopped=not absent("stop"))
        store("owner-exit.json", encode(receipt))
    need(code == 0 and receipt["stopped"] and observed == {"owner-out": 0, "owner-err": 0})


def generation(request):
    intent = read(ROOT / "owner-intent.json")
    need(intent == encode(request) and read(ROOT / "owner-started") == b"")
    child = read(ROOT / "owner-child.json")
    row = json.loads(child)
    need(row.keys() == {"root", "intent", "waiterPid", "waiterTicks", "pid", "ticks"}
         and child == encode(row) and row["intent"] == sha(intent) and row["root"] == directory()
         and all(type(row[k]) is int and row[k] > 1 for k in ("waiterPid", "waiterTicks", "pid", "ticks"))
         and row["waiterPid"] != row["pid"] and row["waiterTicks"] <= row["ticks"])
    head = {k: v for k, v in row.items() if k not in ("pid", "ticks")}
    need(read(ROOT / "owner-launch.json") == encode(head))
    raw = read(ROOT / "ready.json")
    ready = dict(pid=row["pid"], socks=dict(A=28081, B=28082, slow=28083), url=URL,
                 subscription=SUB, boot=request["boot"], start=str(row["ticks"]))
    need(raw == json.dumps(ready).encode())
    return dict(row, readySha256=sha(raw))


def alive(request, wait_argv, expected=None):
    row = generation(request)
    need(expected is None or encode(expected) == encode(row))
    waiter, pid = row["waiterPid"], row["pid"]
    need(absent("stop") and absent("owner-exit.json"))
    actor(waiter, wait_argv, waiter, ticks=row["waiterTicks"])
    actor(pid, SERVER, waiter, waiter, row["ticks"])
    listeners(pid)
    actor(pid, SERVER, waiter, waiter, row["ticks"])
    need(absent("stop") and absent("owner-exit.json") and generation(request) == row)
    return row


def begin(request, wait_argv):
    listeners()
    ROOT.mkdir(mode=0o700)
    sync(HOME)
    directory()
    store("owner-intent.json", encode(request))
    waiter = sp.Popen(wait_argv, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                      start_new_session=True, close_fds=True)
    deadline = time.monotonic() + 60
    while absent("ready.json") or absent("owner-started"):
        need(time.monotonic() < deadline and waiter.poll() is None)
        time.sleep(0.1)
    row = alive(request, wait_argv)
    need(waiter.pid == row["waiterPid"] and waiter.poll() is None)
    return row


def finish(request, wait_argv, expected):
    row = alive(request, wait_argv, expected)
    store("stop", b"")
    deadline = time.monotonic() + 45
    while any(os.path.lexists(PROC / str(row[k])) for k in ("pid", "waiterPid")):
        need(time.monotonic() < deadline)
        time.sleep(0.1)
    listeners()
    quiet()
    need(generation(request) == expected and read(ROOT / "stop") == b"")
    reduced = {k: v for k, v in row.items() if k != "readySha256"}
    receipt = dict(exit=0, bytes={"owner-out": 0, "owner-err": 0}, generation=sha(encode(reduced)), stopped=True)
    need(read(ROOT / "owner-exit.json") == encode(receipt))
    need(read(ROOT / "owner-out") == read(ROOT / "owner-err") == b"")
    return dict(waited=receipt, readySha256=row["readySha256"], stopSha256=sha(b""))


def installed(request):
    raw = read(HOME / "tui/installed.json", 1 << 20)
    need(sha(raw) == request["installed"])
    data = json.loads(raw)
    need(data["mode"] == "fresh" and data["boot"] == request["boot"])
    tree = data["installations"]["target"]["tree"]
    jar, = [name for name in tree if re.fullmatch("/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+[.]jar", name)]
    need(tree.keys() == {"/opt/vpn-control/bin/vpn-control", jar})
    for name, digest in tree.items():
        path = Path(name)
        need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1
             and 0 < path.stat().st_size <= 384 << 20
             and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (path, *path.parents)))
        with path.open("rb") as f:
            need(hashlib.file_digest(f, "sha256").hexdigest() == digest)


def main(mode, serialized, observed):
    os.umask(0o077)
    need(sys.orig_argv[:3] == [PYTHON, "-IBS", "-c"] and sys.argv[0] == "-c" and sys.flags.optimize == 0
         and mode in ("clear", "begin", "wait", "check", "stop")
         and len(serialized) <= LIMIT and len(observed) <= LIMIT)
    need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000
         and pwd.getpwuid(1000).pw_name == "vpnfixture" and Path.cwd() == HOME
         and HOME.resolve(strict=True) == HOME and HOME.stat().st_uid == 1000)
    request = json.loads(serialized)
    expected = json.loads(observed)
    need(request.keys() == {"boot", "binding", "collector", "driver", "installed", "owner"}
         and UUID4(request["boot"]) and UUID4(request["collector"]) and request["boot"] != request["collector"]
         and all(re.fullmatch("[a-f0-9]{64}", request[k]) for k in ("binding", "driver", "installed", "owner"))
         and request["owner"] == sha(sys.orig_argv[3].encode()) and encode(request).decode() == serialized
         and encode(expected).decode() == observed)
    need((PROC / "sys/kernel/random/boot_id").read_text().strip() == request["boot"])
    path = Path(DRIVER)
    need(path.resolve(strict=True) == path and path.lstat().st_mode == stat.S_IFREG | 0o444
         and path.stat().st_uid == 0 and path.stat().st_nlink == 1 and path.stat().st_size <= 1 << 20)
    with path.open("rb") as f:
        need(hashlib.file_digest(f, "sha256").hexdigest() == request["driver"])
    release = platform.freedesktop_os_release()
    need(release["ID"] == "ubuntu" and release["VERSION_ID"] == "24.04"
         and platform.node() == "vpn-install-x86" and platform.machine() == "x86_64"
         and sp.check_output(["/usr/bin/systemd-detect-virt", "--vm"], stdin=sp.DEVNULL,
                             stderr=sp.DEVNULL, timeout=10).strip() == b"kvm")
    installed(request)
    wait_argv = [*sys.orig_argv[:4], "wait", serialized, "null"]
    need((expected is None) == (mode in ("clear", "begin", "wait")))
    if mode == "wait":
        wait_child(request, wait_argv)
        return
    quiet()
    if mode == "clear":
        need(not os.path.lexists(ROOT))
        listeners()
    elif mode == "begin":
        print(encode(begin(request, wait_argv)).decode())
    elif mode == "check":
        alive(request, wait_argv, expected)
    elif mode == "stop":
        print(encode(finish(request, wait_argv, expected)).decode())
    else:
        raise ValueError("unrecognized observation")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except BaseException:
        raise SystemExit(90) from None
