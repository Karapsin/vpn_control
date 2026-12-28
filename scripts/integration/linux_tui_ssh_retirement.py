"""Fixed, non-activating guest observations for two isolated functional tests.

Only seal writes one receipt-only private spool. Cleanup is observational.
The original six-row guest owner alone controls its disposable children.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import uuid

SSH_LIMIT = (4 << 20) + 65536
SSH_TASK = "9fd67f215e9ad0b7bdb533d40286cf46cf259fecaea07465505b7ded98351cec"


def ssh_require(ok):
    if not ok:
        raise ValueError("unreconciled guest task")


def ssh_line(item):
    return (json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def ssh_digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ssh_identity(p, uid=1000, folder=False):
    s = p.lstat()
    mode = (0o700 if folder else 0o600) if uid else (0o555 if folder else 0o444)
    ssh_require(p.resolve(strict=True) == p and s.st_uid == uid and stat.S_IMODE(s.st_mode) == mode
                and (stat.S_ISDIR(s.st_mode) if folder else stat.S_ISREG(s.st_mode) and s.st_nlink == 1))
    return [s.st_dev, s.st_ino] if folder else [s.st_dev, s.st_ino, s.st_ctime_ns, s.st_size]


def ssh_file(p, limit=65536, uid=1000):
    before = ssh_identity(p, uid)
    ssh_require(0 < before[-1] <= limit)
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        ssh_require(os.path.samestat(p.lstat(), os.fstat(f.fileno())))
        raw = f.read(limit + 1)
    ssh_require(len(raw) == before[-1] and ssh_identity(p, uid) == before)
    return raw


def ssh_retired(identity):
    """Do not terminate anything. An occupied identity, even a reused PID, is a hold."""
    pid = identity["pid"]
    ssh_require(set(identity) == {"pid", "ticks"} and type(pid) is int and 1 < pid < 2**23
                and type(identity["ticks"]) is int and identity["ticks"] > 0)
    try:
        (Path("/proc") / str(pid)).lstat()
    except FileNotFoundError:
        return
    raise ValueError("worker still present")


def ssh_absent(p):
    try:
        p.lstat()
    except FileNotFoundError:
        return
    raise ValueError("remaining fixture")


def ssh_quiet(case, token, ready, work):
    ssh_retired(ready["traffic"])
    scratch = work / ".desktop-state"
    ssh_identity(scratch, folder=True)
    if case == "ssh":
        ns = "vc-" + token[:8]
        ssh_require(ready["namespace"] == ns and len(ready["jobs"]) == 3)
        for obj in ready["jobs"]:
            ssh_retired(obj)
        ssh_absent(Path("/run/netns") / ns)
        ssh_absent(Path("/sys/class/net") / (ns + "s"))
        ssh_require(not sp.check_output(["ip", "-o", "route", "show", "192.0.2.0/30"],
                                        stdin=sp.DEVNULL, timeout=15))
        names = {"ssh": ("profile", "host", "wrong", "replacement", "authorized", "traffic.key")}
    else:
        ssh_require(ready["port"] == 28723)
        ssh_retired(ready["ssh"])
        names = {"drop": ("authorized", "client", "host"), "traffic": ("traffic.key",)}
    for directory, forbidden in names.items():
        base = scratch / directory
        ssh_identity(base, folder=True)
        for name in forbidden:
            ssh_absent(base / name)  # Existence only, no private reads.
    for family in ("tcp", "tcp6"):
        listeners = (Path("/proc/net") / family).read_text().splitlines()[1:]
        ports = {28722, 28723, 28888, 28081, 28082, 28083, 28443, 28444, 28445}
        ssh_require(not any(line.split()[3] == "0A" and int(line.split()[1].split(":")[1], 16) in ports
                            for line in listeners))
    ssh_require(not sp.check_output(["ip", "-o", "link", "show", "type", "tun"],
                                    stdin=sp.DEVNULL, timeout=15))


def ssh_generation(expected):
    boot, token, case = (expected[k] for k in ("boot", "token", "case"))
    ssh_require(case in ("ssh", "ssh-drop") and token != boot and
                all(str(uuid.UUID(x, version=4)) == x for x in (boot, token))
                and Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot
                and os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 1000)
    home = Path("/home/vpnfixture")
    work = home / ("tui-ssh-" + token)
    root = Path("/opt") / ("tui-ssh-" + token)
    ssh_identity(root, 0, True)
    ssh_require({p.name for p in root.iterdir()} == {"plan.json", "supervisor.py"}
                and ssh_digest(ssh_file(root / "plan.json", 32768, 0)) == expected["plan"]
                and ssh_digest(ssh_file(root / "supervisor.py", 1 << 20, 0)) == SSH_TASK)
    identity = ssh_identity(work, folder=True)
    claim = dict(work=str(work), boot=boot, case=case, pin=expected["plan"])
    raw = ssh_file(work / "intent.json")
    ssh_require(raw == ssh_file(home / f".tui-ssh-once-{boot}-{case}.json") and json.loads(raw) == claim)
    ssh_absent(home / ".tui-ssh-active")
    ssh_absent(work / "current.json")
    ssh_absent(work / "failure.txt")
    worker = json.loads(ssh_file(work / "worker.json"))
    ssh_require(ssh_line(worker) == ssh_line(expected["worker"]))
    ssh_retired(worker)
    ready = ssh_file(work / "ready.json")
    result = ssh_file(work / "result.json")
    ssh_require(ssh_digest(ready) == expected["ready"] and ssh_digest(result) == expected["status"])
    row = json.loads(result)
    ssh_require(row["cleanup"] is True and row["state"] == "passed" and row["token"] == token
                and row["case"] == case and row["boot"] == boot and row["pin"] == expected["plan"])
    for term in ("pty", "xterm"):
        for method in ("keyboard", "mixed", "mouse"):
            name = f"{term}-{method}-{case}"
            space = work / "cases" / name / name / "TUI Москва"
            ssh_identity(space, folder=True)
            for stale in ("activation.port", "frontend.port"):
                ssh_absent(space / stale)
    ssh_quiet(case, token, json.loads(ready), work)
    ssh_require(identity == ssh_identity(work, folder=True))
    return work, identity


def ssh_record(expected, mode):
    """Only original successful tasks. No cleanup attempt, shell expansion or arbitrary path."""
    ssh_require(mode in ("seal", "collect", "cleanup", "terminal"))
    request = expected["request"]
    work, generation = ssh_generation(request)
    path = work / "supervised.tar.gz"
    if mode == "seal":
        blob = sys.stdin.buffer.read(SSH_LIMIT + 1)
        ssh_require(0 < len(blob) <= SSH_LIMIT and blob[:3] == b"\x1f\x8b\x08")
        with path.open("xb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    stamp = ssh_identity(path)
    raw = ssh_file(path, SSH_LIMIT)
    receipt = dict(request=request, work=generation, spool=stamp, bytes=len(raw), archiveSha256=ssh_digest(raw))
    ssh_require(ssh_identity(path) == stamp and generation == ssh_identity(work, folder=True))
    if mode == "seal":
        ssh_require(raw == blob)
        sys.stdout.buffer.write(ssh_line(receipt))
    else:
        ssh_require(ssh_line(receipt) == ssh_line(expected))
        if mode == "collect":
            sys.stdout.buffer.write(raw)
        elif mode == "cleanup":
            sys.stdout.buffer.write(ssh_line(dict(stopped=True, seal=ssh_digest(ssh_line(receipt)))))
