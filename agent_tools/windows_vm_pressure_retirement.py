"""One-way storage retirement after an original local Windows RAM admission refusal.

The caller is the trusted coordinator with an independently reviewed digest of the
private review record. This is capacity accounting only. It never executes the
reviewed operator, touches a credential, releases RAM or authorizes a start.
"""
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from scripts import native_fixture_storage as storage

# Limit this historical recovery to the independently archived non-submission.
# The packet binds the operator, inputs, source files, host and original ledger.
DEPLOYMENT = "7aa7077d-8745-45a4-b518-e845e1389791"
PACKET_SHA256 = "ec4513d71499c109ef7dc02be59e272e18601533d9e46699620c46553528774a"
REVIEW_SHA256 = "88787f492e8de92939560c8db9ac1700867903ea07c02d7e14aded9fe3a5d4e1"


def _require(ok):
    if not ok:
        raise storage.FixtureStorageError("windows_pressure_retirement_unproven")


def _pairs(items):
    result = dict(items)
    _require(len(items) == len(result))
    return result


def _encode(value):
    return json.dumps(value, sort_keys=True, allow_nan=False).encode()


def _equal(left, right):
    # Plain Python equality accepts false == 0 and true == 1.
    _require(_encode(left) == _encode(right))


def _generation(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _private_file(path, info):
    _require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
             and info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o077)


def _pinned(path, digest, *, source=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        s = os.fstat(fd)
        _require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= 8 * 1024**2
                 and path.resolve(strict=True) == path and not s.st_mode & 0o022)
        if not source:
            _private_file(path, s)
        data = stream.read(s.st_size + 1)
        _require(len(data) == s.st_size and hashlib.sha256(data).hexdigest() == digest
                 and _generation(s) == _generation(os.fstat(fd)) == _generation(path.lstat()))
        if not source:
            return json.loads(data, object_pairs_hook=_pairs)


def _absent(path):
    # A broken link or inaccessible parent is not positive absence.
    _require(path.resolve(strict=False) == path)
    try:
        path.lstat()
    except FileNotFoundError:
        return
    _require(False)


@contextmanager
def _existing_lock(path):
    import fcntl
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        _private_file(path, info)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def verify():
            _require(_generation(info) == _generation(os.fstat(fd)) == _generation(path.lstat()))

        verify()
        yield verify
        verify()
    finally:
        os.close(fd)


def _host():
    return (os.uname().nodename, Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            Path("/proc/self/mountinfo").read_text().splitlines())


def _epoch(root, op, home, authority, ledger, local):
    target = root / ".rag_index/native-environments"
    host, boot, mounts = _host()
    _require(host == "archlinux" and boot == local["boot"] and storage._UUID.fullmatch(boot))
    _require(type(local["filesystem"]) is dict and storage._filesystem(home) == local["filesystem"])
    for path, original in zip((local["filesystem"]["mount"], str(target)), local["mounts"], strict=True):
        _require([line for line in mounts if line.split()[4] == path] == [original]
                 and "rw" in original.split()[5].split(","))
    expected = {}
    for path in (home, root, op, authority, target, ledger):
        s = path.lstat()
        _require(stat.S_ISDIR(s.st_mode) and path.resolve(strict=True) == path
                 and s.st_uid == os.getuid() and not s.st_mode & 0o022)
        expected[str(path)] = list(_generation(s)[:5])
    _equal(expected, local["directories"])
    _require(authority.samefile(target))
    for leaf in ("lock", "reservations.json"):
        _require((authority / leaf).samefile(target / leaf))


def _evidence(root, op, home, authority, plans, review):
    mid = review["deploymentId"]
    key = "windows-" + mid
    packet = _pinned(op / "packet.json", review["packetSha256"])
    args = _pinned(op / "arguments.json", packet["inputSha256"])
    _require(packet["ledger"] == str(plans.directory) and packet["input"] == str(op / "arguments.json")
             and packet["sourceSha"] == review["sourceSha"] and re.fullmatch("[a-f0-9]{40}", packet["sourceSha"])
             and packet["operatorSha256"] == review["operatorSha256"])
    _pinned(op / "operator.py", review["operatorSha256"], source=True)
    pins = packet["sourcePins"]
    _require(packet["storageSha256"] == pins[str(root / "scripts/native_fixture_storage.py")])
    for name in ("agent_tools/windows_vm_deploy.py", "agent_tools/native_environment.py",
                 "agent_tools/vm_workflow.py", "scripts/native_fixture_storage.py"):
        _require(str(root / name) in pins)
    for name, digest in pins.items():
        path = Path(name)
        _require(path.suffix == ".py" and path.parent != root
                 and path.relative_to(root).parts[0] in {"agent_tools", "scripts"})
        _pinned(path, digest, source=True)
    prep = _pinned(root / ".rag_index/windows-vm-preparations" / (mid + ".json"), review["preparationSha256"])
    for field in ("spec", "setup", "image"):
        _equal(args[field], prep[field])
    vm = home / ("vc-w-" + mid[:8])
    spec = args["spec"]
    _require(spec["deploymentId"] == mid and spec["host"] == "archlinux" and spec["root"] == str(vm)
             and type(spec["diskGiB"]) is int and spec["diskGiB"] == 70)
    failures = root / ".runtime/windows-vm-preparation-failures"
    names = [p for p in failures.iterdir() if p.name.startswith(mid)]
    _require(len(names) == 1 and re.fullmatch(mid + r"-[a-f0-9]{32}\.json", names[0].name))
    failure = _pinned(names[0], review["failureSha256"])
    _equal(failure, dict(phase="reservation", errorClass="NativeEnvironmentError",
                         detail="host memory pressure is not normal", vmSubmitted=False))
    journal = op / "fixture-a-original-start-admitted"
    files = ("intent.json", "storage-admitted.json", "result.private.json", "retained.json", "closing.json")
    _require(set(files) == set(review["journal"]) == {p.name for p in journal.iterdir()})
    intent, admitted, result, retained, closing = (
        _pinned(journal / name, review["journal"][name]) for name in files)
    order = [journal / f for f in files]
    order.insert(2, names[0])
    times = [p.stat().st_mtime_ns for p in order]
    _require(times == sorted(times))
    _equal(result, dict(deploymentId=mid, state="blocked", reason="reservation_admission_refused",
                        vmSubmitted=False, nativeActionAllowed=False, replayAllowed=False))
    _equal(closing, dict(state="source-custody-closed", errors=[]))
    _equal(retained, dict(claimRetained=True, originalState="blocked", replayAllowed=False,
                          state="original-not-positively-booted"))
    disks = [{"path": str(vm / "disk.qcow2"), "capacityBytes": 70 * storage.GIB},
             {"path": str(vm / "uefi-vars.fd"), "capacityBytes": 8 * 1024**2}]
    _equal(intent, dict(deploymentId=mid, storageId=key, disks=disks, replayAllowed=False))
    claim = dict(directory=str(vm), platform="windows", disks=disks, workingBytes=8 * storage.GIB,
                 writerPid=None, state="pending", stagingBytes=0, filesystem=packet["local"]["filesystem"])
    _require(admitted["storageId"] == key)
    _equal(admitted["claim"], claim)
    prior = _pinned(op.parent / "storage-plans.json", packet["originalLedgerSha256"])
    _require(key not in prior["plans"])
    prior["plans"][key] = claim
    ram = _pinned(authority / "reservations.json", review["reservationsSha256"])
    _require(type(ram["version"]) is int and ram["version"] == 1 and type(ram["reservations"]) is list
             and all(type(row["environment"]) is str and row["environment"] != key for row in ram["reservations"]))
    _epoch(root, op, home, authority, plans.directory, packet["local"])
    storage._require_attached(claim)
    for path in (vm, root / ".runtime/windows-vm-credentials" / mid,
                 root / ".rag_index/windows-vm-deploy-intents" / (mid + ".intent.json"),
                 home / ".cache/vpn-control-windows-scenarios" / mid):
        _absent(path)
    return prior


def _publish(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(_encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def retire(root, operation, authority, review_sha256):
    """Consume an independently reviewed pressure-review.json for one original.

    The original coordinator, operator, authority and deployment identity stay
    exclusively owned through closure. Any interruption after intent is unknown.
    Retain the intent, original start journal and retired ID. Never retry them.
    """
    _require(sys.platform == "linux" and os.getuid() != 0 and os.getresuid() == (os.getuid(),) * 3)
    _require(review_sha256 == REVIEW_SHA256)
    root, op, authority = map(Path, (root, operation, authority))
    home = Path.home()
    plans = storage.StoragePlans(home / ".cache/vpn-control-fixture-storage")
    review_path = op / "pressure-review.json"
    review = _pinned(review_path, review_sha256)
    mid = review["deploymentId"]
    _require(mid == DEPLOYMENT and review["packetSha256"] == PACKET_SHA256)
    _require(storage._UUID.fullmatch(mid) and op.name == "local-" + mid[:8])
    intent, closed = op / "pressure-retirement.intent.json", op / "pressure-retirement.closed.json"
    receipt = dict(deploymentId=mid, reviewSha256=review_sha256, vmSubmitted=False, replayAllowed=False)
    _absent(intent)
    _absent(closed)
    with _existing_lock(plans.directory / "storage-plans.lock") as disk_lock, \
            _existing_lock(root / ".rag_index/native-environments/lock") as memory_lock:
        def verify():
            _equal(_pinned(review_path, review_sha256), review)
            expected = _evidence(root, op, home, authority, plans, review)
            disk_lock()
            memory_lock()
            return expected

        def before():
            expected = verify()
            _equal(_pinned(plans.directory / "storage-plans.json", review["storageSha256"]), expected)
            _equal(plans._read(), expected)
            return expected

        current = before()
        desired = copy.deepcopy(current)
        desired["plans"]["windows-" + mid].update(state="retired", workingBytes=0)
        _publish(intent, receipt)

        def fence():
            _equal(_pinned(intent, hashlib.sha256(_encode(receipt)).hexdigest()), receipt)
            _absent(closed)
            disk_lock()
            memory_lock()

        _equal(before(), current)
        fence()
        plans._save(desired)
        _equal(verify(), current)
        _equal(plans._read(), desired)
        fence()
        _publish(closed, dict(receipt, storageState="retired", otherClaimsUnchanged=True))
    return receipt
