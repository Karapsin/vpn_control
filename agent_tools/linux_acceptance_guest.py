"""Read-only identity checks for dedicated local KVM acceptance deployments."""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time
import uuid

from scripts import prepare_linux_install_vm as installer


QEMU = Path("/usr/bin/qemu-system-x86_64")
SSH = Path("/usr/bin/ssh")
PROC = Path("/proc")
MEMORY = 6144 << 20
HEADROOM = 8 << 30
ALIAS = "archlinux"
OPERATOR = "linux-coordinator"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _uuid(value):
    require(type(value) is str and str(uuid.UUID(value, version=4)) == value, "Expected canonical UUID4")
    return value


def _same(a, b):
    def encode(x):
        return json.dumps(x, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return encode(a) == encode(b)


def _decode(data):
    def unique(pairs):
        row = dict(pairs)
        require(len(row) == len(pairs), "Duplicate deployment field")
        return row

    result = json.loads(data.decode(), object_pairs_hook=unique)
    require(type(result) is dict, "Expected deployment record")
    return result


def _pin(s, mutable=False):
    pin = [s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode]
    if not mutable:
        pin.extend([s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink])
    return pin


def private_dir(path):
    s = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700, "Unowned private directory")
    return _pin(s, True)


@lru_cache(maxsize=8)
def _image_hash(path, generation):
    # Avoid rereading the entire cloud image at every SSH poll. The cache
    # key includes the inode, ctime, mtime, size, ownership, links and mode.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(tuple(_pin(os.fstat(stream.fileno()))) == generation, "Changed base image")
        result = hashlib.file_digest(stream, "sha256").hexdigest()
        require(tuple(_pin(os.fstat(stream.fileno()))) == generation, "Changed base image")
        return result


def _inspect(path, pins, key, *, mode=0o600, kind="metadata"):
    """Never return SSH key bytes. Only the file generation is retained."""
    before = path.lstat()
    mutable = kind == "mutable"
    pin = _pin(before, mutable)
    require(path.resolve(strict=True) == path and before.st_uid == os.getuid()
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size > 0
            and stat.S_IMODE(before.st_mode) == mode, "Unsafe deployment input")
    flags = os.O_PATH if kind in ("identity", "image") else os.O_RDONLY | os.O_NONBLOCK
    fd = os.open(path, flags | os.O_NOFOLLOW)
    try:
        require(_pin(os.fstat(fd), mutable) == pin, "Deployment file replaced")
        data = None
        if kind == "metadata":
            require(before.st_size <= 4 << 20, "Oversize deployment metadata")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(before.st_size + 1)
                require(len(data) == before.st_size, "Truncated deployment metadata")
        elif kind == "image":
            require(before.st_size <= 4 << 30, "Oversize VM image")
            data = _image_hash(path, tuple(pin))
        elif kind == "mutable" and path.name == "task.qcow2":
            data = os.pread(fd, 4096, 0)
        require(_pin(os.fstat(fd), mutable) == pin == _pin(path.lstat(), mutable), "Changed deployment input")
    finally:
        os.close(fd)
    pins[key] = pin
    return data


def _system_file(path):
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and path.resolve(strict=True) == path and meta.st_uid == 0
            and not meta.st_mode & 0o022, "Unexpected host executable or firmware")
    return _pin(meta)


def _ssh_arguments(tree, port):
    return ["ssh", "-p", str(port), "-i", str(tree / "client-key"), "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(tree / "known-hosts"),
            "vpnfixture@127.0.0.1"]


def prepared(root, tree, source_sha):
    require(os.getuid() == os.geteuid() != 0 and root.resolve(strict=True) == root
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(root)), "Expected unprivileged local checkout")
    campaign = tree.parent
    require(campaign.parent == root / ".runtime" and re.fullmatch(r"linux-kvm-[A-Za-z0-9_-]{8}", campaign.name)
            and re.fullmatch("[a-z][a-z0-9]{0,31}", tree.name) and len(bytes(tree / "qmp.sock")) < 108,
            "Invalid disposable deployment location")
    pins = {"runtime": private_dir(campaign.parent), "campaign": private_dir(campaign), "role": private_dir(tree)}
    source = _inspect(campaign / "source", pins, "source")
    require(re.fullmatch("[a-f0-9]{40}", source_sha) and source.strip() == source_sha.encode(),
            "Incorrect deployment revision")
    ownership = _decode(_inspect(tree / "TASK-OWNED.json", pins, "TASK-OWNED.json"))
    distro, port = ownership["distribution"], ownership["sshPort"]
    require(type(port) is int and 1024 <= port <= 65535, "Invalid guest port")
    spec = installer.image_spec(distro)
    url = spec["base"] + spec["image"]
    require(ownership == dict(purpose="disposable-public-linux-install", distribution=distro, sshPort=port,
                              image=url, sha256=spec["sha256"]), "Unexpected installer image")
    firmware = None if distro == "ubuntu" else installer.installed_linux_uefi()[0]
    if firmware:
        pins["firmware"] = _system_file(firmware)
        _inspect(tree / "uefi-vars.fd", pins, "uefi-vars.fd", kind="mutable")
    pins["emulator"] = _system_file(QEMU)
    pins["ssh"] = _system_file(SSH)
    command = installer.qemu_command(tree, QEMU, firmware, port, "kvm")
    installer.validate_qemu_argv(command)
    launch = _decode(_inspect(tree / "launch.json", pins, "launch.json"))
    require(_same(launch, dict(distribution=distro, image=url, verifiedSha256=spec["sha256"],
                               qemu=command, ssh=_ssh_arguments(tree, port))), "Unexpected guest command")
    image = tree / spec["image"]
    require(_inspect(image, pins, image.name, mode=0o400, kind="image") == spec["sha256"], "Wrong base image")
    header = _inspect(tree / "task.qcow2", pins, "task.qcow2", kind="mutable")
    offset, size = int.from_bytes(header[8:16], "big"), int.from_bytes(header[16:20], "big")
    require(header[:8] == b"QFI\xfb\0\0\0\3" and int.from_bytes(header[24:32], "big") == 40 << 30
            and offset >= 104 and size == len(bytes(image)) and header[offset:offset + size] == bytes(image),
            "Wrong guest disk backing file")
    for name in ("client-key", "client-key.pub", "seed.iso"):
        _inspect(tree / name, pins, name, kind="identity")
    known = _inspect(tree / "known-hosts", pins, "known-hosts")
    public = _inspect(tree / "host-key.pub", pins, "host-key.pub")
    require(re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]{68} vpn-install-disposable\n", public)
            and known == f"[127.0.0.1]:{port} ".encode() + public
            and not os.path.lexists(tree / "client-key-cert.pub"), "Unexpected local SSH authority")
    require(not os.path.lexists(tree / "exit.json"), "Guest already exited")
    return command, ownership, pins


def check_capacity(measure, device, host_boot):
    samples, vms, cap = measure["samples"], measure["vms"], measure["capacity"]
    require(type(cap) is dict and set(cap) == {"physicalMiB", "availableMiB", "swapUsedMiB", "runningQemuCount",
                                                "runningQemuMiB", "requestedMiB"}
            and all(type(v) is int and v >= 0 for v in cap.values()), "Invalid capacity counters")
    require(measure["state"] == "observed" and measure["inventoryComplete"] is True
            and measure["hostBootId"] == host_boot and measure["diskDevice"] == device
            and measure["diskAvailableBytes"] >= 32 << 30 and len(samples) == 2
            and len(vms) < 4 and len({v["pid"] for v in vms}) == len(vms), "Invalid host admission")
    for sample in samples:
        require(sample["psi"] == "normal" and MEMORY + HEADROOM <= sample["availableMemoryBytes"] <= measure["physicalMemoryBytes"]
                and set(sample["vmstat"]) == {"pswpin", "pswpout", "oomKill"}
                and all(type(v) is int and v >= 0 for v in sample["vmstat"].values()), "Pressure during admission")
    require(0 < samples[1]["observedAtUnixMs"] - samples[0]["observedAtUnixMs"] <= 30000
            and all(samples[0]["vmstat"][k] == samples[1]["vmstat"][k] for k in ("pswpout", "oomKill")),
            "Unstable host admission")
    require(all(type(row["pid"]) is int and row["pid"] > 0 and type(row["configuredMemoryBytes"]) is int
                and row["configuredMemoryBytes"] > 0 for row in vms), "Invalid guest inventory")
    running = sum(v["configuredMemoryBytes"] for v in vms)
    require(cap["runningQemuCount"] == len(vms) and cap["runningQemuMiB"] << 20 == running
            and cap["requestedMiB"] == 6144 and cap["physicalMiB"] == measure["physicalMemoryBytes"] >> 20
            and cap["availableMiB"] >= 9216 and 0 <= cap["swapUsedMiB"] <= 1024
            and 0 <= measure["swapUsedBytes"] <= 1 << 30, "Capacity census mismatch")
    return dict(platform="linux", physicalMemoryBytes=measure["physicalMemoryBytes"],
                runningConfiguredMemoryBytes=running, availableMemoryBytes=samples[-1]["availableMemoryBytes"],
                swapUsedBytes=measure["swapUsedBytes"], pressure="normal", samples=samples)


def _reservation(root, tree, deployment, pins):
    name, = tree.glob("admission-*.json")
    require(re.fullmatch("admission-[0-9]{19}[.]json", name.name), "Unexpected admission name")
    record = _decode(_inspect(name, pins, name.name))
    measurement = check_capacity(record, tree.stat().st_dev, deployment["hostBootId"])
    reserved = _decode(_inspect(tree / "reservation.json", pins, "reservation.json"))
    identity = reserved["identity"]
    rid = identity["reservationId"]
    environment = "linux-" + deployment["deploymentId"]
    require(re.fullmatch("env-[a-f0-9]{32}", rid) and re.fullmatch("[a-zA-Z0-9_-]{32}", identity["token"])
            and identity == dict(reservationId=rid, environment=environment, operator=OPERATOR, hostAlias=ALIAS,
                                 token=identity["token"]), "Mismatched reservation")
    plan = reserved["plan"]
    pending = plan["reservedMemoryBytes"]
    running, physical = measurement["runningConfiguredMemoryBytes"], measurement["physicalMemoryBytes"]
    required = pending + running + MEMORY + HEADROOM
    expected = dict(ok=True, state="planned", authorization="none", measurementSource="caller-supplied",
                    observationSource="caller-receipt", platform="linux", physicalMemoryBytes=physical,
                    runningConfiguredMemoryBytes=running, reservedMemoryBytes=pending, requestedMemoryBytes=MEMORY,
                    headroomBytes=HEADROOM, requiredMemoryBytes=required, availableMemoryBytes=physical - required,
                    observedAvailableMemoryBytes=measurement["availableMemoryBytes"],
                    swapUsedBytes=measurement["swapUsedBytes"], sampleCount=2,
                    reservation=dict(memoryBytes=MEMORY, persisted=False), nativeActionAllowed=False)
    require(type(pending) is int and pending >= 0 and required <= physical
            and _same(reserved, dict(ok=True, state="reserved", idempotent=False, identity=identity, plan=expected,
                                     reservation=dict(memoryBytes=MEMORY, allocationState="pending"),
                                     nativeActionAllowed=False)), "Unmeasured reservation")
    directory = root / ".rag_index/native-environments"
    private_dir(directory)
    ledger = _decode(_inspect(directory / "reservations.json", {}, "ledger"))
    require(ledger["version"] == 1, "Unknown reservation ledger")
    stored, = [r for r in ledger["reservations"] if r["id"] == rid or
               (r["hostAlias"] == ALIAS and r["environment"] == environment)]
    last = measurement["samples"][-1]["observedAtUnixMs"]
    observed = stored["lastObservation"]
    require(stored["id"] == rid and all(stored[k] == identity[k] for k in ("token", "environment", "operator", "hostAlias"))
            and stored["requestedMemoryBytes"] == MEMORY and stored["allocationState"] == "pending"
            and stored["activeJob"] == "absent" and observed["freshness"] == "fresh"
            and last <= stored["createdAtUnixMs"] <= deployment["requestedAt"] * 1000 <= last + 60000
            and observed["observations"] == [dict(kind="capacity", observedAtUnixMs=last, outcome="available",
                                                  source=ALIAS, stale=False, unknown=False)], "Lost reservation")
    return rid


def host_boot():
    return _uuid((PROC / "sys/kernel/random/boot_id").read_text().strip())


def _process(proc, pid, ticks, argv):
    status = (proc / "stat").read_text()
    fields = status.rsplit(")", 1)[1].split()
    require(proc.stat().st_uid == os.getuid() and status.startswith(f"{pid} (")
            and fields[0] not in ("Z", "X", "x") and int(fields[3]) == pid and int(fields[19]) == ticks
            and (proc / "exe").samefile(QEMU) and (proc / "ns/net").samefile(PROC / "self/ns/net")
            and (proc / "cmdline").read_bytes() == b"".join(os.fsencode(x) + b"\0" for x in argv),
            "QEMU process changed")


def _listeners(proc, port, qmp):
    local = f"0100007F:{port:04X}"
    tcp = [s.split() for s in (proc / "net/tcp").read_text().splitlines()[1:]]
    listener, = [row for row in tcp if row[1] == local and row[3] == "0A"]
    require(listener[2] == "00000000:0000" and int(listener[7]) == os.getuid(), "Unexpected SSH listener")
    unix = [s.split(maxsplit=7) for s in (proc / "net/unix").read_text().splitlines()[1:]]
    monitor, = [row for row in unix if len(row) == 8 and row[7] == str(qmp) and row[3:6] == ["00010000", "0001", "01"]]
    return int(listener[9]), int(monitor[6])


def _descriptors(proc, tree, pins, names, listeners):
    files = {str(tree / name): name for name in names}
    sockets = {f"socket:[{inode}]": inode for inode in listeners}
    matched = set()
    for entry in (proc / "fd").iterdir():
        try:
            target = os.readlink(entry)
        except FileNotFoundError:
            continue  # An unrelated transient connection closed.
        if target in files:
            name = files[target]
            current = entry.stat()
            flags, = [int(line.split()[1], 8) for line in (proc / "fdinfo" / entry.name).read_text().splitlines()
                      if line.startswith("flags:")]
            mutable = name in ("task.qcow2", "uefi-vars.fd")
            require(_pin(current, mutable) == pins[name] and current.st_nlink == 1
                    and (flags & os.O_ACCMODE) == (os.O_RDWR if mutable else os.O_RDONLY)
                    and os.readlink(entry) == target, "Unbound QEMU disk")
            matched.add(target)
        elif target in sockets:
            info = entry.stat()
            require(stat.S_ISSOCK(info.st_mode) and info.st_ino == sockets[target]
                    and os.readlink(entry) == target, "Unbound QEMU socket")
            matched.add(target)
    require(matched == files.keys() | sockets.keys(), "Deployment descriptors incomplete")


def _recheck(tree, pins):
    directories = {"role": tree, "campaign": tree.parent, "runtime": tree.parent.parent}
    binaries = {"emulator": QEMU, "ssh": SSH}
    if "firmware" in pins:
        binaries["firmware"] = installer.installed_linux_uefi()[0]
    for name, previous in pins.items():
        if name in directories:
            current = private_dir(directories[name])
        elif name in binaries:
            current = _system_file(binaries[name])
        else:
            path = (tree.parent if name == "source" else tree) / name
            current = _pin(path.lstat(), name in ("task.qcow2", "uefi-vars.fd"))
        require(previous == current, "Deployment input changed during observation")
    require(not os.path.lexists(tree / "client-key-cert.pub") and not os.path.lexists(tree / "exit.json"),
            "Deployment authority changed")


def _observe(root, tree, sha):
    argv, meta, pins = prepared(root, tree, sha)
    distribution, port = meta["distribution"], meta["sshPort"]

    def read(name):
        return _decode(_inspect(tree / name, pins, name))

    deploy, birth, live = read("deployment.json"), read("birth.json"), read("live.json")
    deployment = _uuid(deploy["deploymentId"])
    boot = host_boot()
    requested, observed = deploy["requestedAt"], live["observed"]
    require(type(requested) is float and type(observed) is float and math.isfinite(observed)
            and 0 < requested <= observed <= time.time()
            and _same(deploy, dict(role=tree.name, source=sha, deploymentId=deployment, sshPort=port,
                                   distribution=distribution, image=meta["sha256"], hostBootId=boot,
                                   requestedAt=requested, pidOwner=os.getuid(), qemu=argv,
                                   allocation="reserved-before-start")), "Unexpected deployment")
    reservation = _reservation(root, tree, deploy, pins)
    pid, ticks = birth["qemuPid"], birth["startTicks"]
    device, inode = pins["task.qcow2"][:2]
    require(type(pid) is int and pid > 1 and type(ticks) is int and ticks > 0
            and _same(birth, dict(qemuPid=pid, startTicks=ticks, diskDevice=device, diskInode=inode))
            and _same(live, dict(birth, observed=observed))
            and _inspect(tree / "qemu.pid", pins, "qemu.pid") == f"{pid}\n".encode(), "QEMU birth mismatch")
    proc = PROC / str(pid)
    _process(proc, pid, ticks, argv)
    qmp = tree / "qmp.sock"
    info = qmp.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not info.st_mode & 0o077, "Unexpected QMP endpoint")
    pins["qmp.sock"] = _pin(info)
    listeners = _listeners(proc, port, qmp)
    names = ["task.qcow2", "seed.iso", installer.image_spec(distribution)["image"]]
    if distribution != "ubuntu":
        names.append("uefi-vars.fd")
    _descriptors(proc, tree, pins, names, listeners)
    require(_listeners(proc, port, qmp) == listeners and _pin(qmp.lstat()) == pins["qmp.sock"]
            and not os.path.lexists(tree / "exit.json"), "Host endpoints changed")
    _process(proc, pid, ticks, argv)
    _recheck(tree, pins)
    return dict(schemaVersion=1, hostAlias=ALIAS, role=tree.name, distribution=distribution,
                sourceSha=sha, deploymentId=deployment, directory=tree.relative_to(root).as_posix(),
                sshPort=port, hostBootId=boot, reservationId=reservation, imageSha256=meta["sha256"],
                sshSocketInode=listeners[0], qmpSocketInode=listeners[1], files=pins, **birth)


def qualify(root: Path, directory: Path, source_sha: str) -> dict:
    """Recognize the local deployment. No guest observation or privilege is implied."""
    try:
        return _observe(root, directory, source_sha)
    except (OSError, KeyError, TypeError, ValueError, IndexError, OverflowError, RuntimeError):
        raise ValueError("Unqualified local Linux deployment") from None


def ssh(root: Path, identity: dict) -> list[str]:
    """Return the fixed noninteractive prefix only after rechecking the entire identity."""
    require(type(identity) is dict and type(identity.get("directory")) is str
            and type(identity.get("sourceSha")) is str, "Missing guest identity")
    tree = root / identity["directory"]
    current = qualify(root, tree, identity["sourceSha"])
    require(_same(current, identity), "Stale deployment identity")
    return [str(SSH), "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=6",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
            "-o", "UpdateHostKeys=no", *_ssh_arguments(tree, current["sshPort"])[1:]]
