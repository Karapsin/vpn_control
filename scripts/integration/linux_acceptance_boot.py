#!/usr/bin/env python3
"""Foreground launcher for one fresh, prepared, disposable Linux KVM guest.

From the checkout, use python3 -IB scripts/integration/linux_acceptance_boot.py
<absolute-private-role-directory>. Only the fixed host capacity observation
runs with privilege. The coordinator owns shutdown and reservation release,
including reconciliation of interrupted launches. No retry or cleanup here.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import inspect
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time
import uuid


REPO = Path(__file__).resolve().parents[2]
OBSERVER_SHA256 = "c6ff00058aa1501598cbbdd75302d3639b64ec2e6fc43821013be6cba370017e"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def observer():
    """Combine the exact reviewed 6 GiB calculation with the complete host census."""
    from agent_tools import linux_deb_arch_guest_prepare_remote as remote
    from agent_tools import ssh_tmux_resource_admission as census

    source = census.host_program()
    marker = "print(json.dumps(result,"
    require(source.count(marker) == 1, "Changed observation producer")
    body = source.replace(marker, "result['capacity']=capacity\n" + marker)
    functions = (remote.RemotePreparationError, remote._need, remote._host_capacity)
    text = ("from pathlib import Path\nimport os,re\n" + "\n".join(inspect.getsource(fn) for fn in functions)
            + "\ncapacity=_host_capacity()\n" + body + "\n")
    require(hashlib.sha256(text.encode()).hexdigest() == OBSERVER_SHA256, "Unreviewed observation producer")
    compile(text, "<fixed-linux-observer>", "exec")
    return text


def census_command():
    return ["/usr/bin/sudo", "-k", "-p", "Capacity census only: ", "--",
            "/usr/bin/python3", "-I", "-B", "-S", "-c", observer()]


def save(tree, name, value):
    data = json.dumps(value, allow_nan=False, sort_keys=True).encode()
    with (tree / (name + ".json")).open("xb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())
    fd = os.open(tree, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def resource_lock():
    import fcntl
    from agent_tools import linux_acceptance_guest as guest
    from agent_tools.linux_deb_arch_guest_prepare_remote import _HOST_ROOT

    _HOST_ROOT.mkdir(mode=0o700, exist_ok=True)
    guest.private_dir(_HOST_ROOT)
    path = _HOST_ROOT / "resource.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                and stat.S_IMODE(s.st_mode) == 0o600, "Insecure resource lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(s, path.lstat()), "Resource lock replaced")
        yield
    finally:
        os.close(fd)


def fresh(tree):
    names = ("qmp.sock", "qemu.pid", "qemu.log", "serial.log", "deployment.json",
             "reservation.json", "live.json", "birth.json", "exit.json")
    require(not any(os.path.lexists(tree / n) for n in names)
            and not any(tree.glob("admission-*.json")), "Deployment already attempted")


def revision():
    return subprocess.check_output(["/usr/bin/git", "-C", str(REPO), "rev-parse", "--verify", "HEAD"],
                                   stdin=subprocess.DEVNULL, text=True, timeout=15).strip()


def capacity(tree, port):
    from agent_tools import linux_acceptance_guest as guest
    from agent_tools import ssh_tmux_resource_admission as census

    require(os.getloadavg()[0] < len(os.sched_getaffinity(0)), "Host load too high")
    with socket.socket() as check:
        check.bind(("127.0.0.1", port))
    result = subprocess.run(census_command(), input=b"{}", stdout=subprocess.PIPE, timeout=100, check=True)
    facts = guest._decode(result.stdout)
    census._public_resource_reply({k: v for k, v in facts.items() if k != "capacity"})
    save(tree, "admission-" + str(time.time_ns()), facts)
    return guest.check_capacity(facts, tree.stat().st_dev, guest.host_boot())


def launch(tree):
    from agent_tools import linux_acceptance_guest as guest
    from agent_tools import native_environment

    source = revision()
    prepared = guest.prepared(REPO, tree, source)
    argv, ownership, _ = prepared
    fresh(tree)
    port = ownership["sshPort"]
    measurement = capacity(tree, port)
    deployment = str(uuid.uuid4())
    request = dict(hostAlias=guest.ALIAS, environment="linux-" + deployment, operator=guest.OPERATOR,
                   requestedMemoryBytes=guest.MEMORY, headroomBytes=guest.HEADROOM, measurement=measurement,
                   observations=[dict(kind="capacity", source=guest.ALIAS, outcome="available",
                                      observedAtUnixMs=measurement["samples"][-1]["observedAtUnixMs"])])
    reservation = native_environment.reserve_environment(REPO, request)
    require(reservation["state"] == "reserved" and reservation["idempotent"] is False,
            "Missing fresh capacity reservation")
    save(tree, "reservation", reservation)
    require(source == revision() and prepared == guest.prepared(REPO, tree, source),
            "Launch inputs changed after reservation")
    save(tree, "deployment", dict(role=tree.name, source=source, deploymentId=deployment, sshPort=port,
                                  distribution=ownership["distribution"], image=ownership["sha256"],
                                  hostBootId=guest.host_boot(), requestedAt=time.time(), pidOwner=os.getuid(),
                                  qemu=argv, allocation="reserved-before-start"))
    with (tree / "qemu.log").open("xb") as log:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)


def birth(tree, pid):
    fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    disk = (tree / "task.qcow2").lstat()
    return dict(qemuPid=pid, startTicks=int(fields[19]), diskDevice=disk.st_dev, diskInode=disk.st_ino)


def observe(tree, proc, initial):
    from agent_tools import linux_acceptance_guest as guest

    save(tree, "birth", initial)
    for _ in range(200):
        if proc.poll() is not None:
            break
        if (tree / "qmp.sock").is_socket() and (tree / "qemu.pid").is_file():
            require(initial == birth(tree, proc.pid), "Emulator birth changed")
            guest._process(Path("/proc") / str(proc.pid), proc.pid, initial["startTicks"], proc.args)
            require((tree / "qemu.pid").read_text() == f"{proc.pid}\n", "Wrong emulator PID file")
            save(tree, "live", dict(initial, observed=time.time()))
            print("Live", tree.name, proc.pid, flush=True)
            return
        time.sleep(.1)
    raise RuntimeError("Guest did not reach a confirmed live state")


def main(args):
    require(len(args) == 1 and sys.flags.isolated and sys.dont_write_bytecode
            and Path(__file__).resolve() == REPO / "scripts/integration/linux_acceptance_boot.py"
            and Path.cwd() == REPO and os.getuid() == os.geteuid() != 0, "Unapproved launch context")
    sys.path.insert(0, str(REPO))
    os.umask(0o077)
    tree = Path(args[0])
    proc = initial = None
    try:
        with resource_lock():
            proc = launch(tree)
            initial = birth(tree, proc.pid)
            observe(tree, proc, initial)
    finally:
        if proc is not None:
            code = proc.wait()
            if initial is not None:
                save(tree, "exit", dict(initial, ended=time.time(), exitCode=code))
            print("Guest exited", tree.name, code, flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
