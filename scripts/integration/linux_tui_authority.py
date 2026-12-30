"""Observe the admitted single-guest Linux lease and the original emulator generation."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import re
import select
import stat
import time

from agent_tools import linux_acceptance_guest as guest
from agent_tools import native_environment as native
from scripts.integration import linux_tui_admission as admission
from scripts.integration import linux_tui_capacity_window as window
from scripts.integration import linux_tui_processes as processes
from scripts.integration.linux_tui_recipe import canonical, need, same, sha
from scripts.integration.linux_tui_records import Records

SCOPE = "direct-linux-tui-v1"


def _lease_stamp(row, deployment):
    """Match the live authority before reducing it to non-secret evidence."""
    lease = native._identity(row)
    rid = lease["reservationId"]
    need(re.fullmatch("env-[a-f0-9]{32}", rid) and re.fullmatch("[a-zA-Z0-9_-]{32}", lease["token"])
         and same(lease, dict(reservationId=rid, environment="linux-tui-" + deployment,
                              hostAlias=guest.ALIAS, operator=guest.OPERATOR, token=lease["token"])))
    need(row["allocationState"] == "running" and row["activeJob"] == "active"
         and same(row["requestedMemoryBytes"], guest.MEMORY) and same(row["observationMaximumAgeMs"], 60000))
    last, event = row["lastObservation"], row["activeJobEvidence"]
    stamp, observed = event["observedAtUnixMs"], last["observedAtUnixMs"]
    need(type(stamp) is int and type(observed) is int and type(row["createdAtUnixMs"]) is int
         and 0 < row["createdAtUnixMs"] <= stamp <= observed <= time.time_ns() // 10**6)
    original = dict(kind="active-job", source=guest.ALIAS, observedAtUnixMs=stamp, outcome="active",
                    reservationId=rid, reservationToken=lease["token"])
    expected = native._receipt_status(dict(observations=[original], nowUnixMs=observed))
    need(last["freshness"] == "fresh" and same(last, expected) and same(last["activeJobReceipt"], event)
         and event["source"] == guest.ALIAS and event["outcome"] == "active"
         and event["stale"] is False and event["unknown"] is False)
    return dict(createdAtUnixMs=row["createdAtUnixMs"], activeJobEvidence=dict(observedAtUnixMs=stamp),
                identity=dict(reservationId=rid, fingerprint=sha(canonical(lease))))


def lease_snapshot(authority: Records, deployment: str):
    raw = authority.read("reservations.json", 16 << 20)
    ledger = guest._decode(raw)
    need(ledger.keys() == {"version", "reservations"} and same(ledger["version"], 1)
         and type(ledger["reservations"]) is list)
    rows = native._host_records(ledger["reservations"], [guest.ALIAS])
    need(len(rows) == 1, "The original single guest lease is missing or has a peer")
    return _lease_stamp(rows[0], deployment), sha(raw)


def admitted_files(tree, pins):
    entry, = tree.glob("admission-*.json")
    need(re.fullmatch(r"admission-[0-9]{19}\.json", entry.name))

    def load(path):
        return guest._decode(guest._inspect(path, pins, path.name))

    steps = ("bootstrap", "reservation", "deployment", "birth", "live", "running-observation", "running")
    return dict({key: load(tree / (key + ".json")) for key in steps}, admission=load(entry))


def _monitor_exited(error, tree, birth, current):
    """Wait once for an operator to close a blocked monitor. Never trust it as a service."""
    if error.args != ("unreadable_owned_executable",):
        return False
    frames = window._origin(error, processes.actors, processes.protected, processes.need)
    if not frames:
        return False
    scan = frames[0].f_locals
    pid, path = scan["pid"], scan["path"]
    denied = error.__context__
    if not (type(denied) is PermissionError and denied.errno == errno.EACCES
            and denied.filename == str(path / "exe") and denied.filename2 is None
            and denied.__context__ is None and denied.__cause__ is None
            and denied.__traceback__.tb_frame is frames[0] and scan["denied"] is True
            and scan["proc"] == processes.PROC == Path("/proc") and path == processes.PROC / str(pid)
            and scan["tree"] is tree and scan["wanted"] is birth and scan["check"] is current
            and pid > 1 and pid != birth["qemuPid"] and scan["uid"] == os.getuid() != 0
            and scan["name"] == "btop" and scan["comm"] == b"btop\n"
            and scan["state"] in (b"R", b"S") and scan["ticks"] > 0):
        return False

    # The name only selects a grace period. Require the pinned process to exit,
    # the PID to disappear and the original guest and lease to remain current.
    current()
    deadline = time.monotonic() + 90
    fd = os.pidfd_open(pid)
    try:
        need(processes.actor(path)[0] == scan["ticks"] and path.stat().st_uid == scan["uid"]
             and (path / "comm").read_bytes() == scan["comm"])
        exits = select.poll()
        exits.register(fd, select.POLLIN)
        for _ in range(90):
            events = exits.poll(1000)
            current()
            if time.monotonic() >= deadline:
                break
            if not events:
                continue
            need(events in ([(fd, select.POLLIN)], [(fd, select.POLLIN | select.POLLHUP)]))
            # POLLIN can precede the parent's waitpid and removal of the proc entry.
            if events == [(fd, select.POLLIN)]:
                time.sleep(0.1)
                current()
            processes.visible(processes.PROC)
            try:
                path.lstat()
            except FileNotFoundError as gone:
                return gone.errno == errno.ENOENT and gone.filename == str(path) and time.monotonic() < deadline
            return False
        raise TimeoutError("Monitor still blocks the guest inventory")
    finally:
        os.close(fd)


def _confirm_owner(tree, birth, command, current):
    for attempt in range(3):
        try:
            actual = processes.actors(tree, birth, check=current)
        except ValueError as error:
            if attempt == 0 and _monitor_exited(error, tree, birth, current):
                continue
            if attempt == 2 or not window.vanished_process(processes, error, birth=birth, check=current):
                raise
            continue
        need(len(actual) == 1 and actual[0]["commandSha256"] == sha(b"".join(os.fsencode(x) + b"\0" for x in command)))
        return
    raise ValueError("Unstable process inventory")


def observe(root: Path, manifest: dict, authority: Records) -> dict:
    """Reconstruct the promoted identity with the original Linux acceptance guards."""
    m = manifest
    tree = root / m["directory"]
    argv, owner, pins = guest.prepared(root, tree, m["sourceSha"])
    port = m["sshPort"]
    need(m["protocol"] == SCOPE and m["repo"] == str(root)
         and same([owner["distribution"], owner["sshPort"], owner["sha256"]],
                  [m["distribution"], port, m["imageSha256"]]))
    need(argv[0] == str(guest.QEMU) and argv[argv.index("-m") + 1] == "6144"
         and argv[argv.index("-accel") + 1] == "kvm" and argv[argv.index("-machine") + 1] == "q35")
    need(guest.host_boot() == m["hostBootId"] and str(authority.path) == m["authority"]
         and guest.private_dir(authority.path) == m["authorityPin"])
    files = admitted_files(tree, pins)
    stamp, digest = lease_snapshot(authority, m["deploymentId"])
    pid, ticks = admission.validate(m, argv, files, stamp, pins["task.qcow2"][:2])
    need(guest._inspect(tree / "qemu.pid", pins, "qemu.pid") == f"{pid}\n".encode())
    proc, qmp = guest.PROC / str(pid), tree / "qmp.sock"
    guest._process(proc, pid, ticks, argv)
    socket = qmp.lstat()
    need(stat.S_ISSOCK(socket.st_mode) and socket.st_uid == os.getuid()
         and socket.st_nlink == 1 and not socket.st_mode & 0o077)
    pins["qmp.sock"] = guest._pin(socket)
    sockets = guest._listeners(proc, port, qmp)
    names = ["task.qcow2", "seed.iso", guest.installer.image_spec(m["distribution"])["image"]]
    if m["distribution"] != "ubuntu":
        names.append("uefi-vars.fd")
    guest._descriptors(proc, tree, pins, names, sockets)

    def current():
        guest._process(proc, pid, ticks, argv)
        guest._recheck(tree, pins)
        need(lease_snapshot(authority, m["deploymentId"])[1] == digest and guest.host_boot() == m["hostBootId"])
        need(guest._listeners(proc, port, qmp) == sockets and guest._pin(qmp.lstat()) == pins["qmp.sock"])

    _confirm_owner(tree, files["birth"], argv, current)
    current()
    return dict(schemaVersion=1, protocol=SCOPE, phase="running", hostAlias=guest.ALIAS, role=tree.name,
                distribution=m["distribution"], sourceSha=m["sourceSha"], deploymentId=m["deploymentId"],
                directory=m["directory"], sshPort=port, hostBootId=m["hostBootId"],
                reservationId=stamp["identity"]["reservationId"], imageSha256=m["imageSha256"],
                sshSocketInode=sockets[0], qmpSocketInode=sockets[1], files=pins, **files["birth"])
