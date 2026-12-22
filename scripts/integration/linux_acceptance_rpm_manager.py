"""Bounded read-only RPM child exit observer, exclusively on the disposable Fedora guest."""
import os
import socket
import struct
from pathlib import Path
import json
import time
import sys
import uuid


def observe(job):
    if os.getuid() != 0 or str(uuid.UUID(job, version=4)) != job:
        raise ValueError("Job or observer identity invalid")
    package = Path("/var/lib/vpn-control-install-jobs") / job / "package"
    expected = [b"rpm", b"-Uvh", b"--replacepkgs", b"--", bytes(package), b""]
    deadline = time.monotonic() + 15
    pid = None
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11) as events:
        events.bind((os.getpid(), 1))
        # NETLINK_CONNECTOR / CN_IDX_PROC, request process notifications.
        events.send(struct.pack("=IHHIIIIIIHHI", 40, 3, 0, 0, os.getpid(), 1, 1, 0, 0, 4, 0, 1))
        print(json.dumps({"ready": True, "jobId": job}), flush=True)
        while time.monotonic() < deadline:
            events.settimeout(max(.001, deadline - time.monotonic()))
            data, source = events.recvfrom(4096)
            if source[0] or len(data) < 60 or struct.unpack_from("=II", data, 16) != (1, 1):
                continue
            event, _, when, child, tgid = struct.unpack_from("=IIQII", data, 36)
            if child != tgid:
                continue
            if event == 2 and pid is None:
                root = Path("/proc") / str(child)
                try:
                    if (root / "exe").readlink() != Path("/usr/bin/rpm"):
                        continue
                    if (root / "cmdline").read_bytes().split(b"\0") != expected:
                        continue
                    ticks = int((root / "stat").read_text().split()[21])
                except (OSError, ValueError):
                    continue
                pid = child
                print(json.dumps({"pid": pid, "ticks": ticks, "start": when, "jobId": job}), flush=True)
            if event == 0x80000000 and child == pid:
                code, = struct.unpack_from("=I", data, 60)
                print(json.dumps({"pid": pid, "ended": when, "jobId": job,
                                  "exit": os.waitstatus_to_exitcode(code)}), flush=True)
                return
        raise TimeoutError("RPM process exit not observed")


if __name__ == "__main__":
    observe(sys.argv[1])
