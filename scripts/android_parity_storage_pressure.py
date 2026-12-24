"""Bounded storage pressure inside one owned Android data partition only."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import uuid
from contextlib import contextmanager

from scripts.android_parity import Device, require, write_once
from scripts.android_parity_documents import Upload, call, encode_document, payload, success
from scripts.android_parity_runtime import Peers, Runtime, installed

GUEST = "/data/local/tmp"
LIMIT = 12 << 30
RETAIN = 1344 << 10


def partition(d):
    fields = d.shell("stat", "-f", "-c", "%S:%b:%a:%f:%T", GUEST).split(":")
    # Android Toybox reports the shared ext3 and ext4 magic as a single name.
    require(len(fields) == 5 and fields[-1] in {"ext3", "ext4", "ext3/4", "f2fs"}, "Unexpected Android filesystem")
    size, total, available, free = map(int, fields[:-1])
    require(size == 4096 and 0 <= available <= free <= total and total * size <= LIMIT,
            "Not the bounded disposable partition")
    return dict(block=size, total=size*total, available=size*available, reserved=size*(free-available))


@contextmanager
def pressure(d: Device):
    identity = d.verify_identity()
    require(d.serial.startswith("emulator-") and d.shell("getprop", "ro.kernel.qemu") == "1"
            and d.shell("id", "-u") == "2000" and d.shell("readlink", "-f", GUEST) == GUEST,
            "Storage pressure requires an owned emulator")
    before = partition(d)
    require(before["available"] > 200 << 20 and before["reserved"] >= 24 << 20
            and shutil.disk_usage(d.root).free > before["total"] + (20 << 30), "Insufficient headroom")
    name = GUEST + "/parity-space-" + uuid.uuid4().hex
    size = before["available"] - RETAIN
    write_once(d.root / "space-intent.json", dict(device=identity, before=before, path=name, requested=size))
    require(d.shell("mkdir", "-m", "700", name) == "", "Cannot create guest staging directory")
    dev = d.shell("stat", "-c", "%d:%i:%u:%a", name)
    require(re.fullmatch(r"[0-9]+:[0-9]+:2000:700", dev), "Guest staging is not private")
    allocation = name + "/allocation"
    try:
        d.shell("toybox", "fallocate", "-l", str(size), allocation, timeout=120)
        stamp = d.shell("stat", "-c", "%u:%s:%h", allocation)
        limited = partition(d)
        require(stamp == f"2000:{size}:1" and 512 << 10 <= limited["available"] <= 1700 << 10
                and d.verify_identity() == identity, "Guest capacity did not reach the required range")
        write_once(d.root / "space-limited.json", limited)
        yield limited
    finally:
        require(d.verify_identity() == identity and d.shell("stat", "-c", "%d:%i:%u:%a", name) == dev,
                "Allocation directory changed, preserve for reconciliation")
        if d.shell("stat", "-c", "%u:%h", allocation, expect=(0,1)) == "2000:1":
            d.shell("rm", allocation)
        d.shell("rmdir", name)
        after = partition(d)
        require(after["available"] + (32 << 20) >= before["available"], "Owned storage not recovered")
        write_once(d.root / "space-released.json", after)


def replacement():
    compact = [{"raw_link": f"socks://127.0.0.1:1080#Replacement-{i:05d}"} for i in range(2600)]
    return encode_document(compact).decode()


def failed_persistence(d):
    with installed(d) as observe, Peers(d.root) as peers:
        r = Runtime(d, observe, peers)
        r.prepare()
        r.seed("proxy-only")
        active = r.start("proxy-only")
        r.traffic("proxy-only", "A")
        r.call("locations", "select", r.saved("B"))
        old = r.call("status")
        owner, rev = old["controllerId"], old["configurationRevision"]
        staged = old["data"]
        require(staged["activeLocationId"] == active["activeLocationId"] != staged["selectedLocationId"]
                and staged["restartRequired"], "Selection did not remain pending")
        rows = r.call("locations", "list")["data"]
        body = payload(owner, rev, "locations.import", {"input": replacement()})
        request = json.loads(body)["requestId"]
        stream = Upload.begin(d, owner, "storage")
        stream.upload(body)
        r.traffic("proxy-only", "A")
        write_once(d.root / "commit-intent.json", dict(transfer=stream.id, request=request, revision=rev,
                                                      owner=owner, sha256=hashlib.sha256(body).hexdigest()))
        with pressure(d) as low:
            stream.await_result(call(d, "document-submit", stream.id))
        result = stream.read(request)
        write_once(d.root / "failed-result.json", result)
        stream.discard()
        require(result["code"] == "PERSISTENCE_FAILED" and result["final"] and result["operationId"]
                and "RUNTIME_RESTORED" in result["warnings"] and result["configurationRevision"] == rev,
                "No exact runtime restoration after failed commit")
        restored = r.status("proxy-only")
        require(restored["runtimeId"] != active["runtimeId"]
                and all(restored[k] == staged[k] for k in ("activeMode", "activeLocationId", "selectedLocationId",
                                                            "configuredMode", "restartRequired"))
                and r.call("locations", "list")["data"] == rows, "Rollback changed active or selected input")
        r.traffic("proxy-only", "A")
        removed = r.call("locations", "delete", r.saved("A"))
        r.status()
        r.traffic(None, "direct")
        require(len(r.call("locations", "list")["data"]["locations"]) == 1, "Delete did not remove exactly one row")
        r.call("locations", "select", r.saved("B"))
        r.start("proxy-only")
        r.traffic("proxy-only", "B")
        replaced = r.call("locations", "import", "--input", "-", data=replacement().encode(), timeout=900)
        r.status()
        r.traffic(None, "direct")
        require(replaced["data"]["importedLocations"] == 2600 and
                len(r.call("locations", "list", timeout=900)["data"]["locations"]) == 2600,
                "Same replacement did not commit after capacity recovery")
        return dict(controllerId=owner, failed=result["operationId"], removed=removed["operationId"],
                    replaced=replaced["operationId"], pressure=low, revision=rev, **r.finish())
