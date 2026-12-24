"""Observe real filesystem transitions and transfer pressure without application test hooks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import struct
import time
import uuid

from scripts.android_parity import digest, require, write_once
from scripts.android_parity_documents import (
    Upload, call, encode_document, private_export, refusal, routing, routing_documents_equal,
    settle, socks_document, stopped, success, verify_locations,
)


def observe(path: Path, event: int, mutate, action):
    """Install the inotify watch before the CLI starts and join the independent observer."""
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    require(fd >= 0, "No filesystem event channel")
    try:
        watch = libc.inotify_add_watch(fd, os.fsencode(path), event)
        require(watch >= 0, "Cannot watch the owned fixture")
        with ThreadPoolExecutor(max_workers=1) as work:
            proc = work.submit(action)
            deadline = time.monotonic() + 180
            while not proc.done() and time.monotonic() < deadline:
                if not select.select([fd], [], [], .05)[0]:
                    continue
                data = os.read(fd, 65536)
                wd, mask, _, size = struct.unpack_from("iIII", data)
                require(wd == watch and mask & event and len(data) >= 16 + size, "Unexpected filesystem event")
                name = os.fsdecode(data[16:16 + size].rstrip(b"\0"))
                receipt = mutate(name)
                return proc.result(), receipt
            proc.result()
            raise AssertionError("No observed transition during the CLI call")
    finally:
        os.close(fd)


def mutable_input(d):
    opening = stopped(d)
    owner = opening["controllerId"]
    original = socks_document(64)
    first = encode_document(original)
    changed = encode_document(socks_document(64, prefix="大阪 🌎"))
    require(len(first) == len(changed) and first != changed, "Need a same-size edit")
    path = d.root / "before-更新.json"
    path.write_bytes(first)
    old_digest = digest(path)
    source = success(d.json("source", "set", "current-locations"), owner)

    def change(leaf):
        require(leaf == "", "Not the watched file")
        path.write_bytes(changed)
        receipt = dict(before=old_digest, after=digest(path), atNs=time.time_ns())
        write_once(d.root / "edited.json", receipt)
        return receipt

    answer, edited = observe(path, 0x10, change, lambda: d.json(
        "--controller-id", owner, "--if-revision", str(source["configurationRevision"]),
        "locations", "import", "--input", path, timeout=180))
    committed = settle(d, answer)
    proof = verify_locations(d, owner, original, "immutable")
    require(edited["before"] == proof["sha256"] != edited["after"] and digest(path) == edited["after"],
            "The admitted source followed a subsequent edit")
    held = []
    try:
        for i in range(32):
            held.append(Upload.begin(d, owner, f"bound-{i}"))
        require(len({h.id for h in held}) == 32, "Duplicate capacity handles")
        refusal(d, "document-begin", str(uuid.uuid4()), "BUSY")
        require(call(d, "document-status", held[0].id) == {"state": "uploading"}, "Pressure displaced live input")
        held.pop().discard()
        held.append(Upload.begin(d, owner, "recovered"))
    finally:
        for transfer in held:
            transfer.discard()
    final = success(stopped(d), owner)
    require(committed["configurationRevision"] == final["configurationRevision"], "Pressure changed configuration")
    require(verify_locations(d, owner, original, "recovered") == proof, "Recovery lost admitted data")
    return dict(controllerId=owner, operationId=committed["operationId"], mutation=edited, retained=proof, capacity=32)


def private_destinations(d):
    opening = stopped(d)
    owner = opening["controllerId"]
    target = d.root / "confidential 報告.pdf.txt"
    report = private_export(d, target, "diagnostics", "export", owner=owner)
    require(len(report) > 32, "Empty report")
    original = (target.stat().st_ino, digest(target))
    output = d.json("diagnostics", "export", "--output", target, expect=1)
    require(output["controllerId"] == owner and output["final"] and not output["ok"]
            and output["code"] == "PERSISTENCE_FAILED" and not output["data"]
            and (target.stat().st_ino, digest(target)) == original, "Replaced a pre-existing document")
    source = d.root / "ordinary-parent"
    detached = d.root / "detached"
    source.mkdir(mode=0o700)
    expected_inode = source.stat().st_ino
    name = "private.json"

    def race(leaf):
        require(leaf.startswith("vpn-control-transfer-") and source.stat().st_ino == expected_inode,
                "Unexpected staging event")
        at = time.time_ns()
        source.rename(detached)
        source.mkdir(mode=0o700)
        receipt = dict(before=expected_inode, detached=detached.stat().st_ino,
                       after=source.stat().st_ino, stage=leaf, atNs=at)
        write_once(d.root / "parent-change.json", receipt)
        return receipt

    result, swap = observe(source, 0x100, race, lambda: d.json(
        "routing", "export", "--output", source / name, expect=None))
    require(swap["before"] == swap["detached"] != swap["after"]
            and result["code"] == "PERSISTENCE_FAILED" and result["final"] and not result["ok"]
            and result["controllerId"] == owner and not result["data"], "Redirected export reported success")
    require(not list(source.iterdir()) and not list(detached.iterdir())
            and not list(d.root.glob("vpn-control-transfer-*")), "Unexpected output in raced directory")
    data = private_export(d, source / name, "routing", "export", owner=owner)
    require(routing_documents_equal(json.loads(data), success(routing(d), owner)["data"]["routing"])
            and success(stopped(d), owner)["configurationRevision"] == opening["configurationRevision"],
            "Recovered export changed configuration")
    return dict(controllerId=owner, privateSha256=original[1], routingSha256=digest(source/name),
                overwrite=output["code"], race=result["code"], swap=swap)


def unicode_paths(d):
    from scripts.android_parity_product import Ui
    from scripts.android_parity_documents import guarded_import
    owner = stopped(d)["controllerId"]
    source = success(d.json("source", "set", "current-locations"), owner)
    plan = socks_document(1, prefix="東京 München 🌍 ")
    escaped = json.dumps(plan, ensure_ascii=True).encode()
    require(b"\\ud83c\\udf0d" in escaped, "Expected escaped surrogate pair")
    path = d.root / "Маршрут 東京 🌐.json"
    path.write_bytes(escaped)
    malformed = d.public("--json", "locations", "import", "--input", "-", data=b'{"x":"\xed\xa0\x80"}', expect=1)
    require(not malformed.stderr and json.loads(malformed.stdout)["code"] == "INVALID_ARGUMENT",
            "Malformed UTF-8 reached the owner")
    require(success(stopped(d), owner)["configurationRevision"] == source["configurationRevision"],
            "Malformed input changed configuration")
    committed = success(d.json("locations", "import", "--input", path), owner)
    require(committed["configurationRevision"] == source["configurationRevision"] + 1, "Unicode import lost")
    d.launch()
    ui = Ui(d)
    ui.tab("Locations")
    ui.node("東京 München", contains=True, text_only=True)
    screen = d.screenshot()
    checked = verify_locations(d, owner, plan, "端末")
    domain = success(routing(d), owner)
    previous = domain["data"]["routing"]
    doc = json.loads(json.dumps(previous))
    doc["rules"]["direct_domain_suffixes"] = ["xn--bcher-kva.example"]
    raw = json.dumps(doc, ensure_ascii=False).encode()
    guarded_import(d, domain, raw)
    proof = private_export(d, d.root / "ルール 🧭.json", "routing", "export", owner=owner)
    require(routing_documents_equal(json.loads(proof), doc), "Routing readback changed at a Unicode destination")
    return dict(controllerId=owner, imported=committed["operationId"], exported=checked,
                gui=digest(screen), source=digest(path), routingSha256=hashlib.sha256(proof).hexdigest())


def responsive_cancellation(d):
    import threading
    from scripts.android_parity_installer_tls import trusted
    from scripts.android_parity_runtime import Runtime, Peers
    from scripts.android_parity_runtime_refresh import subscribe, _arrivals, _counts
    from scripts.android_parity_documents import payload, routing_fixture

    with trusted(d) as tls, Peers(d.root, tls) as peers:
        d.verify_identity()
        r = Runtime(d, None, peers)
        sub = subscribe(r)["primary"]
        old = _counts(r)
        status = stopped(d)
        owner, rev = status["controllerId"], status["configurationRevision"]
        original = routing(d)["data"]["routing"]
        data = payload(owner, rev, "routing.import", {"input": routing_fixture().decode()})
        write_once(d.root / "inflight-request.json", dict(request=json.loads(data)["requestId"]))
        stream = Upload.begin(d, owner, "inflight")
        stream.append(0, data[:stream.size])
        peers.subscriptions["primary"] = peers.body("B")
        gate = peers.blocks["primary"] = threading.Event()
        since = time.monotonic_ns()
        try:
            accepted = r.call("--async", "subscriptions", "refresh", sub, code="ACCEPTED")
            d.wait(lambda: _arrivals(peers, since, ["primary"], "direct"), timeout=20)
            with ThreadPoolExecutor(max_workers=2) as pool:
                started = time.time_ns()
                read = pool.submit(stopped, d)
                stream.append(stream.size, data[stream.size:2*stream.size])
                cancel = pool.submit(r.cancel, accepted)
                stream.append(2*stream.size, data[2*stream.size:3*stream.size])
                during = read.result()
                observed = time.time_ns()
                terminal = cancel.result()
                write_once(d.root / "status-timing.json", dict(start=started, observed=observed))
            require(observed - started <= 30_000_000_000 and during["controllerId"] == owner
                    and during["configurationRevision"] == rev, "Status unavailable during transfer")
            require("REFRESH_NOT_COMMITTED" in terminal["warnings"] and terminal["data"]["committed"] is False,
                    "Refresh was not cancelled before commit")
        finally:
            gate.set()
            del peers.blocks["primary"]
        require(call(d, "document-status", stream.id) == {"state": "uploading"}, "Active input was discarded")
        stream.append(3*stream.size, data[3*stream.size:4*stream.size])
        stream.discard()
        refusal(d, "document-status", stream.id, "NOT_FOUND")
        require(stopped(d)["configurationRevision"] == rev and _counts(r) == old
                and routing_documents_equal(routing(d)["data"]["routing"], original), "Cancelled input changed state")
        d.stop_app()
    return dict(controllerId=owner, operation=terminal["operationId"], transfer=stream.id,
                bytesReceived=4*stream.size, statusLatencyNs=observed-started, revision=rev)
