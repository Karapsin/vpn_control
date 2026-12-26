"""Independent checks of Android document bytes, owner readback and physical evidence."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
import xml.etree.ElementTree as ET

from scripts.android_parity import PACKAGE, digest, require
from scripts.android_parity_control_evidence import Trace, fingerprint, record, single
from scripts.android_parity_documents import (
    ROUTING_SHA256, URI, bundle, encode_document, payload, routing_fixture, socks_document, success,
)
from scripts.android_routing_evidence import routing_documents_equal, routing_domain_evidence


def _private(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
            and not path.stat().st_mode & 0o077 and path.stat().st_uid == os.getuid(),
            "Missing private destination")
    return path.read_bytes()


def _guarded(t, before, raw):
    owner, rev = before["controllerId"], before["configurationRevision"]
    item, = t.rows("--controller-id", owner, "--if-revision", str(rev), "routing", "import", "--input", "-")
    require(not item.returncode and item.input == fingerprint(raw)
            and success(item.reply, owner)["configurationRevision"] == rev + 1, "Unverified guarded import")
    return item.reply


def _settle(t, response):
    if response["final"]:
        return success(response)
    op = response["operationId"]
    require(op and response["code"] in ("TIMEOUT", "ACCEPTED"), "Unbound operation")
    waits = t.ok("--controller-id", response["controllerId"], "operations", "wait", op)
    require(all(r["operationId"] == op for r in waits), "Wait changed operation handle")
    return waits[0]


def _domain_check(t):
    start, read, added, removed, cold, end = t.ok("routing", "show")
    owner, rev = start["controllerId"], start["configurationRevision"]
    original = start["data"]["routing"]
    require(not original["rules"]["direct_domain_suffixes"], "Non-empty routing fixture")
    expected = routing_fixture()
    require((t.root / "routing-v7-56000.json").read_bytes() == expected, "Different routing fixture")
    request = record(t.root / "original-request.json")["requestId"]

    def transfer(label, data):
        return t.exchange(label, payload(owner, rev, "routing.import", {"input": data.decode()}, request=request))

    first = _settle(t, transfer("original", expected))
    repeat = _settle(t, transfer("identical", expected))
    conflict = transfer("conflict", json.dumps(original).encode())
    op = first["operationId"]
    require(op and repeat["operationId"] == op and conflict["code"] == "CONFLICT"
            and conflict["final"] and not conflict["ok"] and all(
                x["controllerId"] == owner and x["configurationRevision"] == rev + 1
                for x in (first, repeat, conflict, read)), "Routing deduplication failed")
    t.history(owner, [("routing.import", dict(first, requestId=request))])
    plus = json.loads(expected)
    plus["rules"]["direct_domain_suffixes"].append("extra.example.test")
    _guarded(t, read, json.dumps(plus).encode())
    _guarded(t, added, expected)
    _guarded(t, cold, json.dumps(original).encode())
    t.cold(owner, cold["controllerId"])
    require(added["configurationRevision"] == rev + 2 and removed["configurationRevision"] == rev + 3
            and all(x["controllerId"] == owner for x in (added, removed))
            and end["controllerId"] == cold["controllerId"], "Lost owner or edits")
    for item, document in ((read, json.loads(expected)), (added, plus), (removed, json.loads(expected)),
                           (cold, json.loads(expected)), (end, original)):
        require(routing_documents_equal(item["data"]["routing"], document), "Routing bytes changed")
    return dict(oldOwner=owner, newOwner=cold["controllerId"], operationId=op, requestId=request,
                revisionAfterRetry=rev+1, cold=routing_domain_evidence(cold), fixtureSha256=ROUTING_SHA256,
                restored=True)


def _locations(t, doc, labels, owners):
    data = doc["locations"]
    counts = t.ok("locations", "list")[-len(labels):]
    detail = t.ok("locations", "show", str(len(data)))
    exports = t.ok("locations", "export", "--output")
    for item, show, label, export, owner in zip(counts, detail, labels, exports, owners, strict=True):
        values = success(item, owner)["data"]["locations"]
        require(len(values) == len(data) and all(row["name"].endswith(v["remarks"]) and row["index"] == i
                for i, (row, v) in enumerate(zip(values, data, strict=True), 1)), "Location order changed")
        require(json.loads(success(show, owner)["data"]["configuration"]) == data[-1]
                and "content" not in success(export, owner)["data"], "Inconsistent last location or leaked report")
        exported = json.loads(_private(t.root / f"{label} 地点 🌎.json"))
        require(exported.pop("exported_at") and exported == doc, "Private location export differs")
    return dict(count=len(data), sha256=fingerprint(encode_document(doc))["sha256"])


def _large_locations(t):
    opening = t.ok("status")[0]
    owner = opening["controllerId"]
    mode, = t.ok("source", "set", "current-locations")
    doc = socks_document(2600)
    raw = encode_document(doc)
    path = t.root / "地点 東京 🌍.json"
    require(path.read_bytes() == raw and len(raw) > 1_048_576 and not
            t.ok("locations", "list")[0]["data"]["locations"], "Invalid large location input")
    revision = mode["configurationRevision"]
    admission, = t.rows("--controller-id", owner, "--if-revision", str(revision),
                        "locations", "import", "--input", str(path))
    result = _settle(t, admission.reply)
    require(result["configurationRevision"] == revision + 1 and result["operationId"], "Not committed")
    t.history(owner, [("source.set", mode), ("locations.import", dict(result, requestId=admission.reply["requestId"]))])
    new = t.ok("status")[-1]["controllerId"]
    t.cold(owner, new)
    proof = _locations(t, doc, ("before", "after"), (owner, new))
    return dict(controllerId=owner, newOwner=new, operationId=result["operationId"], requestId=result["requestId"],
                size=len(raw), **proof)


def _retained(t):
    opening = t.ok("status")[0]
    owner = opening["controllerId"]
    submit, = t.rows("--async", "diagnostics", "export")
    start = submit.reply
    op = start["operationId"]
    require(submit.args == ["--json", "--async", "diagnostics", "export"] and submit.returncode == 0
            and start["ok"] is True and start["controllerId"] == owner
            and all(isinstance(v, str) and v.strip() for v in (owner, op, start["requestId"])), "Unbound export admission")
    prefix = ("--controller-id", owner, "operations")
    first, again, exported = t.ok(*prefix, "wait", op)
    meta, = t.ok(*prefix, "status", op)
    changed, = t.ok("routing", "set", "direct-domains")
    if start["code"] == "ACCEPTED":
        require(start["final"] is False and "content" not in start["data"], "Invalid pending export")
    else:
        require(start["final"] is True and start == dict(first, requestId=start["requestId"]),
                "Immediate export does not match the first wait")
    content = first["data"].get("content")
    require(isinstance(content, str) and content, "Missing retained report")
    body = content.encode()
    raw, = [r for r in t.cli if r.args == [*prefix, "wait", op, "--output", "-"]]
    summary = {k: v for k, v in first["data"].items() if k != "content"}
    require(start["configurationRevision"] == opening["configurationRevision"] == first["configurationRevision"]
            and changed["controllerId"] == owner and changed["configurationRevision"] > first["configurationRevision"]
            and all(item["configurationRevision"] == first["configurationRevision"]
                    and item["operationId"] == op and item["controllerId"] == owner for item in (first, exported))
            and again == dict(first, requestId=again["requestId"])
            and meta == dict(first, requestId=meta["requestId"], data=summary)
            and exported["data"] == {"format": "text", "bytes": len(body)} and not raw.stderr and not raw.returncode
            and body == _private(t.root / "診断 🌍.txt") == raw.stdout, "Export content, privacy or revision changed")
    return dict(controllerId=owner, requestId=start["requestId"], operationId=op, digest=fingerprint(body)["sha256"],
                savedRevision=first["configurationRevision"], changedRevision=changed["configurationRevision"])


def _trees(t):
    for j in t.adb:
        if j.args[2:] == ["exec-out", "uiautomator", "dump", "/dev/tty"]:
            xml = j.stdout[j.stdout.index(b"<?xml"):j.stdout.rindex(b"</hierarchy>")+12]
            yield j, [n for n in ET.fromstring(xml).iter("node") if n.get("package") == PACKAGE]


def _seed(t, name):
    from scripts.android_parity_storage_fixture import CORRUPT, legacy
    expected = fingerprint(legacy() if name == "legacy" else CORRUPT)["sha256"]
    proof = record(t.root / "seed-intent.json")
    require(proof["expected"] == expected and proof["name"] == name and not proof["proof"]["operations"]
            and proof["proof"]["configurationRevision"] == 0, "Non-empty or mismatched data store")
    created, = [j for j, nodes in _trees(t) if "Created " + expected in {n.get("text") for n in nodes}]
    require(any(j.args[2:3] == ["install"] and Path(j.args[-1]).name == name + ".apk" and j.endedNs < created.startedNs
                and not j.returncode and b"Success" in j.stdout for j in t.adb)
            and any(j.args[:1] == ["sha256sum"] and j.stdout.decode().split()[0] == proof["fixture"]
                    and j.endedNs < created.startedNs for j in t.shell), "No original physical settings seed")
    return expected


def _legacy(t):
    from scripts.android_parity_storage_fixture import DOMAINS
    sha = _seed(t, "legacy")
    require(all(not row["data"]["operations"] for row in t.ok("operations", "list")),
            "Unexpected operations in the fixture or reopened app")
    first, third, last, cold = t.ok("routing", "show")
    mode, = t.ok("settings", "show", "mode")
    owner = first["controllerId"]
    require(success(mode, owner)["data"] == {"mode": "proxy-only"}
            and first["data"]["routing"]["rules"]["direct_domain_suffixes"] == DOMAINS, "Lost legacy fields")
    for a, b in ((first, third), (third, last)):
        body = json.loads(json.dumps(first["data"]["routing"]))
        if a is first:
            body["rules"]["direct_domain_suffixes"][0] = "third.example"
        written = _guarded(t, a, json.dumps(body).encode())
        require(written["configurationRevision"] == success(b, owner)["configurationRevision"]
                and routing_documents_equal(body, b["data"]["routing"]), "Stale preference projection")
    t.cold(owner, cold["controllerId"])
    require(routing_documents_equal(first["data"]["routing"], cold["data"]["routing"]), "Cold data loss")
    uids = [int(s.split(" uid:")[1]) for s in t.observed("pm", "list", "packages", "-U", PACKAGE)]
    require(len(set(uids)) == len(uids) == 2, "Did not retire the offline fixture UID")
    return dict(seedSha256=sha, originalOwner=owner, newOwner=cold["controllerId"], uids=uids,
                projections=[routing_domain_evidence(row) for row in (first, third, last)])


def _unreadable(t):
    sha = _seed(t, "truncated")
    failed = [j for j in t.cli if j.returncode]
    require([j.args[1:] for j in failed] == [["status"], ["settings", "show"],
            ["settings", "set", "mode", "proxy-only"], ["settings", "show"]], "Missing protected commands")
    safe, = t.rows("capabilities")
    owner = safe.reply["controllerId"]
    for j in [safe, *failed]:
        result = j.reply
        require(result["controllerId"] == owner and result["final"] and not result["operationId"]
                and {"SAVED_SETTINGS_UNREADABLE", "CONFIGURATION_REVISION_UNAVAILABLE"} <= set(result["warnings"])
                and (success(result) and not j.returncode if j is safe else
                     j.returncode == 1 and result["code"] == "PERSISTENCE_FAILED" and not result["data"]),
                "Unexpected action on an unreadable store")
    warning = "Couldn’t read your saved settings. They’re unchanged."
    screens = [(j, {node.get("text") for node in nodes}) for j, nodes in _trees(t)]
    reads = [j for j, texts in screens if {warning, "Retry"} <= texts]
    retry, = [j for j in t.shell if j.args[:2] == ["input", "tap"]]
    witness, = [j for j, texts in screens if "Preserved " + sha in texts]
    require(reads[0].endedNs <= retry.startedNs < reads[-1].startedNs and reads[-1].endedNs < witness.startedNs
            and all(not r["data"]["operations"] for r in t.ok("operations", "list")), "Missing retry or cold witness")
    return dict(preserved=sha, refused=3, visibleWarning=True, retry=True, controllerId=owner)


def _refusals(t, expected):
    refused = []
    for item in t.calls:
        if item.stderr:
            lines = item.stderr.decode().splitlines()
            value = re.fullmatch(r"java\.lang\.(?:IllegalState|IllegalArgument)Exception: ([A-Z_]+)", lines[1])
            require(not item.returncode and not item.stdout and value and
                    lines[0] == "Error while accessing provider:" + PACKAGE + ".control"
                    and item.arg.encode() not in item.stderr, "Malformed or leaking refusal")
            refused.append((item.method.removeprefix("document-"), item.arg, value[1]))
    require(len(expected) == len(refused), "Missing transfer rejection")
    for (method, arg, code), (m, a, c) in zip(expected, refused, strict=True):
        require((method, code) == (m, c) and (arg == a if arg is not None else re.fullmatch("[a-f0-9-]{36}", a)),
                "Unexpected rejection target or result")
    return [row[-1] for row in refused]


def _ordered(*rows):
    require(all(left.endedNs <= right.startedNs for left, right in zip(rows, rows[1:])),
            "Evidence does not follow the original pressure, commit and traffic sequence")


def _allocation(t):
    from scripts.android_parity_storage_pressure import GUEST, LIMIT, RETAIN

    allocation = single((j for j in t.shell if j.args[:2] == ["toybox", "fallocate"]), "Unproven guest allocation")
    intent = record(t.root / "space-intent.json")
    directory = intent["path"]
    path = directory + "/allocation"
    stats = [j for j in t.shell if j.args == ["stat", "-f", "-c", "%S:%b:%a:%f:%T", GUEST]]
    first, limited, last = stats

    def capacity(stat):
        block, total, available, free, fs = stat.stdout.decode().strip().split(":")
        size, blocks, avail, unused = map(int, (block, total, available, free))
        require(size == 4096 and 0 <= avail <= unused <= blocks and size * blocks <= LIMIT and
                fs in {"ext3", "ext4", "ext3/4", "f2fs"}, "Unbounded guest partition")
        return dict(block=size, total=blocks*size, available=avail*size, reserved=(unused-avail)*size)

    before, low, after = map(capacity, stats)
    size = before["available"] - RETAIN
    require(re.fullmatch(re.escape(GUEST) + "/parity-space-[a-f0-9]{32}", directory)
            and intent["device"] == record(t.root / "runtime-before.json")["device"]
            and intent["before"] == before and intent["requested"] == size
            and allocation.args == ["toybox", "fallocate", "-l", str(size), path]
            and t.observed("stat", "-c", "%u:%s:%h", path) == [f"2000:{size}:1"]
            and t.observed("stat", "-c", "%u:%h", path) == ["2000:1"], "Guest allocation identity changed")
    require(before["total"] == low["total"] == after["total"] and before["available"] > 200 << 20
            and 512 << 10 <= low["available"] <= 1700 << 10 and low["reserved"] >= 24 << 20
            and before["available"] - after["available"] <= 32 << 20
            and record(t.root / "space-limited.json") == low and record(t.root / "space-released.json") == after,
            "Storage pressure or cleanup was not measured")
    removed, = [j for j in t.shell if j.args == ["rm", path]]
    closed, = [j for j in t.shell if j.args == ["rmdir", directory]]
    handle = t.handle("storage")["id"]
    submitted = [j for j in t.calls if j.arg == handle and j.method in {"document-submit", "document-status"}]
    require(submitted and submitted[0].method == "document-submit"
            and all(j.method == "document-status" for j in submitted[1:])
            and bundle(submitted[-1].stdout.decode()) == {"state": "complete"}, "Incomplete pressured submission")
    receipts = [first, allocation, limited, *submitted, removed, closed, last]
    require(all(not j.returncode and not j.stderr for j in receipts), "Unconfirmed space allocation or teardown")
    _ordered(*receipts)
    return low, first, last, handle


def _document_commands(t, owner, *args, count=1):
    rows = t.rows(*args)
    require(len(rows) == count and all(j.args == ["--json", *args] and not j.returncode and success(j.reply, owner)
                                       for j in rows), "Missing or altered document setup command")
    return rows


def _document_history(t, owner, inventory, expected):
    """Correlate every action in the two single-owner document scenarios, including failed and cancelled writes."""
    requests = [j.reply["requestId"] for j in t.cli]
    require(len(requests) == len(set(requests)) and all(
        re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value) for value in requests),
        "Missing, invalid or repeated packaged client request")
    rows = success(inventory.reply, owner)["data"]["operations"]
    require(not inventory.returncode and len(rows) == len(expected) == len({entry["id"] for entry in rows})
            and len(rows) == len({entry["requestId"] for entry in rows})
            and inventory.reply["configurationRevision"] == expected[-1][2], "Incomplete document history")
    phases = {"OK": "succeeded", "CANCELLED": "cancelled", "PERSISTENCE_FAILED": "failed"}
    for entry, (response, operation, revision, code) in zip(rows, expected, strict=True):
        require(entry["id"] and entry["id"] == response["operationId"]
                and entry["requestId"] == response["requestId"] and entry["operation"] == operation
                and entry["controllerId"] == response["controllerId"] == owner
                and entry["configurationRevision"] == response["configurationRevision"] == revision
                and entry["code"] == response["code"] == code and entry["phase"] == phases[code]
                and entry["final"] is True and response["final"] is True and response["ok"] is (code == "OK"),
                "Uncorrelated document operation")


def _rollback(t, summary, frozen=None):
    from scripts.android_parity_runtime_evidence import Trace as RuntimeTrace, _probes, _traffic
    from scripts.android_parity_storage_pressure import replacement

    rt = RuntimeTrace("D06", t.root, t.api, t.target)
    rt.verify_results(summary)
    observed = _probes(rt, t.target, frozen)
    events = _traffic(rt, summary, observed)
    require([sample["via"] for sample in summary["probes"]] ==
            ["direct", "direct", "A", "A", "A", "direct", "B", "direct", "direct"],
            "Missing active, restored, replacement or disconnected probe")
    low, allocated, released, handle = _allocation(t)
    owner = summary["controllerId"]
    request = record(t.root / "commit-intent.json")
    rev = request["revision"]
    body = payload(owner, rev, "locations.import", {"input": replacement()}, request=request["request"])
    require(request["transfer"] == handle and request["owner"] == owner
            and request["sha256"] == fingerprint(body)["sha256"], "Changed commit intent")
    response = t.exchange("storage", body)
    require(response == record(t.root / "failed-result.json") and response["final"] and not response["ok"]
            and response["code"] == "PERSISTENCE_FAILED" and response["operationId"]
            and response["configurationRevision"] == rev and "RUNTIME_RESTORED" in response["warnings"],
            "Missing durable failure and rollback")
    failed, = [row for row in summary["operations"] if row["requestId"] == request["request"]]
    require(failed["id"] == response["operationId"] and failed["operation"] == "locations.import"
            and all(failed[k] == response[k] for k in ("code", "configurationRevision", "controllerId", "final")),
            "Wrong operation in rollback history")

    statuses = t.rows("status")
    empty, configured, active, staged, restored, deleted, selected, replaced, stopped = statuses
    require(rev == 6 and all(not j.returncode and success(j.reply, owner) for j in statuses) and
            [j.reply["configurationRevision"] for j in statuses] == [0, 5, 5, 6, 6, 7, 7, 8, 8],
            "Rollback revision changed")
    a, pending, recovered, b = [j.reply["data"] for j in (active, staged, restored, selected)]
    require(all(s["runtimeRunning"] and s["activeMode"] == "proxy-only" and s["runtimeId"]
                for s in (a, pending, recovered, b)) and pending["restartRequired"]
            and a["runtimeId"] == pending["runtimeId"] != recovered["runtimeId"]
            and a["activeLocationId"] == pending["activeLocationId"] != pending["selectedLocationId"]
            and pending["selectedLocationId"] == b["activeLocationId"] == b["selectedLocationId"]
            and all(pending[k] == recovered[k] for k in ("activeLocationId", "selectedLocationId", "activeMode",
                                                         "configuredMode", "restartRequired"))
            and all(j.reply["data"]["runtimeObservation"] == "stopped" and not j.reply["data"]["runtimeRunning"]
                    for j in (deleted, replaced, stopped)), "Different activation restored or left running")

    # Use raw command times for the probes, independently from the reported traffic labels.
    paths = {raw["path"] for _, _, raw in observed}
    first, second, a1, a2, a3, off, b1, direct, last = (row for row in t.shell if row.path in paths)
    source, = _document_commands(t, owner, "source", "set", "current-locations")
    add_a, add_b = _document_commands(t, owner, "locations", "add", "--input", "-", count=2)
    select_a, reselect_b = _document_commands(t, owner, "locations", "select", "1", count=2)
    select_b, = _document_commands(t, owner, "locations", "select", "2")
    mode, = _document_commands(t, owner, "settings", "set", "mode", "proxy-only")
    start_a, start_b = _document_commands(t, owner, "on", count=2)
    removed, = _document_commands(t, owner, "locations", "delete", "1")
    imported, = _document_commands(t, owner, "locations", "import", "--input", "-")
    history, = _document_commands(t, owner, "operations", "list")
    _ordered(empty, first, second, source, add_a, add_b, select_a, mode, configured, start_a, active, a1,
             select_b, staged, a2, allocated, released, restored, a3, removed, deleted, off, reselect_b,
             start_b, selected, b1, imported, replaced, direct, stopped, last, history)
    _document_history(t, owner, history, [
        (source.reply, "source.set", 1, "OK"), (add_a.reply, "locations.add", 2, "OK"),
        (add_b.reply, "locations.add", 3, "OK"), (select_a.reply, "locations.select", 4, "OK"),
        (mode.reply, "settings.set", 5, "OK"), (start_a.reply, "on", 5, "OK"),
        (select_b.reply, "locations.select", 6, "OK"), (response, "locations.import", 6, "PERSISTENCE_FAILED"),
        (removed.reply, "locations.delete", 7, "OK"), (reselect_b.reply, "locations.select", 7, "OK"),
        (start_b.reply, "on", 7, "OK"), (imported.reply, "locations.import", 8, "OK"),
    ])
    require(add_a.reply["data"]["id"] != add_b.reply["data"]["id"]
            and add_a.reply["data"] == select_a.reply["data"] == removed.reply["data"]
            and add_b.reply["data"] == select_b.reply["data"] == reselect_b.reply["data"]
            and mode.reply["data"] == {"mode": "proxy-only"}
            and source.reply["data"] == {"mode": "current-locations", "subscriptionId": None},
            "The staged or deleted proxy differs from the saved location")
    for job, name in ((add_a, "A"), (add_b, "B")):
        require(job.input == fingerprint(f"socks://10.0.2.2:{events[0]['ports'][name]}#{name}".encode()),
                "The saved location differs from its observed peer")

    def locations(start, end, revision):
        reads = [j for j in t.rows("locations", "list") if start.endedNs <= j.startedNs <= j.endedNs <= end.startedNs]
        require(reads and all(not j.returncode and success(j.reply, owner)["configurationRevision"] == revision
                              and j.reply["data"] == reads[0].reply["data"] for j in reads),
                "Missing or inconsistent location readback")
        return reads[0].reply["data"]["locations"]

    before = locations(staged, a2, rev)
    require(before == locations(restored, a3, rev) == locations(add_b, select_a, 3)
            and before == [dict(index=1, name="Saved location: A"), dict(index=2, name="Saved location: B")]
            and [item["name"] for item in locations(off, selected, rev+1)] == ["Saved location: B"]
            and not removed.returncode and success(removed.reply, owner)["configurationRevision"] == rev+1
            and imported.input == fingerprint(replacement().encode()) and not imported.returncode
            and success(imported.reply, owner)["data"]["importedLocations"] == 2600
            and locations(direct, stopped, rev+2) == [
                dict(index=i+1, name=f"Saved location: Replacement-{i:05d}") for i in range(2600)
            ], "Different location input, rollback or replacement")
    return dict(controllerId=owner, revision=rev, failed=response["operationId"], removed=removed.reply["operationId"],
                replaced=imported.reply["operationId"], pressure=low,
                **{k: summary[k] for k in ("operations", "probes", "states", "prompts")})


def _mutable(t):
    owner = t.ok("status")[0]["controllerId"]
    doc = socks_document(64)
    original = encode_document(doc)
    edited = encode_document(socks_document(64, prefix="大阪 🌎"))
    source = t.root / "before-更新.json"
    event = record(t.root / "edited.json")
    revision = t.ok("source", "set", "current-locations")[0]["configurationRevision"]
    call, = t.rows("--controller-id", owner, "--if-revision", str(revision), "locations", "import", "--input", str(source))
    require(event["before"] == fingerprint(original)["sha256"] != event["after"] == fingerprint(edited)["sha256"]
            and source.read_bytes() == edited and len(edited) == len(original)
            and call.startedNs <= event["atNs"] <= call.endedNs, "No concurrent input replacement")
    result = _settle(t, call.reply)
    proof = _locations(t, doc, ("immutable", "recovered"), (owner, owner))
    handles = [t.handle(f"bound-{i}")["id"] for i in range(32)]
    _refusals(t, [("begin", None, "BUSY")])
    busy, = [j for j in t.calls if j.stderr]
    release = next(j for j in t.calls if j.method == "document-discard")
    require(len(set(handles)) == 32 and t.result("status", handles[0]) == {"state": "uploading"}
            and sum(j.method == "document-begin" and j.endedNs <= busy.startedNs for j in t.calls) == 32
            and release.startedNs > busy.endedNs and release.arg == handles[-1]
            and all(t.result("discard", h) == {} for h in [*handles, t.handle("recovered")["id"]])
            and result["configurationRevision"] == t.ok("status")[-1]["configurationRevision"],
            "Unverified exhaustion or lost transfer")
    return dict(controllerId=owner, operationId=result["operationId"], retained=proof, mutation=event, capacity=32)


def _binding(t):
    before, _, after = t.ok("status")
    old, new = before["controllerId"], after["controllerId"]
    t.cold(old, new)
    left, same, right, fresh = (t.handle(label) for label in ("owner", "same", "other", "new-owner"))
    a, b, c = left["id"], right["id"], fresh["id"]
    require(left == same and left["context"] == fresh["context"] != right["context"]
            and len({a, b, c}) == 3 and left["controllerId"] == right["controllerId"] == old
            and fresh["controllerId"] == new, "Transfer contexts or generations crossed")
    result = success(t.response(a, old, None, discard=False, descriptors=2), old)
    t.upload("owner", payload(old, None, "routing.show", {}, request=result["requestId"]))
    t.submitted(a)
    response = t.results("result", a)[0]["id"]
    require(response not in (a, b) and t.result("status", b) == {"state": "uploading"}
            and t.result("discard", b) == {}, "Input/output handle collision")
    _refusals(t, [("read", f"{a}:0:1", "UNAVAILABLE"), ("submit", b, "CONFLICT"),
                  ("result-status", left["context"], "NOT_FOUND"), ("submit", response, "NOT_FOUND"),
                  ("read", f"{response}:0:1", "NOT_FOUND"), ("read", f"{b}:0:1", "UNAVAILABLE"),
                  ("status", a, "NOT_FOUND")])
    stale = t.response(c, new, None)
    t.submitted(c)
    initial = result["data"]["routing"]
    t.upload("new-owner", payload(old, before["configurationRevision"], "routing.import",
                                 {"input": json.dumps(initial)}, request=stale["requestId"]))
    require(stale["code"] == "CONFLICT" and stale["final"] and not stale["operationId"]
            and all(not r["data"]["operations"] for r in t.ok("operations", "list"))
            and routing_documents_equal(t.ok("routing", "show")[0]["data"]["routing"], initial),
            "Stale owner affected current configuration")
    return dict(oldOwner=old, newOwner=new, original=a, other=b, current=c, response=response, stale=stale["code"])


def _expiry(t):
    before, after = t.ok("status")
    owner, rev = before["controllerId"], before["configurationRevision"]
    expired, invalid, fresh = (t.handle(name) for name in ("expire", "invalid", "fresh"))
    data = payload(owner, rev, "routing.show", {}, request=record(t.root / "expiry-request.json")["request"])
    for name in ("expire", "invalid"):
        t.upload(name, data)
    a, b, c = expired["id"], invalid["id"], fresh["id"]
    sha, n = fingerprint(data)["sha256"], len(data)
    checks = [("status", None, "NOT_FOUND"), ("result-status", "not-an-id", "INVALID_ARGUMENT"),
              ("result", b, "UNAVAILABLE"), ("submit", b, "CONFLICT")]
    for length in ("-1", "0"+str(n), "9223372036854775808", str(n+1)):
        checks.append(("seal", f"{b}:{length}:{sha}", "INVALID_ARGUMENT"))
    checks.extend([("seal", f"{b}:{n}:{sha.upper()}", "INVALID_ARGUMENT"),
                   ("seal", f"{b}:{n}:{'0'*64}", "CONFLICT"), ("read", f"{b}:0:65537", "INVALID_ARGUMENT")])
    failures = _refusals(t, [*checks, ("status", b, "NOT_FOUND"), ("submit", a, "NOT_FOUND"),
                             ("status", a, "NOT_FOUND")])
    start, end = [float(row.split()[0]) for row in t.observed("cat", "/proc/uptime")]
    require(expired["context"] == fresh["context"] and len({a, b, c}) == 3 and end-start >= 300
            and t.result("status", a) == {"state": "sealed"} and t.result("status", b) == {"state": "uploading"}
            and t.result("discard", b) == t.result("discard", c) == {}
            and success(after, owner)["configurationRevision"] == rev and all(
                not row["data"]["operations"] for row in t.ok("operations", "list")), "Unverified idle expiry")
    return dict(controllerId=owner, revision=rev, elapsedSeconds=end-start, checks=failures[:11], expired=a, fresh=c)


def _interrupted(t):
    opening, committed, end = t.ok("routing", "show")
    owner, revision = opening["controllerId"], opening["configurationRevision"]
    original = opening["data"]["routing"]
    edited = json.loads(json.dumps(original))
    edited["rules"]["direct_domain_suffixes"] = ["owned-response.example"]
    receipt = record(t.root / "bound-request.json")
    data = payload(owner, revision, "routing.import", {"input": json.dumps(edited)}, request=receipt["requestId"])
    broken = t.handle("partial")["id"]
    partial, = [j for j in t.writes if j.args[-1] == f"{URI}/document-uploads/{broken}/0"]
    live = t.upload("submitted", data)
    sha = fingerprint(data)["sha256"]
    require(partial.input == fingerprint(data[:len(data)//2]) and t.result("discard", broken) == {}
            and receipt == dict(owner=owner, id=live, requestId=receipt["requestId"], sha256=sha),
            "Missing partial or bound request")
    _refusals(t, [("seal", f"{broken}:{len(data)}:{sha}", "INVALID_ARGUMENT"),
                  ("submit", broken, "CONFLICT"), ("status", live, "NOT_FOUND")])
    submitted, = [j for j in t.calls if j.method == "document-submit" and j.arg == live]
    require(submitted.args[-1] == ">/dev/null" and not submitted.stdout and not submitted.stderr
            and not submitted.returncode and {"state": "complete"} in t.results("status", live),
            "Submission was repeated or its original reply was consumed")
    proof = t.result("result-status", live)
    result = success(t.response(live, owner, receipt["requestId"], reads=2, descriptors=2), owner)
    empty, final = t.ok("operations", "list")
    operation, = final["data"]["operations"]
    require(not empty["data"]["operations"] and operation["requestId"] == proof["requestId"] == receipt["requestId"]
            and operation["id"] == proof["operationId"] == result["operationId"] and operation["final"]
            and operation["code"] == "OK" and proof["state"] == "complete" and proof["id"] == live
            and committed["configurationRevision"] == result["configurationRevision"] == revision + 1
            and routing_documents_equal(committed["data"]["routing"], edited)
            and routing_documents_equal(end["data"]["routing"], original), "Unconfirmed interrupted write")
    restored = _guarded(t, committed, json.dumps(original).encode())
    return dict(controllerId=owner, receipt=proof, abandoned=broken, restoredRevision=restored["configurationRevision"])


def _response_during_transfer(t):
    from scripts.android_parity_runtime_evidence import _lines
    transfer = t.handle("inflight")
    owner = transfer["controllerId"]
    handle = transfer["id"]
    size = int(transfer["chunkBytes"])
    before, stage, during, after = t.ok("status")
    rev = stage["configurationRevision"]
    require(rev == 3 and before["controllerId"] != owner and before["configurationRevision"] == 0
            and all(r["controllerId"] == owner and r["configurationRevision"] == rev for r in (stage, during, after))
            and all(not r["data"]["runtimeRunning"] and r["data"]["runtimeObservation"] == "stopped"
                    for r in (before, stage, during, after)),
            "Concurrent status lost its source")
    payload_bytes = payload(owner, rev, "routing.import", {"input": routing_fixture().decode()},
                            request=record(t.root / "inflight-request.json")["request"])
    writes = [j for j in t.writes if j.args[-1].startswith(f"{URI}/document-uploads/{handle}/")]
    require(len(writes) == 4 and all(not j.returncode and not j.stderr and not j.stdout and
            j.args[-1].endswith("/" + str(i*size)) and j.input == fingerprint(payload_bytes[i*size:(i+1)*size])
            for i, j in enumerate(writes)), "Partial transfer differs from production fixture")
    setting = "refresh.find-best-after-refresh"
    disabled, = _document_commands(t, owner, "settings", "set", setting, "false")
    added, = _document_commands(t, owner, "subscriptions", "add", "--name", "primary", "--input", "-")
    sub = added.reply["data"]["id"]
    selected, = _document_commands(t, owner, "source", "set", "subscription", sub)
    seed, = _document_commands(t, owner, "subscriptions", "refresh", "all")
    require(sub and disabled.reply["data"] == {setting: False}
            and selected.reply["data"] == {"mode": "subscription", "subscriptionId": sub},
            "Refresh target or settings changed")
    admitted, = t.rows("--async", "subscriptions", "refresh", sub)
    operation = admitted.reply["operationId"]
    cancel, = _document_commands(t, owner, "--controller-id", owner, "operations", "cancel", operation)
    waited, = t.rows("operations", "wait", operation)
    terminal = waited.reply
    opening, staging, read, closed = t.rows("status")
    original, history = t.rows("operations", "list")
    require(not original.returncode and success(original.reply, before["controllerId"])["data"]["operations"] == [],
            "Non-empty operation inventory before TLS setup")
    _ordered(opening, original, disabled, added, selected, seed, staging, writes[0], admitted,
             writes[1], cancel, waited, history, writes[3], closed)
    _ordered(admitted, writes[1], writes[2], writes[3])
    timing = record(t.root / "status-timing.json")
    require(not admitted.returncode and admitted.reply["code"] == "ACCEPTED" and admitted.reply["ok"] is True
            and admitted.reply["final"] is False and admitted.reply["controllerId"] == owner
            and admitted.reply["configurationRevision"] == rev and operation
            and admitted.args == ["--json", "--async", "subscriptions", "refresh", sub]
            and waited.args == ["--json", "operations", "wait", operation]
            and writes[0].endedNs < admitted.startedNs and admitted.endedNs <= timing["start"] <= read.startedNs
            and read.endedNs <= timing["observed"] and timing["observed"] - timing["start"] <= 30_000_000_000
            and waited.returncode == 130 and terminal["operationId"] == operation and terminal["final"]
            and terminal["code"] == "CANCELLED" and not terminal["data"]["committed"]
            and "REFRESH_NOT_COMMITTED" in terminal["warnings"], "Unverified status or cancellation timing")
    target = cancel.reply["data"]["operation"]
    require(target["controllerId"] == owner and target["operation"] == "subscriptions.refresh"
            and target["id"] == operation and target["requestId"] == admitted.reply["requestId"],
            "Cancellation targeted another refresh")
    # A wait is an independent read. Its request ID differs from the admitted
    # write's ID, which also appears in both the cancellation and owner ledger.
    _document_history(t, owner, history, [
        (disabled.reply, "settings.set", 1, "OK"), (added.reply, "subscriptions.add", 2, "OK"),
        (selected.reply, "source.set", 2, "OK"), (seed.reply, "subscriptions.refresh", 3, "OK"),
        (dict(terminal, requestId=admitted.reply["requestId"]), "subscriptions.refresh", 3, "CANCELLED"),
        (cancel.reply, "operations.cancel", 3, "OK"),
    ])
    for reply, committed in ((seed.reply, True), (terminal, False)):
        data = reply["data"]
        row, = data["subscriptions"]
        require(data["committed"] is committed and data["refreshedCount"] == int(committed)
                and data["cancelledCount"] == int(not committed) and data["failedCount"] == 0
                and row["id"] == sub and row["code"] == reply["code"] and row["committed"] is committed
                and row["locationCount"] == (2 if committed else None), "Unrelated subscription refresh result")
    events = _lines(t.root / "endpoints.jsonl")
    initial, held = [event for event in events if event["kind"] == "subscription"]
    ports = events[0]["ports"]
    a, b = (f"socks://10.0.2.2:{ports[k]}#{k}\n".encode() for k in ("A", "B"))
    require(events[0]["kind"] == "ready" and events[-1]["kind"] == "stopped"
            and added.input == fingerprint(f"https://10.0.2.2:{ports['https']}/sub/primary".encode())
            and all(e["via"] == "direct" and e["name"] == "primary" and not e["relayed"] and e["status"] == 200
                    for e in (initial, held))
            and seed.startedNs <= initial["wallNs"] <= seed.endedNs and initial["sha256"] == fingerprint(a+b)["sha256"]
            and admitted.startedNs <= held["wallNs"] < read.startedNs and held["sha256"] == fingerprint(b)["sha256"]
            and t.result("status", handle) == {"state": "uploading"} and t.result("discard", handle) == {},
            "Missing controlled refresh arrival or cleanup")
    _refusals(t, [("status", handle, "NOT_FOUND")])
    trust, = t.root.glob("tls-*")
    setup, teardown = record(trust / "public-shell.json"), record(trust / "trust-removed.json")
    require(setup["uid"] == teardown["uid"] == 2000 and setup["boot"] == teardown["boot"] == t.lease["bootId"]
            and setup["serial"] == t.serial and setup["sha256"] == teardown["sha256"], "Unpaired CA fixture")
    left, right = _document_commands(t, owner, "routing", "show", count=2)
    refreshed, old, current = _document_commands(t, owner, "subscriptions", "list", count=3)
    _ordered(seed, refreshed, old, staging, left, writes[0], writes[3], closed, current, right)
    require(all(j.reply["configurationRevision"] == rev for j in (refreshed, old, current, left, right))
            and refreshed.reply["data"] == old.reply["data"] == current.reply["data"] == {"subscriptions": [
                dict(id=sub, name="primary", cachedLocations=2, refreshStatus="OK", failureReason=None)]}
            and routing_documents_equal(left.reply["data"]["routing"], right.reply["data"]["routing"]),
            "Cancellation modified subscriptions or routing")
    return dict(controllerId=owner, operation=operation, transfer=handle, bytesReceived=size*4,
                statusLatencyNs=timing["observed"]-timing["start"], revision=rev)


def _private_paths(t):
    before, after = t.ok("status")
    owner = before["controllerId"]
    report = t.root / "confidential 報告.pdf.txt"
    parent, detached = t.root / "ordinary-parent", t.root / "detached"
    name = parent / "private.json"
    initial, refused = t.rows("diagnostics", "export", "--output", str(report))
    raced, recovered = t.rows("routing", "export", "--output", str(name))
    swap = record(t.root / "parent-change.json")
    for j in (refused, raced):
        require(j.returncode == 1 and j.reply["code"] == "PERSISTENCE_FAILED" and j.reply["final"]
                and j.reply["controllerId"] == owner and not j.reply["data"], "Unsafe destination accepted")
    require(all(not j.returncode and "content" not in success(j.reply, owner)["data"] for j in (initial, recovered))
            and swap["stage"].startswith("vpn-control-transfer-") and raced.startedNs <= swap["atNs"] <= raced.endedNs
            and swap["before"] == swap["detached"] == detached.stat().st_ino != swap["after"] == parent.stat().st_ino
            and not detached.is_symlink() and not parent.is_symlink() and not list(detached.iterdir())
            and list(parent.iterdir()) == [name] and not list(t.root.glob("vpn-control-transfer-*"))
            and len(_private(report)) > 32 and routing_documents_equal(
                json.loads(_private(name)), t.ok("routing", "show")[0]["data"]["routing"])
            and after["configurationRevision"] == before["configurationRevision"], "Unsafe recovery or leftover staging")
    return dict(controllerId=owner, privateSha256=digest(report), routingSha256=digest(name),
                overwrite=refused.reply["code"], race=raced.reply["code"], swap=swap)


def _unicode(t):
    owner = t.ok("status")[0]["controllerId"]
    source, = t.ok("source", "set", "current-locations")
    doc = socks_document(1, prefix="東京 München 🌍 ")
    path = t.root / "Маршрут 東京 🌐.json"
    require(path.read_bytes() == json.dumps(doc, ensure_ascii=True).encode(), "Changed escaped surrogate input")
    bad, = t.rows("locations", "import", "--input", "-")
    rev = source["configurationRevision"]
    require(bad.returncode == 1 and bad.reply["code"] == "INVALID_ARGUMENT"
            and bad.input == fingerprint(b'{"x":"\xed\xa0\x80"}') and t.ok("status")[1]["configurationRevision"] == rev,
            "Unexpected malformed input result")
    committed, = t.ok("locations", "import", "--input", str(path))
    require(committed["configurationRevision"] == rev + 1 and any(
        "東京 München" in node.get("text", "") for _, nodes in _trees(t) for node in nodes),
        "Unicode import missing in the GUI")
    img, = [j.stdout for j in t.adb if j.args[2:] == ["exec-out", "screencap", "-p"]]
    screen, = t.root.glob("screen-*.png")
    require(img.startswith(b"\x89PNG") and img == screen.read_bytes(), "Missing Unicode screenshot")
    exported = _locations(t, doc, ("端末",), (owner,))
    loaded, = t.ok("routing", "show")
    domain = json.loads(json.dumps(loaded["data"]["routing"]))
    domain["rules"]["direct_domain_suffixes"] = ["xn--bcher-kva.example"]
    _guarded(t, loaded, json.dumps(domain, ensure_ascii=False).encode())
    dest = t.root / "ルール 🧭.json"
    require(routing_documents_equal(json.loads(_private(dest)), domain)
            and "content" not in t.ok("routing", "export", "--output", str(dest))[0]["data"], "Unicode routing path")
    return dict(controllerId=owner, imported=committed["operationId"], exported=exported,
                gui=digest(screen), source=digest(path), routingSha256=digest(dest))


def validate_document(case, measurements, *, api, artifacts, evidence, frozen=None):
    t = Trace(case, evidence, api, artifacts)
    procedures = dict(D01=_domain_check, D02=_large_locations, D03=_retained, D04=_legacy, D05=_unreadable,
                      D06=lambda trace: _rollback(trace, measurements, frozen), D07=_mutable, D08=_binding, D09=_expiry,
                      D10=_interrupted, D11=_response_during_transfer, D12=_private_paths, D13=_unicode)
    require(procedures[case](t) == measurements, "Android document evidence differs from summary")
