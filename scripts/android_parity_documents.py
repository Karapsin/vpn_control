"""Android document discovery and acceptance using the released ADB interface."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import time
import uuid

from scripts.android_parity import Device, PACKAGE, require, write_once
from scripts.android_routing_evidence import routing_documents_equal, routing_domain_evidence

URI = f"content://{PACKAGE}.control"
ROUTING_SHA256 = "8ee46b5adc12d9f4a043f45360691ff02d86073f09a3bd3f2873d6c421706051"
CASES = {
    "D01": "Large routing, identical retry, conflict and consecutive edits",
    "D02": "Large location import and cold round trip",
    "D03": "Retained operation result and repeated independent export",
    "D04": "Preferences compatibility and digest invalidation",
    "D05": "Unreadable settings and explicit retry",
    "D06": "Failed persistence and recovery of the active runtime",
    "D07": "Mutable input and resource limits",
    "D08": "Transfer owner, principal, context and kind",
    "D09": "Malformed metadata, unknown references and expiration",
    "D10": "Upload interruption and loss of the submission reply",
    "D11": "Responsive reads and cancellation during transfer",
    "D12": "Private destination, overwrite refusal and parent race",
    "D13": "Unicode and surrogate boundaries across GUI and CLI",
}


def routing_fixture():
    suffix = "." + "a" * 60 + "." + "b" * 60 + "." + "c" * 60 + ".example.test"
    rules = dict(ignore_rules=False, block_quic_udp_443=False, proxy_packages=[],
                 direct_domain_suffixes=[f"d{i:05d}{suffix}" for i in range(56000)])
    data = json.dumps(dict(type="vpn_control_routing_rules", version=7, rules=rules)).encode()
    require(len(data) == 11536164 and hashlib.sha256(data).hexdigest() == ROUTING_SHA256,
            "Changed Android document fixture")
    return data


def payload(owner, revision, operation, args, *, request=None, asynchronous=False):
    obj = dict(schemaVersion=1, requestId=request or str(uuid.uuid4()), controllerId=owner,
               ifRevision=revision, interactive=False, asynchronous=asynchronous,
               command=dict(operation=operation, arguments=args))
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def bundle(raw):
    match = re.fullmatch(r"Result: Bundle\[\{([^{}\r\n]*)}\]\s*", raw)
    require(match, "Missing provider Bundle")
    entries = {}
    for item in match[1].split(", ") if match[1] else []:
        key, sep, value = item.partition("=")
        require(key and sep and key not in entries, "Ambiguous provider field")
        entries[key] = value
    return entries


def call(d, method, argument):
    command = ("content", "call", "--uri", URI, "--method", method, "--arg", argument)
    if method != "document-read":
        return bundle(d.shell(*command, timeout=45))
    # ADB can lose the exit status after the Bundle. Discard every byte from
    # the interrupted attempt and read only the same retained response range.
    result = d.adb_run("shell", "-T", shlex.join(command), timeout=45, expect=(0, 255))
    if result.returncode == 255:
        require((not result.stdout or result.stdout.startswith(b"Result: Bundle[{")) and not result.stderr,
                "Unrecognized interrupted read")
        d.adb_run("wait-for-device", timeout=15)
        device = d.verify_identity()
        require(device["bootId"] == d.boot and device["uid"] == "2000" and device["api"] == d.api
                and device["serial"] == d.serial, "Transport reconnected to a different guest")
        return bundle(d.shell(*command, timeout=45))
    require(not result.stderr, "Unconfirmed read result")
    return bundle(result.stdout.decode())


@dataclass
class Upload:
    d: Device
    owner: str
    id: str
    size: int

    @classmethod
    def begin(cls, d, owner, label, *, context=None):
        context = context or str(uuid.uuid4())
        start = call(d, "document-begin", context)
        require(set(start) == {"controllerId", "chunkBytes", "id"} and start["controllerId"] == owner
                and str(uuid.UUID(start["id"])) == start["id"] and 1 <= int(start["chunkBytes"]) <= 65536,
                "Document owner or chunk size changed")
        write_once(d.root / f"{label}-handle.json", dict(context=context, **start))
        return cls(d, owner, start["id"], int(start["chunkBytes"]))

    def append(self, offset, data):
        result = self.d.adb_run("shell", "-T", "content", "write", "--uri",
                                f"{URI}/document-uploads/{self.id}/{offset}", data=data, timeout=60)
        require(not result.stdout.strip() and not result.stderr.strip(), "Upload not acknowledged")

    def upload(self, data):
        for offset in range(0, len(data), self.size):
            self.append(offset, data[offset:offset + self.size])
        sha = hashlib.sha256(data).hexdigest()
        response = call(self.d, "document-seal", f"{self.id}:{len(data)}:{sha}")
        require(response == dict(id=self.id, byteCount=str(len(data)), sha256=sha, chunkBytes=str(self.size)),
                "Upload was not sealed with the original digest")

    def await_result(self, state):
        deadline = time.monotonic() + 600
        while state in ({"state": "pending"}, {"state": "sealed"}):
            require(time.monotonic() < deadline, "Unknown document outcome")
            time.sleep(.15)
            state = call(self.d, "document-status", self.id)
        require(state == {"state": "complete"}, "Document never completed")

    def read(self, request_id):
        descriptor = call(self.d, "document-result", self.id)
        require(set(descriptor) == {"id", "byteCount", "chunkBytes", "sha256"}
                and str(uuid.UUID(descriptor["id"])) == descriptor["id"], "Bad response descriptor")
        count, size = int(descriptor["byteCount"]), int(descriptor["chunkBytes"])
        require(0 < count <= 64 * 1024 * 1024 and 1 <= size <= 65536, "Bad response bounds")
        output = bytearray()
        while len(output) < count:
            length = min(size, count - len(output))
            chunk = call(self.d, "document-read", f"{self.id}:{len(output)}:{length}")
            require(set(chunk) == {"id", "offset", "data"} and chunk["id"] == descriptor["id"]
                    and chunk["offset"] == str(len(output)), "Response chunk changed")
            data = base64.b64decode(chunk["data"], validate=True)
            require(len(data) == length and base64.b64encode(data).decode() == chunk["data"], "Decoded size mismatch")
            output.extend(data)
        require(hashlib.sha256(output).hexdigest() == descriptor["sha256"], "Response digest mismatch")
        result = json.loads(output)
        require(result["controllerId"] == self.owner and result["requestId"] == request_id, "Lost request identity")
        return result

    def discard(self):
        require(call(self.d, "document-discard", self.id) == {}, "Unconfirmed transfer cleanup")


def exchange(d, label, data):
    req = json.loads(data)
    write_once(d.root / f"{label}-request.json", dict(requestId=req["requestId"], owner=req["controllerId"],
                                                      sha256=hashlib.sha256(data).hexdigest(), bytes=len(data)))
    transfer = Upload.begin(d, req["controllerId"], label)
    transfer.upload(data)
    state = call(d, "document-submit", transfer.id)
    transfer.await_result(state)
    result = transfer.read(req["requestId"])
    transfer.discard()
    write_once(d.root / f"{label}-response.json", result)
    return result


def success(response, owner=None):
    require(response["final"] is True and response["ok"] is True and response["code"] == "OK"
            and (owner is None or response["controllerId"] == owner), "No final success from expected owner")
    return response


def stopped(d):
    status = success(d.json("status"))
    require(status["data"]["runtimeRunning"] is False and status["data"]["runtimeObservation"] == "stopped",
            "Document fixture requires a stopped runtime")
    return status


def settle(d, response):
    if response["final"]:
        return success(response)
    owner, op = response["controllerId"], response["operationId"]
    require(op and response["code"] in {"TIMEOUT", "ACCEPTED"}, "No recovery handle")
    result = success(d.json("--controller-id", owner, "operations", "wait", op, timeout=600), owner)
    require(result["operationId"] == op, "Wait returned a different operation")
    return result


def routing(d):
    complete = success(d.json("routing", "show", timeout=900))
    routing_domain_evidence(complete)
    return complete


def guarded_import(d, current, raw):
    result = success(d.json("--controller-id", current["controllerId"], "--if-revision",
                            str(current["configurationRevision"]), "routing", "import", "--input", "-",
                            data=raw, timeout=900), current["controllerId"])
    require(result["configurationRevision"] == current["configurationRevision"] + 1, "Edit was not one commit")
    return result


def large_routing(d: Device):
    opening = stopped(d)
    owner, revision = opening["controllerId"], opening["configurationRevision"]
    snapshot = success(routing(d), owner)
    backup = snapshot["data"]["routing"]
    require(snapshot["configurationRevision"] == revision and not backup["rules"]["direct_domain_suffixes"],
            "Expected an empty isolated routing snapshot")
    write_once(d.root / "opening.json", backup)
    data = routing_fixture()
    (d.root / "routing-v7-56000.json").write_bytes(data)
    expected = json.loads(data)
    request_id = str(uuid.uuid4())

    def encode(raw):
        return payload(owner, revision, "routing.import", {"input": raw.decode()}, request=request_id)
    body = encode(data)
    first = settle(d, exchange(d, "original", body))
    op = first["operationId"]
    require(op and first["configurationRevision"] == revision + 1, "Initial import not committed exactly once")
    same = settle(d, exchange(d, "identical", body))
    require(same["operationId"] == op and same["configurationRevision"] == revision + 1, "Repeat was executed again")
    conflict = exchange(d, "conflict", encode(json.dumps(backup).encode()))
    require(conflict["ok"] is False and conflict["code"] == "CONFLICT" and conflict["final"] is True
            and conflict["configurationRevision"] == revision + 1, "Conflicting reuse accepted")
    read = success(routing(d), owner)
    require(read["configurationRevision"] == revision + 1 and routing_documents_equal(read["data"]["routing"], expected),
            "Incomplete readback")
    operations = success(d.json("operations", "list"), owner)["data"]["operations"]
    require(sum(row["id"] == op for row in operations) == 1, "Ledger does not show exactly one operation")
    extra = "extra.example.test"
    domains = expected["rules"]["direct_domain_suffixes"]
    domains.append(extra)
    added = guarded_import(d, read, json.dumps(expected).encode())
    reread = success(routing(d), owner)
    require(reread["configurationRevision"] == added["configurationRevision"]
            and routing_documents_equal(reread["data"]["routing"], expected), "Consecutive addition missing")
    domains.pop()
    removed = guarded_import(d, reread, data)
    after = success(routing(d), owner)
    require(after["configurationRevision"] == removed["configurationRevision"]
            and routing_documents_equal(after["data"]["routing"], expected), "Consecutive removal missing")
    pid = d.shell("pidof", PACKAGE)
    require(pid.isdigit() and stopped(d)["controllerId"] == owner, "Owner changed before cold reopen")
    d.stop_app()
    cold = routing(d)
    require(cold["controllerId"] != owner and d.shell("pidof", PACKAGE) != pid
            and routing_documents_equal(cold["data"]["routing"], expected), "Process-cold readback differs")
    guarded_import(d, cold, json.dumps(backup).encode())
    require(routing_documents_equal(routing(d)["data"]["routing"], backup), "Opening routing not restored")
    return dict(operationId=op, requestId=request_id, oldOwner=owner, newOwner=cold["controllerId"],
                revisionAfterRetry=same["configurationRevision"], cold=routing_domain_evidence(cold),
                fixtureSha256=ROUTING_SHA256, restored=True)


def socks_document(count, prefix="東京 🌍"):
    """Expected public locations document assembled independently of either implementation."""
    rows = []
    for index in range(count):
        title = f"{prefix}{index:05d}"
        rows.append(dict(type="socks", protocol="socks", remarks=title, uuid="", username="", server="127.0.0.1",
                         server_port=1080, password="", method="", network="tcp", flow="", security="", sni="",
                         fingerprint="chrome", public_key="", short_id="", path="", host_header="", service_name="",
                         header_type="none", alter_id=0, vmess_security="auto", plugin="", plugin_options="",
                         raw_link=f"socks://127.0.0.1:1080#{title}"))
    return dict(type="vpn_control_locations", version=1, locations=rows)


def encode_document(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def private_export(d, destination, *args, owner):
    require(not destination.exists(), "Destination unexpectedly exists")
    result = success(d.json(*args, "--output", str(destination), timeout=900), owner)
    require("content" not in result["data"] and destination.is_file() and not destination.is_symlink()
            and destination.stat().st_uid == os.getuid() and (destination.stat().st_mode & 0o077) == 0,
            "Destination not private")
    return destination.read_bytes()


def verify_locations(d, owner, document, label):
    rows = document["locations"]
    observed = success(d.json("locations", "list", timeout=180), owner)["data"]["locations"]
    require(len(observed) == len(rows) and all(row["name"].endswith(raw["remarks"]) and row["index"] == index
            for index, (row, raw) in enumerate(zip(observed, rows), 1)), "Location order or display title differs")
    last = success(d.json("locations", "show", str(len(rows)), timeout=180), owner)
    require(json.loads(last["data"]["configuration"]) == rows[-1], "Last location differs")
    raw = private_export(d, d.root / f"{label} 地点 🌎.json", "locations", "export", owner=owner)
    exported = json.loads(raw)
    require(exported.pop("exported_at") and exported == document, "Location export changed or truncated data")
    return dict(count=len(observed), sha256=hashlib.sha256(encode_document(exported)).hexdigest())


def large_locations(d: Device):
    opening = stopped(d)
    owner = opening["controllerId"]
    mode = success(d.json("source", "set", "current-locations"), owner)
    require(success(d.json("locations", "list"), owner)["data"]["locations"] == [], "Unexpected location fixture")
    doc = socks_document(2600)
    raw = encode_document(doc)
    require(len(raw) > 1_048_576, "Document smaller than a legacy transfer frame")
    source = d.root / "地点 東京 🌍.json"
    source.write_bytes(raw)
    result = settle(d, d.json("--controller-id", owner, "--if-revision", str(mode["configurationRevision"]),
                              "locations", "import", "--input", source, timeout=900, expect=None))
    require(result["configurationRevision"] == mode["configurationRevision"] + 1 and result["operationId"],
            "Large location import did not commit once")
    before = verify_locations(d, owner, doc, "before")
    from scripts.android_parity_reset import quiescent
    proof = quiescent(d)
    write_once(d.root / "before-reopen.json", proof)
    require(proof["controllerId"] == owner, "Controller changed before cold reopen")
    pid = d.shell("pidof", PACKAGE)
    d.stop_app()
    cold = stopped(d)
    require(pid.isdigit() and pid != d.shell("pidof", PACKAGE) and cold["controllerId"] != owner, "Owner did not change")
    after = verify_locations(d, cold["controllerId"], doc, "after")
    require(before == after and before["sha256"] == hashlib.sha256(raw).hexdigest(), "Cold location export differs")
    return dict(controllerId=owner, operationId=result["operationId"], requestId=result["requestId"],
                newOwner=cold["controllerId"], size=len(raw), **after)


def retained_export(d: Device):
    before = stopped(d)
    owner = before["controllerId"]
    start = d.json("--async", "diagnostics", "export")
    op = start["operationId"]
    require(start["controllerId"] == owner and start["ok"] is True
            and all(isinstance(v, str) and v.strip() for v in (owner, op, start["requestId"]))
            and start["configurationRevision"] == before["configurationRevision"],
            "Unbound diagnostics export")
    # A fast owner can finish before the async submit returns. Keep the receipt metadata-only.
    if start["final"] is True:
        success(start, owner)
        require(start["data"].get("content"), "Empty immediate export")
    else:
        require(start["final"] is False and start["code"] == "ACCEPTED" and "content" not in start["data"],
                "Invalid pending export")
    write_once(d.root / "export-admission.json", dict(start, data={} if start["final"] else start["data"]))
    args = ["--controller-id", owner, "operations"]
    result = success(d.json(*args, "wait", op), owner)
    report = result["data"].get("content")
    require(isinstance(report, str) and report and op == result["operationId"]
            and result["configurationRevision"] == start["configurationRevision"], "Missing captured report")
    if start["final"]:
        require(start == dict(result, requestId=start["requestId"]), "Immediate report differs from wait")
    raw = report.encode()
    changed = success(d.json("routing", "set", "direct-domains", '["example.test"]'), owner)
    require(changed["configurationRevision"] > result["configurationRevision"], "No intervening commit")
    for action in ("status", "wait"):
        current = success(d.json(*args, action, op), owner)
        expected = result["data"] if action == "wait" else {k: v for k, v in result["data"].items() if k != "content"}
        require(current == dict(result, requestId=current["requestId"], data=expected),
                "Retained diagnostics or privacy changed")
    dest = d.root / "診断 🌍.txt"
    output = private_export(d, dest, *args, "wait", op, owner=owner)
    stream = d.public(*args, "wait", op, "--output", "-")
    require(stream.stdout == raw == output and not stream.stderr, "Export bytes changed or mixed channels")
    return dict(controllerId=owner, requestId=start["requestId"], operationId=op, digest=hashlib.sha256(raw).hexdigest(),
                savedRevision=result["configurationRevision"], changedRevision=changed["configurationRevision"])


def refusal(d, method, argument, code):
    result = d.adb_run("shell", "-T", "content", "call", "--uri", URI, "--method", method, "--arg",
                       argument, expect=None)
    text = result.stderr.decode()
    lines = text.splitlines()
    require(result.returncode == 0 and not result.stdout and len(lines) > 1
            and lines[0] == "Error while accessing provider:" + PACKAGE + ".control"
            and re.fullmatch(r"java\.lang\.(IllegalState|IllegalArgument)Exception: " + re.escape(code), lines[1])
            and argument not in text, f"Unconfirmed {method} refusal {code}")
    return code


def invalid_documents(d):
    opening = stopped(d)
    owner = opening["controllerId"]
    revision = opening["configurationRevision"]
    baseline = success(d.json("operations", "list"), owner)["data"]
    context = str(uuid.uuid4())
    transfer = Upload.begin(d, owner, "expire", context=context)
    data = payload(owner, revision, "routing.show", {})
    write_once(d.root / "expiry-request.json", dict(request=json.loads(data)["requestId"]))
    transfer.upload(data)
    require(call(d, "document-status", transfer.id) == {"state": "sealed"}, "Not sealed")
    started = time.monotonic()
    uptime = float(d.shell("cat", "/proc/uptime").split()[0])
    t = Upload.begin(d, owner, "invalid")
    t.append(0, data)
    h = hashlib.sha256(data).hexdigest()
    checks = [
        ("document-status", str(uuid.uuid4()), "NOT_FOUND"),
        ("document-result-status", "not-an-id", "INVALID_ARGUMENT"),
        ("document-result", t.id, "UNAVAILABLE"),
        ("document-submit", t.id, "CONFLICT"),
        ("document-seal", f"{t.id}:-1:{h}", "INVALID_ARGUMENT"),
        ("document-seal", f"{t.id}:0{len(data)}:{h}", "INVALID_ARGUMENT"),
        ("document-seal", f"{t.id}:9223372036854775808:{h}", "INVALID_ARGUMENT"),
        ("document-seal", f"{t.id}:{len(data) + 1}:{h}", "INVALID_ARGUMENT"),
        ("document-seal", f"{t.id}:{len(data)}:{h.upper()}", "INVALID_ARGUMENT"),
        ("document-seal", f"{t.id}:{len(data)}:{'0' * 64}", "CONFLICT"),
        ("document-read", f"{t.id}:0:65537", "INVALID_ARGUMENT"),
    ]
    refusals = [refusal(d, *check) for check in checks]
    require(call(d, "document-status", t.id) == {"state": "uploading"}, "Malformed reference changed state")
    require(call(d, "document-seal", f"{t.id}:{len(data)}:{h}")["sha256"] == h, "Valid seal lost")
    t.discard()
    refusal(d, "document-status", t.id, "NOT_FOUND")
    write_once(d.root / "expiry-start.json", dict(id=transfer.id, uptime=uptime, owner=owner, checks=refusals))
    # The production idle limit uses System.nanoTime. Neither clock nor application may be replaced.
    while (remaining := started + 302 - time.monotonic()) > 0:
        time.sleep(min(remaining, 30))
        d.guard()
    elapsed = float(d.shell("cat", "/proc/uptime").split()[0]) - uptime
    require(elapsed >= 300, "Insufficient guest idle time")
    refusal(d, "document-submit", transfer.id, "NOT_FOUND")
    refusal(d, "document-status", transfer.id, "NOT_FOUND")
    replacement = Upload.begin(d, owner, "fresh", context=context)
    require(replacement.id != transfer.id, "Expired handle reused")
    replacement.discard()
    require(success(stopped(d), owner)["configurationRevision"] == revision
            and success(d.json("operations", "list"), owner)["data"] == baseline, "Rejected input was executed")
    return dict(controllerId=owner, revision=revision, elapsedSeconds=elapsed, checks=refusals,
                expired=transfer.id, fresh=replacement.id)


def transfer_bindings(d):
    before = stopped(d)
    owner, rev = before["controllerId"], before["configurationRevision"]
    context = str(uuid.uuid4())
    a = Upload.begin(d, owner, "owner", context=context)
    matching = Upload.begin(d, owner, "same", context=context)
    b = Upload.begin(d, owner, "other")
    require(a == matching and a.id != b.id, "Transfer aliases crossed contexts")
    message = payload(owner, None, "routing.show", {})
    a.upload(message)
    refusal(d, "document-read", f"{a.id}:0:1", "UNAVAILABLE")
    refusal(d, "document-submit", b.id, "CONFLICT")
    refusal(d, "document-result-status", context, "NOT_FOUND")
    a.await_result(call(d, "document-submit", a.id))
    result = success(a.read(json.loads(message)["requestId"]), owner)
    output = call(d, "document-result", a.id)
    require(output["id"] not in {a.id, b.id}, "Input was also the output handle")
    refusal(d, "document-submit", output["id"], "NOT_FOUND")
    refusal(d, "document-read", f"{output['id']}:0:1", "NOT_FOUND")
    refusal(d, "document-read", f"{b.id}:0:1", "UNAVAILABLE")
    require(call(d, "document-status", b.id) == {"state": "uploading"}, "Unrelated context progressed")
    b.discard()
    require(stopped(d)["controllerId"] == owner and not success(d.json("operations", "list"), owner)["data"]["operations"],
            "A read became a mutation")
    pid = d.shell("pidof", PACKAGE)
    d.stop_app()
    after = stopped(d)
    require(pid.isdigit() and pid != d.shell("pidof", PACKAGE) and owner != after["controllerId"], "No new owner")
    refusal(d, "document-status", a.id, "NOT_FOUND")
    new = Upload.begin(d, after["controllerId"], "new-owner", context=context)
    require(new.id not in (a.id, b.id), "New owner honored an old capability")
    stale = json.loads(payload(owner, rev, "routing.import", {"input": json.dumps(result["data"]["routing"])}))
    new.upload(encode_document(stale))
    new.await_result(call(d, "document-submit", new.id))
    rejected = new.read(stale["requestId"])
    require(rejected["code"] == "CONFLICT" and rejected["final"] and not rejected["operationId"],
            "Stale owner permitted a write")
    new.discard()
    current = success(routing(d), after["controllerId"])
    require(routing_documents_equal(current["data"]["routing"], result["data"]["routing"])
            and not success(d.json("operations", "list"), after["controllerId"])["data"]["operations"],
            "Stale operation changed a new owner")
    return dict(oldOwner=owner, newOwner=after["controllerId"], original=a.id, other=b.id, current=new.id,
                response=output["id"], stale=rejected["code"])


def interrupted_submission(d):
    opening = stopped(d)
    owner, rev = opening["controllerId"], opening["configurationRevision"]
    stored = success(routing(d), owner)["data"]["routing"]
    edited = json.loads(json.dumps(stored))
    edited["rules"]["direct_domain_suffixes"] = ["owned-response.example"]
    raw = payload(owner, rev, "routing.import", {"input": json.dumps(edited)})
    request_id = json.loads(raw)["requestId"]
    broken = Upload.begin(d, owner, "partial")
    broken.append(0, raw[:len(raw)//2])
    refusal(d, "document-seal", f"{broken.id}:{len(raw)}:{hashlib.sha256(raw).hexdigest()}", "INVALID_ARGUMENT")
    refusal(d, "document-submit", broken.id, "CONFLICT")
    broken.discard()
    require(stopped(d)["configurationRevision"] == rev and not success(d.json("operations", "list"), owner)["data"]["operations"],
            "Partial transfer admitted")
    live = Upload.begin(d, owner, "submitted")
    live.upload(raw)
    write_once(d.root / "bound-request.json", dict(owner=owner, requestId=request_id, id=live.id,
                                                   sha256=hashlib.sha256(raw).hexdigest()))
    # Deliberately close the reply at the guest boundary. Recover solely by the original opaque handle.
    send = d.adb_run("shell", "-T", f"content call --uri {URI} --method document-submit --arg {live.id} >/dev/null")
    require(not send.stderr and not send.stdout, "Unexpected reply channel")
    live.await_result(call(d, "document-status", live.id))
    proof = call(d, "document-result-status", live.id)
    require(proof["controllerId"] == owner and proof["requestId"] == request_id and proof["id"] == live.id
            and proof["state"] == "complete" and proof["operationId"], "Missing original receipt identity")
    result = success(live.read(request_id), owner)
    require(result["operationId"] == proof["operationId"] and result["configurationRevision"] == rev+1,
            "Recovered another operation")
    require(result == live.read(request_id), "Recovered response changed")
    ledger = success(d.json("operations", "list"), owner)["data"]["operations"]
    require(len(ledger) == 1 and ledger[0]["id"] == result["operationId"] and ledger[0]["requestId"] == request_id
            and ledger[0]["final"] and ledger[0]["code"] == "OK", "Duplicate or incomplete commit")
    live.discard()
    refusal(d, "document-status", live.id, "NOT_FOUND")
    final = success(routing(d), owner)
    require(final["configurationRevision"] == rev+1 and routing_documents_equal(final["data"]["routing"], edited),
            "Recovered write differs from exact input")
    restored = guarded_import(d, final, json.dumps(stored).encode())
    require(routing_documents_equal(routing(d)["data"]["routing"], stored), "Failed to restore initial document")
    return dict(controllerId=owner, receipt=proof, abandoned=broken.id, restoredRevision=restored["configurationRevision"])


def run(case: str, d: Device) -> dict:
    from scripts.android_parity_document_edges import (
        mutable_input, private_destinations, responsive_cancellation, unicode_paths,
    )
    from scripts.android_parity_storage_fixture import legacy_settings, unreadable_settings
    from scripts.android_parity_storage_pressure import failed_persistence
    procedures = dict(D01=large_routing, D02=large_locations, D03=retained_export, D04=legacy_settings,
                      D05=unreadable_settings, D06=failed_persistence, D07=mutable_input, D08=transfer_bindings,
                      D09=invalid_documents, D10=interrupted_submission, D11=responsive_cancellation,
                      D12=private_destinations, D13=unicode_paths)
    require(procedures.keys() == CASES.keys() and case in CASES, "Unknown document procedure")

    def witness(stage):
        if case == "D06":
            write_once(d.root / f"runtime-{stage}.json",
                       dict(case=case, device=d.verify_identity(), artifact=d.verify_apk(d.apk)))

    witness("before")
    result = procedures[case](d)
    witness("after")
    return result


def validate(case, measurements, *, api, artifacts, evidence, frozen=None):
    from scripts.android_parity_document_evidence import validate_document
    require(case in CASES, "Unknown document procedure")
    validate_document(case, measurements, api=api, artifacts=artifacts, evidence=evidence, frozen=frozen)
