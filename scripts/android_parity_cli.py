"""Exercise the installed Android product's packaged host client, with explicit transport identities."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import uuid

from scripts.android_parity import Device, PACKAGE, raw_commands, require, write_once
from scripts.android_parity_documents import Upload, bundle, call, encode_document, exchange, payload, stopped, success

CASES = {
    "C01": "Public client identity, streams and capabilities",
    "C02": "Device selection, invalid arguments and incompatible clients",
    "C03": "Desktop-only operations refuse Android without side effects",
    "C04": "Authenticated requests, identical retries and concurrent revision guards",
}
DESKTOP_ONLY = ("serve", "gui.show", "gui.hide", "quit", "updates.transport-probe")
MODEL = Path("shared/model/src/commonMain/kotlin/com/kardinal/vpncontrol/model/ControlOperationId.kt")
REGISTRY = Path("shared/core/src/commonMain/kotlin/com/kardinal/vpncontrol/control/ControlOperationRegistry.kt")


def registry(frozen=None):
    def source(path):
        if frozen is None:
            return (Path(__file__).resolve().parents[1] / path).read_text(encoding="utf-8")
        file = Path(frozen["tooling"]["family"]) / "source" / path
        require(file.resolve(strict=True) == file and file.is_file(), "Unexpected frozen registry path")
        data = file.read_bytes()
        require(hashlib.sha256(data).hexdigest() == frozen["inputs"][path.as_posix()]["sha256"],
                "Frozen Android registry source changed")
        return data.decode()

    names = dict(re.findall(r'\b([A-Z_]+)\("([a-z.-]+)"\)', source(MODEL)))
    declared = re.findall(r"^        (product|inspect|ControlOperationDescriptor)\(([A-Z_]+),",
                          source(REGISTRY), re.M)
    ids = [names[key] for kind, key in declared]
    require(len(set(ids)) == len(ids) == len(names) == 57 and sum(kind == "product" for kind, _ in declared) == 34
            and sum(kind == "inspect" for kind, _ in declared) == 18, "Control descriptor inventory changed")
    return ids


def capabilities(result, frozen=None):
    success(result)
    rows = result["data"]["operations"]
    require([row["id"] for row in rows] == registry(frozen), "CLI capabilities differ from the shared registry")
    for row in rows:
        supported = row["id"] not in DESKTOP_ONLY
        require(row["supported"] is supported and row["reasonCode"] == (None if supported else "NOT_IMPLEMENTED")
                and isinstance(row["flags"], list), "Unexpected Android operation availability")
    return hashlib.sha256(encode_document(rows)).hexdigest()


def identity(d: Device):
    info = d.verify_identity()
    binary = d.verify_apk(d.apk)
    opening = stopped(d)
    version = d.public("--version")
    usage = d.public("--help")
    require(version.stdout == (binary["version"] + "\n").encode() and not version.stderr and not usage.stderr
            and usage.stdout.startswith(b"Usage: vpn-control") and b"--android" in usage.stdout, "CLI identity or help")
    text = d.public("status")
    require(not text.stderr and text.stdout.startswith(b"OK\n") and opening["controllerId"].encode() in text.stdout,
            "Human status lost the controller or wrote to stderr")
    cap = success(d.json("capabilities"), opening["controllerId"])
    caps = capabilities(cap)
    languages = success(d.json("settings", "languages"), opening["controllerId"])["data"]["languages"]
    require(len(languages) == 67 and len({v["code"] for v in languages}) == len(languages)
            and any(not v["name"].isascii() for v in languages), "Language inventory or UTF-8 lost")
    single = d.command([d.cli, "--android", "--json", "status"])
    require(not single.stderr and single.stdout.count(b"\n") == 1
            and success(json.loads(single.stdout), opening["controllerId"])["data"] == opening["data"],
            "Selection of a sole authorized device differs")
    return dict(controllerId=opening["controllerId"], version=binary["version"], uid=info["uid"],
                capabilities=caps, descriptors=len(registry()), languages=len(languages))


def reject(process, expected):
    result = json.loads(process.stdout)
    require(process.returncode == (2 if expected == "UNAVAILABLE" else 1) and not process.stderr and process.stdout.count(b"\n") == 1
            and result["ok"] is False and result["code"] == expected and result["final"] is True
            and not result["data"] and not result["operationId"], "Unexpected rejection or CLI stream")
    return result["code"]


def negatives(d: Device):
    opening = stopped(d)
    owner = opening["controllerId"]
    pid = d.shell("pidof", PACKAGE)
    history = success(d.json("operations", "list"), owner)
    codes = {}
    for op in DESKTOP_ONLY:
        args = op.split(".")
        code = "UNSUPPORTED"
        if op == "updates.transport-probe":
            args = ["--controller-id", owner, *args, str(uuid.uuid4())]
            # The typed parser requires an observed *desktop* controller.
            code = "INVALID_ARGUMENT"
        codes[op] = reject(d.public("--json", *args, expect=None), code)
    after = stopped(d)
    require(all(after[key] == opening[key] for key in ("data", "configurationRevision", "controllerId"))
            and d.shell("pidof", PACKAGE) == pid and pid.isdecimal()
            and success(d.json("operations", "list"), owner)["data"] == history["data"],
            "Unsupported request changed process, operation history or state")
    return dict(controllerId=owner, pid=pid, refused=codes)


def guarded(d: Device):
    opening = stopped(d)
    owner, rev = opening["controllerId"], opening["configurationRevision"]
    require(opening["data"]["configuredMode"] == "vpn", "Unexpected initial mode")
    request = str(uuid.uuid4())
    def body(value):
        return payload(owner, rev, "settings.set", dict(key="mode", value=value), request=request)
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(exchange, d, tag, body("proxy-only")) for tag in ("first", "same")]
        first, duplicate = [success(item.result(), owner) for item in futures]
    require(first["operationId"] and first["operationId"] == duplicate["operationId"]
            and first["configurationRevision"] == duplicate["configurationRevision"] == rev + 1,
            "Concurrent identical requests did not coalesce")
    conflict = exchange(d, "different", body("vpn"))
    require(conflict["final"] and conflict["code"] == "CONFLICT" and not conflict["ok"], "Reused request changed state")
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(d.json, "--controller-id", owner, "--if-revision", str(rev + 1),
                                  "settings", "set", key, value, expect=None)
                   for key, value in (("mode", "vpn"), ("language", "de"))]
        results = [item.result() for item in futures]
    # A loser that arrives while the mutation lease is held has not been
    # admitted. A later arrival reaches the revision guard instead.
    require(sorted(row["code"] for row in results) in (["BUSY", "OK"], ["CONFLICT", "OK"])
            and all(row["controllerId"] == owner and row["final"] and
                    (row["code"] != "BUSY" or not row["operationId"]) for row in results), "Lost update across clients")
    stale = d.json("--controller-id", owner, "--if-revision", str(rev + 1), "routing", "set",
                   "direct-domains", '["stale.example"]', expect=1)
    require(stale["final"] and stale["controllerId"] == owner and stale["code"] == "CONFLICT"
            and not stale["ok"] and stale["requestId"] not in {r["requestId"] for r in results},
            "A separately submitted stale revision must be rejected")
    observed = stopped(d)
    require(observed["configurationRevision"] == rev + 2 and observed["controllerId"] == owner,
            "Guarded clients did not commit exactly once")
    reads = success(d.json("operations", "list"), owner)["data"]["operations"]
    require([r["id"] for r in reads if r["requestId"] == request] == [first["operationId"]],
            "Duplicate operation records")
    return dict(controllerId=owner, requestId=request, operationId=first["operationId"], revision=rev+2,
                stale=stale["requestId"], race=[{key:r[key] for key in ("requestId", "code", "operationId")} for r in results])


def device_selection(d: Device):
    import os
    from scripts.android_parity import generation
    peer = Path(os.environ["VPN_CONTROL_PARITY_AUX"])
    aux = json.loads((peer / "ready.json").read_bytes())
    binding = aux["binding"]
    identity = json.loads((peer / "additional-transport.json").read_bytes())["owner"]
    require(identity["actor"] == d.actor and identity["bootId"] == d.boot
            and binding["server"] == identity["binding"]["server"]
            and binding["operator"] == identity["binding"]["operator"]
            and Path(binding["root"]) == peer.resolve()
            and json.loads((peer / "adb-actor.json").read_bytes()) == d.server
            and aux["actor"] == generation(aux["actor"]["pid"]), "Unowned secondary transport")
    other = binding["serial"]
    inventory = d.command([d.adb, "devices"]).stdout.decode().splitlines()
    require(inventory[0].strip() == "List of devices attached"
            and sorted(line.split() for line in inventory[1:] if line.strip()) ==
            sorted([[d.serial, "device"], [other, "device"]]), "Expected exactly both public transports")
    require(d.command([d.adb, "-s", other, "shell", "cat", "/proc/sys/kernel/random/boot_id"]).stdout.decode().strip()
            == aux["bootId"] != d.boot and d.command([d.adb, "-s", other, "shell", "pm", "list", "packages",
                                                     PACKAGE]).stdout.strip() == b"", "Auxiliary guest is not empty")
    opening = stopped(d)
    owner = opening["controllerId"]
    history = success(d.json("operations", "list"), owner)
    missing = "absent-" + uuid.uuid4().hex
    results = {}
    for key, args, code in (
        ("ambiguous", ("--json", "status"), "UNAVAILABLE"),
        ("absent", ("--serial", missing, "--json", "status"), "UNAVAILABLE"),
        ("invalid", ("--serial", d.serial, "--json", "no-such-operation"), "INVALID_ARGUMENT"),
    ):
        results[key] = reject(d.command([d.cli, "--android", *args], expect=None), code)
    after = success(stopped(d), owner)
    require(after["data"] == opening["data"] and after["configurationRevision"] == opening["configurationRevision"]
            and success(d.json("operations", "list"), owner)["data"] == history["data"]
            and aux["actor"] == generation(aux["actor"]["pid"]), "Unexpected owner or device change")
    return dict(controllerId=owner, secondary=other, otherBootId=aux["bootId"], refused=results)


def incompatible(d: Device):
    opening = stopped(d)
    owner = opening["controllerId"]
    t = Upload.begin(d, owner, "incompatible")
    wire = json.loads(payload(owner, None, "status", {}, request=t.id))
    wire["schemaVersion"] = 999
    t.upload(encode_document(wire))
    state = call(d, "document-submit", t.id)
    t.await_result(state)
    result = t.read(t.id)
    require(result["code"] == "INCOMPATIBLE_PROTOCOL" and result["final"] and not result["ok"]
            and not result["operationId"] and not result["data"], "Incompatible client did not get a protocol refusal")
    t.discard()
    require(success(stopped(d), owner)["configurationRevision"] == opening["configurationRevision"],
            "Incompatible request had a side effect")
    return dict(requestId=t.id, code=result["code"], owner=owner)


def run(case: str, d: Device) -> dict:
    if case == "C02":
        return dict(selection=device_selection(d), protocol=incompatible(d))
    return {"C01": identity, "C03": negatives, "C04": guarded}[case](d)


def validate(case, measurements, *, api, artifacts, evidence, frozen=None):
    from scripts.android_parity_control_evidence import Trace
    require(case in CASES, "Unknown CLI scenario")
    t = Trace(case, evidence, api, artifacts)
    observed = {
        "C01": lambda trace: _identity(trace, frozen),
        "C02": lambda trace: dict(selection=_selection(trace), protocol=_incompatible(trace)),
        "C03": _negative, "C04": _guarded,
    }[case](t)
    require(observed == measurements, "CLI summary differs from native process output")


def _identity(t, frozen):
    opening, = t.ok("status")
    owner = opening["controllerId"]
    version = t.target["version"]
    require([j.args for j in t.cli] == [
        ["--json", "status"], ["--version"], ["--help"], ["status"], ["--json", "capabilities"],
        ["--json", "settings", "languages"], ["--android", "--json", "status"],
    ] and all(not j.returncode and not j.stderr for j in t.cli), "CLI transcript changed")
    require(t.cli[1].stdout == (version + "\n").encode() and t.cli[2].stdout.startswith(b"Usage: vpn-control")
            and b"--android" in t.cli[2].stdout and t.cli[3].stdout.startswith(b"OK\n")
            and owner.encode() in t.cli[3].stdout and success(t.cli[-1].reply, owner)["data"] == opening["data"],
            "Bad desktop launcher or human output")
    languages = success(t.cli[5].reply, owner)["data"]["languages"]
    require(len(languages) == len({r["code"] for r in languages}) == 67 and any(
        not r["name"].isascii() for r in languages), "Language inventory is incomplete")
    return dict(controllerId=owner, version=version, uid="2000", descriptors=57, languages=67,
                capabilities=capabilities(success(t.cli[4].reply, owner), frozen))


def _unchanged(t):
    snapshots = t.ok("status")
    before, after = t.ok("operations", "list")
    owner = before["controllerId"]
    require(len(snapshots) >= 2 and all(
        row["controllerId"] == owner and row["configurationRevision"] == before["configurationRevision"]
        for row in [*snapshots, after]) and before["data"] == after["data"]
        and all(row["data"] == snapshots[0]["data"] for row in snapshots), "Unexpected mutation on rejected request")
    return owner


def _selection(t):
    owner = _unchanged(t)
    devices, = [r for r in t.adb if r.args == ["devices"]]
    rows = devices.stdout.decode().splitlines()
    require(not devices.returncode and rows[0].strip() == "List of devices attached", "Missing transport inventory")
    attached = [line.split() for line in rows[1:] if line.strip()]
    require(len(attached) == 2 and [t.serial, "device"] in attached, "Missing assigned device")
    (other, state), = [row for row in attached if row[0] != t.serial]
    require(state == "device" and re.fullmatch("emulator-[0-9]+", other), "Expected secondary emulator")
    boot, = [j.stdout.decode().strip() for j in t.adb if j.args == [
        "-s", other, "shell", "cat", "/proc/sys/kernel/random/boot_id"] and not j.returncode]
    empty, = [j for j in t.adb if j.args == ["-s", other, "shell", "pm", "list", "packages", PACKAGE]]
    require(not empty.returncode and not empty.stdout.strip() and str(uuid.UUID(boot)) == boot != t.lease["bootId"],
            "Unverified secondary boot")
    multi, absent, invalid = [j for j in t.cli if j.returncode]
    require(multi.args == ["--android", "--json", "status"]
            and absent.args[:2] == ["--android", "--serial"] and re.fullmatch("absent-[0-9a-f]{32}", absent.args[2])
            and absent.args[3:] == ["--json", "status"] and invalid.args == ["--json", "no-such-operation"],
            "Bad selector fixture")
    return dict(controllerId=owner, secondary=other, otherBootId=boot, refused=dict(
        ambiguous=reject(multi, "UNAVAILABLE"), absent=reject(absent, "UNAVAILABLE"),
        invalid=reject(invalid, "INVALID_ARGUMENT")))


def _incompatible(t):
    before, after = t.ok("status")[-2:]
    owner = before["controllerId"]
    ident = t.handle("incompatible")["id"]
    body = json.loads(payload(owner, None, "status", {}, request=ident))
    body["schemaVersion"] = 999
    result = t.exchange("incompatible", encode_document(body))
    require(result["code"] == "INCOMPATIBLE_PROTOCOL" and result["final"] and not result["ok"]
            and not result["data"] and not result["operationId"] and after["controllerId"] == owner
            and before["configurationRevision"] == after["configurationRevision"], "Missing version rejection")
    return dict(owner=owner, requestId=ident, code=result["code"])


def _negative(t):
    owner = _unchanged(t)
    pid, end = t.observed("pidof", PACKAGE)
    require(pid == end and pid.isdecimal(), "Desktop operation changed the Android process")
    refused = {}
    for op, row in zip(DESKTOP_ONLY, [j for j in t.cli if j.returncode], strict=True):
        if op == "updates.transport-probe":
            require(row.args[:-1] == ["--json", "--controller-id", owner, *op.split(".")]
                    and str(uuid.UUID(row.args[-1])) == row.args[-1], "Different update probe command")
            refused[op] = reject(row, "INVALID_ARGUMENT")
        else:
            require(row.args == ["--json", *op.split(".")], "Different desktop-only command")
            refused[op] = reject(row, "UNSUPPORTED")
    return dict(controllerId=owner, pid=pid, refused=refused)


def _guarded(t):
    from scripts.android_parity_control_evidence import record
    before, after = t.ok("status")
    owner, revision = before["controllerId"], before["configurationRevision"]
    request = record(t.root / "first-request.json")["requestId"]

    def execute(label, value):
        return t.exchange(label, payload(owner, revision, "settings.set", dict(key="mode", value=value), request=request))

    a, b = (success(execute(label, "proxy-only"), owner) for label in ("first", "same"))
    conflict = execute("different", "vpn")
    require(a["operationId"] and a["operationId"] == b["operationId"]
            and a["configurationRevision"] == b["configurationRevision"] == revision + 1
            and conflict["code"] == "CONFLICT" and conflict["final"] and not conflict["ok"],
            "Retry or content conflict lost")
    race = t.rows("--controller-id", owner, "--if-revision", str(revision+1), "settings", "set")
    require(len(race) == 2 and {tuple(j.args[-2:]) for j in race} == {("mode", "vpn"), ("language", "de")}
            and max(j.startedNs for j in race) < min(j.endedNs for j in race)
            and {(j.returncode, j.reply["code"]) for j in race} in (
                {(0, "OK"), (1, "CONFLICT")}, {(0, "OK"), (1, "BUSY")})
            and all(j.reply["code"] != "BUSY" or not j.reply["operationId"] for j in race)
            and all(j.reply["controllerId"] == owner and j.reply["final"] for j in race)
            and after["controllerId"] == owner and after["configurationRevision"] == revision + 2,
            "The concurrent revision race is unproven")
    stale, = t.rows("--controller-id", owner, "--if-revision", str(revision+1), "routing", "set",
                    "direct-domains", '["stale.example"]')
    require(stale.returncode == 1 and stale.reply["code"] == "CONFLICT" and not stale.reply["ok"]
            and stale.reply["final"] and stale.reply["controllerId"] == owner
            and stale.startedNs >= max(j.endedNs for j in race)
            and len({j.reply["requestId"] for j in [*race, stale]}) == 3, "Missing independent stale revision")
    t.history(owner, [("settings.set", a), *(("settings.set", j.reply) for j in race if j.reply["operationId"]),
                      ("routing.set", stale.reply)])
    race.sort(key=lambda r: r.args[-2], reverse=True)
    return dict(controllerId=owner, revision=revision+2, requestId=request, operationId=a["operationId"], stale=stale.reply["requestId"],
                race=[{key: j.reply[key] for key in ("requestId", "code", "operationId")} for j in race])
