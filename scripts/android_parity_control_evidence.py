"""Reconstruct Android control exchanges from sealed ADB and public process output."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import shlex
from types import SimpleNamespace

from scripts.android_parity import PACKAGE, _record as record, raw_commands, require
from scripts.android_parity_documents import URI, bundle, success
from scripts.android_parity_installer_tls import verified_adbd


def fingerprint(data):
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def single(items, reason):
    rows = list(items)
    require(len(rows) == 1, reason)
    return rows[0]


# Keep action order explicit. Read-only polls can interleave when a job is
# asynchronous, but history snapshots and provider submissions are never polls.
_TRANSCRIPTS = {
    # Case, history snapshots, document submits, public writes and exports.
    "C04": (1, 3, "settings.set settings.set routing.set"),
    "D01": (1, 3, "routing.import routing.import routing.import"),
    "D02": (2, 0, "source.set locations.import locations.export locations.export"),
    "D03": (0, 0, "diagnostics.export routing.set"),
    "D04": (6, 0, "routing.import routing.import"),
    "D05": (5, 0, "settings.set"),
    "D06": (1, 1, "source.set locations.add locations.add locations.select settings.set on locations.select "
                   "locations.delete locations.select on locations.import"),
    "D07": (0, 0, "source.set locations.import locations.export locations.export"),
    "D08": (2, 4, ""),
    "D09": (2, 2, ""),
    "D10": (2, 2, "routing.import"),
    "D11": (2, 0, "settings.set subscriptions.add source.set subscriptions.refresh subscriptions.refresh "
                   "operations.cancel"),
    "D12": (0, 0, "diagnostics.export diagnostics.export routing.export routing.export"),
    "D13": (0, 0, "source.set locations.import locations.import locations.export routing.import routing.export"),
}
_READS = {"status", "capabilities", "locations.list", "locations.show", "operations.list", "operations.wait",
          "operations.status", "routing.show", "settings.show", "subscriptions.list", "updates.status"}


def _command(args):
    remaining = list(args)
    while remaining and remaining[0].startswith("--"):
        flag = remaining.pop(0)
        if flag in {"--controller-id", "--if-revision"}:
            require(remaining and not remaining[0].startswith("--"), "Missing control option value")
            remaining.pop(0)
        else:
            require(flag in {"--json", "--async"}, "Unexpected control option")
    require(remaining, "Missing public command")
    if remaining[0] in {"status", "capabilities", "on"}:
        return remaining[0]
    return ".".join(remaining[:2])


class Trace:
    """Offline inspection only. A summary can never replace a missing stream."""

    def __init__(self, case, evidence: Path, api, artifacts):
        self.root = evidence
        self.lease = record(evidence / "deployment.json")["lease"]
        binding = self.lease["binding"]
        self.serial = binding["serial"]
        self.api = api
        require(api == binding["api"] and api in (29, 35), "Unexpected Android API")
        self.cli, self.shell, self.calls, self.writes, self.adb = [], [], [], [], []
        self.jobs = list(verified_adbd(raw_commands(evidence), lease=self.lease))
        transitions = []
        uid = None
        for job in self.jobs:
            exe, *args = job["argv"]
            entry = SimpleNamespace(**job, args=args)
            if Path(exe).name == "vpn-control":
                require(uid == "2000", "Public command outside an ordinary ADB shell session")
                if args[:3] == ["--android", "--serial", self.serial]:
                    entry.args = args[3:]
                else:
                    require(case in {"C01", "C02"} and args[0] == "--android", "Wrong serial on public call")
                if entry.args[0] == "--json" or "--json" in entry.args[:4]:
                    entry.reply = json.loads(entry.stdout)
                    require(isinstance(entry.reply, dict) and entry.stdout.count(b"\n") == 1 and not entry.stderr,
                            "CLI response mixed data and diagnostics")
                self.cli.append(entry)
            elif Path(exe).name == "adb":
                self.adb.append(entry)
                if args[:2] != ["-s", self.serial]:
                    require(case == "C02", "ADB evidence from another guest")
                    continue
                if args[2:] in (["root"], ["unroot"]):
                    require(case == "D11" and uid == ("2000" if args[2] == "root" else "0"),
                            "Unapproved ADB privilege transition")
                    transitions.append(args[2])
                    uid = None
                if args[2:4] != ["shell", "-T"]:
                    continue
                entry.args = shlex.split(args[4]) if len(args) == 5 else args[4:]
                self.shell.append(entry)
                op = entry.args
                if op == ["id", "-u"]:
                    uid = entry.stdout.decode().strip()
                    require(not entry.returncode and uid == ("0" if len(transitions) % 2 else "2000"), "Wrong ADB UID")
                if op[:1] == ["content"]:
                    require(uid == "2000", "Provider evidence requires ordinary shell privileges")
                if op[:5] == ["content", "call", "--uri", URI, "--method"] and op[6:7] == ["--arg"]:
                    entry.method, entry.arg = op[5], op[7]
                    self.calls.append(entry)
                elif op[:3] == ["content", "write", "--uri"]:
                    self.writes.append(entry)
        require(transitions == (["root", "unroot"] * 2 if case == "D11" else []), "Incomplete test CA lifecycle")
        self.target = artifacts["target"]
        self.device_proof()
        if case in _TRANSCRIPTS:
            histories, submits, actions = _TRANSCRIPTS[case]
            commands = [_command(job.args) for job in self.cli]
            require([name for name in commands if name not in _READS] == actions.split()
                    and commands.count("operations.list") == len(self.rows("operations", "list")) == histories
                    and sum(job.method == "document-submit" for job in self.calls) == submits,
                    "Android action, operation history or document submission count differs")

    def observed(self, *args):
        return [j.stdout.decode().strip() for j in self.shell if j.args == list(args) and j.returncode == 0]

    def device_proof(self):
        for args, value in ((("id", "-u"), "2000"), (("getprop", "ro.product.cpu.abi"), "x86_64"),
                            (("getprop", "ro.build.version.sdk"), str(self.api)),
                            (("cat", "/proc/sys/kernel/random/boot_id"), self.lease["bootId"])):
            rows = self.observed(*args)
            require(len(rows) >= 2 and rows[0] == rows[-1] == value and (args == ("id", "-u") or set(rows) == {value}), "Guest identity changed during evidence collection")
        if self.api == 29:
            sizes = self.observed("getprop", "dalvik.vm.heapgrowthlimit")
            require(len(sizes) >= 2 and set(sizes) == {"48m"}, "Unqualified constrained guest")
        paths = self.observed("pm", "path", PACKAGE)
        bound = [p.removeprefix("package:") for p in paths if p.startswith("package:/data/app/")]
        checks = [j for j in self.shell if j.args[:1] == ["sha256sum"] and j.args[1] in bound and not j.returncode
                  and j.stdout.decode().split() == [self.target["sha256"], j.args[1]]]
        require(len(checks) >= 2 and checks[0].endedNs < checks[-1].startedNs,
                "Missing installed APK readback before or after the procedure")
        dumps = self.observed("dumpsys", "package", PACKAGE)
        require(sum(f"versionCode={self.target['versionCode']} " in dump and "DEBUGGABLE" not in dump
                    and "primaryCpuAbi=x86_64" in dump and f"versionName={self.target['version']}" in dump
                    for dump in dumps) >= 2, "Missing release-derived package identity")

    def rows(self, *prefix):
        return [r for r in self.cli if r.args[:len(prefix)+1] == ["--json", *prefix]]

    def ok(self, *prefix):
        rows = self.rows(*prefix)
        require(rows and all(r.returncode == 0 for r in rows), "Absent or unsuccessful public command")
        return [success(r.reply) for r in rows]

    def history(self, owner, actions):
        expected = [(op, reply["operationId"], reply["requestId"], reply["code"]) for op, reply in actions]
        require(expected and len({row[1] for row in expected}) == len({row[2] for row in expected}) == len(expected)
                and all(ident and request for _, ident, request, _ in expected), "Duplicate operation or request")
        for reply in self.ok("operations", "list"):
            entries = success(reply, owner)["data"]["operations"]
            require(len(entries) == len(expected)
                    and all(item["controllerId"] == owner and item["final"] is True for item in entries)
                    and {(item["operation"], item["id"], item["requestId"], item["code"])
                         for item in entries} == set(expected), "Unexpected application operation history")

    def results(self, method, arg):
        rows = [r for r in self.calls if r.method == "document-" + method and r.arg == arg
                and (not r.stderr or r.returncode == 255)]
        values = []
        for index, row in enumerate(rows):
            if row.returncode == 255 and method == "read" and index + 1 < len(rows):
                following = rows[index + 1]
                require(not row.stderr and (not row.stdout or row.stdout.startswith(b"Result: Bundle[{")),
                        "Unexpected interrupted response")
                reconnect = [j for j in self.adb if row.endedNs <= j.startedNs < following.startedNs]
                require(len(reconnect) == 7 and not following.returncode and not following.stderr
                        and all(not j.returncode and not j.stderr for j in reconnect)
                        and all(a.endedNs <= b.startedNs for a, b in zip(reconnect, reconnect[1:] + [following]))
                        and reconnect[0].args == ["-s", self.serial, "wait-for-device"]
                        and reconnect[1].args == ["-s", self.serial, "emu", "avd", "name"]
                        and reconnect[1].stdout.decode().splitlines() == [self.lease["binding"]["avd"], "OK"],
                        "Missing ADB reconnect proof")
                witnesses = reconnect[2:]
                expected = [
                    (["cat", "/proc/sys/kernel/random/boot_id"], self.lease["bootId"]),
                    (["id", "-u"], "2000"), (["getprop", "ro.build.version.sdk"], str(self.api)),
                    (["getprop", "ro.product.cpu.abi"], "x86_64"),
                ]
                require([(r.args, r.stdout.decode().strip()) for r in witnesses[:4]] == expected and
                        witnesses[4].args == ["getprop", "dalvik.vm.heapgrowthlimit"] and
                        (self.api != 29 or witnesses[4].stdout.strip().lower() == b"48m"),
                        "Unbound response chunk after reconnection")
                continue
            require(not row.returncode, "Unconfirmed provider command")
            values.append(bundle(row.stdout.decode()))
        return values

    def result(self, method, arg):
        return single(self.results(method, arg), f"Expected a unique document {method}")

    def handle(self, label):
        saved = record(self.root / f"{label}-handle.json")
        require(saved in [dict(row, context=saved["context"]) for row in self.results("begin", saved["context"])]
                and 1 <= int(saved["chunkBytes"]) <= 65536, "Unbound document handle")
        return saved

    def upload(self, label, data):
        h = self.handle(label)
        ident, size = h["id"], int(h["chunkBytes"])
        prefix = f"{URI}/document-uploads/{ident}/"
        writes = [r for r in self.writes if r.args[-1].startswith(prefix)]
        expected = [(prefix + str(pos), fingerprint(data[pos:pos+size])) for pos in range(0, len(data), size)]
        require([(r.args[-1], r.input) for r in writes] == expected
                and all(not r.returncode and not r.stdout and not r.stderr for r in writes),
                "Request chunk or acknowledgement differs")
        sha = fingerprint(data)["sha256"]
        seal = self.result("seal", f"{ident}:{len(data)}:{sha}")
        require(seal == dict(id=ident, chunkBytes=str(size), byteCount=str(len(data)), sha256=sha),
                "Sealed bytes differ from the reconstructed request")
        return ident

    def response(self, ident, owner, request, *, discard=True, reads=1, descriptors=1):
        def repeated(method, arg, count):
            rows = self.results(method, arg)
            require(len(rows) == count and rows == [rows[0]] * count, "Response changed during retrieval")
            return rows[0]
        info = repeated("result", ident, descriptors)
        count, size = int(info["byteCount"]), int(info["chunkBytes"])
        require(0 < count <= 64 * 1024 * 1024 and 1 <= size <= 65536, "Invalid transfer size")
        out = bytearray()
        for offset in range(0, count, size):
            n = min(count-offset, size)
            chunk = repeated("read", f"{ident}:{offset}:{n}", reads)
            part = base64.b64decode(chunk["data"], validate=True)
            require(chunk["offset"] == str(offset) and chunk["id"] == info["id"] and len(part) == n,
                    "Crossed read handles or changed chunk")
            out.extend(part)
        require(fingerprint(out)["sha256"] == info["sha256"], "Changed document output")
        result = json.loads(out)
        require(result["requestId"] and (request is None or result["requestId"] == request) and result["controllerId"] == owner, "Response lost its request")
        if discard:
            require(self.result("discard", ident) == {}, "Missing handle cleanup")
        return result

    def submitted(self, ident):
        state = self.result("submit", ident)
        timeline = [state, *self.results("status", ident)]
        require(timeline[-1] == {"state": "complete"} and
                all(item in ({"state": "pending"}, {"state": "sealed"}) for item in timeline[:-1]),
                "No completed transfer")

    def exchange(self, label, data):
        request = json.loads(data)
        ident = self.upload(label, data)
        self.submitted(ident)
        return self.response(ident, request["controllerId"], request["requestId"])

    def cold(self, old, new):
        pid = [j for j in self.shell if j.args == ["pidof", PACKAGE] and j.returncode == 0 and j.stdout.strip()]
        stops = [j for j in self.shell if j.args == ["am", "force-stop", PACKAGE] and not j.returncode]
        require(old != new and len(pid) >= 2 and pid[0].stdout != pid[-1].stdout and any(
            pid[0].endedNs <= j.startedNs < pid[-1].startedNs for j in stops), "No process-cold owner change")
