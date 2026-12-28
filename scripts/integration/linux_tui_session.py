"""Record and independently verify the fixed installed Linux terminal procedures.

Only the live operator can open a channel. Reading a finished transcript never
requests a lease, writes a file or invokes a command.
"""
from __future__ import annotations

import hashlib
import io
import re
import shlex
import tarfile
import time
import uuid
from dataclasses import dataclass
from typing import ContextManager, Protocol

from scripts.integration.linux_tui_guest_path import GUEST_PATH
from scripts.integration.linux_tui_recipe import Result, canonical, need, same, sha
from scripts.integration.linux_tui_records import DIGEST, MAX, Records, encode, identity, name as component
from scripts.integration.linux_tui_upload import hashes, uploaded

_PHASES = {
    "package-exercise": 10, "package-collect": 1,
    "autostart-exercise": 5, "autostart-collect": 1, "live-exercise": 11, "live-collect": 1,
    "prepare": 4, "cancel": 3, "install": 1, "seal": 4, "collect": 1,
}
_SSH = re.compile(r"ssh(?:-drop)?-(upload|preflight|start|status-[0-9]{3}|seal|collect|cleanup)").fullmatch
_HEADER = {"request.json", "decision.json", "accepted.json"}
_RECORD = {"operation", "submission.json", "out", "err", "exit", "receipt.json"}
_AGE = 300 * 10**9


@dataclass(frozen=True)
class Scope:
    source: str
    build: str
    case: str
    route: str
    deployment: str
    boot: str
    correlation: str
    binding: str
    inputs: str

    def anchor(self):
        need(re.fullmatch(r"[a-f0-9]{40}", self.source) and self.route in {"direct", "mcp"}
             and re.fullmatch(r"T(0[1-9]|1[0-5])", self.case) and self.build and len(self.build) <= 128
             and DIGEST(self.inputs) and DIGEST(self.binding))
        need(len({identity(v) for v in (self.boot, self.deployment, self.correlation)}) == 3)
        return sha(encode(vars(self)))


class Permit(Protocol):
    def invoke(self, folder: Records, body: str, send) -> None: ...
    def complete(self, digest: str) -> None: ...


class Operator(Protocol):
    def approve(self, phase: Records, request: str) -> None: ...
    def issue(self, index: int, operation: str, intent: str) -> ContextManager[Permit]: ...


class _Wire:
    """Hash the exact input stream before the effect, then compare while sending."""

    def __init__(self, files, wire):
        need(files is None or wire is None)
        need(wire is None or type(wire) is bytes and 0 < len(wire) <= 3 << 30)
        self.files = dict(files) if files is not None else None
        self.manifest = hashes(self.files) if files is not None else None
        self.wire = wire
        self.proof = self._send(None)

    def send(self, stream):
        need(self.proof == self._send(stream), "Transfer bytes changed")

    def _send(self, stream):
        digest, size = hashlib.sha256(), 0

        class Writer:
            def write(self, data):
                nonlocal size
                if stream is not None:
                    need(stream.write(data) == len(data), "Incomplete stage transfer")
                size += len(data)
                digest.update(data)
                return len(data)

        if self.files:
            with tarfile.open(fileobj=Writer(), mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                for key, data in sorted(self.files.items()):
                    item = tarfile.TarInfo(key)
                    item.size, item.mode = len(data), 0o444
                    tar.addfile(item, io.BytesIO(data))
        elif self.wire:
            Writer().write(self.wire)
        return dict(bytes=size, sha256=digest.hexdigest())


def guarded(guard: str, boot: str, before: str, body: str) -> str:
    """Retain the same authenticated channel through both boot checks."""
    script = ("set -euo pipefail\nset -C\numask 077\nexport HOME=/home/vpnfixture PATH=" + GUEST_PATH +
              ' LC_ALL=C.UTF-8\ncd /home/vpnfixture\ntest "$(pwd -P)" = /home/vpnfixture\n' + before +
              "\n(\n" + body + '\n)\ntest "$(cat /proc/sys/kernel/random/boot_id)" = ' + identity(boot))
    remote = guard + " && " + shlex.join(("/bin/bash", "-c", script))
    need(guard and "\0" not in remote and len(remote.encode()) < 120 * 1024, "Invalid guarded command")
    return remote


def _approval(review):
    need(type(review) is dict and 0 < len(review) <= 24 and len(canonical(review)) <= 4096)
    for key, value in review.items():
        need(re.fullmatch("[a-zA-Z0-9]{1,48}", key) and
             (type(value) is int and 0 <= value <= 3 << 30 or type(value) is str and DIGEST(value)))


def _meta(command, execution, before, extra, manifest):
    result = dict(extra or {})
    blocked = _RECORD | {"command", "execution", "before", "expected.json"}
    need(len(result) <= 12 and not set(result).intersection(blocked))
    for key, value in result.items():
        need(component(key) and type(value) is bytes and 0 < len(value) <= MAX)
    result["command"] = command.encode()
    if execution is not None:
        result["execution"] = execution.encode()
    if before:
        result["before"] = before.encode()
    if manifest:
        result["expected.json"] = encode(manifest)
    return result


def _verified(folder, operation, intent, metadata, manifest, archive, check):
    need(folder.read("operation") == operation.encode() and folder.read("submission.json") == intent
         and folder.read("exit") == b"0" and not folder.read("err", 0), "Unconfirmed command")
    for key, value in metadata.items():
        need(folder.read(key) == value)
    path = folder.path / "out"
    if archive is not None:
        size = archive["bytes"]
        need(type(size) is int and 0 < size <= 8 << 20 and manifest is None and check is not None)
        raw = folder.read("out", size)
        need(len(raw) == size and sha(raw) == archive["archiveSha256"], "Unexpected evidence archive")
        check(path)
        need(folder.read("out", size) == raw)
    else:
        raw = folder.read("out", 65536)
        if manifest:
            uploaded(raw, manifest)
        need(check is not None or manifest)
        if check is not None:
            check(raw)
    receipt = encode(dict(intent=sha(intent), exit=0, bytes=len(raw), out=sha(raw), err=sha(b"")))
    return raw, receipt


class Transcript:
    def __init__(self, records: Records, scope: Scope, guard: str, *, operator: Operator | None = None):
        self.root, self.scope, self.guard, self.operator = records, scope, guard, operator
        self.chain = scope.anchor()
        self.requests, self.jobs = [], []
        self.remaining, self.stamp = 0, 0
        self.key = None
        self.seen = {scope.boot, scope.deployment, scope.correlation}
        if operator:
            need(not records.inventory(), "An attempt already exists")
            records.put("scope.json", encode(vars(scope)))
        need(records.read("scope.json") == encode(vars(scope)))

    def _claim(self, token: str):
        need(identity(token) not in self.seen, "An operation identity was reused")
        self.seen.add(token)

    def approve(self, phase: str, review: dict) -> None:
        need(self.remaining == 0 and (phase in _PHASES or _SSH(phase)))
        _approval(review)
        index = len(self.jobs)
        path = f"phase-{index:03d}-{component(phase)}"
        folder = self.root.folder(path, create=self.operator is not None)
        proposed = dict(scope=self.scope.anchor(), phase=phase, index=index, prior=self.chain, review=review)
        if self.operator:
            proposal = encode(dict(proposed, proposed=time.time_ns()))
            folder.put("request.json", proposal)
            self.operator.approve(folder, sha(proposal))
        request = folder.get("request")
        raw, start = encode(request), request["proposed"]
        need(type(start) is int and self.stamp <= start and same(request, dict(proposed, proposed=start)))
        if self.operator:
            need(raw == proposal)
        decision = folder.get("decision")
        op, issued = decision["operation"], decision["issued"]
        self._claim(op)
        need(type(issued) is int and start <= issued and
             same(decision, dict(operation=op, issued=issued, request=sha(raw), approve=phase)))
        if self.operator:
            now = time.time_ns()
            need(0 <= now - issued <= _AGE, "Expired one-use approval")
            folder.put("accepted.json", encode(dict(decision=sha(encode(decision)), consumed=now)))
        accepted = folder.get("accepted")
        stamp = accepted["consumed"]
        need(type(stamp) is int and 0 <= stamp - issued <= _AGE and stamp <= time.time_ns()
             and same(accepted, dict(decision=sha(encode(decision)), consumed=stamp))
             and folder.inventory() == _HEADER)
        self.stamp = stamp
        self.key = sha(encode(accepted))
        self.remaining = _PHASES.get(phase, 1)
        self.requests.append(dict(path=path, digest=self.key, phase=phase))
        self.chain = sha(encode(dict(prior=self.chain, approval=self.key)))

    def step(self, name, command, *, files=None, wire=None, before="", execution=None, metadata=None,
             archive=None, check=None) -> Result:
        index = len(self.jobs)
        need(0 < self.remaining and index < 512 and all(item["name"] != name for item in self.jobs))
        need(not _SSH(self.requests[-1]["phase"]) or name == self.requests[-1]["phase"])
        transfer = _Wire(files, wire)
        meta = _meta(command, execution, before, metadata, transfer.manifest)
        remote = guarded(self.guard, self.scope.boot, before, command if execution is None else execution)
        directory = f"{index:03d}-{component(name)}"
        folder = self.root.folder(directory, create=self.operator is not None)
        operation = str(uuid.uuid4()) if self.operator else folder.read("operation").decode()
        self._claim(operation)
        intent = encode(dict(scope=self.scope.anchor(), prior=self.chain, task=name, index=index, approval=self.key,
                             operation=operation, guarded=sha(remote.encode()), metadata=hashes(meta),
                             transfer=transfer.proof, archive=None if archive is None else sha(canonical(archive))))
        if self.operator:
            with self.operator.issue(index, operation, sha(intent)) as channel:
                folder.put("operation", operation.encode())
                folder.put("submission.json", intent)
                for key, value in meta.items():
                    folder.put(key, value)
                channel.invoke(folder, remote, transfer.send if transfer.proof["bytes"] else None)
                raw, receipt = _verified(folder, operation, intent, meta, transfer.manifest, archive, check)
                folder.put("receipt.json", receipt)
                need(folder.inventory() == _RECORD | set(meta))
                channel.complete(sha(receipt))
        else:
            raw, receipt = _verified(folder, operation, intent, meta, transfer.manifest, archive, check)
        need(folder.read("receipt.json") == receipt and folder.inventory() == _RECORD | set(meta))
        entry = dict(name=name, operation=operation, index=index, intent=sha(intent), receipt=sha(receipt))
        self.chain = sha(encode(dict(prior=self.chain, record=entry)))
        self.jobs.append(entry)
        self.remaining -= 1
        return Result(raw, entry["receipt"], folder.path / "out")

    def finish(self, result: dict) -> dict:
        need(self.remaining == 0 and self.jobs and self.requests)
        expected = {"scope.json", "result.json", "transcript.json"}
        expected.update(entry["path"] for entry in self.requests)
        expected.update(f"{entry['index']:03d}-{entry['name']}" for entry in self.jobs)
        raw = encode(result)
        value = dict(scope=self.scope.anchor(), jobs=self.jobs, approvals=self.requests,
                     chain=self.chain, result=sha(raw))
        if self.operator:
            self.root.put("result.json", raw)
            self.root.put("transcript.json", encode(value))
        need(self.root.read("result.json") == raw and self.root.read("transcript.json") == encode(value)
             and self.root.inventory() == expected, "The complete exercise does not match the retained evidence")
        return value
