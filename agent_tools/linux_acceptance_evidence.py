"""Collect one complete GNU evidence stream without dispatching guest work."""

from __future__ import annotations

import os
import re
from contextlib import ExitStack, contextmanager
from pathlib import Path

from scripts.integration import linux_acceptance_common as common
from scripts.integration import linux_acceptance_transfer as wire

FRAMING_LIMIT = 64 << 20
_RECEIPT_FIELDS = {"phase", "observedBootId", "status", "observations", "evidenceSha256"}
_PRIVATE_INPUTS = {"private-fixture-auth", "fixture-key.pem", "traffic.key", "xauth"}


def _require(valid, why):
    if not valid:
        raise ValueError(why)


def _identity(meta):
    return wire.generation(meta)[:5]


@contextmanager
def _parent(path):
    """Hold each path component. Never follow a link or reopen a replaced parent."""
    _require(
        path.is_absolute() and ".." not in path.parts and path.name, "Expected an absolute evidence path"
    )
    with ExitStack() as stack:
        fd = os.open("/", wire.DIRECTORY)
        stack.callback(os.close, fd)
        chain = []
        for part in path.parent.parts[1:]:
            parent = fd
            fd = os.open(part, wire.DIRECTORY, dir_fd=parent)
            stack.callback(os.close, fd)
            chain.append((parent, part, _identity(os.fstat(fd))))
        meta = os.fstat(fd)
        _require(
            meta.st_uid == os.getuid() and not meta.st_mode & 0o077, "Expected a private evidence directory"
        )
        yield fd
        for parent, part, expected in chain:
            _require(_identity(wire.metadata(parent, part)) == expected, "Evidence parent replaced")


def _size(block):
    field = block[124:136]
    _require(re.fullmatch(rb"[0-7]{11}\x00", field), "Invalid GNU size")
    return int(field[:11], 8)


def _header(stream, block):
    """Decode only enough of the name and size to reproduce the entire header."""
    raw = block
    if block[156:157] == b"L":
        length = _size(block)
        _require(1 < length <= 513, "Invalid GNU long name")
        padded = wire.read_exact(stream, length + (-length % 512))
        name = padded[: length - 1]
        block = wire.read_exact(stream, 512)
        raw += padded + block
    else:
        name = block[:100].split(b"\0", 1)[0]
    text = name.decode("utf-8")
    parts = tuple(wire.relative(text))
    _require(_PRIVATE_INPUTS.isdisjoint(parts), "Private fixture input")
    size = _size(block)
    # This also checks checksum, padding, metadata, regular type, all extension
    # bytes and the truncated 100-byte field following a GNU long name.
    _require(raw == wire.header(text, size, 0o600), "Noncanonical evidence member")
    return parts, size


def _store(root, stream, parts, size, records):
    with ExitStack() as stack:
        parent = root
        for i, part in enumerate(parts):
            prefix = "/".join(parts[: i + 1])
            if prefix not in records:
                _require(len(records) < wire.MAX_ENTRIES, "Too many evidence entries")
            if i == len(parts) - 1:
                _require(prefix not in records, "Duplicate evidence path")
                fd = os.open(part, wire.CREATE, 0o600, dir_fd=parent)
                with os.fdopen(fd, "wb") as out:
                    digest = wire.transfer(stream, size, out)
                    out.flush()
                    os.fsync(fd)
                    records[prefix] = (wire.generation(os.fstat(fd)), digest)
                os.fsync(parent)
                return
            if prefix not in records:
                os.mkdir(part, 0o700, dir_fd=parent)
                os.fsync(parent)
                records[prefix] = (_identity(wire.metadata(parent, part)), None)
            old, file_digest = records[prefix]
            _require(file_digest is None, "A file masks an evidence directory")
            parent = stack.enter_context(wire.held(parent, part, True, os.getuid(), mutable=True, mode=0o700))
            _require(old == _identity(os.fstat(parent)), "Evidence directory replaced")


def _unpack(stream, root, length):
    previous = ()
    records = {}
    total = 0
    while True:
        start = stream.tell()
        block = wire.read_exact(stream, 512)
        if not any(block):
            ending = wire.ending(start)
            _require(length == start + ending and length - total <= FRAMING_LIMIT, "Invalid evidence trailer")
            wire.zeroes(stream, ending - 512)
            _require(not stream.read(1), "Trailing evidence bytes")
            return records
        parts, size = _header(stream, block)
        _require(parts > previous, "Repeated or out-of-order evidence path")
        previous = parts
        total += size
        _require(
            total <= wire.RAW_LIMIT and (parts != ("result.json",) or size <= wire.METADATA),
            "Oversized evidence payload",
        )
        _store(root, stream, parts, size, records)
        wire.zeroes(stream, -size % 512)


def _receipt(root, request, phase, validator, records):
    _require("result.json" in records and records["result.json"][1] is not None, "Missing terminal receipt")
    with wire.held(root, "result.json", False, os.getuid(), mode=0o600) as fd:
        with os.fdopen(fd, "rb", closefd=False) as data:
            result = wire.decode(data.read(wire.METADATA + 1))
    _require(
        type(request) is dict
        and not request.keys() & _RECEIPT_FIELDS
        and result.keys() == request.keys() | _RECEIPT_FIELDS
        and common.canonical({k: result[k] for k in request}) == common.canonical(request)
        and result["phase"] == phase
        and phase in wire.PHASES,
        "Unbound evidence receipt",
    )
    status = result["status"]
    facts = result["observations"]
    _require(
        status in ("failed", "reboot_required" if phase == "before-reboot" else "passed")
        and type(facts) is dict
        and bool(facts) == (status != "failed"),
        "Unresolved evidence outcome",
    )
    _require(
        (request["bootId"] != result["observedBootId"]) == (phase == "after-reboot"),
        "Unexpected evidence boot",
    )
    sealed = common.canonical(result)
    validated = validator(result, request, phase)
    _require(common.canonical(validated) == sealed == common.canonical(result), "Invalidated receipt")
    if "journalSha256" in facts:
        _require(
            "journal.jsonl" in records
            and records["journal.jsonl"][1] is not None
            and records["journal.jsonl"][1] == facts["journalSha256"],
            "Journal digest mismatch",
        )
    return result


def _capture(archive, destination, request, phase, validator):
    uid = os.getuid()
    with _parent(archive) as incoming, _parent(destination) as parent:
        with wire.held(incoming, archive.name, False, uid) as fd:
            meta = os.fstat(fd)
            _require(
                not meta.st_mode & 0o7077 and 0 < meta.st_size <= wire.RAW_LIMIT + FRAMING_LIMIT,
                "Expected a bounded private archive",
            )
            _require(os.lseek(fd, 0, os.SEEK_HOLE) == meta.st_size, "Sparse archive")
            os.lseek(fd, 0, os.SEEK_SET)
            os.mkdir(destination.name, 0o700, dir_fd=parent)
            os.fsync(parent)
            with wire.held(parent, destination.name, True, uid, mode=0o700, mutable=True) as root:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    records = _unpack(stream, root, meta.st_size)
                generation = wire.generation(os.fstat(root))
                result = _receipt(root, request, phase, validator, records)
                _require(
                    result["evidenceSha256"] == common.evidence_digest(destination),
                    "Evidence digest mismatch",
                )
                measured, _ = wire.inventory(root, uid)
                _require(measured.keys() == records.keys(), "Evidence entry set changed")
                for name, (expected, digest) in records.items():
                    current, actual = measured[name]
                    _require(
                        (current if digest is not None else current[:5]) == expected and actual == digest,
                        "Evidence generation changed",
                    )
                _require(wire.generation(os.fstat(root)) == generation, "Evidence root changed")
                return result


def capture(archive: Path, destination: Path, request: dict, phase: str, validator) -> dict:
    """Validate one original, retaining the archive and any partial extraction on error."""
    try:
        return _capture(archive, destination, request, phase, validator)
    except (OSError, KeyError, TypeError, RecursionError, OverflowError, AttributeError) as exc:
        raise ValueError("Incomplete or invalid Linux evidence") from exc
