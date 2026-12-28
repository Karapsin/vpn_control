"""Derive the Ubuntu live test pins from an authenticated fresh DEB and its verified package result."""
from __future__ import annotations

import hashlib
import lzma
from pathlib import PurePosixPath
import re
import stat
import tarfile
import zipfile

from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_live_recipe as live
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_tui_live_evidence import BIN, UUID
from scripts.integration.linux_tui_recipe import DRIVERS, Guest, need, same, sha

_MIB = 1 << 20
_BLOCK = 64 << 10
_JAR = re.compile(r"/opt/vpn-control/lib/app/desktopApp-[0-9a-f]+[.]jar")
_RUNTIME = "bin/linux-amd64/sing-box"
_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE)


def _parts(deb: bytes):
    """Fixed dpkg ar layout for this builder. Keep views of the original immutable bytes."""
    need(deb.startswith(b"!<arch>\n"))
    offset, raw = 8, memoryview(deb)
    for name in (b"debian-binary", b"control.tar.xz", b"data.tar.xz"):
        header = deb[offset:offset + 60]
        need(len(header) == 60 and header[58:] == b"`\n"
             and header[:16].rstrip(b" ") in (name, name + b"/")
             and header[16:28].strip().isdigit() and header[28:34].strip() == header[34:40].strip() == b"0"
             and header[40:48].strip().isdigit() and int(header[40:48], 8) in (0o100644, 0o644)
             and header[48:58].strip().isdigit())
        offset += 60
        size = int(header[48:58])
        need(0 < size <= len(raw) - offset)
        yield raw[offset:offset + size]
        offset += size
        if size % 2:
            need(deb[offset:offset + 1] == b"\n")
            offset += 1
    need(offset == len(raw))


class _XZ:
    """Bounded, seekable tar source. ZIP directory lookups may rewind the XZ stream."""

    def __init__(self, data: memoryview, limit: int):
        self.data, self.limit = data, limit
        self.passes = 0
        self._reset()

    def _reset(self):
        self.passes += 1
        need(self.passes <= 8)
        # Allow the 64 MiB dictionary of XZ preset 9 and its decoder overhead.
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=96 * _MIB)
        self.pending, self.position, self.tail = self.data, 0, b""

    def tell(self):
        return self.position

    def seekable(self):
        return True

    def seek(self, offset):
        need(0 <= offset <= self.limit)
        if offset < self.position:
            self._reset()
        while self.position < offset:
            need(self.read(min(_BLOCK, offset - self.position)))
        return self.position

    def read(self, size):
        need(0 <= size <= 8 * _MIB)
        output = bytearray()
        while len(output) < size and not self.decoder.eof:
            block = b""
            if self.decoder.needs_input:
                need(self.pending)
                block, self.pending = self.pending[:_BLOCK], self.pending[_BLOCK:]
            output.extend(self.decoder.decompress(block, max_length=min(_BLOCK, size - len(output))))
            need(self.position + len(output) <= self.limit)
        self.position += len(output)
        self.tail = output[-512:]
        return bytes(output)

    def finish(self, end):
        # TarFile stops after the first empty block, also on some malformed headers.
        need(self.position == end + 512 and self.tail == bytes(512))
        while chunk := self.read(_BLOCK):
            need(not chunk.strip(b"\0"))
        need(self.position >= end + 1024 and self.position % 512 == 0
             and self.decoder.eof and not self.decoder.unused_data and not self.pending)


def _members(data, limit):
    source, end, seen = _XZ(data, limit), 0, set()
    with tarfile.open(fileobj=source, mode="r:", encoding="utf-8", errors="strict") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            path = PurePosixPath(name)
            need(member.offset == end and 0 <= member.size <= limit and member.sparse is None and member.type in _TYPES
                 and 0 < len(name) <= 1024 and name == str(path) and not path.is_absolute()
                 and ".." not in path.parts and "\\" not in name and name not in seen and len(seen) < 32768)
            seen.add(name)
            end = member.offset_data + ((member.size + 511) // 512) * 512
            need(end <= limit)
            yield name, member, archive
    source.finish(end)


def _hash(stream, size):
    digest, count = hashlib.sha256(), 0
    while chunk := stream.read(_BLOCK):
        count += len(chunk)
        need(count <= size)
        digest.update(chunk)
    need(count == size)
    return digest.hexdigest()


class _Jar:
    """Cap ZIP metadata reads before the buffered tar member can allocate the requested size."""

    def __init__(self, source, size):
        self.source, self.size = source, size
        self.tell, self.seek, self.seekable = source.tell, source.seek, source.seekable

    def read(self, size=-1):
        if size < 0:
            size = self.size - self.tell()
        need(0 <= size <= 8 * _MIB)
        return self.source.read(size)


def _runtime(jar, size, digest):
    with zipfile.ZipFile(jar) as archive:
        entries = archive.infolist()
        need(0 < len(entries) <= 65535)
        for item in entries:
            path = PurePosixPath(item.filename)
            need(not path.is_absolute() and ".." not in path.parts and "\\" not in item.filename
                 and item.orig_filename == item.filename and str(path) == item.filename.removesuffix("/"))
        entry, = [item for item in entries if item.filename.removesuffix("/") == _RUNTIME]
        need(entry.orig_filename == _RUNTIME and entry.file_size == size and not entry.flag_bits & 1
             and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
             and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG))
        with archive.open(entry) as source:
            need(_hash(source, size) == digest)


def _installed(deb, size, digest):
    version, control, payload = _parts(deb)
    need(version == b"2.0\n")
    controls = {name for name, item, _ in _members(control, 4 * _MIB) if item.isreg() and item.size}
    need({"control", "postinst"} <= controls)
    tree = {}
    for name, item, archive in _members(payload, 1024 * _MIB):
        path = "/" + name
        if path != BIN and not _JAR.fullmatch(path):
            continue
        need(item.isreg() and not item.linkname and 0 < item.size <= 384 * _MIB and len(tree) < 2)
        with archive.extractfile(item) as source:
            tree[path] = _hash(source, item.size)
            if path != BIN:
                _runtime(_Jar(source, item.size), size, digest)
    need(BIN in tree and len(tree) == 2)
    return tree


def _prefix(guest, result, drivers):
    raw = collector.canonical(result["proof"])
    need(sha(raw) == result["proofSha256"])
    proof = live._frozen(raw)
    live._fresh(guest, proof, drivers)
    pins, seal, jobs = result["pins"], result["seal"], result["receipts"]
    token = guest.tokens["fresh"]
    prefix = "collect-" + token + "-"
    names = {"init", "upload-pack", "upload-drivers-a", "install", "deps", "preflight", "exercise",
             "upload-collect-" + token, prefix + "seal", prefix + "status", prefix + "collect"}
    need(jobs.keys() == names and len(set(jobs.values())) == 11 and all(map(live._digest, jobs.values())))
    fields = ("family", "mode", "source", "baseSource", "manifestSha256", "targetSha256",
              "archiveSha256", "baseVersion", "targetVersion")
    need(same(pins, dict({k: proof[k] for k in fields}, boot=guest.boot, passName=pins["passName"]))
         and "tui/" + pins["passName"] + "/result.json" in proof["receiptSha256"]
         and seal["archiveSha256"] == pins["archiveSha256"])
    # Reconstruct the one fixed plan from the authenticated collector bytes without reopening a source file.
    plan = collector.canonical(dict(version=1, family="deb", kind="fresh", profile="package", token=token,
                                    boot=guest.boot, sourceSha=guest.source, manifestSha256=pins["manifestSha256"],
                                    passName=pins["passName"], names=sorted(proof["receiptSha256"]), update=None,
                                    collectorSha256=sha(guest.collector), runtime=None))
    upload.checked_seal(guest, token, plan, collector.canonical(seal) + b"\n", max_bytes=4 * _MIB, max_raw=2 * _MIB)
    return raw, proof


def build(guest: Guest, package_result: dict, *, binding: str, deb: bytes, runtime_bytes: int,
          runtime_sha256: str, observer: bytes) -> live.Inputs:
    """Use independently qualified bytes and digests. No extraction to disk, dispatch or approval."""
    stage = "identity or artifact binding"
    try:
        ids = [guest.boot, guest.deployment, *guest.tokens.values()]
        need((guest.distribution, guest.family) == ("ubuntu", "deb") and live._digest(binding)
             and {"fresh", "autostart", "live"} <= guest.tokens.keys() and all(map(UUID, ids))
             and len(ids) == len(set(ids)) and type(guest.collector) is bytes and guest.collector
             and type(deb) is bytes and 0 < len(deb) <= 384 * _MIB and sha(deb) == guest.target
             and type(runtime_bytes) is int and 0 < runtime_bytes <= 128 * _MIB
             and runtime_sha256 == live._RUNTIME and type(observer) is bytes and 0 < len(observer) <= 32768
             and guest.drivers.keys() == live._DRIVERS
             and all(len(body) <= 4 * _MIB for body in guest.drivers.values()))
        drivers = upload.hashes(guest.drivers)
        stage = "fresh package result"
        raw, proof = _prefix(guest, package_result, drivers)
        stage = "DEB or embedded runtime"
        tree = _installed(deb, runtime_bytes, runtime_sha256)
        need(sha(deb) == guest.target)
        stage = "installed launcher or JAR"
        manifest = tree | {f"{DRIVERS}/{path}": drivers[path] for path in live._MODULES}
        pins = dict(source=guest.source, boot=guest.boot, inputSha256=manifest,
                    runtimeSha256=runtime_sha256, runtimeBytes=runtime_bytes)
        live._check_pins(guest, pins, proof, drivers)
        return live.Inputs(binding, raw, collector.canonical(pins), observer)
    except Exception:
        raise ValueError(f"Invalid Ubuntu live {stage}") from None
