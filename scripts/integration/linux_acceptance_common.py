"""Receipt and file identity primitives for disposable Linux acceptance guests."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import uuid


def canonical(data: object) -> bytes:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def _generation(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_ctime_ns, info.st_mtime_ns)


def _file(parent: int, name: str, before: os.stat_result) -> str:
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError("Expected an independent regular evidence file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as source:
        if _generation(os.fstat(fd)) != _generation(before):
            raise ValueError("Evidence replaced before capture")
        digest = hashlib.sha256()
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
        if _generation(os.fstat(fd)) != _generation(before):
            raise ValueError("Evidence changed during capture")
        return digest.hexdigest()


def _inventory(fd: int, prefix: str, files: dict[str, str], device: int) -> None:
    before = os.fstat(fd)
    if before.st_dev != device:
        raise ValueError("Evidence crosses a filesystem boundary")
    for name in sorted(os.listdir(fd)):
        path = prefix + name
        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if meta.st_dev != device or any(ord(char) < 32 or char == "\\" for char in name):
            raise ValueError("Unexpected evidence path")
        path.encode("utf-8")
        if stat.S_ISDIR(meta.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                if _generation(os.fstat(child)) != _generation(meta):
                    raise ValueError("Evidence directory replaced")
                _inventory(child, path + "/", files, device)
            finally:
                os.close(child)
        elif path == "result.json":
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                raise ValueError("Invalid evidence receipt")
        else:
            files[path] = _file(fd, name, meta)
    if _generation(os.fstat(fd)) != _generation(before):
        raise ValueError("Evidence directory changed during capture")


def evidence_digest(root: Path) -> str:
    """Hash the sealed raw inventory. The root receipt is the sole exclusion."""
    files: dict[str, str] = {}
    fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        _inventory(fd, "", files, os.fstat(fd).st_dev)
        if _generation(os.fstat(fd)) != _generation(root.lstat()):
            raise ValueError("Evidence root replaced")
    finally:
        os.close(fd)
    if not files:
        raise ValueError("Missing raw evidence")
    return hashlib.sha256(canonical(files)).hexdigest()


def write_result(root: Path, request: dict, phase: str, status: str, observations: dict) -> dict:
    """Publish exactly one private terminal receipt, after all producers have closed."""
    if phase not in ("run", "before-reboot", "after-reboot"):
        raise ValueError("Unknown Linux acceptance phase")
    if status not in ("passed", "failed", "unknown", "reboot_required"):
        raise ValueError("Unknown Linux acceptance outcome")
    if (status == "reboot_required" and phase != "before-reboot"
            or phase == "before-reboot" and status == "passed"):
        raise ValueError("Unexpected reboot outcome")
    if not isinstance(observations, dict) or bool(observations) != (status in ("passed", "reboot_required")):
        raise ValueError("Observations do not match outcome")
    boot = str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    if (boot != request["bootId"]) != (phase == "after-reboot"):
        raise ValueError("Unexpected guest boot")
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Evidence root must be private")
    result = dict(request, phase=phase, observedBootId=boot, status=status,
                  observations=observations, evidenceSha256=evidence_digest(root))
    data = canonical(result) + b"\n"
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if _generation(os.fstat(fd)) != _generation(info):
            raise ValueError("Evidence changed before publication")
        out = os.open("result.json", os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
        with os.fdopen(out, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(out)
        os.fsync(fd)
    finally:
        os.close(fd)
    return result
