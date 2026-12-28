"""Create-only, private records for an installed Linux terminal exercise."""
from __future__ import annotations

import fcntl
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path
import uuid

from scripts.integration.linux_tui_recipe import canonical, document, need

MAX = 1 << 20
_EXTERNAL = {"probe.out", "probe.err", "ready.out", "ready.err",
             "run.exit", "guest_check.py", "idle.out", "idle.err", "terminal.out", "terminal.err"}
DIGEST = re.compile("[a-f0-9]{64}").fullmatch


def identity(value: str) -> str:
    need(type(value) is str and str(uuid.UUID(value, version=4)) == value)
    return value


def name(value: str) -> str:
    need(type(value) is str and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,95}(?:\.json)?", value))
    return value


def encode(value: dict) -> bytes:
    return canonical(value) + b"\n"


def _dir(path: Path):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and info.st_uid == os.geteuid()
         and info.st_mode == stat.S_IFDIR | 0o700, "The evidence directory changed")
    return info.st_dev, info.st_ino


def _file(info, limit):
    need(info.st_uid == os.geteuid() and info.st_nlink == 1 and info.st_mode == stat.S_IFREG | 0o600
         and 0 <= info.st_size <= limit, "The evidence file changed")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class Records:
    """Retain the directory generation through every read, publication and lock."""

    def __init__(self, path: Path):
        self.path = path
        self.pin = _dir(path)

    def verify(self):
        need(_dir(self.path) == self.pin, "The evidence root was replaced")

    @contextmanager
    def _open(self):
        self.verify()
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            s = os.fstat(fd)
            need((s.st_dev, s.st_ino) == self.pin)
            yield fd
            self.verify()
        finally:
            os.close(fd)

    def folder(self, item: str, *, create=False) -> Records:
        with self._open() as parent:
            item = name(item)
            if create:
                os.mkdir(item, 0o700, dir_fd=parent)
                os.fsync(parent)
            return Records(self.path / item)

    def contains(self, item: str) -> bool:
        with self._open() as parent:
            try:
                os.stat(name(item), dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return False
            return True

    def inventory(self) -> set[str]:
        with self._open() as parent:
            return set(os.listdir(parent))

    @contextmanager
    def create(self, item: str):
        with self._open() as parent:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(name(item), flags, 0o600, dir_fd=parent), "wb") as stream:
                os.fsync(parent)
                try:
                    yield stream
                finally:
                    stream.flush()
                    os.fsync(stream.fileno())
                need(os.path.samestat(os.fstat(stream.fileno()), os.stat(item, dir_fd=parent, follow_symlinks=False)))

    def put(self, item: str, data: bytes):
        need(type(data) is bytes and len(data) <= MAX)
        with self.create(item) as stream:
            need(stream.write(data) == len(data))
        need(self.read(item) == data)

    @contextmanager
    def _input(self, item: str, limit: int):
        with self._open() as parent:
            # The independent supervisor owns these external receipt names.
            if item not in _EXTERNAL:
                name(item)

            def check():
                return _file(os.stat(item, dir_fd=parent, follow_symlinks=False), limit)

            pin = check()
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(item, flags, dir_fd=parent), "rb") as stream:
                need(_file(os.fstat(stream.fileno()), limit) == pin)
                yield stream, pin[2]
                need(check() == _file(os.fstat(stream.fileno()), limit) == pin)

    def read(self, item: str, limit=MAX) -> bytes:
        with self._input(item, limit) as (stream, size):
            data = stream.read(size + 1)
            need(len(data) == size)
            return data

    def get(self, item: str) -> dict:
        raw = self.read(item + ".json")
        result = document(raw)
        need(raw == encode(result))
        return result

    @contextmanager
    def lock(self, item: str):
        with self._input(item, MAX) as (stream, _):
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
