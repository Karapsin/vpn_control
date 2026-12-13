"""Keep the forensic collector's physical source and evidence limits independent."""
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
from types import SimpleNamespace
import unittest


FIXTURES = Path(__file__).parent / "fixtures/managed_forensic_collector_source_bounds"
PROVENANCE_SHA256 = "a7ded57adf2f7b5de0c0a2adba9018116ce723235c1e1b3b8195db77101196fe"
BEFORE_READER = "collector-before.source"
CURRENT_READER = "collector-fixed.source"
MIB = 1024 * 1024


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def source_fixture(name):
    provenance = (FIXTURES / "provenance.json").read_bytes()
    if digest(provenance) != PROVENANCE_SHA256:
        raise ValueError("forensic_source_limit_provenance_digest")
    path = FIXTURES / name
    raw = path.read_bytes()
    pin = json.loads(provenance)["files"][name]
    if path.is_symlink() or (len(raw), digest(raw)) != (pin["bytes"], pin["sha256"]):
        raise ValueError("forensic_source_limit_fixture_digest")
    return raw


class OwnedFixtureUid:
    """Project only the actual owned test inodes to the Linux collector's expected UID."""

    def __init__(self, verified_inodes, projected_uid=1000):
        self.inodes = verified_inodes
        self.projected_uid = projected_uid

    def __getattr__(self, name):
        return getattr(os, name)

    def _project(self, info):
        if (info.st_dev, info.st_ino) not in self.inodes or info.st_uid != os.getuid():
            return info
        attributes = ("st_dev", "st_ino", "st_mode", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        return SimpleNamespace(st_uid=self.projected_uid, **{name: getattr(info, name) for name in attributes})

    def stat(self, *args, **kwargs):
        return self._project(os.stat(*args, **kwargs))

    def fstat(self, fd):
        return self._project(os.fstat(fd))


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX held file identity")
class ForensicCollectorSourceBoundTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="forensic-source-bounds-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.descriptor)
        self.inodes = set()

    def file(self, name, size):
        with (self.root / name).open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            os.ftruncate(stream.fileno(), size)
            info = os.fstat(stream.fileno())
        self.assertEqual(os.getuid(), info.st_uid)
        self.inodes.add((info.st_dev, info.st_ino))

    def reader(self, name, projected_uid=1000):
        namespace = {
            "os": OwnedFixtureUid(self.inodes, projected_uid), "stat": stat, "hashlib": hashlib,
            "ExitStack": ExitStack, "PurePosixPath": PurePosixPath, "base64": base64,
        }
        exec(compile(source_fixture(name), str(FIXTURES / name), "exec"), namespace)
        return namespace

    def test_original_collector_refuses_real_oversized_source_at_artifact_limit(self):
        self.file("owned.source", 5 * MIB)
        inspect = self.reader(BEFORE_READER)["inspect"]
        with self.assertRaisesRegex(RuntimeError, "^beforeimage_wrong_file_owner_type_or_bound$"):
            inspect(self.descriptor, "owned.source", fingerprint=hashlib.sha256())

    def test_source_reader_accepts_real_five_mib_through_the_physical_fingerprint(self):
        self.file("owned.source", 5 * MIB)
        scope = self.reader(CURRENT_READER)
        fingerprint = hashlib.sha256()
        info, size = scope["inspect"](self.descriptor, "owned.source", fingerprint=fingerprint)
        self.assertEqual(5 * MIB, size)
        self.assertEqual(128 * MIB, scope["MAX_SOURCE_FILE"])
        self.assertEqual((True, "regular", 1000, 0o600, 1),
                         tuple(info[key] for key in ("present", "type", "uid", "mode", "nlink")))
        owned_bytes = (self.root / "owned.source").read_bytes()
        self.assertEqual(digest(owned_bytes), info["sha256"])
        expected = b"owned.source\0" + str(0o600).encode("ascii") + b"\0" + owned_bytes + b"\0"
        self.assertEqual(digest(expected), fingerprint.hexdigest())

    def test_actual_artifact_reader_retains_its_per_file_and_total_limits(self):
        self.file("too-large.private", 5 * MIB)
        self.file("at-limit.private", 4 * MIB)
        for reader in (BEFORE_READER, CURRENT_READER):
            with self.subTest(reader=reader):
                scope = self.reader(reader)
                self.assertEqual(4 * MIB, scope["MAX_FILE"])
                self.assertEqual(8 * MIB, scope["MAX_TOTAL"])
                evidence = scope["Evidence"]()
                with self.assertRaises(AssertionError):
                    evidence.read(self.descriptor, "too-large.private", "too-large", limit=4 * MIB)
                self.assertEqual(0, evidence.total)
                raw = evidence.read(self.descriptor, "at-limit.private", "at-limit", limit=4 * MIB)
                self.assertEqual(len(raw), 4 * MIB)
                self.assertEqual(digest(raw), evidence.members["at-limit"]["sha256"])
                evidence.read(self.descriptor, "at-limit.private", "second-member", limit=4 * MIB)
                with self.assertRaises(AssertionError):
                    evidence.read(self.descriptor, "at-limit.private", "third-member", limit=4 * MIB)

    def test_actual_source_reader_keeps_its_type_uid_link_and_source_cap_guards(self):
        self.file("oversized.source", 128 * MIB + 1)
        self.file("linked.source", 8)
        self.file("foreign.source", 8)
        os.link(self.root / "linked.source", self.root / "other-link.source")
        (self.root / "alias.source").symlink_to("foreign.source")
        (self.root / "directory.source").mkdir()
        inspect = self.reader(CURRENT_READER)["inspect"]
        foreign_inspect = self.reader(CURRENT_READER, projected_uid=1001)["inspect"]
        for source, call in (
            ("oversized.source", inspect),
            ("linked.source", inspect),
            ("alias.source", inspect),
            ("directory.source", inspect),
            ("foreign.source", foreign_inspect),
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(RuntimeError, "^beforeimage_wrong_file_owner_type_or_bound$"):
                    call(self.descriptor, source, fingerprint=hashlib.sha256())
