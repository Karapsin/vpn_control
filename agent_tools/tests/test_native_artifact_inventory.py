"""Replay the failing artifact mirror's inventory and closing check on owned files.

The retained 2208c326 mirror contributes lines 17–32 and 69 unmodified.
The only wrapper gives its closing statement a name. No storage or VM access.
"""
import copy
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import unittest

from agent_tools import native_artifact_registry as registry


@unittest.skipUnless(os.name == "posix", "the mirror uses POSIX nofollow reads")
class ArtifactInventoryTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.path = root / "package.msi"
        self.path.write_bytes(b"fixture")
        os.utime(self.path, ns=(1, self.path.stat().st_mtime_ns))
        scope = dict(SOURCE=root, Path=Path, hashlib=hashlib, os=os, stat=stat)
        fixtures = Path(__file__).parent / "fixtures" / "native_artifact_inventory"
        for name, digest in (
            ("inventory.before.source", "0a9771db708ce6caf9ae7496ed0a70a1165e4e324a8a9459a2ad70d6b9432101"),
            ("verify.after.source", "2b6485ae5e5bf28343c314b891971bce6cd09bc1acf60cb1ef6c818541beaf07"),
        ):
            raw = (fixtures / name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            exec(compile(raw, name, "exec"), scope)
            if name == "inventory.before.source":
                self.before = scope["verify"]
        self.verify = scope["verify"]
        self.manifest = scope["inventory"]()

    def test_read_access_keeps_identity_and_original_copy_timestamps(self):
        # On noatime volumes supply an earlier observation for the same file.
        row = self.manifest["files"][0]
        if row["atimeNs"] == self.path.stat().st_atime_ns:
            row["atimeNs"] -= 1
        saved = copy.deepcopy(self.manifest)
        with self.assertRaises(AssertionError):
            self.before(self.manifest)
        self.verify(self.manifest)
        self.assertEqual(self.manifest, saved)
        self.assertEqual(registry._stream_local_bytes(self.path), (row["bytes"], row["sha256"]))

    def test_only_access_time_is_observational(self):
        for group in ("files", "directories"):
            observation = copy.deepcopy(self.manifest)
            observation[group][0]["atimeNs"] += 1
            self.verify(observation)
            for field in ("path", "mode", *range(9), *(("bytes", "sha256") if group == "files" else ())):
                with self.subTest(group=group, field=field):
                    changed = copy.deepcopy(self.manifest)
                    row = changed[group][0]
                    if isinstance(field, int):
                        row["generation"][field] += 1
                    else:
                        row[field] = None
                    with self.assertRaisesRegex(AssertionError, "source inventory changed"):
                        self.verify(changed)

    def test_replacement_with_matching_digest_and_mtime_still_refused(self):
        original = self.path.stat()
        replacement = self.path.with_suffix(".replacement")
        replacement.write_bytes(self.path.read_bytes())
        os.utime(replacement, ns=(original.st_atime_ns, original.st_mtime_ns))
        replacement.replace(self.path)
        self.assertNotEqual(original.st_ino, self.path.stat().st_ino)
        with self.assertRaisesRegex(AssertionError, "source inventory changed"):
            self.verify(self.manifest)
