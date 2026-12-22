"""Descriptor and deterministic stream tests using only a temporary guest tree."""
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid


if sys.platform == "linux":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from agent_tools import linux_acceptance_stage as host
    from scripts.integration import linux_acceptance_transfer as guest


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.GNU_FORMAT) as tar:
        for name, contents, kind in files:
            item = tarfile.TarInfo(name)
            item.mode = 0o444
            item.size = len(contents)
            item.type = kind
            tar.addfile(item, io.BytesIO(contents))
    return out.getvalue()


@unittest.skipUnless(sys.platform == "linux", "Linux descriptor transport")
class Transfer(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.fd = os.open(self.home, guest.DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.uid = os.getuid()
        self.settings = patch.multiple(guest, ROOT=self.uid, anchor=self.anchor)
        self.settings.start()
        self.addCleanup(self.settings.stop)
        self.boot = str(uuid.uuid4())
        self.run = str(uuid.uuid4())
        self.root = self.home / self.run
        self.phase = self.home / "acceptance" / self.run / "run"
        self.request = dict(bootId=self.boot, correlationId=self.run)
        self.names = {"source/example.py": b"pass", "fixture/packages/target/alpha.deb": b"test" * 800,
                      "source/nested/" + "é" * 75: b"bytes"}
        self.key, self.raw = self.make(self.names)

    @contextmanager
    def anchor(self, path, uid):
        self.assertEqual((path, uid), (self.home, self.uid))
        yield self.fd

    def make(self, files):
        target = io.BytesIO()
        selected = {name: (contents, digest(contents)) for name, contents in files.items()}
        value = host.write_archive(target, selected, self.request)
        return value, target.getvalue()

    def create(self):
        guest.stage(self.fd, self.run, self.key, io.BytesIO(self.raw), self.boot)

    def test_directory_opened_before_children_exist_gets_a_fresh_cursor(self):
        # On Btrfs a directory handle can retain the end index from open.
        original = os.scandir
        empty = self.home / "empty"
        empty.mkdir()

        def scan(fd):
            return original(empty if fd == self.fd else fd)

        with patch.object(os, "scandir", side_effect=scan):
            self.assertEqual(guest.entries(self.fd), ["empty"])

    def test_host_stream_has_exact_contents_permissions_and_one_retirement(self):
        self.create()
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o755)
        for name, data in self.names.items():
            path = self.root / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        self.assertEqual(digest((self.root / guest.MANIFEST).read_bytes()), self.key)
        with self.assertRaises(ValueError):
            self.create()
        with self.assertRaises(ValueError):
            guest.retire(self.fd, self.run, "0" * 64)
        self.assertTrue(self.root.exists())
        guest.retire(self.fd, self.run, self.key)
        self.assertFalse(self.root.exists())
        with self.assertRaises(FileExistsError):
            self.create()
        with self.assertRaises(OSError):
            guest.retire(self.fd, self.run, self.key)

    def test_no_published_stage_on_corrupt_manifest_or_wrong_identity(self):
        for index in range(3):
            run = str(uuid.uuid4())
            key, raw = self.make(self.names)
            with self.subTest(index=index), self.assertRaises(ValueError):
                guest.stage(self.fd, self.run if index != 2 else run,
                            "0" * 64 if index == 0 else key, io.BytesIO(raw),
                            self.boot if index != 1 else str(uuid.uuid4()))
            self.assertFalse(self.root.exists())
            self.assertFalse((self.home / run).exists())
            self.run = str(uuid.uuid4())
            self.request["correlationId"] = self.run
            self.root = self.home / self.run

    def test_corrupt_file_truncation_concat_and_zero_padding(self):
        changed = self.raw.replace(b"testtesttest", b"Xesttesttest", 1)
        self.assertNotEqual(changed, self.raw)
        variants = (changed, b"", self.raw[:500], self.raw[:1664], self.raw[:-512],
                    self.raw[:-1] + b"x", self.raw + bytes(512), self.raw * 2)
        for index, data in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.unpack(data, self.key)

    def unpack(self, data, key):
        with tempfile.TemporaryDirectory(dir=self.home) as tmp:
            fd = os.open(tmp, guest.DIRECTORY)
            try:
                guest.unpack(fd, io.BytesIO(data), key)
            finally:
                os.close(fd)

    def test_reject_links_duplicates_traversal_and_unexpected_paths(self):
        request = json.dumps(self.request).encode()
        files = {"request.json": digest(request), "source/input": digest(b"a")}
        data = json.dumps(dict(schemaVersion=1, files=files)).encode()
        manifest = (guest.MANIFEST, data, tarfile.REGTYPE)
        req = ("request.json", request, tarfile.REGTYPE)
        member = ("source/input", b"a", tarfile.REGTYPE)
        for replacement in [(member, member), (req, member), (("source/input", b"", tarfile.SYMTYPE),),
                            (("source/input", b"", tarfile.LNKTYPE),), (("../escape", b"a", tarfile.REGTYPE),)]:
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                self.unpack(archive([manifest, req, *replacement]), digest(data))
        for name in ("../escape", "/escape", "source/../escape", "source//x", "source/.", "source/x\\y",
                     "source/x\n", "other/file", "source/.git/x", "source/" + "a" * 256):
            doc = json.dumps({"schemaVersion": 1, "files": {"request.json": digest(request), name: digest(b"a")}}).encode()
            with self.subTest(name=name), self.assertRaises(ValueError):
                guest.manifest(doc, digest(doc))
        with self.assertRaises(ValueError):
            guest.decode(b'{"a":1,"a":2}')
        self.assertFalse((self.home / "escape").exists())

    def test_bounded_stage_size(self):
        for change in (dict(FILE_LIMIT=128), dict(METADATA=12), dict(STAGE_LIMIT=3200)):
            with self.subTest(change=change), patch.multiple(guest, **change), self.assertRaises(ValueError):
                self.unpack(self.raw, self.key)

    def test_superseded_regular_file_preserving_content_refuses_retirement(self):
        self.create()
        path = self.root / "source/example.py"
        other = self.home / "alias"
        other.write_bytes(path.read_bytes())
        other.chmod(0o444)
        other.replace(path)
        with self.assertRaises(ValueError):
            guest.retire(self.fd, self.run, self.key)
        self.assertTrue((self.root / "fixture/packages/target/alpha.deb").exists())

    def test_unexpected_file_or_hardlink_blocks_retirement(self):
        self.create()
        extra = self.root / "unexpected"
        extra.write_bytes(b"changed")
        extra.chmod(0o444)
        with self.assertRaises(ValueError):
            guest.retire(self.fd, self.run, self.key)
        extra.unlink()
        os.link(self.root / "request.json", self.home / "hardlink")
        with self.assertRaises(ValueError):
            guest.retire(self.fd, self.run, self.key)
        self.assertTrue(self.root.exists())

    def status(self):
        return guest.evidence(self.home, self.uid, self.run, "run")

    def collect(self):
        output = io.BytesIO()
        self.assertIsNone(guest.evidence(self.home, self.uid, self.run, "run", output))
        return output.getvalue()

    def populate(self):
        for path in (self.home / "acceptance", self.phase.parent, self.phase):
            path.mkdir(mode=0o700)
        self.file = self.phase / "intent.json"

    def test_status_availability_empty_phase_and_nonterminal_raw_evidence(self):
        self.assertEqual(self.status(), "absent")
        with self.assertRaises(ValueError):
            self.collect()
        self.populate()
        self.assertEqual(self.status(), "available")
        self.assertEqual(self.collect(), bytes(tarfile.RECORDSIZE))
        self.file.write_bytes(b"incomplete")
        self.file.chmod(0o600)
        nested = self.phase / "private"
        nested.mkdir(mode=0o700)
        log = nested / ("é" * 73)
        log.write_bytes(b"raw")
        log.chmod(0o400)
        self.assertEqual(self.status(), "available")
        output = self.collect()
        self.assertEqual(output, self.collect())
        with tarfile.open(fileobj=io.BytesIO(output)) as tar:
            self.assertEqual(tar.getnames(), ["intent.json", "private/" + log.name])
            for item in tar:
                self.assertEqual((item.mode, item.mtime, item.uid, item.gid), (0o600, 0, 0, 0))
                self.assertTrue(item.isreg())
                self.assertEqual(tar.extractfile(item).read(), (self.phase / item.name).read_bytes())
        marker = self.phase / "result.json"
        marker.write_bytes(b"raw presence only")
        marker.chmod(0o600)
        self.assertEqual(self.status(), "ready")

    def test_aliases_special_files_and_mounts_refused(self):
        self.populate()
        self.file.write_bytes(b"a")
        self.file.chmod(0o600)
        bad = self.phase / "result.json"
        for creator in (lambda: os.link(self.file, bad), lambda: bad.symlink_to(self.file),
                        lambda: os.mkfifo(bad, 0o600)):
            creator()
            with self.assertRaises(ValueError):
                self.collect()
            with self.assertRaises(ValueError):
                self.status()
            bad.unlink()
        with patch.object(guest, "mount", side_effect=[1, 2]), self.assertRaises(ValueError):
            self.collect()
        self.file.chmod(0o644)
        with self.assertRaises(ValueError):
            self.collect()

    def test_size_and_count_limits_before_output(self):
        self.populate()
        self.file.write_bytes(b"abcd")
        self.file.chmod(0o600)
        for change in (dict(RAW_LIMIT=3), dict(MAX_ENTRIES=0)):
            target = io.BytesIO()
            with patch.multiple(guest, **change), self.assertRaises(ValueError):
                guest.evidence(self.home, self.uid, self.run, "run", target)
            self.assertFalse(target.getvalue())

    def test_replaced_after_read_or_between_passes(self):
        self.populate()
        self.file.write_bytes(b"original")
        self.file.chmod(0o600)
        original = guest.transfer
        for at in (1, 2):
            calls = 0

            def swap(*args):
                nonlocal calls
                calls += 1
                result = original(*args)
                if calls == at:
                    replacement = self.home / "new"
                    replacement.write_bytes(self.file.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(self.file)
                return result

            with patch.object(guest, "transfer", side_effect=swap), self.assertRaises(ValueError):
                self.collect()

    def test_export_rechecks_generation_before_emitting_superseded_bytes(self):
        self.populate()
        self.file.write_bytes(b"original")
        self.file.chmod(0o600)
        inspect = guest.inventory

        def substitute(*args, **kwargs):
            records = inspect(*args, **kwargs)
            if "export" not in kwargs:
                renamed = self.home / "replacement"
                renamed.write_bytes(b"replaced")
                renamed.chmod(0o600)
                renamed.replace(self.file)
            return records

        target = io.BytesIO()
        with patch.object(guest, "inventory", side_effect=substitute), self.assertRaises(ValueError):
            guest.evidence(self.home, self.uid, self.run, "run", target)
        self.assertFalse(target.getvalue())

    def test_receipt_and_stage_identity_cannot_be_reused(self):
        self.create()
        seal = self.home / ("." + self.run + ".seal")
        self.assertEqual(stat.S_IMODE(seal.stat().st_mode), 0o400)
        replaced = self.home / "new-stage"
        replaced.mkdir(mode=0o755)
        for child in self.root.iterdir():
            child.rename(replaced / child.name)
        self.root.rmdir()
        replaced.rename(self.root)
        with self.assertRaises(ValueError):
            guest.retire(self.fd, self.run, self.key)
        self.assertTrue(self.root.exists())

    def test_preserve_existing_empty_target_on_publication(self):
        self.root.mkdir(mode=0o755)
        before = self.root.stat()
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual(before.st_ino, self.root.stat().st_ino)

    def test_private_auth_material_never_enters_the_evidence_stream(self):
        self.populate()
        for name in ("private-fixture-auth", "traffic.key", "xauth", "fixture-key.pem"):
            path = self.phase / name
            path.touch(mode=0o600)
            with self.assertRaises(ValueError):
                self.collect()
            path.unlink()

    def test_phase_substitution_and_bad_cli_identifiers(self):
        self.populate()
        self.phase.rmdir()
        self.phase.symlink_to(self.home)
        with self.assertRaises(ValueError):
            self.status()
        for run in ("../bad", "0" * 32, self.run.upper(), str(uuid.uuid1())):
            with self.assertRaises(ValueError):
                guest.valid_id(run)


if __name__ == "__main__":
    unittest.main()
