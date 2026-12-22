"""Host-side checks for the static guest's exact, uncompressed transfer format."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import tarfile
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from agent_tools import linux_acceptance_evidence as capture
from scripts.integration import linux_acceptance_common as common
from scripts.integration import linux_acceptance_transfer as wire


def sha(payload):
    return hashlib.sha256(payload).hexdigest()


def validate(result, request, phase):
    if result["status"] == "passed" and set(result["observations"]) != {"journalSha256", "checked"}:
        raise ValueError("Unknown scenario observations")
    return result


def member(name, payload):
    return wire.header(name, len(payload), 0o600) + payload + bytes(-len(payload) % 512)


def archive_bytes(*members):
    data = b"".join(members)
    return data + bytes(wire.ending(len(data)))


class LinuxEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.archive = self.root / "capture.tar"
        self.output = self.root / "new"
        self.req = dict(
            schemaVersion=1, caseId="O02", bootId=str(uuid.uuid4()), correlationId=str(uuid.uuid4())
        )
        self.files = {"journal.jsonl": b'{"event":"closed"}\n', "op/stream": b"independent\0bytes"}
        self.result = dict(
            self.req,
            phase="run",
            status="passed",
            observedBootId=self.req["bootId"],
            observations=dict(checked=True, journalSha256=sha(self.files["journal.jsonl"])),
            evidenceSha256=sha(common.canonical({k: sha(v) for k, v in self.files.items()})),
        )

    def frame(self, result=None):
        values = {
            **self.files,
            "result.json": common.canonical(self.result if result is None else result) + b"\n",
        }
        return archive_bytes(*(member(k, v) for k, v in values.items()))

    def save(self, blob):
        self.archive.write_bytes(blob)
        self.archive.chmod(0o600)

    def read(self, validator=validate, output=None, phase="run"):
        return capture.capture(self.archive, output or self.output, self.req, phase, validator)

    def rejects(self, blob):
        self.save(blob)
        destination = self.root / str(uuid.uuid4())
        with self.assertRaises(ValueError):
            self.read(output=destination)
        self.assertEqual(self.archive.read_bytes(), blob)
        return destination

    def test_guest_wire_preserves_bytes_unicode_linux_names_and_privacy(self):
        guest = self.root / "guest"
        guest.mkdir(mode=0o700)
        paths = ["A", "a", "café", "cafe\u0301", "name: with spaces.", "x/Ω" + "🌍" * 60, "x.txt"]
        for name in paths:
            path = guest / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            path.write_bytes(name.encode())
            path.chmod(0o600)
        journal = guest / "journal.jsonl"
        journal.write_bytes(self.files[journal.name])
        journal.chmod(0o600)
        self.req["bootId"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        original = common.write_result(guest, self.req, "run", "passed", self.result["observations"])
        source = os.open(guest, wire.DIRECTORY)
        try:
            stream = io.BytesIO()
            _, size = wire.inventory(source, os.getuid(), export=stream)
        finally:
            os.close(source)
        stream.write(bytes(wire.ending(size)))
        self.save(stream.getvalue())
        self.assertEqual(self.read(), original)
        for path in (self.output, *self.output.rglob("*")):
            meta = path.lstat()
            self.assertEqual(stat.S_IMODE(meta.st_mode), 0o700 if path.is_dir() else 0o600)
            if not path.is_dir():
                self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
                self.assertEqual((guest / path.relative_to(self.output)).read_bytes(), path.read_bytes())
        with self.assertRaises(ValueError):
            self.read()

    def test_unknown_truncated_and_missing_receipt_retain_originals(self):
        unknown = dict(self.result, status="unknown", observations={})
        body = self.frame()
        for blob in (
            body[:-1],
            body[:-512],
            body[:650],
            archive_bytes(member("journal.jsonl", b"raw")),
            self.frame(unknown),
            body + body,
            body + bytes(10240),
            body[:-1] + b"x",
        ):
            with self.subTest(length=len(blob)):
                output = self.rejects(blob)
                self.assertTrue((output / "journal.jsonl").exists())
        self.rejects(archive_bytes())

    def test_paths_aliases_private_inputs_and_duplicates(self):
        for name in (
            "/absolute",
            "../escape",
            "dir/../escape",
            "dir/./file",
            "./file",
            "dir//file",
            "dir/",
            "a\\b",
            "nul\0suffix",
            "x\ny",
            "x\x7f",
            ".runtime/data",
            ".git/HEAD",
            ".rag_index/path",
            "prefix/traffic.key",
            "private-fixture-auth/credential",
            "a/" * 32 + "leaf",
            "z" * 256,
            "x/" + "ø" * 256,
        ):
            with self.subTest(name=name):
                path = self.rejects(archive_bytes(member(name, b"malformed")))
                self.assertFalse(list(path.rglob("*")))
        original = member("a", b"original")
        duplicate = self.rejects(archive_bytes(original, member("a", b"rewritten")))
        self.assertEqual((duplicate / "a").read_bytes(), b"original")
        self.rejects(archive_bytes(original, member("a/file", b"private")))
        self.assertFalse((self.root / "escape").exists())

    def test_nonregular_modes_links_extensions_checksum_and_padding(self):
        for kind in (
            tarfile.DIRTYPE,
            tarfile.SYMTYPE,
            tarfile.LNKTYPE,
            tarfile.FIFOTYPE,
            tarfile.GNUTYPE_SPARSE,
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.CHRTYPE,
            tarfile.BLKTYPE,
        ):
            fake = tarfile.TarInfo("entry")
            fake.type = kind
            fake.mode = 0o600
            fake.linkname = "bad"
            with self.subTest(kind=kind):
                path = self.rejects(archive_bytes(fake.tobuf(tarfile.GNU_FORMAT)))
                self.assertFalse((path / "entry").exists())
        for header in (
            wire.header("entry", 0, 0o644),
            wire.header("entry", 0, 0o4600),
            b"!" + wire.header("entry", 0, 0o600)[1:],
        ):
            path = self.rejects(archive_bytes(header))
            self.assertFalse((path / "entry").exists())
        bad = member("long" * 30, b"test")
        self.rejects(archive_bytes(bad[:-1] + b"!"))
        self.rejects(archive_bytes(bad[:512] + b"y" + bad[513:]))

    def test_limits_before_large_allocations(self):
        self.rejects(archive_bytes(wire.header("oversized", wire.RAW_LIMIT + 1, 0o600)))
        self.rejects(archive_bytes(wire.header("result.json", wire.METADATA + 1, 0o600)))
        with patch.object(wire, "RAW_LIMIT", 4):
            path = self.rejects(archive_bytes(member("a", b"1234"), member("b", b"5")))
            self.assertFalse((path / "b").exists())
        with patch.object(wire, "MAX_ENTRIES", 1):
            self.rejects(archive_bytes(member("one/two", b"")))
        with patch.object(capture, "FRAMING_LIMIT", 64):
            self.rejects(self.frame())
        with self.archive.open("wb") as stream:
            stream.truncate(wire.RAW_LIMIT + capture.FRAMING_LIMIT + 1)
        with self.assertRaises(ValueError):
            self.read()

    def test_closed_receipt_binding_and_independent_hashes(self):
        for altered in (
            dict(unknown=True),
            dict(schemaVersion=True),
            dict(caseId="O03"),
            dict(phase="after-reboot"),
            dict(observedBootId=str(uuid.uuid4())),
            dict(evidenceSha256="0" * 64),
            dict(observations=dict(self.result["observations"], extra=1)),
            dict(observations=dict(self.result["observations"], journalSha256="0" * 64)),
        ):
            with self.subTest(field=list(altered)):
                self.rejects(self.frame(dict(self.result, **altered)))
        encoded = common.canonical(self.result)
        self.rejects(
            archive_bytes(
                *(member(k, v) for k, v in self.files.items()),
                member("result.json", b'{"status":"failed",' + encoded[1:]),
            )
        )
        self.save(self.frame())
        with self.assertRaises(ValueError):
            self.read(lambda result, *_: dict(result, status="unknown"))

    def test_terminal_failure_and_before_reboot_can_be_collected(self):
        failed = dict(self.result, status="failed", observations={})
        self.save(self.frame(failed))
        self.assertEqual(self.read(), failed)
        pending = dict(self.result, status="reboot_required", phase="before-reboot")
        self.save(self.frame(pending))
        self.assertEqual(self.read(output=self.root / "pre", phase="before-reboot"), pending)

    def test_private_inputs_and_existing_outputs(self):
        self.save(self.frame())
        self.archive.chmod(0o644)
        with self.assertRaises(ValueError):
            self.read()
        self.archive.chmod(0o600)
        (self.root / "alias").hardlink_to(self.archive)
        with self.assertRaises(ValueError):
            self.read()
        (self.root / "alias").unlink()
        other = self.root / "other"
        other.mkdir(mode=0o700)
        self.output.symlink_to(other)
        with self.assertRaises(ValueError):
            self.read()
        self.assertFalse(list(other.iterdir()))
        other.chmod(0o755)
        with self.assertRaises(ValueError):
            self.read(output=other / "new")

    def test_identical_tree_swapped_during_validation_is_refused(self):
        self.save(self.frame())
        for name in ("nested", "root", "parent"):
            with self.subTest(name=name):
                parent = self.root / name
                parent.mkdir(mode=0o700)
                output = parent / "evidence"

                def swap(result, *_):
                    target = {"nested": output / "op", "root": output, "parent": parent}[name]
                    old = target.with_name("previous-" + name)
                    target.rename(old)
                    shutil.copytree(old, target)
                    return result

                with self.assertRaises(ValueError):
                    self.read(swap, output)
                self.assertEqual((output / "op/stream").read_bytes(), self.files["op/stream"])

    def test_receipt_and_archive_replacements_are_detected(self):
        self.save(self.frame())
        for name in ("archive", "receipt"):
            output = self.root / name

            def swap(result, *_):
                path = self.archive if name == "archive" else output / "result.json"
                previous = path.with_suffix(".old")
                path.rename(previous)
                shutil.copy2(previous, path)
                return result

            with self.assertRaises(ValueError):
                self.read(swap, output)


if __name__ == "__main__":
    unittest.main()
