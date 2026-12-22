"""The expected tree comes from the qualified source, never just the staged copy."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from agent_tools import linux_acceptance_stage as stage


def digest(data):
    return hashlib.sha256(data).hexdigest()


class LinuxStageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.repo, self.job = self.home / "source", self.home / "fixture"
        self.staged = self.job / "default/source"
        self.repo.mkdir()
        self.staged.mkdir(parents=True)
        self.inputs = {"DesktopTray.kt": b"changed", "LinuxTrayHost.kt": b"added"}
        self.hashes = {k: digest(v) for k, v in self.inputs.items()}
        for k, v in self.inputs.items():
            for folder in (self.repo, self.staged):
                (folder / k).write_bytes(v)

    def test_skipped_patch_is_not_a_verified_tree(self):
        (self.staged / "DesktopTray.kt").write_bytes(b"old")
        with self.assertRaisesRegex(ValueError, "DesktopTray.kt"):
            stage.verify_copy(self.repo, self.staged, self.hashes)
        # An internally consistent digest of the wrong staged tree must also fail.
        with self.assertRaisesRegex(ValueError, "DesktopTray.kt"):
            stage.verify_copy(self.repo, self.staged, dict(self.hashes, **{"DesktopTray.kt": digest(b"old")}))
        (self.staged / "DesktopTray.kt").write_bytes(b"changed")
        stage.verify_copy(self.repo, self.staged, self.hashes)

    def snapshot(self):
        files = [dict(path=k, sha256=self.hashes[k], sizeBytes=len(v), mode=0o644)
                 for k, v in sorted(self.inputs.items())]
        return dict(schemaVersion=1, sourceHead="a" * 40, files=files, canonicalVersion="2.3.13",
                    sourceFingerprint=digest(stage.canonical(files)))

    def test_verify_source_blobs_and_names_against_git(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", self.repo, *args], stderr=subprocess.PIPE)
        for name in self.inputs:
            (self.repo / name).chmod(0o644)
        git("init", "-q")
        git("add", "--", *self.inputs)
        git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
            "commit", "-qm", "fixture")
        head = git("rev-parse", "HEAD").decode().strip()
        snapshot = self.snapshot()
        snapshot["sourceHead"] = head
        entries = stage.source_table(snapshot, head)
        self.assertEqual(self.hashes, stage.verify_git_tree(self.repo, head, entries))
        with self.assertRaisesRegex(ValueError, "inventory"):
            stage.verify_git_tree(self.repo, head, {})
        entries["DesktopTray.kt"]["sha256"] = digest(b"stale")
        with self.assertRaisesRegex(ValueError, "differs from Git"):
            stage.verify_git_tree(self.repo, head, entries)
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            stage.source_table(snapshot, head)

    def test_refuse_alias_names_duplicates_and_special_files(self):
        for path in ("../one", "/abs", "a//b", "a/.", "x\\b", "a/../b", ".git/HEAD", "a\nb"):
            with self.assertRaises(ValueError):
                stage.path_name(path)
        for source in (b'{"a":1,"a":1}', b'{"k":NaN}', b'[]'):
            with self.assertRaises(ValueError):
                stage.decode(source)
        alias = self.home / "alias"
        first = self.repo / "DesktopTray.kt"
        for create in (lambda: alias.symlink_to(first), lambda: alias.hardlink_to(first), lambda: os.mkfifo(alias)):
            create()
            with self.assertRaises(ValueError):
                stage.inspect_file(alias)
            alias.unlink()

    def test_two_packages_exact_tree_and_streamed_inventory(self):
        root = self.job / "default"
        snapshot = self.snapshot()
        frozen = dict(build=dict(sourceSha=snapshot["sourceHead"]), fingerprint=snapshot["sourceFingerprint"],
                      files={}, runtimeSha256="b" * 64, families={"deb": {}})
        request = dict(family="deb", sourceSha=snapshot["sourceHead"], runtimeSha256="b" * 64)
        for key in ("target", "base"):
            data = key.encode()
            name = "vpn-control_" + key + ".deb"
            out = root / "packages" / key / name
            out.parent.mkdir(parents=True)
            out.write_bytes(data)
            request[key + "Sha256"] = digest(data)
            frozen["families"]["deb"][key] = dict(name=name, sha256=digest(data))
        (root / "snapshot.json").write_text(json.dumps(snapshot))
        (root / "fixture-receipt.json").write_bytes(b"{}")
        frozen["files"] = {p.relative_to(self.job).as_posix(): digest(p.read_bytes())
                           for p in root.rglob("*") if p.is_file()}

        def select():
            return stage.stage_files(self.repo, self.job, frozen, request, tuple(self.inputs))

        files = select()
        output = io.BytesIO()
        seal = stage.write_archive(output, files, request)
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            data = {}
            for entry in archive:
                self.assertTrue(entry.isfile())
                self.assertEqual(entry.mode, 0o444)
                self.assertNotIn(entry.name, data)
                data[entry.name] = archive.extractfile(entry).read()
        manifest = data.pop("stage-manifest.json")
        self.assertEqual(digest(manifest), seal)
        self.assertEqual(set(data), set(files) | {"request.json"})
        self.assertEqual(json.loads(manifest)["files"], {k: digest(v) for k, v in data.items()})
        self.assertEqual(stage.decode(data["request.json"]), request)
        request["targetSha256"] = request["baseSha256"]
        with self.assertRaisesRegex(ValueError, "package identity"):
            select()
        request["targetSha256"] = digest(b"target")
        out.write_bytes(b"replaced")
        with self.assertRaisesRegex(ValueError, "Changed Linux fixture"):
            select()
        with self.assertRaisesRegex(ValueError, "during transfer"):
            stage.write_archive(io.BytesIO(), files, request)


if __name__ == "__main__":
    unittest.main()
