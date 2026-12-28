"""Verify the exact files and commands of the Linux terminal evidence collector."""
import io
import shlex
import sys
import tarfile
import unittest
import uuid
from dataclasses import replace
from pathlib import Path

if sys.platform != "linux":
    raise unittest.SkipTest("The terminal guest collector requires Linux")

from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_update_receipts as updates
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_tui_recipe import ARCHIVE, PACK, Guest, document, same, sha


class UploadTest(unittest.TestCase):
    def setUp(self):
        boot, token, correlation, deployment = (str(uuid.UUID(int=i, version=4)) for i in range(1, 5))
        self.guest = Guest("a" * 40, "ubuntu", "deb", deployment, boot, 2331, {}, correlation,
                           "b" * 64, {"update": token}, {}, Path(collector.__file__).read_bytes())
        self.token = token
        self.plan = collector.issue_plan(
            family="deb", kind="update-mouse", boot=boot, token=token, source_sha=self.guest.source,
            manifest_sha256="c" * 64, names=updates.inventory("mouse"),
            update=dict(correlationId=correlation, sourceFingerprint="d" * 64, targetSha256=self.guest.target),
        )
        self.seal = dict(state="sealed", token=token, boot=boot, planSha256=sha(self.plan),
                         archiveSha256="e" * 64, sourceIdentitiesSha256="f" * 64, rawBytes=745, bytes=264,
                         members=len(updates.inventory("mouse")))

    def test_only_exact_package_files_can_be_transferred(self):
        files = {"base/build.deb": b"old", "target/build.deb": b"candidate"}
        checks = upload.hashes(files)
        raw = io.BytesIO()
        upload.tar_stream(raw, files, checks)
        with tarfile.open(fileobj=io.BytesIO(raw.getvalue()), mode="r:") as entries:
            self.assertEqual(entries.getnames(), sorted(checks))
            for item in entries:
                self.assertEqual(item.mode, 0o444)
                self.assertTrue(item.isfile())
                self.assertEqual(entries.extractfile(item).read(), files[item.name])
        report = "".join(f"{h}  ./{key}\n" for key, h in sorted(checks.items())).encode()
        upload.uploaded(report, checks)
        for changed in (report[:-1], report + b"extra", report.replace(b"  ./", b" ")):
            with self.assertRaises(ValueError):
                upload.uploaded(changed, checks)
        untouched = io.BytesIO()
        with self.assertRaises(ValueError):
            upload.tar_stream(untouched, {**files, "base/build.deb": b"changed"}, checks)
        self.assertEqual(untouched.getvalue(), b"")

    def test_no_alternate_target_or_untrusted_file_names(self):
        for name in ("/root/a", "", ".", "..", "a/../b", "/a", "a//b", "a/./b", "a\\b", "-x;", "a\nb",
                     "a\0b", "$HOME", "a" * 101):
            with self.subTest(name=name), self.assertRaises(ValueError):
                upload.hashes({name: b"content"})
        checks = upload.hashes({"a": b"x"})
        for value in ("/tmp", PACK + "/", "/opt/tui-collect-", self.token, PACK + ";", PACK + "\n",
                      "/opt/tui-collect-" + self.token + "/other"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                upload.upload(value, checks)
        script = upload.upload(PACK, checks)
        self.assertIn(f"test ! -e {PACK} && test ! -L {PACK} || exit 96", script)
        self.assertIn("--no-same-owner --no-same-permissions", script)
        self.assertTrue(script.endswith(upload.lock_command(PACK, checks, report=True)))
        for checks in ({}, {"a": "abcd"}, {"a": "Z" * 64}, {"a;": "b" * 64}):
            with self.assertRaises(ValueError):
                upload.lock_command(PACK, checks)

    def test_seal_limits_and_correlations_are_exact(self):
        def confirm(info):
            return upload.checked_seal(self.guest, self.token, self.plan, collector.canonical(info) + b"\n",
                                       max_bytes=8 << 20, max_raw=14 << 20)

        self.assertEqual(self.seal, confirm(self.seal))
        for key, value in (("token", self.guest.boot), ("boot", self.token), ("state", "collected"),
                           ("planSha256", "d" * 64), ("archiveSha256", ""), ("sourceIdentitiesSha256", "x" * 64),
                           ("rawBytes", (14 << 20) + 1), ("bytes", (8 << 20) + 1), ("rawBytes", True),
                           ("bytes", 0), ("members", True), ("members", self.seal["members"] - 1), ("extra", 0)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                confirm({**self.seal, key: value})
        for altered in (replace(self.guest, family="rpm"), replace(self.guest, boot=self.guest.deployment),
                        replace(self.guest, collector=b"changed"), replace(self.guest, tokens={}),
                        replace(self.guest, source="e" * 40)):
            with self.assertRaises(ValueError):
                upload.collector_files(altered, self.plan)
        self.assertFalse(same(1, True))
        for raw in (b'{"v":1,"v":2}', b'{"a":{"v":1,"v":2}}', b'{"x":Infinity}', b'[]'):
            with self.assertRaises(ValueError):
                document(raw)

    def test_collect_binds_the_same_token_and_seal(self):
        files = upload.collector_files(self.guest, self.plan)
        self.assertEqual(files, {ARCHIVE: self.guest.collector, "plan.json": self.plan})
        root = upload.collector_root(self.token)
        prefix = upload.lock_command(root, upload.hashes(files)) + "\n"
        for action in ("seal", "status", "collect"):
            is_collect = action == "collect"
            cmd = upload.collector_body(self.guest, self.token, self.plan, action, self.seal if is_collect else None)
            self.assertTrue(cmd.startswith(prefix))
            args = shlex.split(cmd[len(prefix):])
            self.assertEqual(args[:4], ["/usr/bin/python3", "-IB", root + "/" + ARCHIVE, action])
            self.assertEqual(args[args.index("--boot") + 1], self.guest.boot)
            self.assertEqual(args[args.index("--plan-sha256") + 1], sha(self.plan))
            self.assertEqual(args[args.index("--token") + 1], self.token)
            self.assertEqual("--archive-sha256" in args, is_collect)
            if is_collect:
                self.assertEqual(args[-1], self.seal["archiveSha256"])
            with self.assertRaises(ValueError):
                upload.collector_body(self.guest, self.token, self.plan, action, None if is_collect else self.seal)
        for key in ("token", "planSha256", "archiveSha256", "boot", "state"):
            with self.assertRaises(ValueError):
                upload.collector_body(self.guest, self.token, self.plan, "collect", {**self.seal, key: ""})
