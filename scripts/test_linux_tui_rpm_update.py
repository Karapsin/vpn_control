"""Offline Fedora TUI update admission and replacement checks."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The TUI installer uses Linux terminal controls")

if __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import linux_tui_install as installer
from prepare_desktop_update_fixture import package_asset, version_build
from rpm_public_update import verify_rpm_bundle_base


class FedoraUpdate(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name).resolve()
        self.stage = root / "fedora-update"
        self.enterContext(patch.object(installer, "STAGE", root))
        self.enterContext(patch.object(installer, "JOBS", root / "jobs"))
        self.ws = Mock(state=root / "state", env={"JAVA_TOOL_OPTIONS": ""})
        self.args = SimpleNamespace(update_stage=self.stage, target_version="2.4.0")
        self.source = dict(sourceSha="a" * 40, sourceFingerprint="b" * 64)
        derived = dict(scope="rpm-only", sourceSha=self.source["sourceSha"], derivedFromSha256="c" * 64,
                       derivedFromArtifactId="sha256-" + "c" * 64)
        self.paths, builds = {}, []
        for label, version in (("base", "2.3.19"), ("target", self.args.target_version)):
            path = self.stage / "fixture/packages" / label / f"vpn-control-{version}-1.x86_64.rpm"
            path.parent.mkdir(parents=True)
            path.write_bytes(label.encode())
            path.chmod(0o444)
            self.paths[label] = path
            asset = package_asset(path, "linux", "x86_64", version)
            derived[label + "PackageArtifactId"] = "sha256-" + asset["sha256"]
            builds.append(dict(label=label, version=version, assets=[asset], buildNumber=version_build(version),
                               codeFingerprint="d" * 64, mainJar="lib/app/main.jar", mainJarSha256=asset["sha256"],
                               **self.source))
        self.base, self.target = builds
        self.args.target_sha256 = self.target["assets"][0]["sha256"]
        manifest = dict(buildNumber=self.target["buildNumber"], assets=self.target["assets"])
        self.receipt = dict(schemaVersion=1, testOnly=True, productionTrustChanged=False, architecture="x86_64",
                            derivedFrom=derived, builds=builds, manifest=manifest, **self.source)
        raw = json.dumps(manifest, separators=(",", ":")).encode()
        self.fixture = dict(port=19001, sourceFingerprint=self.source["sourceFingerprint"],
                            manifestSha256=hashlib.sha256(raw).hexdigest())
        harness = self.stage / "scripts/test_linux_public_install.py"
        harness.parent.mkdir()
        harness.write_bytes(b"synthetic harness")
        trust = self.stage / "trust.jks"
        trust.write_bytes(b"synthetic trust")
        self.intent = dict(profile="package-update", distribution="fedora", guestRole="fedora-update",
                           correlationId="62ee85f7-6502-4eb6-84d0-384de97558da", targetVersion=self.args.target_version,
                           fixtureReceiptArtifactId=derived["derivedFromArtifactId"],
                           targetSha256=self.args.target_sha256, trustStoreSha256=installer.digest(trust),
                           harnessSha256=installer.digest(harness), **self.source)
        for name, value in (("worker-intent.json", self.intent), ("fixture/fixture-receipt.json", self.receipt),
                            ("public-fixture.json", self.fixture)):
            (self.stage / name).write_text(json.dumps(value))

        # Model only the root ownership of a sealed stage. Use real file types, modes and link counts.
        lstat = Path.lstat

        def metadata(path):
            info = lstat(path)
            return SimpleNamespace(st_mode=info.st_mode & ~0o022 if path in root.parents else info.st_mode,
                                   st_uid=0, st_nlink=info.st_nlink)

        self.enterContext(patch.object(Path, "lstat", metadata))
        self.active = self.base
        self.owner, self.verification, self.header = "vpn-control\n", "", "e" * 64
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.rpm))
        self.public = Mock(__file__=str(harness))
        self.public.image_identity.side_effect = lambda *_: {
            key: self.active[key] for key in ("codeFingerprint", "mainJar", "mainJarSha256")}
        self.public.verify_rpm_bundle_base.side_effect = lambda *args: verify_rpm_bundle_base(
            *args, runner=self.run, identity=self.public.image_identity)

    def rpm(self, argv, **kwargs):
        if argv[:3] == ["rpm", "--query", "--file"]:
            value = self.owner
        elif argv[:3] in (["rpm", "-q", "--qf"], ["rpm", "-qp", "--qf"]):
            installed = argv[-1] == "vpn-control"
            build = self.active if installed else next(
                b for b in (self.base, self.target) if str(self.paths[b["label"]]) == argv[-1])
            header = self.header if installed else "e" * 64
            value = f"vpn-control\t0\t{build['version']}\t1\tx86_64\t(none)\t{header}"
        elif argv == ["rpm", "-V", "vpn-control"]:
            value = self.verification
        else:
            raise RuntimeError(f"Unexpected process {argv[0]}")
        return subprocess.CompletedProcess(argv, 0, value, "")

    def test_scoped_pair_verifies_both_installed_images(self):
        correlation, target = installer.setup(self.ws, self.args, self.public)
        self.assertEqual((self.intent["correlationId"], self.target), (correlation, target))
        self.public.verify_rpm_bundle_base.assert_called_once_with(installer.PUBLIC, self.stage / "fixture")
        self.assertIn("-Dhttps.proxyPort=19001", self.ws.env["JAVA_TOOL_OPTIONS"])
        self.active = target
        installer.installed(self.public, self.stage, target)
        self.public.image_identity.assert_called_with(installer.PUBLIC.parent.parent, target["version"])

    def test_rejects_mismatched_stage_source_or_artifacts(self):
        derived = self.receipt["derivedFrom"]
        for item, change in ((self.intent, dict(guestRole="ubuntu-update")), (self.intent, dict(distribution="arch")),
                             (self.receipt, dict(sourceSha="0" * 40)), (self.base, dict(sourceSha="0" * 40)),
                             (self.target, dict(codeFingerprint="0" * 64)), (derived, dict(scope="deb-only")),
                             (self.receipt, dict(architecture="arm64")), (self.base, dict(buildNumber=1)),
                             (derived, dict(derivedFromSha256="0" * 64)),
                             (derived, dict(basePackageArtifactId="sha256-" + "0" * 64)),
                             (self.target["assets"][0], dict(architecture="arm64")),
                             (self.base["assets"][0], dict(fileName="target.rpm"))):
            with self.subTest(change=change), patch.dict(item, change), self.assertRaises(AssertionError):
                installer.verify_pair(self.args, self.intent, self.receipt, self.fixture)

    def test_rejects_untrusted_stage_and_changed_bytes_before_startup(self):
        target = self.paths["target"]
        other = self.stage / "nested/fedora-update"
        with patch.object(self.args, "update_stage", other), self.assertRaises(AssertionError):
            installer.setup(self.ws, self.args, self.public)
        with self.assertRaises(AssertionError):
            installer.installed(self.public, other, self.base)
        for path, mode in ((target.parent, 0o777), (target, 0o644)):
            old = path.stat().st_mode
            path.chmod(mode)
            with self.assertRaises(AssertionError):
                installer.setup(self.ws, self.args, self.public)
            path.chmod(old)
        target.chmod(0o600)
        target.write_bytes(b"forged")
        target.chmod(0o444)
        with self.assertRaises(AssertionError):
            installer.setup(self.ws, self.args, self.public)
        self.assertEqual("", self.ws.env["JAVA_TOOL_OPTIONS"])
        self.ws.record.assert_not_called()

    def test_replacement_rechecks_the_file_used_for_the_header(self):
        self.active = self.target
        path = self.paths["target"]
        actual = path.rename(path.with_suffix(".original"))
        path.symlink_to(actual)
        with self.assertRaises(AssertionError):
            installer.installed(self.public, self.stage, self.target)
        self.public.image_identity.assert_not_called()

    def test_target_rejects_stale_base_header_owner_and_file_drift(self):
        for field, value in (("active", self.base), ("header", "f" * 64), ("owner", "other\n"),
                             ("verification", "..5....T. /opt/vpn-control/bin/vpn-control\n")):
            self.active = self.target
            with self.subTest(field=field), patch.object(self, field, value), self.assertRaises(AssertionError):
                installer.installed(self.public, self.stage, self.target)


if __name__ == "__main__":
    unittest.main()
