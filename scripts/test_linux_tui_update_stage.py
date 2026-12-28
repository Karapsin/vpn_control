"""Offline update-stage checks with a tiny synthetic same-source package pair."""

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

if sys.platform != "linux":
    reason = "The Linux transfer verifier needs POSIX file descriptors and owner checks"
    if __name__ == "__main__":
        print("SKIP", reason)
        sys.exit(0)
    raise unittest.SkipTest(reason)

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.integration import linux_tui_fedora_stage as fedora
from scripts.integration import linux_tui_update_stage as stage

BOOT, CORRELATION, VERIFIED, INSTANCE = (str(uuid.UUID(int=i, version=4)) for i in range(1, 5))
SOURCE = "a" * 40
CODE = "c" * 64
BUILDS = (("base", "2.3.19", 17580), ("target", "2.4.0", 17600))
KINDS = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch-bundle"}
PORTS = {"ubuntu": 2331, "arch": 2332, "fedora": 29000}
RELEASE = "https://github.com/Karapsin/vpn_control/releases"
TAG = "disposable-desktop-fixture"
DRIVER = "scripts/test_linux_public_install.py"
ENTRY = "agent_tools/linux_deb_arch_guest_prepare_remote.py"
PUBLIC = (DRIVER, "scripts/linux_fixture_auth.py", "scripts/arch_public_update.py",
          "scripts/rpm_public_update.py", "scripts/prepare_desktop_update_fixture.py",
          "scripts/fixture_environment.py", "scripts/macos_packaging_jdk_preflight.py", "scripts/native_fixture_run.sh")
EXTRAS = (ENTRY, "scripts/prepare_linux_install_vm.py", "scripts/install_arch_desktop_update.sh",
          "agent_tools/linux_deb_arch_native_driver.py", "agent_tools/linux_deb_arch_rollback.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def put(path, raw, *, sealed=False):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(raw if isinstance(raw, bytes) else canonical(raw) + b"\n")
    path.chmod(0o400 if sealed else 0o600)


def asset(name, kind, version, raw):
    return dict(fileName=name, packageType=kind, displayVersion=version, platform="linux", architecture="x86_64",
                downloadUrl=f"{RELEASE}/download/{TAG}/{name}", sizeBytes=len(raw), sha256=digest(raw))


def manifest(assets):
    return dict(schemaVersion=1, assets=assets, buildNumber=17600,
                releaseTag=TAG, releaseNotesUrl=f"{RELEASE}/tag/{TAG}")


class Pair:
    """Only the repository bootstrap is real source. No package or build tool is used."""

    def __init__(self, root):
        self.root, self.pair = root, root / "pair"
        table = {}
        for name in (*PUBLIC, *EXTRAS):
            raw = Path(stage.remote.__file__).read_bytes() if name == ENTRY else ("# synthetic " + name).encode()
            put(root / "pinned" / name, raw)
            put(self.pair / "source" / name, raw, sealed=True)
            table[name] = dict(path=name, sizeBytes=len(raw), sha256=digest(raw))
        files = [table[key] for key in sorted(table)]
        self.source = digest(canonical(files))
        snapshot = dict(schemaVersion=1, canonicalVersion="2.4.0", sourceHead=SOURCE,
                        sourceFingerprint=self.source, files=files)
        put(self.pair / "snapshot.json", snapshot)
        bundle = dict(schemaVersion=1, scenarioId="linux-public-update-driver", files=[table[k] for k in PUBLIC])
        self.bundle_id = "sha256-" + digest(canonical(bundle) + b"\n")
        self.packages = {}
        self.stages = []
        builds = [self.build(*spec) for spec in BUILDS]
        self.receipt = dict(schemaVersion=1, testOnly=True, productionTrustChanged=False, architecture="x86_64",
                            nativeOs="Linux-synthetic", sourceFingerprint=self.source,
                            builds=builds, manifest=manifest(builds[1]["assets"]))
        self.publish()

    def build(self, label, version, number):
        step = dict(label=label, version=version, buildNumber=number,
                    command=["synthetic-build"], directory=label, preparation=[])
        self.stages.append(step)
        jar = "lib/app/desktopApp-1234.jar"
        content = b"synthetic " + version.encode()
        marker = dict(testOnly=True, productionTrustChanged=False, sameSourceBuild=True, sourceFingerprint=self.source,
                      version=version, codeFingerprint=CODE, mainJar=jar, mainJarSha256=digest(content))
        image = f"packages/{label}/vpn-control"
        put(self.pair / image / jar, content)
        put(self.pair / image / "TEST-ONLY-INSTALL-FIXTURE.json", marker)
        assets = []
        names = {"deb": f"vpn-control_{version}-1_amd64.deb", "rpm": f"vpn-control-{version}-1.x86_64.rpm",
                 "arch-bundle": f"vpn-control-arch-x86_64-{version}.tar.gz"}
        for kind, name in names.items():
            raw = f"synthetic package {kind} {label}".encode()
            path = self.pair / "packages" / label / name
            put(path, raw, sealed=True)
            self.packages[label, kind] = path
            assets.append(asset(name, kind, version, raw))
        return dict(step, sourceFingerprint=self.source, codeFingerprint=CODE, image=image,
                    mainJar=jar, mainJarSha256=digest(content), assets=assets)

    def publish(self):
        """Reissue consistent synthetic metadata after an intentional test edit."""
        base, target = self.receipt["builds"]
        plan = dict(schemaVersion=1, testOnly=True, productionTrustChanged=False, architecture="x86_64",
                    platform="linux", sourceFingerprint=self.source, packageFamily="default", stages=self.stages)
        verification = dict(schemaVersion=1, testOnly=True, correlationId=VERIFIED, sourceHead=SOURCE,
                            sourceFingerprint=self.source, codeFingerprint=CODE, baseVersion="2.3.19",
                            targetVersion="2.4.0", baseRpmSha256=base["assets"][1]["sha256"],
                            targetRpmSha256=target["assets"][1]["sha256"])
        for item in (base, target):
            put(self.pair / ("completed-" + item["label"] + ".json"), dict(schemaVersion=1, record=item))
        put(self.pair / "build-plan.json", plan)
        put(self.pair / "fixture-verification.json", verification)
        put(self.pair / "fixture-receipt.json", self.receipt)
        self.receipt_id = "sha256-" + digest((self.pair / "fixture-receipt.json").read_bytes())
        self.ids = {}
        for distro, kind in KINDS.items():
            ids = {label + "Package": "sha256-" + digest(self.packages[label, kind].read_bytes())
                   for label in ("base", "target")}
            ids.update(fixtureReceipt=self.receipt_id, bundleManifest=self.bundle_id)
            self.ids[distro] = ids
            put(self.root / "custody" / (distro + ".json"),
                dict(profile="package-update", distribution=distro, sourceSha=SOURCE, artifactIds=ids))

    def options(self, distro):
        return dict(distribution=distro, source_sha=SOURCE, correlation_id=CORRELATION, boot=BOOT,
                    artifact_ids=dict(self.ids[distro]), guest_port=PORTS[distro] if distro == "fedora" else None)


def stdout(item):
    """Construct independent synthetic preparation facts, including the public worker intent."""
    request, inventory = item.request, item.manifest
    distro = request["distribution"]
    rpm = distro == "fedora"
    prefix = "" if rpm else "guest/"
    files = inventory["files"]
    name, = [k for k in files if "fixture/packages/target/" in k]
    asset_name = Path(name).name
    target = dict(files[name], fileName=asset_name, displayVersion="2.4.0", architecture="x86_64",
                  platform="linux", packageType=KINDS[distro], downloadUrl=f"{RELEASE}/download/{TAG}/{asset_name}")
    server = dict(serverPid=2314, serverStartTicks=19246, readySha256="8" * 64, certificateSha256="9" * 64,
                  trustStoreSha256="2" * 64, manifestSha256=digest(canonical(manifest([target]))),
                  publicFixtureSha256="4" * 64)
    if rpm:
        public = dict(port=52938, sourceFingerprint=inventory["sourceFingerprint"],
                      readySha256=server["readySha256"], manifestSha256=server["manifestSha256"])
        server.update(port=public["port"], serverInstanceId=INSTANCE, peerCertificateSha256="3" * 64,
                      publicFixtureSha256=digest(canonical(public) + b"\n"))
    ids = request["artifactIds"]
    worker = dict(profile="package-update", distribution=distro, guestRole=distro + "-update",
                  correlationId=CORRELATION, sourceSha=SOURCE, sourceFingerprint=inventory["sourceFingerprint"],
                  targetVersion="2.4.0", targetSha256=ids["targetPackage"][7:],
                  fixtureReceiptArtifactId=ids["fixtureReceipt"], trustStoreSha256=server["trustStoreSha256"],
                  harnessSha256=files[prefix + DRIVER]["sha256"])
    baseline = dict(installedBaseVersion="2.3.19", installedPackageSha256=ids["basePackage"][7:],
                    codeFingerprint=CODE, cleanPackageDatabase=True, xdgUtilsAbsent=None, desktopDirectoryAbsent=None)
    row = dict(baseline=baseline, fixture=server, workerIntentSha256=digest(canonical(worker) + b"\n"),
               publicCli=dict(polkitReady=True, ptyReady=True, credentialReady=True))
    if rpm:
        row.update(boot=BOOT, transferSha256=digest(item.wire), correlationId=CORRELATION)
    return row


class UpdateStage(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        for obj, name in ((subprocess, "Popen"), (socket, "socket"), (fedora, "install"), (fedora, "serve"),
                          (stage.remote, "host_submit"), (stage.prep, "preflight"), (stage.prep, "transfer_bundle")):
            stack.enter_context(patch.object(obj, name, side_effect=AssertionError("unexpected external action")))
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.sample = Pair(self.root)

    def build(self, distro):
        return stage.build_stage(self.root, **self.sample.options(distro))

    def unpack(self, item, wire):
        request = item.request
        if request["distribution"] == "fedora":
            files = {}
            inventory, receipt = fedora.receive(io.BytesIO(wire), len(wire), digest(wire), files.__setitem__)
            self.assertEqual(inventory, item.manifest)
            self.assertEqual(len(files), 10)
            return receipt, files
        inventory, files = stage.remote.verify_transfer(wire, request["guestRole"], CORRELATION,
                                                        SOURCE, request["artifactIds"])
        self.assertEqual(inventory, item.manifest)
        self.assertEqual(len(files), 20)
        return json.loads(files["guest/fixture/fixture-receipt.json"]), files

    def test_isolated_program_bytes(self):
        # Original command commitments for a synthetic transfer hash and byte count.
        commands = {"ubuntu": "31d1639341911385c2cacb821499c5b0a475e21302d7928b2a3e78051ba3925b",
                    "arch": "3127cdec82354c7d3d8863423b8a7d53bc72d3fa70d11aaef9968d5fe3014ef3",
                    "fedora": "5fdba5234886e45157b1614189fcc0634ffc02d47f3885bf44bfd1cbd517ab62"}
        for distro, pin in commands.items():
            request = stage._request(SOURCE, distro, self.sample.ids[distro], CORRELATION, BOOT, PORTS[distro])
            self.assertEqual(digest(stage._command(request, BOOT, "7" * 64, 512)), pin)

    def test_build_and_verify_all_three_transfers(self):
        for distro, kind in KINDS.items():
            with self.subTest(distro=distro):
                item = self.build(distro)
                again = self.build(distro)
                self.assertEqual((item.command, item.wire), (again.command, again.wire))
                self.assertEqual(item.transfer_sha256, digest(item.wire))
                self.assertEqual(item.request["guestPort"], PORTS[distro])
                self.assertEqual(item.request["guestRole"], distro + "-update")
                expected = dict(boot=BOOT, command=digest(item.command), identity=item.request,
                                transfer=digest(item.wire), length=len(item.wire))
                if distro == "fedora":
                    expected.update(admissionSha256=digest(canonical(item.admission)), replayAllowed=False)
                else:
                    self.assertIs(item.admission["nativeActionAllowed"], False)
                self.assertEqual(item.intent_fields(), expected)
                scoped, files = self.unpack(item, item.wire)
                self.assertEqual(scoped["derivedFrom"]["scope"], kind + "-only")
                self.assertEqual(scoped["derivedFrom"]["derivedFromArtifactId"], self.sample.receipt_id)
                self.assertEqual(scoped["manifest"]["assets"], scoped["builds"][1]["assets"])
                prefix = "" if distro == "fedora" else "guest/"
                for row in scoped["builds"]:
                    package, = row["assets"]
                    label = row["label"]
                    self.assertEqual(package["packageType"], kind)
                    name = prefix + "fixture/packages/" + label + "/" + package["fileName"]
                    self.assertEqual(files[name], self.sample.packages[label, kind].read_bytes())
                original = stdout(item)
                self.assertEqual(stage.verify_result(item, canonical(original) + b"\n"), original)
                item.request["artifactIds"].clear()
                item.manifest["files"].clear()
                item.admission.clear()
                self.assertEqual((item.request, item.manifest, item.admission),
                                 (again.request, again.manifest, again.admission))

    def test_tar_wire_is_canonical_and_each_package_occurs_in_both_roles(self):
        for distro, ext in (("ubuntu", "deb"), ("arch", "tar.gz")):
            item = self.build(distro)
            with tarfile.open(fileobj=io.BytesIO(item.wire), mode="r:") as archive:
                self.assertEqual(archive.getnames(), sorted([*item.manifest["files"], "transfer-manifest.json"]))
                for member in archive:
                    self.assertTrue(member.isreg() and member.mode == 0o400 and member.mtime == 0)
                for label in ("base", "target"):
                    filename, = [n for n in archive.getnames() if n.startswith(f"guest/fixture/packages/{label}/")]
                    supplied = archive.extractfile(f"guest/{label}.{ext}").read()
                    self.assertEqual(supplied, archive.extractfile(filename).read())

    def test_reject_wrong_identity_before_transfer(self):
        ids = self.sample.ids["ubuntu"]
        options = self.sample.options("ubuntu")
        for override in (dict(distribution="unknown"), dict(boot=BOOT + " "), dict(source_sha="a" * 39),
                         dict(correlation_id="not-uuid"), dict(guest_port=2332), dict(distribution="fedora"),
                         dict(distribution="fedora", guest_port=True), dict(artifact_ids=dict(ids, extra="x")),
                         dict(artifact_ids=dict(ids, targetPackage=ids["basePackage"]))):
            with self.subTest(fields=tuple(override)), self.assertRaises(ValueError):
                stage.build_stage(self.root, **(options | override))

    def test_reject_custody_and_source_drift(self):
        old = self.sample.options("arch")
        with self.assertRaisesRegex(ValueError, "artifact_custody"):
            stage.build_stage(self.root, **(old | dict(artifact_ids=self.sample.ids["fedora"])))
        script = self.root / "pinned" / DRIVER
        original = script.read_bytes()
        put(script, original + b"x")
        with self.assertRaisesRegex(ValueError, "source_file"):
            self.build("ubuntu")
        put(script, original)
        put(self.sample.pair / "source" / DRIVER, original)
        with self.assertRaisesRegex(ValueError, "unsafe_record"):
            self.build("fedora")

    def test_repository_bootstrap_cannot_be_substituted_even_in_a_matching_snapshot(self):
        changed = b"# different synthetic bootstrap"
        put(self.root / "pinned" / ENTRY, changed)
        put(self.sample.pair / "source" / ENTRY, changed, sealed=True)
        path = self.sample.pair / "snapshot.json"
        snapshot = json.loads(path.read_bytes())
        row, = [entry for entry in snapshot["files"] if entry["path"] == ENTRY]
        row.update(sha256=digest(changed), sizeBytes=len(changed))
        fingerprint = snapshot["sourceFingerprint"] = digest(canonical(snapshot["files"]))
        put(path, snapshot)
        request = stage._request(SOURCE, "ubuntu", self.sample.ids["ubuntu"], CORRELATION, BOOT, None)
        with self.assertRaisesRegex(ValueError, "bootstrap_source"):
            stage._sources(self.root, request, fingerprint)

    def test_reject_indirect_source_and_metadata_aliases(self):
        source = self.root / "pinned" / DRIVER
        source.unlink()
        source.symlink_to(self.sample.pair / "source" / DRIVER)
        with self.assertRaisesRegex(ValueError, "indirect_record"):
            self.build("arch")
        alias = self.root / "extra"
        alias.hardlink_to(self.sample.pair / "fixture-receipt.json")
        with self.assertRaisesRegex(ValueError, "unsafe_record"):
            self.build("fedora")

    def test_reject_wrong_bundle_even_when_custody_matches(self):
        self.sample.bundle_id = "sha256-" + "0" * 64
        self.sample.publish()
        with self.assertRaisesRegex(ValueError, "public_driver_inventory"):
            self.build("ubuntu")

    def test_reject_cross_source_or_non_test_builds_with_fresh_receipt_digest(self):
        for field, value in (("productionTrustChanged", True), ("testOnly", False), ("derivedFrom", {}),
                             ("architecture", "arm64"), ("nativeOs", "Other")):
            with self.subTest(field=field):
                original = deepcopy(self.sample.receipt)
                self.sample.receipt[field] = value
                self.sample.publish()
                with self.assertRaisesRegex(ValueError, "original_receipt"):
                    self.build("fedora")
                self.sample.receipt = original
        self.sample.receipt["builds"][1]["codeFingerprint"] = "0" * 64
        self.sample.publish()
        with self.assertRaisesRegex(ValueError, "same_source_build"):
            self.build("arch")

    def test_reject_broken_fixture_and_package(self):
        put(self.sample.packages["target", "rpm"], b"replacement", sealed=True)
        with self.assertRaisesRegex(ValueError, "package_bytes"):
            self.build("fedora")
        marker = self.sample.pair / "packages/base/vpn-control/TEST-ONLY-INSTALL-FIXTURE.json"
        put(marker, json.loads(marker.read_bytes()) | dict(sameSourceBuild=False))
        with self.assertRaisesRegex(ValueError, "fixture_marker"):
            self.build("ubuntu")

    def test_reject_oversize_before_packaging(self):
        self.sample.receipt["builds"][1]["assets"][0]["sizeBytes"] = 360 << 20
        self.sample.publish()
        with self.assertRaisesRegex(ValueError, "staging_memory_budget"):
            self.build("ubuntu")

    def test_reject_corrupt_or_truncated_wire(self):
        for distro in KINDS:
            item = self.build(distro)
            target = self.sample.packages["target", KINDS[distro]].read_bytes()
            for bad in (item.wire[:3], item.wire[:len(item.wire) // 2], item.wire.replace(target, b"!" * len(target))):
                with self.subTest(distro=distro, length=len(bad)), self.assertRaises(ValueError):
                    self.unpack(item, bad)

    def test_reject_unlisted_rpm_member_before_writing(self):
        item = self.build("fedora")
        inv = item.manifest
        inv["files"]["../escape"] = inv["files"][DRIVER]
        header = canonical(inv)
        wire = len(header).to_bytes(4, "big") + header + b"trailing"
        with self.assertRaisesRegex(ValueError, "transfer_members"):
            fedora.receive(io.BytesIO(wire), len(wire), digest(wire), lambda *_: self.fail("unexpected write"))

    def test_fedora_scoped_receipt_binds_original_and_selected_package(self):
        item = self.build("fedora")
        receipt, _ = self.unpack(item, item.wire)
        for key, value in (("scope", "deb-only"), ("derivedFromSha256", "0" * 64),
                           ("basePackageArtifactId", item.request["artifactIds"]["targetPackage"])):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "receipt_provenance"):
                fedora.validate_receipt(dict(receipt, derivedFrom=receipt["derivedFrom"] | {key: value}), item.manifest)
        receipt["builds"][1]["assets"][0]["downloadUrl"] = "https://example.invalid/fixture"
        with self.assertRaisesRegex(ValueError, "receipt_package"):
            fedora.validate_receipt(receipt, item.manifest)

    def test_reject_result_bound_to_another_driver_or_admission(self):
        for distro in KINDS:
            item = self.build(distro)
            raw = canonical(stdout(item))
            inv = item.manifest
            path = DRIVER if distro == "fedora" else "guest/" + DRIVER
            inv["files"][path]["sha256"] = "0" * 64
            admission = item.admission
            if distro == "fedora":
                admission["helperSha256"] = "0" * 64
            else:
                admission["nativeActionAllowed"] = True
            for records in ([item.request, item.admission, inv], [item.request, admission, item.manifest]):
                with self.subTest(distro=distro), self.assertRaisesRegex(ValueError, "Invalid update preparation"):
                    stage.verify_result(replace(item, _records=canonical(records)), raw)

    def test_reject_invalid_preparation_result(self):
        for distro in KINDS:
            item = self.build(distro)
            original = stdout(item)
            mutations = [("baseline", "installedBaseVersion", "2.4.0"),
                         ("baseline", "installedPackageSha256", "0" * 64),
                         ("baseline", "codeFingerprint", "0" * 64), ("baseline", "cleanPackageDatabase", 1),
                         ("publicCli", "credentialReady", False), ("fixture", "serverStartTicks", True),
                         ("fixture", "trustStoreSha256", "0" * 64), ("fixture", "manifestSha256", "0" * 64),
                         (None, "workerIntentSha256", "0" * 64), (None, "extra", 1)]
            if distro == "fedora":
                mutations += [("fixture", "port", 80), ("fixture", "publicFixtureSha256", "1" * 64),
                              (None, "boot", CORRELATION), (None, "correlationId", BOOT),
                              (None, "transferSha256", "0" * 64)]
            for field, key, value in mutations:
                with self.subTest(distro=distro, key=key), self.assertRaises(ValueError):
                    bad = deepcopy(original)
                    (bad[field] if field else bad)[key] = value
                    stage.verify_result(item, canonical(bad))
            for bad in (b"", b"[" * 16385, b'{"a":1,"a":2}', canonical(original) + b"{}"):
                with self.assertRaises(ValueError):
                    stage.verify_result(item, bad)


if __name__ == "__main__":
    unittest.main()
