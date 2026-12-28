"""Entirely synthetic Ubuntu DEB bytes. No external package tools, installation or approvals."""
from dataclasses import replace
import io
import lzma
import tarfile
import sys
import unittest
from unittest.mock import patch
import warnings
import zipfile

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

from scripts import test_linux_tui_live_recipe as samples
from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_live_inputs as inputs
from scripts.integration import linux_tui_live_recipe as recipe
from scripts.integration.linux_tui_recipe import DRIVERS, document, sha

BIN = "opt/vpn-control/bin/vpn-control"
JAR = "opt/vpn-control/lib/app/desktopApp-" + "ab" * 32 + ".jar"
RUNTIME = "bin/linux-amd64/sing-box"
LAUNCHER = b"synthetic launcher"
PAYLOAD = bytes(range(256)) * 701
TARGET = "target/vpn-control_2.4.0-1_amd64.deb"


def jar(entries=((RUNTIME, PAYLOAD),), compression=zipfile.ZIP_DEFLATED):
    with io.BytesIO() as raw:
        with zipfile.ZipFile(raw, "w", compression=compression) as file:
            file.writestr("META-INF/", b"")
            file.writestr("META-INF/MANIFEST.MF", b"fixture")
            for name, body in entries:
                file.writestr(name, body)
            file.writestr("example.class", b"synthetic class")
        return raw.getvalue()


def packed(entries, change=lambda raw: raw):
    with io.BytesIO() as raw:
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
            directory = tarfile.TarInfo("./")
            directory.type = tarfile.DIRTYPE
            tar.addfile(directory)
            for name, body in entries:
                item = tarfile.TarInfo("./" + name)
                if body is None:
                    item.type, item.linkname = tarfile.SYMTYPE, "unrelated"
                    tar.addfile(item)
                else:
                    item.size = len(body)
                    item.mode = 0o755
                    tar.addfile(item, io.BytesIO(body))
        return lzma.compress(change(raw.getvalue()), preset=0)


def member(name, data):
    header = f"{name:<16}{12345:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
    return header + data + (b"\n" if len(data) % 2 else b"")


def deb(payload):
    control = packed([("control", b"Package: vpn-control\nVersion: 2.4.0-1\nArchitecture: amd64\n"),
                      ("postinst", b"synthetic maintainer hook")])
    return (b"!<arch>\n" + member("debian-binary", b"2.0\n") + member("control.tar.xz", control)
            + member("data.tar.xz", payload))


def transaction(base, artifact, launcher, app):
    target = sha(artifact)
    guest = replace(base.guest, target=target)
    proof = document(base.inputs.fresh)
    proof["stageSha256"][TARGET] = target
    proof["installedSha256"]["target"] = {"/" + BIN: sha(launcher), "/" + JAR: sha(app)}
    token = guest.tokens["fresh"]
    prefix = "collect-" + token + "-"
    jobs = ["init", "upload-pack", "upload-drivers-a", "install", "deps", "preflight", "exercise",
            "upload-collect-" + token, prefix + "seal", prefix + "status", prefix + "collect"]
    pins = dict(family="deb", mode="fresh", source=guest.source, manifestSha256=proof["manifestSha256"],
                targetSha256=target, baseSource="7" * 40, baseVersion="2.3.19", targetVersion="2.4.0",
                archiveSha256=sha(b"synthetic archive"))
    proof.update(pins)
    pins.update(boot=guest.boot, passName="pass-test_001")
    plan = collector.issue_plan(family="deb", kind="fresh", boot=guest.boot, token=token,
                                source_sha=guest.source, manifest_sha256=pins["manifestSha256"],
                                names=proof["receiptSha256"], pass_name=pins["passName"])
    seal = collector._summary(document(plan), b"synthetic archive", 10000, "a" * 64)
    result = dict(proof=proof, pins=pins, proofSha256=sha(collector.canonical(proof)), seal=seal,
                  receipts={job: sha(job.encode()) for job in jobs})
    return dict(guest=guest, package_result=result, binding=base.inputs.binding, deb=artifact,
                runtime_bytes=len(PAYLOAD), runtime_sha256=sha(PAYLOAD), observer=base.inputs.observer)


class LiveInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = samples.Fixture()
        cls.jar = jar()
        cls.payload = packed([("opt/other", None), (BIN, LAUNCHER), (JAR, cls.jar)])
        cls.deb = deb(cls.payload)

    def setUp(self):
        # The real runtime never enters the test. Only this in-memory digest stands in for its fixed pin.
        self.pin = patch.object(recipe, "_RUNTIME", sha(PAYLOAD))
        self.pin.start()
        self.addCleanup(self.pin.stop)

    def arguments(self, artifact=None):
        return transaction(self.base, self.deb if artifact is None else artifact, LAUNCHER, self.jar)

    def test_from_original_projection_to_live_inputs(self):
        args = self.arguments()
        result = inputs.build(**args)
        guest = args["guest"]
        manifest = {"/" + BIN: sha(LAUNCHER), "/" + JAR: sha(self.jar)}
        for mod in ("acceptance", "guest", "input", "install", "scenarios", "terminal", "xterm"):
            path = f"scripts/linux_tui_{mod}.py"
            manifest[DRIVERS + "/" + path] = sha(guest.drivers[path])
        pins = dict(boot=guest.boot, source=guest.source, inputSha256=manifest,
                    runtimeBytes=len(PAYLOAD), runtimeSha256=sha(PAYLOAD))
        self.assertEqual(result, recipe.Inputs(args["binding"], collector.canonical(args["package_result"]["proof"]),
                                               collector.canonical(pins), args["observer"]))
        self.assertEqual(recipe._prepare(guest, result).pins, pins)

    def test_uncompressed_runtime_and_other_installed_files(self):
        # Cross multiple 64 KiB reads while seeking the central directory and the runtime.
        entries = [(RUNTIME, PAYLOAD), *((f"fixture/Component{n:08d}.class", b"fixture") for n in range(1200))]
        app = jar(entries, compression=zipfile.ZIP_STORED)
        payload = packed([("opt/other", b"f" * 110000), (JAR, app), (BIN, LAUNCHER), ("other", None)])
        result = inputs.build(**transaction(self.base, deb(payload), LAUNCHER, app))
        self.assertEqual(document(result.pins)["inputSha256"]["/" + JAR], sha(app))

    def test_production_pin_rejects_even_internally_consistent_synthetic_bytes(self):
        self.pin.stop()
        with self.assertRaisesRegex(ValueError, "identity"):
            inputs.build(**self.arguments())

    def test_both_installed_digests_are_independently_recomputed(self):
        for launcher, app in ((LAUNCHER + b"changed", self.jar), (LAUNCHER, jar(compression=zipfile.ZIP_STORED))):
            args = self.arguments(deb(packed([(BIN, launcher), (JAR, app)])))
            with self.assertRaisesRegex(ValueError, "installed launcher"):
                inputs.build(**args)

    def test_wrong_ownership_source_and_boot_do_not_yield_inputs(self):
        args = self.arguments()
        guest = args["guest"]
        for edits in (dict(binding="not a digest"), dict(observer=b""), dict(deb=bytearray(self.deb)),
                      dict(deb=self.deb + b" "), dict(guest=replace(guest, family="rpm")),
                      dict(guest=replace(guest, distribution="fedora")), dict(guest=replace(guest, source="e" * 40)),
                      dict(guest=replace(guest, boot=guest.deployment)), dict(guest=replace(guest, collector=b"other")),
                      dict(guest=replace(guest, drivers=guest.drivers | {"other": b"unrelated"})),
                      dict(guest=replace(guest, drivers=guest.drivers | {"scripts/linux_tui_acceptance.py": b"other"})),
                      dict(runtime_bytes=True), dict(runtime_bytes=len(PAYLOAD) + 1), dict(runtime_bytes=129 << 20)):
            with self.assertRaises(ValueError):
                inputs.build(**(args | edits))

    def test_package_proof_seal_and_eleven_receipts_stay_linked(self):
        for section, key, value in (("pins", "boot", self.base.guest.deployment), ("pins", "passName", "pass-ab_cd012"),
                                    ("proof", "source", "f" * 40), ("receipts", "deps", sha(b"install")),
                                    ("seal", "members", True), ("seal", "archiveSha256", "0" * 64),
                                    ("seal", "planSha256", "1" * 64)):
            args = self.arguments()
            args["package_result"][section][key] = value
            with self.assertRaisesRegex(ValueError, "fresh package"):
                inputs.build(**args)

    def test_deb_rejects_aliases_duplicates_missing_files_and_nonregular_targets(self):
        for items in ([(BIN, None), (JAR, self.jar)], [(BIN, LAUNCHER), (JAR, None)],
                      [(BIN, LAUNCHER), (JAR, self.jar), (JAR, self.jar)],
                      [(BIN, LAUNCHER), (JAR, self.jar), (JAR.replace("ab", "de"), self.jar)],
                      [(BIN, LAUNCHER), (JAR, self.jar), ("opt/../" + BIN, LAUNCHER)],
                      [(BIN, LAUNCHER)], [(JAR, self.jar)]):
            with self.assertRaisesRegex(ValueError, "DEB or embedded"):
                inputs.build(**self.arguments(deb(packed(items))))

    def test_runtime_requires_one_exact_regular_jar_member_size_and_digest(self):
        link = zipfile.ZipInfo(RUNTIME)
        link.external_attr = 0o120777 << 16
        for entries in ([], [(RUNTIME, b"0" * len(PAYLOAD))], [(RUNTIME, PAYLOAD[:-1])], [(link, PAYLOAD)],
                        [(RUNTIME, PAYLOAD), ("./" + RUNTIME, PAYLOAD)], [(RUNTIME, PAYLOAD)] * 2):
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name", category=UserWarning)
                app = jar(entries)
            artifact = deb(packed([(BIN, LAUNCHER), (JAR, app)]))
            with self.assertRaisesRegex(ValueError, "DEB or embedded"):
                inputs.build(**transaction(self.base, artifact, LAUNCHER, app))

    def test_malformed_ar_xz_and_tar_end_are_rejected_after_repinning_target(self):
        data = self.deb
        bad_tar = packed([(BIN, LAUNCHER), (JAR, self.jar)], lambda raw: raw[:-1] + b"!")
        for bad in (data[1:], data + b"x", data[:-1], data.replace(b"control.tar.xz", b"control.tar.gz"),
                    data.replace(b"2.0\n", b"3.0\n", 1), data.replace(b"100644", b"100755", 1),
                    deb(self.payload[:-8]), deb(self.payload + self.payload), deb(bad_tar)):
            with self.assertRaisesRegex(ValueError, "DEB or embedded"):
                inputs.build(**self.arguments(bad))

    def test_seek_output_and_replay_work_are_bounded(self):
        reader = inputs._XZ(memoryview(self.payload), 8192)
        with self.assertRaises(ValueError):
            reader.read(8193)
        reader = inputs._XZ(memoryview(self.payload), 1 << 20)
        with self.assertRaises(ValueError):
            for _ in range(10):
                self.assertEqual(reader.read(1), b".")
                reader.seek(0)
        jar_stream = inputs._Jar(io.BytesIO(self.jar), 1 << 30)
        with self.assertRaises(ValueError):
            jar_stream.read()
        with self.assertRaises(ValueError):
            jar_stream.read((8 << 20) + 1)


if __name__ == "__main__":
    unittest.main()
