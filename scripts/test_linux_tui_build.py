"""Immutable Linux terminal input checks, using tiny same-source fixture pairs."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

if sys.platform != "linux":
    raise unittest.SkipTest("The installed application proof requires Linux")

from scripts import test_linux_tui_update_recipe as update
from scripts import test_linux_tui_update_stage as fixture
from scripts.integration import linux_tui_build as build
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_recipe import document, sha
from scripts.integration.linux_tui_records import Records
from scripts.integration.linux_tui_session import Scope


class BuildTest(unittest.TestCase):
    def setUp(self):
        memory = tempfile.TemporaryDirectory()
        self.addCleanup(memory.cleanup)
        self.root = Path(memory.name).resolve()
        self.input = fixture.Pair(self.root)
        self.launcher = self.input.pair / "packages/base/vpn-control/bin/vpn-control"
        fixture.put(self.launcher, b"launcher")

    def read(self):
        return build.updates(self.root, fixture.SOURCE, fixture.INSTANCE)

    def test_complete_reproducible_pairs(self):
        original = self.read()
        self.assertEqual(self.read(), original)
        self.assertEqual(original["receipt"], self.input.receipt_id[7:])
        self.assertEqual(original["launcher"], sha(b"launcher"))
        self.assertEqual(original["assets"].keys(), fixture.KINDS.keys())
        for dist, kind in fixture.KINDS.items():
            row = original["assets"][dist]
            self.assertEqual(row["artifactIds"], self.input.ids[dist])
            for label in ("base", "target"):
                path = self.input.packages[label,kind]
                raw = path.read_bytes()
                self.assertEqual(row[label], dict(name=path.name, bytes=len(raw), sha256=sha(raw)))
        self.launcher.write_bytes(b"other")
        self.assertNotEqual(self.read(), original)

    def test_updater_uses_the_preparation_role_independently_of_the_forwarded_port(self):
        pinned = self.read()
        for key in ("T07", "T08", "T09"):
            case = profiles.CASES[key]
            with self.subTest(distribution=case.distribution):
                guest, expected, _ = update.admitted(self.root / key, case.distribution, "keyboard")
                scope = Scope(guest.source, fixture.INSTANCE, key, "direct", guest.deployment, guest.boot,
                              guest.correlation, expected.binding_sha256, expected.frozen_sha256)
                member = dict(qemuPid=expected.qemu_pid, startTicks=expected.qemu_start_ticks)
                start = dict(admitted=expected.admitted_ns, observer=expected.observer_pid)
                actual = build.updater_inputs(self.root, pinned, scope, guest, member, start)
                self.assertEqual(guest.port, 29000)
                self.assertEqual(actual.stage.request["guestPort"], fixture.PORTS[case.distribution])
                self.assertEqual(actual, expected)

    def test_different_sha_or_repeated_build_or_mixed_custody_is_rejected(self):
        with self.assertRaises(ValueError):
            build.updates(self.root, "b" * 40, fixture.INSTANCE)
        with self.assertRaises(ValueError):
            build.updates(self.root, fixture.SOURCE, fixture.VERIFIED)
        asset = self.root / "custody/arch.json"
        row = document(asset.read_bytes())
        row["artifactIds"]["targetPackage"] = self.input.ids["ubuntu"]["targetPackage"]
        fixture.put(asset, row)
        with self.assertRaises(ValueError):
            self.read()

    def test_altered_packages_and_indirect_inputs_are_refused(self):
        for index, (label, kind) in enumerate(self.input.packages):
            path = self.input.packages[label,kind]
            raw = path.read_bytes()
            with self.subTest(asset=(label,kind)):
                path.chmod(0o600)
                with self.assertRaises(ValueError):
                    self.read()
                fixture.put(path, raw + b"changed", sealed=True)
                with self.assertRaises(ValueError):
                    self.read()
                fixture.put(path, raw, sealed=True)
                alias = self.root / f"copy-{index}"
                os.link(path, alias)
                with self.assertRaises(ValueError):
                    self.read()
                alias.unlink()
                path.rename(alias)
                path.symlink_to(alias)
                with self.assertRaises((ValueError, OSError)):
                    self.read()
                path.unlink()
                alias.rename(path)
        self.read()

    def test_profiles_choose_independent_inputs(self):
        current = {kind: {"sha256":str(i)*64} for i,kind in enumerate(("deb","rpm","arch"),1)}
        frozen = dict(packages=dict(assets=current), updates=self.read())
        for case in profiles.CASES.values():
            expected = (self.input.ids[case.distribution]["targetPackage"][7:] if case.update
                        else current[case.family]["sha256"])
            self.assertEqual(build.admission(frozen,case)["sha256"], expected)

    def test_provisioner_input_is_data_and_exact(self):
        root = Records(self.root)
        for key in ("standard","fedora","live"):
            directory = root.folder(key,create=True)
            directory.put("wrapper",b"raise SystemExit(1)")
            fixture.put(directory.path / "guest_check.py",key.encode())
        self.assertEqual([build.supervisor(profiles.CASES[k]) for k in ("T01","T02","T03","T04","T08")],
                         ["live","fedora","standard","standard","fedora"])
        for case in profiles.CASES.values():
            pins, raw = build.observer(root,case)
            self.assertEqual(raw,build.supervisor(case).encode())
            self.assertEqual(pins,dict(wrapper=sha(b"raise SystemExit(1)"),check=sha(raw)))
        root.folder("live").put("extra",b"x")
        with self.assertRaises(ValueError):
            build.observer(root,profiles.CASES["T01"])
