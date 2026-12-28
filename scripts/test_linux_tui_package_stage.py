"""Offline construction checks using synthetic packages from the recipe tests."""
from dataclasses import replace
from types import MappingProxyType
import unittest

from scripts import test_linux_tui_package_recipe as samples
from scripts.integration import linux_tui_package as package
from scripts.integration import linux_tui_package_recipe as recipe
from scripts.integration.linux_tui_package_stage import build
from scripts.integration.linux_tui_recipe import DRIVER, document, sha


def fixture(family="deb", mode="fresh"):
    guest, expected = samples.fixture(family, mode)
    files = expected.files
    labels = document(files["manifest.json"])["packages"]
    args = dict(family=family, mode=mode, source=guest.source, artifact_index=expected.artifact_index,
                drivers=dict(guest.drivers), package_driver=files[DRIVER],
                base=files[labels["base"]], target=files[labels["target"]],
                release_manifest=files["base/update-manifest.json"], release_checksums=files["base/SHA256SUMS.txt"])
    if family == "arch":
        args["arch_scripts"] = {name: data for name, data in files.items() if name.endswith(".sh")}
    return guest, expected, args


class PackageStage(unittest.TestCase):
    def test_exact_inputs_for_all_six_package_runs(self):
        for family in ("deb", "rpm", "arch"):
            for mode in ("fresh", "upgrade"):
                with self.subTest(family=family, mode=mode):
                    guest, expected, args = fixture(family, mode)
                    got = build(**args)
                    self.assertEqual(got, expected)
                    self.assertEqual(len(got.files), 15 if family == "arch" else 11)
                    # Original recipe checks remain the final pre-approval decision.
                    recipe._build(guest, got)
                    stage, drivers, pins = recipe._stage(guest, got)
                    self.assertEqual(stage["manifest.json"], got.manifest_sha256)
                    self.assertEqual(drivers, {key: sha(raw) for key, raw in guest.drivers.items()})
                    self.assertEqual(pins["targetSha256"], guest.target)
                    self.assertEqual(pins["mode"], mode)

    def test_snapshot_is_immutable_and_does_not_copy_the_binaries(self):
        _, expected, args = fixture("arch")
        scripts = args["arch_scripts"]
        args["arch_scripts"] = MappingProxyType(scripts)
        drivers = args["drivers"]
        got = build(**args)
        for side, path in document(got.files["manifest.json"])["packages"].items():
            self.assertIs(got.files[path], args[side])
        scripts.clear()
        drivers.clear()
        self.assertEqual(got, expected)
        with self.assertRaises(TypeError):
            got.files["manifest.json"] = b"changed"

    def test_unknown_profile_and_mutable_or_missing_data(self):
        _, _, args = fixture()
        for key, value in (("family", "../deb"), ("mode", "reinstall"), ("source", package.BASE_SHA),
                           ("source", "9" * 39), ("artifact_index", b"x" * ((1 << 20) + 1)),
                           ("arch_scripts", {}), ("drivers", None)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                build(**dict(args, **{key: value}))
        for key in ("base", "target", "release_manifest", "release_checksums", "package_driver", "artifact_index"):
            for value in (b"", bytearray(args[key])):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    build(**dict(args, **{key: value}))

    def test_only_the_fixed_script_inventory_is_accepted(self):
        for key, member in (("drivers", "scripts/linux_tui_guest.py"),
                            ("arch_scripts", "base/arch_install.sh")):
            _, _, args = fixture("arch")
            original = args[key]
            for variant in ("extra", "removed", "mutable", "oversize"):
                replacement = dict(original)
                if variant == "extra":
                    replacement["target/../unsafe"] = b"unexpected"
                elif variant == "removed":
                    replacement.pop(member)
                elif variant == "mutable":
                    replacement[member] = bytearray(original[member])
                else:
                    replacement[member] = b"x" * ((4 << 20) + 1)
                with self.subTest(key=key, variant=variant), self.assertRaises(ValueError):
                    build(**dict(args, **{key: replacement}))

    def test_mixed_release_or_build_is_refused(self):
        _, _, args = fixture("rpm")
        _, _, other = fixture("arch")
        variants = (
            dict(base=b"wrong base"),
            dict(target=b"wrong build"),
            dict(artifact_index=other["artifact_index"]),
            dict(artifact_index=args["artifact_index"] * 2),
            dict(release_checksums=other["release_checksums"]),
            dict(release_manifest=other["release_manifest"]),
        )
        for changed in variants:
            with self.subTest(key=next(iter(changed))), self.assertRaises(ValueError):
                build(**dict(args, **changed))

    def test_recipe_retains_the_independent_checkout_and_build_checks(self):
        guest, _, args = fixture()
        built = build(**args)
        changed = dict(guest.drivers)
        changed["scripts/linux_tui_guest.py"] += b" "
        with self.assertRaises(ValueError):
            recipe._stage(replace(guest, drivers=changed), built)
        with self.assertRaises(ValueError):
            recipe._build(replace(guest, target="a" * 64), built)
        # Recomputing a manifest cannot authenticate a substituted driver.
        substituted = build(**dict(args, package_driver=b"wrong checkout"))
        with self.assertRaises(ValueError):
            recipe._stage(guest, substituted)


if __name__ == "__main__":
    unittest.main()
