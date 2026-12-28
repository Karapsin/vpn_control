"""Synthetic package storage, source and Git pipes. No build, guest, Git or release access."""
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import test_linux_tui_package_recipe as samples
from scripts.integration import linux_tui_assets as assets
from scripts.integration import linux_tui_package_recipe as package
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_recipe import DRIVER, canonical, document, sha

SOURCE = "2" * 40


def pretty(doc):
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()


def write(path, data):
    if not path.parent.exists():
        for directory in reversed(path.parents):
            if not directory.exists():
                directory.mkdir(mode=0o700)
    path.unlink(missing_ok=True)
    path.write_bytes(data)
    path.chmod(0o400)


class Git:
    """Stand in for both Git calls, including the original batch framing."""

    DEVNULL, PIPE = object(), object()

    def __init__(self, base, current):
        self.trees = {assets._BASE: base, SOURCE: current}
        self.bad_mode = False
        self.truncate = False
        self.substitute = False
        self.queries = []

    def check_output(self, args, *, cwd, env, stderr):
        if env["GIT_NO_REPLACE_OBJECTS"] != "1" or env["GIT_ALLOW_PROTOCOL"] != "":
            raise AssertionError("unconfined object lookup")
        if args[2] == "rev-parse":
            revision = args[4].removesuffix("^{commit}")
            return revision.encode() + b"\n"
        revision = args[5]
        paths = assets._ARCH if revision == assets._BASE else (*assets._BUILD, assets._EXTRA)
        if args[2:] != ("ls-tree", "-r", "-z", revision, "--", *paths):
            raise AssertionError("unexpected source lookup")
        self.queries.append(revision)
        records, objects = [], []
        for name, data in sorted(self.trees[revision].items()):
            mode = "120000" if self.bad_mode else "100644"
            oid = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
            if self.substitute and revision == assets._BASE:
                data = b"x" * len(data)
            records.append(f"{mode} blob {oid}\t{name}\0".encode())
            objects.append(f"{oid} blob {len(data)}\n".encode() + data + b"\n")
        self.stdout = io.BytesIO(b"".join(objects)[:-1 if self.truncate else None])
        return b"".join(records)

    def Popen(self, args, **kwargs):
        if args[2:] != ("cat-file", "--batch"):
            raise AssertionError("unexpected batch command")
        self.stdin = io.BytesIO()
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stdout.close()
        self.stdin.close()

    def wait(self):
        return 0


class PackageAssets(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        self.root, self.directory = Path(home) / "source", Path(home) / "packages"
        guest, inputs = samples.fixture()
        self.drivers = guest.drivers
        self.scripts = {name: name.encode() for name in assets._SCRIPTS}
        self.scripts.update(self.drivers)
        self.scripts[DRIVER] = inputs.files[DRIVER]
        self.historical = {name: ("old:" + name).encode() for name in assets._ARCH}
        for name, data in self.scripts.items():
            write(self.root / name, data)
        tree = {**self.scripts, "gradle.properties": b"synthetic version"}
        self.git = Git(self.historical, tree)
        self.enterContext(patch.object(assets, "subprocess", self.git))
        entries = [f"{sha(data)}  {name}\n" for name, data in sorted(tree.items())
                   if name != "agent_tools/windows_document_client.py"]

        self.previous, self.targets, self.assets = {}, {}, {}
        published, lines = [], []
        for family, target in package._TARGETS.items():
            name = package.package.package_name(family, "2.3.19")
            self.previous[name] = base = b"old-" + family.encode()
            published.append(dict(packageType="arch-bundle" if family == "arch" else family,
                                  platform="linux", architecture="x86_64", displayVersion="2.3.19",
                                  sizeBytes=len(base), sha256=sha(base), fileName=name))
            self.targets[family] = data = b"built-" + family.encode()
            write(self.directory / "current" / target, data)
            self.assets[family] = dict(bytes=len(data), sha256=sha(data))
            lines.append(f"{sha(data)}  {target}\n")
        self.previous["update-manifest.json"] = canonical(dict(releaseTag="v2.3.19", assets=published))
        self.previous["SHA256SUMS.txt"] = "".join(f"{sha(d)}  {n}\n" for n, d in self.previous.items()).encode()
        self.publish()
        lines.append(f"{assets.live._RUNTIME}  {package._RUNTIME}\n")
        self.index = "".join(lines).encode()
        self.build = dict(assets=self.assets, source=SOURCE, sourceDigests=sha("".join(entries).encode()),
                          files=len(entries), pack="pack7", runtime=assets.live._RUNTIME, inventory=sha(self.index))
        write(self.directory / "index", self.index)
        write(self.directory / "build.json", pretty(self.build))

    def publish(self):
        rows = []
        for name, data in self.previous.items():
            write(self.directory / "previous" / name, data)
            rows.append(dict(name=name, digest="sha256:" + sha(data), size=len(data), state="uploaded"))
        raw = canonical(dict(targetCommitish=assets._BASE, tagName="v2.3.19", assets=rows,
                             isDraft=False, isPrerelease=False))
        write(self.directory / "previous.json", raw)
        self.enterContext(patch.object(assets, "_RELEASE", sha(raw)))

    def freeze(self):
        return assets.freeze(self.root, self.directory, SOURCE)

    def read(self, frozen, key="T01"):
        return assets.package_inputs(self.root, self.directory, SOURCE, frozen, profiles.CASES[key], self.drivers)

    def test_six_package_profiles_reach_original_stage_checks_and_live_inputs(self):
        frozen = document(canonical(self.freeze()))
        self.assertEqual(self.assets, frozen["assets"])
        self.assertEqual(len(frozen["previous"]), 5)
        self.assertEqual(frozen["files"]["index"], sha(self.index))
        self.assertEqual(frozen["scripts"][assets._EXTRA], sha(self.drivers[assets._EXTRA]))
        self.assertEqual(frozen["historical"], {k: sha(v) for k, v in self.historical.items()})
        self.assertEqual([SOURCE, assets._BASE], self.git.queries)
        for key in ("T01", "T02", "T03", "T04", "T05", "T06"):
            with self.subTest(key=key):
                case = profiles.CASES[key]
                guest, _ = samples.fixture(case.family, case.mode)
                inputs = self.read(frozen, key)
                self.assertEqual(case.mode, inputs.mode)
                self.assertEqual(self.index, inputs.artifact_index)
                guest = replace(guest, target=self.assets[case.family]["sha256"], drivers=self.drivers)
                package._build(guest, inputs)
                _, _, pins = package._stage(guest, inputs)
                self.assertEqual(self.assets[case.family]["sha256"], pins["targetSha256"])
                paths = document(inputs.files["manifest.json"])["packages"]
                self.assertEqual(self.previous[Path(paths["base"]).name], inputs.files[paths["base"]])
                self.assertEqual(self.targets[case.family], inputs.files[paths["target"]])
                if case.family == "arch":
                    for name, data in self.historical.items():
                        self.assertEqual(data, inputs.files["base/" + Path(name).name])
                        self.assertEqual(self.scripts[name], inputs.files["target/" + Path(name).name])
        self.assertEqual(self.git.queries, [SOURCE] + [assets._BASE] * 3)
        live = assets.continuation(self.root, frozen)
        self.assertEqual((57667840, assets.live._RUNTIME), (live.runtime_size, live.runtime_sha256))
        self.assertEqual([live.observer, live.ssh_owner, live.ssh_observer],
                         [self.scripts[n] for n in assets._CONTINUATION])

    def test_rejects_updater_and_noncanonical_cases_sources_and_drivers(self):
        frozen = self.freeze()
        for case in [c for c in profiles.CASES.values() if c.update] + [profiles.Case("T01", "ubuntu", "fresh")]:
            with self.subTest(case=case), self.assertRaises(ValueError):
                assets.package_inputs(self.root, self.directory, SOURCE, frozen, case, self.drivers)
        for source in ("HEAD", assets._BASE, "7" * 40):
            with self.subTest(source=source), self.assertRaises(ValueError):
                assets.freeze(self.root, self.directory, source)
        self.drivers[assets._EXTRA] += b"!"
        with self.assertRaises(ValueError):
            self.read(frozen)

    def test_binds_build_source_and_index_even_if_the_index_pin_is_replaced(self):
        for changed in (dict(files=True), dict(files=self.build["files"] + 1), dict(sourceDigests="0" * 64),
                        dict(runtime="a" * 64), dict(pack="../pack7"), dict(extra=1),
                        dict(assets={**self.assets, "deb": dict(self.assets["deb"], bytes=True)})):
            write(self.directory / "build.json", pretty(dict(self.build, **changed)))
            with self.subTest(field=next(iter(changed))), self.assertRaises(ValueError):
                self.freeze()
        for index in (self.index * 2, self.index.rstrip(), self.index.replace(b"  dist/", b"  ../dist/"),
                      self.index.replace(self.assets["arch"]["sha256"].encode(), b"d" * 64)):
            write(self.directory / "index", index)
            write(self.directory / "build.json", pretty(dict(self.build, inventory=sha(index))))
            with self.assertRaises(ValueError):
                self.freeze()

    def test_published_metadata_checksums_and_manifest_are_independent(self):
        raw = (self.directory / "previous.json").read_bytes()
        write(self.directory / "previous.json", raw + b"\n")
        with self.assertRaisesRegex(ValueError, "published release"):
            self.freeze()
        for name in ("update-manifest.json", "SHA256SUMS.txt"):
            data = self.previous[name]
            self.previous[name] = data.replace(b"2.3.19", b"2.3.18")
            self.publish()
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.freeze()
            self.previous[name] = data

    def test_all_selected_bytes_rechecked_without_other_family_or_observers(self):
        frozen = self.freeze()
        for name in ("previous/" + assets._PREVIOUS["deb"], "current/" + package._TARGETS["deb"],
                     "previous/SHA256SUMS.txt", "previous/update-manifest.json",
                     "index", "build.json", "previous.json"):
            path = self.directory / name
            raw = path.read_bytes()
            write(path, b"x" + raw[1:])
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.read(frozen)
            write(path, raw)
        for name in ("current/" + package._TARGETS["arch"], "previous/" + assets._PREVIOUS["arch"]):
            path = self.directory / name
            raw = path.read_bytes()
            write(path, b"x" + raw[1:])
            self.read(frozen)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.read(frozen, "T06")
            with self.assertRaises(ValueError):
                self.freeze()
            write(path, raw)
        write(self.directory / "build.json", pretty(dict(self.build, pack="pack9")))
        with self.assertRaisesRegex(ValueError, "records changed"):
            self.read(frozen)

    def test_changed_checkout_historical_blobs_and_invalid_git_streams(self):
        frozen = self.freeze()
        for name in (DRIVER, assets._EXTRA, *assets._ARCH, *assets._CONTINUATION):
            write(self.root / name, b"wrong")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Checkout"):
                self.freeze()
            if name in assets._CONTINUATION:
                self.read(frozen)
                with self.assertRaises(ValueError):
                    assets.continuation(self.root, frozen)
            elif name != assets._EXTRA:
                with self.assertRaises(ValueError):
                    self.read(frozen, "T03")
            write(self.root / name, self.scripts[name])
        with self.assertRaises(ValueError):
            assets.continuation(self.root, dict(frozen, runtime=dict(frozen["runtime"], bytes=True)))
        self.historical[assets._ARCH[0]] = b"changed"
        with self.assertRaisesRegex(ValueError, "Historical"):
            self.read(frozen, "T03")
        for field in ("bad_mode", "truncate"):
            setattr(self.git, field, True)
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.freeze()
            setattr(self.git, field, False)

    def test_historical_blob_contents_must_match_their_committed_object_ids(self):
        self.git.substitute = True
        with self.assertRaisesRegex(ValueError, "Git blob"):
            self.freeze()

    def test_fixed_inventory_private_modes_and_no_file_directory_or_checkout_aliases(self):
        frozen = self.freeze()
        path = self.directory / "current" / package._TARGETS["rpm"]
        extra = self.directory / "current" / "alternate.rpm"
        write(extra, b"unrelated")
        with self.assertRaises(ValueError):
            self.freeze()
        extra.unlink()
        for item, mode, original in ((path, 0o600, 0o400), (path.parent, 0o755, 0o700)):
            item.chmod(mode)
            with self.assertRaises(ValueError):
                self.read(frozen, "T02")
            item.chmod(original)
        duplicate = self.root / "other"
        duplicate.hardlink_to(path)
        with self.assertRaises(ValueError):
            self.read(frozen, "T02")
        duplicate.unlink()
        for item in (path, path.parent, self.root / DRIVER):
            item.rename(duplicate)
            item.symlink_to(duplicate)
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.read(frozen, "T02")
            item.unlink()
            duplicate.rename(item)


if __name__ == "__main__":
    unittest.main()
