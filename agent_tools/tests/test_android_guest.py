"""Negative checks for original Android launch and independent constrained-heap observations."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent_tools import android_acceptance_guest as guest
from agent_tools.tests.test_android_acceptance_guest import GuestFixture, save, update


@unittest.skipUnless(sys.platform == "linux", "Local Linux emulator")
class AndroidLaunchProofTests(GuestFixture, unittest.TestCase):
    def test_actor_paths_and_original_generation_must_match_sdk(self):
        path = self.create()
        lease = self.identity()["lease"]
        for exe in ("/usr/bin/cat", self.sdk + "/emulator/emulator"):
            altered = dict(lease["actor"], exe=exe)
            save(path / "actor.json", altered)
            update(path / "ready.json", actor=altered)
            self.replace_binding(path)
            with self.subTest(exe=exe), self.assertRaises(ValueError):
                self.identity()
        save(path / "actor.json", lease["actor"])
        save(path / "ready.json", lease)
        self.replace_binding(path)
        altered = dict(self.daemon, exe="/other/platform-tools/adb")
        save(path / "adb-actor.json", altered)
        update(path / "prepared.json", daemon=altered)
        with self.subTest(exe=altered["exe"]), self.assertRaises(ValueError):
            self.identity()

    def test_reopen_launch_records_after_guest_home_has_been_removed(self):
        path = self.create()
        binding = self.identity()["lease"]["binding"]
        self.assertFalse(Path(binding["home"]).exists())
        for name, fields in (("spawn", {"pid": 999}), ("launch", {"deployment": self.role}),
                             ("launch", {"configSha256": "0" * 64}), ("launch", {"argv": ["emulator"]}),
                             ("create-intent", {"argv": ["avdmanager"]}), ("adb-intent", {"argv": ["adb"]})):
            file = path / (name + ".json")
            initial = guest.stage._read(file)
            update(file, **fields)
            with self.subTest(record=name, fields=fields), self.assertRaises(ValueError):
                self.identity()
            save(file, initial)
        config = path / "created.ini"
        original = config.read_text()
        for text in (original.replace("android-35", "android-29"), original + "image.sysdir.1=other/\n",
                     original.replace("x86_64", "arm64-v8a")):
            config.write_text(text)
            update(path / "launch.json", configSha256=hashlib.sha256(config.read_bytes()).hexdigest())
            with self.subTest(config=text), self.assertRaises(ValueError):
                self.identity()

    def test_missing_provenance_or_cleanup_cannot_be_replaced_by_two_broadcasts(self):
        _, memory, _ = self.memory_proof()
        self.assertEqual(2, len(self.identity()["heap"]["observations"]))
        commands = list(guest.raw_commands(memory))
        for i in range(len(commands)):
            if i in (21, 23):
                continue  # Broadcasts are separately covered by AndroidGuestTests.
            shortened = commands[:i] + commands[i+1:]
            with self.subTest(omitted=i), patch.object(guest, "raw_commands", return_value=shortened), \
                    self.assertRaises(ValueError):
                self.identity()

    def test_replaced_manifest_heap_intent_and_owner_ledger_are_rejected(self):
        path, memory, _ = self.memory_proof()
        self.assertEqual(2, len(self.identity()["heap"]["observations"]))
        for file, fields in ((path / "heap-intent.json", {"previousZygote": "999"}),
                             (memory / "probe-manifest.json", {"inputs": {}})):
            original = guest.stage._read(file)
            update(file, **fields)
            with self.subTest(file=file.name), self.assertRaises(ValueError):
                self.identity()
            save(file, original)
        ledger = memory / "probe-ownership.jsonl"
        original = ledger.read_text()
        ledger.write_text(original.replace("10113", "10112"))
        with self.subTest(field="uid"), self.assertRaises(ValueError):
            self.identity()
        ledger.write_text(original)
        self.frozen["tooling"]["files"]["probes"]["included.apk"]["sha256"] = "3" * 64
        with self.subTest(field="probeBytes"), self.assertRaises(ValueError):
            self.identity()


class AndroidImageProofTests(unittest.TestCase):
    def sdk(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name).resolve()
        programs = ("platform-tools/adb", "emulator/emulator", "build-tools/35.0.0/aapt",
                    "build-tools/35.0.0/aapt2", "build-tools/35.0.0/d8",
                    "build-tools/35.0.0/lib/d8.jar", "build-tools/35.0.0/zipalign",
                    "build-tools/35.0.0/apksigner", "build-tools/35.0.0/lib/apksigner.jar",
                    "platforms/android-35/android.jar", "cmdline-tools/latest/bin/avdmanager",
                    "emulator/qemu/linux-x86_64/qemu-system-x86_64-headless")
        for item in programs:
            (path / item).parent.mkdir(parents=True, exist_ok=True)
            (path / item).write_text(item)
        for api in (29, 35):
            root = path / f"system-images/android-{api}/google_apis/x86_64"
            root.mkdir(parents=True)
            for name in ("kernel-ranchu", "ramdisk.img", "system.img", "vendor.img", "userdata.img",
                         "source.properties", "package.xml", "build.prop"):
                (root / name).write_text(f"{name}-{api}")
        return path

    def test_image_replacement_rejects_same_size_and_restored_mtime(self):
        sdk = self.sdk()
        freeze = guest.freeze._sdk
        before = freeze(sdk)
        image = sdk / "system-images/android-29/google_apis/x86_64/system.img"
        old = image.stat()
        image.write_bytes(b"A" * old.st_size)
        os.utime(image, ns=(old.st_atime_ns, old.st_mtime_ns))
        self.assertNotEqual(before, freeze(sdk))
        with self.assertRaises(ValueError):
            freeze(sdk, previous=before)

    def test_each_platform_requires_independent_regular_image_files(self):
        sdk = self.sdk()
        image = sdk / "system-images/android-35/google_apis/x86_64/vendor.img"
        image.unlink()
        with self.subTest(observation="missing"), self.assertRaises((ValueError, OSError)):
            guest.freeze._sdk(sdk)
        image.symlink_to(sdk / "system-images/android-29/google_apis/x86_64/vendor.img")
        with self.subTest(observation="indirect"), self.assertRaises(ValueError):
            guest.freeze._sdk(sdk)

    def test_api35_can_create_userdata_from_its_data_directory(self):
        sdk = self.sdk()
        image = sdk / "system-images/android-35/google_apis/x86_64"
        (image / "userdata.img").unlink()
        (image / "data").mkdir()
        (image / "data" / "seed").write_bytes(b"test")
        first = guest.freeze._sdk(sdk)
        self.assertEqual(first, guest.freeze._sdk(sdk, previous=first))
        (image / "data" / "seed").unlink()
        with self.assertRaises(ValueError):
            guest.freeze._sdk(sdk, previous=first)
