"""Reopen Android child commands without requiring an emulator or an APK installation."""
from __future__ import annotations

from copy import deepcopy
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agent_tools import android_acceptance_runner as runner
from scripts.android_parity import PACKAGE, write_once


class AndroidReadbackTest(unittest.TestCase):
    """A valid child deployment and report cannot replace the observed device and package."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.api = 35
        self.serial = "emulator-5600"
        self.identity = dict(api=35, avd="vc35_0123456789abcd", serial=self.serial, bootId="guest-boot",
                             uid="2000", abi="x86_64", heapGrowthLimit="256m")
        lease = dict(bootId=self.identity["bootId"], binding=dict(api=35, serial=self.serial, avd=self.identity["avd"]),
                     actor=dict(bootId="host-boot"))
        worker = dict(pid=123, ticks=456, hostBootId="host-boot")
        self.start_record = dict(startedNs=1, correlationId="case-handle", workerSha256=runner.freeze.fingerprint(worker))
        write_once(self.root / "worker.json", worker)
        write_once(self.root / "executing.json", self.start_record)
        prepared = dict(identity=self.identity, daemon={"pid": 1234}, cliSha256="d" * 64)
        self.deployment = dict(main=dict(lease=lease, prepared=prepared))
        digest = runner.stage.inspect_file(Path(__file__).resolve().parents[2] / "scripts/android_parity.py")[0]
        self.rows = {}
        for phase in ("prepare", "observations", "after"):
            section = self.root / phase
            section.mkdir()
            write_once(section / "deployment.json", dict(lease=lease, server=prepared["daemon"], toolSha256=digest,
                                                          cliSha256=prepared["cliSha256"], adbSha256="e"*64))
            self.rows[phase] = []
        self.packages = {name: dict(package=PACKAGE, version=f"2.3.{n}", versionCode=(860+n)*20, sha256=digit*64,
                                    signerSha256="c"*64)
                         for n, (name, digit) in enumerate(zip(("prior", "base", "target"), "abd"), 12)}
        self.files = {k+".apk": {"sha256": v["sha256"]} for k, v in self.packages.items()}
        self.tooling = dict(family=str(self.root), sdk="/sdk", image="/cli",
                            sdkFiles={"platform-tools/adb": "e"*64}, files={"apk": self.files},
                            fixtureTools={k: dict(path=f"/bin/{k}") for k in ("java", "javac", "openssl")})
        self.frozen = dict(tooling=self.tooling, packages=self.packages,
                           inputs={"scripts/android_parity.py": {"sha256": digest}})
        self.device_path = "/data/app/~~ABC=/com.kardinal.vpncontrol-A1=/base.apk"
        self.adb = ["/sdk/platform-tools/adb", "-s", self.serial]
        self.tools = "/sdk/build-tools/35.0.0/"
        self.enterContext(patch.object(runner, "raw_commands", side_effect=lambda folder: iter(self.rows[folder.name])))
        self.enterContext(patch.object(runner, "_admission"))
        self.scenario = self.enterContext(patch.object(runner, "driver")).return_value
        self.case = "P01"
        self.prior = None
        self.start("prepare", 1)
        self.guest()
        self.shell("pm list packages " + PACKAGE, "")
        self.guest()
        self.job([*self.adb, "install", self.file("target")], "Success")
        self.installed()
        self.start("observations", 1001)
        self.guest()
        self.installed()
        self.job(["/cli/bin/vpn-control", "--android", "--serial", self.serial, "--json", "status"], "{}")
        self.guest()
        self.installed()
        self.start("after", 2001)
        self.guest()
        self.installed()
        target = self.packages["target"]
        installed = dict(target, path=self.device_path, installedSha256=target["sha256"])
        write_once(self.root / "prepare/install-intent.json", dict(deployment=self.identity, package=PACKAGE))
        write_once(self.root / "ready.json", dict(installed=installed, previous=None))
        write_once(self.root / "closed.json", dict(device=self.identity, installed=installed, endedNs=3000))

    def start(self, name, time):
        self.section, self.time = name, time

    def job(self, command, stdout):
        self.rows[self.section].append(dict(argv=command, stdout=stdout.encode(), stderr=b"", input=None,
                                            returncode=0, startedNs=self.time, endedNs=self.time+1))
        self.time += 2

    def shell(self, line, stdout):
        self.job([*self.adb, "shell", "-T", line], stdout)

    def guest(self):
        self.job([*self.adb, "emu", "avd", "name"], self.identity["avd"] + "\nOK\n")
        self.shell("cat /proc/sys/kernel/random/boot_id", "guest-boot")
        self.shell("id -u", "2000")
        self.shell("getprop ro.build.version.sdk", "35")
        self.shell("getprop ro.product.cpu.abi", "x86_64")
        self.shell("getprop dalvik.vm.heapgrowthlimit", "256m")

    def file(self, slot):
        return str(self.root / "apk" / (slot+".apk"))

    def metadata(self, slot):
        p = self.packages[slot]
        self.job([self.tools+"aapt", "dump", "badging", self.file(slot)],
                 f"package: name='{PACKAGE}' versionCode='{p['versionCode']}' versionName='{p['version']}'\n"
                 "native-code: 'x86_64'\n")
        self.job([self.tools+"apksigner", "verify", "--print-certs", self.file(slot)],
                 "Signer #1 certificate SHA-256 digest: " + p["signerSha256"] + "\n")

    def installed(self, slot="target"):
        p = self.packages[slot]
        self.metadata(slot)
        self.shell("pm path " + PACKAGE, "package:" + self.device_path)
        self.shell(shlex.join(["sha256sum", self.device_path]), p["sha256"] + "  " + self.device_path)
        self.shell("dumpsys package " + PACKAGE, f"versionCode={p['versionCode']} minSdk=29\n"
                   f"versionName={p['version']}\nprimaryCpuAbi=x86_64\n")

    def read(self):
        data = dict(case=self.case, api=self.api, measurements={}, startedNs=1000, endedNs=2000)
        path = self.root / "measured.json"
        if not path.exists():
            write_once(path, data)
        intent = dict(caseId=self.case, api=self.api, correlationId="case-handle")
        return runner.review(self.root, self.frozen, intent, self.deployment, self.prior)

    def test_preparation_cannot_predate_the_bound_worker_or_change_its_identity(self):
        self.assertEqual(self.read()["caseId"], self.case)
        path = self.root / "executing.json"
        for change in (dict(startedNs=50), dict(correlationId="other"), dict(workerSha256="a"*64)):
            path.unlink()
            write_once(path, dict(self.start_record, **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read()

    def reject(self, phase, alterations):
        self.assertEqual(self.read()["caseId"], self.case)
        original = self.rows[phase]
        for label, alter in alterations.items():
            with self.subTest(phase=phase, change=label):
                self.rows[phase] = changed = deepcopy(original)
                alter(changed)
                with self.assertRaises((ValueError, AssertionError)):
                    self.read()
        self.rows[phase] = original

    def test_postcheck_reopens_ordinary_guest_identity_and_every_installed_byte_witness(self):
        self.reject("after", {
            "missing digest": lambda r: r.pop(9),
            "privileged": lambda r: r[2].update(stdout=b"0"),
            "unrelated guest": lambda r: r[0].update(stdout=b"another\nOK\n"),
            "different API": lambda r: r[3].update(stdout=b"29"),
            "different boot": lambda r: r[1].update(stdout=b"rebooted"),
            "different serial": lambda r: r[8]["argv"].__setitem__(2, "emulator-5602"),
            "different ABI": lambda r: r[4].update(stdout=b"x86"),
            "different heap": lambda r: r[5].update(stdout=b"128m"),
            "unrelated package": lambda r: r[10].update(stdout=b"Unknown package"),
            "other signer": lambda r: r[7].update(stdout=r[7]["stdout"].replace(b"c"*64, b"f"*64)),
            "different signed build": lambda r: [j["argv"].__setitem__(-1, self.file("base")) for j in r[6:8]],
            "failed command": lambda r: r[5].update(returncode=1),
            "too early": lambda r: r[0].update(startedNs=1999),
            "unobserved extra mutation": lambda r: r.append(self.rows["prepare"][13]),
        })

    def test_provisioning_rejects_unrelated_binaries_missing_signers_and_invalid_package_manager(self):
        self.reject("prepare", {
            "unfrozen installation": lambda r: r[13]["argv"].__setitem__(-1, "/other/target.apk"),
            "foreign tools": lambda r: r[14]["argv"].__setitem__(0, "/another/aapt"),
            "missing signer": lambda r: r.pop(15),
            "guest mismatch": lambda r: r[3].update(stdout=b"29"),
            "manager mismatch": lambda r: r[18].update(stdout=b"Unknown package"),
            "wrong order": lambda r: r.insert(14, r.pop(15)),
        })

    def test_product_signatures_cannot_relabel_another_project_apk(self):
        self.reject("observations", {
            "command pair points elsewhere": lambda r: [j["argv"].__setitem__(-1, "/other/target.apk")
                                                        for j in r if j["argv"][-1] == self.file("target")],
            "untimely observation": lambda r: r[-1].update(endedNs=2001),
        })
        self.frozen["inputs"]["scripts/android_parity.py"]["sha256"] = "0"*64
        with self.assertRaises(ValueError):
            self.read()

    def test_proxy_probe_requires_the_frozen_compiler_source_and_guest_digest(self):
        self.case = "R08"
        self.start("observations", 1101)
        source = "agent_tools/fixtures/android_proxy_os_probe/ProxyProbe.java"
        path = self.root / "source" / source
        path.parent.mkdir(parents=True)
        path.write_bytes(b"java")
        self.frozen["inputs"][source] = {"sha256": runner.stage.inspect_file(path)[0]}
        probe = self.root / "observations/country-policy/probe"
        probe.mkdir(parents=True)
        dex = probe / "classes.dex"
        dex.write_bytes(b"dex")
        digest = runner.stage.inspect_file(dex)[0]
        remote = "/data/local/tmp/vpn-control-proxy-" + "a"*32 + "/classes.dex"
        self.job(["/bin/javac", "--release", "8", "-d", str(probe), str(path)], "")
        self.job([self.tools+"d8", "--min-api", "29", "--output", str(probe), str(probe/"ProxyProbe.class")], "")
        self.job([*self.adb, "push", str(dex), remote], "")
        for i in range(6):
            self.shell("sha256sum " + remote, digest + "  " + remote)
            if i != 5:
                self.shell(f"env CLASSPATH={remote} app_process /system/bin ProxyProbe id-{i}", "{}")
        self.shell("rm " + remote, "")
        self.reject("observations", {
            "foreign compiler": lambda r: r[-15]["argv"].__setitem__(0, "/unexpected/javac"),
            "foreign source": lambda r: r[-15]["argv"].__setitem__(-1, "/other/ProxyProbe.java"),
            "missing d8": lambda r: r.pop(-14),
            "inconsistent pushed dex": lambda r: r[-2].update(stdout=b"0"*64),
        })
        self.assertIs(self.scenario.validate.call_args.kwargs.get("frozen"), self.frozen)

    def test_storage_seeding_requires_the_manifest_signer_guest_digest_and_path_from_one_family(self):
        self.case = "D04"
        self.start("observations", 1101)
        directory = self.root/"storage"
        directory.mkdir()
        image = str(directory/"legacy.apk")
        files = {"legacy": "1"*64, "truncated": "2"*64, "witness": "3"*64}
        inputs = {"AndroidManifest.xml": "4"*64, "SettingsFixture.java": "5"*64}
        self.frozen["inputs"].update({"scripts/android_parity_storage/"+k: {"sha256": v} for k, v in inputs.items()})
        write_once(directory/"manifest.json", dict(inputs=inputs, files=files))
        manifest = {"manifest.json": {"sha256": runner.stage.inspect_file(directory/"manifest.json")[0]}}
        self.tooling["files"]["storage"] = {**manifest, **{k+".apk": {"sha256": v} for k, v in files.items()}}
        write_once(self.root/"observations/seed-intent.json", dict(name="legacy", fixture=files["legacy"]))

        def sign():
            self.job([self.tools+"apksigner", "verify", "--print-certs", image],
                     "Signer #1 certificate SHA-256 digest: " + self.packages["target"]["signerSha256"] + "\n")
            self.job([self.tools+"aapt", "dump", "badging", image], f"package: name='{PACKAGE}' versionCode='1'")
            self.metadata("target")

        sign()
        self.job([*self.adb, "uninstall", PACKAGE], "Success")
        self.shell("pm path " + PACKAGE, "")
        sign()
        self.job([*self.adb, "install", image], "Success")
        self.shell("pm path " + PACKAGE, "package:" + self.device_path)
        self.shell(shlex.join(["sha256sum", self.device_path]), files["legacy"] + "  " + self.device_path)
        self.job([*self.adb, "install", "-r", self.file("target")], "Success")
        self.installed()
        self.job([*self.adb, "uninstall", PACKAGE], "Success")
        self.shell("pm path " + PACKAGE, "")
        self.job([*self.adb, "install", self.file("target")], "Success")
        self.installed()
        self.reject("observations", {
            "foreign seed": lambda r: [j["argv"].__setitem__(-1, "/other/legacy.apk")
                                       for j in r if j["argv"][-1] == image],
            "mismatched signer": lambda r: r[23].update(stdout=b"unknown"),
            "missing installed hash": lambda r: r.pop(35),
            "deleted reinstall": lambda r: r.pop(-6),
        })
        self.tooling["files"]["storage"]["legacy.apk"]["sha256"] = "7"*64
        with self.assertRaises((ValueError, AssertionError)):
            self.read()

    def test_installer_observations_must_bridge_the_same_prepared_and_closed_packages_without_adb_replacement(self):
        self.case = "I06"
        # This case opens on base and replaces it through PackageInstaller.
        # Isolate the observation phase from independent reset and traffic checks.
        self.enterContext(patch.object(runner, "_preparation"))
        self.enterContext(patch.object(runner.observations, "fixtures"))
        ready = self.root / "ready.json"
        ready.unlink()
        base = self.packages["base"]
        write_once(ready, dict(installed=dict(base, path=self.device_path, installedSha256=base["sha256"]),
                               previous=None))
        self.rows["observations"].clear()
        self.start("observations", 1001)
        for slot in ("prior", "base", "target"):
            self.metadata(slot)
        self.guest()
        self.installed("base")
        self.job(["/cli/bin/vpn-control", "--android", "--serial", self.serial, "--json", "status"], "{}")
        self.installed("target")
        self.guest()
        closed = runner.stage._read(self.root/"closed.json")
        write_once(self.root/"measured.json", dict(case=self.case, api=35, startedNs=1000, endedNs=2000,
                   measurements=dict(installed=closed["installed"], device=self.identity)))

        def relocated(rows, index):
            other = "/data/app/unrelated/base.apk"
            rows[index]["stdout"] = ("package:" + other).encode()
            rows[index+1]["argv"][-1] = "sha256sum " + other
            rows[index+1]["stdout"] = rows[index+1]["stdout"].replace(self.device_path.encode(), other.encode())

        self.reject("observations", {
            "other opening location": lambda r: relocated(r, 14),
            "other closing location": lambda r: relocated(r, 20),
            "other guest after replacement": lambda r: r[24].update(stdout=b"different-boot"),
            "adb substituted for PackageInstaller": lambda r: r.insert(17, dict(
                r[17], argv=[*self.adb, "install", "-r", self.file("target")], stdout=b"Success")),
        })
