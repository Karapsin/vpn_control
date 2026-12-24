"""Offline preparation must account for every destructive action and its observations."""
from __future__ import annotations

import json
from pathlib import Path
import shlex
import tempfile
import unittest

from agent_tools import android_acceptance_runner as runner
from agent_tools.linux_acceptance_transport import journal
from scripts.android_parity import PACKAGE


class PreparationTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.guest = dict(serial="emulator-5620", api=35, avd="test", bootId="boot", uid="2000",
                          abi="x86_64", heapGrowthLimit="256m")
        journal(self.root / "deployment.json", dict(lease=dict(binding=self.guest, bootId="boot")))
        self.packages = {name: dict(package=PACKAGE, sha256=str(i) * 64, version=f"2.1.{i}",
                                    versionCode=(820 + i) * 20, signerSha256="b" * 64)
                         for i, name in enumerate(("prior", "base", "target"))}
        self.frozen = dict(tooling=dict(family="/test"), packages=self.packages)
        self.installed("target")
        self.jobs = []

    def installed(self, slot):
        self.slot = slot
        package = self.packages[slot]
        self.app = dict(package, path="/data/app/test/base.apk", installedSha256=package["sha256"])
        self.prior = dict(controllerId="old", configurationRevision=2, operations=[], receipt=None,
                          installed=self.app, deployment=self.guest)

    def record(self, args, stdout="", code=0):
        now = len(self.jobs) * 10
        job = dict(argv=args, startedNs=now, endedNs=now + 1, input=None,
                   stdout=stdout.encode(), stderr=b"", returncode=code)
        self.jobs.append(job)
        return job

    def adb(self, *args, stdout="", code=0):
        return self.record(["adb", "-s", self.guest["serial"], *args], stdout, code)

    def shell(self, *args, stdout="", code=0):
        return self.adb("shell", "-T", shlex.join(args), stdout=stdout, code=code)

    def public(self, name, data, owner="old"):
        result = dict(schemaVersion=1, final=True, code="OK", ok=True, controllerId=owner,
                      requestId=str(len(self.jobs)), configurationRevision=2 if owner == "old" else 0, data=data)
        return self.record(["vpn-control", "--android", "--serial", self.guest["serial"], "--json", *name.split()],
                           json.dumps(result))

    def sessions(self):
        return self.shell("dumpsys", "package", "installs", stdout="Active install sessions:\n"
                          "  None\nFinalized install sessions:\nHistorical install sessions:\n")

    def devices(self):
        self.adb("emu", "avd", "name", stdout="test\nOK\n")
        self.shell("cat", "/proc/sys/kernel/random/boot_id", stdout="boot")
        self.shell("id", "-u", stdout="2000")
        self.shell("getprop", "ro.build.version.sdk", stdout="35")
        self.shell("getprop", "ro.product.cpu.abi", stdout="x86_64")
        self.shell("getprop", "dalvik.vm.heapgrowthlimit", stdout="256m")
        self.shell("am", "get-current-user", stdout="0")
        self.shell("pm", "list", "packages", "org.vpncontrol.parity.")
        self.sessions()
        self.links = self.shell("ip", "link", stdout="1: lo: <LOOPBACK,UP> mtu 65536\n    link/loopback 00:00\n")
        self.services = self.shell("dumpsys", "activity", "services", PACKAGE,
                                   stdout="ACTIVITY MANAGER SERVICES (dumpsys activity services)\n  (nothing)\n")

    def metadata(self, slot):
        path = f"/test/apk/{slot}.apk"
        item = self.packages[slot]
        self.record(["aapt", "dump", "badging", path],
                    f"package: name='{PACKAGE}' versionCode='{item['versionCode']}' versionName='{item['version']}'\n"
                    "native-code: 'x86_64'\n")
        self.record(["apksigner", "verify", "--print-certs", path],
                    "Signer #1 certificate SHA-256 digest: " + item["signerSha256"] + "\n")

    def application(self):
        self.metadata(self.slot)
        self.shell("pm", "path", PACKAGE, stdout="package:" + self.app["path"])
        digest = self.shell("sha256sum", self.app["path"], stdout=self.app["sha256"] + "  " + self.app["path"])
        self.shell("dumpsys", "package", PACKAGE, stdout=f"versionCode={self.app['versionCode']} minSdk=29\n"
                   f"versionName={self.app['version']}\nprimaryCpuAbi=x86_64\n")
        return digest

    def stopped(self, owner="old"):
        status = dict(runtimeObservation="stopped", runtimeRunning=False, runtimeId=None, activeLocationId=None,
                      activeMode=None, runtimeStartedAt=None, restartRequired=False)
        update = dict(phase="idle", checked=False, installRecoveryUnavailable=False,
                      legacyInstallerPins=0, installReceipt=None)
        self.public("status", status, owner)
        if owner == "old":
            self.public("operations list", dict(operations=[]), owner)
        self.public("updates status", update, owner)
        self.public("status", status, owner)
        self.public("operations list", dict(operations=[]), owner)

    def reset(self):
        self.previous = dict(case="P02", terminal=self.prior)
        self.case = "C01"
        command = ["pm", "clear", "--user", "0", PACKAGE]
        journal(self.root / "before-reset.json", self.previous)
        journal(self.root / "reset-intent.json", dict(before=self.prior, command=command))
        journal(self.root / "reset-complete.json", dict(before="old", controllerId="new", configurationRevision=0))
        self.devices()
        self.application()
        self.stopped()
        self.clear = self.shell(*command, stdout="Success\n")
        self.exited = self.shell("pidof", PACKAGE, code=1)
        self.digest = self.application()
        self.source = self.public("source show", dict(mode="subscription", subscriptionId=""), "new")

    def installer(self):
        self.case = "I07"
        self.installed("base")
        self.previous = dict(stage="complete", case="I02", device=self.guest, controller="old",
                             terminal=None, installed=self.app)
        identity = {k: v for k, v in self.app.items() if k not in {"path", "installedSha256"}}
        journal(self.root / "uninstall-intent.json", dict(case=self.case, before=self.prior))
        journal(self.root / "install-intent.json", dict(case=self.case, source=identity, device=self.guest))
        journal(self.root / "installed.json", self.app)
        self.devices()
        for slot in ("prior", "base", "target"):
            self.metadata(slot)
        self.devices()
        self.application()
        self.stopped()
        self.setting = self.public("settings show", {"validation.retry-count": 3})
        self.application()
        self.uninstall = self.adb("uninstall", PACKAGE, stdout="Success\n")
        self.absent = self.shell("pm", "list", "packages", PACKAGE)
        self.install = self.adb("install", "/test/apk/base.apk", stdout="Performing Streamed Install\nSuccess\n")
        self.application()
        self.stopped("new")
        self.sessions()

    def verify(self, jobs, previous=None):
        runner._preparation(self.root, self.case, previous or self.previous, self.app, jobs, self.frozen, self.guest)

    def test_initial_install_requires_a_pristine_guest_and_no_extra_product_commands(self):
        self.case = "C02"
        self.previous = None
        journal(self.root / "install-intent.json", dict(package=PACKAGE, deployment=self.guest))
        self.devices()
        absent = self.shell("pm", "list", "packages", PACKAGE)
        self.adb("install", "/test/apk/target.apk", stdout="Success\n")
        self.application()
        self.verify(self.jobs)
        with self.assertRaises(ValueError):
            self.verify([job for job in self.jobs if job is not absent])
        self.public("settings set language en", {}, "new")
        with self.assertRaises(ValueError):
            self.verify(self.jobs)

    def test_reset_cannot_accept_a_different_caller_or_boot_after_clear(self):
        self.reset()
        for args, changed in ((("id", "-u"), "0"), (("cat", "/proc/sys/kernel/random/boot_id"), "other")):
            self.shell(*args, stdout=changed)
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.verify(self.jobs)
            self.jobs.pop()

    def test_reset_links_previous_result_owner_transition_and_actual_command(self):
        self.reset()
        self.verify(self.jobs)
        with self.assertRaisesRegex(ValueError, "another case"):
            self.verify(self.jobs, {"case": "P08"})
        for job in self.jobs:
            with self.subTest(missing=job["argv"]), self.assertRaises((ValueError, AssertionError)):
                self.verify([other for other in self.jobs if other is not job])
        with self.assertRaises(ValueError):
            self.verify(self.jobs + [self.clear])

    def test_apparent_success_cannot_hide_changed_process_device_or_new_configuration(self):
        self.reset()
        for job, delta in ((self.links, dict(stdout=self.links["stdout"] + b"7: tun0: <UP>\n")),
                           (self.services, dict(stdout=self.services["stdout"] + b".vpn.AndroidVpnService\n")),
                           (self.clear, dict(stdout=b"Failure")), (self.clear, dict(returncode=1)),
                           (self.clear, dict(argv=["adb", "-s", "other", *self.clear["argv"][3:]])),
                           (self.digest, dict(stdout=b"wrong")), (self.exited, dict(returncode=0, stdout=b"432")),
                           (self.source, dict(stdout=self.source["stdout"].replace(b"new", b"old")))):
            with self.subTest(job=job["argv"], delta=delta), self.assertRaises((ValueError, AssertionError)):
                self.verify([dict(j, **delta) if j is job else j for j in self.jobs])

    def test_installer_requires_exact_previous_owner_receipt_and_uninstall(self):
        self.installer()
        self.verify(self.jobs)
        for field, value in (("controller", "stale"), ("terminal", {"pending": True}), ("installed", {}),
                             ("device", dict(self.guest, serial="foreign"))):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.verify(self.jobs, dict(self.previous, **{field: value}))
        for job in (self.setting, self.uninstall, self.absent, self.install, self.jobs[-1]):
            with self.subTest(missing=job["argv"]), self.assertRaises((ValueError, AssertionError)):
                self.verify([j for j in self.jobs if j is not job])
        with self.assertRaises(ValueError):
            self.verify(self.jobs + [self.uninstall])
        for job, fields in ((self.setting, dict(stdout=self.setting["stdout"].replace(b": 3", b": 4"))),
                            (self.install, dict(argv=[*self.install["argv"][:-1], "/test/apk/target.apk"])),
                            (self.uninstall, dict(stdout=b"Not Success")), (self.uninstall, dict(returncode=1))):
            with self.subTest(job=job["argv"]), self.assertRaises((ValueError, AssertionError)):
                self.verify([dict(j, **fields) if j is job else j for j in self.jobs])
