"""Exercise the fixed installation inventory without a VM or an external command."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest

if sys.platform != "linux":
    raise unittest.SkipTest("The installed application proof requires Linux")

from scripts import test_linux_tui_package_recipe as package
from scripts import test_linux_tui_package_stage as stage
from scripts import test_linux_tui_transcripts as replay
from scripts import test_linux_tui_update_recipe as update
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_records import Records
from scripts.integration.linux_tui_session import Scope


def scope(key, guest, binding="1"*64, frozen="2"*64):
    return Scope(guest.source, "synthetic", key, "direct", guest.deployment, guest.boot,
                 guest.correlation, binding, frozen)


class ProfileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Records(Path(tmp.name).resolve())

    def test_exact_fifteen_rows_and_420_named_checks(self):
        rows = profiles.definition()
        self.assertEqual([row["caseId"] for row in rows], [f"T{i:02d}" for i in range(1,16)])
        self.assertEqual([row["family"] for row in rows], ["deb","rpm","arch"]*5)
        self.assertEqual([row["profile"] for row in rows], ["live-ssh","fresh","fresh", *(["upgrade"]*3),
                         *(["update-keyboard"]*3), *(["update-mixed"]*3), *(["update-mouse"]*3)])
        self.assertEqual(sum(len(row["outcomes"]) for row in rows),420)
        self.assertEqual(len(set(rows[0]["outcomes"])),87)
        self.assertEqual(rows[0]["tokens"], ["fresh","autostart","live","ssh","ssh-drop"])
        for method in ("keyboard","mixed","mouse"):
            self.assertEqual(sum("-" + method + "-" in case for row in rows for case in row["outcomes"]),140)

    def verify(self, context, guest, inputs, owner):
        records = self.root.folder("session-" + context.case.lower(), create=True)
        args = records, context, "guard", guest, inputs
        result = profiles.run(*args, operator=owner)
        self.assertEqual(result, profiles.run(*args))
        original, verdict = result
        self.assertEqual(len(original["jobs"]), len(owner.effects))
        self.assertEqual(verdict["cases"], list(profiles.CASES[context.case].expected))
        self.assertEqual(verdict["proofs"].keys(), {profiles.CASES[context.case].profile})
        with self.assertRaises(ValueError):
            profiles.run(records, replace(context, route="mcp"), "guard", guest, inputs)
        with self.assertRaises(ValueError):
            profiles.run(*args,operator=owner)

    def test_fresh_rpm_arch_and_three_upgrades(self):
        for key in ("T02","T03","T04","T05","T06"):
            with self.subTest(case=key):
                case = profiles.CASES[key]
                guest, _, params = stage.fixture(case.family, case.mode)
                inputs = stage.build(**params)
                sample = package.SessionStub(self.root.folder(key.lower(), create=True).path, guest, inputs)
                pair = ["install","deps"] if case.family == "deb" else ["deps","install"]
                order = ["init","upload-pack","upload-drivers-a", *pair, "preflight","exercise",package.UPLOAD,
                         *(package.PREFIX + v for v in ("seal","status","collect"))]

                def reply(label, command, files):
                    if files is None:
                        return sample.response(label)
                    if label == package.UPLOAD:
                        sample.prepare(files)
                    return replay.uploaded(files)

                phases = [(0,"package-exercise"),(10,"package-collect")]
                self.verify(scope(key,guest), guest, inputs, replay.Operator(self,order,phases,reply,None))

    def test_three_install_methods_on_each_native_package_family(self):
        for key, case in profiles.CASES.items():
            if not case.update:
                continue
            with self.subTest(case=key):
                sample = update.Offline(self,self.root.folder(key.lower(),create=True).path,case.distribution,
                                        case.profile.removeprefix("update-"))
                g, original = sample.guest, sample.inputs
                context = scope(key,g,original.binding_sha256,original.frozen_sha256)
                inputs = profiles.updater_inputs(
                    context,g,stage=original.stage,size=original.target_size,admitted_ns=original.admitted_ns,
                    observer_pid=original.observer_pid,
                    process=dict(qemuPid=original.qemu_pid,startTicks=original.qemu_start_ticks),
                    launcher_sha256=original.base_launcher_sha256,receipt=original.fixture_receipt,
                    verification=original.fixture_verification)
                self.assertEqual(inputs,original)

                def reply(label, command, files):
                    options = {"files":files} if files else {}
                    sample.steps[label] = (command,options)
                    sample.responses[label] = sample.response(label,command,options)
                    return sample.responses[label]

                operator = replay.Operator(self,update.ORDER,update.APPROVALS,reply,inputs.stage.wire)
                self.verify(context,g,inputs,operator)

    def test_wrong_profile_or_missing_capability_is_rejected_before_authorization(self):
        guest, inputs, _ = stage.fixture()
        for key in ("T01","T02","T04","T07"):
            with self.subTest(case=key),self.assertRaises(ValueError):
                profiles.run(self.root,scope(key,guest),"guard",guest,inputs,operator=object())
        self.assertEqual(self.root.inventory(), set())
