"""The paired fixture builds an older MSI from the target commit without changing the frozen version."""
import hashlib
import json
from pathlib import Path
import tempfile

from agent_tools import native_artifact_registry as registry
from agent_tools import native_artifact_reuse as reuse
from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as windows
from agent_tools import windows_scenario_host_job as host_job
from agent_tools.tests import test_native_scenario_windows as scenarios
from agent_tools.tests.test_windows_update_faults import fault_receipt


RESET = "windows-msi-base-reset"
BASE = "desktop-update-base-package"
TARGET = "desktop-package"
RECEIPT = "desktop-update-fixture-receipt"
FINGERPRINT = "f" * 64


class PairedBaseTests(scenarios.UpdateBase):
    def member(self, raw, name, kind, *, platform="windows", fingerprint=FINGERPRINT, wrong_kind=False):
        path = Path(tempfile.mkdtemp(dir=self.sources)) / name
        path.write_bytes(raw)
        record = registry.register_artifact(self.root, {
            "platform": platform, "artifactKind": "other" if wrong_kind else kind, "sourceSha": self.head, "sourceFingerprint": fingerprint,
            "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "localPath": str(path), "evidenceClass": "local-verified"})
        location = next(item for item in record["locations"] if item["localPath"] == str(path))
        return {"artifactId": record["artifactId"], "locationId": location["locationId"], "path": path}

    def pair(self, *, base=None, target=None, receipt=None):
        # Distinct bytes keep independent registry identities for each negative control.
        self.serial = getattr(self, "serial", 0) + 1
        data = self.fixture_receipt()
        members = []
        for build, kind, options in zip(data["builds"], (BASE, TARGET), (base, target)):
            raw = (build["label"] + str(self.serial)).encode() * 4096
            build["buildNumber"] = host_job.version_build(build["version"])
            asset, = build["assets"]
            asset.update(sha256=hashlib.sha256(raw).hexdigest(), sizeBytes=len(raw))
            members.append(self.member(raw, asset["fileName"], kind, **(options or {})))
        return (*members, self.register_receipt(data, **(receipt or {})))

    def register_receipt(self, data, **options):
        return self.member(json.dumps(data).encode(), "fixture-receipt.json", RECEIPT, **options)

    def admit(self, base, set_id, *, version="2.2.14", scenario=RESET, **changes):
        value = self.scenario_input(scenario, artifactSetId=set_id, productVersion=version, **changes)
        request = self.family_request(scenario, package=base["artifactId"], value=value)
        plan = execution.ScenarioPlan.from_mapping(request)
        row = windows.RECIPES[scenario]
        return windows.admitted_packages(self.root, plan, row, windows.scenario_input(self.root, plan, row))

    def test_reset_stages_only_the_older_msi_from_the_target_set(self):
        base, target, receipt = self.pair()
        set_id = self.freeze([base, target, receipt])
        frozen = reuse.artifact_set_verify_readonly(self.root, set_id)
        self.assertEqual(("verified", "2.2.15"), (frozen["verification"], frozen["productVersion"]))
        expected = {"basePackage": {"sha256": base["artifactId"].removeprefix("sha256-"),
                                    "bytes": base["path"].stat().st_size, "localPath": str(base["path"])}}
        self.assertEqual(expected, self.admit(base, set_id))
        target_asset = json.loads(receipt["path"].read_bytes())["manifest"]["assets"][0]
        fault_raw = b"MSI failing " * 5000
        fault = fault_receipt(target_asset, fault_raw)
        package = self.member(fault_raw, fault["output"]["asset"]["fileName"], "desktop-update-fault-package")
        evidence = self.member(json.dumps(fault).encode(), "native-install-failure.json", "desktop-update-fault-receipt")
        self.assertEqual(expected, self.admit(base, self.freeze([base, target, receipt, package, evidence])))
        for kind, item in ((BASE, base), (TARGET, target), (RECEIPT, receipt)):
            self.member(item["path"].read_bytes(), item["path"].name, kind)
        self.assertEqual(expected, self.admit(base, set_id))
        for item in (base, target, receipt):
            with self.subTest(changed=item["path"].name):
                raw = item["path"].read_bytes()
                item["path"].write_bytes(raw + b"changed")
                with self.assertRaises(windows.NativeScenarioWindowsError):
                    self.admit(base, set_id)
                item["path"].write_bytes(raw)

    def test_no_new_role_or_equal_version_shortcut(self):
        base, target, receipt = self.pair()
        set_id = self.freeze([base, target, receipt])
        for changes in ({"version": "2.2.15"}, {"version": "2.2.12"}, {"scenario": "windows-msi-base-install"},
                        {"scenario": "windows-packaged-cli-smoke", "version": "2.2.15"}, {"sourceSha": "1" * 40}):
            with self.subTest(changes=changes), self.assertRaises(windows.NativeScenarioWindowsError):
                self.admit(base, set_id, **changes)
        self.assertEqual(str(self.msi["path"]), self.admit(self.msi, self.set_id, version="2.2.15")["basePackage"]["localPath"])

    def test_all_three_windows_members_must_belong_to_the_same_verified_set(self):
        pair = self.pair()
        for item in pair:
            set_id = self.freeze([other for other in pair if other != item])
            with self.subTest(missing=item["path"].name), self.assertRaises(windows.NativeScenarioWindowsError):
                self.admit(pair[0], set_id)
        for role in ("base", "target", "receipt"):
            for change in ({"platform": "linux"}, {"fingerprint": "a" * 64}, {"wrong_kind": True}):
                with self.subTest(role=role, change=change):
                    members = self.pair(**{role: change})
                    set_id = self.freeze(members)
                    with self.assertRaises(windows.NativeScenarioWindowsError):
                        self.admit(members[0], set_id)

    def test_receipt_binds_both_builds_and_the_exact_base_asset(self):
        base, target, receipt = self.pair()
        for name, mutate in (
            ("base digest", lambda b, t: b["assets"][0].update(sha256="a" * 64)),
            ("base size", lambda b, t: b["assets"][0].update(sizeBytes=1)),
            ("base version", lambda b, t: b["assets"][0].update(displayVersion=t["version"])),
            ("base platform", lambda b, t: b["assets"][0].update(platform="linux")),
            ("base count", lambda b, t: b["assets"].append(b["assets"][0])),
            ("target digest", lambda b, t: t["assets"][0].update(sha256="a" * 64)),
            ("code fingerprint", lambda b, t: b.update(codeFingerprint="1" * 64)),
            ("source fingerprint", lambda b, t: t.update(sourceFingerprint="1" * 64)),
        ):
            with self.subTest(name=name):
                data = json.loads(receipt["path"].read_bytes())
                mutate(*data["builds"])
                data["manifest"]["assets"] = data["builds"][1]["assets"]
                set_id = self.freeze([base, target, self.register_receipt(data)])
                with self.assertRaises(windows.NativeScenarioWindowsError):
                    self.admit(base, set_id)

    def test_rejects_foreign_producer_and_noncanonical_types(self):
        base, target, receipt = self.pair()
        for mutate in (
            lambda r: r.update(nativeOs="Linux"),
            lambda r: r.update(schemaVersion=True),
            lambda r: r["manifest"].update(schemaVersion=2),
            lambda r: r["builds"][0].update(buildNumber=float(r["builds"][0]["buildNumber"])),
        ):
            data = json.loads(receipt["path"].read_bytes())
            mutate(data)
            set_id = self.freeze([base, target, self.register_receipt(data)])
            with self.assertRaises(windows.NativeScenarioWindowsError):
                self.admit(base, set_id)
