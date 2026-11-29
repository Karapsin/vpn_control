"""Captured operator-caller regressions over real local APIs; native staging is denied.

The fixtures contain exact AST fragments and hash-bound lineage, never private
caller metadata. Synthetic identities below are test data and confer no admission.
Windows process, UAC and cleanup acceptance still requires original native runs.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from agent_tools import native_artifact_registry as registry
from agent_tools import native_scenario_bundle as bundles
from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as native
from agent_tools import source_module_loader as loader
from agent_tools import windows_uac_decision as uac
from agent_tools.tests.test_native_vm_spec import request as vm_request

REPOSITORY = Path(bundles.__file__).resolve().parents[1]
FIXTURES = Path(__file__).with_name("fixtures") / "operator_caller_preflight"
MACHINE = "33333333-4444-4555-8666-777777777777"
OPERATION = "44444444-5555-4666-8777-888888888888"
SID = "S-1-5-21-1-2-3-1004"
BOOT = "22222222-3333-4444-8555-666666666666"


class StagingDenied(BaseException):
    """A test barrier, never a successful remote/native result."""


def fragment(name):
    body = (FIXTURES / name).read_bytes()
    provenance = json.loads((FIXTURES / "provenance.json").read_text())
    record = next(item for item in provenance["fragments"] if item["file"] == name)
    if hashlib.sha256(body).hexdigest() != record["fragmentSha256"]:
        raise AssertionError("Captured caller fragment changed without its provenance")
    return body


def write_json(root, relative, value):
    path = root / relative
    current = root
    for part in path.relative_to(root).parts[:-1]:
        current /= part
        current.mkdir(mode=0o700, exist_ok=True)
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path


def install_original_binding(root):
    spec = vm_request()
    spec.update(deploymentId=MACHINE, host="fixture", root="/owned/vm")
    setup = {"imageName": "Windows 11 Pro", "locale": "en-US", "user": "fixture", "administrator": "fixtureadmin"}
    value = {"spec": spec, "setup": setup, "context": {"hostBootId": BOOT, "pending": []},
             "correlationId": "a" * 32, "mode": "start", "callerSha256": "b" * 64}
    write_json(root, ".rag_index/windows-vm-deploy-intents/" + MACHINE + ".intent.json", value)


@unittest.skipUnless(os.name == "posix", "private native coordinator metadata requires POSIX")
class InitializerTests(unittest.TestCase):
    def run_initializer(self, fixture):
        with tempfile.TemporaryDirectory(prefix="operator-init-") as directory:
            root = Path(directory)
            install_original_binding(root)
            source = loader.SourceSession(REPOSITORY / "agent_tools", "readiness_windows_registration")
            scope = {"root": REPOSITORY, "source": source, "loader": loader}
            calls = []
            try:
                backend = loader.Adapter(REPOSITORY / "agent_tools", "readiness_windows", session=source).WindowsBackend
                exec(compile(fragment(fixture), fixture, "exec"), scope)
                scope.update(root=root, machine=MACHINE, sid=SID)

                def deny(instance, mode, operation, deadline, **options):
                    calls.append((mode, instance.root, instance.expected_sid, deadline, options))
                    raise StagingDenied()

                with mock.patch.object(backend, "_run", deny):
                    exec(compile(fragment("observation_frontier.source"), "observation_frontier.source", "exec"), scope)
            finally:
                source.close()
            return calls

    def test_actual_missing_registration_and_timer_beforeimages_fail_before_native_staging(self):
        for fixture, missing in (("initializer.registration_before.source", "registration"),
                                 ("initializer.timer_before.source", "time")):
            with self.subTest(fixture=fixture), self.assertRaisesRegex(NameError, "name '" + missing + "' is not defined"):
                self.run_initializer(fixture)

    def test_fixed_initialization_reaches_real_backend_staging_frontier(self):
        with self.assertRaises(StagingDenied):
            self.run_initializer("initializer.fixed.source")


@unittest.skipUnless(os.name == "posix", "private native coordinator metadata requires POSIX")
class CapturedSiblingInitializerTests(unittest.TestCase):
    def binding_frontier(self, initializer):
        manifest = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                    for directory in (REPOSITORY / "agent_tools", REPOSITORY / "scripts")
                    for path in directory.rglob("*.py") if "__pycache__" not in path.parts}
        scope = {"root": REPOSITORY, "loader": loader, "manifest": manifest}
        try:
            exec(compile(fragment(initializer), initializer, "exec"), scope)
            with tempfile.TemporaryDirectory(prefix="operator-sibling-") as directory:
                scope.update(root=Path(directory), MACHINE=MACHINE)
                exec(compile(fragment("nf5.binding_frontier.source"), "nf5.binding_frontier.source", "exec"), scope)
        finally:
            if "source" in scope:
                scope["source"].close()

    def test_captured_missing_registration_fails_before_original_binding(self):
        with self.assertRaisesRegex(NameError, "name 'registration' is not defined"):
            self.binding_frontier("nf5.initializer.before.source")

    def test_fixed_adapters_reach_real_original_intent_file_guard(self):
        # The genuine public reader refuses an absent original intent. No fake
        # admission or binding is adopted, and no transport is contacted.
        with self.assertRaises(FileNotFoundError):
            self.binding_frontier("nf5.initializer.fixed.source")


@unittest.skipUnless(os.name == "posix", "private native coordinator metadata requires POSIX")
class ProfileOrderingTests(unittest.TestCase):
    @contextlib.contextmanager
    def context(self, *, profile):
        with tempfile.TemporaryDirectory(prefix="operator-profile-") as directory:
            root = Path(directory)
            install_original_binding(root)
            plan = {"scenarioId": "windows-scoped-tun.restart-deny", "host": "fixture", "environment": MACHINE,
                    "bundleHash": "a" * 64, "artifactIds": {"bundleManifest": "sha256-" + "a" * 64}, "correlationId": OPERATION}
            execution.ScenarioPlan.from_mapping(plan)
            write_json(root, ".rag_index/native-scenario-executions/" + OPERATION + ".json",
                       {"journalVersion": 1, "plan": plan, "state": "submitted", "identity": None,
                        "lastReason": "test-fixture", "evidencePaths": []})
            write_json(root, ".rag_index/native-scenario-windows/" + OPERATION + "/uac-context.json",
                       {"operationRoot": "C:\\Users\\fixture\\AppData\\Local\\VpnControlOrdinary-" + OPERATION,
                        "ordinarySid": SID, "ordinarySessionId": 2, "bootFileTimeUtc": "134368653065000000"})
            (root / ".runtime").mkdir(mode=0o700, exist_ok=True)
            if profile:
                width, height = 640, 400
                pixels = bytearray(b"\xc8\xc8\xc8" * width * height)
                for y in range(30, 40):
                    for x in range(30, 40):
                        pixels[(y * width + x) * 3:(y * width + x) * 3 + 3] = b"\x10\x10\x10"
                frame = b"P6\n640 400\n255\n" + bytes(pixels)
                uac.reviewed_uac_profile(root, MACHINE, "vpn-broker", frame, [[20, 20, 80, 50]], [20, 300, 200, 320], 0)
            inputs = {"host": "fixture", "environment": MACHINE, "correlationId": OPERATION,
                      "prompt": "vpn-broker", "decision": "deny"}
            yield {"native": native, "uac": uac, "root": root, "machine": MACHINE, "mode": "review", "inputs": inputs}

    def check_stops_before_action(self, guard):
        with self.context(profile=False) as scope, mock.patch.object(uac, "_send", side_effect=StagingDenied) as send:
            with self.assertRaisesRegex(ValueError, "broker profile must exist"):
                exec(compile(fragment(guard), guard, "exec"), scope)
                exec(compile(fragment("profile_review_action.source"), "profile_review_action.source", "exec"), scope)
            self.assertEqual(0, send.call_count)

    def test_unfixed_ordering_counterfactual_and_fixed_preflight(self):
        with self.assertRaises(StagingDenied):
            self.check_stops_before_action("profile_guard.before.source")
        self.check_stops_before_action("profile_guard.after.source")

    def test_original_execute_without_profile_refuses_before_contact(self):
        with self.context(profile=False) as scope, mock.patch.object(uac, "_send", side_effect=StagingDenied) as send:
            exec(compile(fragment("profile_action.source"), "profile_action.source", "exec"), scope)
            self.assertEqual("uac_profile_unreviewed", scope["closed"]["reason"])
            self.assertEqual(0, send.call_count)

    def test_profile_first_reaches_actual_uac_send_frontier_without_sending(self):
        with self.context(profile=True) as scope, mock.patch.object(uac, "_send", side_effect=StagingDenied) as send:
            exec(compile(fragment("profile_guard.after.source"), "profile_guard.after.source", "exec"), scope)
            with self.assertRaises(StagingDenied):
                exec(compile(fragment("profile_review_action.source"), "profile_review_action.source", "exec"), scope)
            self.assertEqual(1, send.call_count)


@unittest.skipUnless(os.name == "posix", "private native artifact registry requires POSIX")
class RegistryReuseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="operator-registry-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "bundle-00"
        info = bundles.prepare_bundle(REPOSITORY, native.BUNDLE_SCENARIO_ID, self.bundle)
        self.digest = info["manifestSha256"]
        self.artifact = "sha256-" + self.digest
        self.paths = []
        for index in range(registry.MAX_LOCATIONS):
            bundle = self.bundle if index == 0 else self.root / ("bundle-%02d" % index)
            if index:
                shutil.copytree(self.bundle, bundle)
            path = bundle / bundles.MANIFEST_NAME
            registry.register_artifact(self.root, self.registration(path))
            self.paths.append(path)
        self.extra = self.root / "bundle-extra"
        shutil.copytree(self.bundle, self.extra)
        for entry in info["files"]:
            target = self.root / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPOSITORY / entry["path"], target)
        self.record = self.root / registry.INDEX_RELATIVE / (self.artifact + ".json")
        self.original_record = self.record.read_bytes()

    def registration(self, path):
        raw = path.read_bytes()
        return {"platform": "windows", "artifactKind": "native-scenario-manifest", "localPath": str(path),
                "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "evidenceClass": "local-verified"}

    def function(self, fixture):
        def save(name, value):
            return write_json(self.root, "local-proofs/" + name, value)
        scope = {"root": self.root, "registry": registry, "bundles": bundles, "Path": Path,
                 "hashlib": hashlib, "save": save}
        exec(compile(fragment(fixture), fixture, "exec"), scope)
        return scope["register"]

    def source_frontier(self):
        plan = execution.ScenarioPlan.from_mapping({"scenarioId": "windows-scoped-tun.resources-grant", "host": "fixture",
            "environment": MACHINE, "correlationId": OPERATION, "bundleHash": self.digest,
            "artifactIds": {"bundleManifest": self.artifact}})
        return native.verified_bundle(self.root, plan, lambda _plan: self.extra)

    def test_real_bounded_registry_beforeimage_and_readonly_reuse(self):
        with self.assertRaisesRegex(registry.NativeArtifactRegistryError, "bounded location evidence limit"):
            self.function("register.before.source")(self.extra / bundles.MANIFEST_NAME, "native-scenario-manifest")
        result = self.function("register.after.source")(self.extra / bundles.MANIFEST_NAME, "native-scenario-manifest")
        self.assertEqual(self.artifact, result)
        self.assertEqual(self.original_record, self.record.read_bytes())
        self.source_frontier()

    def test_reuse_does_not_waive_current_repository_source_guard(self):
        self.function("register.after.source")(self.extra / bundles.MANIFEST_NAME, "native-scenario-manifest")
        first = json.loads((self.bundle / bundles.MANIFEST_NAME).read_text())["files"][0]["path"]
        (self.root / first).write_bytes(b"changed repository input\n")
        with self.assertRaisesRegex(native.NativeScenarioWindowsError, "bundle_differs_from_checkout"):
            self.source_frontier()
        self.assertEqual(self.original_record, self.record.read_bytes())

    def test_no_valid_registered_copy_keeps_bound_and_history(self):
        for path in self.paths:
            path.write_bytes(b"changed registered copy\n")
        with self.assertRaisesRegex(registry.NativeArtifactRegistryError, "bounded location evidence limit"):
            self.function("register.after.source")(self.extra / bundles.MANIFEST_NAME, "native-scenario-manifest")
        self.assertEqual(self.original_record, self.record.read_bytes())


if __name__ == "__main__":
    unittest.main()
