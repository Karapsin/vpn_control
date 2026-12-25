"""Host regressions for Android inventory, source, paired raw evidence and one-shot execution."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import uuid
import zipfile

from agent_tools import android_acceptance_freeze as freeze, android_acceptance_runner as runner
from agent_tools import android_acceptance_matrix as android, android_acceptance_sweep as sweep
from agent_tools import native_acceptance_matrix as matrix, native_artifact_registry as registry
from scripts.android_parity_build import runtimes, versions
from scripts.android_parity_inventory import APIS, CASES, DOCUMENTS, ROUTES, VISUAL


def uid():
    return str(uuid.uuid4())


def family():
    artifacts = {}
    for name in freeze.DEFINITIONS + freeze.SLOTS:
        digest = hashlib.sha256(name.encode()).hexdigest()
        artifacts[name] = dict(sha256=digest, artifactId="sha256-" + digest)
    return dict(build=dict(correlationId=uid(), sourceSha="d"*40), artifacts=artifacts,
                packages={key: dict(sha256=artifacts[key]["sha256"]) for key in ("prior", "base", "target")})


def request(frozen, api=29):
    return dict(schemaVersion=1, buildId=frozen["build"]["correlationId"], api=api, caseId="C01",
                roleId=uid(), correlationId=uid(), deploymentId=uid())


def table(frozen):
    rows = {}
    for route in ROUTES:
        rows[route] = levels = {}
        for api in APIS:
            levels[str(api)] = cells = {}
            data = request(frozen, api)
            for case in CASES:
                item = dict(data, caseId=case, correlationId=uid(), route=route, sourceSha=frozen["build"]["sourceSha"],
                            manifestSha256=frozen["artifacts"]["manifest"]["sha256"],
                            packages={k: v["sha256"] for k, v in frozen["packages"].items()},
                            origin=None if route == "direct" else dict(requestId=uid()))
                result = dict(sample=uid())
                evidence = dict(caseId=case, api=api, identitySha256=freeze.fingerprint(item["deploymentId"]),
                                measurementsSha256=freeze.fingerprint(result))
                cells[case] = dict(intent=item, evidence=evidence, measurements=result)
    return rows


class AndroidInputsTest(unittest.TestCase):
    def test_product_observations_include_the_signed_package_and_guest_around_every_action_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            frozen = family()
            intent = dict(request(frozen), caseId="P01")
            identity = dict(bootId=uid(), uid="2000")
            deployed = dict(main=dict(prepared=dict(identity=identity), lease=dict(binding=dict(root=tmp))))
            installed = dict(frozen["packages"]["target"], path="/data/app/product/base.apk",
                             installedSha256=frozen["packages"]["target"]["sha256"])
            trace = []

            def device(_root, folder, _cli, _artifacts):
                d = mock.Mock()
                d.verify_identity.side_effect = lambda: trace.append((folder.name, "device")) or identity
                d.verify_apk.side_effect = lambda apk: trace.append((folder.name, "apk")) or installed
                return d

            with mock.patch.object(runner.guest, "configure", return_value=(None, repo)), \
                    mock.patch.object(runner.guest, "deployment", return_value=deployed), \
                    mock.patch.object(runner.Device, "open", side_effect=device), \
                    mock.patch.object(runner, "_prepare", return_value=installed), \
                    mock.patch.object(runner.driver("P01"), "run",
                                      side_effect=lambda *_: trace.append(("observations", "run")) or {}):
                runner.execute(repo, repo, frozen, intent, deployed, {"previous": "fixture"})
            self.assertEqual([value for stage, value in trace if stage == "observations"],
                             ["device", "apk", "run", "device", "apk"])

    def test_version_carries_and_rollbacks(self):
        self.assertEqual(versions("3.0.0"), dict(target="3.0.0", base="2.19.19", prior="2.19.18"))
        self.assertEqual(versions("2.3.1")["prior"], "2.2.19")
        for text in ("1.0.0", "1.0.1", "2.20.1", "2.0.20", "20.0.0", "1.1.09"):
            with self.subTest(version=text), self.assertRaises(AssertionError):
                versions(text)

    def test_full_inventory(self):
        data = freeze.definitions()
        self.assertEqual(set(data["cases"]), set(CASES))
        self.assertEqual(len(data["cases"]), 55)
        for name in CASES:
            self.assertIn(name, runner.driver(name).CASES)
        counts = {k: len(matrix.load_requirements()[k]["requiredScenarios"]) for k in android.REQUIREMENTS}
        self.assertEqual(counts.pop(DOCUMENTS), 17)
        self.assertEqual(sum(counts.values()), 73)

    def test_apk_runtime_is_the_checked_native_architecture(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "candidate.apk"
            with zipfile.ZipFile(p, "w") as apk:
                for f in ("libbox.so", "libsing-box.so"):
                    apk.writestr("lib/x86_64/" + f, f)
            self.assertEqual(len(runtimes(p)), 2)
            with zipfile.ZipFile(p, "a") as apk:
                apk.writestr("lib/arm64-v8a/libbox.so", b"x")
            with self.assertRaises(AssertionError):
                runtimes(p)

    @unittest.skipUnless(os.name == "posix", "Unix fixture ownership")
    def test_seal_rejects_links_and_changed_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp).resolve()
            target = p / "client"
            target.write_bytes(b"original")
            target.chmod(0o700)
            prior = freeze.inventory(p, seal=True)
            self.assertEqual(prior["client"]["mode"], 0o500)
            target.chmod(0o700)
            with self.assertRaises(ValueError):
                freeze.inventory(p)
            target.write_bytes(b"changed")
            self.assertNotEqual(prior, freeze.inventory(p, seal=True))
            (p / "link").symlink_to(target)
            with self.assertRaises(ValueError):
                freeze.inventory(p)

    @staticmethod
    def _repository(base):
        def git(*args):
            return subprocess.check_output(["git", "-C", base, *args]).decode().strip()

        git("init", "-q")
        names = ["gradlew", "gradle.properties", "app/libs/libbox.aar",
                 "app/src/debug/jniLibs/x86_64/libsing-box.so", "agent_tools/native_acceptance_requirements.json"]
        for name in names:
            file = base / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(name)
        git("add", "--force", "--", *names)
        git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "inputs")
        return git, names

    @unittest.skipUnless(os.name == "posix", "Unix fixture ownership")
    def test_tooling_only_rebuild_keeps_both_apk_registrations_verifiable(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp).resolve()
            git, _ = self._repository(repo)

            def build(folder):
                head = git("rev-parse", "HEAD")
                inputs = freeze.source(repo, head, folder / "source")
                identity = dict(sourceSha=head, fingerprint=freeze.fingerprint(inputs))
                (folder / "apk").mkdir()
                records = {}
                # Identical compiled inputs and fixed ZIP timestamps reproduce the registry collision.
                for slot in ("test", "debug", "target", "base", "prior"):
                    variant = {"test": "androidTest", "debug": "debug"}.get(slot, "nativeFixture")
                    assets = folder / "source/app/src" / variant / "assets"
                    package = folder / "apk" / (slot + ".apk")
                    with zipfile.ZipFile(package, "x") as archive:
                        archive.writestr(zipfile.ZipInfo("classes.dex"), slot.encode())
                        for asset in assets.glob("*"):
                            archive.writestr(zipfile.ZipInfo("assets/" + asset.name), asset.read_bytes())
                    package.chmod(0o400)
                    records[slot] = freeze._artifact(repo, identity, slot, package, True)
                return identity, records

            first, second = repo / "first", repo / "second"
            before, original = build(first)
            (repo / "scripts").mkdir()
            (repo / "scripts/launcher.py").write_text("# changed emulator admission")
            git("add", "--force", "scripts/launcher.py")
            git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "launcher")
            after, rebuilt = build(second)
            for folder, identity, records in ((first, before, original), (second, after, rebuilt)):
                self.assertFalse((folder / "source/app/src/release").exists())
                freeze._verify_apk_sources(folder, identity)
                for slot, record in records.items():
                    apk = folder / "apk" / (slot + ".apk")
                    self.assertEqual(freeze._artifact(repo, identity, slot, apk, False), record)
                    self.assertNotEqual(original[slot]["artifactId"], rebuilt[slot]["artifactId"])
            with self.assertRaisesRegex(ValueError, "APK source"):
                freeze._verify_apk_sources(second, before)
            self.assertFalse((repo / "app/src/debug/assets").exists())

    @unittest.skipUnless(os.name == "posix", "Unix fixture ownership")
    def test_provenance_is_create_only_and_required_once_per_apk(self):
        import warnings
        with tempfile.TemporaryDirectory() as temp:
            job = Path(temp).resolve()
            build = dict(sourceSha="1" * 40, fingerprint="2" * 64)
            source = job / "source"
            freeze._stage_apk_sources(source, build["sourceSha"], build["fingerprint"])
            with self.assertRaises(FileExistsError):
                freeze._stage_apk_sources(source, "3" * 40, build["fingerprint"])
            payload = (source / "app/src/debug" / freeze.APK_SOURCE).read_bytes()
            self.assertEqual(json.loads(payload), dict(schemaVersion=1, sourceSha=build["sourceSha"],
                                                       sourceFingerprint=build["fingerprint"]))
            (job / "apk").mkdir()

            def package(slot, entries):
                with zipfile.ZipFile(job / "apk" / (slot + ".apk"), "w") as archive:
                    for data in entries:
                        archive.writestr(freeze.APK_SOURCE, data)

            for slot in freeze.SLOTS:
                package(slot, [payload])
            self.assertEqual(freeze._verify_apk_sources(job, build), hashlib.sha256(payload).hexdigest())
            for slot in freeze.SLOTS:
                for invalid in ([], [b"x" * len(payload)], [payload, payload]):
                    with self.subTest(slot=slot, entries=len(invalid)), warnings.catch_warnings():
                        warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
                        package(slot, invalid)
                        with self.assertRaisesRegex(ValueError, "Wrong APK source in " + slot):
                            freeze._verify_apk_sources(job, build)
                        package(slot, [payload])

    @unittest.skipUnless(os.name == "posix", "Unix fixture ownership")
    def test_committed_inputs_are_reopened_and_source_fingerprinted(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            git, names = self._repository(base)
            head = git("rev-parse", "HEAD")
            staged = base / "check"
            verified = freeze.source(base, head, staged)
            self.assertEqual(set(verified), set(names))
            self.assertEqual((staged / "gradlew").read_bytes(), b"gradlew")
            (base / "gradlew").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "Uncommitted"):
                freeze.source(base, head)


class AndroidEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.build = family()
        self.rows = table(self.build)

    def test_full_pairs_cover_all_six_behavioral_rows_and_only_android_documents(self):
        inventory = matrix.load_requirements()
        counts = {}
        for key in android.REQUIREMENTS:
            doc = android.document(self.build, self.rows, key)
            item = matrix._stored_observation(android._observation(doc, "Native acceptance reviewer"), inventory)
            self.assertEqual(set(item["scenarioResults"]), set(inventory[key]["requiredScenarios"]))
            counts[key] = len(item["scenarioResults"])
            self.assertEqual(item["evidenceScope"], "limited" if key == DOCUMENTS else "full-native")
            self.assertEqual(item["missingEvidence"], ["other-platforms"] if key == DOCUMENTS else [])
            for route in ROUTES:
                for api in APIS:
                    self.assertEqual(set(doc["routes"][route][str(api)]), set(CASES))
        self.assertEqual(17, counts.pop(DOCUMENTS))
        self.assertEqual([8, 9, 14, 14, 14, 14], sorted(counts.values()))

    def test_incomplete_or_reused_results_cannot_fill_any_requirement(self):
        for field in ("sourceSha", "manifestSha256", "buildId", "packages", "caseId", "origin",
                      "deploymentId", "correlationId", "identitySha256", "measurements", "case", "route", "api"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                rows = copy.deepcopy(self.rows)
                row = rows["mcp"]["35"]["C01"]
                direct = rows["direct"]["35"]["C01"]
                if field == "api":
                    del rows["mcp"]["29"]
                elif field == "route":
                    del rows["direct"]
                elif field == "case":
                    del rows["direct"]["29"]["I01"]
                elif field in ("deploymentId", "correlationId"):
                    row["intent"][field] = direct["intent"][field]
                elif field == "identitySha256":
                    row["evidence"][field] = direct["evidence"][field]
                elif field == "measurements":
                    row["measurements"] = direct["measurements"]
                else:
                    row["intent"][field] = None
                android.document(self.build, rows, DOCUMENTS)

    def test_matrix_reopens_raw_evidence_instead_of_trusting_a_matching_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            inventory = matrix.load_requirements()
            for key in ("android-api35-installer", DOCUMENTS):
                doc = android.document(self.build, self.rows, key)
                item = android.publish(repo, doc, "Provider and PackageInstaller checked")
                with mock.patch.object(matrix, "_verify_artifacts", return_value={"android"}), \
                        mock.patch.object(freeze, "load", return_value=self.build):
                    with self.assertRaises(matrix.NativeAcceptanceMatrixError):
                        matrix._observation(repo, item, inventory)
                    with mock.patch.object(sweep, "collect_all", return_value=self.rows) as reopen:
                        self.assertEqual(item, matrix._observation(repo, item, inventory))
                        reopen.assert_called_once_with(repo, self.build)
                        called = dict(item, immutableArtifactIDs=item["immutableArtifactIDs"][:-1])
                        with self.assertRaises(matrix.NativeAcceptanceMatrixError):
                            matrix._observation(repo, called, inventory)
                        with self.assertRaises(matrix.NativeAcceptanceMatrixError):
                            matrix._observation(repo, dict(item, evidenceScope="limited",
                                                        missingEvidence=["provider"]), inventory)

    def test_chain_rejects_cycles_or_missing_histories_even_with_one_valid_tail(self):
        a, b, c = uid(), uid(), uid()
        self.assertIsNone(sweep.last({}))
        self.assertEqual(c, sweep.last({b: a, c: b, a: None}))
        for broken in ({b: a}, {a: b, b: a}, {a: None, b: a, c: a}, {a: None, b: c, c: b}):
            with self.assertRaises(ValueError):
                sweep.last(broken)

    def test_closed_request_schema_and_distinct_operation_handles(self):
        valid = request(self.build)
        sweep.validate_request("start", valid)
        for bad in (dict(api=30), dict(api=29.0), dict(caseId="D0"), dict(schemaVersion=True),
                    dict(command="adb shell"), dict(origin={}), dict(correlationId=valid["roleId"]),
                    dict(buildId="bad-uuid"), dict(tty=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sweep.validate_request("start", dict(valid, **bad))
        for op in ("status", "collect", "sweep-eligibility", "dispatch"):
            with self.assertRaises(ValueError):
                sweep.validate_request(op, valid)
        with self.assertRaises(ValueError):
            sweep._intent(self.build, valid, "direct", valid["correlationId"])
        with self.assertRaises(ValueError):
            sweep._intent(self.build, valid, "mcp", None)

    def test_stream_entry_rejects_hardlinks_and_symlinks_and_binds_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            original = folder / "stdout"
            original.write_bytes(b"non-secret")
            before = runner.streams(folder)
            original.rename(folder / "stderr")
            self.assertNotEqual(before, runner.streams(folder))
            for link in (os.symlink, os.link):
                link(folder / "stderr", original)
                with self.assertRaises(ValueError):
                    runner.streams(folder)
                original.unlink()
