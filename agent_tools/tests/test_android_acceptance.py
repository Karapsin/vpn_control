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

    @unittest.skipUnless(os.name == "posix", "Unix fixture ownership")
    def test_committed_inputs_are_reopened_and_source_fingerprinted(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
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
