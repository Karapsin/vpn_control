"""Exercise actual stage qualification and private registry over tiny disposable fixtures."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import traceback
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_freeze as freeze
from agent_tools import linux_acceptance_sweep as sweep
from agent_tools import source_module_loader
from agent_tools.linux_acceptance_stage import canonical, decode


REPO = Path(__file__).resolve().parents[2]
SHA = "d" * 40


def digest(body):
    return sha256(body).hexdigest()


def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)


class FrozenLinuxTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name).resolve()
        self.job = self.repo / ".runtime/linux-kvm-abcDE123/build2"
        for folder in (self.job.parent.parent, self.job.parent, self.job):
            folder.mkdir(mode=0o700)
        self.build_id = str(uuid.uuid4())
        self.index = self.repo / freeze._INDEX / self.build_id
        self.request = dict(sourceSha=SHA, baseVersion="2.3.12", targetVersion="2.3.13",
                            correlationId=self.build_id)
        write(self.job / "request.json", canonical(self.request))
        write(self.job / "worker.exit", b"0\n")
        inputs = set(freeze.cases.audit(REPO))
        inputs.update(freeze.cases.SCRIPT_DEPENDENCIES)
        inputs.update(p.specification for p in freeze.inventory.PROCEDURES.values())
        inputs.update(driver.contract.__name__.replace(".", "/") + ".py" for driver in freeze.cases._DRIVERS)
        inputs.update({freeze._REQUIREMENTS, "agent_docs/contracts.md", "agent_tools/linux_acceptance_freeze.py",
                       "agent_tools/linux_acceptance_cases.py", "agent_tools/linux_acceptance_inventory.py",
                       "agent_tools/linux_acceptance_stage.py", "scripts/integration/linux_acceptance_suite.py"})
        entries = []
        for name in sorted(inputs):
            data = (REPO / name).read_bytes() if name == freeze._REQUIREMENTS else name.encode()
            for folder in (self.repo, self.job / "source", self.job / "default/source", self.job / "arch/source"):
                write(folder / name, data)
            entries.append(dict(path=name, sha256=digest(data), sizeBytes=len(data), mode=0o644))
        fingerprint = digest(canonical(entries))
        snapshot = dict(schemaVersion=1, sourceHead=SHA, files=entries, canonicalVersion="2.3.13",
                        sourceFingerprint=fingerprint)
        for variant, kinds in (("default", ("deb", "rpm", "arch-bundle")), ("arch", ("arch-bundle",))):
            root = self.job / variant
            write(root / "snapshot.json", canonical(snapshot))
            write(root / "sing-box", b"runtime")
            common = dict(sourceFingerprint=fingerprint, testOnly=True, productionTrustChanged=False)
            runtime = dict(file="sing-box", sizeBytes=7, sha256=digest(b"runtime"))
            plan = dict(common, packageFamily=variant, platform="linux", architecture="x86_64", runtime=runtime)
            write(root / "build-plan.json", canonical(plan))
            builds = []
            for label in ("base", "target"):
                assets = []
                for kind in kinds:
                    body = (variant + kind + label).encode()
                    package = root / "packages" / label / kind
                    write(package, body)
                    package.chmod(0o400)
                    assets.append(dict(packageType=kind, fileName=kind, sizeBytes=len(body), sha256=digest(body)))
                builds.append(dict(label=label, version=self.request[label + "Version"], assets=assets,
                                   sourceFingerprint=fingerprint, codeFingerprint="a" * 64))
            receipt = dict(common, builds=builds, manifest=dict(assets=builds[1]["assets"]))
            write(root / "fixture-receipt.json", canonical(receipt))
        self.package = self.job / "default/packages/target/rpm"
        self.observed = {"HEAD": SHA, "--untracked-files=all": "", "refs/heads/dev": SHA + "\trefs/heads/dev",
                         SHA + ":gradle.properties": "vpnControlVersion=2.3.13"}
        probes = patch.object(freeze.build.subprocess, "run", side_effect=self.git)
        objects = patch.object(freeze.stage, "verify_git_tree",
                               return_value={e["path"]: e["sha256"] for e in entries})
        for mock in (probes, objects):
            mock.start()
            self.addCleanup(mock.stop)

    def git(self, argv, **kwargs):
        self.assertEqual(argv[0], "git")
        self.assertIn(str(self.repo), argv)
        return subprocess.CompletedProcess(argv, 0, stdout=self.observed[argv[-1]])

    def publish(self):
        return freeze.freeze(self.repo, self.job, SHA)

    def test_held_module_names_do_not_change_the_frozen_validators(self):
        receipt = self.publish()
        tools = decode((self.index / "tooling.json").read_bytes())["files"]
        definitions = decode((self.index / "definitions.json").read_bytes())["cases"]
        with source_module_loader.request_scope(REPO / "agent_tools"):
            module = source_module_loader.adapter(REPO / "agent_tools", "linux_acceptance_sweep")
            observed = module.freeze._definitions(self.repo, tools, receipt)
            self.assertEqual(canonical(observed), canonical(definitions))

    def test_freeze_cli_uses_only_the_owned_runtime_job_path(self):
        script = self.repo / "agent_tools/linux_acceptance_sweep.py"
        reference = self.repo / "freeze.json"
        name = self.job.relative_to(self.repo).as_posix()
        with patch.object(sweep, "SCRIPT", script), patch("builtins.print") as output:
            for bad in ("/" + name, name + "/../build2", name.replace("build2", "build1"), "build2"):
                write(reference, canonical(dict(job=bad, sourceSha=SHA)))
                with self.assertRaises(ValueError):
                    sweep.main(["freeze", str(reference)])
            self.assertFalse(self.index.exists())
            write(reference, canonical(dict(job=name, sourceSha=SHA)))
            sweep.main(["freeze", str(reference)])
            output.assert_called_once()
            self.assertEqual(decode(output.call_args.args[0].encode())["buildId"], self.build_id)

    def test_retry_read_only_publication_probe_without_retrying_any_action(self):
        attempts = []

        def unstable(argv, **kwargs):
            if "ls-remote" in argv:
                attempts.append(argv)
                if len(attempts) == 1:
                    raise subprocess.TimeoutExpired(argv, 30)
            return self.git(argv, **kwargs)

        with patch.object(freeze.build.subprocess, "run", side_effect=unstable):
            self.assertEqual(self.publish()["build"], self.request)
        self.assertEqual(len(attempts), 3)

    def test_source_refusal_names_the_check_without_git_output(self):
        secret = "private-path-or-credential"
        for key, label in zip(self.observed, ("HEAD", "worktree", "origin/dev", "version")):
            for code in (0, 128):
                def refused(argv, **kwargs):
                    if argv[-1] == key:
                        return subprocess.CompletedProcess(argv, code, secret, secret)
                    return self.git(argv, **kwargs)

                with self.subTest(probe=label, code=code), patch.object(
                        freeze.build.subprocess, "run", side_effect=refused) as run:
                    with self.assertRaises(freeze.build.LinuxPackageFixtureBuildError) as error:
                        freeze.verify_source(self.repo, self.request)
                    message = str(error.exception)
                    self.assertIn(label, message)
                    self.assertIn("exited 128" if code else "mismatch", message)
                    self.assertNotIn(secret, message)
                    self.assertEqual(sum(call.args[0][-1] == key for call in run.call_args_list), 1)

    def test_source_read_exceptions_redact_the_worker_traceback_and_refuse_partial_reads(self):
        secret = "local-path-or-private-error"
        for error, reason, attempts in (
                (OSError(secret), "unavailable", 1),
                (subprocess.TimeoutExpired([secret], 30), "timed out", 3),
                (subprocess.TimeoutExpired([secret], 30, output=b"partial"), "timed out", 1)):
            with self.subTest(reason=reason, attempts=attempts), patch.object(
                    freeze.build.subprocess, "run", side_effect=error) as run:
                try:
                    freeze.verify_source(self.repo, self.request)
                except freeze.build.LinuxPackageFixtureBuildError as refused:
                    self.assertNotIn(secret, traceback.format_exc())
                    self.assertIn("HEAD", str(refused))
                    self.assertIn(reason, str(refused))
                else:
                    self.fail("Accepted an unreadable source")
                self.assertEqual(run.call_count, attempts)

    def test_transport_interruption_rechecks_the_entire_source_before_qualification(self):
        for interruption in ("The requested URL returned error: 503", "Recv failure: Connection reset by peer"):
            seen = []

            def interrupted(argv, **kwargs):
                seen.append(argv[-1])
                if "ls-remote" in argv and len(seen) == 3:
                    return subprocess.CompletedProcess(
                        argv, 128, "", f"fatal: unable to access 'https://private.invalid/': {interruption}\n")
                return self.git(argv, **kwargs)

            with self.subTest(interruption=interruption), patch.object(
                    freeze.build.subprocess, "run", side_effect=interrupted):
                freeze.verify_source(self.repo, self.request)
                self.assertEqual(seen, list(self.observed)[:3] + list(self.observed))
        self.assertFalse(self.index.exists())

    def test_interrupted_origin_cannot_hide_a_dirty_tree_or_replay_a_build(self):
        error = "fatal: unable to access 'https://private.invalid/': The requested URL returned error: 502"
        seen = []

        def changed(argv, **kwargs):
            seen.append(argv[-1])
            if "ls-remote" in argv:
                return subprocess.CompletedProcess(argv, 128, "", error)
            if "status" in argv and len(seen) > 3:
                return subprocess.CompletedProcess(argv, 0, " M private")
            return self.git(argv, **kwargs)

        with patch.object(freeze.build.subprocess, "run", side_effect=changed):
            with self.assertRaisesRegex(freeze.build.LinuxPackageFixtureBuildError, "worktree"):
                self.publish()
            self.assertEqual(seen, list(self.observed)[:3] + list(self.observed)[:2])
            seen.clear()
            with self.assertRaises(freeze.build.LinuxPackageFixtureBuildError):
                freeze.build.preflight(self.repo, self.request)
            self.assertEqual(seen, list(self.observed)[:3])
        self.assertFalse(self.index.exists())

    def test_remote_retries_require_empty_output_and_a_recognized_transport_failure(self):
        prefix = "fatal: unable to access 'https://private.invalid/': "
        interrupted = prefix + "The requested URL returned error: 504"
        for code, output, message, expected in (
                (128, "", interrupted, 3),
                (128, "partial", interrupted, 1),
                (128, "", interrupted + "\nfatal: unexpected", 1),
                (128, "", prefix + "The requested URL returned error: 401", 1),
                (128, "", prefix + "SSL certificate problem", 1),
                (128, "", "fatal: unclassified", 1),
                (1, "", interrupted, 1),
                (0, "", interrupted, 1),
                (0, "e" * 40 + "\trefs/heads/dev", interrupted, 1)):
            def remote(argv, **kwargs):
                if "ls-remote" in argv:
                    return subprocess.CompletedProcess(argv, code, output, message)
                return self.git(argv, **kwargs)

            with self.subTest(code=code, output=output, message=message), patch.object(
                    freeze.build.subprocess, "run", side_effect=remote) as run:
                with self.assertRaises(freeze.build.LinuxPackageFixtureBuildError) as refused:
                    freeze.verify_source(self.repo, self.request)
                self.assertEqual(run.call_count, 3 * expected)
                self.assertNotIn("private.invalid", str(refused.exception))

    def test_origin_exit_128_reports_a_safe_reason_and_never_retries_an_ambiguous_read(self):
        private = "secret.invalid"
        prefix = f"fatal: unable to access 'https://{private}/': "
        failures = (
            ("", "", "without a diagnostic"),
            (private, prefix + "Empty reply from server", "with partial output"),
            ("", prefix + "The requested URL returned error: 403", "after an HTTP refusal"),
            ("", prefix + "The requested URL returned error: 429", "after an HTTP refusal"),
            ("", prefix + "SSL certificate problem", "with an unrecognized HTTPS error"),
            ("", prefix + "Empty reply from server\nfatal: " + private, "with an unclassified diagnostic"),
            ("", "fatal: " + private, "with an unclassified diagnostic"),
        )
        for stdout, stderr, reason in failures:
            def interrupted(argv, **kwargs):
                if "ls-remote" in argv:
                    return subprocess.CompletedProcess(argv, 128, stdout, stderr)
                return self.git(argv, **kwargs)

            with self.subTest(reason=reason), patch.object(
                    freeze.build.subprocess, "run", side_effect=interrupted) as run:
                with self.assertRaises(freeze.build.LinuxPackageFixtureBuildError) as raised:
                    freeze.verify_source(self.repo, self.request)
                self.assertEqual(str(raised.exception), "Linux build origin/dev probe exited 128 " + reason)
                self.assertEqual(run.call_count, 3)
        self.assertFalse(self.index.exists())

    def test_empty_https_stream_interruption_restarts_only_the_complete_source_read(self):
        for reason in ("Empty reply from server", "Recv failure: Connection timed out",
                       "Send failure: Broken pipe", "Connection timed out after 10012 milliseconds",
                       "The requested URL returned error: 408", "The requested URL returned error: 500",
                       "HTTP/2 stream 1 was not closed cleanly: INTERNAL_ERROR (err 2)",
                       "HTTP/2 stream 3 was not closed cleanly: REFUSED_STREAM (err 7)"):
            seen = []

            def interrupted(argv, **kwargs):
                seen.append(argv[-1])
                if "ls-remote" in argv and len(seen) == 3:
                    return subprocess.CompletedProcess(
                        argv, 128, "", f"fatal: unable to access 'https://private.invalid/': {reason}\n")
                return self.git(argv, **kwargs)

            with self.subTest(reason=reason), patch.object(
                    freeze.build.subprocess, "run", side_effect=interrupted):
                freeze.verify_source(self.repo, self.request)
                self.assertEqual(seen, list(self.observed)[:3] + list(self.observed))
        self.assertFalse(self.index.exists())

    def test_nine_bound_records_complete_inventory_and_read_only_requalification(self):
        receipt = self.publish()
        self.assertEqual(receipt["job"], self.job.relative_to(self.repo).as_posix())
        definitions = decode((self.index / "definitions.json").read_bytes())["cases"]
        self.assertEqual(definitions.keys(), set(freeze.cases.ALL))
        self.assertEqual(len(definitions), 66)
        self.assertEqual(definitions["S02"]["requires"], "S01")
        self.assertEqual(definitions["O13"]["phases"], ["before-reboot", "after-reboot"])
        self.assertTrue(all(r["routes"] == ["direct", "mcp"] for r in definitions.values()))
        self.assertEqual(receipt["artifacts"].keys(), {"manifest", "definitions", "tooling", "deb.base",
                                                       "deb.target", "rpm.base", "rpm.target", "arch.base",
                                                       "arch.target"})
        for item in receipt["artifacts"].values():
            proof = freeze.registry.verify_artifact_readonly(self.repo, item["artifactId"], item["locationId"])
            self.assertEqual(proof["verification"], "verified")
            self.assertEqual(proof["observedSha256"], item["sha256"])
        with patch.object(freeze.registry, "register_artifact", side_effect=AssertionError):
            self.assertEqual(freeze.qualify(self.repo, receipt), receipt)
            self.assertEqual(freeze.load(self.repo, self.build_id), receipt)
            self.assertEqual(self.publish(), receipt)

    def test_stale_head_unpublished_dirty_checkout_or_wrong_version(self):
        for command in self.observed:
            with self.subTest(command=command), patch.dict(self.observed, {command: "unexpected"}):
                with self.assertRaises(ValueError):
                    self.publish()
        self.assertFalse(self.index.exists())

    def test_incomplete_implementation_or_registry_coverage(self):
        with patch.object(freeze.cases, "ALL", freeze.cases.ALL[:-1]), self.assertRaises(ValueError):
            self.publish()
        registry = freeze.matrix.load_requirements(self.repo / freeze._REQUIREMENTS)
        registry[freeze.inventory.CLI]["requiredScenarios"].append("new-required-case")
        with patch.object(freeze.matrix, "load_requirements", return_value=registry):
            with self.assertRaisesRegex(ValueError, "Unmapped"):
                self.publish()
        self.assertFalse(self.index.exists())

    def test_arbitrary_paths_aliases_and_mutable_packages(self):
        for name in ("../build", "/tmp/build", ".runtime/linux-kvm-abcDE123/build2/../build2"):
            with self.assertRaises(ValueError):
                freeze.qualify(self.repo, dict(job=name, build=self.request))
        with self.assertRaises(ValueError):
            freeze.load(self.repo, "../manifest.json")
        link = self.job.parent / "build"
        link.symlink_to(self.job)
        with self.assertRaises(ValueError):
            freeze.freeze(self.repo, link, SHA)
        self.package.chmod(0o600)
        with self.assertRaises(ValueError):
            self.publish()
        self.package.chmod(0o400)
        (self.job / "alias").hardlink_to(self.package)
        with self.assertRaises(ValueError):
            self.publish()

    def test_changed_package_and_local_tool_are_both_disqualifying(self):
        receipt = self.publish()
        tool = self.repo / "agent_tools/linux_acceptance_cases.py"
        original = tool.read_bytes()
        tool.write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "Changed Linux input"):
            freeze.qualify(self.repo, receipt)
        tool.write_bytes(original)
        self.package.chmod(0o600)
        self.package.write_bytes(b"tampered")
        self.package.chmod(0o400)
        with self.assertRaises(ValueError):
            freeze.load(self.repo, self.build_id)

    def test_forged_reference_or_missing_registration(self):
        receipt = self.publish()
        forged = deepcopy(receipt)
        forged["artifacts"]["deb.target"] = forged["artifacts"]["deb.base"]
        with self.assertRaisesRegex(ValueError, "forged"):
            freeze.qualify(self.repo, forged)
        artifact = receipt["artifacts"]["deb.target"]
        record = self.repo / freeze.registry.INDEX_RELATIVE / (artifact["artifactId"] + ".json")
        record.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.publish()
        self.assertFalse(record.exists())

    def test_metadata_tamper_cannot_be_repaired_by_load(self):
        self.publish()
        path = self.index / "definitions.json"
        path.chmod(0o600)
        path.write_bytes(b"{}")
        path.chmod(0o400)
        with self.assertRaises(ValueError):
            freeze.load(self.repo, self.build_id)
        self.assertEqual(path.read_bytes(), b"{}")

    def test_duplicate_location_cannot_disqualify_existing_matrix_artifact(self):
        body = self.package.read_bytes()
        other = self.repo / "elsewhere"
        write(other, body)
        fingerprint = decode((self.job / "default/snapshot.json").read_bytes())["sourceFingerprint"]
        first = freeze.registry.register_artifact(self.repo, dict(
            localPath=str(other), artifactKind="package", platform="linux", sourceSha=SHA,
            sourceFingerprint=fingerprint, sha256=digest(body), size=len(body), evidenceClass="local-verified"))
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            self.publish()
        proof = freeze.registry.verify_artifact_readonly(self.repo, first["artifactId"])
        self.assertEqual(proof["location"]["localPath"], str(other))

    def test_replacement_during_final_git_check_is_refused(self):
        checks = 0

        def replace(*args):
            nonlocal checks
            checks += 1
            if checks == 2:
                copy = self.package.with_suffix(".copy")
                write(copy, self.package.read_bytes())
                copy.chmod(0o400)
                copy.replace(self.package)

        with patch.object(freeze.build, "_source_preflight", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "during qualification"):
                self.publish()

    def test_direct_only_request_validator_blocks_freeze_before_publication(self):
        validator = freeze.cases.terminal.validate_request

        def direct_only(request, phase):
            if request["route"] != "direct":
                raise ValueError("Direct-only driver")
            return validator(request, phase)

        with patch.object(freeze.cases.terminal, "validate_request", side_effect=direct_only):
            with self.assertRaisesRegex(ValueError, "Direct-only driver"):
                self.publish()
        self.assertFalse(self.index.exists())
