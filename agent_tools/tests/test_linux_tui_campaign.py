"""Synthetic installed TUI freeze, two complete cold route tables and native ledger checks."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal supervisor requires Linux")

from agent_tools import linux_tui_campaign as campaign
from agent_tools import native_acceptance_matrix as matrix
from agent_tools.tests import test_linux_acceptance_matrix as legacy
from scripts import test_linux_tui_assets as products
from scripts import test_linux_tui_update_stage as fixtures
from scripts.integration import linux_tui_build as build
from scripts.integration import linux_tui_runner as runner
from scripts.integration.linux_tui_records import encode


def uid():
    return str(uuid.uuid4())


def digest():
    return sha256(uid().encode()).hexdigest()


def row(frozen, intent, *, host=None):
    """Supply the public deployment and result shape returned by an approved cold collector."""
    case = build.profiles.CASES[intent["caseId"]]
    guest, boot, plan, binding = intent["deploymentId"], uid(), digest(), digest()
    host = host or (intent["origin"]["server"]["hostBootId"] if intent["origin"] else uid())
    mapping = runner._mapping(frozen, intent, boot, plan, binding)
    role = intent["role"]
    image = runner.guest.installer.image_spec(case.distribution)
    deployment = dict(schemaVersion=1, protocol="direct-linux-tui-v1", phase="running", hostAlias="archlinux",
                      role=role, distribution=case.distribution, sourceSha=frozen["build"]["sourceSha"],
                      deploymentId=guest, directory=".runtime/linux-kvm-" + guest[:8] + "/" + role,
                      sshPort=29000, hostBootId=host, reservationId="env-" + uuid.uuid4().hex,
                      imageSha256=image["sha256"], sshSocketInode=71, qmpSocketInode=72, files={"task.qcow2": [9, 8]},
                      qemuPid=123, startTicks=456, diskDevice=9, diskInode=8, plan=plan, binding=binding,
                      guestBootId=boot, anchor=mapping["anchor"], handoff=sha256(encode(mapping)).hexdigest())
    jobs, phases = (45, 22) if case.profile == "live-ssh" else (13, 5) if case.update else (11, 2)
    summary = dict(scope=mapping["anchor"], start=digest(), transcript=digest(), result=digest(), review=digest())
    closure = dict(operations=jobs, terminalExit=0, foregroundExit=0, idleSha256=digest(), closureSha256=digest(),
                   ticketSha256=digest(), releasedSha256=digest(), recordsSha256=digest())
    result = dict(summary=summary, closure=closure, boot=boot, cases=list(case.expected),
                  decisions=phases, operations=jobs)
    return dict(intent=intent, deployment=deployment, result=result)


def routes(frozen):
    host = uid()
    server = dict(pid=65, ticks=33, hostBootId=host)
    tables = {}
    packages, manifest = campaign.targets(frozen), campaign.manifest_sha256(frozen)
    for route in ("direct", "mcp"):
        table = tables[route] = {}
        for case in campaign.CASES:
            origin = dict(server=server, requestId=uid()) if route == "mcp" else None
            intent = dict(schemaVersion=1, buildId=frozen["build"]["correlationId"], caseId=case,
                          role="fixture", deploymentId=uid(), correlationId=uid(), route=route, origin=origin,
                          sourceSha=frozen["build"]["sourceSha"], packages=packages, manifestSha256=manifest)
            table[case] = row(frozen, intent, host=host)
    return tables


def inventory():
    current = {kind: dict(sha256=digest(), bytes=2) for kind in ("deb", "rpm", "arch")}
    updates = {dist: dict(base=dict(sha256=digest(), bytes=3), target=dict(sha256=digest(), bytes=4))
               for dist in ("ubuntu", "fedora", "arch")}
    return dict(schemaVersion=1, profile="linux-installed-tui", build=dict(correlationId=uid(), sourceSha="b" * 40),
                cases=build.profiles.definition(), packages=dict(assets=current), updates=dict(assets=updates),
                fingerprint=digest(), tools={}, supervisors={})


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.frozen = inventory()
        self.tables = routes(self.frozen)

    def verify(self):
        seen = set()
        return [campaign.route(self.frozen, key, self.tables[key], seen) for key in ("direct", "mcp")]

    def test_exact_fifteen_distinct_deployments_per_route(self):
        direct, mcp = self.verify()
        self.assertEqual(list(direct), [f"T{i:02d}" for i in range(1, 16)])
        self.assertEqual(list(direct), list(mcp))
        self.assertEqual({value["targetSha256"] for value in direct.values()}, set(campaign.targets(self.frozen)))
        self.assertEqual(sum(len(item["result"]["cases"]) for item in self.tables["direct"].values()), 420)
        self.assertTrue(all(direct[k]["boot"] != mcp[k]["boot"] for k in direct))

    def test_missing_case_flow_phase_or_reviewer_blocks_both_routes(self):
        for route in ("mcp", "direct"):
            table = self.tables[route]
            for key, entry in table.items():
                with self.subTest(route=route, case=key), patch.dict(entry["result"], cases=[]):
                    with self.assertRaises(ValueError):
                        self.verify()
            with patch.dict(table):
                del table["T15"]
                with self.assertRaises(ValueError):
                    self.verify()
            for key in ("T01", "T03", "T12"):
                item = table[key]["result"]
                for obj, change in ((item, dict(operations=item["operations"] - 1)),
                                    (item, dict(decisions=True)), (item["summary"], dict(scope=digest())),
                                    (item["closure"], dict(operations=0)), (item["closure"], dict(recordsSha256="")),
                                    (item["closure"], dict(foregroundExit=False)),
                                    (item["closure"], dict(terminalExit=1))):
                    with self.subTest(route=route, field=change), patch.dict(obj, change):
                        with self.assertRaises(ValueError):
                            self.verify()

    def test_reuse_or_rebinding_even_across_routes_is_refused(self):
        direct = self.tables["direct"]["T03"]
        original = direct["result"]["closure"]["recordsSha256"]
        item = self.tables["mcp"]["T15"]
        intent, deploy = item["intent"], item["deployment"]
        for obj, change in ((intent, dict(route="direct")), (intent, dict(origin=None)), (intent, dict(role="host")),
                            (intent, dict(origin=self.tables["mcp"]["T01"]["intent"]["origin"])),
                            (intent, dict(manifestSha256=digest())), (intent, dict(sourceSha="f" * 40)),
                            (intent, dict(packages=intent["packages"][1:])), (intent, dict(caseId="T14")),
                            (deploy, dict(hostBootId=uid())), (deploy, dict(handoff=digest())),
                            (deploy, dict(reservationId=direct["deployment"]["reservationId"])),
                            (item["result"]["closure"], dict(recordsSha256=original))):
            with self.subTest(field=change), patch.dict(obj, change), self.assertRaises(ValueError):
                self.verify()
        for key in ("deploymentId", "correlationId"):
            replacement = row(self.frozen, dict(intent, **{key: direct["intent"][key]}))
            with patch.dict(item, replacement), self.assertRaisesRegex(ValueError, "Reused"):
                self.verify()
        fake = dict(intent, route="direct", origin=None)
        with patch.dict(self.tables["direct"]["T03"], row(self.frozen, fake)), self.assertRaises(ValueError):
            self.verify()

    def test_missing_original_membership_or_process_generation_is_not_a_complete_route(self):
        member = self.tables["mcp"]["T03"]["deployment"]
        for field in ("qemuPid", "diskInode", "files", "sshSocketInode", "sshPort"):
            with self.subTest(field=field), patch.dict(member):
                del member[field]
                with self.assertRaises(ValueError):
                    self.verify()

    def test_each_deployment_names_the_pinned_image_for_its_distribution(self):
        for key in ("T01", "T02", "T03"):
            member = self.tables["direct"][key]["deployment"]
            with self.subTest(case=key), patch.dict(member, imageSha256=digest()), self.assertRaises(ValueError):
                self.verify()

    def test_only_a_complete_closed_count_mismatch_has_a_definite_failure(self):
        for key in ("T01", "T03", "T12"):
            row = self.tables["direct"][key]
            case = build.profiles.CASES[key]
            result, anchor = row["result"], row["deployment"]["anchor"]
            boot = row["deployment"]["guestBootId"]

            def error_type():
                with self.assertRaises(ValueError) as raised:
                    campaign._result(case, boot, anchor, result)
                return type(raised.exception)

            for field in ("operations", "decisions"):
                wrong = 1 if field == "operations" else result[field] + 1
                jobs = wrong if field == "operations" else result["operations"]
                with self.subTest(case=key, field=field), patch.dict(result, {field: wrong}), \
                        patch.dict(result["closure"], operations=jobs):
                    self.assertIs(error_type(), getattr(campaign, "TerminalCountMismatch", None))
                    for target, change in (
                            (result, dict(operations=0)), (result, dict(decisions=True)),
                            (result, dict(boot=uid())), (result, dict(cases=[])),
                            (result["summary"], dict(review="")), (result["summary"], dict(scope=digest())),
                            (result["closure"], dict(operations=jobs + 1)),
                            (result["closure"], dict(foregroundExit=1)),
                            (result["closure"], dict(recordsSha256=""))):
                        with self.subTest(malformed=next(iter(change))), patch.dict(target, change):
                            self.assertIsNot(error_type(), campaign.TerminalCountMismatch)

    def test_live_pair_counts_both_poll_windows_and_every_approval(self):
        row = self.tables["direct"]["T01"]
        case = build.profiles.CASES["T01"]
        result = row["result"]
        # Each of two tasks requires 1..128 polls and six fixed operations.
        for polls in (2, 256, 1, 257):
            ssh_jobs = 12 + polls
            jobs = 29 + ssh_jobs
            with self.subTest(polls=polls), patch.dict(result, operations=jobs, decisions=6 + ssh_jobs), \
                    patch.dict(result["closure"], operations=jobs):
                if polls in (2, 256):
                    self.verify()
                    continue
                with self.assertRaises(campaign.TerminalCountMismatch):
                    campaign._result(case, row["deployment"]["guestBootId"], row["deployment"]["anchor"], result)

    def test_isolated_source_loader_replays_the_same_scope_and_proofs(self):
        from agent_tools import source_module_loader

        directory = Path(campaign.__file__).parent
        expected = self.verify()
        with source_module_loader.request_scope(directory):
            module = source_module_loader.adapter(directory, "linux_tui_campaign")
            seen = set()
            self.assertEqual(expected, [module.route(self.frozen, key, self.tables[key], seen)
                                        for key in ("direct", "mcp")])


class RegistryTests(unittest.TestCase):
    def test_digest_table_alone_cannot_be_a_terminal_pass(self):
        ledger = legacy.MatrixLedger()
        self.addCleanup(ledger.doCleanups)
        ledger.setUp()
        item = ledger.generic(campaign.PROFILE)
        self.assertEqual(sorted(item["scenarioResults"]), list(campaign.CASES))
        with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "Linux"):
            matrix.matrix_record(ledger.repo, item)

    def test_recognizes_the_original_sixty_six_case_build_separately(self):
        from agent_tools.tests import test_linux_acceptance_freeze

        fixture = test_linux_acceptance_freeze.FrozenLinuxTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.publish()
        self.assertFalse(campaign.is_tui(fixture.repo, fixture.build_id))
        with self.assertRaises(ValueError):
            campaign.load(fixture.repo, fixture.build_id)


class TinyBuild(unittest.TestCase):
    """The two existing synthetic producers, local source bytes and a disposable registry."""

    def setUp(self):
        package = self.product = products.PackageAssets()
        self.addCleanup(package.doCleanups)
        package.setUp()
        self.root, self.source, self.build = package.root, products.SOURCE, uid()
        self.index = self.root / campaign.storage._INDEX / self.build
        self.job = self.root / ".runtime" / ("linux-tui-" + self.build)
        for directory in (self.job.parent, self.job, self.job / "supervisor", self.job / "updates"):
            directory.mkdir(mode=0o700)
        package.directory = package.directory.rename(self.job / "packages")
        package.historical.update({p: package.scripts[p] for p in package.historical})
        for owner in ("standard", "fedora", "live"):
            for name in ("wrapper", "guest_check.py"):
                fixtures.put(self.job / "supervisor" / owner / name, (owner + name).encode())
        self.enterContext(patch.object(fixtures, "SOURCE", self.source))
        self.pair = fixtures.Pair(self.job / "updates")
        fixtures.put(self.pair.pair / "packages/base/vpn-control/bin/vpn-control", b"fixture launcher")
        # Present only a synthetic Git object table and publication response.
        # Run the actual tooling, asset, pair and native registry verifiers.
        self._source()
        self.published = dict(reference=self.source, head=self.source, basis=build.committed.BASIS_REMOTE)
        self.git = {"status": b"", "ls-files": b"", "rev-parse": self.source.encode() + b"\n"}
        self.enterContext(patch.object(campaign, "__file__", str(self.root / "agent_tools/linux_tui_campaign.py")))
        self.enterContext(patch.object(build, "__file__", str(self.root / "scripts/integration/linux_tui_build.py")))
        gate = patch.object(build.committed, "require_published_tree", return_value=self.published)
        self.probe = self.enterContext(gate)
        self.enterContext(patch.object(build.committed, "_git", side_effect=lambda root, op, *a: self.git[op]))

    def _source(self):
        # Create one consistent snapshot for the package scripts and protected fixtures.
        package, pair = self.product, self.pair
        tree = package.git.trees[self.source]
        files = {**tree, "agent_docs/contracts.md": b"spec",
                 "agent_tools/linux_tui_campaign.py": Path(campaign.__file__).read_bytes(),
                 "scripts/integration/linux_tui_build.py": Path(build.__file__).read_bytes(),
                 campaign.storage._REQUIREMENTS: matrix.REQUIREMENTS_PATH.read_bytes()}
        root = Path(__file__).resolve().parents[2]
        for name in sorted(campaign._TERMINAL_SOURCES):
            files.setdefault(name, (root / name).read_bytes())
        for name in (*fixtures.PUBLIC, *fixtures.EXTRAS):
            data = files.setdefault(name, (pair.root / "pinned" / name).read_bytes())
            fixtures.put(pair.root / "pinned" / name, data)
            fixtures.put(pair.pair / "source" / name, data, sealed=True)
        for name, data in files.items():
            if not (self.root / name).exists():
                products.write(self.root / name, data)
            if name.startswith("scripts/"):
                tree[name] = data
        lines = [f"{fixtures.digest(data)}  {name}\n" for name, data in sorted(tree.items())
                 if name != products.assets._EXTRA]
        package.build.update(files=len(lines), sourceDigests=fixtures.digest("".join(lines).encode()))
        products.write(package.directory / "build.json", products.pretty(package.build))
        rows = {name: dict(path=name, sizeBytes=len(raw), sha256=fixtures.digest(raw))
                for name, raw in sorted(files.items())}
        bundle = dict(schemaVersion=1, scenarioId="linux-public-update-driver",
                      files=[rows[k] for k in fixtures.PUBLIC])
        pair.bundle_id = "sha256-" + fixtures.digest(fixtures.canonical(bundle) + b"\n")
        entries = [dict(value, mode=0o644) for value in rows.values()]
        pair.source = fixtures.digest(fixtures.canonical(entries))
        fixtures.put(pair.pair / "snapshot.json", dict(schemaVersion=1, sourceHead=self.source, files=entries,
                     sourceFingerprint=pair.source, canonicalVersion="2.4.0"))
        pair.receipt["sourceFingerprint"] = pair.source
        for item in pair.receipt["builds"]:
            item["sourceFingerprint"] = pair.source
            marker = pair.pair / item["image"] / "TEST-ONLY-INSTALL-FIXTURE.json"
            fixtures.put(marker, dict(json.loads(marker.read_bytes()), sourceFingerprint=pair.source))
        pair.publish()

        def objects(root, revision, table):
            self.assertEqual((root, revision, list(table.values())), (self.root, self.source, entries))
            return {key: value["sha256"] for key, value in table.items()}

        self.enterContext(patch.object(build.stage, "verify_git_tree", objects))

    def publish(self):
        return campaign.freeze(self.root, self.source, self.build)


class SourceTests(unittest.TestCase):
    def test_dispatch_includes_every_terminal_script(self):
        root = Path(__file__).resolve().parents[2]
        catalog = json.loads((root / "agent_tools/readiness_vm_dispatch.json").read_bytes())
        required = {p.relative_to(root).as_posix() for directory in ("scripts", "scripts/integration")
                    for p in (root / directory).glob("linux_tui_*.py")}
        required.add("scripts/fixture_storage_host.py")
        for action in ("linux-acceptance-start", "linux-acceptance-sweep-eligibility"):
            with self.subTest(action=action):
                paths = catalog["closures"][catalog["actions"][action]["closure"]]
                self.assertFalse(required.difference(paths))


class FreezeTests(TinyBuild):
    def test_manifest_cannot_omit_a_terminal_driver(self):
        frozen = self.publish()
        frozen["tools"].pop("scripts/integration/linux_tui_runner.py", None)
        with self.assertRaisesRegex(ValueError, "Unbound installed terminal driver"):
            campaign._definitions(self.root, frozen)

    def test_exact_runner_manifest_and_twelve_verified_records(self):
        self.assertFalse(campaign.is_tui(self.root, self.build))
        frozen = self.publish()
        self.assertTrue(campaign.is_tui(self.root, self.build))
        self.assertEqual(frozen, build.qualify(self.root, self.source, self.build))
        self.assertEqual((self.index / "manifest.json").read_bytes(), fixtures.canonical(frozen))
        self.assertEqual({p.name for p in self.index.iterdir()}, {"manifest.json", "definitions.json", "tooling.json"})
        self.assertEqual(self.probe.call_args.args, (self.root, frozen["tools"]))
        registry = campaign.storage.registry
        for key in campaign._artifacts(frozen):
            proof = registry.verify_artifact_readonly(self.root, key)
            self.assertEqual(proof["verification"], "verified")
            self.assertEqual(proof["artifact"]["sourceSha"], self.source)
            self.assertEqual(proof["artifact"]["sourceFingerprint"], self.pair.source)
        self.assertEqual(len(set(campaign._artifacts(frozen))), 12)
        with patch.object(registry, "register_artifact", side_effect=AssertionError), \
                patch.object(registry, "verify_artifact", side_effect=AssertionError):
            self.assertEqual(campaign.load(self.root, self.build), frozen)
            self.assertEqual(campaign.qualify(self.root, frozen), frozen)
            self.assertEqual(self.publish(), frozen)

    def test_exact_published_original_and_complete_mapping_required_before_publication(self):
        registry = matrix.load_requirements()
        definition = registry[campaign.PROFILE]
        for field in ("reference", "head"):
            with patch.dict(self.published, {field: "c" * 40}), self.assertRaises(ValueError):
                self.publish()
        for op in self.git:
            with patch.dict(self.git, {op: b"unexpected"}), self.assertRaises(ValueError):
                self.publish()
        with patch.object(matrix, "load_requirements", return_value=registry), \
                patch.dict(definition, requiredScenarios=definition["requiredScenarios"][1:]), \
                self.assertRaisesRegex(ValueError, "Unmapped"):
            self.publish()
        with patch.dict(self.product.historical, {"scripts/arch_install.sh": b"old"}), \
                self.assertRaisesRegex(ValueError, "historical Arch"):
            self.publish()
        self.assertFalse(self.index.exists())
        self.published["basis"] = build.committed.BASIS_DEV
        self.publish()

    def test_count_preserving_changes_to_the_reader_do_not_cover_the_driver(self):
        reader = build.profiles.receipts
        cases = dict(reader.CASES)
        cases["different"] = cases.pop("locations")
        with patch.object(reader, "CASES", cases), \
                self.assertRaisesRegex(ValueError, "Changed installed terminal cases"):
            self.publish()
        self.assertFalse(self.index.exists())

    def test_driver_and_reader_must_use_the_same_methods(self):
        with patch.object(build.profiles.receipts, "METHODS", ("keyboard", "mixed", "other")), \
                self.assertRaisesRegex(ValueError, "Changed installed terminal cases"):
            self.publish()
        self.assertFalse(self.index.exists())

    def test_changed_original_files_are_not_repaired(self):
        frozen = self.publish()
        files = [p for _, p, _ in build.package_paths(self.root, frozen)]
        files += [self.product.directory / "previous/update-manifest.json", self.pair.pair / "fixture-receipt.json",
                  self.root / "scripts/linux_tui_guest.py", self.job / "supervisor/standard/wrapper",
                  self.job / "updates/custody/ubuntu.json", *self.index.iterdir()]
        for path in files:
            with self.subTest(path=path.relative_to(self.root)):
                data, mode = path.read_bytes(), path.stat().st_mode & 0o777
                fixtures.put(path, data + b"\n", sealed=mode == 0o400)
                with self.assertRaises(ValueError):
                    campaign.load(self.root, self.build)
                self.assertEqual(path.read_bytes(), data + b"\n")
                fixtures.put(path, data, sealed=mode == 0o400)
        self.assertEqual(self.publish(), frozen)

    def test_partial_immutable_document_set_cannot_be_repaired_or_redirected(self):
        self.publish()
        path = self.index / "definitions.json"
        path.unlink()
        for call in (self.publish, lambda: campaign.load(self.root, self.build)):
            with self.assertRaises(FileNotFoundError):
                call()
            self.assertFalse(path.exists())
        manifest = self.index / "manifest.json"
        raw = manifest.read_bytes()
        manifest.unlink()
        manifest.symlink_to(self.index / "tooling.json")
        with self.assertRaises(ValueError):
            campaign.is_tui(self.root, self.build)
        manifest.unlink()
        data = json.loads(raw)
        for changed in (dict(data, profile="unknown"), dict(data, schemaVersion=True), dict(data, extra=1),
                        dict(data, build=dict(data["build"], correlationId=uid()))):
            products.write(manifest, fixtures.canonical(changed))
            with self.assertRaises(ValueError):
                campaign.is_tui(self.root, self.build)

    def test_mixed_build_alias_and_missing_registry_record_are_rejected(self):
        frozen = self.publish()
        changed = deepcopy(frozen)
        changed["cases"][0]["outcomes"].pop()
        with self.assertRaises(ValueError):
            campaign.qualify(self.root, changed)
        source = self.root / campaign.storage._INDEX / self.build / "manifest.json"
        link = self.root / "link"
        os.link(source, link)
        with self.assertRaises(ValueError):
            campaign.load(self.root, self.build)
        link.unlink()
        filename = "sha256-" + campaign.targets(frozen)[1] + ".json"
        missing = self.root / campaign.storage.registry.INDEX_RELATIVE / filename
        missing.unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.publish()
        self.assertFalse(missing.exists())

    def test_replaced_generation_during_the_final_source_check_is_rejected(self):
        frozen = self.publish()
        package = next(iter(build.package_paths(self.root, frozen)))[1]
        original = build.published
        count = 0

        def replace(*args):
            nonlocal count
            original(*args)
            count += 1
            if count == 3:
                package.rename(self.root / "other")
                products.write(package, (self.root / "other").read_bytes())

        with patch.object(build, "published", side_effect=replace), self.assertRaisesRegex(ValueError, "generation"):
            campaign.load(self.root, self.build)

    def test_campaign_loaded_outside_the_qualified_source_cannot_freeze(self):
        with patch.object(campaign, "__file__", str(self.root / "scripts/integration/linux_tui_build.py")), \
                self.assertRaisesRegex(ValueError, "campaign"):
            self.publish()
        self.assertFalse(self.index.exists())

    def test_duplicate_target_or_reused_package_slot_cannot_supply_an_identity(self):
        frozen = self.publish()
        assets = frozen["updates"]["assets"]
        with patch.dict(assets["arch"]["target"], sha256=assets["ubuntu"]["target"]["sha256"]), \
                self.assertRaises(ValueError):
            campaign.targets(frozen)
        with patch.dict(assets["fedora"]["base"], sha256=assets["arch"]["target"]["sha256"]), \
                self.assertRaises(ValueError):
            campaign._artifacts(frozen)

    def test_existing_registry_alias_is_never_added_to_the_same_digest(self):
        registry = campaign.storage.registry
        frozen = build.qualify(self.root, self.source, self.build)
        _, package, checksum = next(iter(build.package_paths(self.root, frozen)))
        other = self.root / "already-registered"
        products.write(other, package.read_bytes())
        artifact = registry.register_artifact(self.root, dict(
            platform="linux", sourceSha=self.source, sourceFingerprint=self.pair.source, artifactKind="package",
            localPath=str(other), size=other.stat().st_size, sha256=checksum, evidenceClass="local-verified"))
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            self.publish()
        proof = registry.verify_artifact_readonly(self.root, artifact["artifactId"])
        self.assertEqual(proof["verification"], "verified")
        self.assertEqual(proof["location"]["localPath"], str(other))


class MatrixTests(TinyBuild):
    def setUp(self):
        super().setUp()
        from agent_tools import linux_acceptance_sweep as sweep

        self.frozen = self.publish()
        self.tables = routes(self.frozen)
        self.collect = self.enterContext(patch.object(sweep, "collect_all", return_value=self.tables))

    def observe(self):
        return campaign.observation(self.root, self.frozen, "reviewed")

    def test_registration_reads_both_routes_again_and_only_credits_installed_tui(self):
        item = self.observe()
        self.collect.assert_called_once_with(self.root, self.frozen)
        self.collect.reset_mock()
        doc = json.loads((self.root / item["evidencePath"]).read_bytes())
        self.assertEqual(doc["cases"], self.frozen["cases"])
        self.assertEqual(doc["manifestSha256"], campaign.manifest_sha256(self.frozen))
        self.assertEqual(len(item["immutableArtifactIDs"]), 12)
        receipt = matrix.matrix_record(self.root, item)
        self.collect.assert_called_once_with(self.root, self.frozen)
        status = matrix.matrix_status(self.root, self.source)
        self.assertEqual([r["requirementId"] for r in status["requirements"] if r["status"] == "passed"],
                         [campaign.PROFILE])
        with self.assertRaisesRegex(ValueError, "Existing"):
            campaign.check_conflicts(self.root, self.frozen)
        matrix.matrix_retract(self.root, dict(receiptId=receipt["receiptId"], reason="fixture", reviewer="fixture"))
        campaign.check_conflicts(self.root, self.frozen)

    def test_changed_original_direct_result_or_missing_twin_invalidates_the_projection(self):
        item = self.observe()
        with patch.dict(self.tables["direct"]["T07"]["result"]["summary"], review=digest()):
            with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "Linux"):
                matrix.matrix_record(self.root, item)
            with self.assertRaisesRegex(ValueError, "Different installed"):
                self.observe()
        del self.tables["mcp"]["T15"]
        with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "Linux"):
            matrix.matrix_record(self.root, item)
        self.tables.pop("mcp")
        with self.assertRaisesRegex(ValueError, "Both installed"):
            self.observe()

    def test_self_consistent_digest_edits_incomplete_coverage_or_missing_package_are_refused(self):
        item = self.observe()
        for change in (dict(immutableArtifactIDs=item["immutableArtifactIDs"][:-1]),
                       dict(scenarioResults={"T01": "passed"}), dict(evidenceScope="limited")):
            with self.subTest(field=next(iter(change))), \
                    self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "Linux"):
                matrix.matrix_record(self.root, dict(item, **change))
        path = self.root / item["evidencePath"]
        doc = json.loads(path.read_bytes())
        doc["routes"]["mcp"]["T03"] = doc["routes"]["direct"]["T03"]
        products.write(path, fixtures.canonical(doc))
        with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "Linux"):
            matrix.matrix_record(self.root, dict(item, evidenceHash=fixtures.digest(path.read_bytes())))

    def test_stale_package_after_record_makes_status_unknown(self):
        matrix.matrix_record(self.root, self.observe())
        products.write(self.pair.packages["target", "rpm"], b"replacement")
        status = matrix.matrix_status(self.root, self.source)
        result, = (r for r in status["requirements"] if r["requirementId"] == campaign.PROFILE)
        self.assertEqual(result["status"], "unknown")

    def conflict(self, state):
        item = dict(self.observe(), result=state, scenarioResults={"T03": state})
        receipt = matrix.matrix_record(self.root, item)
        matrix.matrix_retract(self.root, dict(receiptId=receipt["receiptId"], reason="fixture", reviewer="fixture"))
        with self.assertRaisesRegex(ValueError, "failure or unknown"):
            campaign.check_conflicts(self.root, self.frozen)
        return receipt

    def test_retracted_unknown_conflicts_on_any_target_but_not_a_shared_base(self):
        self.conflict("unknown")
        later = inventory()
        rows = [*later["packages"]["assets"].values(),
                *(pair["target"] for pair in later["updates"]["assets"].values())]
        for target in rows:
            for package in campaign.targets(self.frozen):
                with patch.dict(target, sha256=package), self.assertRaisesRegex(ValueError, "failure or unknown"):
                    campaign.check_conflicts(self.root, later)
        later["updates"]["assets"]["arch"]["base"] = self.frozen["updates"]["assets"]["arch"]["base"]
        campaign.check_conflicts(self.root, later)

    def test_retracted_failure_conflicts_on_source_even_with_six_other_targets(self):
        self.conflict("failed")
        later = inventory()
        later["build"]["sourceSha"] = self.source
        with self.assertRaisesRegex(ValueError, "failure or unknown"):
            campaign.check_conflicts(self.root, later)

    def test_existing_pass_linked_to_the_candidate_blocks_eligibility(self):
        receipt = matrix.matrix_record(self.root, self.observe())
        later = inventory()
        campaign.check_conflicts(self.root, later)
        with patch.object(matrix, "_equivalences_read_only", return_value=[receipt]), self.assertRaisesRegex(
                ValueError, "Existing"):
            campaign.check_conflicts(self.root, later)

    def test_terminal_doc_cannot_be_relabelled_as_visual_evidence(self):
        item = self.observe()
        visual = matrix.load_requirements()["linux-visual"]
        forged = dict(item, requirementId="linux-visual",
                      scenarioResults=dict.fromkeys(visual["requiredScenarios"], "passed"))
        with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "terminal"):
            matrix.matrix_record(self.root, forged)


    def test_renamed_terminal_doc_cannot_receive_visual_credit(self):
        item = self.observe()
        visual = matrix.load_requirements()["linux-visual"]
        products.write(self.root / "other.log", (self.root / item["evidencePath"]).read_bytes())
        forged = dict(item, evidencePath="other.log", requirementId="linux-visual",
                      scenarioResults=dict.fromkeys(visual["requiredScenarios"], "passed"))
        with self.assertRaisesRegex(matrix.NativeAcceptanceMatrixError, "terminal"):
            matrix.matrix_record(self.root, forged)
