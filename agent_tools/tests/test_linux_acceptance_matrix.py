"""Both actual Linux routes are mandatory for behavioral matrix credit."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_cases as cases
from agent_tools import linux_acceptance_inventory as inventory
from agent_tools import linux_acceptance_matrix as linux
from agent_tools import native_acceptance_matrix as native
from agent_tools import native_artifact_registry as registry


SHA = "a" * 40


def digest(data):
    return sha256(data).hexdigest()


def uid():
    return str(uuid.uuid4())


class MatrixLedger(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name).resolve()

    def generic(self, key, result="passed"):
        path = self.repo / "unrelated.json"
        path.write_bytes(b"{}")
        checksum = digest(path.read_bytes())
        artifact = registry.register_artifact(self.repo, dict(
            platform="linux", sourceSha=SHA, localPath=str(path), artifactKind="package",
            size=2, sha256=checksum, evidenceClass="local-verified"))
        shared = key == inventory.DOCUMENT
        return dict(requirementId=key, platform="cross-platform" if shared else "linux", originalSourceSHA=SHA,
                    evidencePath=path.name, evidenceHash=checksum, immutableArtifactIDs=[artifact["artifactId"]],
                    environment="untrusted", reviewerAttestation="reviewed", result=result, missingEvidence=[],
                    nextFixedCommand="none", evidenceScope="limited" if shared else "full-native",
                    scenarioResults={name: result for name in native.load_requirements()[key]["requiredScenarios"]
                                     if name not in inventory.DOCUMENT_EXCLUSIONS})

    def test_unrelated_document_cannot_close_linux_behavioral_or_limited_shared_row(self):
        for key in inventory.REQUIREMENTS:
            with self.subTest(key=key), self.assertRaisesRegex(native.NativeAcceptanceMatrixError, "Linux"):
                native.matrix_record(self.repo, self.generic(key))


def facts(case, phase):
    contract = cases.resolve(case).contract
    if case == "S01":
        suite = contract.suite
        skips = {"separate guest PTY": 2, "intentional JUnit fixture": len(suite.FIXTURES)}
        return dict(full=dict(counts=dict(tests=1000, failures=0, errors=0, skipped=sum(skips.values())),
                              skipCounts=skips),
                    missing=dict(counts=dict(tests=len(suite.MISSING), failures=0, errors=0, skipped=0),
                                 skipCounts={}))
    if case == "S02":
        return dict(cancel=True, success=True, restored=True)
    if contract in (cases.runtime, cases.desktop):
        data = dict(journalSha256="c" * 64, processCount=4)
        if contract is cases.desktop:
            data.update(controllerId=uid())
        else:
            empty = case == "O01" or (case == "O16" and phase == "after-reboot")
            data.update(epochs=[] if empty else [uid()])
        flags = ({"registration", "intent", "package"} if phase == "before-reboot"
                 else set(contract.FLAGS[case]) | {"package", "quiet"})
        return dict(data, **dict.fromkeys(flags, True))
    data = dict(controllerId=uid(), privateState=True, quiet=True)
    if contract is cases.arch:
        data.update(tree=True)
        if case in ("I14", "I15"):
            data.update(operationId=uid(), originControllerId=uid(), jobId=uid())
        return dict(data, **dict.fromkeys(contract._FLAGS[phase if case == "O13" else case], True))
    data.update(operationId=uid(), verified=True)
    if contract is cases.rpm:
        data.update(dict.fromkeys(contract._EXTRA[case], True))
        if case == "O17":
            return dict(data, runtimeId=uid())
        data.update(ready=True, savedState=True, jobId=uid())
        if case not in ("I06", "I07"):
            data.update(originControllerId=uid(), recovered=True)
        return data
    data.update(savedState=True)
    if case in ("I02", "I03"):
        data.update(originControllerId=uid(), jobId=uid(), ready=True, recovered=True)
    else:
        data.update(cancelled=True, gui=True, dismissed=True, noTransaction=True)
    if case == "I02":
        data.update(waiterLoss=True, singleDownload=True)
    if case == "I03":
        data.update(tunTraffic=True, gui=True, controlledStop=True, authorized=True, delayedResolver=True)
    if case == "C15":
        data.update(waiterLoss=True, cliCancelled=True, ready=True, cliOperationId=uid(), readyOperationId=uid())
    return data


def routes(frozen):
    table = {}
    host = uid()
    for route in ("direct", "mcp"):
        table[route] = rows = {}
        for case in ("S01", "S02", *inventory.CASES):
            family = cases.resolve(case).family
            deployment = dict(deploymentId=uid(), distribution=cases.GUESTS.get(family, "host"),
                              hostBootId=host, sourceSha=SHA)
            boot = host if case == "S01" else uid()
            request = cases.request_for(case, uid(), route, frozen, deployment, boot, host,
                                        classpath=rows["S01"][0] if case == "S02" else None)
            rows[case] = []
            for phase in cases.stages(case):
                row = dict(request, observations=facts(case, phase), phase=phase,
                           observedBootId=uid() if phase == "after-reboot" else boot,
                           evidenceSha256=digest(uid().encode()),
                           status="reboot_required" if phase == "before-reboot" else "passed")
                if case == "S01":
                    row.update(classpathSha256=digest(uid().encode()))
                rows[case].append(row)
    return table


class LinuxReconciliation(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name).resolve()
        artifacts = {}
        for key in linux._PACKAGES | {"manifest", "definitions", "tooling"}:
            path = self.repo / key
            body = key.encode()
            path.write_bytes(body)
            artifacts[key] = registry.register_artifact(self.repo, dict(
                platform="linux", sourceSha=SHA, localPath=str(path), artifactKind="package",
                size=len(body), sha256=digest(body), evidenceClass="local-verified"))
        families = {family: {label: artifacts[family + "." + label] for label in ("base", "target")}
                    for family in ("deb", "rpm", "arch")}
        self.frozen = dict(build=dict(correlationId=uid(), sourceSha=SHA), families=families,
                           runtimeSha256="b" * 64, artifacts=artifacts)
        self.table = routes(self.frozen)

    def record(self, item):
        import agent_tools
        with patch.object(linux.freeze, "load", return_value=self.frozen), \
                patch.object(agent_tools, "linux_acceptance_sweep", create=True) as sweep:
            sweep.collect_all.return_value = self.table
            answer = native.matrix_record(self.repo, item)
            sweep.collect_all.assert_called_once_with(self.repo, self.frozen)
            return answer

    def test_dual_routes_full_matrix_and_shared_limited_record(self):
        linux.check_conflicts(self.repo, self.frozen)
        for key in inventory.REQUIREMENTS:
            item = linux.observation(self.repo, self.frozen, self.table, key, "reviewed")
            self.record(item)
        status = native.matrix_status(self.repo, SHA)
        by_id = {row["requirementId"]: row for row in status["requirements"]}
        for key in (inventory.CLI, inventory.OWNER, inventory.INSTALL):
            self.assertEqual(by_id[key]["status"], "passed")
        self.assertEqual(by_id[inventory.DOCUMENT]["status"], "open")
        self.assertEqual(len(by_id[inventory.DOCUMENT]["limitedPassedScenarios"]), 16)
        with self.assertRaisesRegex(ValueError, "Existing"):
            linux.check_conflicts(self.repo, self.frozen)

    def test_any_missing_route_phase_or_case_invalidates_even_unrelated_requirement(self):
        for entries, key in ((self.table, "direct"), (self.table["mcp"], "S01"), (self.table["direct"], "O12"),
                             (self.table["mcp"], "I01")):
            with self.subTest(key=key), patch.dict(entries):
                del entries[key]
                with self.assertRaises(ValueError):
                    linux.document(self.frozen, self.table, inventory.CLI)
        self.table["mcp"]["O12"].reverse()
        with self.assertRaises(ValueError):
            linux.document(self.frozen, self.table, inventory.INSTALL)

    def test_changed_receipt_or_failed_check_never_counts(self):
        for key, changes in (("C01", dict(sourceSha="e" * 40)), ("S02", dict(classpathSha256="f" * 64)),
                             ("C01", dict(correlationId=self.table["direct"]["C01"][0]["correlationId"])),
                             ("S01", dict(status="unknown", observations={}, classpathSha256=None)),
                             ("O17", dict(status="failed", observations={})), ("I02", dict(route="direct")),
                             ("D02", dict(targetSha256="e" * 64)), ("I06", dict(observations={}))):
            with self.subTest(case=key, changes=changes), patch.dict(self.table["mcp"][key][0], changes):
                with self.assertRaises(ValueError):
                    linux.document(self.frozen, self.table, inventory.OWNER)

    def test_authoritative_results_override_self_consistent_claim(self):
        item = linux.observation(self.repo, self.frozen, self.table, inventory.CLI, "reviewed")
        self.table["direct"]["S02"][0]["evidenceSha256"] = "d" * 64
        with self.assertRaisesRegex(native.NativeAcceptanceMatrixError, "Linux"):
            self.record(item)
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            linux.observation(self.repo, self.frozen, self.table, inventory.CLI, "reviewed")

    def test_retraction_releases_pass_but_never_failure_or_unknown(self):
        for outcome in ("passed", "failed", "unknown"):
            item = linux.observation(self.repo, self.frozen, self.table, inventory.OWNER, "reviewed")
            if outcome == "passed":
                receipt = self.record(item)
            else:
                item.update(result=outcome, scenarioResults={})
                receipt = native.matrix_record(self.repo, item)
            native.matrix_retract(self.repo, dict(receiptId=receipt["receiptId"], reason="test", reviewer="test"))
            if outcome == "passed":
                linux.check_conflicts(self.repo, self.frozen)
            else:
                with self.assertRaisesRegex(ValueError, "Prior Linux"):
                    linux.check_conflicts(self.repo, self.frozen)
