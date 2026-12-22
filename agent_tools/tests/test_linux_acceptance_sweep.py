"""Offline Linux claims, eligibility and original-only observations."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_sweep as sweep
from agent_tools.tests.test_linux_acceptance_matrix import routes, SHA


def uid():
    return str(uuid.uuid4())


@unittest.skipUnless(sys.platform == "linux", "Local Linux claims")
class LinuxSweep(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve()
        self.build = uid()
        self.origin = dict(server=sweep._process(os.getpid()), requestId=uid())
        self.frozen = dict(build=dict(correlationId=self.build, sourceSha=SHA), families={
            family: {tag: dict(sha256=sweep.runner.digest([family, tag])) for tag in ("base", "target")}
            for family in ("deb", "rpm", "arch")}, runtimeSha256="4" * 64,
            artifacts=dict(manifest=dict(sha256="a" * 64)))
        self.req = dict(schemaVersion=1, caseId="I05", buildId=self.build, role="fedora",
                        deploymentId=uid(), correlationId=uid())
        self.deployment = dict(deploymentId=self.req["deploymentId"], role="fedora")
        self.observe = dict(correlationId=self.req["correlationId"])
        self.mock(sweep.freeze, "load", return_value=self.frozen)
        self.conflicts = self.mock(sweep.matrix, "check_conflicts")
        self.identity = self.mock(sweep.runner, "identity", return_value=self.deployment)
        self.submit = self.mock(sweep, "_submit")

    def mock(self, obj, field, **kwargs):
        fixture = patch.object(obj, field, **kwargs)
        self.addCleanup(fixture.stop)
        return fixture.start()

    def launch(self):
        answer = sweep.start(self.repo, self.req)
        self.assertEqual(answer["state"], "submitted")
        self.submit.assert_called_once()
        return self.submit.call_args.args[1:]

    def test_only_closed_requests_may_launch(self):
        for fields in (dict(args=[]), dict(role="../fedora"), dict(role="host"), dict(route="mcp"),
                       dict(caseId="S01"), dict(caseId="C21"), dict(schemaVersion=True),
                       dict(buildId="xyz"), dict(correlationId=self.build), dict(deploymentId="bad")):
            with self.assertRaises(ValueError):
                sweep.start(self.repo, dict(self.req, **fields))
        with self.assertRaises(ValueError):
            sweep.validate_request("status", self.req)
        with self.assertRaises(ValueError):
            sweep.validate_request("sweep-eligibility", self.observe)
        self.identity.assert_not_called()
        self.submit.assert_not_called()

    def test_unknown_original_is_never_resubmitted_or_credited(self):
        self.launch()
        self.assertEqual(sweep.status(self.repo, self.observe, "direct")["state"], "unknown")
        for req in (self.req, dict(self.req, correlationId=uid()),
                    dict(self.req, correlationId=uid(), caseId="I06")):
            with self.assertRaises(ValueError):
                sweep.start(self.repo, req)
        self.submit.assert_called_once()
        self.assertFalse(sweep.collect(self.repo, self.observe, "direct")["replayAllowed"])
        with self.assertRaisesRegex(ValueError, "Unrelated"):
            sweep.status(self.repo, self.observe, "mcp")
        with self.assertRaisesRegex(ValueError, "unsettled"):
            sweep.eligibility(self.repo, dict(buildId=self.build))

    def test_refused_mcp_until_every_direct_row_verified(self):
        with patch.object(sweep, "_mcp_origin", return_value=self.origin), self.assertRaises((OSError, ValueError)):
            sweep.start(self.repo, self.req, mcp=True)
        self.submit.assert_not_called()
        self.assertFalse((self.repo / sweep.STORE).exists())

    def test_mcp_metadata_without_a_matching_transport_cannot_launch(self):
        with patch.object(sweep, "_direct_proof"):
            with self.assertRaises((ValueError, TypeError)):
                sweep.start(self.repo, self.req, origin=self.origin)
            with self.assertRaisesRegex(ValueError, "live MCP"):
                sweep.start(self.repo, self.req, mcp=True)
            with patch.object(sweep, "_mcp_origin", return_value=self.origin):
                with self.assertRaisesRegex(ValueError, "unrelated Linux MCP"):
                    sweep.start(self.repo, self.req, mcp=True)
        self.submit.assert_not_called()

    def test_incomplete_publication_refuses_a_false_clean_eligibility(self):
        intent = sweep._intent(self.frozen, self.req, "direct", None)
        folder = sweep._folder(self.repo, intent)
        folder.mkdir(mode=0o700, parents=True)
        sweep.journal(folder / "intent.json", intent)
        with self.assertRaises((OSError, ValueError)):
            sweep.eligibility(self.repo, dict(buildId=self.build))
        self.submit.assert_not_called()

    def test_eligibility_consults_registry_before_submission(self):
        summary = sweep.eligibility(self.repo, dict(buildId=self.build))
        self.assertEqual((summary["cases"], summary["suites"]), (64, 2))
        self.conflicts.side_effect = ValueError("prior record")
        with self.assertRaisesRegex(ValueError, "prior record"):
            sweep.start(self.repo, self.req)
        self.identity.assert_not_called()

    def test_submitted_once_even_if_parent_lost_confirmation(self):
        self.submit.side_effect = OSError("transport closed")
        self.assertEqual(sweep.start(self.repo, self.req)["state"], "unknown")
        with self.assertRaises(ValueError):
            sweep.start(self.repo, self.req)
        self.submit.assert_called_once()

    def test_claim_and_live_generation_must_stay_bound(self):
        folder, _ = self.launch()
        worker = sweep._process(os.getpid())
        sweep.journal(folder / "worker.json", worker)
        self.assertEqual(sweep.status(self.repo, self.observe, "direct")["state"], "running")
        with patch.object(sweep, "_process", return_value=dict(worker, ticks=worker["ticks"] + 1)):
            self.assertEqual(sweep.status(self.repo, self.observe, "direct")["state"], "unknown")
        record = folder / "intent.json"
        record.unlink()
        record.symlink_to(self.repo / sweep.INDEX / (self.req["correlationId"] + ".json"))
        with self.assertRaises(ValueError):
            sweep.status(self.repo, self.observe, "direct")

    def test_read_originals_after_worker_exit_and_reject_any_changed_observation(self):
        folder, intent = self.launch()
        receipt = dict(status="passed", phase="run", evidenceSha256="2" * 64)
        raw = dict(results=[receipt], transportSha256="d" * 64)
        sweep.journal(folder / "terminal.json", dict(intentSha256=sweep.runner.digest(intent),
                      deploymentSha256=sweep.runner.digest(self.deployment), status="passed", evidence=raw))
        self.identity.reset_mock()
        with patch.object(sweep.runner, "review", return_value=raw):
            summary = sweep.collect(self.repo, self.observe, "direct")
            self.assertEqual(summary["receiptSha256"], sweep.runner.digest([receipt]))
        self.identity.assert_not_called()
        with patch.object(sweep.runner, "review", return_value=dict(raw, transportSha256="0" * 64)):
            with self.assertRaisesRegex(ValueError, "settlement"):
                sweep.collect(self.repo, self.observe, "direct")

    def test_complete_joint_collection_rejects_cross_route_correlations(self):
        tables = routes(self.frozen)
        with patch.object(sweep, "_closed", side_effect=lambda r, f, side, raw: tables[side]):
            self.assertEqual(sweep.collect_all(self.repo, self.frozen), tables)
            tables["mcp"]["C03"][0]["correlationId"] = tables["direct"]["C03"][0]["correlationId"]
            with self.assertRaisesRegex(ValueError, "Reused"):
                sweep.collect_all(self.repo, self.frozen)
