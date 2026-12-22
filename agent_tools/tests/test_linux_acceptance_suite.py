"""Offline checks for the host suite's immutable request and collected evidence."""

import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from agent_tools import linux_acceptance_suite as policy
from scripts.integration import linux_acceptance_desktop_contract as desktop
from scripts.integration import linux_acceptance_suite as suite
from scripts.integration import linux_acceptance_terminal_contract as terminal


def request():
    return dict(
        schemaVersion=1,
        correlationId=str(uuid.uuid4()),
        deploymentId=str(uuid.uuid4()),
        sourceSha="a" * 40,
        hostBootId=str(uuid.uuid4()),
        caseId="S01",
        route="direct",
    )


def guest_request(case):
    req = request()
    req.update(
        caseId=case,
        bootId=req.pop("hostBootId"),
        family="deb",
        runtimeSha256="d" * 64,
        baseSha256="1" * 64,
        targetSha256="2" * 64,
    )
    if case == "S02":
        req.update(suiteRunId=str(uuid.uuid4()), classpathSha256="c" * 64)
    return req


def result(req):
    full = dict(
        counts=dict(tests=1582, failures=0, errors=0, skipped=136),
        skipCounts={
            "Windows": 111,
            "macOS": 18,
            "sing-box on PATH": 3,
            "intentional JUnit fixture": 2,
            "separate guest PTY": 2,
        },
    )
    missing = dict(counts=dict(tests=3, skipped=0, errors=0, failures=0), skipCounts={})
    return dict(
        req,
        status="passed",
        phase="run",
        observedBootId=req["hostBootId"],
        observations=dict(full=full, missing=missing),
        classpathSha256="b" * 64,
        evidenceSha256="e" * 64,
    )


class SuiteContract(unittest.TestCase):
    def test_guest_routes_admit_both_transports_but_never_exchange_receipts(self):
        for contract in (desktop, terminal):
            for case in contract.CASES:
                req = guest_request(case)
                for route, other in (("direct", "mcp"), ("mcp", "direct")):
                    with self.subTest(case=case, route=route):
                        original = dict(req, route=route)
                        self.assertIs(contract.validate_request(original, "run"), original)
                        receipt = dict(
                            original,
                            phase="run",
                            observedBootId=req["bootId"],
                            observations={},
                            status="failed",
                            evidenceSha256="f" * 64,
                        )
                        self.assertIs(contract.validate_result(receipt, original, "run"), receipt)
                        with self.assertRaises(ValueError):
                            contract.validate_result(receipt, dict(req, route=other), "run")
                        with self.assertRaises(ValueError):
                            contract.validate_request(original, "before-reboot")
                for invalid in (True, None, 1, "MCP", "custom", ["direct"], {"route": "mcp"}):
                    with self.subTest(case=case, invalid=invalid), self.assertRaises(ValueError):
                        contract.validate_request(dict(req, route=invalid), "run")

    def test_terminal_stage_binds_both_debs_even_with_a_verified_suite(self):
        req = guest_request("S02")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(desktop, "trusted"),
            patch.object(terminal, "verify_bundle") as verify_bundle,
        ):
            stage = Path(tmp) / req["correlationId"]
            paths = ["source/" + p for p in terminal.PAYLOAD]
            paths.extend(["fixture/snapshot.json", "fixture/fixture-receipt.json"])
            for label in ("target", "base"):
                paths.append(f"fixture/packages/{label}/vpn-control_2.0.1-1_amd64.deb")
            for name in paths:
                path = stage / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(name)
            for label in ("target", "base"):
                req[label + "Sha256"] = desktop.file_hash(desktop.staged_package(stage, label))

            def seal():
                (stage / "request.json").write_text(json.dumps(req))
                files = {
                    p.relative_to(stage).as_posix(): desktop.file_hash(p)
                    for p in stage.rglob("*") if p.is_file() and p.name != "stage-manifest.json"
                }
                (stage / "stage-manifest.json").write_text(json.dumps(dict(schemaVersion=1, files=files)))

            seal()
            self.assertEqual(terminal.verify_stage(stage, "run"), req)
            verify_bundle.assert_called_once_with(stage / "fixture/suite", req)
            for name in paths[len(terminal.PAYLOAD):]:
                path = stage / name
                path.unlink()
                seal()
                with self.subTest(missing=name), self.assertRaises(ValueError):
                    terminal.verify_stage(stage, "run")
                if name.endswith(".deb"):
                    path.write_text("other bytes")
                    seal()
                    with self.subTest(changed=name), self.assertRaises(ValueError):
                        terminal.verify_stage(stage, "run")
                path.write_text(name)

    def test_rejects_custom_commands_stale_boot_and_extra_receipt_fields(self):
        req = request()
        good = result(req)
        self.assertIs(policy.validate_result(good, req, "run"), good)
        for change in (
            dict(caseId="S02"),
            dict(sourceSha="HEAD"),
            dict(schemaVersion=True),
            dict(route="other"),
            dict(argv=["custom"]),
            dict(deploymentId="invalid"),
            dict(correlationId="../test"),
        ):
            with self.assertRaises(ValueError):
                policy.validate_request(dict(req, **change), "run")
        for change in (
            dict(classpathSha256=None),
            dict(correlationId=str(uuid.uuid4())),
            dict(status="failed"),
            dict(observedBootId=str(uuid.uuid4())),
            dict(phase="after-reboot"),
            dict(route="mcp"),
        ):
            with self.assertRaises(ValueError):
                policy.validate_result(dict(good, **change), req, "run")

    def test_missing_controls_and_skip_mismatches_cannot_pass(self):
        req = request()
        for group, field, key, value in (
            ("full", "skipCounts", "unexpected", 1),
            ("full", "counts", "errors", 1),
            ("missing", "counts", "tests", True),
            ("missing", "counts", "tests", 2),
            ("full", "skipCounts", "separate guest PTY", 1),
            ("full", "counts", "skipped", 0),
        ):
            broken = result(req)
            broken["observations"][group][field][key] = value
            with self.assertRaises(ValueError):
                policy.validate_result(broken, req, "run")

    def test_claim_is_single_use_even_when_terminal_is_missing(self):
        req = request()
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(suite, "boot", return_value=req["hostBootId"]),
            patch.object(suite, "source_identity"),
            patch.object(policy.subprocess, "run") as run,
        ):
            root = Path(tmp).resolve()
            with self.assertRaises(FileNotFoundError):
                policy.run(suite.REPO, root, req)
            self.assertEqual(json.loads((root / "request.json").read_bytes()), req)
            with self.assertRaises(ValueError):
                policy.run(suite.REPO, root, req)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][1:3], ["-IB", suite.HERE / "linux_acceptance_suite.py"])
            self.assertEqual(run.call_args.kwargs["cwd"], root)

    def test_failed_original_is_collectable_but_changed_bytes_are_not(self):
        req = request()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            suite.write(root / "request.json", req)
            (root / "terminal.log").write_text("preserved")
            failed = dict(
                result(req),
                status="failed",
                classpathSha256=None,
                observations={},
                evidenceSha256=suite.evidence_digest(root),
            )
            suite.write(root / "result.json", failed)
            self.assertEqual(policy.collect(root, req), failed)
            (root / "terminal.log").write_text("replaced")
            with self.assertRaises(ValueError):
                policy.collect(root, req)


if __name__ == "__main__":
    unittest.main()
