"""S01 direct host execution and evidence collection for a reserved Linux suite."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from scripts.integration import linux_acceptance_suite as suite
from scripts.integration.linux_acceptance_suite import (
    validate_request as validate_request,
)
from scripts.integration.linux_acceptance_suite import (
    validate_result as validate_result,
)
from scripts.integration.linux_acceptance_terminal_contract import verify_bundle

CASES = ("S01",)


def collect(root: Path, request: dict) -> dict:
    """Reconcile a completed original without ever dispatching a second test run."""
    suite.check_root(root)
    suite.require(
        suite.read_json(root / "request.json") == validate_request(request, "run"), "Wrong suite request"
    )
    result = validate_result(suite.read_json(root / "result.json"), request, "run")
    suite.require(suite.evidence_digest(root) == result["evidenceSha256"], "Changed suite evidence")
    if result["status"] == "passed":
        verify_bundle(
            root / "pty",
            dict(request, suiteRunId=request["correlationId"], classpathSha256=result["classpathSha256"]),
        )
        for name in ("full", "missing"):
            folder = root / name
            summary, labels = suite.report(folder)
            facts = result["observations"][name]
            cleanup = suite.read_json(folder / "cleanup.json")
            suite.require(
                summary == suite.read_json(folder / "report.json")
                and facts["counts"] == summary["counts"]
                and facts["skipCounts"] == summary["skipCounts"]
                and suite.read_json(folder / "exit.json")["exit"] == 0
                and (folder / "terminal.log").stat().st_size > 0
                and cleanup["exit"] == 0
                and cleanup["socketAndLockAbsent"] is True
                and cleanup["authorityRemoved"] is True,
                "Incomplete suite evidence",
            )
            if name == "missing":
                suite.require(sorted(labels) == sorted(suite.MISSING), "Wrong missing-backend selection")
            else:
                suite.require(
                    all(test in labels for test in suite.MISSING + suite.FIXTURES), "Incomplete full run"
                )
    return result


def run(repo: Path, root: Path, request: dict) -> dict:
    validate_request(request, "run")
    suite.require(
        sys.platform == "linux"
        and os.getuid() == os.geteuid() != 0
        and repo == suite.REPO
        and suite.boot() == request["hostBootId"],
        "Unexpected suite host",
    )
    suite.check_root(root)
    suite.require(not any(root.iterdir()), "Cannot reuse a suite attempt")
    suite.source_identity(request["sourceSha"])
    suite.write(root / "request.json", request)
    child = subprocess.run(
        [sys.executable, "-IB", suite.HERE / "linux_acceptance_suite.py"], cwd=root, stdin=subprocess.DEVNULL
    )
    result = collect(root, request)
    suite.require(
        child.returncode == (0 if result["status"] == "passed" else 1), "Suite process and receipt disagree"
    )
    return result
