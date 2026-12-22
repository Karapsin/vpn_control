"""Offline suite reports and identity checks. No privilege, app or terminal prompt."""

from contextlib import nullcontext
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts/integration"))
import linux_acceptance_suite as suite
import linux_acceptance_terminal_contract as contract
from linux_acceptance_suite_bundle import DEPENDENCIES, digest


def request():
    return dict(
        schemaVersion=1,
        caseId="S02",
        correlationId=str(uuid.uuid4()),
        suiteRunId=str(uuid.uuid4()),
        deploymentId=str(uuid.uuid4()),
        bootId=str(uuid.uuid4()),
        sourceSha="a" * 40,
        family="deb",
        route="direct",
        targetSha256="a" * 64,
        baseSha256="b" * 64,
        runtimeSha256="c" * 64,
        classpathSha256="d" * 64,
    )


def xml(name, method, result=""):
    counts = f'failures="{int("failure" in result)}" errors="0" skipped="{int("skipped" in result)}"'
    return (
        f'<testsuite name="{name}" tests="1" {counts}><testcase classname="{name}" name="{method}">'
        f"{result}</testcase></testsuite>"
    )


class SuiteChecks(unittest.TestCase):
    def test_xml_keeps_unexpected_skips_and_all_failures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "xml").mkdir()
            for i, (method, node) in enumerate(
                [("broken", "<failure/>"), ("unknown", "<skipped/>"), ("windowsControl", "<skipped/>")]
            ):
                (root / f"xml/TEST-{i}.xml").write_text(xml("Example", method, node))
            report, labels = suite.report(root)
            self.assertEqual(len(labels), 3)
            self.assertEqual(report["failures"], ["Example.broken"])
            self.assertEqual(report["skipCounts"], {"Windows": 1, "unclassified": 1})
            (root / "xml/TEST-3.xml").write_text(xml("Example", "missing").replace('tests="1"', 'tests="2"'))
            with self.assertRaises(ValueError):
                suite.report(root)

    def test_exact_guest_method_must_execute(self):
        # Only parse JUnit output. The guest's account lookup must never run here.
        shim = patch.dict(sys.modules, {"pwd": ModuleType("pwd")}) if sys.platform == "win32" else nullcontext()
        with shim:
            import linux_acceptance_terminal as guest

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "terminal.xml"
            name = "com.kardinal.vpncontrol.desktop.DesktopLinuxTerminalAuthorizationNativeTest"
            for mode, method in guest.METHODS.items():
                path.write_text(xml(name, method))
                self.assertTrue(guest.passed(path, mode))
                for other in guest.METHODS:
                    if other != mode:
                        self.assertFalse(guest.passed(path, other))
                for node in ("<skipped/>", "<failure/>", "<error/>"):
                    path.write_text(xml(name, method, node))
                    self.assertFalse(guest.passed(path, mode))

    def test_sealed_terminal_bundle_binds_suite_sha_route_and_files(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            req = request()
            for name in DEPENDENCIES:
                (bundle / (name + "-1.0.jar")).write_bytes(name.encode())
            (bundle / "probe.jar").write_bytes(b"example")
            manifest = dict(
                schemaVersion=1,
                caseId="S01",
                sourceSha=req["sourceSha"],
                correlationId=req["suiteRunId"],
                route=req["route"],
                files={p.name: digest(p) for p in bundle.iterdir()},
            )
            index = bundle / "classpath.json"
            index.write_text(json.dumps(manifest))
            req["classpathSha256"] = digest(index)
            contract.verify_bundle(bundle, req)
            for change in (
                dict(route="mcp"),
                dict(sourceSha="e" * 40),
                dict(suiteRunId=str(uuid.uuid4())),
                dict(classpathSha256="d" * 64),
            ):
                with self.assertRaises(ValueError):
                    contract.verify_bundle(bundle, dict(req, **change))
            (bundle / "probe.jar").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                contract.verify_bundle(bundle, req)

    def test_terminal_result_requires_both_prompts_and_restoration(self):
        for source in contract.PAYLOAD:
            self.assertTrue((REPO / source).is_file())
        req = request()
        good = dict(
            req,
            status="passed",
            phase="run",
            evidenceSha256="9" * 64,
            observedBootId=req["bootId"],
            observations=dict(success=True, cancel=True, restored=True),
        )
        self.assertIs(contract.validate_result(good, req, "run"), good)
        for key in good["observations"]:
            facts = good["observations"].copy()
            del facts[key]
            with self.assertRaises(ValueError):
                contract.validate_result(dict(good, observations=facts), req, "run")
        with self.assertRaises(ValueError):
            contract.validate_result(dict(good, status="unknown"), req, "run")
        with self.assertRaises(ValueError):
            contract.validate_request(dict(req, suiteRunId=req["correlationId"]), "run")


if __name__ == "__main__":
    unittest.main()
