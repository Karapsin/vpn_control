"""All procedures bind to a single route, deployment and immutable pair."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_cases as cases


def nonce():
    return str(uuid.uuid4())


class BoundRequests(unittest.TestCase):
    def test_native_source_gate_follows_every_payload_and_host_suite_input(self):
        from agent_tools import dispatch_source_closure
        repo = Path(__file__).resolve().parents[2]
        required = set(cases.audit(repo)) | {
            "scripts/integration/linux_acceptance_suite.py",
            "scripts/integration/linux_acceptance_suite.gradle",
            "scripts/integration/LinuxTerminalProbe.java",
            "scripts/integration/linux_acceptance_transfer.py",
        }
        sources = set(dispatch_source_closure.closure(["linux_acceptance_sweep"]))
        self.assertFalse(required - sources, sorted(required - sources))

    def test_ubuntu_seat_covers_both_d12_location_glyphs(self):
        seat = Path(__file__).resolve().parents[2] / "scripts/integration/linux_acceptance_ubuntu_seat.sh"
        script = seat.read_text(encoding="utf-8")
        packages = script.split("packages=(\n", 1)[1].split("\n)", 1)[0].split()
        self.assertIn("fonts-noto-cjk", packages)
        self.assertIn("fontconfig", packages)
        guard = script.split("test ! -s audit\n", 1)[1].split("command -v", 1)[0]
        self.assertIn("for codepoint in 6771 4EAC", guard)
        self.assertIn('fc-list ":charset=$codepoint"', guard)
        self.assertIn('test -n "$covered"', guard)
        if sys.platform.startswith("linux"):
            # Run only the font check, using a synthetic font inventory.
            probe = guard.replace("/usr/share/fonts/", "$PWD/")
            fake = """
fc-list() {
    case "$1" in
        ":charset=$missing") return 0 ;;
        ":charset=6771"|":charset=4EAC") printf '%s\\n' "$PWD/fixture.ttc" ;;
        *) return 2 ;;
    esac
}
"""
            for missing, expected in (("none", 0), ("6771", 1), ("4EAC", 1)):
                with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                    (Path(tmp) / "fixture.ttc").touch()
                    result = subprocess.run(
                        ["/bin/bash", "-euo", "pipefail", "-c", fake + probe],
                        cwd=tmp, env={"missing": missing},
                        capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)
                    if not expected:
                        lines = (Path(tmp) / "installation").read_text().splitlines()
                        self.assertEqual([line.split()[0] for line in lines], ["U+6771", "U+4EAC"])

    def setUp(self):
        self.host = nonce()
        self.boot = nonce()
        self.sha = "a" * 40
        self.frozen = dict(build=dict(sourceSha=self.sha), runtimeSha256="0" * 64,
                           families={family: dict(base=dict(sha256="b" * 64), target=dict(sha256="c" * 64))
                                     for family in cases.GUESTS})
        self.suite = dict(sourceSha=self.sha, route="direct", caseId="S01", status="passed",
                          classpathSha256="d" * 64, correlationId=nonce(), hostBootId=self.host)

    def request(self, key, *, route="direct", tenant=None, parent=None):
        deployment = dict(distribution=cases.GUESTS.get(cases.resolve(key).family, "host"),
                          deploymentId=nonce(), sourceSha=self.sha, hostBootId=self.host)
        deployment.update(tenant or {})
        return cases.request_for(key, nonce(), route, self.frozen, deployment,
                                 self.boot, self.host, classpath=parent)

    def test_complete_inventory_and_no_caller_commands(self):
        files = cases.audit(Path(__file__).resolve().parents[2])
        self.assertEqual(len(cases.ALL), 66)
        self.assertEqual(len(set(cases.ALL)), 66)
        self.assertEqual(len(cases.inventory.REBOOTS), 5)
        for key in cases.ALL:
            with self.subTest(case=key):
                request = self.request(key, parent=self.suite if key == "S02" else None)
                driver = cases.resolve(key)
                if key == "S01":
                    with self.assertRaises(ValueError):
                        driver.argv(request, "run")
                    self.assertNotIn("family", request)
                    continue
                self.assertEqual(request["family"], driver.family)
                self.assertIn(driver.entry, files)
                for phase in cases.stages(key):
                    argv = driver.argv(request, phase)
                    self.assertEqual(argv, ["/usr/bin/python3", "-IB",
                        str(cases.STAGE / request["correlationId"] / "source" / driver.entry),
                        "--run-id", request["correlationId"], "--phase", phase])
                    with self.assertRaises(ValueError):
                        driver.argv(dict(request, command="other"), phase)
                    with self.assertRaises(ValueError):
                        driver.argv(request, "repeat")

    def test_reject_conflicts_and_missing_payload(self):
        for key in ("C00", "O18", "../S01", "i11", "I16", "S03", None, []):
            with self.assertRaises(ValueError):
                cases.resolve(key)
        with patch.object(cases, "_DRIVERS", (*cases._DRIVERS, cases.resolve("I01"))):
            with self.assertRaises(ValueError):
                cases.resolve("I01")
        with patch.object(cases, "_DRIVERS", ()):
            with self.assertRaises(ValueError):
                cases.resolve("S01")

    def test_reject_wrong_host_source_guest_or_suite(self):
        for change in (dict(sourceSha="f" * 40), dict(hostBootId=nonce()), dict(distribution="fedora"),
                       dict(deploymentId="x")):
            with self.assertRaises(ValueError):
                self.request("C12", tenant=change)
        for change in (dict(route="mcp"), dict(hostBootId=nonce()), dict(caseId="C01"),
                       dict(classpathSha256="a"), dict(sourceSha="0" * 40), dict(status="failed")):
            with self.assertRaises(ValueError):
                self.request("S02", parent=dict(self.suite, **change))
        with self.assertRaises(ValueError):
            self.request("S02")
        with self.assertRaises(ValueError):
            self.request("I03", parent=self.suite)
        with self.assertRaises(ValueError):
            self.request("I05", route="check")
