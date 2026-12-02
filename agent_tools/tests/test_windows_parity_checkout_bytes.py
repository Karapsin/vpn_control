"""Real Git checkout preserves authenticated Windows helper and fixture bytes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from agent_tools.tests import red_gate

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "agent_tools/tests/fixtures/windows_parity_checkout_bytes"
DIRECTORIES = (
    "operator_caller_preflight", "windows_bundle_location_before",
    "windows_deny_collection_custody", "windows_fixture_recipe_binding",
    "windows_keepawake_caller_ordering", "windows_parked_snapshot",
    "windows_status_caller_credential", "windows_uac_visual_bounds",
    "windows_parity_checkout_bytes", "parked_observer_initialization",
    "ci_temporal_guards", "windows_reboot_observation_continuation",
    "windows_current_epoch", "windows_defender_core_parent",
    "windows_tun_terminal_audit_qualification",
    "ssh_bootstrap_command",
    "ssh_selected_legacy_cohort_cc2873",
    "operator_broker_one_use",
)


class ParityCheckoutBytesTests(unittest.TestCase):
    def test_real_checkout_preserves_authenticated_bytes(self):
        attributes = Path(os.environ.get("PARITY_BYTE_ATTRIBUTES", ROOT / ".gitattributes")).read_bytes()
        paths = [ROOT / "agent_tools/windows_uac_visual_bounds.cs",
                 ROOT / "agent_tools/windows_uac_visual_bounds_bootstrap.ps1",
                 FIXTURE / "attributes.before"]
        for name in DIRECTORIES:
            paths.extend(p for p in (ROOT / "agent_tools/tests/fixtures" / name).rglob("*")
                         if p.suffix in {".json", ".cs", ".ps1", ".source"} and p.is_file())
        paths.extend(ROOT / name for name in ('desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/DesktopNativeVisualCaptureTest.kt', 'desktopApp/src/main/kotlin/com/kardinal/vpncontrol/desktop/DesktopTray.kt', 'desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/WindowsTrayFixtureBatch.kt', 'desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/traylifecyclereplay/BeforeProducerReplay.kt', 'desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/traylifecyclereplay/FixedProducerReplay.kt', 'desktopApp/src/test/kotlin/com/kardinal/vpncontrol/desktop/traylifecyclereplay/WindowsTrayReplayProduction.kt', 'desktopApp/src/test/resources/windows-tray-replay-custody.json'))
        expected = {str(path.relative_to(ROOT)): path.read_bytes() for path in sorted(paths)}
        self.assertGreater(len(expected), 10)
        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        with tempfile.TemporaryDirectory(prefix="windows-parity-bytes-") as temporary:
            checkout = Path(temporary)

            def git(autocrlf, *args):
                result = subprocess.run(
                    ["git", "-c", "core.autocrlf=" + autocrlf,
                     "-c", "core.safecrlf=false", "-c", "core.attributesFile=" + os.devnull, *args],
                    cwd=checkout, env=environment, capture_output=True, timeout=20,
                )
                self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))

            git("false", "init", "--quiet")
            (checkout / ".gitattributes").write_bytes(attributes)
            for name, raw in expected.items():
                target = checkout / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            (checkout / "unprotected.txt").write_bytes(b"LF control\nnext line\n")
            git("false", "add", "--", ".gitattributes", "unprotected.txt", *expected)
            for autocrlf in ("true", "false"):
                for name in (*expected, "unprotected.txt"):
                    (checkout / name).unlink()
                git(autocrlf, "checkout-index", "--all")
                self.assertEqual(b"LF control\r\nnext line\r\n" if autocrlf == "true"
                                 else b"LF control\nnext line\n", (checkout / "unprotected.txt").read_bytes())
                for name, raw in expected.items():
                    with self.subTest(path=name, autocrlf=autocrlf):
                        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                                         hashlib.sha256((checkout / name).read_bytes()).hexdigest(),
                                         "checkout changed authenticated bytes: " + name)

    def test_actual_prior_attributes_fail_the_same_checkout_oracle(self):
        before = FIXTURE / "attributes.before"
        if not red_gate.red_required(self, before):
            return
        provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
        self.assertEqual(provenance["sha256"], hashlib.sha256(before.read_bytes()).hexdigest())
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "agent_tools.tests.test_windows_parity_checkout_bytes.ParityCheckoutBytesTests."
             "test_real_checkout_preserves_authenticated_bytes"],
            cwd=ROOT, env={**os.environ, "PARITY_BYTE_ATTRIBUTES": str(before)},
            capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("checkout changed authenticated bytes", result.stderr)
        self.assertIn("Ran 1 test", result.stderr)


if __name__ == "__main__":
    unittest.main()
