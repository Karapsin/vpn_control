"""Real Gradle native-capture configuration, without capture or test execution."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


BUILD_INPUTS = (
    "settings.gradle.kts", "build.gradle.kts", "gradle.properties",
    "gradlew", "gradlew.bat", "app/build.gradle.kts",
    "desktopApp/build.gradle.kts", "shared/model/build.gradle.kts",
    "shared/core/build.gradle.kts", "shared/storage-api/build.gradle.kts",
    "shared/ui/build.gradle.kts", "scripts/windows_native_packaging.gradle",
)


class WindowsNativeVisualGradleConfigurationTest(unittest.TestCase):
    def test_actual_eager_classpath_RED_then_current_native_graph_GREEN(self):
        repository = Path(__file__).resolve().parent.parent
        fixture = repository / "scripts/tests/fixtures/windows_native_visual_gradle_classpath"
        before = fixture / "desktopApp.build.before.source"
        provenance = json.loads((fixture / "provenance.json").read_text())
        self.assertEqual(provenance["sha256"], hashlib.sha256(before.read_bytes()).hexdigest())
        with tempfile.TemporaryDirectory(prefix="vpn-native-visual-gradle-") as directory:
            results = {}
            for mode in ("red", "green"):
                root = Path(directory) / mode
                root.mkdir()
                for relative in BUILD_INPUTS:
                    source = before if mode == "red" and relative == "desktopApp/build.gradle.kts" else repository / relative
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, target)
                shutil.copytree(repository / "gradle", root / "gradle")
                environment = dict(os.environ)
                for name in list(environment):
                    if name.startswith("VPN_CONTROL_ANDROID_") or name in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
                        del environment[name]
                environment["ANDROID_HOME"] = str(root / "sdk-does-not-exist")
                environment["ANDROID_SDK_ROOT"] = environment["ANDROID_HOME"]
                launcher = "gradlew.bat" if os.name == "nt" else "./gradlew"
                command = [launcher, "--console=plain", ":desktopApp:nativeVisualCapture", "--dry-run"]
                result = subprocess.run(command, cwd=root, env=environment,
                                        capture_output=True, text=True, timeout=300)
                text = result.stdout + result.stderr
                results[mode] = {"returnCode": result.returncode, "command": command,
                                 "ownerSha256": hashlib.sha256((root / "desktopApp/build.gradle.kts").read_bytes()).hexdigest()}
                # Print the complete bounded configuration result into the routine CI log.
                print(f"=== actual native visual Gradle {mode}: exit {result.returncode} ===\n{text}", flush=True)
                if mode == "red":
                    self.assertNotEqual(0, result.returncode, text[-12000:])
                    self.assertIn("Gradle#projectsEvaluated(Action)", text)
                    self.assertIn("cannot be executed in the current context", text)
                else:
                    self.assertEqual(0, result.returncode, text[-12000:])
                    self.assertIn(":desktopApp:nativeVisualCapture SKIPPED", text)
                    self.assertIn("BUILD SUCCESSFUL", text)
            print(json.dumps({"causalGradleConfiguration": results,
                              "captureOrTestActionsExecuted": False}), flush=True)


if __name__ == "__main__":
    unittest.main()
