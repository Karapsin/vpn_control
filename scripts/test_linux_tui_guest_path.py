"""The fixed Bash dependency probe must see stable paths on merged-/usr Linux guests."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.integration.linux_tui_guest_path import GUEST_PATH


@unittest.skipUnless(sys.platform == "linux", "the direct terminal guest uses Linux Bash")
class GuestPathTest(unittest.TestCase):
    def locate(self, *, merged: bool) -> list[str]:
        names = ["xterm", "Xvfb", "xdotool", "ssh-keygen", "script"]
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            bins = root / "usr/bin"
            bins.mkdir(parents=True)
            admin = root / "usr/sbin"
            if merged:
                admin.symlink_to("bin", target_is_directory=True)
            else:
                admin.mkdir()
            for name in names:
                binary = bins / name
                binary.touch(mode=0o755)
            paths = [root / path.lstrip("/") for path in GUEST_PATH.split(":")]
            process = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-c", 'set -eu; command -v "$@"', "bash", *names],
                env={"PATH": os.pathsep.join(map(str, paths)), "LC_ALL": "C"},
                text=True, capture_output=True, check=True,
            )
            self.assertEqual(process.stderr, "")
            return ["/" + Path(line).relative_to(root).as_posix() for line in process.stdout.splitlines()]

    def test_dependency_discovery_on_merged_bin_sbin(self):
        expected = ["/usr/bin/" + name for name in ("xterm", "Xvfb", "xdotool", "ssh-keygen", "script")]
        for merged in (False, True):
            with self.subTest(merged=merged):
                self.assertEqual(expected, self.locate(merged=merged))

    def test_only_fixed_system_directories(self):
        self.assertEqual(GUEST_PATH.split(":"), ["/usr/bin", "/usr/sbin", "/bin", "/sbin"])
