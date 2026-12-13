"""Routine coverage for the outer e12 SSH carrier refusal before submit."""

from hashlib import sha256
import base64
import json
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
import zlib

from agent_tools import ssh_transport
from agent_tools.tests import red_gate


FIXTURES = Path(__file__).with_name("fixtures") / "linux_e12_foreground_carrier"
PROVENANCE = FIXTURES / "provenance.json"
PROVENANCE_SHA256 = "c0a563ad401bca9725b93395f95474f73dc39ba631779b24741c146f82eacc89"
BEFORE = FIXTURES / "carrier.before.source"
FIXED = FIXTURES / "carrier.fixed.source"
BODY = b"import sys;sys.stdout.buffer.write(b'e12 fixture executed\\n')"
OPERATION = "local-build-only-fixture"


class LinuxE12ForegroundCarrierTests(unittest.TestCase):
    def read_fragment(self, path):
        provenance = PROVENANCE.read_bytes()
        self.assertEqual(sha256(provenance).hexdigest(), PROVENANCE_SHA256)
        source = path.read_bytes()
        self.assertEqual(sha256(source).hexdigest(), json.loads(provenance)["files"][path.name]["sha256"])
        return source

    def build(self, path, root):
        config = ssh_transport.SshConfig(root, {"fixture": ssh_transport.SshHost(
            "fixture", "carrier-fixture.invalid", 22, "fixture", root / "absent-key", root / "absent-known-hosts")})
        inputs = {
            "wire": base64.b64encode(zlib.compress(BODY, level=9)).decode("ascii"),
            "HOST": "fixture",
            "OPERATION": OPERATION,
            "source_sha": sha256(BODY).hexdigest(),
            "config": config,
            "transport": SimpleNamespace(build_ssh_argv=ssh_transport._build_ssh_argv),
        }
        exec(compile(self.read_fragment(path), str(path), "exec"), inputs)
        argv = inputs["argv"]
        remote = shlex.split(argv[-1])
        self.assertEqual(remote[-3:], [inputs["carrier"], OPERATION, inputs["source_sha"]])
        self.assertLess(max(ssh_transport.argv_byte_sizes(argv)), 38000)
        self.assertLessEqual(sum(size + 1 for size in ssh_transport.argv_byte_sizes(argv)), 45000)
        return remote

    def test_single_line_carrier_still_authenticates_source_before_using_it(self):
        with TemporaryDirectory(prefix="test-e12-argv-only-") as temporary:
            root = Path(temporary)
            if red_gate.red_required(self, BEFORE, FIXED, PROVENANCE):
                with self.assertRaisesRegex(ssh_transport.SshConfigError, "non-empty sequence of safe strings"):
                    self.build(BEFORE, root)
            remote = self.build(FIXED, root)
            self.assertEqual(remote[5:8], ["-I", "-B", "-c"])
            command = [sys.executable, *remote[5:]]
            positive = subprocess.run(command, cwd=root, env={}, stdin=subprocess.DEVNULL,
                                      capture_output=True, timeout=5, check=False)
            self.assertEqual((positive.returncode, positive.stdout, positive.stderr), (0, b"e12 fixture executed\n", b""))
            command[-1] = sha256(BODY + b"\n").hexdigest()
            denied = subprocess.run(command, cwd=root, env={}, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=5, check=False)
            self.assertEqual((denied.returncode, denied.stdout), (1, b""))
            self.assertIn(b"e12_outer_source_digest", denied.stderr)
