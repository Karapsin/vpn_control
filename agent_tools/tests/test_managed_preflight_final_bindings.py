"""Exercise the exact sealed managed producer and worker source-pin checks."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import tempfile
from textwrap import dedent
import unittest


FIXTURES = Path(__file__).parent / "fixtures/managed_preflight_final_bindings"
PROVENANCE_SHA256 = "4a69e6cd9a1d9657993202fde214d1ed73d60180901198698fd35df6e12b97b2"
BEFORE_PRODUCER = "producer.before.source"
CURRENT_PRODUCER = "producer.fixed.source"
PRE_SCOPE = "worker-before-held-scope.source"
POST_SCOPE = "worker-after-held-scope.source"
MACHINE = "agent_tools/readiness_windows_managed_create.py"
MASTER = "agent_tools/readiness_ssh_master.py"
MCP = "agent_tools/mcp_server.py"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(name):
    provenance = (FIXTURES / "provenance.json").read_bytes()
    if digest(provenance) != PROVENANCE_SHA256:
        raise ValueError("managed_preflight_provenance_digest")
    path = FIXTURES / name
    raw = path.read_bytes()
    pin = json.loads(provenance)["files"][name]
    if path.is_symlink() or len(raw) != pin["bytes"] or digest(raw) != pin["sha256"]:
        raise ValueError("managed_preflight_fixture_digest")
    return raw


def execute(name, namespace):
    source = dedent(fixture(name).decode())
    exec(compile(source, str(FIXTURES / name), "exec"), namespace)


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


class ManagedPreflightFinalBindingsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="managed-preflight-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "agent_tools").mkdir()
        self.machine, self.master, self.mcp = (self.root / name for name in (MACHINE, MASTER, MCP))
        self.stock = json.loads(fixture("stock-consumer-sources.json"))
        for path in (self.machine, self.master):
            pin = self.stock[path.name]
            raw = gzip.decompress(base64.b64decode(pin["gzipBase64"], validate=True))
            self.assertEqual((pin["bytes"], pin["sha256"]), (len(raw), digest(raw)))
            path.write_bytes(raw)
        self.mcp.write_bytes(b"owned inert MCP file for the established digest guard\n")
        self.pin = self.stock[self.machine.name]["sha256"]

    def produce(self, source, manifest_paths=None):
        paths = {MCP: digest(self.mcp.read_bytes())}
        if manifest_paths is not None:
            paths.update(manifest_paths)
        scope = {
            "ROOT": self.root, "sha": digest, "powershell": None, "power_root": None,
            "final": {"paths": paths, "masterSourceSha256": self.stock[self.master.name]["sha256"]},
        }
        execute(source, scope)
        return scope["final"]

    def consume(self, metadata):
        scope = {"ROOT": self.root, "sha": digest, "require": require, "FINAL": metadata}
        execute(PRE_SCOPE, scope)
        return scope

    def test_historical_sealed_producer_reaches_original_missing_consumer_key(self):
        with self.assertRaisesRegex(KeyError, "^'hostMachineSourceSha256'$"):
            self.consume(self.produce(BEFORE_PRODUCER))

    def test_authenticated_machine_source_crosses_both_actual_worker_guards(self):
        metadata = self.produce(CURRENT_PRODUCER)
        through = self.consume(metadata)
        execute(POST_SCOPE, through)
        self.assertEqual(self.pin, metadata["hostMachineSourceSha256"])
        self.assertEqual(self.machine, through["create_path"])

    def test_wrong_stock_module_and_wrong_manifest_digest_fail_during_production(self):
        with self.assertRaises(AssertionError):
            self.produce(CURRENT_PRODUCER, {MACHINE: digest(self.master.read_bytes())})
        self.machine.write_bytes(self.master.read_bytes())
        with self.assertRaises(AssertionError):
            self.produce(CURRENT_PRODUCER)

    @unittest.skipUnless(os.name == "posix", "POSIX replacement of a held source")
    def test_wrong_launch_digest_and_post_read_file_replacement_refuse(self):
        metadata = self.produce(CURRENT_PRODUCER)
        with self.assertRaisesRegex(RuntimeError, "^final_stock_host_machine_source_changed$"):
            self.consume({**metadata, "hostMachineSourceSha256": digest(self.master.read_bytes())})
        original = self.machine.read_bytes()
        with self.machine.open("rb") as held:
            through = self.consume(metadata)
            replacement = self.machine.with_suffix(".replacement")
            replacement.write_bytes(self.master.read_bytes())
            os.replace(replacement, self.machine)
            self.assertEqual(original, held.read())
            with self.assertRaisesRegex(RuntimeError, "^final_stock_host_machine_source_drift$"):
                execute(POST_SCOPE, through)
