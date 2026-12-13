"""Prove the failed forensic receipt consumer with the real stock producer."""
import ast
import base64
import copy
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from uuid import UUID

from agent_tools import mcp_server


FIXTURES = Path(__file__).parent / "fixtures/managed_forensic_failed_envelope"
PROVENANCE_SHA256 = "d6ad290168cdf9782159c5bad48077e7b5e3e0abae7997d785afc1419699a64f"
BEFORE = "failed-envelope-v2.before.source"
CURRENT = "failed-envelope-v3.fixed.source"
STOCK_FUNCTIONS = frozenset({
    "run_checks", "_commands_for", "_failed_commands", "_run_check_commands", "_run",
    "_failed_modules", "_record_check_outcome", "_failure_set_path", "_error",
    "_command_blocker", "_agent_test_runtime_command", "_json_print",
})


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(name, provenance="provenance.json", expected_digest=PROVENANCE_SHA256):
    raw = (FIXTURES / provenance).read_bytes()
    if digest(raw) != expected_digest:
        raise ValueError("forensic_failed_envelope_provenance")
    path = FIXTURES / name
    source = path.read_bytes()
    expected = json.loads(raw)["files"][name]
    if path.is_symlink() or (len(source), digest(source)) != (expected["bytes"], expected["sha256"]):
        raise ValueError("forensic_failed_envelope_fixture")
    return source


def runner(root):
    """Keep stock planning, direct Popen, retention, wait and ledger in an owned root."""
    stock_source = Path(mcp_server.__file__)
    nodes = [node for node in ast.parse(stock_source.read_bytes()).body
             if isinstance(node, ast.FunctionDef) and node.name in STOCK_FUNCTIONS]
    if {node.name for node in nodes} != STOCK_FUNCTIONS:
        raise ValueError("forensic_failed_envelope_stock_functions")
    namespace = {**vars(mcp_server), "REPO_ROOT": root, "RECEIPT_PATH": root / ".rag_index/prepush_receipt.json"}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(stock_source), "exec"), namespace)
    return namespace


class OwnedFixtureUid:
    """Project local inodes to UID 1000 only inside the saved Linux reader."""

    def __init__(self, owned_paths):
        identities = [path.lstat() for path in owned_paths]
        self.owned = {(info.st_dev, info.st_ino) for info in identities if info.st_uid == os.getuid()}

    def __getattr__(self, name):
        return getattr(os, name)

    def _project(self, info):
        if info.st_uid != os.getuid() or (info.st_dev, info.st_ino) not in self.owned:
            return info
        fields = ("st_dev", "st_ino", "st_mode", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        return SimpleNamespace(st_uid=1000, **{name: getattr(info, name) for name in fields})

    def stat(self, *args, **kwargs):
        return self._project(os.stat(*args, **kwargs))

    def fstat(self, descriptor):
        return self._project(os.fstat(descriptor))


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX stock completion custody")
class FailedForensicEnvelopeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="forensic-failed-envelope-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / ".rag_index").mkdir(mode=0o700)
        self.stock = runner(self.root)
        self.commands = [[sys.executable, "-I", "-B", "-c", body] for body in (
            "print('owned_success')",
            "import sys; print('owned_failed_one', file=sys.stderr); sys.exit(7)",
            "print('owned_failed_two'); raise SystemExit(11)",
        )]
        original = {"version": 1, "state": "failed", "area": "docs", "level": "prepush",
                    "failed": [{"command": argv, "modules": None} for argv in self.commands]}
        path = self.stock["_failure_set_path"]()
        self.stock["_write_json"](path, original)
        self.dry, self.dry_exit = self.stock_receipt(dry_run=True)
        self.failed, self.failed_exit = self.stock_receipt(dry_run=False)
        self.assertEqual(0, self.dry_exit["returnCode"])
        self.assertEqual(1, self.failed_exit["returnCode"])
        self.ledger = self.stock["_read_json"](path)

    def stock_receipt(self, *, dry_run):
        result = self.stock["run_checks"](level="failed", dry_run=dry_run)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = self.stock["_json_print"](result)
        # Stock Popen has returned and retains the actual child pipes before
        # the synchronous CLI projection; these are the outer wait projections.
        return json.loads(stdout.getvalue()), {"reaped": True, "returnCode": code}

    def original_scope(self):
        waits = {"managed-phase-plan.exit.private.json": self.dry_exit,
                 "managed-failed.exit.private.json": self.failed_exit}
        return {"dry": self.dry, "stock": self.failed, "parsed": waits.__getitem__, "shlex": shlex}

    def current_scope(self, actor=os):
        namespace = {"os": actor, "stat": stat, "json": json, "shlex": shlex,
                     "ExitStack": ExitStack, "base64": base64, "UUID": UUID, "hashlib": hashlib}
        exec(compile(fixture(CURRENT), str(FIXTURES / CURRENT), "exec"), namespace)
        return namespace

    def test_original_consumer_demands_absent_success_result_from_live_failed_producer(self):
        self.assertIn("result", self.dry)
        self.assertNotIn("result", self.failed)
        with self.assertRaisesRegex(KeyError, "^'result'$"):
            exec(compile(fixture(BEFORE), str(FIXTURES / BEFORE), "exec"), self.original_scope())

    def test_fixed_consumer_joins_stock_dry_plan_failure_blockers_and_ledger(self):
        parse = self.current_scope()["failed_receipt_rows"]
        commands, rows = parse(self.dry, self.failed, self.dry_exit, self.failed_exit)
        self.assertEqual(self.commands, commands)
        self.assertEqual([0, 7, 11], [row["returncode"] for row in rows])
        self.assertEqual([True, False, False], [row["ok"] for row in rows])
        self.assertEqual(["owned_failed_one", "owned_failed_two"],
                         [entry["message"] for entry in self.failed["blockers"]])
        self.assertEqual([commands[1], commands[2]], [entry["command"] for entry in self.ledger["failed"]])

    def test_mutated_receipts_refuse_wrong_envelope_count_blocker_and_exit(self):
        parse = self.current_scope()["failed_receipt_rows"]
        malformed = [
            ({**self.failed, "result": self.dry["result"]}, self.failed_exit, "error_envelope"),
            ({**self.failed, "command_results": self.failed["command_results"][:-1]}, self.failed_exit, "error_envelope"),
            ({**self.failed, "blockers": self.failed["blockers"][::-1]}, self.failed_exit, "blocker_identity"),
            (self.failed, {**self.failed_exit, "returnCode": 0}, "wait_unproved"),
        ]
        for receipt, wait, error in malformed:
            with self.subTest(error=error), self.assertRaisesRegex(RuntimeError, error):
                parse(self.dry, receipt, self.dry_exit, wait)

    def test_wrong_return_status_and_managed_stream_or_owner_refuse(self):
        parse = self.current_scope()["failed_receipt_rows"]
        invalid = copy.deepcopy(self.failed)
        invalid["command_results"][1]["ok"] = True
        with self.assertRaisesRegex(RuntimeError, "row_outcome"):
            parse(self.dry, invalid, self.dry_exit, self.failed_exit)
        for returned, streams in ((9, {"stdout": True, "stderr": True}), (7, {"stdout": True, "stderr": False})):
            invalid = copy.deepcopy(self.failed)
            managed = mcp_server.managed_agent_check.Outcome(
                subprocess.CompletedProcess([], returned), False, False, False, None).metadata()
            invalid["command_results"][1]["managedAgent"] = {**managed, "streamEof": streams}
            with self.subTest(returned=returned, streams=streams), self.assertRaisesRegex(RuntimeError, "managed_streams"):
                parse(self.dry, invalid, self.dry_exit, self.failed_exit)

    def test_identical_held_capsule_copies_are_inventoried_and_mismatch_refuses(self):
        row = self.failed["command_results"][1]
        capsule = row["completionOutput"]
        index = self.root / ".rag_index"
        original = index / "check-runs" / capsule["runId"]
        phase = self.root / "phase"
        phase.mkdir(mode=0o700)
        for name in ("receipt.json", "stdout.private", "stderr.private"):
            body = (original / name).read_bytes()
            with (phase / ("failed-01-" + name)).open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(body)
        scope = self.current_scope(OwnedFixtureUid([index, phase, *index.rglob("*"), *phase.iterdir()]))
        scope["MCP_SHA"] = digest(Path(mcp_server.__file__).read_bytes())
        with ExitStack() as stack:
            index_fd = scope["dirfd"](stack, None, str(index), True)
            phase_fd = scope["dirfd"](stack, None, str(phase), True)
            evidence = scope["Evidence"]()
            retained = scope["completed_capsule"](evidence, index_fd, phase_fd, 1, row)
            self.assertEqual(capsule["runId"], retained["runId"])
            self.assertEqual(sum(capsule[key]["bytes"] for key in ("receipt", "stdout", "stderr")), evidence.total)
            self.assertEqual(3, len(evidence.members))
            for file in retained["files"].values():
                self.assertEqual(file["member"], file["nativePhaseDuplicate"]["duplicateOf"])
                self.assertTrue(file["nativePhaseDuplicatePresent"])
            wrong_pin = copy.deepcopy(row)
            wrong_pin["completionOutput"]["stderr"]["sha256"] = "0" * 64
            with self.assertRaises(AssertionError):
                scope["completed_capsule"](scope["Evidence"](), index_fd, phase_fd, 1, wrong_pin)
            copy_path = phase / "failed-01-stderr.private"
            copy_path.write_bytes(b"X" * copy_path.stat().st_size)
            with self.assertRaises(AssertionError):
                scope["completed_capsule"](scope["Evidence"](), index_fd, phase_fd, 1, row)


class ForensicRawBatchPostludeTests(unittest.TestCase):
    PROVENANCE = "raw-batch-postlude-provenance.json"
    PIN = "c4befdde98fadb1db30a67945b387f029cb987973c916786ec87f32db84a9722"
    BOOT = "e12bef93-47b2-4c8d-9a54-96cdc3788b2b"

    def run_postlude(self, name, data, folder):
        source = fixture(name, self.PROVENANCE, self.PIN)

        def write(directory, filename, outcome):
            with (directory / filename).open("x", encoding="utf-8") as receipt:
                json.dump(outcome, receipt, sort_keys=True)

        raw = json.dumps(data, sort_keys=True).encode()
        scope = {"write": write, "leaf": folder, "operation": "test-owned",
                 "result": SimpleNamespace(returncode=0, stdout=raw, stderr=b""),
                 "source": source, "sha": digest, "time": time, "start": time.monotonic(),
                 "BOOT": self.BOOT, "data": data}
        exec(compile(source, str(FIXTURES / name), "exec"), scope)

    def observed_envelope(self):
        return json.loads(fixture("raw-batch-postlude.observed-envelope.json", self.PROVENANCE, self.PIN))

    def test_real_raw_response_shape_breaks_original_postlude_and_fixed_records_boot(self):
        data = self.observed_envelope()
        self.assertNotIn("target", data)
        with tempfile.TemporaryDirectory(prefix="raw-batch-postlude-") as directory:
            folder = Path(directory)
            receipt = folder / "outcome.private.json"
            with self.assertRaisesRegex(KeyError, "^'target'$"):
                self.run_postlude("raw-batch-postlude.before.source", data, folder)
            self.assertFalse(receipt.exists())
            self.run_postlude("raw-batch-postlude.fixed.source", data, folder)
            outcome = json.loads(receipt.read_bytes())
            self.assertEqual(data["targetBoot"], outcome["targetBoot"])
            self.assertNotIn("remoteActor", outcome)
            self.assertNotIn("target", outcome)

    def test_wrong_boot_and_wrong_raw_schema_refuse_before_writing_receipt(self):
        observed = self.observed_envelope()
        cases = (
            ({**observed, "targetBoot": "00000000-0000-0000-0000-000000000000"}, "failed_raw_batch_target_boot"),
            ({k: v for k, v in observed.items() if k != "targetBoot"}, "failed_raw_batch_target_schema"),
            ({**observed, "targetBoot": {"boot": self.BOOT}}, "failed_raw_batch_target_schema"),
            ({**observed, "kind": "original-0159-full-prepush-metadata"}, "failed_raw_batch_target_schema"),
            ({**observed, "target": {"boot": self.BOOT}}, "failed_raw_batch_target_schema"),
        )
        for candidate, reason in cases:
            with self.subTest(candidate=candidate), tempfile.TemporaryDirectory(prefix="raw-batch-invalid-") as directory:
                folder = Path(directory)
                with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                    self.run_postlude("raw-batch-postlude.fixed.source", candidate, folder)
                self.assertFalse((folder / "outcome.private.json").exists())
