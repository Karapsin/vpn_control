"""Real child pipe regression for the private source-stage writer."""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import ModuleType
import unittest
from unittest import mock
from uuid import uuid4

if os.name == "posix":
    import resource
    from agent_tools import ssh_source_file_stage as wire
    from agent_tools import ssh_source_file_stage_direct as stage


FIXTURE = Path(__file__).with_name("fixtures") / "source_file_stage_writer"
MANIFEST_SHA = "b6e9f8715f2960892997f7d98b88b12681eb25b03ab1da5c670048ddb1964db8"
SOURCE = b"#" + b"a" * 38_032 + b"\n"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def original_writer():
    manifest = (FIXTURE / "provenance.json").read_bytes()
    if sha(manifest) != MANIFEST_SHA:
        raise AssertionError("writer beforeimage manifest drift")
    index = json.loads(manifest)
    path = FIXTURE / "direct.before.source"
    raw = path.read_bytes()
    row = index["files"][path.name]
    if len(raw) != row["bytes"] or sha(raw) != row["sha256"]:
        raise AssertionError("writer beforeimage bytes drift")
    original = ModuleType("agent_tools._s4_owned_stage_writer_before")
    original.__package__ = "agent_tools"
    original.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), original.__dict__)
    return original


@unittest.skipUnless(os.name == "posix", "POSIX actual local child pipes and authenticated source staging")
class SourceFileStageWriterTests(unittest.TestCase):
    def setUp(self):
        owner = tempfile.TemporaryDirectory(prefix="owned-stage-writer-")
        self.addCleanup(owner.cleanup)
        self.root = Path(owner.name).resolve()

    @contextmanager
    def high_pipe_fds(self):
        # Hold lower descriptors so the actual Popen stdin pipe takes a high
        # number. An isolated descriptor duplicate would leave Popen below it.
        ceiling = 1050
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < ceiling + 30:
            self.skipTest("cannot allocate a real high-numbered child pipe")
        with ExitStack() as hold:
            if soft != resource.RLIM_INFINITY and soft < ceiling + 30:
                resource.setrlimit(resource.RLIMIT_NOFILE, (ceiling + 30, hard))
                hold.callback(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))
            fd = 0
            while fd < ceiling:
                fd = os.open(os.devnull, os.O_RDONLY)
                hold.callback(os.close, fd)
            yield

    def receiver_stage(self, module, label):
        state = self.root / label
        state.mkdir()
        correlation = uuid4().hex
        argv = [sys.executable, "-I", "-B", "-c", wire.receiver_program(correlation)]
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.root)}):
            value = module._run(state, argv, wire.source_payload(SOURCE), "gateway")
        self.assertEqual("staged", value["state"])
        self.assertIs(value["sourceExecuted"], False)
        self.assertEqual(correlation, value["correlationId"])
        self.assertEqual(len(SOURCE), value["bytes"])
        self.assertEqual(sha(SOURCE), value["sha256"])
        self.assertEqual(SOURCE, Path(value["path"]).read_bytes())
        terminal = json.loads((state / "gateway-terminal.json").read_bytes())
        self.assertTrue(terminal["complete"])
        self.assertTrue(all(terminal["eof"].values()))
        self.assertEqual(0, terminal["returnCode"])
        return state

    def completed_diagnostic(self, directory):
        report = json.loads((directory / "gateway-writer.json").read_bytes())
        self.assertEqual({"state", "phase", "reason", "stdinFd", "stdinClosed"}, set(report))
        self.assertEqual("complete", report["state"])
        self.assertEqual("closed", report["phase"])
        self.assertIsNone(report["reason"])
        self.assertIs(report["stdinClosed"], True)
        self.assertIs(type(report["stdinFd"]), int)
        return report

    def test_high_fd_exact_before_fails_real_receiver_and_fixed_stages_same_wire(self):
        before = original_writer()
        with self.high_pipe_fds():
            with self.assertRaisesRegex(ValueError, "^source_stage_gateway_unverified$"):
                self.receiver_stage(before, "before")
            old = self.root / "before"
            reply = json.loads((old / "gateway-stdout.private").read_bytes())
            terminal = json.loads((old / "gateway-terminal.json").read_bytes())
            self.assertEqual("refused", reply["state"])
            self.assertEqual("source_stage_header", reply["reason"])
            self.assertIs(reply["sourceExecuted"], False)
            self.assertIs(reply["replayAllowed"], False)
            self.assertEqual(64, terminal["returnCode"])
            self.assertTrue(terminal["complete"])
            self.assertTrue(all(terminal["eof"].values()))
            self.assertEqual(b"", (old / "gateway-stderr.private").read_bytes())
            fixed = self.receiver_stage(stage, "fixed")
            self.assertGreaterEqual(self.completed_diagnostic(fixed)["stdinFd"], 1050)

    def test_normal_receiver_retains_closed_writer_without_input_data(self):
        state = self.receiver_stage(stage, "normal")
        self.completed_diagnostic(state)
        self.assertNotIn(SOURCE, (state / "gateway-writer.json").read_bytes())

    def test_failed_run_retains_only_sanitized_writer_state_and_closed_original(self):
        directory = self.root / "partial-receiver"
        directory.mkdir()
        child = (
            "import os,sys\n"
            "sys.stdin.buffer.readline()\n"
            "os.close(0)\n"
            "print('{\"state\":\"inert-partial-input\"}')\n"
        )
        payload = b"private-test-marker\n" * (128 * 1024)
        with self.assertRaisesRegex(ValueError, "^source_stage_gateway_unverified$"):
            stage._run(directory, [sys.executable, "-I", "-B", "-c", child], payload, "gateway")
        report = json.loads((directory / "gateway-writer.json").read_bytes())
        self.assertEqual({"state", "phase", "reason", "stdinFd", "stdinClosed"}, set(report))
        self.assertEqual("failed", report["state"])
        self.assertEqual("peer_closed", report["reason"])
        self.assertTrue(report["stdinClosed"])
        self.assertNotIn(b"private-test-marker", (directory / "gateway-writer.json").read_bytes())
        terminal = json.loads((directory / "gateway-terminal.json").read_bytes())
        self.assertTrue(terminal["complete"])
        self.assertEqual(0, terminal["returnCode"])
        self.assertEqual({"state": "inert-partial-input"},
                         json.loads((directory / "gateway-stdout.private").read_bytes()))

    def wait_path(self, path):
        deadline = time.monotonic() + 5
        while not path.exists():
            self.assertLess(time.monotonic(), deadline, "owned child did not reach boundary")
            time.sleep(.005)

    def assert_closed(self, owner, observation):
        self.assertTrue(observation["complete"])
        self.assertEqual(0, observation["returnCode"])
        self.assertTrue(all(observation["eof"].values()))
        self.assertTrue(owner.closed)
        self.assertFalse(owner.writer.is_alive())
        self.assertTrue(owner.child.stdin.closed)
        self.assertTrue(owner.child.stdout.closed)
        self.assertTrue(owner.child.stderr.closed)
        self.assertIsNone(owner.selector.get_map())

    def test_partial_pipe_backpressure_delivers_exact_bytes_after_reader_resumes(self):
        gate = self.root / "reader-may-drain"
        child = (
            "import hashlib,json,sys,time\n"
            "from pathlib import Path\n"
            "gate=Path(sys.argv[1])\n"
            "while not gate.exists(): time.sleep(.005)\n"
            "body=sys.stdin.buffer.read()\n"
            "print(json.dumps({'size':len(body),'sha256':hashlib.sha256(body).hexdigest()}))\n"
        )
        payload = b"owned-local-payload\n" * (128 * 1024)
        owner = stage.FileCapture([sys.executable, "-I", "-B", "-c", child, str(gate)])
        try:
            owner.submit(payload)
            owner.writer.join(.08)
            self.assertTrue(owner.writer.is_alive(), "the real unread pipe must block the complete payload")
            gate.touch()
            observation = owner.observe(5)
        finally:
            gate.touch(exist_ok=True)
            owner.finish_naturally()
        self.assert_closed(owner, observation)
        self.assertEqual({"size": len(payload), "sha256": sha(payload)}, json.loads(owner.raw["stdout"]))
        self.assertEqual([], owner.writer_errors)
        self.assertEqual("complete", owner.writer_receipt()["state"])

    def test_writer_deadline_under_real_backpressure_closes_partial_input_and_reaps(self):
        gate = self.root / "test-allow-partial-read"
        child = (
            "import json,sys,time\n"
            "from pathlib import Path\n"
            "gate=Path(sys.argv[1])\n"
            "while not gate.exists(): time.sleep(.005)\n"
            "print(json.dumps({'received':len(sys.stdin.buffer.read())}))\n"
        )
        payload = b"owned-deadline-payload\n" * (128 * 1024)
        owner = stage.FileCapture([sys.executable, "-I", "-B", "-c", child, str(gate)])
        try:
            # Only the time budget changes. The kernel pipe, writer and receiver
            # are real; the child cannot drain the pipe before the deadline.
            with mock.patch.object(stage, "_SOURCE_WRITE_BUDGET", .25):
                owner.submit(payload)
                owner.writer.join(4)
                self.assertFalse(owner.writer.is_alive(), "writer failed to obey its deadline")
            report = owner.writer_receipt()
            self.assertEqual("failed", report["state"])
            self.assertEqual("deadline", report["reason"])
            self.assertEqual("wait", report["phase"])
            self.assertTrue(report["stdinClosed"])
            gate.touch()
            observation = owner.observe(5)
        finally:
            gate.touch(exist_ok=True)
            owner.finish_naturally()
        received = json.loads(owner.raw["stdout"])["received"]
        self.assertGreater(received, 0)
        self.assertLess(received, len(payload))
        self.assert_closed(owner, observation)

    def test_live_child_closes_pipe_and_writer_records_peer_closed_without_replacement(self):
        closed = self.root / "reader-closed-stdin"
        release = self.root / "child-may-exit"
        child = (
            "import os,sys,time\n"
            "from pathlib import Path\n"
            "os.close(0)\n"
            "Path(sys.argv[1]).touch()\n"
            "while not Path(sys.argv[2]).exists(): time.sleep(.005)\n"
            "print('{}')\n"
        )
        owner = stage.FileCapture([sys.executable, "-I", "-B", "-c", child, str(closed), str(release)])
        try:
            self.wait_path(closed)
            pid = owner.child.pid
            self.assertIsNone(owner.child.poll())
            owner.submit(b"inert local input\n")
            owner.writer.join(4)
            self.assertFalse(owner.writer.is_alive())
            self.assertIsNone(owner.child.poll(), "the original child still owns its output")
            report = owner.writer_receipt()
            self.assertEqual("failed", report["state"])
            self.assertEqual("write", report["phase"])
            self.assertEqual("peer_closed", report["reason"])
            self.assertTrue(report["stdinClosed"])
            release.touch()
            observation = owner.observe(5)
        finally:
            release.touch(exist_ok=True)
            owner.finish_naturally()
        self.assertEqual(pid, observation["pid"])
        self.assert_closed(owner, observation)


if __name__ == "__main__":
    unittest.main()
