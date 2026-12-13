"""Exercise generic SSH owner lifetimes with the existing inert local peer."""

import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest import mock

from agent_tools import durable_remote_job as jobs
from agent_tools import source_module_loader as loader
from agent_tools.tests import test_ssh_program_execution as legacy


class WouldSubmit(Exception):
    """The fixture reached the existing submit boundary without executing it."""


@unittest.skipUnless(os.name == "posix", "owned local POSIX peer")
class ProgramOwnerObservationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = legacy.ProgramExecutionTests("runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.operation = self.fixture.operation
        self.identity = {"operationId": self.operation}
        self.tools = legacy.SOURCE_ROOT / "agent_tools"

    def await_receipt(self, path):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if path.exists():
                return json.loads(path.read_bytes())
            time.sleep(.02)
        self.fail(f"original owner did not publish {path.name}")

    def test_foreground_timeout_hands_same_owner_to_stock_reaper(self):
        ready = self.root / "original-program-ready"
        release = self.root / "release-original-program"
        request = self.fixture.request(
            "from pathlib import Path\nimport sys,time\n"
            "with Path(" + repr(str(ready)) + ").open('x') as marker: marker.write('once')\n"
            "deadline=time.monotonic()+10\n"
            "while not Path(" + repr(str(release)) + ").exists():\n"
            " if time.monotonic()>=deadline: raise RuntimeError('fixture release missing')\n"
            " time.sleep(.02)\n"
            "print('original stdout')\nprint('original stderr',file=sys.stderr)\n"
        )
        reap = None
        try:
            with loader.request_scope(self.tools):
                adapter = loader.adapter(self.tools, "ssh_program_execution")
                original_session = adapter._session
                owner = adapter._module
                directory = owner._directory(self.root, self.operation)
                handoff = directory / "foreground-owner-handoff.json"
                receipt = directory / "foreground-owner-wait.json"
                # A reaper thread creation failure still waits synchronously
                # on the same original owner to preserve custody.
                with mock.patch.object(owner, "_reap", wraps=owner._reap) as reap:
                    deadline = time.monotonic() + .75
                    pending = adapter.start(
                        self.root, "explicit-peer", request, source_context=original_session,
                        durable=False, deadline=deadline, wait_for_owner=True,
                    )
                    self.assertEqual(("pending", self.operation), (pending["state"], pending["operationId"]))
                    self.assertGreaterEqual(time.monotonic(), deadline)
                    owner_record = json.loads((directory / "owner.json").read_bytes())
                    reap.assert_called_once()
                    child, = reap.call_args.args
                    self.assertIsInstance(child, subprocess.Popen)
                    self.assertEqual(owner_record["actor"], owner.keeper.actor(child.pid))
                    self.assertEqual(self.operation, owner_record["operationId"])
                    self.assertEqual({"operationId": self.operation, "pid": child.pid, "waitComplete": False},
                                     json.loads(handoff.read_bytes()))
                    self.assertIsNone(child.returncode)
                    self.assertFalse(receipt.exists())
                    parent_descriptors = tuple(original_session.held.fds)
                    self.assertTrue(parent_descriptors)
                    for descriptor in parent_descriptors:
                        os.fstat(descriptor)
            self.assertTrue(original_session.closed)
            for descriptor in parent_descriptors:
                with self.assertRaises(OSError) as error:
                    os.fstat(descriptor)
                self.assertEqual(errno.EBADF, error.exception.errno)
            self.assertFalse(release.exists())
            self.assertIsNone(child.returncode)
            self.assertFalse(receipt.exists())
        finally:
            release.touch()
            # Wait for the reaper receipt before cleaning up the owned fixture.
            if reap is not None and reap.call_count == 1 and reap.call_args.kwargs.get("on_wait") is not None:
                completed = self.await_receipt(receipt)
        self.assertEqual({"operationId": self.operation, "pid": child.pid, "returnCode": 0}, completed)
        self.assertEqual(0, child.returncode)
        with loader.request_scope(self.tools):
            observer = loader.adapter(self.tools, "ssh_program_execution")
            self.assertIsNot(original_session, observer._session)
            result = observer.collect(self.root, "explicit-peer", self.identity)
        self.assertEqual(("terminal", self.operation), (result["state"], result["operationId"]))
        self.assertEqual(0, result["exitCode"])
        self.assertEqual({"stdout": True, "stderr": True}, result["capture"]["eof"])
        self.assertEqual(b"original stdout\n", self.fixture.raw("stdout"))
        self.assertEqual(b"original stderr\n", self.fixture.raw("stderr"))
        self.assertEqual("once", ready.read_text())
        self.assertEqual(1, len(self.fixture.peer.events()))

    def test_observe_only_holds_a_proven_absent_original_admission(self):
        self.adapter = loader.Adapter(self.tools, "ssh_program_execution")
        self.addCleanup(self.adapter.close)
        self.owner = self.adapter._module
        # Publish the original local fixtures at preparation, then let the
        # exact inert owner exit before it ever admits its durable program.
        directory = self.owner._directory(self.root, self.operation, create=True)
        request = {"host": "explicit-peer", **self.fixture.request("raise AssertionError('must not run')")}
        with self.owner._holding() as held:
            _, pins = self.owner._hold_connection(held, self.root, "explicit-peer")
            intent = {
                "schemaVersion": 2, "operationId": self.operation, "request": request,
                "requestSha256": hashlib.sha256(self.owner._json(request)).hexdigest(),
                "transport": "inline", "originalCommandBounds": self.owner._command_bounds(["fixture"]),
                "connectionPins": pins, "privateConnectionPins": held.private_connection_pins,
                "durableProtocol": 1,
            }
            self.owner._save(directory, "intent.json", intent)

        with subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys;sys.stdin.buffer.read()"],
                              stdin=subprocess.PIPE) as original:
            actor = self.owner.keeper.actor(original.pid)
            self.owner._save(directory, "owner.json", {"operationId": self.operation, "actor": actor})
            original.communicate(timeout=5)
            self.assertEqual(0, original.returncode)

        fixture_remote_root = self.root / "peer" / ("vpn-control-program-" + str(os.getuid()) + "-" + self.operation)
        fixture_remote_root.mkdir(mode=0o700)
        generation = jobs.root_generation(fixture_remote_root)
        binding = jobs.current_binding("program-target", "owned-local-fixture")
        # The local round-trip fixture maps the renderer's fixed logical root
        # to this private directory. Nothing opens the rendered path.
        packet = {
            "remoteRoot": f"{Path('/tmp').resolve()}/{fixture_remote_root.name}",
            "generation": list(generation), "binding": jobs.asdict(binding), "operationId": self.operation,
            "requestSha256": hashlib.sha256(self.owner.remote._canonical(request["program"])).hexdigest(),
            "ownerSourceSha256": hashlib.sha256(jobs.owner_source()).hexdigest(),
        }
        self.owner._save(directory, "remote-admission.json", packet)
        original_records = {path.name: path.read_bytes() for path in directory.iterdir()}
        absent = jobs.observe(fixture_remote_root, self.operation, binding, generation=generation)
        self.assertEqual(("unsubmitted", "admission_absent"), (absent["state"], absent["reason"]))

        # Keep the actual renderer, generation checks, held local journal, and
        # reconcile loop. Replace only the SSH round trip with the observed
        # status from the owned fixture. Unchanged default reconciliation must
        # still reach the rendered submit boundary after this exact observation.
        with mock.patch.object(self.owner.remote, "durable_command", wraps=self.owner.remote.durable_command) as render:
            def local_observation(config, host, command, collector, ordinal, context, held, *, operation):
                command()
                self.assertEqual(self.operation, operation)
                if render.call_args.kwargs["mode"] == "submit":
                    raise WouldSubmit
                status = jobs.observe(fixture_remote_root, operation, binding, generation=generation)
                return {"operationId": operation, "status": status}, {}

            with mock.patch.object(self.owner, "_remote_json", side_effect=local_observation):
                result = self.adapter.reconcile(self.root, "explicit-peer", self.identity,
                                                source_context=self.adapter._session, observe_only=True)
                self.assertEqual(["observe"], [call.kwargs["mode"] for call in render.call_args_list])
                self.assertEqual(("unknown", "original_remote_admission_absent_hold", self.operation),
                                 (result["state"], result["reason"], result["remoteOperationId"]))
                self.assertIs(False, result["replayAllowed"])

                render.reset_mock()
                with self.assertRaises(WouldSubmit):
                    self.adapter.reconcile(self.root, "explicit-peer", self.identity,
                                           source_context=self.adapter._session)
                self.assertEqual(["observe", "submit"], [call.kwargs["mode"] for call in render.call_args_list])

        self.assertEqual(original_records, {name: (directory / name).read_bytes() for name in original_records})
        self.assertEqual([], list(fixture_remote_root.iterdir()))
        self.assertEqual([], self.fixture.peer.events())
