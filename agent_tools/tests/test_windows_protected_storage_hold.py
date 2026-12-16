"""Portable terminal-actors interleaving with real dispatch, close protocol and live-handle checks."""
import copy
from pathlib import Path
import tempfile
from types import SimpleNamespace as Peer
import unittest
from unittest.mock import patch

from agent_tools import native_scenario_windows as windows
from agent_tools import windows_ordinary_dedicated_driver as driver
from agent_tools.tests.test_windows_ordinary_task import DedicatedDispatchPeer, DedicatedParked
from agent_tools.windows_system_collector import caller_hold as caller, hold_protocol as protocol
from agent_tools.windows_system_collector import system_collector_worker as system


VARIANT = "protected-storage-rejected"
FILE = dict(volumeSerial=1, fileIndex=2, attributes=0, sizeBytes=8, links=1,
            creationFileTime="134368653065000000", lastWriteFileTime="134368653065000001")
SID = "S-1-5-21-1-2-3-1001"


class ProtectedCloseTests(unittest.TestCase):
    def scenario(self, result, damage=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        owner = DedicatedDispatchPeer(Path(temporary.name))
        final = windows.RECIPES["windows-public-update." + VARIANT]["update"]["finalStage"]
        owner.update(VARIANT, hold=final is not None)
        owner.request["context"] = {"bootIdentifier": "b433fc7d-0bf4-4af4-8700-92891dbc820c"}
        owner.result = result
        owner.update_counterfeit_settled = dict(variant=VARIANT, result=result, answeredBy="owner",
            operationId=None, code="CANCELLED" if result else "PERMISSION_DENIED", rootRemoved=True, systemUnchanged=True)
        alive = True
        process = Peer(describe=lambda: {"token": {"elevated": 0, "elevationType": 1}}, wait=lambda: 258 if alive else 0)
        observer = Peer(ordinary_handles=[dict(process=process, expected={}) for _ in range(2)],
                        task_observer=Peer(require_identity=lambda *_: None))
        log = []

        def closing():
            # Model the final Python and parent process checks running after the case reads the publication.
            for label in ("worker-closing", "parent-closing"):
                system.guard_ordinary_handles(observer)
                log.append(label)

        class Hold(caller.CallerCollectionHold):
            def __init__(self, task, inputs):
                task.caller_collection_hold = self
                self.owner, self.inputs, self.protocol = task, inputs, protocol
                self.state, self.driver_result, self.release_path = "armed", None, "release"
                self.worker = dict(pid=12, birthFileTimeUtc="134368653065000002", image=r"C:\worker.exe",
                                   sha256="a"*64, sid=SID, sessionId=1)
                self.self_pin = dict(path=r"C:\caller_hold.py", nativeIdentity=FILE, sha256="b"*64,
                                     security=dict(ownerSid=SID, sddl="private"))

            def _guard(self):
                self._children_terminal()

            def _collector_binding(self):
                bound = {key: self.inputs[key] for key in ("scope", "stage", "sourceSha")}
                self.collector_request = dict(scope="update", operationId=self.inputs["collectorOperationId"],
                    ordinaryTaskOperationId=self.owner.operation, context=dict(ordinarySid=SID),
                    closeHold=dict(bound, callerSourcePin=self.self_pin, schemaVersion=1,
                                   holdReadyPath=r"C:\ready.json", releasePath=r"C:\release.json"),
                    collectorRequest=dict(bound, ordinaryTaskOperationId=self.owner.operation, productOperationId=None,
                        actors={}, fileInputs={}, jobId=None, faultBinding={"kind": VARIANT}))
                if damage == "wrong-row":
                    self.collector_request["collectorRequest"]["faultBinding"]["kind"] = "uac-denied"
                return dict(collectorRequestSha256=caller.digest(protocol.encoded(self.collector_request)),
                    systemActor=dict(pid=13, birthFileTimeUtc="134368653065000003"),
                    collectorChild=dict(pid=14, birthFileTimeUtc="134368653065000004"))

            def _publish_ready(self, ready):
                self.ready = ready
                self.ready_sha256 = caller.digest(protocol.encoded(ready))
                self.ready_lease = Peer(opening=dict(nativeIdentity=FILE))
                log.append(("ready", ready["driverKnownResult"]))

            def _read_protected(self, path, maximum):
                closing()
                closure = dict.fromkeys(protocol.CLOSURE_FIELDS, protocol.EMPTY_SHA256)
                closure.update(systemExitCode=0, childExitCode=0, bothChildEof=True, sourceClosing=True)
                identity = dict(FILE, fileIndex=777) if damage == "changed-generation" else FILE
                return dict(protocol.common_from_ready(self.ready), kind="collector-close-release",
                            holdReadySha256=self.ready_sha256, holdReadyNativeIdentity=identity, closure=closure), b"", None

        original = owner.module
        owner.module = lambda path, name: Peer(CallerCollectionHold=Hold) if path.endswith("caller_hold.py") else original(path, name)
        with patch.object(driver, "__file__", str(owner.SOURCE_ROOT / "windows_ordinary_dedicated_driver.py")):
            actual = driver.run(owner, "windows-public-update")
        alive = False
        log.append(("driver-returned", actual))
        if "parent-closing" not in log:
            closing()
        self.assertEqual([("ready", result), "worker-closing", "parent-closing", ("driver-returned", result)], log)
        self.assertEqual("released", owner.caller_collection_hold.state)
        return owner.caller_collection_hold

    def test_delayed_closing_keeps_both_original_processes_live_for_each_known_result(self):
        for result in (0, 1):
            with self.subTest(result=result):
                self.scenario(result)

    def test_nonzero_requires_the_exact_pinned_counterfeit_request_and_complete_custody(self):
        hold = self.scenario(1)
        with self.assertRaises(ValueError):
            protocol.validate_ready(hold.ready)
        for key, value in (("scope", "tun"), ("stage", "returned-cleanup"), ("driverKnownResult", True),
                           ("driverKnownResult", 2), ("allOriginalChildrenTerminalAndEof", False)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                protocol.validate_ready(dict(hold.ready, **{key: value}), request=hold.collector_request)
        changed = copy.deepcopy(hold.collector_request)
        changed["collectorRequest"]["faultBinding"]["kind"] = "install-cancelled"
        with self.assertRaises(ValueError):
            protocol.validate_ready(hold.ready, request=changed)
        with self.assertRaises(DedicatedParked):
            self.scenario(1, "wrong-row")

    def test_changed_ready_generation_cannot_release_either_result(self):
        for result in (0, 1):
            with self.subTest(result=result), self.assertRaises(DedicatedParked):
                self.scenario(result, "changed-generation")

    def test_system_worker_validates_the_original_parent_and_the_scoped_result(self):
        hold = self.scenario(1)
        original = dict(hold.ready, driverKnownResult=0)
        worker = Peer(request=hold.collector_request, guard=lambda: None,
                      task_native=Peer(open_process=lambda *_: object()))

        class Observation:
            def __init__(self, *args):
                self.opening = dict(security=dict(ownerSid=SID))

            def read(self, limit):
                return protocol.encoded(hold.ready)

        modules = dict(receipts=Peer(FileObservation=Observation), holdProtocol=protocol)
        with patch.object(system, "expected_ready", return_value=original):
            self.assertEqual(hold.ready, system.wait_caller_ready(worker, modules)["ready"])
        changed = dict(original, systemActor=dict(original["systemActor"], pid=17))
        with patch.object(system, "expected_ready", side_effect=[original, changed]), self.assertRaisesRegex(
                ValueError, "parent-generation-changed"):
            system.wait_caller_ready(worker, modules)
        with patch.object(system, "expected_ready", return_value=changed), self.assertRaisesRegex(
                ValueError, "exact-current-record"):
            system.wait_caller_ready(worker, modules)
