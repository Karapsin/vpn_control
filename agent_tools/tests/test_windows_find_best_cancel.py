"""Actual Windows cancellation stages and HTTP handler with virtual client startup latency."""
import io
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch
import uuid

from agent_tools import windows_lifecycle_runtime_fixture_worker as worker
from agent_tools import windows_lifecycle_runtime_stages as stages


class FindBestCancelTests(unittest.TestCase):
    def exercise(self, reject=False, mismatch=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_id, search, request, controller = (str(uuid.uuid4()) for _ in range(4))
            state = dict(identity=controller, workspace=root, modeOrdinal=0,
                         inputs=dict(operationId=fixture_id, fixtureRoot=directory),
                         fixture=NS(process=NS(poll=lambda: None)))
            ledger = root / "ledger.jsonl"
            ledger.touch()
            body = b"vpn-control-proxy-" + fixture_id.encode()
            state["inputs"]["fixtureBody"] = body.decode()
            source = NS(FixtureServer=object, _SubscriptionHandler=object,
                        HttpsSubscriptionRelayFixture=object)
            fixture = object.__new__(worker.classes(source))
            fixture._owned_value = dict(readyFile=str(root / "ready"), operationId=fixture_id,
                                        ledgerFile=str(ledger), token=body.decode())
            server = fixture.https_server = NS()
            fixture._publish_readiness({"httpsPort": 24443})
            handler = object.__new__(server.RequestHandlerClass)
            handler.path, handler.server = "/traffic", server
            handler.headers = {"User-Agent": "VPNControlDesktop/1.0"}
            handler.wfile = io.BytesIO()
            handler.send_response = handler.send_header = handler.end_headers = lambda *a: None

            # Child 31 started 1.966 s into the GET. Deliver cancellation at three seconds.
            delivery, released = threading.Event(), threading.Event()
            elapsed = 0
            errors, events, cancels = [], [], []

            def sleep(seconds):
                nonlocal elapsed
                elapsed += seconds
                if elapsed >= 3:
                    delivery.set()
                    self.assertTrue(released.wait(5))

            def serve():
                try:
                    handler.do_GET()
                except Exception as exc:
                    errors.append(exc)
                finally:
                    delivery.set()

            thread = threading.Thread(target=serve, daemon=True)

            def publish(owner, path, value):
                with path.open("xb") as stream:
                    stream.write(stages.wire(value))
                if cancels:
                    released.set()

            def invoke(workspace, *argv):
                args = argv[3:]
                data = dict(runtimeRunning=True, activeMode="proxy-only", activeLocationId="A")
                envelope = dict(schemaVersion=1, controllerId=controller, requestId=str(uuid.uuid4()),
                                ok=True, code="OK", final=True, data=data)
                if args == ("--async", "find-best"):
                    thread.start()
                    self.assertTrue(delivery.wait(5))
                    envelope.update(code="ACCEPTED", final=False, operationId=search, requestId=request)
                elif args == ("operations", "cancel", search):
                    cancels.append(search)
                    self.assertFalse(errors)
                    self.assertLess(len(handler.wfile.getvalue()), len(body), "GET finished before cancel delivery")
                    self.assertGreater(len(handler.wfile.getvalue()), 0)
                    envelope["data"] = dict(id=search, requestId=request, controllerId=controller)
                    if mismatch:
                        envelope["data"][mismatch] = str(uuid.uuid4())
                    if reject:
                        envelope.update(ok=False, code="CONFLICT")
                else:
                    self.assertEqual(args, ("status",))
                return NS(stderr="", returncode=0 if envelope["ok"] else 1, stdout=json.dumps(envelope))

            def finish(owner, current, accepted, codes):
                self.assertEqual(accepted["operationId"], search)
                self.assertEqual(codes, {"CANCELLED"})
                thread.join(5)
                self.assertFalse(thread.is_alive())
                self.assertFalse(errors)
                self.assertEqual(handler.wfile.getvalue(), body)
                return dict(code="CANCELLED")

            owner = NS(guard=lambda: None, event=lambda name, value: events.append(name), invoke=invoke)
            clock = NS(sleep=sleep, monotonic=lambda: elapsed, time=stages.time.time)
            try:
                with patch.object(worker, "time", clock), patch.object(stages, "publish", publish), \
                        patch.object(stages, "finish_operation", finish):
                    if reject or mismatch:
                        reason = "runtime-public-cli-exit-stderr" if reject else "find-best-original-cancel-ack"
                        with self.assertRaisesRegex(AssertionError, reason):
                            stages.find_best(owner, state, "cancel")
                        self.assertFalse(released.is_set())
                        self.assertNotIn("find-best-observed", events)
                    else:
                        stages.find_best(owner, state, "cancel")
                        self.assertIn("find-best-observed", events)
                    self.assertEqual(cancels, [search])
            finally:
                released.set()
                if thread.ident is not None:
                    thread.join(5)

    def test_delayed_cli_can_cancel_during_original_get(self):
        self.exercise()

    def test_conflict_does_not_release_or_retry(self):
        self.exercise(reject=True)

    def test_foreign_acknowledgment_does_not_release_or_retry(self):
        for field in ("id", "requestId", "controllerId"):
            with self.subTest(field=field):
                self.exercise(mismatch=field)

    def test_absent_or_wrong_release_cannot_finish_response(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operation = str(uuid.uuid4())
            server = NS(_owned_directory=root, _owned_operation=operation)
            body = b"vpn-control-proxy-" + operation.encode()

            def publish(ordinal, mode):
                path = root / f"mode-{ordinal:04d}.json"
                path.write_text(json.dumps(dict(operationId=operation, ordinal=ordinal, mode=mode)))

            publish(1, "cancel")
            for ordinal, reason in ((1, "cancel-response-release-timeout"), (3, "cancel-mode-changed")):
                with self.subTest(ordinal=ordinal):
                    if ordinal == 3:
                        publish(2, "reject")
                        publish(3, "ok")
                    handler = NS(server=server, wfile=io.BytesIO())
                    clock = NS(sleep=lambda _: None, monotonic=iter(range(17)).__next__)
                    with patch.object(worker, "time", clock), self.assertRaisesRegex(ValueError, reason):
                        worker.hold_for_cancel(handler, {"modeOrdinal": 1}, body)
                    self.assertLess(len(handler.wfile.getvalue()), len(body))
