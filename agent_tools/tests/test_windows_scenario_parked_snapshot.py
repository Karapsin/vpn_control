"""Historical original parked-byte custody; real fixed read over a locked inert QGA peer, no VM/SSH."""
import ast
import base64
import contextlib
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as windows
from agent_tools import windows_scenario_host_job as host
from agent_tools import windows_scenario_parked_snapshot as parked
from agent_tools.tests import test_native_scenario_windows as fixture

FIXTURE = Path(__file__).parent / "fixtures" / "windows_parked_snapshot"


class GuestRead:
    def __init__(self, case, mode=None):
        self.case, self.mode, self.offset, self.calls = case, mode, 0, []
        self.raw = case.park_bytes
        self.lock = case.work / "snapshot-qga-lock"
        self.lock.touch(mode=0o600, exist_ok=True)

    def __call__(self, command, arguments, budget=8):
        def perform():
            fd = os.open(self.lock, os.O_RDONLY)
            try:
                with self.case.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            self.calls.append(command)
            if command == "guest-file-open":
                self.case.assertEqual({"path": self.case.context["operationRoot"] + "\\owner-parked.json", "mode": "rb"}, arguments)
                if self.mode == "open-lost":
                    raise TimeoutError()
                return 7
            self.case.assertEqual(7, arguments["handle"])
            if command == "guest-file-read":
                if self.mode == "read-lost":
                    raise TimeoutError()
                raw = self.raw if self.mode != "oversize" else b"x" * (parked.MAX_FILE + 1)
                part = raw[self.offset:self.offset + arguments["count"]]
                self.offset += len(part)
                if self.mode == "partial":
                    return {"count": 0, "eof": False, "buf-b64": ""}
                return {"count": len(part), "eof": self.offset >= len(raw), "buf-b64": base64.b64encode(part).decode()}
            if command == "guest-file-seek":
                self.case.assertEqual({"handle": 7, "offset": 0, "whence": 0}, arguments)
                if self.mode == "seek-lost":
                    raise TimeoutError()
                self.offset = 0
                if self.mode == "changed":
                    self.raw = self.raw.replace(b"original-collector-hold", b"different-collector-hold")
                return {"position": 0, "eof": False}
            self.case.assertEqual("guest-file-close", command)
            if self.mode == "close-lost":
                raise TimeoutError()
            return {}
        return host.locked_exchange(self.lock, perform, wait=0)


class ParkedSnapshotTests(fixture.FamilyDriverBase):
    def setUp(self):
        super().setUp()
        self.operation = parked.COHORT_CORRELATION
        fixture.write_vpn_broker_profile(self.root)
        # Construct a historical source-bound original, independent of later current bundle changes.
        # Only fixture producer inputs are replaced; the reader, hashes and admission request binding stay real.
        body = gzip.decompress((FIXTURE / "job-body.before.py.gz").read_bytes())
        frozen = next(node for node in ast.parse(body).body if isinstance(node, ast.Assign)
                      and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "FILES_GZ")
        files = json.loads(gzip.decompress(base64.b64decode(ast.literal_eval(frozen.value))))
        inventory = {name: {"sha256": hashlib.sha256(base64.b64decode(value)).hexdigest(),
                            "sizeBytes": len(base64.b64decode(value))} for name, value in files.items()}
        bindings = windows._job_bindings
        def historical_bindings(*arguments, **options):
            text, data = bindings(*arguments, **options)
            values = {node.targets[0].id: ast.literal_eval(node.value) for node in ast.parse(text).body}
            values["PLAN"]["files"] = inventory
            return "".join(name + "=" + repr(value) + "\n" for name, value in values.items()), data
        self.ssh.staged[hashlib.sha256(body).hexdigest()] = body
        with mock.patch.object(windows, "render_job_body", return_value=body), \
             mock.patch.object(windows, "_job_bindings", side_effect=historical_bindings):
            self.executor().start(self.family_request("windows-scoped-tun.resources-grant"))
        self.local = self.root.joinpath(*windows._LOCAL_STATE, self.operation)
        self.context = {"operationRoot": "C:\\Users\\fixtureuser\\AppData\\Local\\VpnControlOrdinary-" + self.operation,
                        "ordinarySid": "S-1-5-21-1-2-3-4", "ordinarySessionId": 1, "bootFileTimeUtc": "134000000000000000"}
        windows._create_private(self.local / "uac-context.json", json.dumps(self.context).encode())
        self.directory = self.root.joinpath(*parked.PARENT, self.operation)
        self.park_bytes = json.dumps({"schemaVersion": 1, "operationId": self.operation, "state": "unknown",
            "reason": "dedicated-tun-failure-with-original-collector-hold", "errorClass": "AssertionError", "failure": None,
            "children": [], "originalNamespaceRetained": True, "replayAllowed": False}, sort_keys=True).encode()
        self.ssh.job_files["status.json"] = {"schemaVersion": 1, "operationId": self.operation,
            "uacEvents": [], "parkedFiles": ["owner-parked.json"], "lastEventOrdinal": 241}
        self.guest = GuestRead(self)
        self.packets = 0

    def namespace(self):
        plan, identity, values, context, body, unused = parked.original(self.root, self.operation)
        source = parked.render(values, context, body, identity)
        namespace = {}
        exec(compile(source.rsplit(b"\n_snapshot()\n", 1)[0], "fixed snapshot definitions", "exec"), namespace)
        return namespace

    def send(self, root, host_name, correlation, source, frame, deadline):
        self.assertEqual((self.root, "fixture", self.operation, None), (root, host_name, correlation, frame))
        self.packets += 1
        namespace = {}
        exec(compile(source.rsplit(b"\n_snapshot()\n", 1)[0], "fixed read packet", "exec"), namespace)
        value = namespace["_fixed_read"](self.guest, self.context["operationRoot"] + "\\owner-parked.json")
        value.update(correlationId=self.operation, contextMatched=True, parkedWitness=self.ssh.job_files["status.json"], wire=[])
        return subprocess.CompletedProcess([], 0, json.dumps(value).encode(), b"")

    def snapshot(self):
        with mock.patch.object(parked.uac, "_send", side_effect=self.send):
            return parked.snapshot(self.root, {"correlationId": self.operation})

    def assert_retained(self):
        self.assertTrue((self.directory / "owner-parked.json").exists(), "original parked raw bytes unavailable")
        self.assertEqual(self.park_bytes, (self.directory / "owner-parked.json").read_bytes())

    def test_causal_79ed_status_without_park_bytes_then_fixed_read_retains_them(self):
        from agent_tools.tests import red_gate
        images = [FIXTURE / name for name in ("status.before.source", "read-job-file.before.source")]
        if red_gate.red_required(self, *images):
            functions = []
            provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
            for image, module in zip(images, (execution, windows)):
                self.assertEqual(provenance["files"][image.name]["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
                namespace = dict(module.__dict__)
                exec(compile(image.read_bytes(), str(image), "exec"), namespace)
                functions.append(namespace)
            with mock.patch.object(execution.ScenarioExecutor, "status", functions[0]["status"]), \
                 mock.patch.object(windows.NativeScenarioWindowsDriver, "_read_job_file", functions[1]["_read_job_file"]):
                self.assertEqual("submitted", self.executor().status(self.operation)["state"])
            with self.assertRaisesRegex(AssertionError, "original parked raw bytes unavailable"):
                self.assert_retained()
            self.assertEqual(0, self.packets)
        before = (self.journal / (self.operation + ".json")).read_bytes()
        result = self.snapshot()
        self.assertEqual("historical-parked-snapshot", result["state"])
        self.assert_retained()
        self.assertEqual(before, (self.journal / (self.operation + ".json")).read_bytes())
        self.assertEqual(result, self.snapshot())
        self.assertEqual(1, self.packets)
        for key in ("currentWindowsBootProved", "hostJobLivenessProved", "nativeFileIdentityProved", "guestOwnerLivenessProved",
                    "cleanupProved", "acceptanceProved", "replayAllowed"):
            self.assertIs(False, result[key])

    def test_original_park_read_does_not_require_current_bundle_or_current_guest_payload_pins(self):
        payload = self.root / "agent_tools/windows_tun_reserved_cases.py"
        payload.write_bytes(payload.read_bytes() + b"\n# a later payload, never the historical operation's input\n")
        with mock.patch.object(windows, "verified_bundle", side_effect=AssertionError("current bundle required")):
            result = self.snapshot()
        self.assertEqual("historical-parked-snapshot", result["state"])
        self.assert_retained()

    def test_lost_close_caches_unknown_without_reopen_or_mutation_authority(self):
        self.guest.mode = "close-lost"
        first = self.snapshot()
        self.assertEqual("unknown", first["state"])
        self.assertEqual(first, self.snapshot())
        self.assertEqual(1, self.packets)
        self.assertEqual(1, self.guest.calls.count("guest-file-open"))
        self.assertEqual(1, self.guest.calls.count("guest-file-close"))
        self.assertFalse((self.directory / "owner-parked.json").exists())
        self.assertTrue((self.directory / "actual-reply.private.json").exists())

    def test_fixed_read_negative_protocol_and_close_paths(self):
        namespace = self.namespace()
        for mode in ("open-lost", "read-lost", "seek-lost", "close-lost", "partial", "changed", "oversize"):
            with self.subTest(mode=mode):
                guest = GuestRead(self, mode)
                value = namespace["_fixed_read"](guest, self.context["operationRoot"] + "\\owner-parked.json")
                self.assertFalse(value["readComplete"])
                self.assertEqual(1, guest.calls.count("guest-file-open"))
                self.assertEqual(0 if mode == "open-lost" else 1, guest.calls.count("guest-file-close"))
                self.assertEqual(mode not in ("open-lost", "close-lost"), value["closeAcknowledged"])

    def test_wrong_context_and_foreign_correlation_refuse_before_contact(self):
        with mock.patch.object(parked.uac, "_send", side_effect=AssertionError("contact")):
            with self.assertRaisesRegex(ValueError, "parked_correlation"):
                parked.snapshot(self.root, {"correlationId": "11111111-1111-4111-8111-111111111111"})
            path = self.local / "uac-context.json"
            changed = {**self.context, "operationRoot": self.context["operationRoot"] + "\\..\\foreign"}
            path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, "parked_original_root"):
                parked.snapshot(self.root, {"correlationId": self.operation})

    def test_changed_body_refuses_before_contact(self):
        path = self.local / "job-body.py"
        path.write_bytes(path.read_bytes() + b"\n# changed source\n")
        with mock.patch.object(parked.uac, "_send", side_effect=AssertionError("contact")):
            with self.assertRaisesRegex(ValueError, "parked_original_body_changed"):
                parked.snapshot(self.root, {"correlationId": self.operation})

    def test_preserved_body_contains_only_public_source_and_exact_guard_cohort(self):
        raw = gzip.decompress((FIXTURE / "job-body.before.py.gz").read_bytes())
        self.assertEqual(parked.COHORT_BODY, (hashlib.sha256(raw).hexdigest(), len(raw)))
        outer, inner = parked._helpers(raw)
        self.assertEqual(parked.COHORT_HELPERS, hashlib.sha256((outer + inner).encode()).hexdigest())
        functions = {node.name for node in ast.parse(inner).body if isinstance(node, ast.FunctionDef)}
        self.assertTrue({"vm_guard", "exchange", "process", "owns", "instance_intent", "closing"} <= functions)
        self.assertFalse(any(isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                             and node.targets[0].id in {"SPEC", "SETUP", "CONTEXT", "PLAN"} for node in ast.parse(raw).body))

    def test_real_original_vm_guard_refuses_absent_original_generation_before_qga(self):
        namespace = self.namespace()
        # The actual original guard attempts the fixture's nonexistent /owned/vm; no guest or fabricated actor exists.
        namespace["call"] = mock.Mock(side_effect=AssertionError("QGA before VM guard"))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            namespace["_snapshot"]()
        value = json.loads(output.getvalue())
        self.assertFalse(value["readComplete"])
        self.assertFalse(value["openAcknowledged"])
        namespace["call"].assert_not_called()

    def test_host_pid_is_historical_metadata_and_never_asserts_liveness(self):
        path = self.journal / (self.operation + ".json")
        record = json.loads(path.read_bytes());record["identity"]["pid"] = 2147483646
        path.write_text(json.dumps(record))
        result = self.snapshot()
        self.assertEqual("historical-parked-snapshot", result["state"])
        self.assertIs(False, result["hostJobLivenessProved"])
        self.assertIs(False, result["guestOwnerLivenessProved"])

    def test_consumed_intent_and_concurrent_claim_keep_all_unproved_labels_without_contact(self):
        windows._private_directory(self.directory)
        path = self.directory / "intent.json"
        windows._create_private(path, b"{}")
        value = self.snapshot()
        self.assertEqual("unknown", value["state"])
        for key in ("currentWindowsBootProved", "hostJobLivenessProved", "nativeFileIdentityProved", "guestOwnerLivenessProved",
                    "cleanupProved", "acceptanceProved", "replayAllowed", "readComplete"):
            self.assertIs(False, value[key])
        self.assertEqual(0, self.packets)
        path.unlink()  # Independent local-only claim-race fixture; no packet ever ran.
        create = windows._create_private
        def race(target, raw):
            if target.name == "intent.json":
                raise FileExistsError()
            return create(target, raw)
        with mock.patch.object(windows, "_create_private", side_effect=race):
            raced = self.snapshot()
        self.assertEqual(value, raced)
        self.assertEqual(0, self.packets)

    def test_actual_private_host_witness_and_context_refuse_before_any_qga(self):
        namespace = self.namespace()
        data = self.work / "host-data"
        data.mkdir(mode=0o700)
        def write(name, value):
            target = data / name
            target.write_text(json.dumps(value));target.chmod(0o600)
        write("uac-context.json", self.context)
        for value in ({"schemaVersion": 1, "operationId": self.operation, "parkedFiles": []},
                      {"schemaVersion": 1, "operationId": "foreign", "parkedFiles": ["owner-parked.json"]}):
            write("status.json", value)
            with self.assertRaisesRegex(ValueError, "parked_witness_absent"):
                namespace["_parked_host_witness"](str(data), self.operation, self.context)
        write("status.json", self.ssh.job_files["status.json"])
        write("uac-context.json", {**self.context, "bootFileTimeUtc": "134000000000000001"})
        with self.assertRaisesRegex(ValueError, "parked_host_context_changed"):
            namespace["_parked_host_witness"](str(data), self.operation, self.context)
        write("uac-context.json", self.context)
        self.assertEqual(self.ssh.job_files["status.json"], namespace["_parked_host_witness"](str(data), self.operation, self.context))
        self.assertEqual([], self.guest.calls)

    def test_bounded_journal_generation_is_parsed_once_not_reread(self):
        path = self.journal / (self.operation + ".json")
        opening = path.read_bytes()
        expected = json.loads(opening)["identity"]["pid"]
        real = parked.private_bytes
        changed = [False]
        def replace_after_read(target, limit):
            raw = real(target, limit)
            if target == path and not changed[0]:
                value = json.loads(raw);value["identity"]["pid"] += 1
                target.write_text(json.dumps(value));changed[0] = True
            return raw
        with mock.patch.object(parked, "private_bytes", side_effect=replace_after_read), \
             mock.patch.object(execution.ScenarioExecutor, "_read", side_effect=AssertionError("unbounded second read")):
            value = parked.original(self.root, self.operation)
        self.assertEqual(expected, value[1].pid)
        self.assertEqual(hashlib.sha256(opening).hexdigest(), value[5])
        self.assertEqual(0, self.packets)

    def test_read_dribble_has_actual_draft_red_then_fixed_finite_exchange_budget(self):
        from agent_tools.tests import red_gate
        image = FIXTURE / "fixed-read-unbounded.before.source"
        namespace = self.namespace();namespace["MAX_FILE"] = 32  # A bounded causal instance of the identical dribble decision.
        fixed = namespace["_fixed_read"]
        def exercise(function):
            calls = []
            def peer(command, arguments, budget=8):
                calls.append(command)
                if command == "guest-file-open":return 7
                if command == "guest-file-read":return {"count": 1, "eof": False, "buf-b64": "eA=="}
                self.assertEqual("guest-file-close", command);return {}
            value = function(peer, self.context["operationRoot"] + "\\owner-parked.json")
            self.assertFalse(value["readComplete"])
            self.assertEqual(1, calls.count("guest-file-close"))
            self.assertLessEqual(len(calls), 15, "unbounded QGA dribble exchanges")
        if red_gate.red_required(self, image):
            old = dict(namespace)
            provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
            self.assertEqual(provenance["files"][image.name]["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
            exec(compile(image.read_bytes(), str(image), "exec"), old)
            with self.assertRaisesRegex(AssertionError, "unbounded QGA dribble exchanges"):
                exercise(old["_fixed_read"])
        exercise(fixed)

    def test_expired_read_deadline_still_attempts_only_one_bounded_close(self):
        namespace = self.namespace();now = [0.0];calls = []
        def peer(command, arguments, budget=8):
            calls.append(command)
            if command == "guest-file-open":now[0] = 61.0;return 7
            self.assertEqual("guest-file-close", command);self.assertLessEqual(budget, 8);return {}
        value = namespace["_fixed_read"](peer, self.context["operationRoot"] + "\\owner-parked.json", clock=lambda:now[0])
        self.assertFalse(value["readComplete"])
        self.assertEqual(["guest-file-open", "guest-file-close"], calls)
        self.assertTrue(value["closeAcknowledged"])

    def test_wire_writer_caps_growth_during_rpc_and_unknown_still_closes_once(self):
        import tempfile
        namespace = self.namespace()
        with tempfile.TemporaryFile() as wire:
            bounded = namespace["_WireOs"](os, [wire], 16)
            with self.assertRaisesRegex(ValueError, "parked_wire_bound"):
                bounded.write(wire.fileno(), b"x" * 64)
            self.assertEqual(16, os.fstat(wire.fileno()).st_size)
            self.assertTrue(bounded.overflow)
        calls = []
        def peer(command, arguments, budget=8):
            calls.append(command)
            if command == "guest-file-open":return 7
            if command == "guest-file-read":return {"count": 1, "eof": True, "buf-b64": "eA=="}
            self.assertEqual("guest-file-close", command);return {}
        def wire_guard():
            if "guest-file-read" in calls:raise ValueError("parked_wire_bound")
        value = namespace["_fixed_read"](peer, self.context["operationRoot"] + "\\owner-parked.json", wire_guard=wire_guard)
        self.assertFalse(value["readComplete"])
        self.assertEqual(["guest-file-open", "guest-file-read", "guest-file-close"], calls)


if __name__ == "__main__":
    unittest.main()
