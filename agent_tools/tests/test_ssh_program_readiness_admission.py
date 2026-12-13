"""Actual SSH admission, planner and bootstrap under an inert two-route peer."""
import ast
import base64
from contextlib import contextmanager
from contextvars import Context
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
import unittest
from unittest import mock
import uuid

from agent_tools import source_module_loader as loader
from agent_tools import ssh_direct_nested_channel as direct_channel
from agent_tools.tests import test_ssh_fresh_nested_channel as fresh_channels
from agent_tools.tests import test_ssh_program_durable as durable_programs


SOURCE = Path(__file__).resolve().parents[2]
BEFORE = Path(__file__).parent / "fixtures/program_readiness_admission_before"
HOST = "archlinux"
STDOUT = b"original stdout\n"
STDERR = b"original stderr\n"


def sha(body):
    return hashlib.sha256(body).hexdigest()


class QualifiedPeer:
    """Supplies native wire facts and owned local pipes, with no SSH executable."""

    def __init__(self, test, *, before=False):
        self.test = test
        fixture = fresh_channels.FreshChannelTests("runTest")

        def close_fixture():
            fixture.doCleanups()
            if hasattr(fixture, "root"):
                test.assertFalse(fixture.root.exists())

        test.addCleanup(close_fixture)
        fixture.setUp()
        self.root = fixture.root
        self.child_popen = fixture.real_popen
        self.old = fixture.corr
        self.current = uuid.uuid4().hex
        prior = fixture.ready_fixture()
        self.ready = {self.old: prior, self.current: {
            **prior, "correlationId": self.current, "controlPath": f"/tmp/vpn-channel-{self.current}/m",
        }}
        self.old_ended = False
        self.channel_calls = []
        self.wire_calls = []
        self.dispatch_admissions = []
        self.worker_argv = []
        self.children = []
        self.lost_submit = False
        self.submitted = {}
        self.probe_calls = 0
        self.probe_connection = "192.0.2.1 1000 192.0.2.2 22"
        test.addCleanup(self.reap)
        self.probe = None
        self.sources = self.copy_unfixed_owner() if before else SOURCE / "agent_tools"
        source_loader = loader
        if before:
            name = "_before_ready_program_loader_" + uuid.uuid4().hex
            spec = importlib.util.spec_from_file_location(name, self.sources / "source_module_loader.py")
            source_loader = importlib.util.module_from_spec(spec)
            sys.modules[name] = source_loader
            test.addCleanup(sys.modules.pop, name, None)
            spec.loader.exec_module(source_loader)
        self.session = source_loader.SourceSession(self.sources, "ssh_program_execution")
        test.addCleanup(self.close_source)
        self.owner = self.session.module
        self.transport = self.owner.transport
        self.probe = self.session.load("readiness_transport").PROBE_COMMAND
        direct = self.session.load("ssh_direct_nested_channel")
        selection = self.session.load("ssh_channel_selection")
        nested = self.session.load("readiness_nested_channel")
        with self.inert():
            old = direct.prepare(self.root, HOST, self.old)
            test.assertEqual("ready", old["state"], old)
            selected = selection.select_channel(self.root, HOST, self.old, old["receiptSha256"], direct=True)
            test.assertEqual("selected", selected["state"], selected)
            self.old_ended = True
            ended = direct.reconcile_original(self.root, HOST, self.old)
            test.assertEqual("ended", ended["state"], ended)
            new = direct.prepare(self.root, HOST, self.current)
            test.assertEqual("ready", new["state"], new)
            admitted = nested.admit(self.root, HOST, self.current, new["receiptSha256"])
            test.assertEqual("selected", admitted["state"], admitted)
        legacy = self.root / ".rag_index/ssh-channel-selection/hosts" / HOST / "current.json"
        active = self.root / ".rag_index/readiness-nested-channel" / HOST / "current.json"
        self.pins = {path: path.read_bytes() for path in
                     (legacy, legacy.parent / json.loads(legacy.read_bytes())["history"], active)}
        test.assertEqual(self.old, json.loads(self.pins[legacy.parent / json.loads(self.pins[legacy])["history"]])["metadata"]["correlationId"])
        test.assertEqual(self.current, json.loads(self.pins[active])["correlationId"])
        self.config = self.transport.load_config(self.root)
        self.target = {"kind": "ssh", "home": "/owned",
                       "bootId": prior["arch"]["boot"], "uid": prior["arch"]["uid"],
                       "principal": self.config.hosts[HOST].user}

    def copy_unfixed_owner(self):
        """Use the real owner import closure plus the stock direct-channel archive catalog."""
        canonical = SOURCE / "agent_tools"
        context = loader.SourceSession(canonical, "ssh_program_execution")
        try:
            for name in ("ssh_dispatch_admission", "ssh_channel_selection", "readiness_nested_channel"):
                context.load(name)
            automatic = context.load("ssh_automatic_program")
            for name, digest in (("private_config_custody.py", automatic._PRIVATE_CONFIG_SHA),
                                 ("ssh_privileged_program.py", automatic._PRIVILEGED_SHA)):
                context.held.read(str(canonical / name), digest)
            files = {Path(path).name: raw for path, (_, _, _, raw) in context.held.files.items()}
            context.guard()
        finally:
            context.close()
        for name in direct_channel.source_catalog(3):
            files.setdefault(name, (canonical / name).read_bytes())
        directory = self.root / "unfixed-source" / "agent_tools"
        directory.mkdir(mode=0o700, parents=True)
        files["ssh_program_execution.py"] = historical(
            self.test, "ssh_program_execution.py.source",
            "9855b31735ecce6535e362b1b2a50bf194c297dac8cb7ad81d3cc7bc6c01033a")
        for name, raw in files.items():
            path = directory / name
            path.write_bytes(raw)
            path.chmod(0o600)
        return directory

    def request(self):
        return {"operationId": str(uuid.uuid4()), "program": {
            "language": "python3", "source": "print('fixture program')",
            "args": ["inert argument"], "cwd": self.target["home"],
            "targetContext": dict(self.target),
        }}

    def operation(self, request):
        return self.owner._directory(self.root, request["operationId"])

    def close_source(self):
        self.session.close()
        self.test.assertTrue(self.session.closed)
        self.test.assertFalse(any(name.startswith(self.session.prefix + ".") for name in sys.modules))

    def reap(self):
        for child in self.children:
            if child.poll() is None:
                child.terminate()
            self.test.assertEqual(child.wait(timeout=5), child.poll())

    @contextmanager
    def inert(self):
        with mock.patch.object(subprocess, "Popen", side_effect=self.popen):
            yield

    def pipe(self, body, kwargs, *, stderr=b"", returncode=0):
        code = ("import sys;sys.stdin.buffer.read();"
                "sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]));"
                "sys.stderr.buffer.write(bytes.fromhex(sys.argv[2]));"
                "sys.exit(int(sys.argv[3]))")
        child = self.child_popen([sys.executable, "-I", "-B", "-c", code,
                                  json.dumps(body).encode().hex(), stderr.hex(), str(returncode)], **kwargs)
        self.children.append(child)
        return child

    def popen(self, argv, **kwargs):
        if argv[:4] == [sys.executable, "-I", "-B", "-c"] and "program_worker_shape" in argv[-1]:
            # The public owner records genuine spawn intent and an owned PID. The
            # saved code is run explicitly later under a fresh Context.
            self.worker_argv.append(argv)
            child = self.child_popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"], **kwargs)
            self.children.append(child)
            return child
        if Path(argv[0]).name != "ssh":
            if argv[0] in ("/bin/ps", "/usr/bin/ps") and any("pid=" in word or "lstart=" in word for word in argv[1:]):
                return self.child_popen(argv, **kwargs)
            self.test.fail(f"Unexpected executable in inert fixture: {argv[0]}")
        self.test.assertEqual(["-F", "/dev/null"], argv[1:3])
        self.test.assertEqual("none", argv[argv.index("-S") + 1])
        command = shlex.split(argv[-1])
        if len(command) >= 7 and command[5] in self.ready and command[6] in ("prepare", "status"):
            self.test.assertEqual(["python3", "-I", "-B", "-c"], command[:4])
            corr, action = command[5:7]
            self.channel_calls.append((corr, action))
            prior = self.ready[corr]
            if corr == self.old and self.old_ended:
                self.test.assertEqual("status", action)
                prior = {"state": "ended", "correlationId": corr, "prior": prior,
                         "gatewayBoot": prior["master"]["gatewayBoot"]}
            return self.pipe(prior, kwargs)
        self.test.assertEqual("ssh", Path(command[0]).name)
        self.test.assertEqual(f"/tmp/vpn-channel-{self.current}/m", command[command.index("-S") + 1])
        self.test.assertIn("ProxyCommand=false", command)
        payload = shlex.split(command[-1])
        if tuple(payload) == self.probe:
            self.probe_calls += 1
            return self.pipe({"boot": self.target["bootId"], "uid": self.target["uid"],
                              "principal": self.target["principal"], "home": self.target["home"],
                              "connection": self.probe_connection}, kwargs)
        self.test.assertEqual(["python3", "-I", "-B", "-c"], payload[:4])
        self.test.assertEqual("BoundInlineArgv", type(argv).__name__)
        self.dispatch_admissions.append(argv.dispatch_admission)
        call = ast.parse(payload[4], mode="eval").body
        self.test.assertEqual("exec", call.func.id)
        source = ast.literal_eval(call.args[0])
        if source.startswith("PROGRAM="):
            self.wire_calls.append(("observer", None))
            return self.pipe({"originalObserved": True}, kwargs, stderr=STDERR)
        header = source.splitlines()[0]
        self.test.assertTrue(header.startswith("PARAMETERS="))
        parameters = ast.literal_eval(header.removeprefix("PARAMETERS="))
        operation = parameters["operationId"]
        mode = parameters.get("mode", "prepare")
        self.wire_calls.append((mode, operation))
        if mode == "prepare":
            return self.pipe({
                "remoteRoot": f"/tmp/vpn-control-program-{self.target['uid']}-{operation}",
                "generation": [12, 34],
                "binding": {"target": "program-target", "machine": "inert-machine",
                            "boot": self.target["bootId"], "account": str(self.target["uid"])},
                "operationId": operation, "requestSha256": parameters["requestSha256"],
                "ownerSourceSha256": parameters["ownerSourceSha256"],
            }, kwargs)
        self.test.assertIn(mode, ("submit", "observe"))
        if mode == "submit":
            self.test.assertNotIn(operation, self.submitted)
            self.submitted[operation] = sha(parameters["programSource"].encode())
            if self.lost_submit:
                return self.pipe({}, kwargs, returncode=255)
        packet = parameters["packet"]
        remote_owner = {"pid": 2345, "birth": "inert-owned-birth"}
        terminal = {"operationId": operation, "binding": packet["binding"], "generation": packet["generation"],
                    "programSha256": self.submitted[operation], "owner": remote_owner, "exitCode": 0,
                    "streamsClosed": True}
        for name, raw in (("stdout", STDOUT), ("stderr", STDERR)):
            terminal[name] = {"overflow": False, "retainedBytes": len(raw), "totalBytes": len(raw), "sha256": sha(raw)}
        return self.pipe({"schemaVersion": 1, "operationId": operation,
                          "status": {"state": "terminal", "operationId": operation, "terminal": terminal,
                                     "owner": remote_owner, "binding": packet["binding"],
                                     "reason": "correlated_terminal", "replayAllowed": False},
                          "stdout": base64.b64encode(STDOUT).decode(), "stderr": base64.b64encode(STDERR).decode()}, kwargs)

    def count_prepares(self):
        return [corr for corr, action in self.channel_calls if action == "prepare"]

    def assert_original_routes(self):
        self.test.assertEqual([self.old, self.current], self.count_prepares())
        self.test.assertEqual(self.pins, {path: path.read_bytes() for path in self.pins})

    def run_bootstrap(self, argv):
        saved = {name: sys.modules.get(name) for name in ("_program_source_loader", "_program_worker_bootstrap")}
        try:
            Context().run(exec, compile(argv[-1], "<saved-program-worker>", "exec"), {"__name__": "__main__"})
        finally:
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module


def historical(test, name, digest):
    pin = json.loads((BEFORE / "provenance.json").read_bytes())["artifacts"][name]
    body = (BEFORE / name).read_bytes()
    test.assertEqual((digest, len(body)), (pin["sha256"], pin["bytes"]))
    test.assertEqual(digest, sha(body))
    return body


@contextmanager
def route_trace(public_errors=None):
    """Trace actual calls without modifying source-aware planner or provider code."""
    plans = []
    validations = []

    def observe(frame, event, value):
        if event == "exception" and frame.f_code.co_name in ("_ssh_workflow_impl", "start"):
            public_errors.append((frame.f_code.co_name, value[0].__name__, str(value[1])))
        elif event == "exception" and frame.f_code.co_name == "_route_sha":
            plans.append(("refused", value[0].__name__))
        elif event == "return" and isinstance(value, str) and frame.f_code.co_name == "_route_sha":
            variables = frame.f_locals
            admission = variables["transport"]._dispatch_binding(variables["config"], variables["host"])
            if admission is not None:
                plans.append(("bound", admission))
        elif event == "return" and frame.f_code.co_name == "revalidate":
            admission = frame.f_locals["self"]
            validations.append(admission)
        return observe

    def trace(frame, event, value):
        if event == "call":
            code = frame.f_code
            if ((code.co_name == "_route_sha" and code.co_filename.endswith("/ssh_automatic_program.py"))
                    or (code.co_name == "revalidate" and code.co_filename.endswith("/ssh_dispatch_admission.py"))
                    or (public_errors is not None and (code.co_name == "_ssh_workflow_impl"
                         or (code.co_name == "start" and code.co_filename.endswith("/ssh_program_execution.py"))))):
                frame.f_trace_lines = False
                return observe
        return None

    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        yield plans, validations
    finally:
        sys.settrace(previous)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX program source custody")
class QualifiedNestedProgramAdmissionTests(unittest.TestCase):
    def assert_admission(self, peer, request, admission):
        self.assertIsNotNone(admission)
        self.assertEqual((peer.root, HOST, request["operationId"]),
                         (admission.root, admission.host, admission.operation_identity))
        binding, connection = admission.context.adapter._qualified_route
        self.assertEqual(peer.current, dict(binding.metadata)["correlationId"])
        self.assertEqual(admission.ready.connection, connection)
        self.assertEqual(peer.target["bootId"], admission.ready.boot)
        self.assertEqual(f"{peer.target['uid']}:{peer.target['principal']}", admission.ready.account)
        self.assertTrue(admission.closed)

    def test_public_before_refuses_and_current_reuses_one_admission_through_start(self):
        from agent_tools import mcp_server as server

        peer = QualifiedPeer(self)
        request = peer.request()
        raw = historical(self, "mcp_ssh_workflow_impl.source", "ec602e109bcd805f95d833ada91643935f37a0e44174ad13867cf213ffa525d7")
        # The original public call supplied this bound explicitly.
        timeout_seconds = 60
        namespace = {**vars(server), "REPO_ROOT": peer.root}
        exec(compile(raw, str(BEFORE / "mcp_ssh_workflow_impl.source"), "exec", dont_inherit=True), namespace)
        with peer.inert(), mock.patch.object(server, "REPO_ROOT", peer.root):
            with mock.patch.object(server, "_ssh_workflow_impl", namespace["_ssh_workflow_impl"]):
                public_errors = []
                with route_trace(public_errors) as (plans, _):
                    before = server.ssh_workflow("program-start", HOST, timeout_seconds, transfer=request)
            self.assertIn(("refused", "SelectionUnknown"), plans, (before, public_errors))
            self.assertEqual(("refused", "program_admission_unavailable", False),
                             (before["state"], before["reason"], before["replayAllowed"]))
            self.assertFalse(peer.operation(request).exists())
            self.assertEqual([], peer.worker_argv)

            public_errors = []
            started = time.monotonic()
            with route_trace(public_errors) as (plans, validations):
                current = server.ssh_workflow("program-start", HOST, timeout_seconds, transfer=request)
            self.assertIn(current["state"], {"running", "pending"}, (current, public_errors, len(peer.worker_argv)))
            self.assertFalse(current["replayAllowed"])
            admissions = [admission for kind, admission in plans if kind == "bound"]
            self.assertGreaterEqual(len(admissions), 2)
            self.assertTrue(all(item is admissions[0] for item in admissions))
            self.assertGreaterEqual(sum(item is admissions[0] for item in validations), 2)
            self.assert_admission(peer, request, admissions[0])
            self.assertLessEqual(started + timeout_seconds, admissions[0].context.deadline)
            self.assertLessEqual(admissions[0].context.deadline, time.monotonic() + timeout_seconds)
            self.assertEqual(1, len(peer.worker_argv))
            intent = peer.operation(request) / "intent.json"
            raw_intent = intent.read_bytes()
            self.assertEqual(1, json.loads(raw_intent)["durableProtocol"])

            probes = peer.probe_calls
            repeat = server.ssh_workflow("program-start", HOST, timeout_seconds, transfer=request)
            self.assertIn(repeat["state"], {"running", "pending"}, repeat)
            self.assertFalse(repeat["replayAllowed"])
            provisional = peer.request()
            peer.owner._directory(peer.root, provisional["operationId"], create=True)
            held = server.ssh_workflow("program-start", HOST, timeout_seconds, transfer=provisional)
            self.assertEqual("original_initialization_in_progress", held["reason"])
            self.assertFalse(held["replayAllowed"])
            self.assertEqual(probes, peer.probe_calls)
            self.assertEqual(raw_intent, intent.read_bytes())
        self.assertEqual(1, len(peer.worker_argv))
        self.assertEqual([], peer.wire_calls)
        peer.assert_original_routes()

    def test_detached_before_refuses_and_current_closes_original_after_lost_submit(self):
        for before in (True, False):
            with self.subTest(before=before):
                peer = QualifiedPeer(self, before=before)
                request = peer.request()
                operation = request["operationId"]
                directory = peer.operation(request)
                with peer.inert(), peer.transport.admitted_transport(peer.root, HOST, operation) as parent:
                    peer.owner.start(peer.root, HOST, request, source_context=peer.session)
                    self.assertEqual(1, len(peer.worker_argv))
                    peer.lost_submit = True
                    with route_trace() as (plans, validations):
                        if before:
                            with self.assertRaises(ValueError) as refusal:
                                peer.run_bootstrap(peer.worker_argv[0])
                            self.assertEqual("SelectionUnknown", type(refusal.exception).__name__)
                        else:
                            peer.run_bootstrap(peer.worker_argv[0])
                    self.assertFalse(parent.closed)
                if before:
                    self.assertIn(("refused", "SelectionUnknown"), plans)
                    self.assertFalse((directory / "execution-intent.json").exists())
                    self.assertEqual([], peer.wire_calls)
                else:
                    self.assertTrue((directory / "execution-intent.json").is_file())
                    admissions = [admission for kind, admission in plans if kind == "bound"]
                    self.assertEqual(4, len({id(admission) for admission in admissions}))
                    self.assertEqual(3, len({id(admission) for admission in peer.dispatch_admissions}))
                    self.assertTrue(all(any(admission is planned for planned in admissions)
                                        for admission in peer.dispatch_admissions))
                    for admission in admissions:
                        self.assertIsNot(parent, admission)
                        self.assertTrue(any(admission is item for item in validations))
                        self.assert_admission(peer, request, admission)
                    self.assertEqual([("prepare", operation), ("submit", operation), ("observe", operation)], peer.wire_calls)
                    terminal = directory / "terminal.json"
                    result = json.loads(terminal.read_bytes())
                    self.assertEqual(("terminal", 0, False),
                                     (result["state"], result.get("exitCode"), result["replayAllowed"]), result)
                    self.assertEqual({"stdout": True, "stderr": True}, result["capture"]["eof"])
                    self.assertEqual(STDOUT, (directory / "stdout.private").read_bytes())
                    self.assertEqual(STDERR, (directory / "stderr.private").read_bytes())
                    closed = json.loads((directory / "owner-closed.json").read_bytes())
                    self.assertEqual(sha(terminal.read_bytes()), closed["terminalSha256"])
                peer.assert_original_routes()

    def test_observer_before_fails_at_planner_and_current_holds_original_to_eof(self):
        for before in (True, False):
            with self.subTest(before=before):
                peer = QualifiedPeer(self, before=before)
                request = peer.request()
                directory = peer.owner._directory(peer.root, request["operationId"], create=True)

                def observe():
                    with peer.owner._holding() as held:
                        return peer.owner._remote_json(
                            peer.config, HOST, lambda: peer.owner.remote.command(request["program"]),
                            directory, 0, peer.session, held)

                with peer.inert(), route_trace() as (plans, validations):
                    if before:
                        with self.assertRaises(ValueError) as refusal:
                            Context().run(observe)
                        self.assertEqual("SelectionUnknown", type(refusal.exception).__name__)
                    else:
                        value, capture = Context().run(observe)
                        self.assertEqual({"originalObserved": True}, value)
                        self.assertEqual({"stdout": True, "stderr": True}, capture["eof"])
                attempt = directory / "remote-attempt-00000000"
                self.assertFalse((attempt / "file-fallback-intent.json").exists())
                if before:
                    self.assertIn(("refused", "SelectionUnknown"), plans)
                    self.assertFalse((attempt / "child.json").exists())
                    self.assertEqual([], peer.wire_calls)
                else:
                    [admission] = peer.dispatch_admissions
                    self.assertTrue(any(kind == "bound" and candidate is admission for kind, candidate in plans))
                    self.assert_admission(peer, request, admission)
                    self.assertGreaterEqual(sum(item is admission for item in validations), 2)
                    child = json.loads((attempt / "child.json").read_bytes())
                    self.assertEqual(request["operationId"], child["operationId"])
                    self.assertEqual(STDERR, (attempt / "stderr.private").read_bytes())
                    self.assertEqual([("observer", None)], peer.wire_calls)

                    def drift_route():
                        peer.probe_connection = "192.0.2.1 1001 192.0.2.2 22"
                        return peer.owner.remote.command(request["program"])

                    with peer.inert(), peer.owner._holding() as held, self.assertRaisesRegex(
                            peer.owner._RemoteObservationFailed, "^program_remote_connection_generation_changed$"):
                        Context().run(peer.owner._remote_json, peer.config, HOST, drift_route,
                                      directory, 1, peer.session, held)
                    refused = directory / "remote-attempt-00000001"
                    self.assertFalse((refused / "child.json").exists())
                    self.assertFalse((refused / "file-fallback-intent.json").exists())
                    self.assertEqual([("observer", None)], peer.wire_calls)
                peer.assert_original_routes()

    def test_current_does_not_inherit_foreign_admission_or_dispatch_after_source_refusal(self):
        peer = QualifiedPeer(self)
        request = peer.request()
        foreign = str(uuid.uuid4())
        with peer.inert(), route_trace() as (plans, _):
            denied = peer.owner.admit_start(peer.root, HOST, request)
            self.assertFalse(denied["ok"])
            self.assertIn(("refused", "SelectionUnknown"), plans)
            with peer.transport.admitted_transport(peer.root, HOST, foreign):
                with self.assertRaisesRegex(ValueError, "^program_transport_admission_mismatch$"):
                    peer.owner.start(peer.root, HOST, request, source_context=peer.session)
            self.assertFalse(peer.operation(request).exists())

            directory = peer.owner._directory(peer.root, request["operationId"], create=True)
            # A real SourceSession guard refuses the replacement of a held
            # fixture helper. The command callback is the controlled race point.
            source = peer.root / "held-source.py"
            source.write_bytes(b"# held bytes\n")
            source.chmod(0o600)
            peer.session.held.read(str(source), sha(source.read_bytes()))

            def change_source():
                replacement = source.with_suffix(".replacement")
                replacement.write_bytes(source.read_bytes())
                replacement.chmod(0o600)
                os.replace(replacement, source)
                return peer.owner.remote.command(request["program"])

            with peer.owner._holding() as held, self.assertRaises(ValueError):
                peer.owner._remote_json(peer.config, HOST, change_source, directory, 0, peer.session, held)
        attempt = directory / "remote-attempt-00000000"
        self.assertFalse((attempt / "child.json").exists())
        self.assertFalse((attempt / "file-fallback-intent.json").exists())
        self.assertEqual([], peer.wire_calls)
        self.assertEqual([], peer.worker_argv)
        peer.assert_original_routes()

    def test_observer_refuses_plain_or_foreign_carrier_before_capture(self):
        peer = QualifiedPeer(self)
        request = peer.request()
        operation = request["operationId"]
        directory = peer.owner._directory(peer.root, operation, create=True)
        command = peer.owner.remote.command(request["program"])
        build = peer.transport.build_ssh_argv
        captures = []
        with peer.inert(), watch_capture(peer, captures.append):
            with peer.transport.admitted_transport(peer.root, HOST, operation) as foreign:
                foreign_carrier = build(peer.config, HOST, 15, command)
                with peer.transport.admitted_transport(peer.root, HOST, operation) as active:
                    self.assertIs(foreign_carrier.dispatch_admission, foreign)
                    self.assertIsNot(active, foreign)
                    for ordinal, wrong in enumerate((None, foreign_carrier)):
                        with self.subTest(carrier="plain" if wrong is None else "foreign"):
                            def replace_carrier(config, host, timeout, actual):
                                carrier = build(config, host, timeout, actual)
                                if actual != command:
                                    return carrier
                                self.assertIs(carrier.dispatch_admission, active)
                                self.assertIs(type(carrier), peer.transport.BoundInlineArgv)
                                if wrong is None:
                                    return list(carrier)
                                self.assertEqual(tuple(carrier), tuple(wrong))
                                self.assertFalse(foreign.closed)
                                return wrong

                            with (mock.patch.object(peer.transport, "build_ssh_argv", new=replace_carrier),
                                  peer.owner._holding() as held,
                                  self.assertRaisesRegex(ValueError, "^program_transport_admission_mismatch$")):
                                peer.owner._remote_json(peer.config, HOST, lambda: command,
                                                        directory, ordinal, peer.session, held)
                            self.assertFalse(active.closed)
                            self.assertEqual((), active.extra_guards)
                            attempt = directory / f"remote-attempt-{ordinal:08d}"
                            self.assertFalse((attempt / "child.json").exists())
                            self.assertFalse((attempt / "file-fallback-intent.json").exists())
                self.assert_admission(peer, request, active)
            self.assert_admission(peer, request, foreign)
        self.assertEqual([], captures)
        self.assertEqual([], peer.wire_calls)
        peer.assert_original_routes()

    def test_owner_held_swap_during_dispatch_probe_refuses_before_child(self):
        for before in (True, False):
            with self.subTest(before=before):
                peer = QualifiedPeer(self, before=before)
                request = peer.request()
                operation = request["operationId"]
                directory = peer.owner._directory(peer.root, operation, create=True)
                command = peer.owner.remote.command(request["program"])
                captures = []
                swaps = []

                def peer_with_swap(argv, **kwargs):
                    probes = peer.probe_calls
                    child = peer.popen(argv, **kwargs)
                    if captures and not swaps and peer.probe_calls > probes:
                        swapped()
                        swaps.append(peer.probe_calls)
                    return child

                with (mock.patch.object(subprocess, "Popen", new=peer_with_swap),
                      peer.transport.admitted_transport(peer.root, HOST, operation) as admission,
                      watch_capture(peer, captures.append), peer.owner._holding() as held):
                    swapped = held_leaf_swap(peer, held)
                    with self.assertRaisesRegex(ValueError, "^Final file FD/name generation drift$"):
                        peer.owner._remote_json(peer.config, HOST, lambda: command, directory,
                                                0, peer.session, held)
                    self.assertFalse(admission.closed)
                    self.assertEqual((), admission.extra_guards)
                self.assert_admission(peer, request, admission)
                [carrier] = captures
                self.assertIs(carrier.dispatch_admission, admission)
                self.assertEqual(1, len(swaps))
                attempt = directory / "remote-attempt-00000000"
                self.assertEqual(before, (attempt / "child.json").exists())
                self.assertEqual(before, (attempt / "capture.json").exists())
                self.assertEqual([("observer", None)] if before else [], peer.wire_calls)
                self.assertFalse((attempt / "file-fallback-intent.json").exists())
                peer.assert_original_routes()

    def test_kernel_e2big_saved_carrier_keeps_same_admission_and_final_guard(self):
        arg_max = os.sysconf("SC_ARG_MAX")
        if not 65536 <= arg_max <= 16 * 1024 * 1024:
            self.skipTest("finite native ARG_MAX unavailable")
        peer = QualifiedPeer(self)
        request = peer.request()
        operation = request["operationId"]
        directory = peer.owner._directory(peer.root, operation, create=True)
        command = peer.owner.remote.command(request["program"])
        captures = []
        swaps = []
        kernel_refusals = []

        def capture_carrier(argv):
            captures.append((argv, argv.dispatch_admission.extra_guards))

        def peer_with_e2big(argv, **kwargs):
            if len(captures) == 1 and argv is captures[0][0]:
                # Keep the attempted SSH arguments, but use an inert local
                # executable even if the kernel unexpectedly accepts them.
                local = [sys.executable, "-I", "-B", "-c", "raise SystemExit(93)", *argv[1:]]
                environment = {**os.environ, "VC_TEST_E2BIG_PADDING": "x" * (arg_max + 1)}
                try:
                    child = peer.child_popen(local, **{**kwargs, "env": environment})
                except OSError as error:
                    self.assertEqual(errno.E2BIG, error.errno)
                    kernel_refusals.append(error.errno)
                    raise
                peer.children.append(child)
                self.fail("kernel accepted the over-limit inert exec")
            probes = peer.probe_calls
            child = peer.popen(argv, **kwargs)
            if len(captures) == 2 and not swaps and peer.probe_calls > probes:
                swapped()
                swaps.append(peer.probe_calls)
            return child

        with (mock.patch.object(subprocess, "Popen", new=peer_with_e2big),
              peer.transport.admitted_transport(peer.root, HOST, operation) as admission,
              watch_capture(peer, capture_carrier), peer.owner._holding() as held):
            swapped = held_leaf_swap(peer, held)
            with self.assertRaisesRegex(ValueError, "^Final file FD/name generation drift$"):
                peer.owner._remote_json(peer.config, HOST, lambda: command, directory, 0, peer.session, held)
            self.assertFalse(admission.closed)
            self.assertEqual((), admission.extra_guards)
        self.assert_admission(peer, request, admission)
        self.assertEqual([errno.E2BIG], kernel_refusals)
        self.assertEqual(1, len(swaps))
        (inline, initial_guards), (saved, saved_guards) = captures
        self.assertIs(type(inline), peer.transport.BoundInlineArgv)
        self.assertIs(type(saved), peer.owner.automatic_program.PlannedArgv)
        self.assertIs(inline.dispatch_admission, admission)
        self.assertIs(saved.dispatch_admission, admission)
        self.assertEqual(1, len(initial_guards))
        self.assertIs(initial_guards, saved_guards)
        self.assertEqual(tuple(inline), saved.original_argv)
        self.assertEqual(tuple(command), saved.command)

        attempt = directory / "remote-attempt-00000000"
        refusal = json.loads((attempt / "prelaunch-refusal.json").read_bytes())
        self.assertEqual((operation, 0, errno.E2BIG, False, False, False),
                         tuple(refusal[key] for key in ("operationId", "attempt", "errno", "childCreated",
                                                       "programStarted", "replayAllowed")))
        fallback = json.loads((attempt / "file-fallback-intent.json").read_bytes())
        self.assertEqual((operation, 1, sha(peer.owner._json(refusal)), saved.correlation, False),
                         tuple(fallback[key] for key in ("operationId", "attempt", "refusalSha256",
                                                        "correlationId", "replayAllowed")))
        self.assertEqual(peer.transport.argv_sha256(inline), refusal["argvSha256"])
        self.assertEqual(refusal["argvSha256"], fallback["argvSha256"])
        self.assertFalse((attempt / "child.json").exists())
        self.assertFalse((peer.root / ".rag_index/ssh-automatic-program" / saved.correlation).exists())
        self.assertEqual([], peer.wire_calls)
        peer.assert_original_routes()


@contextmanager
def watch_capture(peer, visit):
    start = peer.owner._Capture.start

    def record(capture, argv):
        visit(argv)
        return start(capture, argv)

    with mock.patch.object(peer.owner._Capture, "start", new=record):
        yield


def held_leaf_swap(peer, held):
    source = peer.root / "owner-held.json"
    raw = b'{"original":true}\n'
    source.write_bytes(raw)
    source.chmod(0o600)
    held.read(str(source), sha(raw))
    replacement = source.with_suffix(".replacement")
    replacement.write_bytes(raw)
    replacement.chmod(0o600)
    return lambda: os.replace(replacement, source)


@unittest.skipUnless(os.name == "posix", "POSIX saved receiver and generated remote owner")
class SavedProgramReturnedReplyTests(unittest.TestCase):
    def test_saved_reply_survives_a_changed_route_after_complete_eof(self):
        with self.assertRaisesRegex(ValueError, "^program_remote_connection_generation_changed$"):
            self.exercise_returned_reply("route", before=True)
        value, metadata = self.exercise_returned_reply("route")
        self.assertEqual({"originalReturned": True, "sequence": 7}, value)
        self.assertEqual(("saved-file", True, 0),
                         (metadata["effectiveTransport"], metadata["complete"], metadata["returnCode"]))

    def test_changed_route_cannot_bypass_saved_reply_custody(self):
        for mode, error_type, message in (
            ("missing-eof", ValueError, "program_remote_connection_generation_changed"),
            ("held-source", ValueError, "Final file FD/name generation drift"),
            ("invalid-connection", ValueError, "connection_outcome_unknown"),
        ):
            with self.subTest(mode=mode), self.assertRaisesRegex(error_type, f"^{message}$"):
                self.exercise_returned_reply(mode)

    def exercise_returned_reply(self, mode, *, before=False):
        # This stock local Unix-domain peer runs the real saved receiver, loader,
        # carrier and pipe collection. Change only one declared probe fact.
        fixture = durable_programs.DurableProgramExecutionTests("runTest")
        self.addCleanup(fixture.doCleanups)
        endpoint = Path(__file__).parent / "fixtures/program_readiness/remote_endpoint.source"
        popen = subprocess.Popen
        markers = []

        def start_owned_endpoint(argv, *args, **kwargs):
            if len(argv) == 4 and argv[:3] == [sys.executable, "-B", str(endpoint)]:
                marker = fixture.root / "returned-peer-connection"
                raw = endpoint.read_bytes()
                original = b"'SSH_CONNECTION':'192.0.2.1 12345 192.0.2.2 22'"
                self.assertEqual(1, raw.count(original))
                declared_connection = (
                    f"'SSH_CONNECTION':(os.fsdecode(open({str(marker)!r}, 'rb').read()) if os.path.exists({str(marker)!r})"
                    " else '192.0.2.1 12345 192.0.2.2 22')"
                ).encode()
                edited = fixture.root / "returned-peer-endpoint.source"
                with edited.open("xb") as stream:
                    stream.write(raw.replace(original, declared_connection))
                argv = [*argv[:2], str(edited), argv[3]]
                markers.append(marker)
            return popen(argv, *args, **kwargs)

        with mock.patch.object(subprocess, "Popen", new=start_owned_endpoint):
            fixture.setUp()
        [marker] = markers
        source = fixture.qualified_source / "agent_tools"
        path = source / "ssh_program_execution.py"
        if before:
            raw = path.read_bytes()
            function = next(node for node in ast.parse(raw).body
                            if isinstance(node, ast.FunctionDef) and node.name == "_remote_json")
            lines = raw.splitlines(keepends=True)
            old = historical(self, "remote_json-returned.before.source",
                             "ea99051527fca5aa0de700ecaef5b48671daee313d65d6747bca46930a6c2139")
            recreated = b"".join(lines[:function.lineno - 1]) + old + b"".join(lines[function.end_lineno:])
            path.write_bytes(recreated)
        session = loader.SourceSession(source, "ssh_program_execution")
        self.addCleanup(session.close)
        owner = session.module
        host = "explicit-peer"
        config = owner.transport.load_config(fixture.root)
        directory = owner._directory(fixture.root, fixture.operation, create=True)
        attempt = directory / "remote-attempt-00000000"
        executions = fixture.root / "original-executions"
        body = b'{"originalReturned":true,"sequence":7}\n'
        program = (
            "# " + "r" * 66000 + "\nfrom pathlib import Path\nimport sys\n"
            f"with Path({str(executions)!r}).open('a') as out: out.write('once\\n')\n"
            f"sys.stdout.buffer.write({body!r})\nsys.stderr.buffer.write({STDERR!r})\n"
        )
        command = owner.remote.command(fixture.request(program)["program"])
        captures = []
        original_start = owner._Capture.start
        original_finish = owner._Capture.finish_naturally

        def start(capture, carrier):
            self.assertIs(type(carrier), owner.automatic_program.PlannedArgv)
            self.assertEqual(fixture.operation, carrier.dispatch_admission.operation_identity)
            self.assertFalse(carrier.dispatch_admission.closed)
            captures.append(carrier)
            return original_start(capture, carrier)

        def finish(capture):
            snapshot = capture.snapshot()
            self.assertEqual((True, 0, {"stdout": True, "stderr": True}),
                             (snapshot["complete"], snapshot["returnCode"], snapshot["eof"]))
            self.assertEqual((body, STDERR, "once\n"), ((attempt / "stdout.private").read_bytes(),
                             (attempt / "stderr.private").read_bytes(), executions.read_text()))
            self.assertFalse(marker.exists())
            marker.write_text("invalid" if mode == "invalid-connection" else "192.0.2.1 12346 192.0.2.2 22")
            if mode == "held-source":
                swap_held()
            try:
                return original_finish(capture)
            except owner.transport._ReturnedReadinessChanged:
                if mode == "missing-eof":
                    # The real saved process already returned. An incomplete
                    # owner-side projection must still disqualify the reply.
                    capture.eof["stderr"] = False
                raise

        try:
            with (mock.patch.object(owner._Capture, "start", new=start),
                  mock.patch.object(owner._Capture, "finish_naturally", new=finish),
                  owner._holding() as held):
                swap_held = held_leaf_swap(fixture, held)
                return owner._remote_json(config, host, lambda: command, directory, 0, session, held)
        finally:
            self.assertTrue(marker.is_file(), "the original saved process must return before the peer changes")
            [carrier] = captures
            self.assertTrue(carrier.dispatch_admission.closed)
            self.assertIsNone(owner.transport._dispatch_binding(config, host))
            session.guard()
            self.assertEqual([attempt], list(directory.glob("remote-attempt-*")))
            self.assertEqual("once\n", executions.read_text())
            self.assertEqual(body, (attempt / "stdout.private").read_bytes())
            self.assertEqual(STDERR, (attempt / "stderr.private").read_bytes())
            self.assertEqual(fixture.operation, json.loads((attempt / "child.json").read_bytes())["operationId"])
            saved = fixture.root / ".rag_index/ssh-automatic-program" / carrier.correlation
            self.assertTrue((saved / "staged.json").is_file())
            self.assertTrue((saved / "execution-intent.json").is_file())
            changed = json.loads((saved / "returned-readiness-changed.json").read_bytes())
            reason = "connection_outcome_unknown" if mode == "invalid-connection" else "prepared_context_stale"
            self.assertEqual({"reason": reason, "replayAllowed": False}, changed)
            accepted = attempt / "returned-readiness.json"
            if not before and mode == "route":
                self.assertEqual({"operationId": fixture.operation, **changed}, json.loads(accepted.read_bytes()))
                self.assertTrue((attempt / "capture.json").is_file())
            else:
                self.assertFalse(accepted.exists())
                self.assertFalse((attempt / "capture.json").exists())
