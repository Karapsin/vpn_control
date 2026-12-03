"""Causal tests for three private Windows S4 caller failures.

Only authenticated caller spans execute. Git publication and the child pthread
ABI have inert peers. The stock archive writer, custody checks and decoder use
owned temporary files. No guest, transport, product or credential is opened.
"""
import ast
import base64
import ctypes
from functools import cache
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as windows
from agent_tools import windows_scenario_host_job as stock
from agent_tools.tests import red_gate

FIXTURES = Path(__file__).parent / "fixtures/windows_s4_update_callers"
MANIFEST_SHA256 = "c9788a54816db340e1446cabea06e31612f340efda665c3c37e8af6e836109f3"
AUTHORIZED_HEAD = "7e54eb45a4e8c01b60c52f84d4da03b91a84a18c"
ORIGINAL_CONTEXT = "10000000-0000-4000-8000-000000000001"
PREVIOUS_BRIDGE = "10000000-0000-4000-8000-000000000002"
CENSUS = "10000000-0000-4000-8000-000000000003"
ARCHIVE_DENIAL = "previous_bridge_refused_before_any_guest_intent_and_context_is_stock_archived"
PLAN_INSTALLER = "sha256-" + windows.planner.PYTHON_INSTALLER_SHA256
BUNDLE_DIGEST = "a" * 64
BUNDLE_LOCATION = "location-" + "b" * 64
BEFORE_CONTROL = "VPN_CONTROL_S4_CALLER_BEFORE"

OPAQUE_REQUEST_FIELDS = (
    "epochAdmission",
    "referenceFacts",
    "currentInstallReports",
    "protectedPredecessor",
    "originalStartRequest",
    "originalOwnership",
    "uacAction",
)


@cache
def _manifest():
    raw = (FIXTURES / "provenance.json").read_bytes()
    if sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError("caller_span_manifest_digest")
    return json.loads(raw)["files"]


def _tree(name):
    path = FIXTURES / name
    entry = _manifest()[name]
    if path.is_symlink():
        raise ValueError("caller_span_symlink")
    raw = path.read_bytes()
    if len(raw) != entry["bytes"] or sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError("caller_span_digest")
    return ast.parse(raw, filename=str(path))


def _run(name, scope):
    exec(compile(_tree(name), str(FIXTURES / name), "exec"), scope)


def _entry_scope(argv, publication=None):
    if publication is None:
        publication = AUTHORIZED_HEAD + " refs/heads/dev\n"
    calls = []

    def git(*args):
        calls.append(args)
        if args[:4] != ("ls-remote", "--heads", "origin", "refs/heads/dev") or len(args) != 5:
            raise AssertionError("unexpected publication query")
        return SimpleNamespace(stdout=publication.encode())

    return {"sys": SimpleNamespace(argv=argv), "git": git, "re": re}, calls


def _json_bytes(value):
    return json.dumps(value, sort_keys=True).encode()


def _setup_request(root, *, request_mode="--python", installer=PLAN_INSTALLER):
    path = root / "request.json"
    plan = {
        "scenarioId": "windows-python-install",
        "host": "archlinux",
        "environment": "inert-windows",
        "bundleHash": BUNDLE_DIGEST,
        "artifactIds": {"bundleManifest": "sha256-" + BUNDLE_DIGEST, "pythonInstaller": installer},
        "correlationId": CENSUS,
        "bundleManifestLocationId": BUNDLE_LOCATION,
    }
    raw = _json_bytes({
        "schemaVersion": 1,
        "sourceSha": AUTHORIZED_HEAD,
        "mode": request_mode,
        "plan": plan,
        **dict.fromkeys(OPAQUE_REQUEST_FIELDS),
    })
    path.write_bytes(raw)
    return path, sha256(raw).hexdigest()


def _setup_plan(scope, root):
    saved = []

    def hold(path, digest):
        raw = Path(path).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise ValueError("request_fixture_digest")
        return raw

    def installer_registry(owned_root, artifact_id, reason):
        if owned_root != root or reason != "windows_scenario_package":
            raise AssertionError("unexpected artifact lookup")
        # This is the registry response boundary. Stock validates its exact
        # metadata and the caller still checks the original requested ID.
        return {
            "platform": "windows",
            "artifactKind": windows.PACKAGE_KINDS["pythonInstaller"],
            "sha256": artifact_id.removeprefix("sha256-"),
            "size": windows.planner.PYTHON_INSTALLER_BYTES,
        }, root / "inert-python-installer.exe"

    scope.update(
        Path=Path, base=root, root=root, machine="inert-windows", held=hold, json=json,
        save=lambda name, raw: saved.append((name, sha256(raw).hexdigest())),
        BUNDLE_SHA=BUNDLE_DIGEST, BUNDLE_ARTIFACT="sha256-" + BUNDLE_DIGEST,
        BUNDLE_LOCATION=BUNDLE_LOCATION, execution=execution, windows=windows,
    )
    with patch.object(windows, "_verified_artifact", side_effect=installer_registry) as registry:
        _run("setup-plan.source", scope)
    return saved, registry.call_count


class _ContextChild:
    """Exercise the exact child entry and QoS admission against an inert pthread ABI."""

    def __init__(self, ambient_class=9, *, set_result=0, get_result=0):
        self.qos_class = ambient_class
        self.set_result = set_result
        self.get_result = get_result
        self.calls = []
        self.records = []
        self.admitted_args = []
        self.child = Path("inert-context.py")
        self.request = Path("inert-request.json")
        self.request_sha = "c" * 64
        self.context_args = [str(self.child), AUTHORIZED_HEAD, "--context", str(self.request), self.request_sha]
        libc = SimpleNamespace(
            pthread_self=lambda: 1,
            pthread_set_qos_class_self_np=lambda quality, priority: self._set_qos(quality, priority),
            pthread_get_qos_class_np=lambda thread, quality, priority: self._get_qos(thread, quality, priority),
        )
        self.ctypes = SimpleNamespace(
            CDLL=lambda target: libc if target is None else self._unexpected_library(),
            c_uint=ctypes.c_uint, c_int=ctypes.c_int, c_void_p=ctypes.c_void_p,
            POINTER=ctypes.POINTER, byref=ctypes.byref,
        )

    @staticmethod
    def _unexpected_library():
        raise AssertionError("unexpected pthread library")

    def _set_qos(self, quality, priority):
        self.calls.append(("set", quality, priority))
        if self.set_result == 0:
            self.qos_class = quality
        return self.set_result

    def _get_qos(self, thread, quality, priority):
        self.calls.append(("get", thread))
        ctypes.cast(quality, ctypes.POINTER(ctypes.c_uint)).contents.value = self.qos_class
        ctypes.cast(priority, ctypes.POINTER(ctypes.c_int)).contents.value = 0
        return self.get_result

    def _admission(self, argv):
        if argv != self.context_args:
            raise AssertionError("context child arguments changed")
        _run("context-qos-admission.source", {
            "ctypes": self.ctypes,
            "save": lambda name, value: self.records.append((name, value)),
        })
        self.admitted_args.append(argv)

    def _invoke(self, name, argv):
        if name != "context":
            raise AssertionError("unexpected launch selector")
        self._dispatch(argv)
        return 0

    def _popen(self, argv, *, cwd, stdout, stderr):
        if (cwd, stdout, stderr) != (Path("."), None, None):
            raise AssertionError("unexpected launch boundary")
        self._dispatch(argv)
        return SimpleNamespace()

    def _dispatch(self, argv):
        if argv[:3] != [str(Path(".agent_venv/bin/python")), "-I", "-B"]:
            raise AssertionError("unexpected Python child command")
        if argv[3] != "-c":
            self._admission(argv[3:])
            return

        sys_peer = SimpleNamespace(argv=["-c", *argv[5:]])

        def run_path(path, *, run_name):
            if path != str(self.child) or run_name != "__main__":
                raise AssertionError("unexpected runpy child path")
            self._admission(sys_peer.argv)

        peers = {"ctypes": self.ctypes, "sys": sys_peer, "runpy": SimpleNamespace(run_path=run_path)}

        def import_peer(name, *args, **kwargs):
            return peers[name]

        exec(compile(argv[4], "<authenticated-child-entry>", "exec"),
             {"__builtins__": {"__import__": import_peer, "SystemExit": SystemExit}})

    def launch(self, variant):
        _run(f"context-qos.{variant}.source", {
            "invoke": self._invoke, "subprocess": SimpleNamespace(Popen=self._popen),
            "python": Path(".agent_venv/bin/python"), "root": Path("."),
            "caller": self.child, "request": self.request, "source": AUTHORIZED_HEAD,
            "request_sha": self.request_sha, "sha": lambda path: self.request_sha,
            "out": None, "err": None,
        })


def _record(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(_json_bytes(value))


def _family(operation, label):
    return "direct-guest-" + str(uuid.uuid5(uuid.UUID(operation), label))


class _ContextArchive:
    """The stock archive moves an actual owned journal family before the caller reads it."""

    def __init__(self, root, *, foreign_actor=False):
        self.root = root / "vm-root"
        self.root.mkdir()
        original = root / ORIGINAL_CONTEXT
        original.mkdir()
        _record(original / "job-exit.json", {"operationId": ORIGINAL_CONTEXT, "exitCode": 0})
        self.expected = {
            "operationId": CENSUS, "deploymentId": "inert-windows", "hostBoot": "inert-boot",
            "vmRoot": str(self.root), "originalContext": ORIGINAL_CONTEXT,
            "originalData": str(original), "session": "2:300",
            "nativeContext": {
                "hardwareUuid": "inert-hardware", "machineGuid": "inert-guid", "bootFileTimeUtc": 1,
                "bootIdentifier": "inert-session-boot", "profileRoot": r"C:\Users\Inert",
                "ordinarySid": "S-1-5-21-11-22-33-1001", "ordinarySessionId": 2,
            },
        }
        self.plan = {
            "operationId": CENSUS, "machine": "inert-windows", "scenarioId": "windows-ordinary-qualification",
            "stopAfter": "context", "packages": {}, "product": None, "dataDirectory": str(root / CENSUS),
        }
        native = self.expected["nativeContext"]
        stored = {
            **native, "machineGuid": native["machineGuid"].upper(),
            "sessionFacts": {
                "expectedSid": native["ordinarySid"],
                "tokenSid": "S-1-5-21-11-22-33-1002" if foreign_actor else native["ordinarySid"],
                "console": 2, "session": {"Logon": 300},
            },
            "systemToken": ["S-1-5-18", "0"],
        }
        stem = _family(ORIGINAL_CONTEXT, "context")
        self.live = self.root / (stem + ".terminal.json")
        archive = self.root / stock.VM_ROOT_ARCHIVE
        self.archived = archive / ORIGINAL_CONTEXT / self.live.name
        # The real mover verifies the name and closed family before renaming.
        _record(self.root / (stem + ".intent.json"), {"operationId": ORIGINAL_CONTEXT, "label": "context"})
        encoded = base64.b64encode(base64.b64encode(gzip.compress(_json_bytes(stored), mtime=0))).decode()
        _record(self.live, {"exited": True, "exitcode": 0, "out-data": encoded})
        terminal = self.live.read_bytes()
        mover = object.__new__(stock.Job)
        mover.root = self.root
        if mover._archive_closed([ORIGINAL_CONTEXT]) != {ORIGINAL_CONTEXT}:
            raise AssertionError("stock archive did not move the owned context family")
        if self.live.exists() or self.archived.read_bytes() != terminal:
            raise AssertionError("stock archive did not retain the exact terminal bytes")
        self.previous_stage = root / ("protected-root-read-" + PREVIOUS_BRIDGE)
        self.previous_roots = (self.root, archive / PREVIOUS_BRIDGE)

    def lookup(self, variant):
        name = f"archive-context.{variant}.source"
        tree = _tree(name)
        # These original spans end before exact_actor and rt.admission.
        # Return the checked facts at that inert boundary.
        tree.body[0].body.append(ast.Return(value=ast.Name(id="observed", ctx=ast.Load())))
        scope = {
            "os": os, "stat": stat, "Path": Path, "uuid": uuid, "json": json,
            "_unique": stock._unique, "decode_stdout": stock.decode_stdout,
            "CENSUS_BINDING": self.expected, "_host_boot": lambda: self.expected["hostBoot"],
            "VM_ROOT_ARCHIVE": stock.VM_ROOT_ARCHIVE,
        }
        exec(compile(ast.fix_missing_locations(tree), str(FIXTURES / name), "exec"), scope)
        return scope["run_job"](SimpleNamespace(root=self.root), self.plan, {})


class WindowsS4UpdateCallerTests(unittest.TestCase):
    def _run_oracle(self, oracle, marker, *fixture_names):
        if os.environ.get(BEFORE_CONTROL) == "1":
            oracle("before")
            return
        if red_gate.red_required(self, *(FIXTURES / n for n in (*fixture_names, "provenance.json"))):
            with self.assertRaisesRegex(self.failureException, marker):
                oracle("before")
        oracle("fixed")

    def test_setup_python_reaches_exact_request_and_package_admission(self):
        def oracle(variant):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                path, digest = _setup_request(root)
                argv = ["controller.py", AUTHORIZED_HEAD, "--python", str(path), digest]
                scope, publications = _entry_scope(argv)
                try:
                    _run(f"setup-mode.{variant}.source", scope)
                except SystemExit as refusal:
                    self.assertEqual(str(refusal), "caller mode changed before repository execution")
                    self.fail("setup RED: the second mode gate refused the admitted Python mode")
                saved, package_queries = _setup_plan(scope, root)
                self.assertEqual([("request-consumed.private.json", digest)], saved)
                self.assertEqual(1, package_queries)
                self.assertEqual("windows-python-install", scope["preplan"].scenario_id)
                self.assertIsNone(scope["typed"])
                self.assertEqual(1, len(publications))

        self._run_oracle(oracle, "setup RED", "setup-mode.before.source",
                         "setup-mode.fixed.source", "setup-plan.source")

    def test_setup_rejects_wrong_mode_head_publication_request_and_package(self):
        for variant in ("before", "fixed"):
            for argv, publication, rule, queries in (
                (["controller.py", AUTHORIZED_HEAD, "--target"], None, "closed scoped NE6 setup mode required", 0),
                (["controller.py", "0" * 40, "--python"], None, "only exact authorized current published source", 0),
                (["controller.py", AUTHORIZED_HEAD, "--python"], "0" * 40 + " refs/heads/dev\n",
                 "exact current source checkpoint not published", 1),
            ):
                with self.subTest(variant=variant, denial=rule):
                    scope, publications = _entry_scope(argv, publication)
                    with self.assertRaisesRegex(SystemExit, rule):
                        _run(f"setup-mode.{variant}.source", scope)
                    self.assertEqual(queries, len(publications))
            for mode in ("--status", "--collect"):
                with self.subTest(variant=variant, retained_mode=mode):
                    scope, publications = _entry_scope(["controller.py", AUTHORIZED_HEAD, mode])
                    _run(f"setup-mode.{variant}.source", scope)
                    self.assertEqual(mode, scope["mode"])
                    self.assertEqual(1, len(publications))
        for options, rule in (
            ({"request_mode": "--target"}, "request_binding"),
            ({"installer": "sha256-" + "0" * 64}, "windows_scenario_python_installer"),
        ):
            with self.subTest(denial=rule), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                path, digest = _setup_request(root, **options)
                scope, _ = _entry_scope(["controller.py", AUTHORIZED_HEAD, "--python", str(path), digest])
                _run("setup-mode.fixed.source", scope)
                with self.assertRaisesRegex(ValueError, rule):
                    _setup_plan(scope, root)

    def test_context_child_normalizes_its_own_qos_before_consumer(self):
        def oracle(variant):
            child = _ContextChild()
            try:
                child.launch(variant)
            except ValueError as refusal:
                self.assertEqual(str(refusal), "owned_qos33_required")
                self.assertEqual([("qos.private.json", {"returnCode": 0, "qosClass": 9, "relativePriority": 0})],
                                 child.records)
                self.assertEqual([], child.admitted_args)
                self.fail("QoS RED: the launched child stayed at ambient class 9")
            self.assertEqual([("set", 33, 0), ("get", 1)], child.calls)
            self.assertEqual([("qos.private.json", {"returnCode": 0, "qosClass": 33, "relativePriority": 0})],
                             child.records)
            self.assertEqual([child.context_args], child.admitted_args)

        self._run_oracle(oracle, "QoS RED", "context-qos.before.source",
                         "context-qos.fixed.source", "context-qos-admission.source")

    def test_context_child_keeps_setter_and_consumer_denials(self):
        already_normalized = _ContextChild(ambient_class=33)
        already_normalized.launch("before")
        self.assertEqual([already_normalized.context_args], already_normalized.admitted_args)

        setter = _ContextChild(set_result=1)
        with self.assertRaisesRegex(SystemExit, "owned qos setup refused before caller"):
            setter.launch("fixed")
        self.assertEqual([("set", 33, 0)], setter.calls)
        self.assertEqual([], setter.records)
        self.assertEqual([], setter.admitted_args)

        getter = _ContextChild(get_result=1)
        with self.assertRaisesRegex(ValueError, "owned_qos33_required"):
            getter.launch("fixed")
        self.assertEqual([("set", 33, 0), ("get", 1)], getter.calls)
        self.assertEqual(1, getter.records[0][1]["returnCode"])
        self.assertEqual([], getter.admitted_args)

    @unittest.skipUnless(os.name == "posix", "stock Linux-host archive custody uses POSIX file descriptors")
    def test_protected_census_reads_stock_archived_original_context(self):
        def oracle(variant):
            with tempfile.TemporaryDirectory() as directory:
                context = _ContextArchive(Path(directory).resolve())
                try:
                    observed = context.lookup(variant)
                except FileNotFoundError as refusal:
                    self.assertEqual(Path(refusal.filename), context.live)
                    self.fail("archive RED: the original caller opened the retired live terminal")
                self.assertEqual(context.expected["nativeContext"], observed)

        self._run_oracle(oracle, "archive RED", "archive-context.before.source", "archive-context.fixed.source")

    @unittest.skipUnless(os.name == "posix", "stock Linux-host archive custody uses POSIX file descriptors")
    def test_protected_census_refuses_prior_staging_live_and_archived_fences(self):
        with tempfile.TemporaryDirectory() as directory:
            context = _ContextArchive(Path(directory).resolve())
            context.previous_stage.mkdir()
            with self.assertRaisesRegex(ValueError, ARCHIVE_DENIAL):
                context.lookup("fixed")
            context.previous_stage.rmdir()

            stem = _family(PREVIOUS_BRIDGE, "protected-root-absence-tree")
            for root in context.previous_roots:
                root.mkdir(exist_ok=True)
                for stage in ("intent", "ack", "terminal"):
                    with self.subTest(location=root.name, stage=stage):
                        conflict = root / (stem + "." + stage + ".json")
                        _record(conflict, {})
                        with self.assertRaisesRegex(ValueError, ARCHIVE_DENIAL):
                            context.lookup("fixed")
                        conflict.unlink()

            _record(context.live, {})
            with self.assertRaisesRegex(ValueError, ARCHIVE_DENIAL):
                context.lookup("fixed")

    @unittest.skipUnless(os.name == "posix", "stock Linux-host archive custody uses POSIX file descriptors")
    def test_protected_census_refuses_foreign_missing_or_untrusted_original_context(self):
        with tempfile.TemporaryDirectory() as directory:
            context = _ContextArchive(Path(directory).resolve(), foreign_actor=True)
            with self.assertRaisesRegex(ValueError, "original_context_actor"):
                context.lookup("fixed")

            context.archived.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "original_read_custody"):
                context.lookup("fixed")

            context.archived.unlink()
            with self.assertRaises(FileNotFoundError):
                context.lookup("fixed")

            context.archived.symlink_to(context.archived.parent / "job-exit.json")
            _record(context.archived.parent / "job-exit.json", {})
            with self.assertRaisesRegex(ValueError, ARCHIVE_DENIAL):
                context.lookup("fixed")
