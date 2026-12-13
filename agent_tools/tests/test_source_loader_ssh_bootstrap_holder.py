"""Exercise the actual saved SSH owner's derived custody context."""
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

from agent_tools import source_module_loader
from agent_tools import ssh_program_execution
from agent_tools.tests import red_gate


TOOLS = Path(ssh_program_execution.__file__).resolve().parent
FIXTURE = Path(__file__).parent / "fixtures/source_loader_ssh_bootstrap_holder"
BEFORE = FIXTURE / "source_module_loader.before.source"
BEFORE_SHA256 = "7c242ab0e893f83c7cfc2b3c0ddfcc526df9af214208263828b14b4602fcb785"


@unittest.skipUnless(os.name == "posix", "POSIX retained source ownership")
class StockSshBootstrapHolderTests(unittest.TestCase):
    def assert_descriptors_closed(self, descriptors):
        self.assertTrue(descriptors)
        for descriptor in descriptors:
            with self.assertRaises(OSError) as error:
                os.fstat(descriptor)
            self.assertEqual(error.exception.errno, errno.EBADF)

    def test_preserved_ssh_owner_holder_recurses_in_the_source_guard(self):
        if not red_gate.red_required(self, BEFORE, FIXTURE / "provenance.json"):
            self.skipTest("Exact RED inputs unchanged")
        raw = BEFORE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), BEFORE_SHA256)
        original = types.ModuleType("source_loader_ssh_bootstrap_holder_before")
        original.__file__ = str(BEFORE)
        exec(compile(raw, str(BEFORE), "exec"), original.__dict__)
        with self.assertRaisesRegex(ValueError, "source_saved_plan_close_failed") as failure:
            with original.request_scope(TOOLS):
                with original.adapter(TOOLS, "ssh_program_execution")._holding():
                    self.fail("The preserved holder could not admit this context")
        error = failure.exception.__context__
        while error is not None and not isinstance(error, RecursionError):
            error = error.__context__
        self.assertIsInstance(error, RecursionError)

    def test_scoped_stock_ssh_owner_keeps_the_bootstrap_holder_and_closes_all_owned_fds(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary).resolve() / "source.json"
            data = b'{"approved":true}'
            marker.write_bytes(data)
            marker.chmod(0o600)
            digest = hashlib.sha256(data).hexdigest()
            with source_module_loader.request_scope(TOOLS):
                owner = source_module_loader.adapter(TOOLS, "ssh_program_execution")
                session = owner._session
                base = type(session.held)
                methods = (base.read, base.finish, base.final_identity_pass, base.close)
                with owner._holding() as held:
                    self.assertIs(type(held).__base__, base)
                    self.assertEqual(methods, (base.read, base.finish, base.final_identity_pass, base.close))
                    self.assertEqual(held.read(str(marker), digest), data)
                    self.assertEqual(held.private_record(marker), data)
                    held.finish()
                    held.final_identity_pass()
                    child = tuple(held.fds)
                    parent = tuple(session.held.fds)
                self.assert_descriptors_closed(child)
                session.guard()
            self.assert_descriptors_closed(parent)

    def test_inherited_ssh_holder_read_still_refuses_source_drift_before_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            original = root / "original"
            new_source = root / "unopened"
            data = b"before"
            original.write_bytes(data)
            new_source.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(ValueError, "Final source SHA drift"):
                with source_module_loader.request_scope(TOOLS):
                    owner = source_module_loader.adapter(TOOLS, "ssh_program_execution")
                    session = owner._session
                    with owner._holding() as held:
                        self.assertEqual(held.read(str(original), digest), data)
                        session.held.read(str(original), digest)
                        descriptors = tuple(held.fds) + tuple(session.held.fds)
                        original.write_bytes(b"after")
                        with self.assertRaisesRegex(ValueError, "Final source SHA drift"):
                            held.read(str(new_source), digest)
                        self.assertNotIn(str(new_source), held.files)
            self.assert_descriptors_closed(descriptors)

    def test_actual_stock_capsule_requires_the_launcher_loader_from_the_staged_tree(self):
        before = FIXTURE / "launcher-selection.before.source"
        fixed = FIXTURE / "launcher-selection.fixed.source"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            stage = root / "stage"
            tools = stage / "agent_tools"
            pins = {}
            with source_module_loader.request_scope(TOOLS):
                owner = source_module_loader.adapter(TOOLS, "ssh_program_execution")
                for name, item in owner._session.held.files.items():
                    path = stage / Path(name).relative_to(TOOLS.parent)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(item[3])
                    pins[str(path)] = item[2]

            if red_gate.red_required(self, before, FIXTURE / "provenance.json"):
                old_source = before.read_bytes()
                self.assertEqual(hashlib.sha256(old_source).hexdigest(),
                                 "f881db68a13858fbf228be5cf78b7b256273a925f744627c2bb5c620cd86c721")
                old_scope = {"ROOT": TOOLS.parent, "sys": sys}
                old_operation = root / "before"
                old_operation.mkdir(mode=0o700)
                with mock.patch.object(sys, "path", list(sys.path)):
                    exec(compile(old_source, str(before), "exec"), old_scope)
                    original = old_scope["loader"]
                    with original.request_scope(tools, expected_sources=pins):
                        owner = original.adapter(tools, "ssh_program_execution")
                        with self.assertRaisesRegex(ValueError, "is not in the subpath"):
                            owner._source_capsule(root, old_operation, owner._session)
                retained = {path.relative_to(old_operation).as_posix() for path in old_operation.rglob("*")
                            if path.is_file()}
                self.assertEqual(retained, {"capsule/agent_tools/native_review_source_closure.py"})

            fixed_source = fixed.read_bytes()
            self.assertEqual(hashlib.sha256(fixed_source).hexdigest(),
                             "1394c731d86704182f168fbe51682414e2699fc0441e6569eb676a8530da79cf")
            fixed_scope = {"Path": Path, "hashlib": hashlib, "importlib": importlib, "os": os,
                           "stat": stat, "sys": sys}
            exec(compile(fixed_source, str(fixed), "exec"), fixed_scope)
            select_loader = fixed_scope["load_reviewed_staged_loader"]
            with mock.patch.dict(sys.modules):
                sys.modules.pop("agent_tools.source_module_loader", None)
                wrong = {**pins, str(tools / "source_module_loader.py"): "0" * 64}
                with self.assertRaisesRegex(ValueError, "root_reviewed_bytes_changed"):
                    select_loader(tools, wrong)
                staged = select_loader(tools, pins)
                self.assertEqual(Path(staged.__file__), tools / "source_module_loader.py")
                operation = root / "after"
                operation.mkdir(mode=0o700)
                with staged.request_scope(tools, expected_sources=pins):
                    owner = staged.adapter(tools, "ssh_program_execution")
                    capsule, entries = owner._source_capsule(root, operation, owner._session)
            self.assertEqual(json.loads((operation / "source-manifest.json").read_bytes()), {"files": entries})
            self.assertEqual(set(entries), {Path(name).relative_to(stage).as_posix() for name in pins})
            for name, entry in entries.items():
                self.assertEqual(hashlib.sha256((capsule / name).read_bytes()).hexdigest(), entry["sha256"])
