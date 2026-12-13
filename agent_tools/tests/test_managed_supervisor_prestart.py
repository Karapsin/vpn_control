"""Exercise the exact managed supervisor continuation at an owned local CLI boundary."""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest


FIXTURES = Path(__file__).parent / "fixtures/managed_supervisor_prestart"
PROVENANCE_SHA256 = "2192b8c3545550ae936d268f3bd34c9868a67453c8e3979eccfabe223f2296fe"
BEFORE_SUPERVISOR = "foreground-supervisor.before.source"
CURRENT_SUPERVISOR = "foreground-supervisor.fixed.source"
STOCK_OBSERVATION = "observed-stock-start-and-status.json"

INERT_CLI = """\
import json
from pathlib import Path
import sys

action = sys.argv[2]
if sys.argv[1] != "ssh-workflow" or action not in ("program-start", "program-status"):
    raise RuntimeError("unexpected inert command")
root = Path(__file__).parent
with (root / (action + ".argv.json")).open("x") as args:
    json.dump(sys.argv, args)
print((root / (action + ".response.json")).read_text(), end="")
raise SystemExit(1)
"""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(name):
    index = (FIXTURES / "provenance.json").read_bytes()
    if digest(index) != PROVENANCE_SHA256:
        raise ValueError("supervisor_provenance_digest")
    path = FIXTURES / name
    raw = path.read_bytes()
    pin = json.loads(index)["files"][name]
    if path.is_symlink() or len(raw) != pin["bytes"] or digest(raw) != pin["sha256"]:
        raise ValueError("supervisor_fixture_digest")
    return raw


class OwnedFileOS:
    """Keep real file identity on Linux without inventing a varying creation timestamp."""

    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def _metadata(info):
        if hasattr(info, "st_birthtime"):
            return info
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        return SimpleNamespace(st_birthtime=0, **{name: getattr(info, name) for name in fields})

    def fstat(self, fd):
        return self._metadata(os.fstat(fd))

    def lstat(self, path):
        return self._metadata(os.lstat(path))


def compile_continuation(scope, source, filename):
    tree = ast.parse(source, filename=filename)
    exec(compile(tree, filename, "exec"), scope)
    main, = (node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
    start_index = next(index for index, node in enumerate(main.body)
                       if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "start_rc"
                               for target in node.targets))
    main.body = main.body[start_index:]
    continued = ast.Module(body=[main], type_ignores=[])
    exec(compile(continued, filename, "exec"), scope)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "POSIX private supervisor")
class ManagedSupervisorPrestartTests(unittest.TestCase):
    def run_continuation(self, source_name, *, journal=None, captured=False, changes=None):
        stock = json.loads(fixture(STOCK_OBSERVATION))
        original = stock["start"]
        operation = original["operationId"]
        start = original if changes is None else {**original, **changes}
        start_raw = (json.dumps(start, sort_keys=True) + "\n").encode()
        status_raw = (json.dumps(stock["status"], sort_keys=True) + "\n").encode()
        trace = []
        children = []

        with tempfile.TemporaryDirectory(prefix="managed-supervisor-") as temp:
            root = Path(temp).resolve()
            local_cli = root / "inert_cli.py"
            local_cli.write_text(INERT_CLI, encoding="utf-8")
            (root / "program-start.response.json").write_bytes(start_raw)
            (root / "program-status.response.json").write_bytes(status_raw)
            (root / "transfer.private.json").write_text("{}", encoding="utf-8")
            (root / "identity.private.json").write_text(json.dumps({"operationId": operation}), encoding="utf-8")
            group = root / "journal"
            group.mkdir(mode=0o700)
            if journal == "present":
                (group / operation).mkdir(mode=0o700)
            elif journal == "dangling":
                (group / operation).symlink_to("absent-owned-fixture")

            def spawn(argv, **options):
                self.assertEqual(str(local_cli), argv[2])
                self.assertEqual(
                    ["ssh-workflow", "program-status", "--host", "archlinux", "--timeout-seconds", "15",
                     "--identity-file", str(root / "identity.private.json")],
                    argv[3:],
                )
                self.assertEqual(root, options["cwd"])
                trace.append(argv)
                child = subprocess.Popen(argv, **options)
                children.append(child)
                return child

            scope = {"__name__": "managed_supervisor_fixture", "__file__": str(FIXTURES / source_name)}
            compile_continuation(scope, fixture(source_name), scope["__file__"])
            ownership = {1: object()} if captured else {}
            scope.update(
                HERE=root, ROOT=root, MCP=local_cli, GROUP=group, OPERATION=operation,
                CAPTURED=ownership, os=OwnedFileOS(),
                subprocess=SimpleNamespace(Popen=spawn, DEVNULL=subprocess.DEVNULL),
                time=SimpleNamespace(monotonic=time.monotonic,
                                     sleep=lambda seconds: time.sleep(min(seconds, 0.001))),
            )
            stdout = io.StringIO()
            exit_or_error = None
            try:
                with contextlib.redirect_stdout(stdout):
                    scope["main"]()
            except SystemExit as result:
                exit_or_error = result.code
            except RuntimeError as result:
                exit_or_error = str(result)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.terminate()
                    self.assertEqual(1, child.wait(timeout=5))

            args = json.loads((root / "program-start.argv.json").read_text())
            self.assertEqual(
                [str(local_cli), "ssh-workflow", "program-start", "--host", "archlinux", "--timeout-seconds"],
                args[:6],
            )
            self.assertEqual(["--transfer-file", str(root / "transfer.private.json")], args[7:])
            self.assertEqual(stock["startExit"], json.loads((root / "start.exit.private.json").read_bytes()))
            self.assertEqual(start_raw, (root / "start.stdout.private").read_bytes())
            self.assertEqual(b"", (root / "start.stderr.private").read_bytes())
            self.assertFalse((root / "collect-original.stdout.private").exists())
            self.assertEqual(captured, bool(ownership))
            if trace:
                called = json.loads((root / "program-status.argv.json").read_text())
                self.assertEqual(trace[0][2:], called)
                self.assertEqual(status_raw, (root / "status1.stdout.private").read_bytes())
                self.assertFalse((root / "status1.exit.private.json").exists())
            else:
                self.assertFalse((root / "program-status.argv.json").exists())
            refusal_path = root / "KNOWN-PRESTART-REFUSAL.private.json"
            refusal = json.loads(refusal_path.read_bytes()) if refusal_path.exists() else None
            if refusal is not None:
                self.assertEqual(refusal, json.loads(stdout.getvalue()))
                self.assertEqual(digest(start_raw), refusal["stockStartStdoutSha256"])
            else:
                self.assertEqual("", stdout.getvalue())

        return exit_or_error, int(args[6]), len(trace), refusal

    def test_preserved_original_queries_an_unbound_status(self):
        self.assertEqual(
            ("status_operation_identity", 15, 1, None),
            self.run_continuation(BEFORE_SUPERVISOR),
        )

    def test_stock_readiness_refusal_is_retained_before_status_or_collect(self):
        verdict, budget, calls, refusal = self.run_continuation(CURRENT_SUPERVISOR)
        self.assertEqual((1, 60, 0), (verdict, budget, calls))
        self.assertEqual("blocked", refusal["state"])
        self.assertEqual("readiness_deadline", refusal["reason"])
        self.assertTrue(refusal["programJournalAbsent"])
        self.assertEqual(0, refusal["capturedOwnerCount"])
        self.assertFalse(refusal["originalStatusQueried"])
        self.assertFalse(refusal["originalCollectQueried"])
        self.assertFalse(refusal["replayAllowed"])

    def test_unknown_and_owned_frontiers_keep_original_identity_guard(self):
        scenarios = (
            ("existing journal", {"journal": "present"}),
            ("dangling journal", {"journal": "dangling"}),
            ("captured owner", {"captured": True}),
            ("unknown outcome", {"changes": {"state": "unknown"}}),
            ("unknown recovery", {"changes": {"reason": "recovery_outcome_unknown"}}),
            ("missing native guard", {"changes": {"admissionGap": {"nativeActionAllowed": None}}}),
        )
        for description, options in scenarios:
            with self.subTest(description=description):
                self.assertEqual(
                    ("status_operation_identity", 60, 1, None),
                    self.run_continuation(CURRENT_SUPERVISOR, **options),
                )

    def test_foreign_operation_still_fails_before_observation(self):
        self.assertEqual(
            ("start_operation_identity", 60, 0, None),
            self.run_continuation(CURRENT_SUPERVISOR, changes={"operationId": "foreign"}),
        )
