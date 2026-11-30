"""Actual caller dependency ordering; real source guards and no Guard constructor/native call."""
import hashlib
import json
from pathlib import Path
import unittest
from agent_tools import source_module_loader as loader

ROOT = Path(loader.__file__).resolve().parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "parked_observer_initialization"


def fragment(name):
    raw = (FIXTURE / name).read_bytes()
    provenance = json.loads((FIXTURE / "provenance.json").read_bytes())
    entry = next(row for row in provenance["fragments"] if row["file"] == name)
    if hashlib.sha256(raw).hexdigest() != entry["fragmentSha256"]:
        raise AssertionError("captured caller source fragment changed")
    return raw


class ParkedObserverInitializationTests(unittest.TestCase):
    def initialize(self, fixture):
        source = loader.SourceSession(ROOT / "agent_tools", "ssh_direct_nested_channel")
        try:
            scope = {"ROOT": ROOT, "loader": loader, "source": source}
            exec(compile(fragment(fixture), fixture, "exec"), scope)
            # Evaluating the actual captured callee exercises Adapter's class
            # instrumentation. The constructor and all route/VM data are absent.
            guard = eval(compile(fragment("guard-callee.source"), "guard-callee.source", "eval"), scope)
            self.assertEqual("Guard", guard.__name__)
            exec(compile(fragment("late-registration.source"), "late-registration.source", "exec"), scope)
            source.guard()
        finally:
            source.close()

    def test_actual_late_dependency_import_red_then_eager_initialization_green(self):
        with self.assertRaisesRegex(ValueError, "windows_bootstrap_durable_source_unresolved"):
            self.initialize("initializer.before.source")
        self.initialize("initializer.after.source")


if __name__ == "__main__":
    unittest.main()
