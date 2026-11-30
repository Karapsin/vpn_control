"""One native close attempt per owned generation; declared IO peer, not native proof."""
from pathlib import Path
from importlib.machinery import SourceFileLoader
import argparse
import copy
import importlib.util
import json
import hashlib
import os
import subprocess
import sys
import types
import unittest
from unittest import mock

from agent_tools.tests.workspace_reader_peer import WorkspaceReaderPeer, entry, BASE_TICKS

reader = None
if __name__ != "__main__" and __package__:
    from agent_tools import windows_postboot_action as reader

HERE = Path(__file__).resolve().parent / 'fixtures/windows_persisted_off_intent/close-once'
_provenance=json.loads((HERE/'provenance.json').read_text())
_original=(HERE/_provenance['beforeimage']).read_bytes()
if len(_original)!=_provenance['beforeSizeBytes'] or hashlib.sha256(_original).hexdigest()!=_provenance['beforeSha256']:
    raise AssertionError('complete close-before source bytes differ')
WORKSPACE = r"C:\OwnedFixture\workspace"
SID = "S-1-5-21-1-2-3-1000"


class Parked(RuntimeError):
    pass


def fixture():
    raw = json.dumps({"format": 1, "persisted_state": {"is_vpn_running": False},
                      "resume_connection_on_launch": False, "locations": []}).encode()
    peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(raw, index=10),
        "recovery": entry(raw, ticks=BASE_TICKS + 10000, index=11)})
    events = []
    def park(reason):
        raise Parked(reason)
    owner = types.SimpleNamespace(request={"workspace": WORKSPACE, "context": {"ordinarySid": SID}},
        native=peer, guard=lambda: None, event=lambda kind, payload: events.append((kind, copy.deepcopy(payload))),
        park=park, events=events)
    return owner, peer


def observe(owner, peer):
    with mock.patch.object(reader, "_off_last_error", peer.get_last_error):
        return reader.observe_off_intent(owner, WORKSPACE, "close-guard-off")


class UnknownCloseOracle:
    def unknown_close(self, role, ordinal, outcome):
        owner, peer = fixture()
        peer.close_outcomes[(role, ordinal)] = outcome
        with self.assertRaisesRegex(Parked, "off-intent-observer-close-unknown-no-replay"):
            observe(owner, peer)
        target = [info for info in peer.generations.values() if (info["role"], info["openOrdinal"]) == (role, ordinal)]
        self.assertEqual(1, len(target), "the intended original generation must actually open")
        generation = target[0]
        attempts = [row for row in peer.close_attempts if row["generation"] == generation["generation"]]
        self.assertEqual(1, len(attempts), "an unknown close must never be replayed by finally")
        self.assertFalse(any(kind == "close-guard-off" for kind, _ in owner.events), "unknown close cannot publish OFF success")
        self.assertEqual([generation["handle"]], owner.postboot_workspace_handles, "retain the original unknown custody")
        for other in peer.generations.values():
            if other["generation"] == generation["generation"]:
                continue
            self.assertEqual(1, sum(row["generation"] == other["generation"] for row in peer.close_attempts),
                             "all other unattempted original handles still close once")
            self.assertNotIn(other["handle"], peer.handles)
        if outcome == "throw-after":
            self.assertFalse(peer.handles, "OS may have closed it even though acknowledgement was lost")
        else:
            self.assertEqual({generation["handle"]}, set(peer.handles))
        return owner, peer


class EarlyCloseDesired(UnknownCloseOracle, unittest.TestCase):
    def test_early_primary_probe_false_does_not_replay(self):
        self.unknown_close("primary", 2, "false")

    def test_early_primary_probe_throw_does_not_replay(self):
        self.unknown_close("primary", 2, "throw")

    def test_directory_probe_false_does_not_replay(self):
        self.unknown_close("directory", 2, "false")

    def test_directory_probe_throw_does_not_replay(self):
        self.unknown_close("directory", 2, "throw")


class CloseControls(UnknownCloseOracle, unittest.TestCase):
    def test_ordinary_final_primary_close_false_is_attempted_once(self):
        self.unknown_close("primary", 1, "false")

    def test_ordinary_final_primary_close_throw_is_attempted_once(self):
        self.unknown_close("primary", 1, "throw")

    def test_primary_probe_throw_after_actual_close_still_never_replays(self):
        self.unknown_close("primary", 2, "throw-after")

    def test_directory_probe_throw_after_actual_close_still_never_replays(self):
        self.unknown_close("directory", 2, "throw-after")

    def test_known_success_numeric_reuse_is_a_fresh_generation_each_time(self):
        owner, peer = fixture()
        peer.reuse_successful_handle_values = True
        first = observe(owner, peer)
        second = observe(owner, peer)
        self.assertEqual(first, second)
        self.assertEqual(2, len([event for event in owner.events if event[0] == "close-guard-off"]))
        self.assertEqual([], owner.postboot_workspace_handles)
        self.assertFalse(peer.handles)
        self.assertGreater(len(peer.generations), len({row["handle"] for row in peer.generations.values()}),
                           "fixture must actually reuse numeric values after known close")
        for generation in peer.generations:
            self.assertEqual(1, sum(row["generation"] == generation for row in peer.close_attempts),
                             "known numeric reuse must not inherit an old generation's attempt bit")


class CausalUnknownCloseProofTests(unittest.TestCase):
    def test_same_early_probe_oracles_are_red_on_complete_original_reader(self):
        root=Path(__file__).resolve().parents[2]
        result=subprocess.run([sys.executable,'-B',str(Path(__file__)),'--implementation','before'],cwd=root,
            env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(root)),capture_output=True,text=True,timeout=30)
        self.assertEqual(1,result.returncode,result.stdout+result.stderr)
        self.assertIn('Ran 4 tests',result.stderr)
        self.assertIn('FAILED (failures=4)',result.stderr)
        self.assertNotIn('ERROR:',result.stderr)
        self.assertEqual(4,result.stderr.count('1 != 2'),result.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--implementation", choices=("before", "fixed"), default="fixed")
    parser.add_argument("--module-file", type=Path)
    args = parser.parse_args()
    if args.implementation == "before":
        target = HERE / "before/reader-close-52a9.before.source"
        spec = importlib.util.spec_from_file_location("actual_52a9_reader", target,
            loader=SourceFileLoader("actual_52a9_reader", str(target)))
    else:
        if args.module_file is None:
            parser.error("fixed GREEN requires explicit --module-file; no saved-candidate fallback")
        spec = importlib.util.spec_from_file_location("actual_close_runtime", args.module_file)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(EarlyCloseDesired)
    if args.implementation == "fixed":
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(CloseControls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
