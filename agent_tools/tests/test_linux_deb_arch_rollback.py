"""Causal kernel move trace regression from the historical Arch rollback."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from agent_tools import linux_deb_arch_rollback as rollback


TRACE = Path(__file__).resolve().parents[2] / ".runtime/parity-evidence/checkpoint68/linux-rollback/guest-output/opt-inotify-trace.json"


class RollbackTraceTest(unittest.TestCase):
    def _batched_moves(self, *, created=True, repeat=False, overflow=False):
        # On Arch the rollback finished in 6 ms, before the next 10 ms read.
        # By then /opt/vpn-control again pointed at the original inode.
        app = "vpn-control"
        stage = ".vpn-control-arch-stage-job"
        backup = ".vpn-control-arch-backup-job"
        def event(mask, name, cookie=0):
            payload = name.encode() + b"\0"
            return struct.pack("iIII", 1, 0x40000000 | mask, cookie, len(payload)) + payload

        library = mock.Mock()
        library.inotify_init1.return_value = 123
        library.inotify_add_watch.return_value = 1
        with mock.patch.object(rollback.ctypes, "CDLL", return_value=library), \
                mock.patch.object(rollback.threading, "Thread"), \
                mock.patch.object(rollback.os, "listdir", return_value=[app]), \
                mock.patch.object(rollback.MoveTrace, "_identity",
                                  side_effect=lambda path: "37:97443" if path.name == stage else "37:96725"):
            trace = rollback.MoveTrace()
            mask = library.inotify_add_watch.call_args.args[2]
            creation = event(0x100, stage) if created and mask & 0x100 else b""
            if repeat:
                creation += event(rollback.DELETE, stage) + creation
            moves = (event(rollback.MOVED_FROM, app, 6386) + event(rollback.MOVED_TO, backup, 6386)
                     + event(rollback.MOVED_FROM, stage, 6387) + event(rollback.MOVED_TO, app, 6387)
                     + event(rollback.DELETE, app) + event(rollback.MOVED_FROM, backup, 6388)
                     + event(rollback.MOVED_TO, app, 6388))
            if overflow:
                moves += struct.pack("iIII", -1, 0x4000, 0, 0)
            def read(*_):
                if packets:
                    return packets.pop(0)
                trace.running = False
                raise BlockingIOError
            packets = [creation, moves] if creation else [moves]
            with mock.patch.object(rollback.os, "read", side_effect=read):
                trace._observe()
            return {"initial": trace.initial, "final": trace.names, "events": trace.events}

    def test_fast_rollback_preserves_identity_captured_at_stage_creation(self):
        result = rollback.classify_move_trace(self._batched_moves())
        self.assertTrue(result["inodeTraceMatched"])
        self.assertEqual("37:97443", result["replacementObjectId"])

    def test_ambiguous_stage_generation_cannot_prove_rollback(self):
        for options in ({"created": False}, {"repeat": True}, {"overflow": True}):
            with self.subTest(options=options):
                trace = self._batched_moves(**options)
                self.assertFalse(rollback.classify_move_trace(trace)["inodeTraceMatched"])

    def test_retained_terminal_is_the_only_install_handoff(self):
        # CLI files cover check/download. The retained PTY alone ran install.
        accepted = {"schemaVersion": 1, "ok": True, "code": "ACCEPTED", "final": False,
                    "controllerId": "3fcbdfca-ba2b-45bd-bcab-1cc14e60ae8c",
                    "requestId": "9b36c2fe-07f0-4644-838a-23d1a785b137",
                    "operationId": "2d5a27a5-124d-4c5d-a551-4a03921f1cb3",
                    "data": {"jobId": "37f0d2ee-7f6e-4f66-b7c5-920f4c67f302", "handoffReady": True}}
        record = {"exit": 0, "observationLost": True, "credentialWritten": True, "envelope": accepted}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(os, "getuid", return_value=root.stat().st_uid, create=True):
                cli = root / "cli-1.json"
                cli.write_text(json.dumps({"code": "OK", "data": {"phase": "ready"}}))
                terminal = root / "retained-terminal-observation.json"
                terminal.write_text(json.dumps(record))
                self.assertEqual(accepted, rollback._accepted(root))
                cli.write_text(json.dumps(accepted))
                with self.assertRaises(ValueError):
                    rollback._accepted(root)
                cli.unlink()
                for change in ({"exit": None}, {"exit": 1}, {"envelope": {**accepted, "final": True}}):
                    terminal.write_text(json.dumps({**record, **change}))
                    with self.assertRaises(ValueError):
                        rollback._accepted(root)

    def test_historical_kernel_trace_proves_original_inode_returned(self):
        if not TRACE.is_file():
            self.skipTest("Historical native receipt is unavailable in this checkout")
        trace = json.loads(TRACE.read_text())
        result = rollback.classify_move_trace(trace)
        self.assertTrue(result["inodeTraceMatched"])
        self.assertEqual(trace["initial"]["vpn-control"], result["originalObjectId"])
        self.assertNotEqual(result["originalObjectId"], result["replacementObjectId"])

    def test_missing_replacement_removal_cannot_claim_rollback(self):
        if not TRACE.is_file():
            self.skipTest("Historical native receipt is unavailable in this checkout")
        trace = json.loads(TRACE.read_text())
        changed = copy.deepcopy(trace)
        changed["events"] = [event for event in changed["events"]
                             if not (event.get("name") == "vpn-control" and event.get("mask", 0) & rollback.DELETE)]
        self.assertFalse(rollback.classify_move_trace(changed)["inodeTraceMatched"])

    def test_recovery_activation_failure_still_sends_public_quit(self):
        with tempfile.TemporaryDirectory() as temp:
            owner = mock.Mock()
            owner.poll.return_value = 1
            owner.returncode = 0
            calls = []
            def runner(argv, **kwargs):
                calls.append(argv)
                return mock.Mock(returncode=0)
            with mock.patch.object(rollback.subprocess, "Popen", return_value=owner):
                with self.assertRaisesRegex(ValueError, "owner exited"):
                    rollback._recover_owner(Path(temp), {}, {}, runner)
            self.assertEqual("quit", calls[-1][-1])
            owner.wait.assert_called_once()


if __name__ == "__main__":
    unittest.main()
