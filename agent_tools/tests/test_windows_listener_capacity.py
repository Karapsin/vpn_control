"""Windows updater endpoint admission with a declared GetExtendedTcpTable peer."""
import hashlib
import importlib.util
from pathlib import Path
import socket
import struct
import unittest
from unittest.mock import patch
from types import SimpleNamespace


source = Path(__file__).resolve().parents[1] / "windows_public_updater/update_receipts.py"
spec = importlib.util.spec_from_file_location("listener_receipts", source)
receipts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipts)


def row(pid):
    return struct.pack("<6I", 2, 0x0100007F, socket.htons(50001), 0, 0, pid)


class ListenerCapacityTest(unittest.TestCase):
    def query(self, count, payload, reported=None, listener=receipts.listener_pid):
        raw = struct.pack("<I", count) + payload

        def table(buffer, size, ordered, family, kind, reserved):
            self.assertEqual((ordered, family, kind, reserved), (False, 2, 3, 0))
            if buffer is None:
                size._obj.value = len(raw)
                return 122
            self.assertEqual(size._obj.value, len(raw))
            buffer.raw = raw
            if reported is not None:
                size._obj.value = reported
            return 0

        api = SimpleNamespace(GetExtendedTcpTable=table)
        with patch.object(receipts.ctypes, "WinDLL", create=True, return_value=api):
            return listener(50001)

    def test_unused_capacity_is_not_a_listener(self):
        # Exact select_listener and listener_pid from the parked ba9e7dab run.
        path = Path(__file__).parent / "fixtures/windows_public_updater/before/ba9e7dab/listener.py.source"
        raw = path.read_bytes()
        self.assertEqual("3c4344f69650b509139b6c722c9fea7db111782e93da3677d6b01bc445b9b4d5", hashlib.sha256(raw).hexdigest())
        original = dict(vars(receipts))
        exec(compile(raw, str(path), "exec"), original)
        for tail in (row(750), bytes(4)):
            with self.assertRaisesRegex(receipts.Refused, "native-listener-table-shape"):
                self.query(1, row(740) + tail, listener=original["listener_pid"])
            self.assertEqual(740, self.query(1, row(740) + tail))

    def test_only_complete_declared_rows_can_prove_one_owner(self):
        for count, payload, size in (
            (0, row(740), None), (1, row(0), None), (2, row(740) + row(750), None),
            (2, row(740), None), (1, row(740), 27), (1, row(740), 29),
            (8193, row(740) + bytes(8192 * 24), None),
        ):
            with self.subTest(count=count, capacity=len(payload), reported=size):
                with self.assertRaises(receipts.Refused):
                    self.query(count, payload, size)
