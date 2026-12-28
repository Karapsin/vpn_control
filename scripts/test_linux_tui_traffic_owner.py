"""Inert process records, socket rows and child pipes for the disposable Ubuntu traffic owner."""
from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch
import uuid

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

from scripts.integration import linux_tui_traffic_owner as owner


class TrafficOwner(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.addCleanup(os.umask, os.umask(0o077))
        home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        proc, root, python = home / "observations", home / "traffic", home / "python"
        root.mkdir()
        python.write_bytes(b"synthetic executable identity")
        for key, value in (("ROOT", root), ("HOME", home), ("PROC", proc), ("PYTHON", str(python))):
            stack.enter_context(patch.object(owner, key, value))
        self.start = stack.enter_context(patch.object(owner.sp, "Popen", side_effect=AssertionError("No process")))
        self.quiet = stack.enter_context(patch.object(owner, "quiet"))
        self.proc, self.root = proc, root
        self.request = dict(binding="a" * 64, boot=str(uuid.UUID(int=42, version=4)),
                            collector=str(uuid.UUID(int=19, version=4)), installed="c" * 64,
                            owner="d" * 64, driver="e" * 64)
        self.argv = [str(python), "-IBS", "-c", "inert", "wait", owner.encode(self.request).decode(), "null"]
        self.head = dict(root=owner.directory(), intent=owner.sha(owner.encode(self.request)),
                         waiterPid=221, waiterTicks=67)
        self.child = dict(self.head, pid=222, ticks=68)
        self.ready = json.dumps(dict(pid=222, socks=dict(A=28081, B=28082, slow=28083), url=owner.URL,
                                     subscription=owner.SUB, boot=self.request["boot"], start="68")).encode()
        self.row = dict(self.child, readySha256=owner.sha(self.ready))
        uid = str(os.getuid())
        for pid, ticks, argv, parent in ((221, 67, self.argv, 1), (222, 68, owner.SERVER, 221)):
            folder = proc / str(pid)
            folder.mkdir(parents=True)
            fields = ["S", str(parent), "221", "221"] + ["0"] * 15 + [str(ticks)]
            (folder / "stat").write_text(f"{pid} (fixture) " + " ".join(fields))
            (folder / "status").write_text("Uid:\t" + "\t".join([uid] * 4) + "\n")
            (folder / "cmdline").write_bytes(b"\0".join(map(os.fsencode, argv)) + b"\0")
            (folder / "exe").symlink_to(python)
        descriptors = proc / "222/fd"
        descriptors.mkdir()
        (proc / "net").mkdir()
        ports = (28081, 28082, 28083, 28444)
        for i, _ in enumerate(ports, 5):
            (descriptors / str(i)).symlink_to(f"socket:[{i}]")
        self.listeners = [f"{i}: 0100007F:{p:04X} 0:0000 0A 0 0 0 {uid} 0 {i}"
                          for i, p in enumerate(ports, 5)]
        self.ports([])
        (proc / "net/tcp6").write_text("header\n")

    def ports(self, rows):
        (self.proc / "net/tcp").write_text("header\n" + "\n".join(rows))

    def stage(self):
        owner.store("owner-intent.json", owner.encode(self.request))
        owner.store("owner-launch.json", owner.encode(self.head))
        owner.store("owner-child.json", owner.encode(self.child))
        owner.store("owner-started", b"")
        owner.store("ready.json", self.ready)
        self.ports(self.listeners)

    def waited(self, code=0):
        return dict(exit=code, bytes={"owner-out": 0, "owner-err": 0},
                    generation=owner.sha(owner.encode(self.child)), stopped=True)

    def test_detached_waiter_requires_new_root_and_original_intent(self):
        self.root.rmdir()

        def begin(argv, **kwargs):
            self.assertEqual(argv, self.argv)
            self.assertEqual(kwargs, dict(stdin=owner.sp.DEVNULL, stdout=owner.sp.DEVNULL, stderr=owner.sp.DEVNULL,
                                          start_new_session=True, close_fds=True))
            self.assertEqual(owner.read(self.root / "owner-intent.json"), owner.encode(self.request))
            for value in (self.head, self.child, self.row):
                value["root"] = owner.directory()
            owner.store("owner-launch.json", owner.encode(self.head))
            owner.store("owner-child.json", owner.encode(self.child))
            owner.store("owner-started", b"")
            owner.store("ready.json", self.ready)
            self.ports(self.listeners)
            return SimpleNamespace(pid=221, poll=lambda: None)

        self.start.side_effect = begin
        self.assertEqual(owner.begin(self.request, self.argv), self.row)
        with self.assertRaises(ValueError):
            owner.begin(self.request, self.argv)
        self.ports([])
        with self.assertRaises(FileExistsError):
            owner.begin(self.request, self.argv)
        self.start.assert_called_once()

    def test_waiter_records_one_exact_child_and_empty_pipes_before_exit(self):
        owner.store("owner-intent.json", owner.encode(self.request))

        def wait():
            self.assertEqual(owner.read(self.root / "owner-child.json"), owner.encode(self.child))
            self.assertTrue(owner.absent("owner-exit.json"))
            owner.store("stop", b"")
            return 0

        def start(argv, **kwargs):
            self.assertEqual(argv, ["/usr/bin/python3", "-IB",
                                    "/opt/tui-drivers-a/scripts/integration/linux_acceptance_traffic.py",
                                    "--directory", "/home/vpnfixture/traffic", "serve"])
            self.assertEqual(kwargs, dict(stdin=owner.sp.DEVNULL, stdout=owner.sp.PIPE,
                                          stderr=owner.sp.PIPE, close_fds=True))
            self.assertEqual(owner.read(self.root / "owner-launch.json"), owner.encode(self.head))
            return SimpleNamespace(pid=222, stdout=BytesIO(), stderr=BytesIO(), wait=wait)

        self.start.side_effect = start
        with patch.object(owner.os, "getpid", return_value=221):
            owner.wait_child(self.request, self.argv)
        self.start.assert_called_once()
        self.assertEqual(owner.read(self.root / "owner-exit.json"), owner.encode(self.waited()))
        for name in ("owner-started", "owner-out", "owner-err"):
            self.assertEqual(owner.read(self.root / name), b"")

    def test_changed_process_tree_ready_intent_or_port_never_gets_a_stop_marker(self):
        self.stage()
        self.assertEqual(owner.alive(self.request, self.argv, self.row), self.row)
        child = self.proc / "222"
        for path, body in ((child / "stat", b"222 (fixture) S 221 221 221 " + b"0 " * 15 + b"69"),
                           (child / "stat", b"222 (fixture) S 444 221 221 " + b"0 " * 15 + b"68"),
                           (child / "cmdline", b"other"), (self.proc / "221/status", b"Uid: 5 6 7 8\n"),
                           (self.root / "owner-intent.json", b"{}"), (self.root / "ready.json", self.ready + b"\n")):
            saved = path.read_bytes()
            path.write_bytes(body)
            with self.assertRaises(ValueError):
                owner.finish(self.request, self.argv, self.row)
            self.assertTrue(owner.absent("stop"))
            path.write_bytes(saved)
        rows = self.listeners
        for wrong in (rows[:-1], rows + rows[-1:], rows + [rows[-1].replace(f"{28444:04X}", f"{28443:04X}")],
                      rows[:-1] + [rows[-1].replace("0100007F", "00000000")], rows[:-1] + [rows[-1] + "0"]):
            self.ports(wrong)
            with self.assertRaises(ValueError):
                owner.finish(self.request, self.argv, self.row)
            self.assertTrue(owner.absent("stop"))
        self.start.assert_not_called()

    def finish(self, code):
        self.stage()
        store = owner.store

        def observe(name, data):
            self.assertEqual((name, data), ("stop", b""))
            self.assertEqual(owner.alive(self.request, self.argv, self.row), self.row)
            store(name, data)
            store("owner-out", b"")
            store("owner-err", b"")
            store("owner-exit.json", owner.encode(self.waited(code)))
            for process in ("221", "222"):
                (self.proc / process).rename(self.proc / ("retained-" + process))
            self.ports([])

        with patch.object(owner, "store", side_effect=observe):
            return owner.finish(self.request, self.argv, self.row)

    def test_stop_requires_natural_zero_exit_and_closed_ports(self):
        self.assertEqual(self.finish(0), dict(waited=self.waited(), readySha256=owner.sha(self.ready),
                                              stopSha256=owner.sha(b"")))
        self.quiet.assert_called_once()
        with self.assertRaises(ValueError):
            owner.finish(self.request, self.argv, self.row)
        self.start.assert_not_called()

    def test_failed_wait_preserves_one_stop_marker(self):
        with self.assertRaises(ValueError):
            self.finish(1)
        self.assertEqual(owner.read(self.root / "stop"), b"")
        self.assertEqual(owner.read(self.root / "owner-exit.json"), owner.encode(self.waited(1)))

    def test_private_output_is_bounded_even_for_unexpected_data(self):
        counts = {}
        owner.drain(BytesIO(b"x" * 10000), "owner-err", counts)
        self.assertEqual(counts, {"owner-err": 10000})
        path = self.root / "owner-err"
        self.assertEqual(owner.read(path), b"x" * 4096)
        os.link(path, self.root / "alias")
        with self.assertRaises(ValueError):
            owner.read(path)


if __name__ == "__main__":
    unittest.main()
