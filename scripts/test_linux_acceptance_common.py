"""Host regressions for private receipts and the guest's closed traffic fixture."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from integration import linux_acceptance_common as common
from integration import linux_acceptance_traffic as traffic


class DirectoryTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()


@unittest.skipUnless(os.name == "posix", "POSIX ownership and descriptor-relative receipt publication")
class Receipts(DirectoryTest):
    def setUp(self):
        super().setUp()
        self.root.chmod(0o700)
        boot_path = "/proc/sys/kernel/random/boot_id"
        if sys.platform == "linux":
            boot = Path(boot_path).read_text().strip()
        else:
            # The inventory and publication are real. Only the guest boot identity is synthetic.
            boot = str(uuid.uuid4())

            def guest_path(name):
                self.assertEqual(name, boot_path)
                return SimpleNamespace(read_text=lambda: boot + "\n")

            self.enterContext(patch.object(common, "Path", guest_path))
        self.request = dict(bootId=boot)
        self.raw = self.root / "nested" / "result.json"
        self.raw.parent.mkdir()
        self.raw.write_bytes(b"raw")

    def test_closed_raw_inventory_and_single_publication(self):
        body = hashlib.sha256(b"raw").hexdigest()
        expected = hashlib.sha256(b'{"nested/result.json":"' + body.encode() + b'"}').hexdigest()
        result = common.write_result(self.root, self.request, "run", "passed", {"checked": True})
        receipt = self.root / "result.json"
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
        self.assertEqual(json.loads(receipt.read_bytes()), result)
        self.assertEqual(result["observedBootId"], self.request["bootId"])
        self.assertEqual(result["evidenceSha256"], expected)
        self.assertEqual(common.evidence_digest(self.root), expected)
        with self.assertRaises(FileExistsError):
            common.write_result(self.root, self.request, "run", "unknown", {})
        self.assertEqual(json.loads(receipt.read_bytes()), result)
        self.raw.write_bytes(b"rAw")
        self.assertNotEqual(common.evidence_digest(self.root), expected)

    def test_reject_missing_or_aliased_raw_files_and_public_root(self):
        self.raw.unlink()
        with self.assertRaises(ValueError):
            common.evidence_digest(self.root)
        self.raw.write_bytes(b"raw")
        alias = self.root / "alias"
        for make in (lambda: alias.hardlink_to(self.raw), lambda: alias.symlink_to(self.raw),
                     lambda: alias.symlink_to(self.raw.parent), lambda: os.mkfifo(alias)):
            make()
            with self.assertRaises(ValueError):
                common.evidence_digest(self.root)
            alias.unlink()
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            common.write_result(self.root, self.request, "run", "failed", {})

    def test_replaced_between_stat_and_open(self):
        original = os.open

        def replace(name, *args, **kwargs):
            if name == self.raw.name:
                self.raw.rename(self.root / "old")
                self.raw.write_bytes(b"raw")
            return original(name, *args, **kwargs)

        with patch.object(os, "open", replace), self.assertRaisesRegex(ValueError, "replaced"):
            common.evidence_digest(self.root)

    def test_reboot_identity_and_no_success_claim_on_unknown(self):
        for phase, status, facts in [
                ("before-reboot", "passed", {"ok": True}), ("run", "reboot_required", {"ok": True}),
                ("after-reboot", "passed", {"ok": True}), ("run", "unknown", {"ok": True}),
                ("run", "passed", {}), ("other", "failed", {})]:
            with self.subTest(phase=phase, status=status), self.assertRaises(ValueError):
                common.write_result(self.root, self.request, phase, status, facts)
        earlier = dict(bootId=str(uuid.uuid4()))
        result = common.write_result(self.root, earlier, "after-reboot", "passed", {"checked": True})
        self.assertNotEqual(result["bootId"], result["observedBootId"])


class ControlledTraffic(DirectoryTest):
    def test_capability_exec_keeps_real_user_even_when_cmdline_is_root_owned(self):
        state = self.root / "state"
        runtime = state / "runtime"
        config = runtime / "generation" / "config.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(dict(inbounds=[
            dict(tag="mixed-in", listen="127.0.0.1", listen_port=18232)])))
        proc = self.root / "123"
        proc.mkdir()
        cmdline = proc / "cmdline"
        cmdline.write_bytes(bytes(runtime / "tools/sing-box") + b"\0run\0-c\0" + bytes(config) + b"\0")
        status = proc / "status"
        status.write_text("Uid:\t1001\t1001\t1001\t1001\n")
        original = Path.stat

        def fake_stat(path, *args, **kwargs):
            if path == cmdline:
                return SimpleNamespace(st_uid=0)
            return original(path, *args, **kwargs)

        def fake_proc(path, pattern):
            self.assertEqual(path, Path("/proc"))
            return iter([cmdline if pattern.endswith("/cmdline") else proc])

        with (patch.object(Path, "glob", fake_proc), patch.object(Path, "stat", fake_stat),
              patch.object(traffic.os, "getuid", return_value=1001, create=os.name == "nt")):
            self.assertEqual(traffic.proxy(state), 18232)
            status.write_text("Uid:\t1001\t0\t1001\t1001\n")
            with self.assertRaises(RuntimeError):
                traffic.proxy(state)
            status.write_text("Uid:\t1001\t1001\t1001\t1001\n")
            cmdline.write_bytes(cmdline.read_bytes().replace(bytes(runtime), b"/elsewhere", 1))
            with self.assertRaises(RuntimeError):
                traffic.proxy(state)

    def exchange(self, host, port, path):
        tls = SimpleNamespace(wrap_socket=lambda sock, **kw: contextlib.nullcontext(sock))
        service = SimpleNamespace(root=self.root, name="A", tls=tls)
        request = (b"\x05\x01\x00\x05\x01\x00\x01" + socket.inet_aton(host)
                   + port.to_bytes(2, "big") + b"GET " + path + b" HTTP/1.1\r\n\r\n")
        if os.name == "nt":
            # Winsock rejects MSG_WAITALL on timeout sockets. Feed the same bytes to the relay.
            source, reply = io.BytesIO(request), io.BytesIO()
            peer = SimpleNamespace(settimeout=lambda _: None, recv=lambda n, flags=0: source.read(n),
                                   sendall=reply.write)

            def record(root, name, **fields):
                # The guest log writer requires O_NOFOLLOW.
                with (root / name).open("a") as stream:
                    print(json.dumps(fields), file=stream)

            with patch.object(traffic, "log", record):
                traffic._Relay(peer, ("127.0.0.1", 1234), service)
            return reply.getvalue()
        client, peer = socket.socketpair()
        with client, peer:
            client.settimeout(1)
            client.sendall(request)
            peer.settimeout(1)
            traffic._Relay(peer, ("127.0.0.1", 1234), service)
            return client.recv(8192)

    def test_relay_rejections_distinguish_preflight_command_and_malformed_input(self):
        greeting = b"\x05\x01\x00"
        accepted = b"\x05\x00"
        service = SimpleNamespace(root=self.root, name="A")
        for wire, reply, error, stage, command in [
                (b"", b"", "EOFError", "greeting", "none"),
                (b"\x05", b"", "EOFError", "methods", "none"),
                (b"private", b"", "ValueError", "greeting", "none"),
                (greeting + b"\x05\x03\x00private", accepted, "ValueError", "command", "udp-associate"),
                (greeting + b"\x05\x02\x00", accepted, "ValueError", "command", "bind"),
                (greeting + b"\x05\xff\x00private", accepted, "ValueError", "command", "unknown"),
                (greeting + b"\x04\x03\x00", accepted, "ValueError", "command", "malformed"),
                (greeting + b"\x05\x01\x00\xffprivate", accepted, "ValueError", "address", "connect")]:
            with self.subTest(stage=stage, command=command):
                source, output = io.BytesIO(wire), io.BytesIO()
                peer = SimpleNamespace(settimeout=lambda _: None, recv=lambda n, flags=0: source.read(n),
                                       sendall=output.write)
                with patch.object(traffic, "log") as record:
                    traffic._Relay(peer, ("192.0.2.1", 2345), service)
                self.assertEqual(output.getvalue(), reply)
                record.assert_called_once_with(self.root, "traffic.jsonl", via="A", error=error,
                                               stage=stage, command=command)

    def test_active_management_path_can_read_local_subscription(self):
        body = b"socks://127.0.0.1:28081#A\n"
        (self.root / "subscription").write_bytes(body)
        reply = self.exchange("127.0.0.1", 28444, b"/sub")
        self.assertIn(b"200 OK", reply)
        self.assertTrue(reply.endswith(body))
        event = json.loads((self.root / "subscription.jsonl").read_text())
        self.assertEqual((event["via"], event["sha"]), ("A", hashlib.sha256(body).hexdigest()))

    def test_no_forwarding_or_cross_serving(self):
        for host, port in [("198.51.100.42", 28444), ("127.0.0.1", 22), ("192.0.2.1", 28443)]:
            self.assertEqual(self.exchange(host, port, b"/sub")[2:4], b"\x05\x02")
        self.assertNotIn(b"200 OK", self.exchange("127.0.0.1", 28444, b"/traffic"))
        self.assertNotIn(b"200 OK", self.exchange(traffic.HOST, 28443, b"/sub"))
        self.assertIn(b"vpn-control-A /traffic/example", self.exchange(traffic.HOST, 28443, b"/traffic/example"))
        (self.root / "down-A").touch()
        self.assertEqual(self.exchange(traffic.HOST, 28443, b"/traffic")[2:4], b"\x05\x02")


if __name__ == "__main__":
    unittest.main()
