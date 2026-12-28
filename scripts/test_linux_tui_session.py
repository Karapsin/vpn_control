"""Synthetic records exercise the one-way live path and the read-only verifier."""
from contextlib import contextmanager
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The private installed terminal session requires Linux")

from scripts.integration.linux_tui_session import Records, Scope, Transcript, encode, sha


class Fake:
    def __init__(self):
        self.opened, self.effects, self.completed = [], [], []
        self.delay = self.clock = 0
        self.lost = self.wrong = False
        self.key = None

    def approve(self, phase, request):
        row = phase.get("request")
        assert sha(encode(row)) == request
        self.key = self.key or str(uuid.uuid4())
        phase.put("decision.json", encode(dict(operation=self.key, request=request, approve=row["phase"],
                                               issued=time.time_ns() + self.clock)))
        self.key = None
        if self.delay:
            time.sleep(self.delay)

    @contextmanager
    def issue(self, index, op, intent):
        self.opened.append((index, op, intent))
        yield self
        assert len(self.completed) == len(self.opened)

    def invoke(self, folder, remote, send):
        assert remote.startswith("guard && ")
        self.effects.append(remote)
        raw = b"OK"
        if send:
            stream = io.BytesIO()
            send(stream)
            payload = stream.getvalue()
            assert folder.get("submission")["transfer"] == {"sha256": sha(payload), "bytes": len(payload)}
            if folder.contains("expected.json"):
                raw = b"".join(f"{h}  ./{k}\n".encode() for k, h in sorted(folder.get("expected").items()))
        if self.lost:
            raise OSError("Uncertain submission")
        folder.put("out", raw)
        folder.put("err", b"error" if self.wrong else b"")
        folder.put("exit", b"0")

    def complete(self, digest):
        self.completed.append(digest)


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.records = Records(Path(self.tmp.name).resolve())
        self.scope = Scope("a" * 40, "build", "T01", "direct", *(str(uuid.uuid4()) for _ in range(3)),
                           "b" * 64, "c" * 64)
        self.owner = Fake()

    def session(self, execute=True):
        return Transcript(self.records, self.scope, "guard", operator=self.owner if execute else None)

    def run_steps(self, live):
        transcript = self.session(live)
        raws = []
        for phase in ("upload", "preflight", "start", "status-001", "seal", "collect", "cleanup"):
            label = "ssh-" + phase
            options = {}
            if phase == "upload":
                options.update(files={"new/driver.py": b"data", "plan.json": b"plan"})
            elif phase == "preflight":
                options.update(before="before", execution="alternate", wire=b"immutable", metadata={"a": b"x"})
            if phase == "collect":
                options.update(archive={"bytes": 2, "archiveSha256": sha(b"OK")},
                               check=lambda path: self.assertEqual(path.read_bytes(), b"OK"))
            elif phase != "upload":
                options.update(check=lambda raw: self.assertEqual(raw, b"OK"))
            transcript.approve(label, {"cases": 1})
            step = transcript.step(label, "action", **options)
            raws.append(step.receipt)
        return transcript.finish({"hashes": raws})

    def test_retains_every_record_and_audit_is_read_only(self):
        live = self.run_steps(True)
        self.assertIn("alternate", self.owner.effects[1])
        self.assertIn("umask 077", self.owner.effects[1])
        self.assertIn(self.scope.boot, self.owner.effects[1])
        pins = self.snapshot()
        self.assertEqual(live, self.run_steps(False))
        self.assertEqual(pins, self.snapshot())
        self.assertEqual(len(self.owner.opened), 7)
        self.assertEqual([x["receipt"] for x in live["jobs"]], self.owner.completed)
        with self.assertRaises(ValueError):
            self.run_steps(True)

    def snapshot(self):
        return {p: (p.lstat().st_mtime_ns, p.lstat().st_ino) for p in self.records.path.rglob("*")}

    def test_lost_or_failed_command_has_no_receipt_and_cannot_repeat(self):
        for fault in ("lost", "wrong"):
            with self.subTest(fault=fault):
                case = self.records.folder(fault, create=True)
                owner = Fake()
                setattr(owner, fault, True)
                t = Transcript(case, self.scope, "guard", operator=owner)
                t.approve("ssh-upload", {"cases": 1})
                for _ in range(2):
                    with self.assertRaises((OSError, ValueError)):
                        t.step("ssh-upload", "upload", files={"a": b"b"})
                self.assertEqual(len(owner.effects), 1)
                self.assertFalse(owner.completed)
                self.assertFalse(case.folder("000-ssh-upload").contains("receipt.json"))
                with self.assertRaises(ValueError):
                    Transcript(case, self.scope, "guard", operator=owner)

    def test_declined_expired_and_unexpected_phases(self):
        t = self.session()
        with self.assertRaises(ValueError):
            t.approve("replay", {"cases": 3})
        with self.assertRaises(ValueError):
            t.approve("install", {"raw": "private text"})
        self.owner.clock = 10**12
        with self.assertRaises(ValueError):
            t.approve("install", {"cases": 1})
        with self.assertRaises(ValueError):
            t.step("install", "run", check=lambda _: True)
        self.assertFalse(self.owner.effects)

    def test_tampering_with_evidence_or_permissions_fails_closed(self):
        self.run_steps(True)
        root = self.records.path
        for relative in ("scope.json", "phase-000-ssh-upload/request.json",
                         "phase-000-ssh-upload/accepted.json", "phase-005-ssh-collect/decision.json",
                         "001-ssh-preflight/execution", "001-ssh-preflight/before", "001-ssh-preflight/a",
                         "000-ssh-upload/out", "002-ssh-start/operation", "002-ssh-start/submission.json",
                         "002-ssh-start/receipt.json", "003-ssh-status-001/exit", "003-ssh-status-001/err",
                         "005-ssh-collect/out", "result.json", "transcript.json"):
            with self.subTest(path=relative):
                path = root / relative
                raw = path.read_bytes()
                path.write_bytes(raw + b"!")
                with self.assertRaises((ValueError, KeyError)):
                    self.run_steps(False)
                path.write_bytes(raw)
        output = root / "005-ssh-collect/out"
        os.link(output, root / "untrusted")
        with self.assertRaises(ValueError):
            self.run_steps(False)
        (root / "untrusted").unlink()
        output.chmod(0o644)
        with self.assertRaises(ValueError):
            self.run_steps(False)
        self.assertEqual(len(self.owner.opened), 7)

    def test_one_effect_for_each_ssh_decision(self):
        t = self.session()
        t.approve("ssh-upload", {"cases": 1})
        with self.assertRaises(ValueError):
            t.approve("ssh-upload", {"cases": 1})
        with self.assertRaises(ValueError):
            t.step("ssh-start", "effect")
        t.step("ssh-upload", "upload", files={"a": b"data"})
        with self.assertRaises(ValueError):
            t.step("ssh-start", "effect")
        self.assertEqual(len(self.owner.effects), 1)
        self.owner.key = self.owner.opened[0][1]
        with self.assertRaises(ValueError):
            t.approve("ssh-start", {"cases": 1})
        self.assertEqual(len(self.owner.effects), 1)

    def test_private_directory_replacement_symlinks_and_exclusive_locks(self):
        self.records.put("token", b"private")
        with self.records.lock("token"), self.assertRaises(BlockingIOError), self.records.lock("token"):
            self.fail()
        (self.records.path / "alias").symlink_to("token")
        with self.assertRaises(ValueError):
            self.records.read("alias")
        original = self.records.folder("original", create=True)
        original.path.rename(original.path.with_name("elsewhere"))
        original.path.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            original.put("token", b"private")

    def test_exact_external_observer_names_for_cold_retirement_review(self):
        for item in ("probe.out", "probe.err", "ready.out", "ready.err", "run.exit", "guest_check.py", "idle.out", "idle.err", "terminal.out", "terminal.err"):
            with self.subTest(item=item):
                path = self.records.path / item
                path.write_bytes(b"observation")
                path.chmod(0o600)
                self.assertEqual(self.records.read(item), b"observation")
                with self.assertRaises(ValueError), self.records.create(item):
                    self.fail("External observations are read only")
        for item in ("run.py", "guest_check.out", "exit.out", "sub/idle.out", "../terminal.out",
                     "other.exit", ".out", "a.out.err", "idle.out\n", "terminal.ERR", "terminal.err\\"):
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.records.read(item)
