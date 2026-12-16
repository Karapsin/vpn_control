"""Real capacity ledger in a temporary home. No host, deployment or credential calls."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import native_fixture_storage as storage

OWNER = "agent_tools.windows_vm_pressure_retirement"
MID = "12345678-1234-4abc-bdef-0123456789ab"
KEY = "windows-" + MID
BOOT = "12345678-1234-4abc-bdef-0123456789ac"
OTHER = "windows-12345678-1234-4abc-bdef-0123456789ad"


def put(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value, sort_keys=True).encode())
    path.chmod(0o600)
    return digest(path)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "ordinary local Linux coordinator")
class PressureRetirement(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = h = Path(temp.name).resolve()
        self.root = root = h / "source"
        root.mkdir(mode=0o700)
        self.op = op = h / ("local-" + MID[:8])
        self.vm = h / ("vc-w-" + MID[:8])
        self.memory = memory = root / ".rag_index/native-environments"
        ledger = h / ".cache/vpn-control-fixture-storage"
        self.ledger = ledger / "storage-plans.json"
        self.ram = memory / "reservations.json"
        self.plans = storage.StoragePlans(ledger)
        put(memory / "lock", b"")
        put(self.ram, {"version": 1, "reservations": [{"environment": OTHER}]})
        fs = {"mount": str(h), "uuid": "00000000-0000-4000-8000-000000000001"}
        self.mock(Path, "home", return_value=h)
        self.filesystem = self.mock(storage, "_filesystem", return_value=fs)
        self.mock(storage.shutil, "disk_usage", return_value=type("Space", (), {"free": 1024**4}))
        for ident, vm in [(OTHER, h / "other"), (KEY, self.vm)]:
            disks = [{"path": str(vm / "disk.qcow2"), "capacityBytes": 70 * storage.GIB},
                     {"path": str(vm / "uefi-vars.fd"), "capacityBytes": 8 * 1024**2}]
            self.plans.reserve(ident, "windows", "start", str(vm), disks, writer_pid=None)
            if ident == OTHER:
                before = put(op.parent / "storage-plans.json", self.ledger.read_bytes())
        claim = load(self.ledger)["plans"][KEY]
        pins = {}
        for name in ("agent_tools/windows_vm_deploy.py", "agent_tools/native_environment.py",
                     "agent_tools/vm_workflow.py", "scripts/native_fixture_storage.py"):
            pins[str(root / name)] = put(root / name, b"# inert\n")
        operator = put(op / "operator.py", b"raise AssertionError('must never execute')\n")
        args = dict(spec=dict(host="archlinux", deploymentId=MID, diskGiB=70, root=str(self.vm)),
                    setup={}, image={"id": "fixture"})
        argfile = op / "arguments.json"
        inputs = put(argfile, args)
        mounts = ["1 2 3 / " + str(p) + " rw" for p in (h, memory)]
        self.host = ("archlinux", BOOT, mounts)
        dirs = {}
        for p in (h, root, op, memory, ledger):
            s = p.lstat()
            dirs[str(p)] = [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]
        packet = dict(ledger=str(ledger), input=str(argfile), inputSha256=inputs, operatorSha256=operator,
                      sourceSha="a" * 40, sourcePins=pins, originalLedgerSha256=before,
                      storageSha256=pins[str(root / "scripts/native_fixture_storage.py")],
                      local=dict(boot=BOOT, filesystem=fs, mounts=mounts, directories=dirs))
        packet_sha = put(op / "packet.json", packet)
        prep = put(root / ".rag_index/windows-vm-preparations" / (MID + ".json"), args)
        self.journal = j = op / "fixture-a-original-start-admitted"
        files = {}
        files["intent.json"] = put(j / "intent.json", dict(deploymentId=MID, storageId=KEY, disks=disks, replayAllowed=False))
        files["storage-admitted.json"] = put(j / "storage-admitted.json", dict(storageId=KEY, claim=claim))
        self.failure = root / ".runtime/windows-vm-preparation-failures" / (MID + "-" + "b" * 32 + ".json")
        fail = put(self.failure, dict(phase="reservation", errorClass="NativeEnvironmentError",
                                      detail="host memory pressure is not normal", vmSubmitted=False))
        files["result.private.json"] = put(j / "result.private.json",
                                           dict(deploymentId=MID, state="blocked", reason="reservation_admission_refused",
                                                vmSubmitted=False, nativeActionAllowed=False, replayAllowed=False))
        files["retained.json"] = put(j / "retained.json", dict(claimRetained=True, originalState="blocked",
                                                            replayAllowed=False, state="original-not-positively-booted"))
        files["closing.json"] = put(j / "closing.json", dict(state="source-custody-closed", errors=[]))
        self.review = dict(deploymentId=MID, sourceSha="a" * 40, operatorSha256=operator, packetSha256=packet_sha,
                           preparationSha256=prep, failureSha256=fail, journal=files,
                           reservationsSha256=digest(self.ram), storageSha256=digest(self.ledger))
        self.review_file = op / "pressure-review.json"
        self.intent = op / "pressure-retirement.intent.json"
        self.closed = op / "pressure-retirement.closed.json"

    def mock(self, obj, field, **kwargs):
        item = patch.object(obj, field, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def retire(self):
        if importlib.util.find_spec(OWNER) is None:
            # The old single public retirement path rejects an unbound writer.
            return self.plans.settle(KEY, retire=True)
        from agent_tools import windows_vm_pressure_retirement as owner
        review = put(self.review_file, self.review)
        with patch.object(owner, "_host", return_value=self.host), patch.multiple(
                owner, DEPLOYMENT=MID, PACKET_SHA256=self.review["packetSha256"], REVIEW_SHA256=review):
            return owner.retire(self.root, self.op, self.memory, review)

    def refused(self, error=storage.FixtureStorageError):
        previous = (self.ledger.read_bytes(), self.ram.read_bytes())
        with self.assertRaises(error):
            self.retire()
        self.assertEqual(previous, (self.ledger.read_bytes(), self.ram.read_bytes()))
        self.assertFalse(self.closed.exists())

    def test_only_unused_original_capacity_is_retired_and_identity_cannot_restart(self):
        original = load(self.ledger)
        ram = self.ram.read_bytes()
        with self.assertRaisesRegex(storage.FixtureStorageError, "writer_unresolved"):
            self.plans.settle(KEY, retire=True)
        self.retire()
        original["plans"][KEY].update(state="retired", workingBytes=0)
        self.assertEqual(original, load(self.ledger))
        self.assertEqual(ram, self.ram.read_bytes())
        self.assertFalse(load(self.closed)["replayAllowed"])
        self.assertTrue(self.intent.exists())
        with self.assertRaises(storage.FixtureStorageError):
            self.retire()
        with self.assertRaises(storage.FixtureStorageError):
            self.plans.reserve(KEY, "windows", "start", str(self.vm), original["plans"][KEY]["disks"], writer_pid=None)

    def test_matching_digests_cannot_excuse_unknowns_or_ambiguous_failure(self):
        for name, change in [("result.private.json", dict(state="unknown")),
                             ("result.private.json", dict(vmSubmitted=True)),
                             ("result.private.json", dict(vmSubmitted=0)),
                             ("retained.json", dict(claimRetained=False)),
                             ("closing.json", dict(errors=["unclosed"])),
                             ("intent.json", dict(replayAllowed=True))]:
            with self.subTest(change=change):
                p = self.journal / name
                raw, stamp = p.read_bytes(), p.stat().st_mtime_ns
                self.review["journal"][name] = put(p, dict(load(p), **change))
                os.utime(p, ns=(stamp, stamp))
                self.refused()
                self.review["journal"][name] = put(p, raw)
                os.utime(p, ns=(stamp, stamp))
        stamp = self.failure.stat().st_mtime_ns
        self.review["failureSha256"] = put(self.failure, dict(load(self.failure), detail="reservation write error"))
        os.utime(self.failure, ns=(stamp, stamp))
        self.refused()
        self.assertFalse(self.intent.exists())

    def test_bound_writer_or_other_changed_claim_keeps_every_byte(self):
        original = self.ledger.read_bytes()
        for key in (KEY, OTHER):
            state = json.loads(original)
            state["plans"][key]["writerPid"] = 1234
            self.review["storageSha256"] = put(self.ledger, state)
            self.refused()
        self.assertFalse(self.intent.exists())

    def test_memory_reservation_blocks_closure(self):
        state = load(self.ram)
        state["reservations"].append({"environment": KEY})
        self.review["reservationsSha256"] = put(self.ram, state)
        self.refused()

    def test_wrong_epoch_or_mount_and_existing_instance(self):
        host = self.host
        self.host = (host[0], MID, host[2])
        self.refused()
        self.host = (host[0], BOOT, [])
        self.refused()
        self.host = host
        self.filesystem.return_value = None
        self.refused()
        self.filesystem.return_value = load(self.op / "packet.json")["local"]["filesystem"]
        self.vm.mkdir()
        self.refused()

    def test_previously_submitted_or_extra_journal_is_protected(self):
        put(self.journal / "unknown.json", {})
        self.refused()

    def test_changed_source_and_missing_lock_are_never_recreated(self):
        put(self.root / "agent_tools/native_environment.py", b"replaced")
        self.refused()
        (self.memory / "lock").unlink()
        self.refused(FileNotFoundError)
        self.assertFalse((self.memory / "lock").exists())

    def test_both_locks_held_and_drift_after_intent_preserves_claims(self):
        import fcntl
        from agent_tools import windows_vm_pressure_retirement as owner
        publish = owner._publish

        def changed(path, receipt):
            for lock in [self.memory / "lock", self.ledger.parent / "storage-plans.lock"]:
                with lock.open("rb") as f, self.assertRaises(BlockingIOError):
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            publish(path, receipt)
            self.vm.mkdir()

        with patch.object(owner, "_publish", side_effect=changed):
            self.refused()
        self.assertTrue(self.intent.exists())
        self.vm.rmdir()
        self.refused()

    def test_unreadable_absence_and_broken_links_are_not_proof(self):
        original = Path.lstat

        def denied(path):
            if path == self.vm:
                raise PermissionError("absent is unproven")
            return original(path)

        with patch.object(Path, "lstat", denied):
            self.refused(PermissionError)
        self.vm.symlink_to(self.home / "missing")
        self.refused()

    def test_detached_memory_copy_and_held_lock_replacement(self):
        from agent_tools import windows_vm_pressure_retirement as owner
        detached = self.home / "detached-copy"
        put(detached / "reservations.json", self.ram.read_bytes())
        put(detached / "lock", b"")
        with patch.object(owner, "_host", return_value=self.host):
            with self.assertRaises(storage.FixtureStorageError):
                owner.retire(self.root, self.op, detached, put(self.review_file, self.review))
        self.assertFalse(self.intent.exists())
        publish = owner._publish

        def swap(path, value):
            publish(path, value)
            (self.memory / "lock").rename(self.memory / "prior-lock")
            put(self.memory / "lock", b"")

        with patch.object(owner, "_publish", side_effect=swap):
            self.refused()
        self.assertTrue(self.intent.exists())

    def test_duplicate_failure_or_changed_review_is_not_authority(self):
        from agent_tools import windows_vm_pressure_retirement as owner
        with self.assertRaises(storage.FixtureStorageError):
            put(self.review_file, self.review)
            owner.retire(self.root, self.op, self.memory, "f" * 64)
        put(self.failure.with_name(MID + "-" + "d" * 32 + ".json"), self.failure.read_bytes())
        self.refused()
        self.assertFalse(self.intent.exists())

    def test_ambiguous_save_preserves_fence_and_does_not_claim_success(self):
        with patch.object(storage.StoragePlans, "_save", side_effect=OSError("ambiguous write")):
            self.refused(OSError)
        self.assertTrue(self.intent.exists())
        self.refused()

    def test_unrelated_case_cannot_supply_its_own_review(self):
        from agent_tools import windows_vm_pressure_retirement as owner
        previous = self.ledger.read_bytes(), self.ram.read_bytes()
        review = put(self.review_file, self.review)
        with patch.object(owner, "_host", return_value=self.host):
            with self.assertRaises(storage.FixtureStorageError):
                owner.retire(self.root, self.op, self.memory, review)
        self.assertEqual(previous, (self.ledger.read_bytes(), self.ram.read_bytes()))
        self.assertFalse(self.intent.exists())

    def test_lost_reply_after_the_durable_write_keeps_the_original_fence(self):
        save = storage.StoragePlans._save
        original = load(self.ledger)
        ram = self.ram.read_bytes()

        def lost_reply(plans, value):
            save(plans, value)
            raise OSError("lost write acknowledgement")

        with patch.object(storage.StoragePlans, "_save", lost_reply):
            with self.assertRaisesRegex(OSError, "lost write acknowledgement"):
                self.retire()
        self.assertTrue(self.intent.exists())
        self.assertFalse(self.closed.exists())
        original["plans"][KEY].update(state="retired", workingBytes=0)
        self.assertEqual(load(self.ledger), original)
        self.assertEqual(self.ram.read_bytes(), ram)
        self.refused()
