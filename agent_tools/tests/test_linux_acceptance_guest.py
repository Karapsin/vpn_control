"""Exercise the fixed deployment contract on synthetic files, with no VM or SSH."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_guest as guest
from scripts.integration import linux_acceptance_boot as boot


def uid():
    return str(uuid.uuid4())


def disk_header(path):
    data = bytearray(528)
    data[:8] = b"QFI\xfb\0\0\0\3"
    data[8:16] = len(data).to_bytes(8, "big")
    data[16:20] = len(bytes(path)).to_bytes(4, "big")
    data[24:32] = (40 << 30).to_bytes(8, "big")
    return bytes(data) + bytes(path)


def save(path, value, mode=0o600):
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    path.chmod(mode)


def load(path):
    return json.loads(path.read_bytes())


@unittest.skipUnless(sys.platform == "linux", "Linux process and KVM records")
class Bootstrap(unittest.TestCase):
    def test_fixed_census_isolated_and_source_bound(self):
        # Do not invoke the census, launch a guest or create a reservation.
        with patch.object(boot.subprocess, "run", side_effect=AssertionError("unexpected launch")):
            command = boot.census_command()
            self.assertEqual(command[:-1], ["/usr/bin/sudo", "-k", "-p", "Capacity census only: ", "--",
                                             "/usr/bin/python3", "-I", "-B", "-S", "-c"])
            self.assertEqual(hashlib.sha256(command[-1].encode()).hexdigest(),
                             "c6ff00058aa1501598cbbdd75302d3639b64ec2e6fc43821013be6cba370017e")
            with patch.object(boot.inspect, "getsource", return_value="pass"), self.assertRaises(ValueError):
                boot.census_command()

    def test_one_shot_measurement_reservation_and_unchanged_launch(self):
        from agent_tools import native_environment
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "ubuntu01"
            tree.mkdir(mode=0o700)
            source = "a" * 40
            inputs = (["fixed", "qemu"], {"distribution": "ubuntu", "sha256": "b" * 64, "sshPort": 24500}, {})
            receipt = {"state": "reserved", "idempotent": False}
            measurement = {"samples": [{"observedAtUnixMs": 10}]}
            with patch.object(boot, "revision", return_value=source), \
                    patch.object(guest, "prepared", return_value=inputs), \
                    patch.object(boot, "capacity", return_value=measurement) as measured, \
                    patch.object(guest, "host_boot", return_value=uid()), \
                    patch.object(native_environment, "reserve_environment", return_value=receipt) as reserve, \
                    patch.object(boot.subprocess, "Popen") as spawn:
                self.assertIs(boot.launch(tree), spawn.return_value)
                measured.assert_called_once_with(tree, 24500)
                deployment = load(tree / "deployment.json")
                self.assertEqual(deployment["role"], tree.name)
                self.assertEqual(load(tree / "reservation.json"), receipt)
                self.assertEqual(reserve.call_args.args[1]["environment"], "linux-" + deployment["deploymentId"])
                self.assertEqual(reserve.call_args.args[1]["measurement"], measurement)
                self.assertEqual(spawn.call_args.args, (inputs[0],))
                self.assertTrue(spawn.call_args.kwargs["start_new_session"])
                with self.assertRaises(ValueError):
                    boot.launch(tree)
                reserve.assert_called_once()
                spawn.assert_called_once()

    def test_changed_launch_after_reservation_never_starts(self):
        from agent_tools import native_environment
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            inputs = (["fixed", "qemu"], {"sshPort": 24500}, {})
            receipt = {"state": "reserved", "idempotent": False}
            with patch.object(boot, "revision", side_effect=["a" * 40, "b" * 40]), \
                    patch.object(guest, "prepared", return_value=inputs), \
                    patch.object(boot, "capacity", return_value={"samples": [{"observedAtUnixMs": 1}]}), \
                    patch.object(native_environment, "reserve_environment", return_value=receipt), \
                    patch.object(boot.subprocess, "Popen") as spawn:
                with self.assertRaisesRegex(ValueError, "changed after reservation"):
                    boot.launch(tree)
                spawn.assert_not_called()
                self.assertEqual(load(tree / "reservation.json"), receipt)
                self.assertFalse((tree / "deployment.json").exists())

    def test_no_import_environment_effects(self):
        source = """import os, sys
sys.path.insert(0, os.getcwd())
before = list(sys.path), dict(os.environ)
from agent_tools import linux_acceptance_guest
assert before == (sys.path, dict(os.environ))
"""
        subprocess.run([sys.executable, "-IB", "-c", source], cwd=boot.REPO, check=True, timeout=20)

    def test_exclusive_receipt_and_no_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            boot.fresh(path)
            boot.save(path, "deployment", {"role": "ubuntu01"})
            with self.assertRaises(ValueError):
                boot.fresh(path)
            with self.assertRaises(FileExistsError):
                boot.save(path, "deployment", {"role": "arch01"})
            self.assertEqual(load(path / "deployment.json"), {"role": "ubuntu01"})


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "Unprivileged local KVM host")
class Guest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = "a" * 40
        self.tree = tree = self.root / ".runtime/linux-kvm-8fGu6Y_3/ubuntu01"
        self.ledger = self.root / ".rag_index/native-environments/reservations.json"
        for parent in (tree.parent.parent, tree.parent, tree, self.ledger.parent.parent, self.ledger.parent):
            parent.mkdir(mode=0o700)
        save(tree.parent / "source", self.source.encode())
        data = b"unit-base-image"
        spec = dict(image="base.img", base="https://unit.invalid/", sha256=hashlib.sha256(data).hexdigest())
        self.use(patch.object(guest.installer, "image_spec", return_value=spec))
        self.use(patch.object(guest, "_system_file", return_value=[88]))
        self.use(patch.object(guest, "QEMU", Path(sys.executable).resolve()))
        self.use(patch.object(guest, "PROC", self.root / "proc"))
        self.pid = 1408
        self.port = 24603
        self.birth = 98765
        self.boot, self.deployment = uid(), uid()
        self.proc = guest.PROC / str(self.pid)
        self.image = image = tree / spec["image"]
        save(image, data, 0o400)
        save(tree / "task.qcow2", disk_header(image))
        save(tree / "seed.iso", b"seed")
        save(tree / "client-key", b"SYNTHETIC-PRIVATE-MARKER")
        public = b"ssh-ed25519 " + b"a" * 68 + b" vpn-install-disposable\n"
        save(tree / "host-key.pub", public)
        save(tree / "client-key.pub", public)
        save(tree / "known-hosts", b"[127.0.0.1]:24603 " + public)
        cmd = guest.installer.qemu_command(tree, guest.QEMU, None, self.port, "kvm")
        url = spec["base"] + spec["image"]
        save(tree / "launch.json", dict(distribution="ubuntu", image=url, verifiedSha256=spec["sha256"],
                                        qemu=cmd, ssh=guest._ssh_arguments(tree, self.port)))
        save(tree / "TASK-OWNED.json", dict(purpose="disposable-public-linux-install", distribution="ubuntu",
                                            sshPort=self.port, image=url, sha256=spec["sha256"]))
        disk = (tree / "task.qcow2").stat()
        birth = dict(qemuPid=self.pid, startTicks=self.birth, diskDevice=disk.st_dev, diskInode=disk.st_ino)
        self.now = time.time() - 2
        save(tree / "deployment.json", dict(role=tree.name, source=self.source, deploymentId=self.deployment,
                                             sshPort=self.port, distribution="ubuntu", image=spec["sha256"],
                                             qemu=cmd, requestedAt=self.now, hostBootId=self.boot,
                                             pidOwner=os.getuid(), allocation="reserved-before-start"))
        save(tree / "birth.json", birth)
        save(tree / "live.json", dict(birth, observed=self.now + .2))
        save(tree / "qemu.pid", f"{self.pid}\n".encode())
        self.populate_admission()
        self.populate_process(cmd)
        self.use(patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected child")))

    def use(self, guard):
        self.addCleanup(guard.stop)
        return guard.start()

    def populate_admission(self):
        last = int(self.now * 1000) - 40
        physical, available = 32 << 30, 24 << 30
        samples = [dict(observedAtUnixMs=t, availableMemoryBytes=available, psi="normal",
                        vmstat=dict(pswpin=0, pswpout=0, oomKill=0)) for t in (last - 60, last)]
        capacity = dict(runningQemuCount=0, runningQemuMiB=0, requestedMiB=6144, swapUsedMiB=0,
                        physicalMiB=32768, availableMiB=24576)
        self.census = self.tree / f"admission-{last * 1000000}.json"
        save(self.census, dict(state="observed", hostBootId=self.boot, vms=[], samples=samples,
                               diskDevice=self.tree.stat().st_dev, diskAvailableBytes=128 << 30,
                               physicalMemoryBytes=physical, swapUsedBytes=0, inventoryComplete=True, capacity=capacity))
        identity = dict(reservationId="env-" + "8" * 32, token="s" * 32, operator="linux-coordinator",
                        hostAlias="archlinux", environment="linux-" + self.deployment)
        plan = dict(ok=True, state="planned", authorization="none", measurementSource="caller-supplied",
                    observationSource="caller-receipt", platform="linux", physicalMemoryBytes=physical,
                    runningConfiguredMemoryBytes=0, reservedMemoryBytes=0, requestedMemoryBytes=6 << 30,
                    headroomBytes=8 << 30, requiredMemoryBytes=14 << 30, availableMemoryBytes=18 << 30,
                    observedAvailableMemoryBytes=available, swapUsedBytes=0, sampleCount=2,
                    reservation=dict(memoryBytes=6 << 30, persisted=False), nativeActionAllowed=False)
        save(self.tree / "reservation.json", dict(ok=True, state="reserved", idempotent=False, identity=identity,
                                                   plan=plan, nativeActionAllowed=False,
                                                   reservation=dict(memoryBytes=6 << 30, allocationState="pending")))
        observation = dict(freshness="fresh", observations=[dict(kind="capacity", observedAtUnixMs=last,
                                                                  outcome="available", source="archlinux",
                                                                  stale=False, unknown=False)])
        identity["id"] = identity.pop("reservationId")
        save(self.ledger, dict(version=1, reservations=[dict(identity, requestedMemoryBytes=6 << 30,
            activeJob="absent", createdAtUnixMs=last + 10, allocationState="pending", lastObservation=observation)]))

    def populate_process(self, argv):
        p = self.proc
        for d in (p / "fd", p / "fdinfo", p / "net", p / "ns", guest.PROC / "self/ns",
                  guest.PROC / "sys/kernel/random"):
            d.mkdir(parents=True)
        save(guest.PROC / "sys/kernel/random/boot_id", self.boot.encode())
        (p / "ns/net").touch()
        (guest.PROC / "self/ns/net").symlink_to(p / "ns/net")
        (p / "exe").symlink_to(guest.QEMU)
        fields = ["S"] + ["0"] * 19
        fields[3], fields[19] = str(self.pid), str(self.birth)
        save(p / "stat", (f"{self.pid} (qemu) " + " ".join(fields)).encode())
        save(p / "cmdline", b"\0".join(os.fsencode(x) for x in argv) + b"\0")
        for fd, file in enumerate(("task.qcow2", "seed.iso", "base.img"), 5):
            (p / "fd" / str(fd)).symlink_to(self.tree / file)
            save(p / "fdinfo" / str(fd), b"flags: 02\n" if fd == 5 else b"flags: 00\n")
        tcp = socket.socket(socket.AF_UNIX)
        monitor = socket.socket(socket.AF_UNIX)
        self.addCleanup(tcp.close)
        self.addCleanup(monitor.close)
        monitor.bind(str(self.tree / "qmp.sock"))
        (self.tree / "qmp.sock").chmod(0o700)
        for name, sock in (("8", tcp), ("9", monitor)):
            (p / "fd" / name).symlink_to(f"/proc/self/fd/{sock.fileno()}")
        real = os.readlink

        def readlink(path, *args, **kwargs):
            value = real(path, *args, **kwargs)
            return real(value) if value.startswith("/proc/self/fd/") else value

        self.use(patch("os.readlink", side_effect=readlink))
        save(p / "net/tcp", (f"header\n0: 0100007F:{self.port:04X} 00000000:0000 0A 0 0 0 {os.getuid()} 0 "
                             f"{os.fstat(tcp.fileno()).st_ino}\n").encode())
        save(p / "net/unix", (f"header\n0: 0 0 00010000 0001 01 {os.fstat(monitor.fileno()).st_ino} "
                              f"{self.tree}/qmp.sock\n").encode())

    def qualify(self):
        return guest.qualify(self.root, self.tree, self.source)

    def test_qualified_prefix_and_mutable_overlay_across_reboot(self):
        original = self.qualify()
        serialized = json.dumps(original)
        self.assertNotIn("SYNTHETIC-PRIVATE-MARKER", serialized)
        self.assertNotIn("s" * 32, serialized)
        self.assertNotIn("a" * 68, serialized)
        with (self.tree / "task.qcow2").open("ab") as stream:
            stream.write(b"guest writes")
        argv = guest.ssh(self.root, json.loads(serialized))
        self.assertEqual(argv[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
        self.assertEqual(argv[-1], "vpnfixture@127.0.0.1")
        self.assertIn("ClearAllForwardings=yes", argv)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("UserKnownHostsFile=" + str(self.tree / "known-hosts"), argv)

    def test_key_alias_wrong_known_host_and_lost_generation(self):
        original = self.qualify()
        path = self.tree / "client-key"
        path.rename(self.tree / "old")
        save(path, b"SYNTHETIC-PRIVATE-MARKER")
        with self.assertRaises(ValueError):
            guest.ssh(self.root, original)
        os.link(path, self.tree / "hardlink")
        with self.assertRaises(ValueError):
            self.qualify()
        path.unlink()
        path.symlink_to(self.tree / "old")
        with self.assertRaises(ValueError):
            self.qualify()
        path.unlink()
        (self.tree / "old").rename(path)
        save(self.tree / "known-hosts", b"foreign")
        with self.assertRaises(ValueError):
            self.qualify()

    def test_ledger_generation_can_change_but_guest_reservation_must_remain(self):
        original = self.qualify()
        current = load(self.ledger)
        save(self.ledger, current)
        self.assertEqual(original, self.qualify())
        current["reservations"][0]["token"] = "x" * 32
        save(self.ledger, current)
        with self.assertRaises(ValueError):
            self.qualify()

    def test_new_base_image_generation_is_rehashed_before_ssh(self):
        with patch.object(guest.hashlib, "file_digest", wraps=hashlib.file_digest) as measure:
            identity = self.qualify()
            guest.ssh(self.root, identity)
            self.assertEqual(measure.call_count, 1)
            self.image.unlink()
            save(self.image, b"fake-base-image", mode=0o400)
            with self.assertRaises(ValueError):
                guest.ssh(self.root, identity)
            self.assertEqual(measure.call_count, 2)

    def test_changed_process_listeners_or_disks(self):
        self.qualify()
        for name, value in (("cmdline", b"other\0"), ("stat", b"12 (other) Z"), ("net/tcp", b""),
                            ("net/unix", b""), ("fdinfo/5", b"flags: 00\n")):
            path = self.proc / name
            old = path.read_bytes()
            save(path, value)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.qualify()
            save(path, old)
        for name in ("5", "6", "7", "8", "9"):
            path = self.proc / "fd" / name
            path.rename(self.root / "moved")
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.qualify()
            (self.root / "moved").rename(path)
        save(self.tree / "task.qcow2", disk_header(self.root / "wrong"))
        with self.assertRaises(ValueError):
            self.qualify()

    def test_wrong_launch_measurement_and_released_guest(self):
        for path, change in ((self.tree / "launch.json", {"ssh": ["ssh", "other"]}),
                             (self.tree / "deployment.json", {"source": "b" * 40}),
                             (self.tree / "TASK-OWNED.json", {"sshPort": 23}),
                             (self.tree / "birth.json", {"qemuPid": self.pid + 1}),
                             (self.census, {"swapUsedBytes": 2 << 30}),
                             (self.census, {"diskAvailableBytes": 32}),
                             (self.tree / "reservation.json", {"plan": {}})):
            original = load(path)
            save(path, dict(original, **change))
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.qualify()
            save(path, original)
        original = self.qualify()
        with self.assertRaises(ValueError):
            guest.ssh(self.root, dict(original, sshPort=self.port + 1))
        save(self.tree / "exit.json", {"exitCode": 0})
        with self.assertRaises(ValueError):
            self.qualify()


if __name__ == "__main__":
    unittest.main()
