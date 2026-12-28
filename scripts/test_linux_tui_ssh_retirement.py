"""Rehearse both SSH tasks and their retirement with synthetic files and no native processes."""
from contextlib import ExitStack
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

if __package__:
    from .integration import linux_tui_ssh as task
    from .integration import linux_tui_ssh_evidence as reader
    from .integration import linux_tui_ssh_pair as pair
    from .integration import linux_tui_ssh_retirement as observer
    from .test_linux_tui_ssh_evidence import Bundle
else:
    from integration import linux_tui_ssh as task
    from integration import linux_tui_ssh_evidence as reader
    from integration import linux_tui_ssh_pair as pair
    from integration import linux_tui_ssh_retirement as observer
    from test_linux_tui_ssh_evidence import Bundle


class Identity(unittest.TestCase):
    def test_private_spool_and_read_only_stage(self):
        path = Mock(spec=Path)
        path.resolve.return_value = path
        for uid, mode, folder in ((1000, 0o600, False), (1000, 0o700, True),
                                  (0, 0o444, False), (0, 0o555, True)):
            kind = stat.S_IFDIR if folder else stat.S_IFREG
            fields = dict(st_uid=uid, st_mode=kind | mode, st_nlink=1, st_dev=11, st_ino=12,
                          st_ctime_ns=13, st_size=14)
            path.lstat.return_value = SimpleNamespace(**fields)
            self.assertEqual(observer.ssh_identity(path, uid, folder), [11, 12] if folder else [11, 12, 13, 14])
            changes = [dict(st_uid=1234), dict(st_mode=kind | (mode ^ 0o020)), dict(st_mode=stat.S_IFLNK | mode)]
            if not folder:
                changes.append(dict(st_nlink=2))
            for change in changes:
                path.lstat.return_value = SimpleNamespace(**dict(fields, **change))
                with self.assertRaises(ValueError):
                    observer.ssh_identity(path, uid, folder)


class Retirement(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.busy = None
        os_stub = SimpleNamespace(**vars(os))
        os_stub.getuid = os_stub.geteuid = os_stub.getgid = os_stub.getegid = lambda: 1000
        stack.enter_context(patch.object(observer, "os", os_stub))
        stack.enter_context(patch.object(observer, "Path", self.mapped))
        stack.enter_context(patch.object(observer, "sp", SimpleNamespace(DEVNULL=None, check_output=self.query)))
        stack.enter_context(patch.object(observer, "ssh_identity", self.identity))

    def mapped(self, path):
        self.assertTrue(str(path).startswith("/"))
        return self.root / str(path).lstrip("/")

    def query(self, argv, **kwargs):
        self.assertIn(argv, (["ip", "-o", "route", "show", "192.0.2.0/30"],
                             ["ip", "-o", "link", "show", "type", "tun"]))
        return b"occupied" if self.busy == argv[2] else b""

    def identity(self, path, uid=1000, folder=False):
        self.assertTrue(path.is_relative_to(self.root))
        self.assertEqual(uid == 0, path.is_relative_to(self.root / "opt"))
        s = path.lstat()
        if path.resolve(strict=True) != path or s.st_uid != os.getuid() or path.is_dir() != folder:
            raise ValueError("wrong fixture")
        if folder:
            return [s.st_dev, s.st_ino]
        if not path.is_file() or s.st_nlink != 1:
            raise ValueError("aliased file")
        return [s.st_dev, s.st_ino, s.st_ctime_ns, s.st_size]

    def write(self, path, raw):
        self.assertTrue(path.is_relative_to(self.root))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def prepare(self, case, **options):
        self.root = self.base / case
        example = Bundle(case, **options)
        packet = example.packet()
        plan, pin = example.plan, example.pin
        boot, token = plan["boot"], plan["token"]
        work = self.mapped("/home/vpnfixture") / ("tui-ssh-" + token)
        role = work.parent / f".tui-ssh-once-{boot}-{case}.json"
        stage = self.mapped("/opt") / work.name
        self.write(self.mapped("/proc/sys/kernel/random/boot_id"), boot.encode())
        for name in ("tcp", "tcp6"):
            self.write(self.mapped("/proc/net") / name, b"header\n")
        self.write(stage / "supervisor.py", task.SCRIPT.read_bytes())
        self.write(stage / "plan.json", example.plan_bytes)
        claim = observer.ssh_line(dict(work=str(work), boot=boot, case=case, pin=pin))
        self.write(role, claim)
        self.write(work / "intent.json", claim)
        for name in ("worker.json", "ready.json", "result.json"):
            self.write(work / name, example.files[name])
        for subdir in (("ssh",) if case == "ssh" else ("drop", "traffic")):
            (work / ".desktop-state" / subdir).mkdir(parents=True)
        for _, _, row in task.rows(plan):
            task.workspace(work, row).mkdir(parents=True)
        request = dict(case=case, boot=boot, token=token, plan=pin, worker=example.sub["worker"],
                       ready=observer.ssh_digest(example.files["ready.json"]), status=observer.ssh_digest(packet["status"]))
        return example, packet, request, work, role

    def observe(self, expected, mode, raw=b""):
        output = BytesIO()
        with patch.object(observer, "sys", SimpleNamespace(stdin=SimpleNamespace(buffer=BytesIO(raw)),
                                                         stdout=SimpleNamespace(buffer=output))):
            observer.ssh_record(expected, mode)
        return output.getvalue()

    def test_exact_observation_and_terminal_recheck(self):
        jobs, tokens, plans, closures = [], [], [], []
        boot = None
        for case, offset in (("ssh", 0), ("ssh-drop", 5000)):
            with self.subTest(case=case):
                example, packet, request, work, role = self.prepare(case, offset=offset, boot=boot)
                boot = packet["boot"]
                raw = self.observe(dict(request=request), "seal", packet["archive"])
                seal = json.loads(raw)
                self.assertEqual(seal["archiveSha256"], packet["archive_sha256"])
                output = self.observe(seal, "collect")
                self.assertEqual(output, packet["archive"])
                proof = reader.verify(example.plan_bytes, example.pin, **dict(packet, archive=output))
                self.assertEqual(proof["counts"]["cases"], 6)
                expected = dict(stopped=True, seal=observer.ssh_digest(observer.ssh_line(seal)))
                cleanup = self.observe(seal, "cleanup")
                self.assertEqual(cleanup, observer.ssh_line(expected))
                self.assertEqual(self.observe(seal, "terminal"), b"")
                self.assertTrue(role.exists())
                self.assertEqual((work / "supervised.tar.gz").read_bytes(), output)
                jobs.append(dict(plan=example.plan_bytes, preflight=packet["preflight"], submission=packet["submission"],
                                 statuses=[packet["status"]], seal=raw, archive=output, cleanup=cleanup))
                tokens.append(packet["token"])
                plans.append(example.pin)
                closures.append(expected["seal"])
        proof = pair.verify_pair(jobs, source=packet["source"], boot=boot, tokens=tokens,
                                 plan_sha256=plans, seal_sha256=closures)
        self.assertEqual(proof["cases"]["ssh-drop"]["counts"]["disconnects"], 6)

    def test_bound_and_once_only_seal(self):
        _, packet, request, work, _ = self.prepare("ssh")
        wrapped = dict(request=request)
        path = work / "supervised.tar.gz"
        for raw in (b"", b"bad", b"\x1f\x8b\x08" + b"x" * observer.SSH_LIMIT):
            with self.assertRaises(ValueError):
                self.observe(wrapped, "seal", raw)
            self.assertFalse(path.exists())
        blob = packet["archive"]
        seal = json.loads(self.observe(wrapped, "seal", blob))
        with self.assertRaises(FileExistsError):
            self.observe(wrapped, "seal", blob)
        for key in ("archiveSha256", "bytes", "spool", "work"):
            with self.assertRaises(ValueError):
                self.observe(dict(seal, **{key: None}), "collect")
        retained = work / "prior"
        path.rename(retained)
        path.write_bytes(blob)
        for mode in ("collect", "cleanup", "terminal"):
            with self.assertRaises(ValueError):
                self.observe(seal, mode)
        path.unlink()
        path.symlink_to(retained)
        with self.assertRaises(ValueError):
            self.observe(seal, "terminal")

    def test_identity_change_and_unsettled_worker(self):
        _, packet, request, work, role = self.prepare("ssh-drop")
        seal = json.loads(self.observe(dict(request=request), "seal", packet["archive"]))
        for changed in (dict(boot=request["token"]), dict(plan="0" * 64), dict(ready="0" * 64),
                        dict(status="0" * 64), dict(worker=dict(request["worker"], ticks=1))):
            with self.assertRaises(ValueError):
                self.observe(dict(seal, request=dict(request, **changed)), "terminal")
        f = work / "result.json"
        status = json.loads(f.read_bytes())
        for changed in (dict(cleanup=False), dict(state="unknown"), dict(state="failed")):
            raw = observer.ssh_line(dict(status, **changed))
            self.write(f, raw)
            updated = dict(request, status=observer.ssh_digest(raw))
            with self.assertRaises(ValueError):
                observer.ssh_generation(updated)
        self.write(f, packet["status"])
        self.assertEqual(self.observe(seal, "terminal"), b"")
        self.write(role, b"replaced")
        with self.assertRaises(ValueError):
            self.observe(seal, "terminal")

    def test_lingering_route_or_transport_refuses_closure(self):
        for case in ("ssh", "ssh-drop"):
            example, packet, request, work, _ = self.prepare(case)
            seal = json.loads(self.observe(dict(request=request), "seal", packet["archive"]))
            ready = json.loads(example.files["ready.json"])
            scratch = work / ".desktop-state"
            stale = [work.parent / ".tui-ssh-active", work / "current.json", work / "failure.txt",
                     self.mapped("/proc") / str(request["worker"]["pid"]),
                     self.mapped("/proc") / str(ready["traffic"]["pid"])]
            for _, _, row in task.rows(example.plan):
                stale.extend(task.workspace(work, row) / leaf for leaf in ("activation.port", "frontend.port"))
            if case == "ssh":
                stale.extend(self.mapped("/proc") / str(j["pid"]) for j in ready["jobs"])
                stale.extend((self.mapped("/run/netns") / ready["namespace"],
                              self.mapped("/sys/class/net") / (ready["namespace"] + "s"),
                              scratch / "ssh" / "authorized"))
            else:
                stale.extend((self.mapped("/proc") / str(ready["ssh"]["pid"]),
                              scratch / "drop" / "authorized", scratch / "traffic" / "traffic.key"))
            for path in stale:
                with self.subTest(case=case, leaf=path.name):
                    self.write(path, b"")
                    with self.assertRaises(ValueError):
                        self.observe(seal, "terminal")
                    path.unlink()
            for name in ("tcp", "tcp6"):
                tcp = self.mapped("/proc/net") / name
                self.write(tcp, b"header\n0: 00000000:7033 00000000:0000 0A\n")
                with self.assertRaises(ValueError):
                    self.observe(seal, "cleanup")
                self.write(tcp, b"header\n")
            for resource in (("route", "link") if case == "ssh" else ("link",)):
                self.busy = resource
                with self.assertRaises(ValueError):
                    self.observe(seal, "terminal")
            self.busy = None
            self.assertEqual(self.observe(seal, "terminal"), b"")


if __name__ == "__main__":
    unittest.main()
