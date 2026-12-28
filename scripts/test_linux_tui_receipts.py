"""Deterministic, synthetic installed-package journals. No product or guest execution."""

from collections import Counter
import gzip
import hashlib
import io
from itertools import count
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import unittest
import uuid

if sys.platform != "linux":
    reason = "The installed Linux package reader checks Linux ownership and file descriptors"
    if __name__ == "__main__":
        print("SKIP", reason)
        sys.exit(0)
    raise unittest.SkipTest(reason)

if __package__:
    from .integration import linux_tui_collect as collector, linux_tui_receipts as receipts
else:
    from integration import linux_tui_collect as collector, linux_tui_receipts as receipts

RUN = "pass-test_001"
ROOT = f"tui/{RUN}/"
HOME = "/home/vpnfixture/tui/"
STAGE = "/opt/tui-input/"
LAUNCHER = "/usr/local/bin/vpn-control"
BIN = "/opt/vpn-control/bin/vpn-control"
SCENARIO = "scripts/linux_tui_scenarios.py"
REVIEWED = "94262bd6712d51d9030255710c558d7284e11e51607243a927527421ea42e709"
METHODS = ("keyboard", "mixed", "mouse")
CASES = ("smoke", "locations", "routing", "subscriptions", "preferences",
         "credentials", "language", "conflict", "operations")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def manifest_pin(stage):
    return digest((json.dumps(stage, sort_keys=True, indent=2) + "\n").encode())


def menu(label):
    return repr(re.compile("^" + re.escape(label) + r"(?:\s|$)"))


def event_path(case, method="mixed", backend="pty"):
    return f"{ROOT}{backend}/{backend}-{method}-{case}/events.jsonl"


class Trace:
    """One terminal case. Use generic controls only for uninspected gestures."""

    def __init__(self, package, backend, method, case):
        self.package, self.method, self.case = package, method, case
        self.prefix = event_path(case, method, backend).removesuffix("events.jsonl")
        self.folder = HOME + self.prefix.removeprefix("tui/") + "Files 東京/"
        self.rows, self.inputs = [], {}
        self.controller, self.subscription = package.identifier(), package.identifier()
        getattr(self, case)()
        self.event("passed")
        package.files[self.prefix + "events.jsonl"] = b"".join(map(encode, self.rows))

    def event(self, event, **values):
        self.rows.append(dict(event=event, time=next(self.package.clock), **values))

    def open(self, client, controls):
        name = f"tty-{client}"
        prefix = self.prefix + name + "/"
        tty = b"1:" * 35 + b"1\n"
        for field, raw in dict(before=tty, after=tty, size=b"38 120\n", app=encode(next(self.package.ids))).items():
            self.package.files[prefix + field] = raw
        self.event("open", client=name, pid=next(self.package.ids))
        self.event("attached", client=name, controller=self.controller)
        self.active = self.inputs[client] = Counter()
        self.gestures(*(["Synthetic control"] * controls))

    def counts(self, client):
        self.event("input-counts", **self.inputs[client])

    def restored(self, client):
        self.event("restored", client=f"tty-{client}")

    def detach(self, client=1):
        self.counts(client)
        self.restored(client)

    def gestures(self, *targets, mouse_first=False):
        for index, target in enumerate(targets):
            if target:
                self.event("action", target=target)
            if self.method == "mouse" or (self.method == "mixed" and (index % 2 == 0) == mouse_first):
                self.event("mouse", button=1, repeat=1, point=[14, 8])
                self.active["mouse"] += 1
            elif target:
                self.event("key", key={"Back": "Escape", "Close": "Escape", "Exit": "q"}.get(target, "Return"))
                self.active["keys"] += 1
            if target is None:
                self.event("text", field="File name", private=False)
                self.active["text"] += 1

    def cli(self, command, status=0):
        self.event("cli", command=command, status=status,
                   stdoutSha256=digest(b"" if status == 2 else b"synthetic stdout"),
                   stderrSha256=digest(b"synthetic stderr" if status == 2 else b""))

    def read(self, revision, *args, operation=None, cancelled=False):
        self.cli(["--json", "--controller-id", self.controller, *args], 130 if cancelled else 0)
        self.event("reply", controllerId=self.controller, configurationRevision=revision,
                   requestId=self.package.identifier(), operationId=operation, final=True,
                   code="CANCELLED" if cancelled else "OK")

    def status(self, revision):
        self.read(revision, "status")

    def close(self, revision):
        self.read(revision, "--if-revision", str(revision), "quit", operation=self.package.identifier())
        self.event("closed", controller=self.controller)
        self.controller = self.package.identifier()

    def finish(self, revision):
        self.detach()
        self.status(revision)
        self.close(revision)

    def resize(self, columns, rows):
        self.event("resize", columns=columns, rows=rows)
        self.event("resize", columns=120, rows=38)

    def smoke(self):
        self.cli(["tui", "--help"])
        self.cli(["tui"], 2)
        self.open(1, 33)
        self.resize(64, 11)
        self.status(0)
        self.detach()
        self.status(3)
        self.read(3, "settings", "show")
        self.read(3, "routing", "show")
        self.status(3)
        self.close(3)

    def import_files(self):
        self.open(2, 8)
        self.status(0)
        selector = "1" if self.case == "locations" else self.subscription
        self.read(0, self.case, "show", selector)
        self.detach(2)
        original = "東京 edited.txt" if self.case == "locations" else "東京 source.txt"
        for revision, flag, name in ((1, "--input", original), (2, "--qr-image", "東京 QR.png")):
            self.read(revision, "--if-revision", str(revision - 1), self.case, "update", selector,
                      flag, self.folder + "Δ directory/" + name, operation=self.package.identifier())
            self.read(revision, self.case, "show", selector)

    def locations(self):
        self.open(1, 36)
        self.read(4, "locations", "list")
        self.status(4)
        self.read(4, "locations", "list")
        self.read(4, "locations", "show", "Edited")
        self.read(4, "locations", "export", "--output", self.folder + "CLI export.json")
        for revision in (5, 6, 7, 8):
            self.read(revision, "locations", "list")
            if revision in (6, 8):
                self.read(revision, "locations", "show", "Edited")
        self.read(9, "locations", "show", "1")
        self.gestures("QR", "▸ Δ directory/", "東京 QR.png", "Save", "Exit")
        self.read(10, "locations", "show", "1")
        self.finish(10)
        self.import_files()
        self.read(2, "locations", "list")
        self.status(2)
        self.status(2)
        self.close(2)

    def subscriptions(self):
        self.open(1, 15)
        self.read(1, "subscriptions", "list")
        self.read(3, "source", "show")
        self.read(4, "source", "show")
        self.read(5, "subscriptions", "show", self.subscription)
        self.gestures("QR", "▸ Δ directory/", "東京 QR.png", "Save", "Exit")
        self.read(6, "subscriptions", "show", self.subscription)
        self.finish(6)
        self.import_files()
        self.read(2, "source", "show")
        self.open(3, 5)
        self.read(4, "subscriptions", "list")
        self.detach(3)
        self.status(4)
        self.close(4)

    def routing(self):
        self.open(1, 27 if self.method == "keyboard" else 28)
        self.read(1, "routing", "show")
        self.read(3, "routing", "show")
        self.read(3, "routing", "export", "--output", self.folder + "CLI export.json")
        for revision in (4, 5, 6, 7):
            self.read(revision, "routing", "show")
        self.gestures("Import · File", "▸ Pages-test_001/", "▶", "◀", "▶", "zz-routing.json", "Confirm")
        self.read(8, "routing", "show")
        self.gestures(menu("Direct Domains ·"), "▶", "◀", "▶", "− site-100.test", "Save", mouse_first=True)
        self.read(9, "routing", "show")
        self.gestures("Exit", mouse_first=True)
        self.finish(9)

    def preferences(self):
        self.open(1, 29)
        self.read(1, "settings", "show")
        self.read(2, "settings", "show")
        items = [menu("Subscription Auto-Refresh " + suffix) for suffix in ("·", "‹")]
        self.gestures(*items, "Custom interval", "−24:00", "+1:00", "+0:01", "Find best after refresh", "Save")
        self.read(3, "settings", "show")
        self.gestures(*items, "Every hour", "Save", *items, "Off", "Save")
        for revision in (5, 5, 6, 7, 8):
            self.read(revision, "settings", "show")
        self.finish(8)

    def credentials(self):
        self.open(1, 11)
        self.read(0, "ssh", "key", "status")
        self.gestures("fixture key")
        self.read(1, "ssh", "key", "status")
        self.read(1, "settings", "show")
        self.gestures("replacement key")
        self.read(2, "ssh", "key", "status")
        self.read(2, "settings", "show")
        self.read(3, "settings", "show")
        self.gestures("Export Diagnostics", "Save", "Back")
        self.read(3, "operations", "list")
        job = self.package.identifier()
        self.gestures("Operations", repr(re.compile(re.escape(job) + "$")), "Export Diagnostics",
                      None, "Save", mouse_first=True)
        self.read(3, "operations", "wait", job, "--output", self.folder + "CLI diagnostics.txt", operation=job)
        self.gestures("Close", "Close", "Exit")
        self.finish(3)

    def language(self):
        self.open(1, 8)
        self.resize(58, 20)
        self.read(1, "settings", "show")
        self.read(2, "settings", "show")
        self.finish(2)

    def conflict(self):
        self.open(1, 10)
        self.open(2, 10 if self.method == "mouse" else 9)
        self.status(1)
        self.status(1)
        self.detach(2)
        self.read(1, "settings", "show")
        self.status(1)
        self.close(1)
        self.active = self.inputs[1]
        self.gestures("Reconnect to the controller")
        self.read(0, "settings", "show")
        self.status(0)
        self.status(0)
        self.event("closed", controller=self.controller)
        self.detach()

    def operations(self):
        self.open(1, 7)
        self.status(1)
        self.read(1, "operations", "list")
        self.counts(1)
        self.open(2, 0)
        job = self.package.identifier()
        self.gestures("Operations", repr(re.compile(re.escape(job) + "$")),
                      "Status", "Wait for completion", "Cancel", "Confirm")
        self.read(1, "operations", "wait", job, operation=job, cancelled=True)
        self.gestures("Close", "Close", "Exit")
        self.detach(2)
        self.restored(1)
        self.status(1)
        self.status(1)
        self.close(1)


class Upgrade:
    """Build a synthetic Arch upgrade with deterministic identities and a migrated value."""

    def __init__(self):
        self.files, self.ids, self.clock = {}, count(100), count(1)
        self.pins = dict(family="arch", mode="upgrade", boot=self.identifier(), source="b" * 40,
                         baseSource="a" * 40, baseVersion="1.0.1", targetVersion="1.0.2", passName=RUN)
        manifest = self.manifest()
        self.pins["manifestSha256"] = manifest_pin(manifest)
        self.pins["targetSha256"] = manifest["files"][manifest["packages"]["target"]]["sha256"]
        self.identity = dict(boot=self.pins["boot"], evidence=HOME[:-1], manifestSha256=self.pins["manifestSha256"])
        self.files["tui/intent.json"] = encode(dict(self.identity, mode="upgrade", input=manifest))
        installs = {label: self.install(label, manifest) for label in ("base", "target")}
        self.files["tui/installed.json"] = encode(dict(self.identity, mode="upgrade", installations=installs))
        self.exercise(manifest, installs["target"]["tree"][LAUNCHER])

    def identifier(self):
        return str(uuid.UUID(int=next(self.ids), version=4))

    def manifest(self):
        stage = dict(family="arch", baseSha=self.pins["baseSource"], targetSha=self.pins["source"],
                     packages={}, files={})
        files = ["base/SHA256SUMS.txt", "base/update-manifest.json", "scripts/integration/linux_tui_package.py"]
        files.extend("scripts/linux_tui_" + module + ".py" for module in
                     ("acceptance", "input", "terminal", "scenarios", "xterm"))
        for label in ("base", "target"):
            version = stage[label + "Version"] = self.pins[label + "Version"]
            package = stage["packages"][label] = f"{label}/vpn-control-{version}.tar.gz"
            files.extend([package, label + "/arch_install.sh", label + "/install_arch_desktop_update.sh"])
        stage["files"] = {name: dict(sha256=digest(name.encode()), size=1) for name in files}
        stage["files"][SCENARIO]["sha256"] = REVIEWED
        return stage

    def record(self, root, command, argv, output=None):
        prefix = root + command + "."
        self.files[prefix + "intent"] = encode(dict(argv=argv, time=next(self.clock)))
        self.files[prefix + "pid"] = encode(dict(pid=next(self.ids), time=next(self.clock)))
        if callable(output):
            output = output()
        self.files[prefix + "exit"] = encode(dict(rc=0, time=next(self.clock)))
        if output is not None:
            self.files[prefix + "out"] = output

    def install(self, label, stage):
        root, bundle = "tui/" + label + "/", HOME + label + "/"
        version, epoch = stage[label + "Version"], self.identifier()
        if label == "target":
            argv = ["sudo", "-n", "bash", STAGE + "target/install_arch_desktop_update.sh",
                    bundle + "vpn-control-arch-update"]
        else:
            argv = ["bash", bundle + "build-input/scripts/arch_install.sh", "--skip-deps", "--skip-build", "--no-start"]
        self.record(root, "install", argv)
        self.record(root, "capabilities", ["getcap", "/opt/vpn-control/bin/sing-box"],
                    b"/opt/vpn-control/bin/sing-box cap_net_admin,cap_net_raw=ep\n")
        binary = [LAUNCHER, "--state-dir", HOME + "Migration 東京"]
        self.record(root, "version", binary + ["--version"], version.encode())
        self.files[root + "controller.pid"] = encode(dict(pid=next(self.ids), time=next(self.clock)))
        revision = 0
        commands = ["status", "read"] + (["save", "reread"] if label == "base" else []) + ["check-off", "quit"]
        for name in commands:
            args = binary + ["--json"]
            if name != "status":
                args.extend(["--controller-id", epoch])
            operation = None
            if name in ("save", "quit"):
                operation = self.identifier()
                args.extend(["--if-revision", str(revision)])
            data = {}
            if name in ("status", "check-off"):
                args.append("status")
                data["runtimeRunning"] = False
            elif name == "quit":
                args.append("quit")
            else:
                setting = "validation.batch-size"
                data[setting] = 3 if label == "base" and name == "read" else 7
                if name == "save":
                    args.extend(["settings", "set", setting, "7"])
                    revision += 1
                else:
                    args.extend(["settings", "show", setting])
            reply = dict(requestId=self.identifier(), controllerId=epoch, operationId=operation,
                         final=True, schemaVersion=1, ok=True, code="OK", configurationRevision=revision, data=data)
            self.record(root, name, args, encode(reply))
        paths = (LAUNCHER, BIN, "/opt/vpn-control/lib/app/desktopApp-a.jar", "/opt/vpn-control/bin/sing-box",
                 "/usr/share/applications/vpn-control.desktop")
        report = dict(controller=epoch, version=version, sentinel=7, workspaceSha256=digest(b"synthetic"),
                      packageSha256=stage["files"][stage["packages"][label]]["sha256"],
                      tree={path: digest((label + path).encode()) for path in paths})
        self.files[root + "result.json"] = encode(report)
        return report

    def exercise(self, stage, launcher):
        inputs = {STAGE + name: details["sha256"] for name, details in stage["files"].items()
                  if name.startswith("scripts/linux_tui_")}
        inputs[LAUNCHER] = launcher
        for backend in ("pty", "xterm"):
            def run():
                lines = []
                for method in METHODS:
                    for case in CASES:
                        Trace(self, backend, method, case)
                        lines.append(f"[linux-tui] {backend}-{method}-{case}")
                return ("\n".join(lines + ["[linux-tui] 27 cases passed"]) + "\n").encode()

            argv = ["/usr/bin/python3", "-EBs", STAGE + "scripts/linux_tui_acceptance.py",
                    "--launcher", LAUNCHER, "--tier", "full", "--method", "all", "--terminal", backend,
                    "--evidence", HOME + RUN + "/" + backend]
            self.record(ROOT, backend, argv, run)
            self.files[ROOT + backend + ".err"] = b""
            self.files[ROOT + backend + "/inputs.json"] = encode(inputs)
        results = dict(pty="passed", xterm="passed")
        self.files[ROOT + "result.json"] = encode(dict(self.identity, results=results, tier="full", method="all"))


class InstalledReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sample = Upgrade()
        cls.files, cls.pins = sample.files, sample.pins
        issued = collector.issue_plan(family="arch", kind="upgrade", token=sample.identifier(),
                                      boot=sample.pins["boot"], pass_name=RUN, source_sha=sample.pins["source"],
                                      manifest_sha256=sample.pins["manifestSha256"],
                                      names=receipts.receipt_names(sample.pins))
        cls.plan = json.loads(issued)
        cls.archive, cls.size = collector._compress(cls.plan, lambda path, limit: sample.files[path])
        cls.tar = gzip.decompress(cls.archive)
        with tarfile.open(fileobj=io.BytesIO(cls.tar), mode="r:") as archive:
            cls.entries = {m.name: m for m in archive}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "sample.tar.gz"
        self.path.touch(mode=0o600)
        self.path.write_bytes(self.archive)

    def verify(self, **edits):
        pins = dict(self.pins, archiveSha256=digest(self.archive))
        return receipts.verify(self.path, pins | edits)

    def reject_archive(self, data, *, malformed=False):
        # Recompute the digest so the malformed content reaches the parser.
        self.path.write_bytes(data)
        pin = digest(data)
        if malformed:
            # Even inert replacement data must fail before any semantic checks.
            with self.assertRaises((ValueError, EOFError, OSError, tarfile.TarError)):
                receipts._read(self.path, dict(self.pins, archiveSha256=pin), False)
        with self.assertRaisesRegex(ValueError, "^Invalid installed TUI evidence$"):
            self.verify(archiveSha256=pin)

    def test_strict_archive_to_proof(self):
        proof = self.verify()
        self.assertEqual(len(self.entries), 471)
        self.assertEqual(self.plan["names"], sorted(self.files))
        self.assertEqual(self.size, sum(map(len, self.files.values())))
        self.assertEqual(proof["receiptSha256"], {k: digest(v) for k, v in self.files.items()})
        self.assertEqual(proof["stageSha256"][SCENARIO], REVIEWED)
        self.assertNotEqual(proof["installedSha256"]["base"], proof["installedSha256"]["target"])
        for backend in ("pty", "xterm"):
            for method, actions in zip(METHODS, (268, 269, 270)):
                counts = proof["methods"][backend + "-" + method]
                self.assertEqual([counts[k] for k in ("passed", "action", "reply", "restored", "closed")],
                                 [9, actions, 97, 14, 12])
                self.assertEqual(counts["mouse"] == 0, method == "keyboard")
                self.assertEqual(counts["key"] == 0, method == "mouse")

    def test_seal_status_collect_and_validate_selected_files(self):
        # Use a private synthetic directory and a no-op identity callback. No guest entry point runs.
        self.addCleanup(os.umask, os.umask(0o077))
        home = self.path.parent
        for path, data in self.files.items():
            source = home / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(data)
        (home / "tui/target/install.out").write_bytes(b"synthetic excluded transcript")
        fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        seal = collector._session(fd, self.plan, "seal", None, lambda: None)
        self.assertEqual(collector._session(fd, self.plan, "status", None, lambda: None), seal)
        pin = json.loads(seal)["archiveSha256"]
        collected = collector._session(fd, self.plan, "collect", pin, lambda: None)
        self.assertEqual(collected, self.archive)
        self.path.write_bytes(collected)
        proof = self.verify(archiveSha256=pin)
        self.assertEqual(proof["archiveSha256"], pin)
        self.assertNotIn("tui/target/install.out", proof["receiptSha256"])

    def test_external_pins_cannot_be_substituted(self):
        wrong = dict(family="deb", mode="fresh", boot=str(uuid.UUID(int=42, version=4)), source="c" * 40,
                     baseSource="d" * 40, baseVersion="1.0.0", targetVersion="1.0.3", passName="pass-test_002",
                     manifestSha256="e" * 64, targetSha256="f" * 64, archiveSha256="0" * 64)
        for key, value in wrong.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(**{key: value})

    def test_stage_rejects_replaced_driver_even_with_a_new_manifest_digest(self):
        stage = json.loads(self.files["tui/intent.json"])["input"]
        stage["files"][SCENARIO]["sha256"] = digest(b"synthetic replacement")
        with self.assertRaises(ValueError):
            receipts._stage(stage, dict(self.pins, manifestSha256=manifest_pin(stage)))

    def test_archive_file_must_be_private_regular_and_unaliased(self):
        alias = self.path.with_name("alias")
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.verify()
        self.path.chmod(0o600)
        os.link(self.path, alias)
        with self.assertRaises(ValueError):
            self.verify()
        self.path.unlink()
        self.path.symlink_to(alias)
        with self.assertRaises(ValueError):
            self.verify()

    def test_truncation_oversize_and_invalid_tail_even_with_matching_digest(self):
        end = self.entries[next(reversed(self.entries))]
        last = end.offset_data + ((end.size + 511) // 512) * 512
        for data in (self.archive[:-1], self.archive[:len(self.archive) // 2], bytes((4 << 20) + 1),
                     gzip.compress(self.tar[:last] + bytes(512), mtime=0),
                     gzip.compress(self.tar + b"x", mtime=0)):
            with self.subTest(length=len(data)):
                self.reject_archive(data, malformed=True)

    def test_aggregate_read_limit_applies_before_semantic_validation(self):
        # Individually legal members, collectively over the 2 MiB package limit.
        padded = b"".join(self.member(name, raw.ljust(65536) if name.endswith("/events.jsonl") else raw)
                          for name, raw in sorted(self.files.items())) + bytes(1024)
        self.assertLess(len(padded), 4 << 20)
        self.reject_archive(gzip.compress(padded, mtime=0), malformed=True)

    def test_missing_case_duplicate_member_extra_file_and_member_limits(self):
        item = self.entries[event_path("operations")]
        stop = item.offset_data + ((item.size + 511) // 512) * 512
        prefix, suffix = self.tar[:item.offset], self.tar[stop:]
        body = self.tar[item.offset:stop]
        for replacement in (b"", body * 2, self.member("tui/unlisted", b"unrelated") + body,
                            self.member("../escape", b"unrelated") + body, self.member(item.name, b"x" * 65537)):
            with self.subTest(length=len(replacement)):
                self.reject_archive(gzip.compress(prefix + replacement + suffix, mtime=0), malformed=True)

    @staticmethod
    def member(name, raw):
        entry = tarfile.TarInfo(name)
        entry.size, entry.mode = len(raw), 0o600
        return entry.tobuf(format=tarfile.USTAR_FORMAT) + raw + bytes(-len(raw) % 512)

    def test_operation_case_and_install_receipts_cannot_be_replaced(self):
        for path, before, after in (
            (event_path("operations"), b'"code":"CANCELLED"', b'"code":"OK"'),
            (event_path("language"), b'"event":"passed"', b'"event":"failed"'),
            (ROOT + "xterm.out", b"xterm-mixed-routing", b"xterm-mixed-language"),
            (ROOT + "pty/inputs.json", REVIEWED.encode(), b"0" * 64),
            ("tui/target/read.out", b'"validation.batch-size":7', b'"validation.batch-size":3'),
            ("tui/base/install.exit", b'"rc":0', b'"rc":1'),
            ("tui/target/install.intent", b"install_arch_desktop_update", b"arch_install"),
        ):
            with self.subTest(path=path):
                original = self.files[path]
                self.assertIn(before, original)
                item = self.entries[path]
                end = item.offset_data + ((item.size + 511) // 512) * 512
                replacement = self.member(path, original.replace(before, after, 1))
                self.reject_archive(gzip.compress(self.tar[:item.offset] + replacement + self.tar[end:], mtime=0))

    def test_terminal_restore_and_ordered_input_boundaries(self):
        def reject(path, raw):
            files = self.files | {path: raw}
            with self.subTest(member=path), self.assertRaises(ValueError):
                receipts._check(files, dict(self.pins, archiveSha256=digest(self.archive)))

        folder = event_path("routing").removesuffix("events.jsonl") + "tty-1/"
        reject(folder + "after", b"changed\n")
        reject(folder + "size", b"37 120\n")
        for case, before, after in (
            ("preferences", "−24:00", "+1:00"),
            ("routing", "− site-100.test", "− site-099.test"),
            ("credentials", "File name", "Other"),
            ("operations", "Wait for completion", "Cancel"),
        ):
            path = event_path(case)
            self.assertIn(before.encode(), self.files[path])
            reject(path, self.files[path].replace(before.encode(), after.encode(), 1))

    def test_matching_totals_do_not_replace_operation_identity_or_input_order(self):
        path = event_path("operations")
        original = [json.loads(row) for row in self.files[path].splitlines()]
        reply = next(i for i, row in enumerate(original) if row.get("code") == "CANCELLED")
        action = next(i for i, row in enumerate(original) if row.get("target") == "Wait for completion")
        first, second = [i for i, row in enumerate(original) if row["event"] == "input-counts"]
        other = original[reply]["requestId"]
        wrong_request = [*original[reply - 1]["command"][:-1], other]
        for changes in (
            {reply: dict(operationId=other)},
            {reply - 1: dict(command=wrong_request)},
            {reply: dict(final=False)},
            {first: dict(keys=original[first]["keys"] + 1), second: dict(keys=original[second]["keys"] - 1)},
            {action: dict(target="Cancel"), action + 2: dict(target="Wait for completion")},
        ):
            mutated = b"".join(encode(row | changes.get(i, {})) for i, row in enumerate(original))
            self.assertNotEqual(mutated, self.files[path])
            with self.subTest(fields=changes), self.assertRaises(ValueError):
                receipts._check(self.files | {path: mutated}, dict(self.pins, archiveSha256=digest(self.archive)))


if __name__ == "__main__":
    unittest.main()
