"""Synthetic package transactions with the real bounded collector and receipt reader."""
from dataclasses import replace
from itertools import count
import json
from pathlib import Path
import re
import shlex
import tempfile
import unittest
import uuid

from scripts import test_linux_tui_receipts as samples
from scripts.integration import linux_tui_collect as collector
from scripts.integration import linux_tui_package as package
from scripts.integration import linux_tui_package_recipe as recipe
from scripts.integration import linux_tui_upload as transfer
from scripts.integration.linux_tui_recipe import (
    ARCHIVE, DRIVER, DRIVERS, HOME, PACK, Guest, Result, canonical, document, sha,
)

TARGETS = {
    "deb": "desktopApp/build/compose/binaries/main/deb/vpn-control_2.4.0-1_amd64.deb",
    "rpm": "desktopApp/build/compose/binaries/main/rpm/vpn-control-2.4.0-1.x86_64.rpm",
    "arch": "dist/arch/vpn-control-arch-x86_64-2.4.0.tar.gz",
}
RUNTIME = "desktopApp/src/main/resources/bin/linux-amd64/sing-box"
DIST = {"deb": "ubuntu", "rpm": "fedora", "arch": "arch"}
ROOT = "tui/" + samples.RUN + "/"
BOOT, DEPLOYMENT, TOKEN, CORRELATION = [str(uuid.UUID(int=i, version=4)) for i in range(1, 5)]


def line(item):
    return (json.dumps(item, sort_keys=True) + "\n").encode()


def manifest(files, family, source):
    data = dict(family=family, baseSha=package.BASE_SHA, targetSha=source, baseVersion="2.3.19", targetVersion="2.4.0",
                packages=dict(base="base/" + package.package_name(family, "2.3.19"),
                              target="target/" + Path(TARGETS[family]).name),
                files={k: dict(size=len(v), sha256=sha(v)) for k, v in files.items() if k != "manifest.json"})
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def fixture(family="deb", mode="fresh", warning=False):
    drivers = {key: key.encode() for key in recipe._DRIVERS}
    # These admitted scripts are inert bytes. No guest code is started.
    scripts = Path(package.__file__).parent.parent
    for name in ("linux_tui_scenarios.py", "linux_tui_guest.py"):
        drivers["scripts/" + name] = (scripts / name).read_bytes()
    source = "2" * 40
    base, target = b"synthetic base", b"synthetic target"
    name = package.package_name(family, "2.3.19")
    asset = dict(packageType="arch-bundle" if family == "arch" else family, platform="linux", architecture="x86_64",
                 displayVersion="2.3.19", sizeBytes=len(base), sha256=sha(base), fileName=name)
    release = line(dict(releaseTag="v2.3.19", assets=[asset]))
    files = {path: drivers[path] for path in recipe._HARNESS}
    files.update({DRIVER: Path(package.__file__).read_bytes(), "base/" + name: base,
                  "target/" + Path(TARGETS[family]).name: target, "base/update-manifest.json": release,
                  "base/SHA256SUMS.txt": (f"{sha(base)}  {name}\n{sha(release)}  update-manifest.json\n").encode()})
    if family == "arch":
        for side in ("base", "target"):
            for script in ("arch_install.sh", "install_arch_desktop_update.sh"):
                files[side + "/" + script] = (side + script).encode()
    files["manifest.json"] = manifest(files, family, source)
    index = {name: sha(name.encode()) for name in (*TARGETS.values(), RUNTIME)}
    index[TARGETS[family]] = sha(target)
    raw = "".join(f"{h}  {name}\n" for name, h in index.items()).encode()
    cloud = dict(guestBootId=BOOT, cloudInit="done")
    if warning:
        cloud.update(hostnameWarning="fedora44-nocloud", cloudStatusSha256=sha(b"original status"))
    guest = Guest(source, DIST[family], family, DEPLOYMENT, BOOT, 23456, cloud, CORRELATION,
                  sha(target), {mode: TOKEN}, drivers, Path(collector.__file__).read_bytes())
    inputs = recipe.Inputs(mode, files, sha(files["manifest.json"]), len(target), raw, sha(raw),
                           sha(canonical(transfer.hashes(drivers))))
    return guest, inputs


class Journal(samples.Upgrade):
    """Reuse the reviewed terminal traces for all three synthetic native installation formats."""

    def __init__(self, guest, inputs):
        self.files, self.ids, self.clock = {}, count(100), count(1)
        self.stage = document(inputs.files["manifest.json"])
        self.family = guest.family
        self.launcher = samples.LAUNCHER if self.family == "arch" else samples.BIN
        self.identity = dict(boot=guest.boot, evidence=HOME, manifestSha256=inputs.manifest_sha256)
        self.files["tui/intent.json"] = line(dict(self.identity, mode=inputs.mode, input=self.stage))
        self.installs = {}
        for label in (("base", "target") if inputs.mode == "upgrade" else ("target",)):
            self.installs[label] = self.roundtrip(label)
        self.files["tui/installed.json"] = line(dict(self.identity, mode=inputs.mode, installations=self.installs))
        self.exercise_both()

    def native(self, root, label, version, path):
        def command(key, args, text=""):
            self.record(root, key, args, None if key == "install" else text.encode())

        if self.family == "arch":
            home = HOME + "/" + label + "/"
            args = (["sudo", "-n", "bash", PACK + "/target/install_arch_desktop_update.sh",
                     home + "vpn-control-arch-update"] if self.installs else
                    ["bash", home + "build-input/scripts/arch_install.sh", "--skip-deps", "--skip-build", "--no-start"])
            command("install", args)
            command("capabilities", ["getcap", "/opt/vpn-control/bin/sing-box"],
                    "/opt/vpn-control/bin/sing-box cap_net_admin,cap_net_raw=ep")
        elif self.family == "deb":
            apt = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
            args = ["--no-install-recommends", "install", path]
            command("metadata", ["dpkg-deb", "-f", path, "Package", "Version", "Architecture"],
                    f"Package: vpn-control\nVersion: {version}-1\nArchitecture: amd64")
            command("audit-before", ["dpkg", "--audit"])
            command("plan", apt + ["-s"] + args, "Inst vpn-control " + version)
            command("install", apt + ["-y"] + args)
            command("owner", ["dpkg-query", "-S", samples.BIN], "vpn-control: " + samples.BIN)
            command("identity", ["dpkg-query", "-W", "-f=${Version}", "vpn-control"], version + "-1")
            command("audit-after", ["dpkg", "--audit"])
            command("verify", ["dpkg", "--verify", "vpn-control"])
        else:
            fmt = "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{SHA256HEADER} %{SHA1HEADER}"
            header = f"vpn-control {version} 1 x86_64 {sha(path.encode())} (none)"
            command("metadata", ["rpm", "-qp", "--qf", fmt, path], header)
            command("install", ["sudo", "-n", "dnf", "-y", "install", path])
            command("owner", ["rpm", "-qf", "--qf", fmt, samples.BIN], header)
            command("verify", ["rpm", "-V", "vpn-control"])

    def roundtrip(self, label):
        root = f"tui/{label}/"
        version, epoch = self.stage[label + "Version"], self.identifier()
        name = self.stage["packages"][label]
        self.native(root, label, version, PACK + "/" + name)
        args = [self.launcher, "--state-dir", HOME + "/Migration 東京"]
        self.record(root, "version", args + ["--version"], version.encode())
        self.files[root + "controller.pid"] = line(dict(pid=next(self.ids), time=next(self.clock)))
        revision = 0
        setting = "validation.batch-size"
        for key in ["status", "read"] + ([] if self.installs else ["save", "reread"]) + ["check-off", "quit"]:
            cmd = args + ["--json"] + ([] if key == "status" else ["--controller-id", epoch])
            operation = None
            if key in ("save", "quit"):
                operation = self.identifier()
                cmd += ["--if-revision", str(revision)]
            if key in ("status", "check-off"):
                cmd.append("status")
                data = dict(runtimeRunning=False)
            elif key == "quit":
                cmd.append("quit")
                data = {}
            elif key == "save":
                cmd += ["settings", "set", setting, "7"]
                revision += 1
                data = {setting: 7}
            else:
                cmd += ["settings", "show", setting]
                data = {setting: 3 if key == "read" and not self.installs else 7}
            self.record(root, key, cmd, line(dict(requestId=self.identifier(), controllerId=epoch, operationId=operation,
                        final=True, schemaVersion=1, ok=True, code="OK", configurationRevision=revision, data=data)))
        paths = [samples.BIN, "/opt/vpn-control/lib/app/desktopApp-a.jar"]
        if self.family == "arch":
            paths += [samples.LAUNCHER, "/opt/vpn-control/bin/sing-box", "/usr/share/applications/vpn-control.desktop"]
        report = dict(controller=epoch, version=version, sentinel=7, workspaceSha256=sha(b"fixture"),
                      packageSha256=self.stage["files"][name]["sha256"],
                      tree={key: sha((label + key).encode()) for key in paths})
        self.files[root + "result.json"] = line(report)
        return report

    def exercise_both(self):
        tree = self.installs["target"]["tree"]
        inputs = {PACK + "/" + path: self.stage["files"][path]["sha256"] for path in recipe._HARNESS}
        inputs.update({self.launcher: tree[self.launcher]} if self.family == "arch" else tree)
        for terminal in ("pty", "xterm"):
            def run():
                lines = []
                for method in samples.METHODS:
                    for case in samples.CASES:
                        samples.Trace(self, terminal, method, case)
                        lines.append(f"[linux-tui] {terminal}-{method}-{case}")
                return ("\n".join(lines + ["[linux-tui] 27 cases passed"]) + "\n").encode()

            args = ["/usr/bin/python3", "-EBs", PACK + "/scripts/linux_tui_acceptance.py",
                    "--launcher", self.launcher, "--tier", "full", "--method", "all", "--terminal", terminal,
                    "--evidence", HOME + "/" + samples.RUN + "/" + terminal]
            self.record(ROOT, terminal, args, run)
            self.files[ROOT + terminal + ".err"] = b""
            self.files[ROOT + terminal + "/inputs.json"] = line(inputs)
        self.files[ROOT + "result.json"] = line(dict(self.identity, results=dict(pty="passed", xterm="passed"),
                                                   tier="full", method="all"))


class SessionStub:
    def __init__(self, path, guest, inputs):
        self.path, self.guest, self.inputs = path, guest, inputs
        self.approvals, self.steps, self.accepted = [], [], []
        self.commands, self.metadata, self.changes = {}, {}, {}
        self.deny = self.interrupt = self.skip = None
        self.mutate_files = None
        self.archive_verifications = 0

    def approve(self, phase, review):
        self.approvals.append((phase, len(self.accepted)))
        if self.deny == phase:
            raise PermissionError
        assert all(type(v) is int or re.fullmatch("[0-9a-f]{64}", v) for v in review.values())

    def prepare(self, files):
        assert set(files) == {ARCHIVE, "plan.json"} and files[ARCHIVE] == self.guest.collector
        self.plan = document(files["plan.json"])
        self.members = Journal(self.guest, self.inputs).files
        if self.mutate_files:
            self.mutate_files(self.members)
        self.archive, size = collector._compress(self.plan, lambda name, limit: self.members[name])
        record = collector._summary(self.plan, self.archive, size, sha(b"synthetic file identities"))
        self.seal = collector.canonical(record) + b"\n"

    def response(self, name):
        if name == "install":
            labels = ["target"] if self.inputs.mode == "fresh" else ["base", "target"]
            return line(dict(boot=BOOT, evidence=HOME, installed=labels, manifestSha256=self.inputs.manifest_sha256))
        if name == "preflight":
            launcher = samples.LAUNCHER if self.guest.family == "arch" else samples.BIN
            return line(dict(missing=dict(pty=[], xterm=[]), launcher=launcher, version="2.4.0"))
        if name == "exercise":
            return f"Private evidence: {HOME}/{samples.RUN}\n".encode() + line(dict(pty="passed", xterm="passed"))
        if name in ("init", "deps"):
            return b"verified\n"
        if name.endswith(("-seal", "-status")):
            return self.seal
        if name.endswith("-collect"):
            return self.archive
        raise AssertionError("Unexpected step")

    def step(self, name, command, *, files=None, metadata=None, check=None, archive=None):
        self.steps.append(name)
        self.commands[name] = command
        self.metadata[name] = metadata
        if self.interrupt == name:
            raise TimeoutError
        for key, raw in (metadata or {}).items():
            assert re.fullmatch("[a-z0-9.-]{1,100}", key) and type(raw) is bytes and 0 < len(raw) <= 1 << 20
        if files is not None:
            if name == "upload-collect-" + TOKEN:
                self.prepare(files)
            elif name == "upload-pack":
                assert files == self.inputs.files
            else:
                assert name == "upload-drivers-a" and files == self.guest.drivers
            hashes = transfer.hashes(files)
            raw = "".join(f"{h}  ./{key}\n" for key, h in sorted(hashes.items())).encode()
        else:
            assert callable(check)
            raw = self.response(name)
        if name in self.changes:
            raw = self.changes[name](raw)
        if files is not None:
            transfer.uploaded(raw, hashes)
        elif archive:
            assert sha(raw) == archive["archiveSha256"] and len(raw) == archive["bytes"]
            self.path.touch(mode=0o600, exist_ok=False)
            self.path.write_bytes(raw)
            if self.skip != name:
                check(self.path)
                self.archive_verifications += 1
        else:
            check(raw)
        self.accepted.append(name)
        return Result(raw, sha(name.encode() + raw), self.path)

    def perform(self):
        return recipe.run(self, self.guest, self.inputs)


PREFIX = "collect-" + TOKEN + "-"
UPLOAD = "upload-" + PREFIX[:-1]


class Recipe(unittest.TestCase):
    def session(self, *args, **kwargs):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return SessionStub(Path(temp.name) / "original", *fixture(*args, **kwargs))

    def test_six_package_runs_use_the_original_projected_receipts(self):
        sizes = {"deb": (466, 519), "rpm": (450, 487), "arch": (442, 471)}
        for family in DIST:
            for index, mode in enumerate(("fresh", "upgrade")):
                with self.subTest(family=family, mode=mode):
                    s = self.session(family, mode, warning=family == "rpm" and mode == "upgrade")
                    result = s.perform()
                    self.assertEqual(s.approvals, [("package-exercise", 0), ("package-collect", 10)])
                    pair = ["install", "deps"] if family == "deb" else ["deps", "install"]
                    expected = ["init", "upload-pack", "upload-drivers-a", *pair, "preflight", "exercise",
                                UPLOAD, PREFIX + "seal", PREFIX + "status", PREFIX + "collect"]
                    self.assertEqual(s.accepted, expected)
                    self.assertEqual(list(result["receipts"]), expected)
                    self.assertEqual(s.archive_verifications, 1)
                    self.assertEqual(result["proofSha256"], sha(collector.canonical(result["proof"])))
                    self.assertEqual(result["proof"]["archiveSha256"], sha(s.archive))
                    self.assertEqual(result["proof"]["receiptSha256"], {k: sha(v) for k, v in s.members.items()})
                    self.assertEqual(len(s.members), sizes[family][index])
                    self.assertEqual(s.plan["names"], sorted(s.members))
                    self.assertNotIn("tui/target/install.out", s.members)
                    self.assertEqual(result["seal"]["rawBytes"], sum(map(len, s.members.values())))
                    self.assertEqual(result["pins"]["boot"], BOOT)
                    self.assertEqual(result["pins"]["passName"], samples.RUN)
                    self.assertEqual(s.metadata["upload-pack"]["manifest.json"], s.inputs.files["manifest.json"])
                    self.assertEqual(s.metadata[UPLOAD]["plan.json"], collector.canonical(s.plan))
                    self.assertEqual(s.metadata[PREFIX + "collect"]["sealed.json"], s.seal)
                    counts = result["proof"]["methods"]
                    self.assertEqual(len(counts), 6)
                    for key, row in counts.items():
                        self.assertEqual((row["passed"], row["restored"], row["reply"]), (9, 14, 97))
                        self.assertEqual(row["key"] == 0, key.endswith("-mouse"))
                        self.assertEqual(row["mouse"] == 0, key.endswith("-keyboard"))
                    self.commands(s, family, mode)

    def commands(self, session, family, mode):
        bodies = session.commands
        for key, remote in (("upload-pack", PACK), ("upload-drivers-a", DRIVERS), (UPLOAD, transfer.collector_root(TOKEN))):
            self.assertIn("sudo -n mkdir -m0755 " + remote + "\n", bodies[key])
        lock = transfer.lock_command(PACK, transfer.hashes(dict(session.inputs.files)))
        for action in ("install", "deps", "preflight", "exercise"):
            self.assertTrue(bodies[action].startswith(lock + "\n"))
        for action in ("install", "preflight", "exercise"):
            self.assertEqual(shlex.split(bodies[action].splitlines()[-1]),
                             ["/usr/bin/python3", "-IB", PACK + "/" + DRIVER, action, "--stage", PACK,
                              "--manifest-sha256", session.inputs.manifest_sha256, "--boot-id", BOOT,
                              "--evidence", HOME, "--confirm-owned-disposable-guest"]
                             + (["--mode", mode] if action == "install" else []))
        self.assertIn("fresh=" + str(family != "deb"), bodies["deps"])
        if family == "deb":
            self.assertIn('test "$(dpkg-query -W -f=', bodies["deps"])
            self.assertIn("apt-get -s --no-install-recommends", bodies["deps"])
        if family == "rpm":
            self.assertIn("rpm -qa --qf '%{NAME}\\n'", bodies["deps"])
            self.assertIn("dnf --assumeno", bodies["deps"])
            self.assertNotIn("rpm -V vpn-control", bodies["deps"])
            self.assertIn("\nrpm -V vpn-control\n", bodies["preflight"])
            self.assertIn('test "$rc" = ' + ("2" if mode == "upgrade" else "0"), bodies["init"])
            self.assertEqual(sha(b"original status") in bodies["init"], mode == "upgrade")
        if family == "arch":
            self.assertIn("pacman -Syu --needed --noconfirm --print", bodies["deps"])
            self.assertIn("sudo -n pacman -Dk", bodies["deps"])
        self.assertTrue(bodies[PREFIX + "collect"].endswith("--archive-sha256 " + sha(session.archive)))


    def reject_start(self, session):
        with self.assertRaises(ValueError):
            session.perform()
        self.assertEqual((session.approvals, session.steps), ([], []))

    def test_only_qualified_and_separately_bound_guests(self):
        for name, value in (("source", package.BASE_SHA), ("source", "z" * 40), ("boot", DEPLOYMENT),
                            ("distribution", "arch"), ("target", "f" * 64), ("tokens", {"fresh": BOOT}),
                            ("tokens", {"upgrade": TOKEN}), ("tokens", {"fresh": TOKEN + " --bad"}),
                            ("tokens", {"fresh": TOKEN, "live": TOKEN}), ("collector", b"changed")):
            s = self.session()
            s.guest = replace(s.guest, **{name: value})
            self.reject_start(s)
        for kwargs in (dict(guestBootId=DEPLOYMENT), dict(cloudInit="degraded done"), dict(unqualified=True),
                       dict(hostnameWarning="other"), dict(cloudStatusSha256="a" * 63 + ";")):
            s = self.session("rpm", warning=True)
            s.guest = replace(s.guest, cloud=dict(s.guest.cloud, **kwargs))
            self.reject_start(s)
        self.reject_start(self.session(warning=True))

    def test_build_and_source_commitments_are_independent(self):
        for name, value in (("mode", "fresh;exit"), ("drivers_sha256", "d" * 64),
                            ("manifest_sha256", "a" * 64), ("artifact_index_sha256", "c" * 64),
                            ("target_bytes", 0), ("target_bytes", True)):
            s = self.session()
            s.inputs = replace(s.inputs, **{name: value})
            self.reject_start(s)
        for edit in (lambda raw: raw + raw, lambda raw: raw.replace(b"sing-box", b"other"),
                     lambda raw: raw.split(b"\n", 1)[1],
                     lambda raw: raw.replace(sha(b"synthetic target").encode(), b"b" * 64)):
            s = self.session()
            raw = edit(s.inputs.artifact_index)
            s.inputs = replace(s.inputs, artifact_index=raw, artifact_index_sha256=sha(raw))
            self.reject_start(s)
        s = self.session()
        s.guest.drivers["scripts/linux_tui_guest.py"] = b"changed"
        self.reject_start(s)

    def test_recomputed_manifest_does_not_replace_guards(self):
        for changed in ("extra", "arch", "base", "checksum", "driver", "scenario", "split", "target"):
            s = self.session("arch")
            files = dict(s.inputs.files)
            if changed == "extra":
                files["base/../extra"] = b"unexpected"
            elif changed == "arch":
                files.pop("base/arch_install.sh")
            elif changed == "base":
                files["base/" + package.package_name("arch", package.BASE)] = b"new base"
            elif changed == "checksum":
                files["base/SHA256SUMS.txt"] *= 2
            elif changed == "driver":
                files[DRIVER] += b" "
            elif changed == "scenario":
                path = "scripts/linux_tui_scenarios.py"
                files[path] = s.guest.drivers[path] = b"changed"
                s.inputs = replace(s.inputs, drivers_sha256=sha(canonical(transfer.hashes(s.guest.drivers))))
            elif changed == "split":
                files["scripts/linux_tui_input.py"] += b" "
            elif changed == "target":
                files["target/" + Path(TARGETS["arch"]).name] += b" "
            files["manifest.json"] = manifest(files, "arch", s.guest.source)
            s.inputs = replace(s.inputs, files=files, manifest_sha256=sha(files["manifest.json"]))
            self.reject_start(s)

    def test_rehashed_release_still_requires_the_exact_base_asset(self):
        for changed in (dict(platform="other"), dict(architecture="arm64"), dict(sizeBytes=True),
                        dict(packageType="fedora"), dict(displayVersion="2.4.0"), dict(sha256="0" * 64)):
            s = self.session("rpm")
            files = dict(s.inputs.files)
            original = files["base/update-manifest.json"]
            release = document(original)
            release["assets"][0].update(changed)
            raw = files["base/update-manifest.json"] = line(release)
            files["base/SHA256SUMS.txt"] = files["base/SHA256SUMS.txt"].replace(
                sha(original).encode(), sha(raw).encode())
            files["manifest.json"] = manifest(files, "rpm", s.guest.source)
            s.inputs = replace(s.inputs, files=files, manifest_sha256=sha(files["manifest.json"]))
            self.reject_start(s)

    def test_stage_owns_a_snapshot_and_payload_bytes_are_immutable(self):
        guest, inputs = fixture()
        source = dict(inputs.files)
        snapshot = replace(inputs, files=source)
        source[DRIVER] = b"changed"
        self.assertEqual(inputs.files, snapshot.files)
        with self.assertRaises(TypeError):
            snapshot.files[DRIVER] = b"changed"
        s = self.session()
        s.inputs = replace(inputs, files={**inputs.files, DRIVER: bytearray(inputs.files[DRIVER])})
        self.reject_start(s)

    def test_approval_and_interruption_have_no_replay(self):
        for phase, count in (("package-exercise", 0), ("package-collect", 10)):
            s = self.session()
            s.deny = phase
            with self.assertRaises(PermissionError):
                s.perform()
            self.assertEqual(len(s.steps), count)
        for name in ("install", "exercise", PREFIX + "seal", PREFIX + "collect"):
            s = self.session()
            s.interrupt = name
            with self.assertRaises(TimeoutError):
                s.perform()
            self.assertEqual(s.steps, s.accepted + [name])
            self.assertNotIn(name, s.accepted)

    def test_refuse_changed_outputs_before_publishing_a_receipt(self):
        changes = {
            "init": lambda raw: b"",
            "upload-pack": lambda raw: raw + raw,
            "upload-drivers-a": lambda raw: raw[:-1],
            "install": lambda raw: line(dict(document(raw), installed=["base", "target"])),
            "deps": lambda raw: b" \n",
            "preflight": lambda raw: line(dict(document(raw), launcher=samples.LAUNCHER)),
            "exercise": lambda raw: raw.replace(samples.RUN.encode(), b"../pass-other"),
            UPLOAD: lambda raw: raw[1:],
            PREFIX + "seal": lambda raw: collector.canonical(dict(document(raw), boot=DEPLOYMENT)) + b"\n",
            PREFIX + "status": lambda raw: line(document(raw)),
        }
        for name, change in changes.items():
            with self.subTest(name=name):
                s = self.session()
                s.changes[name] = change
                with self.assertRaises(ValueError):
                    s.perform()
                self.assertEqual(s.steps, s.accepted + [name])
                self.assertEqual(len(s.approvals), 1)

    def test_semantically_tampered_archives_never_get_a_receipt(self):
        def changed_format(files):
            path = ROOT + "result.json"
            files[path] = collector.canonical(document(files[path])) + b"\n"

        def wrong_sentinel(files):
            path = "tui/target/read.out"
            files[path] = files[path].replace(b'"validation.batch-size": 7', b'"validation.batch-size": 8')

        def wrong_header(files):
            files["tui/target/owner.out"] += b" invalid"

        def changed_restore(files):
            files[ROOT + "xterm/xterm-mouse-credentials/tty-1/after"] = b"corrupt"

        for edit in (changed_format, wrong_sentinel, wrong_header, changed_restore):
            with self.subTest(change=edit.__name__):
                s = self.session("rpm", "upgrade")
                s.mutate_files = edit
                with self.assertRaises(ValueError):
                    s.perform()
                self.assertEqual(s.steps, s.accepted + [PREFIX + "collect"])
                self.assertEqual(s.archive_verifications, 0)

    def test_matching_archive_digest_alone_is_insufficient(self):
        s = self.session()
        s.skip = PREFIX + "collect"
        with self.assertRaisesRegex(ValueError, "Missing original"):
            s.perform()

        def incorrect_size(raw):
            record = document(raw)
            record["rawBytes"] += 1
            return collector.canonical(record) + b"\n"

        s = self.session()
        for suffix in ("seal", "status"):
            s.changes[PREFIX + suffix] = incorrect_size
        with self.assertRaisesRegex(ValueError, "byte count"):
            s.perform()
        self.assertNotIn(PREFIX + "collect", s.accepted)


if __name__ == "__main__":
    unittest.main()

