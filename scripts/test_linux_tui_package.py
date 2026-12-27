"""Synthetic checks for the guest-only Linux TUI installer. No native commands run."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

if __package__:
    from .integration import linux_tui_package as guest
else:
    from integration import linux_tui_package as guest


class PackageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.stage = self.root / "stage"
        self.boot = str(uuid.uuid4())
        self.sha = "a" * 40
        self.args = SimpleNamespace(stage=self.stage, boot_id=self.boot, mode="upgrade",
                                    evidence=self.root / "evidence", tier="full", method="all",
                                    terminal="both", action="exercise")

    def fixture(self, family="deb"):
        for folder in ("base", "target", "scripts/integration"):
            (self.stage / folder).mkdir(parents=True)
        for source in (guest.DRIVER, guest.HARNESS, *(f"scripts/linux_tui_{name}.py"
                      for name in ("input", "scenarios", "terminal", "xterm"))):
            (self.stage / source).write_text("pass")
        suffix = {"deb": ".deb", "rpm": ".rpm", "arch": ".tar.gz"}[family]
        for label, version in (("base", guest.BASE), ("target", guest.TARGET)):
            path = self.stage / label / guest.package_name(family, version)
            path.write_text(label)
            if family == "arch":
                for name in ("arch_install.sh", "install_arch_desktop_update.sh"):
                    (path.parent / name).write_text(label)
        base, = (self.stage / "base").glob("*" + suffix)
        asset = dict(platform="linux", architecture="x86_64", fileName=base.name,
                     packageType="arch-bundle" if family == "arch" else family, displayVersion=guest.BASE,
                     sha256=guest.digest(base), sizeBytes=base.stat().st_size)
        manifest = base.parent / "update-manifest.json"
        guest.save(manifest, dict(releaseTag="v" + guest.BASE, assets=[asset]))
        (base.parent / "SHA256SUMS.txt").write_text("".join(
            guest.digest(file) + "  " + file.name + "\n" for file in (base, manifest)))
        return guest.inventory(self.stage, family, self.sha)

    def test_stage_binds_old_release_and_new_assets_without_mutation(self):
        data = self.fixture()
        self.assertEqual(guest.BASE_SHA, data["baseSha"])
        candidate = self.stage / data["packages"]["target"]
        self.args.family, self.args.target_sha = "deb", self.sha
        self.args.target_sha256 = guest.digest(candidate)
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            guest.manifest(self.args)
        self.assertEqual(data, json.loads(stream.getvalue()))
        candidate.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "Candidate"):
            guest.manifest(self.args)
        (self.stage / data["packages"]["base"]).write_bytes(b"fake")
        with self.assertRaisesRegex(ValueError, "base asset"):
            guest.inventory(self.stage, "deb", self.sha)

    def test_immutable_stage_rejects_other_files_and_mutable_driver(self):
        self.fixture("rpm")
        with self.assertRaisesRegex(ValueError, "read-only"):
            guest.inventory(self.stage, "rpm", self.sha, locked=True)
        (self.stage / "scripts/json.py").write_text("pass")
        with self.assertRaisesRegex(ValueError, "Wrong stage"):
            guest.inventory(self.stage, "rpm", self.sha)

    def test_arch_script_cannot_be_substituted_between_revisions(self):
        data = self.fixture("arch")
        self.args.family, self.args.target_sha = "arch", self.sha
        self.args.target_sha256 = data["files"][data["packages"]["target"]]["sha256"]
        self.assertNotEqual(self.sha, data["baseSha"])
        with patch.object(guest.sp, "check_output", return_value=b"target"):
            with self.assertRaisesRegex(ValueError, "Wrong base script"):
                guest.manifest(self.args)

    @unittest.skipUnless(os.name == "posix", "POSIX executable bits")
    def test_arch_bundle_members_version_and_update_script(self):
        bundle = self.root / "vpn-control-arch-update"
        (bundle / "app/bin").mkdir(parents=True)
        for name in ("install.sh", "sing-box", "app/bin/vpn-control"):
            (bundle / name).write_text(name)
            (bundle / name).chmod(0o755)
        (bundle / "VERSION").write_text(guest.TARGET)
        source = self.root / "install_arch_desktop_update.sh"
        source.write_text("install.sh")
        package = self.root / "app.tar.gz"
        with tarfile.open(package, "w:gz") as archive:
            archive.add(bundle, arcname=bundle.name)
        original = os.umask(0o077)
        try:
            staged = guest.unpack_arch(package, self.root / "one", guest.TARGET)
            self.assertEqual(staged.name, bundle.name)
            # The initial installer preserves directory permissions and switches
            # the owner to root. The ordinary user still needs traversal.
            self.assertTrue((staged / "app/bin").stat().st_mode & 0o001)
            self.assertEqual(os.umask(0o077), 0o077)
        finally:
            os.umask(original)
        with self.assertRaisesRegex(ValueError, "version"):
            guest.unpack_arch(package, self.root / "two", guest.BASE)
        source.write_text("unrelated")
        with self.assertRaisesRegex(ValueError, "script"):
            guest.unpack_arch(package, self.root / "three", guest.TARGET)
        with tarfile.open(package, "w:gz") as archive:
            archive.addfile(tarfile.TarInfo("vpn-control-arch-update/../outside"))
        with self.assertRaisesRegex(ValueError, "Unexpected Arch"):
            guest.unpack_arch(package, self.root / "four", guest.TARGET)

    def test_only_specific_guest_account_machine_distro_and_boot_are_admitted(self):
        args = dict(family="rpm", boot=self.boot, observed=self.boot,
                    release=dict(ID="fedora", VERSION_ID="44", VARIANT_ID="cloud"),
                    identity=(1000, 1000, 1000, 1000, "vpnfixture", str(guest.HOME)),
                    platform_id=("vpn-install-x86", "x86_64", "kvm", "0x1234", "0x1111"))
        guest.check_guest(**args)
        for changes in (dict(observed=str(uuid.uuid4())), dict(family="deb"), dict(identity=(0,) * 6),
                        dict(platform_id=("host", "x86_64", "none", "", "")),
                        dict(release=dict(args["release"], VARIANT_ID="workstation"))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                guest.check_guest(**dict(args, **changes))

    def test_active_runtime_or_tunnel_prevents_install(self):
        for actors, tun in (("sing-box\n", ""), ("dpkg\n", ""), ("sshd\n", "tun0")):
            with patch.object(guest.sp, "check_output", side_effect=[actors, tun]):
                with self.assertRaisesRegex(ValueError, "Active"):
                    guest.idle(fresh=True)

    def test_packagekit_must_retire_naturally_before_the_next_stage(self):
        observations = ["sshd\npackagekitd\n", "", "sshd\n", ""]
        with patch.object(guest.sp, "check_output", side_effect=observations) as read, \
                patch.object(guest.time, "sleep") as pause:
            guest.idle()
            self.assertEqual(read.call_count, 4)
            pause.assert_called_once()

    def test_wait_for_packagekit_is_bounded_and_stops_on_other_activity(self):
        with patch.object(guest.sp, "check_output", side_effect=["packagekitd", "", "dpkg", ""]), \
                patch.object(guest.time, "sleep") as pause:
            with self.assertRaisesRegex(ValueError, "Active"):
                guest.idle()
            pause.assert_called_once()
        with patch.object(guest.sp, "check_output", side_effect=["packagekitd", ""]), \
                patch.object(guest.time, "monotonic", side_effect=[100, 500]):
            with self.assertRaisesRegex(ValueError, "PackageKit"):
                guest.idle()

    def test_wrong_native_version_blocks_package_manager(self):
        for family, metadata in (("rpm", "vpn-control 2.3.19 1 x86_64 sha"),
                                 ("deb", "Package: vpn-control\nVersion: 2.3.19-1\nArchitecture: amd64")):
            log = Mock()
            log.run.return_value = metadata
            with self.assertRaisesRegex(ValueError, "Wrong"):
                guest.native_install(log, family, self.root / "pkg", guest.TARGET, True)
            self.assertEqual(log.run.call_count, 1)

    def test_native_install_matches_package_database_and_staged_asset(self):
        for family in ("rpm", "deb"):
            pkg = self.stage / guest.package_name(family, guest.TARGET)
            fields = f"vpn-control {guest.TARGET} 1 x86_64 {'a' * 64} (none)"
            values = (dict(metadata=fields, owner=fields) if family == "rpm" else
                      dict(metadata=f"Package: vpn-control\nVersion: {guest.TARGET}-1\nArchitecture: amd64",
                           plan="Inst vpn-control (2.4.0-1 local: [amd64])",
                           owner=f"vpn-control: {guest.BIN}", identity=guest.TARGET + "-1"))
            log = Mock()
            log.run.side_effect = lambda name, *_, **kw: values.get(name, "")
            with patch.object(guest, "idle") as idle:
                guest.native_install(log, family, pkg, guest.TARGET, True)
                idle.assert_called_once_with(fresh=False)
                installs = [c.args for c in log.run.call_args_list if c.args[0] == "install"]
                self.assertEqual(1, len(installs))
                self.assertEqual(pkg, installs[0][-1])
                values["owner"] = "another package"
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    guest.native_install(log, family, pkg, guest.TARGET, True)

    def test_fresh_and_upgrade_select_different_sequences_and_preserve_state(self):
        data = self.fixture()
        for mode in ("fresh", "upgrade"):
            home = self.root / mode
            home.mkdir()
            self.args.evidence, self.args.mode = home / "evidence", mode

            def migrate(log, launcher, state, version, previous):
                state.mkdir(exist_ok=True)
                file = state / "workspace.json"
                if not previous:
                    file.write_text("sentinel")
                else:
                    self.assertEqual(previous["version"], guest.BASE)
                    self.assertEqual(file.read_text(), "sentinel")
                return dict(workspaceSha256=guest.digest(file))

            with patch.object(guest, "HOME", home), patch.object(guest, "idle"), \
                    patch.object(guest.shutil, "which", return_value=True), patch.object(guest.sp, "run"), \
                    patch.object(guest, "native_install") as start, patch.object(guest, "installed", return_value={}), \
                    patch.object(guest, "round_trip", side_effect=migrate):
                receipt = guest.install(self.args, data, guest.BIN, {})
            expected = [(guest.BASE, False), (guest.TARGET, True)] if mode == "upgrade" else [(guest.TARGET, False)]
            self.assertEqual([call.args[-2:] for call in start.call_args_list], expected)
            self.assertEqual(receipt["installations"]["target"]["version"], guest.TARGET)

    def test_preflight_reports_only_dependencies_for_the_selected_path(self):
        with patch.object(guest.shutil, "which", side_effect=lambda name: name in ("sh", "stty", "script")):
            self.assertEqual(guest.dependencies("pty", "smoke"), [])
            self.assertEqual(guest.dependencies("pty", "full"), ["ssh-keygen"])
            self.assertEqual(set(guest.dependencies("xterm", "full")), {"ssh-keygen", "xterm", "xdotool", "Xvfb"})

    def test_unfinished_transaction_cannot_be_reissued_with_another_output_directory(self):
        data = self.fixture()
        with patch.object(guest, "HOME", self.root), patch.object(guest, "idle"), \
                patch.object(guest.shutil, "which", return_value=True), patch.object(guest.sp, "run"), \
                patch.object(guest, "native_install", side_effect=OSError("lost")) as start:
            with self.assertRaisesRegex(OSError, "lost"):
                guest.install(self.args, data, guest.BIN, {})
            self.args.evidence = self.root / "retry"
            with self.assertRaises(FileExistsError):
                guest.install(self.args, data, guest.BIN, {})
            self.assertEqual(1, start.call_count)

    @unittest.skipUnless(os.name == "posix", "Owner-private workspace")
    def test_saved_setting_checked_after_owner_replacement(self):
        self.args.evidence.mkdir()
        endpoint = self.root / "activation.port"
        workspace = self.root / "workspace.json"
        workspace.write_text("{}")
        workspace.chmod(0o600)
        owner = Mock()
        owner.pid, owner.poll.return_value, owner.wait.return_value = 42, None, 0
        epoch = str(uuid.uuid4())
        calls = []

        def cli(name, *args):
            calls.append((name, *args))
            if name == "version":
                endpoint.touch()
                return guest.TARGET
            if name == "quit":
                endpoint.unlink()
            return json.dumps(dict(schemaVersion=1, ok=True, code="OK", final=True, requestId="request",
                                   controllerId=epoch, configurationRevision=1,
                                   data={"runtimeRunning": False, guest.SETTING: 9}))

        for value in (9, 7):
            folder = self.args.evidence / str(value)
            folder.mkdir()
            # DEB and RPM both journal a package ownership lookup before starting serve.
            # Exercise the real exclusive receipt writer for both actors in that same folder.
            with patch.object(guest, "BOOT") as boot:
                boot.read_text.return_value = self.boot
                guest.Journal(folder, self.boot).run("owner", sys.executable, "-c", "pass")
            query = (folder / "owner.pid").read_bytes()
            previous = dict(sentinel=value, controller="old")
            with patch.object(guest.sp, "Popen", return_value=owner):
                args = (SimpleNamespace(run=cli, directory=folder), guest.BIN, self.root, guest.TARGET, previous)
                if value == 9:
                    self.assertEqual(guest.round_trip(*args)["sentinel"], 9)
                    self.assertIn("--controller-id", calls[-1])
                    self.assertIn("--if-revision", calls[-1])
                else:
                    with self.assertRaisesRegex(ValueError, "sentinel"):
                        guest.round_trip(*args)
            self.assertEqual(query, (folder / "owner.pid").read_bytes())
            self.assertEqual(owner.pid, json.loads((folder / "controller.pid").read_bytes())["pid"])
        self.assertNotIn("save", [row[0] for row in calls])

    @unittest.skipUnless(os.name == "posix", "Private guest evidence")
    def test_exercise_records_both_backends_when_first_fails(self):
        root = self.args.evidence
        root.mkdir(mode=0o700)
        identity = dict(boot=self.boot)
        guest.save(root / "installed.json", dict(identity, installations={"target": {"tree": {"jar": "abc"}}}))
        guest.save(self.root / ".tui-package-claim.json", identity)
        with patch.object(guest, "HOME", self.root), patch.object(guest, "idle"), \
                patch.object(guest, "installed", return_value={"jar": "abc"}), \
                patch.object(guest, "dependencies", return_value=[]), contextlib.redirect_stdout(io.StringIO()), \
                patch.object(guest.Journal, "run", side_effect=[ValueError("failed"), "ok"]) as run:
            with self.assertRaisesRegex(ValueError, "incomplete"):
                guest.exercise(self.args, {"family": "arch"}, guest.WRAPPER, identity)
            for invocation, backend in zip(run.call_args_list, ["pty", "xterm"]):
                self.assertEqual(invocation.args[0], backend)
                self.assertIn(guest.WRAPPER, invocation.args)
                self.assertIn("full", invocation.args)
                self.assertIn("all", invocation.args)
            outcome, = root.glob("pass-*/result.json")
            self.assertEqual(json.loads(outcome.read_bytes())["results"], {"pty": "failed", "xterm": "passed"})


if __name__ == "__main__":
    unittest.main()
