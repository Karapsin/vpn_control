import builtins
from io import BytesIO
import json
import os
from pathlib import Path
import hashlib
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import prepare_linux_install_vm as installer
from prepare_linux_install_vm import BASE, IMAGE, SHA256, capture_base_image, guest_configuration, image_spec, qemu_command, seed_command


class LinuxInstallVmPlanTest(unittest.TestCase):
    endpoint = "http://192.168.14.9:3128"
    seed = ("client-public", "host-public", "private-fixture")

    def test_guest_never_inherits_a_host_proxy_implicitly(self):
        stream = BytesIO(b"unused input")
        with patch.dict(os.environ, {"HTTP_PROXY": self.endpoint, "https_proxy": self.endpoint}):
            self.assertIsNone(installer.read_package_proxy(None, stream))
            self.assertEqual(stream.tell(), 0)
            for distro in ("ubuntu", "fedora", "arch"):
                config = guest_configuration(distro, *self.seed)
                self.assertNotIn(self.endpoint, str(config))
                self.assertNotIn("apt", config)
                self.assertNotIn("write_files", config)
                self.assertTrue(config["package_update"])

    def test_proxy_requires_matching_canonical_credential_free_input_before_preparation(self):
        for value in (self.endpoint, "http://172.31.0.1:1024", "http://10.33.0.1:65535"):
            raw = value.encode()
            self.assertEqual(installer.read_package_proxy(hashlib.sha256(raw).hexdigest(), BytesIO(raw)), value)
        with self.assertRaises(ValueError):
            installer.read_package_proxy("0" * 64, BytesIO(self.endpoint.encode()))
        with self.assertRaises(ValueError):
            installer.read_package_proxy("malformed", None)
        with self.assertRaises(ValueError):
            installer.read_package_proxy(hashlib.sha256(b"a" * 65).hexdigest(), BytesIO(b"a" * 128))
        for value in ("", "http://user:secret@10.0.0.1:3333", "http://192.168.1.1:3128/?secret",
                      "http://127.0.0.1:3128", "http://10.0.2.2:3128", "http://172.32.0.1:3128",
                      "http://10.1.2.999:3128", "http://172.16.0.9:999", "http://10.0.0.5:65536",
                      "http://10.0.0.5:03128", "http://example.test:3128", "https://10.0.0.5:3128",
                      self.endpoint + "\n", self.endpoint + " ", self.endpoint + ";echo", "ä" * 40):
            with self.subTest(value=value), self.assertRaises(ValueError) as error:
                data = value.encode()
                installer.read_package_proxy(hashlib.sha256(data).hexdigest(), BytesIO(data))
            self.assertNotIn("secret", str(error.exception))
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "must-not-exist"
            with self.assertRaisesRegex(ValueError, "private IPv4"):
                installer.prepare(target, 2307, proxy="http://bad.example:8080")
            self.assertFalse(target.exists())

    def assert_ubuntu_bootstrap(self, config):
        self.assertTrue(config["package_update"])
        self.assertIn("openjdk-17-jdk", config["packages"])
        # A late export in runcmd would leave the first four InRelease requests unconfigured.
        self.assertEqual(config.get("apt"), {"http_proxy": self.endpoint, "https_proxy": self.endpoint})

    def test_package_proxy_is_active_before_ubuntu_update_and_fedora_install(self):
        for distro in ("ubuntu", "fedora"):
            config = guest_configuration(distro, *self.seed, proxy=self.endpoint)
            if distro == "ubuntu":
                self.assert_ubuntu_bootstrap(config)
                del config["apt"]
            else:
                self.assertEqual(config.pop("write_files"), [
                    dict(path="/etc/dnf/libdnf5.conf.d/99-fixture-proxy.conf", owner="root:root",
                         permissions="0600", content=f"[main]\nproxy={self.endpoint}\n")])
            self.assertEqual(config, guest_configuration(distro, *self.seed))

    def test_arch_proxy_keeps_native_full_upgrade_and_service_order(self):
        config = guest_configuration("arch", *self.seed, proxy=self.endpoint)
        direct = guest_configuration("arch", *self.seed)
        for key in ("package_upgrade", "package_update", "packages"):
            self.assertNotIn(key, config)
        self.assertEqual(config.pop("write_files"), [
            dict(path="/etc/fixture-pacman-proxy", owner="root:root", permissions="0644",
                 content=self.endpoint + "\n")])
        self.assertEqual(config["runcmd"][:2], [
            ["set", "-e"],
            ["/usr/bin/env", f"http_proxy={self.endpoint}", f"https_proxy={self.endpoint}", "/usr/bin/pacman",
             "-Syu", "--quiet", "--needed", "--noconfirm", "--noprogressbar", *direct["packages"]]])
        del config["runcmd"][:2]
        self.assertEqual(config, {k: v for k, v in direct.items() if not k.startswith("package")})

    def test_arch_bootstrap_activates_socket_authentication_without_changing_helper_permissions(self):
        config = guest_configuration("arch", "client-public", "host-public", "private-fixture")
        # The pinned Arch polkit package intentionally ships helper-1 as 0755.
        # Installing its socket dependency after boot does not start it. Without
        # this activation the real terminal agent falls back to the setuid path
        # and rejects authentication before any installer can run.
        self.assertIn(["systemctl", "start", "polkit-agent-helper.socket"], config["runcmd"])
        self.assertFalse(any("chmod" in command for command in config["runcmd"]))

    def test_distro_bootstrap_preserves_locked_user_and_absent_desktop_dependency(self):
        for distro in ("ubuntu", "fedora", "arch"):
            config = guest_configuration(distro, "client-public", "host-public", "private-test-fixture")
            self.assertFalse(config["ssh_pwauth"])
            self.assertTrue(config["users"][0]["lock_passwd"])
            self.assertEqual(["client-public"], config["users"][0]["ssh_authorized_keys"])
            self.assertEqual(["sudo" if distro == "ubuntu" else "wheel"], config["users"][0]["groups"])
            self.assertEqual(distro == "arch", config["package_upgrade"])
            self.assertNotIn("xdg-utils", config["packages"])
            self.assertEqual("ssh" if distro == "ubuntu" else "sshd", config["runcmd"][0][-1])
        with self.assertRaises(ValueError):
            guest_configuration("untrusted", "client", "public", "private")

    def test_each_cloud_distribution_has_separate_pinned_identity(self):
        fedora = image_spec("fedora")
        self.assertIn("/releases/44/Cloud/x86_64/images/", fedora["base"])
        self.assertEqual("28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f", fedora["sha256"])
        arch = image_spec("arch")
        self.assertEqual("https://geo.mirror.pkgbuild.com/images/v20261215.640028/", arch["base"])
        self.assertEqual("Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2", arch["image"])
        self.assertEqual("3de1de012f79d1a1f7b06be245563f37074f02502361016419e3dcb35e64cb29", arch["sha256"])
        self.assertEqual(3, len({image_spec(value)["sha256"] for value in ("ubuntu", "fedora", "arch")}))
        with self.assertRaises(ValueError):
            image_spec("untrusted")

    def test_selected_distribution_controls_captured_filename_and_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.write_bytes(b"synthetic-fedora-cloud-image")
            target = root / "target"
            target.mkdir()
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            with patch("prepare_linux_install_vm.image_spec", return_value={"base": "https://example.invalid/",
                       "image": "fedora.qcow2", "sha256": digest}) as selected:
                image, actual = capture_base_image(target, "/never-executed", source, "fedora")
            selected.assert_called_once_with("fedora")
            self.assertEqual("fedora.qcow2", image.name)
            self.assertEqual(digest, actual)
            mode = image.stat().st_mode & 0o777
            self.assertTrue(mode & 0o400)
            self.assertFalse(mode & 0o222)
            if os.name == "posix":
                self.assertEqual(0o400, mode)

    def test_existing_clean_cloud_image_is_copied_and_reverified_without_changing_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "pinned-base.img"
            source.write_bytes(b"synthetic-cloud-image")
            destination = root / "new-task"
            destination.mkdir()
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            with patch("prepare_linux_install_vm.SHA256", digest):
                image, actual = capture_base_image(destination, "/never-executed", source)
            self.assertEqual(digest, actual)
            self.assertEqual(source.read_bytes(), image.read_bytes())
            self.assertNotEqual(source.stat().st_ino, image.stat().st_ino)
            mode = image.stat().st_mode & 0o777
            self.assertTrue(mode & 0o400)
            self.assertFalse(mode & 0o222)
            if os.name == "posix":
                self.assertEqual(0o400, mode)

    def test_changed_or_installed_task_disk_cannot_be_used_as_clean_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "task.qcow2"
            source.write_bytes(b"mutated-or-installed-disk")
            destination = root / "new-task"
            destination.mkdir()
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                capture_base_image(destination, "/never-executed", source)
            self.assertEqual(b"mutated-or-installed-disk", source.read_bytes())

    def test_linux_kvm_uses_default_bios_and_no_other_vm_or_shared_host_paths(self):
        directory = Path("/tmp/vpn-install-kvm")
        command = qemu_command(directory, "/usr/bin/qemu-system-x86_64", None, 2307, "kvm")
        self.assertEqual("kvm", command[command.index("-accel") + 1])
        self.assertEqual("host", command[command.index("-cpu") + 1])
        self.assertEqual("6144", command[command.index("-m") + 1])
        self.assertFalse(any("pflash" in value or "libvirt" in value for value in command))
        drives = [command[index + 1] for index, value in enumerate(command) if value == "-drive"]
        self.assertEqual(2, len(drives))
        self.assertTrue(all(str(directory) in value for value in drives))
        self.assertIn("user,id=network,hostfwd=tcp:127.0.0.1:2307-:22", command)

    def test_linux_seed_uses_existing_xorriso_and_cidata_with_metadata_at_root(self):
        directory = Path("/tmp/vpn-install-kvm")
        self.assertEqual(["/usr/bin/xorriso", "-as", "mkisofs", "-output", str(directory / "seed.iso"),
                          "-volid", "CIDATA", "-rational-rock", "-joliet", str(directory / "seed")],
                         seed_command("/usr/bin/xorriso", directory, True))

    def test_only_localhost_user_network_and_task_disks(self):
        directory = Path("/tmp/vpn-install-test")
        firmware = Path("/opt/qemu/code.fd")
        command = qemu_command(directory, "/usr/bin/qemu-system-x86_64", firmware, 2307)
        self.assertIn("user,id=network,hostfwd=tcp:127.0.0.1:2307-:22", command)
        self.assertNotIn("-virtfs", command)
        self.assertNotIn("-fsdev", command)
        self.assertFalse(any("tap," in value or "bridge," in value for value in command))
        drives = [command[index + 1] for index, value in enumerate(command) if value == "-drive"]
        self.assertEqual(4, len(drives))
        self.assertTrue(all(str(directory) in value or "readonly=on,file=" + str(firmware) in value for value in drives))

    def test_unsafe_key_value_paths_and_ports_rejected(self):
        for path, port in (("/tmp/task,other=bad", 2307), ("/tmp/task\nnext", 2307), ("/tmp/task", 22)):
            with self.assertRaises(ValueError):
                qemu_command(Path(path), "qemu", Path("/firmware"), port)

    def test_cloud_image_is_date_pinned_official_amd64(self):
        self.assertEqual("https://cloud-images.ubuntu.com/noble/20260826/", BASE)
        self.assertEqual("noble-server-cloudimg-amd64.img", IMAGE)
        self.assertEqual("d0fe84bb5f80853425fa6be28e2c106f30104c3cfe8611933f2e65c9b63f0e30", SHA256)


class ArchClockTest(unittest.TestCase):
    def seed(self, distribution="arch", system="Linux", proxy=None):
        """Exercise the actual NoCloud handoff without invoking a host tool."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "task"
            firmware = root / "share/qemu/edk2-x86_64-code.fd"
            firmware.parent.mkdir(parents=True)
            firmware.touch()
            template = firmware.with_name("edk2-i386-vars.fd")
            template.touch()

            def pretend(cmd, **kwargs):
                if "-C" in cmd:
                    key = Path(cmd[cmd.index("-f") + 1])
                    key.write_text("fixture")
                    key.with_suffix(".pub").write_text("fixture-public")

            host = SimpleNamespace(sysname=system, machine="x86_64")
            with (patch.object(installer.os, "uname", create=True, return_value=host),
                  patch.object(installer.os, "access", return_value=True), patch.object(installer.os, "umask"),
                  patch.object(installer.shutil, "which", side_effect=lambda name: str(root / "bin" / name)),
                  patch.object(installer, "installed_linux_uefi", return_value=(firmware, template)),
                  patch.object(installer, "capture_base_image", return_value=(root / "image", "0" * 64)),
                  patch.object(installer.subprocess, "run", side_effect=pretend), patch("builtins.print")):
                installer.prepare(tree, 2332, distribution=distribution, proxy=proxy)
            return json.loads((tree / "seed/user-data").read_text().split("\n", 1)[1])

    def boot(self, config, fault=""):
        # No network time. Only a successful early sync can release the units
        # ordered after time-sync.target. Never import real clock writers here.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            device = root / "sys/class/ptp/ptp3"
            device.mkdir(parents=True)
            (root / "dev").mkdir()
            if fault != "no-node":
                (root / "dev/ptp3").touch()
            (device / "clock_name").write_text("other" if fault == "absent" else "KVM virtual PTP\n")
            (device / "dev").write_text("243:3\n")
            if fault == "duplicate":
                extra = device.with_name("ptp4")
                extra.mkdir()
                (extra / "clock_name").write_text("KVM virtual PTP\n")
            runtime = root / "run/systemd/timesync"
            runtime.mkdir(parents=True)
            marker = runtime / "synchronized"
            if fault == "already":
                marker.write_bytes(b"network")
            actual = 1_798_500_000_000_000_000
            current = actual - (10 if fault == "far" else 1) * 10**9
            phc = (~17 << 3) | 3
            reads, writes = [], []

            def clock(clock_id):
                self.assertIn(clock_id, (0, phc))
                reads.append(clock_id)
                if clock_id == phc:
                    if fault == "unavailable":
                        raise OSError("no hypervisor clock")
                    return actual + (0 if fault == "stale" else 1000 * len(reads))
                return current + (10**8 * len(reads) if fault == "slow" else 0)

            def adjust(clock_id, stamp):
                nonlocal current
                self.assertEqual(clock_id, 0)
                self.assertLess(abs(stamp - actual), 100_000)
                self.assertFalse(marker.exists())
                if fault == "denied":
                    raise PermissionError()
                writes.append(stamp)
                if fault != "ignored":
                    current = stamp

            def opened(path, flags, mode=0o777):
                if Path(path) == root / "dev/ptp3":
                    return 17
                self.assertEqual(Path(path), marker)
                self.assertEqual(len(writes), 1)
                self.assertGreaterEqual(reads.count(phc), 2)
                self.assertTrue(flags & os.O_EXCL)
                return os.open(marker, flags, mode)

            device_stat = SimpleNamespace(st_mode=stat.S_IFREG if fault == "regular" else stat.S_IFCHR,
                                          st_rdev=(243, 2 if fault == "wrong" else 3))
            latency = 11_000_000 if fault == "latency" else 500
            modules = {
                "pathlib": SimpleNamespace(Path=lambda value: root / value.lstrip("/")),
                "subprocess": SimpleNamespace(run=Mock(return_value=SimpleNamespace(returncode=0)),
                                              TimeoutExpired=TimeoutError),
                "time": SimpleNamespace(clock_gettime_ns=clock, clock_settime_ns=adjust, CLOCK_REALTIME=0,
                                        monotonic_ns=lambda: latency * len(reads), sleep=Mock()),
                "os": SimpleNamespace(open=opened, close=lambda fd: None if fd == 17 else os.close(fd),
                                      fstat=lambda fd: device_stat, fchown=Mock(), major=lambda d: d[0],
                                      minor=lambda d: d[1], O_NOFOLLOW=0, O_WRONLY=os.O_WRONLY, O_RDONLY=os.O_RDONLY,
                                      O_CLOEXEC=0, O_EXCL=os.O_EXCL, O_CREAT=os.O_CREAT),
                "stat": stat,
            }
            guest = dict(vars(builtins), __import__=lambda name, *args: modules[name], print=Mock())
            for command in config.get("bootcmd", []):
                self.assertEqual(command[:-1], ["/usr/bin/python3", "-IBS", "-c"])
                exec(command[-1], {"__builtins__": guest})
            if fault == "already":
                self.assertFalse(writes)
                self.assertEqual(marker.read_bytes(), b"network")
            return marker.exists()

    def test_arch_kvm_can_start_keyring_and_cloud_final_with_network_time_unavailable(self):
        for proxy in (None, LinuxInstallVmPlanTest.endpoint):
            with self.subTest(proxy=bool(proxy)):
                self.assertTrue(self.boot(self.seed(proxy=proxy)), "time-sync.target still waiting before cloud-final")

    def test_arch_clock_falls_back_to_network_time_without_verified_sync(self):
        config = self.seed()
        for fault in ("absent", "duplicate", "no-node", "regular", "wrong", "unavailable", "stale",
                      "far", "slow", "latency", "denied", "ignored"):
            with self.subTest(fault=fault):
                self.assertFalse(self.boot(config, fault))
        self.assertTrue(self.boot(config, "already"))

    def test_other_guests_do_not_request_kvm_clock(self):
        for distribution, system in [("ubuntu", "Linux"), ("fedora", "Linux"), ("arch", "Darwin")]:
            self.assertNotIn("bootcmd", self.seed(distribution, system))


if __name__ == "__main__":
    unittest.main()
