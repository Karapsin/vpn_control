from io import BytesIO
import os
from pathlib import Path
import hashlib
import tempfile
import unittest
from unittest.mock import patch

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


if __name__ == "__main__":
    unittest.main()
