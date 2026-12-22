"""Exercise the disposable guest admission and plan without guest privileges."""
import contextlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_tools import linux_acceptance_arch as arch, linux_acceptance_deb_update as deb, linux_acceptance_rpm as rpm
if os.name == "nt":
    # pwd is only used when admitting an actual Linux account.
    with mock.patch.dict(sys.modules, {"pwd": object()}):
        from integration import linux_acceptance_environment as setup
else:
    from integration import linux_acceptance_environment as setup


class GuestEnvironmentTest(unittest.TestCase):
    def setUp(self):
        self.boot = str(uuid.uuid4())

    def test_packages_match_both_case_contracts(self):
        self.assertEqual(setup.ARCH_PACKAGES, arch.PACKAGES)
        self.assertEqual(setup.FEDORA_PACKAGES, rpm.PACKAGES)

    def test_ubuntu_updates_use_the_jdk_provisioned_for_the_terminal_suite(self):
        seat = Path(__file__).parent / "integration/linux_acceptance_ubuntu_seat.sh"
        packages = seat.read_text().split("packages=(\n", 1)[1].split("\n)", 1)[0].split()
        self.assertIn("openjdk-17-jdk", packages)
        self.assertEqual([name for name in deb.PACKAGES if name.startswith("openjdk-")], ["openjdk-17-jdk"])

    def test_guest_admission_binds_boot_image_user_and_adapter(self):
        if os.name == "nt":
            self.enterContext(mock.patch.object(setup, "HOME", PurePosixPath(setup.HOME.as_posix())))
        fields = dict(distro="fedora", boot=self.boot, observed=self.boot,
                      release=dict(ID="fedora", VERSION_ID="44", VARIANT_ID="cloud"),
                      identity=(1000, 1000, 1000, 1000, "vpnfixture", "/home/vpnfixture"),
                      virtual=("x86_64", "kvm", "0x1234", "0x1111"))
        setup.check_guest(**fields)
        setup.check_guest(**dict(fields, distro="arch", release=dict(ID="arch")))
        for updates in (dict(observed=str(uuid.uuid4())), dict(distro="arch"),
                        dict(identity=(0, 0, 0, 0, "root", "/root")),
                        dict(release=dict(fields["release"], VARIANT_ID="workstation")),
                        dict(virtual=("x86_64", "none", "0x1234", "0x1111"))):
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                setup.check_guest(**dict(fields, **updates))

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and private directory modes")
    def test_one_shot_private_claim_rejects_reuse_even_without_result(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(setup, "HOME", Path(tmp)):
            root = Path(tmp) / "setup"
            root.mkdir(mode=0o700)
            uid = os.getuid()
            self.assertEqual(setup.fresh_directory(root, uid), root)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                setup.fresh_directory(root, uid)
            root.chmod(0o700)
            setup.publish(root / "intent.json", {"boot": self.boot})
            with self.assertRaises(ValueError):
                setup.fresh_directory(root, uid)
            with self.assertRaises(FileExistsError):
                setup.publish(root / "intent.json", {})

    def test_quiet_requires_no_runtime_install_or_active_db_lock(self):
        setup.check_quiet(["sshd", "systemd"], "/run/other.lock")
        for name in ("sing-box", "vpn-control", "pkexec", "dnf5", "pacman", "rpm"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                setup.check_quiet([name], "")
        with self.assertRaises(ValueError):
            setup.check_quiet([], "/usr/lib/sysimage/rpm/.rpm.lock")

    def test_preflight_failure_prevents_packages(self):
        for distro in ("arch", "fedora"):
            job = setup.Setup(None, distro, self.boot)
            job.quiet = mock.Mock(side_effect=ValueError("occupied"))
            job.run = mock.Mock()
            with self.assertRaisesRegex(ValueError, "occupied"):
                job.prepare()
            job.run.assert_not_called()

    def test_arch_plans_upgrade_and_uses_one_synchronized_database(self):
        job = setup.Setup(None, "arch", self.boot)
        job.run = mock.Mock(return_value="linux 7.0\nsudo 2.0\nlightdm 1.0")
        job.install_arch()
        plan, install, query, check = job.run.call_args_list
        self.assertEqual(plan.args[:4], ("sudo", "-n", "pacman", "-Syu"))
        self.assertIn("--print", plan.args)
        self.assertEqual(install.args, ("sudo", "-n", "pacman", "-Su", "--needed", "--noconfirm", *arch.PACKAGES))
        self.assertIsNone(install.kwargs["seconds"])
        self.assertEqual(query.args, ("pacman", "-Q", *arch.PACKAGES))
        self.assertEqual(check.args, ("sudo", "-n", "pacman", "-Dk"))
        job.run = mock.Mock(return_value="linux 7.0\nvpn-control 1.0")
        with self.assertRaises(ValueError):
            job.install_arch()
        job.run.assert_called_once()

    def test_lightdm_requires_real_unique_active_output_and_local_session(self):
        session = "User=1000\nType=x11\nActive=yes\nDisplay=:0\nService=lightdm-autologin\nSeat=seat0\nDesktop=i3\nRemote=no"
        output = dict(active=True, primary=True, rect=dict(x=0, y=0, width=1280, height=800))
        setup.check_session(session, [output])
        for props, outputs in ((session.replace("Remote=no", "Remote=yes"), [output]),
                               (session, [output, output]), (session, [dict(output, primary=False)])):
            with self.assertRaises(ValueError):
                setup.check_session(props, outputs)

    @mock.patch("os.path.lexists", return_value=False)
    def test_fedora_observer_failure_precedes_package_installation(self, _exists):
        job = setup.Setup(None, "fedora", self.boot)
        job.user_bus = mock.Mock()
        job.run = mock.Mock(side_effect=["nobody", ValueError("netlink")])
        with self.assertRaisesRegex(ValueError, "netlink"):
            job.fedora()
        self.assertEqual(job.run.call_args.args[-1], setup.CONNECTOR)
        self.assertEqual(job.run.call_count, 2)

    def test_journal_distinguishes_terminal_exit_from_unknown_generation(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(setup, "BOOT") as boot, \
                mock.patch.object(subprocess, "Popen") as popen:
            root = Path(tmp)
            boot.read_text.return_value = self.boot
            child = popen.return_value
            child.pid = os.getpid()
            if sys.platform != "linux":
                # Keep the Linux stat field parser in the test of this mocked child.
                proc_stat = root / "stat"
                proc_stat.write_text(f"{child.pid} (probe) S " + "0 " * 18 + "123 0\n")

                def guest_path(name):
                    self.assertEqual(name, f"/proc/{child.pid}/stat")
                    return proc_stat

                self.enterContext(mock.patch.object(setup, "Path", guest_path))
            child.returncode = 1
            child.communicate.side_effect = [(b"captured", b"error"), subprocess.TimeoutExpired("probe", 1)]
            job = setup.Setup(root, "arch", self.boot)
            with self.assertRaises(ValueError):
                job.run("probe")
            self.assertFalse(job.pending)
            self.assertEqual((root / "001.stdout").read_bytes(), b"captured")
            self.assertEqual((root / "001.stderr").read_bytes(), b"error")
            with self.assertRaises(subprocess.TimeoutExpired):
                job.run("probe")
            self.assertTrue(job.pending)
            with self.assertRaisesRegex(ValueError, "unresolved"):
                job.run("probe")
            self.assertEqual(popen.call_count, 2)
            journal = [json.loads(row) for row in (root / "journal.jsonl").read_text().splitlines()]
            self.assertEqual([r["event"] for r in journal], ["intent", "start", "exit", "intent", "start"])
            self.assertEqual(journal[-1]["pid"], os.getpid())
            self.assertGreater(journal[-1]["ticks"], 0)
            self.assertEqual(journal[1]["ticks"], journal[-1]["ticks"])
            child.kill.assert_not_called()

    def test_connector_only_accepts_own_kernel_exec_exit_pair(self):
        def packet(event, pid=122, sender=0):
            data = bytearray(76)
            struct.pack_into("=II", data, 16, 1, 1)
            struct.pack_into("=IIQII", data, 36, event, 0, 42, pid, pid)
            return data, (sender, 1)

        if sys.platform != "linux":
            # The socket is already mocked. Supply only its Linux address family on other hosts.
            self.enterContext(mock.patch.object(socket, "AF_NETLINK", 16, create=True))
        with mock.patch.object(socket, "socket") as create, mock.patch.object(subprocess, "Popen") as child:
            child.return_value.pid = 122
            child.return_value.wait.return_value = 0
            receive = create.return_value.__enter__.return_value.recvfrom
            receive.side_effect = [packet(2, 123), packet(2, sender=123), packet(0x80000000)]
            with self.assertRaisesRegex(RuntimeError, "NETLINK_CONNECTOR"):
                exec(setup.CONNECTOR, {})
            receive.side_effect = [packet(2), packet(0x80000000)]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                exec(setup.CONNECTOR, {})
            create.assert_called_with(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)
            self.assertEqual(json.loads(out.getvalue()), dict(pid=122, events=[[2, 42], [0x80000000, 42]]))


if __name__ == "__main__":
    unittest.main()
