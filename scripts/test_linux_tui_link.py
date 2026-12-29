"""The fixed terminal worker cannot synthesize an approval or replay an uncertainty."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal supervisor requires Linux")

from scripts.integration import linux_tui_link as link
from scripts.integration.linux_tui_recipe import sha
from scripts.integration.linux_tui_records import Records, encode
from scripts.integration.linux_tui_session import Scope, Transcript


def fresh():
    return str(uuid.uuid4())


class ArchBootTests(unittest.TestCase):
    """The host can already own the VM while cloud-init is still replacing sshd."""

    START = (b"[   43.339247] cloud-init[412]: Cloud-init v. 26.2.1 running 'modules:final' at "
             b"Mon, 28 Dec 2026 05:28:05 +0000. Up 43.34 seconds\r\n")
    SSH = b"[\x1b[0;32m  OK  \x1b[0m] Started \x1b[0;1;39mOpenSSH Daemon\x1b[0m.\r\r\n"
    END = (b"[   86.008968] cloud-init[412]: Cloud-init v. 26.2.1 finished at Mon, 28 Dec 2026 05:28:48 "
           b"+0000. Datasource DataSourceNoCloud [seed=/dev/sr0].  Up 85.97 seconds\r\n"
           b"[  OK  ] Finished Cloud-init: Final Stage.\r\r\n"
           b"[  OK  ] Reached target \x1b[0;1;39mCloud-init target\x1b[0m.\r\r\n")
    # The synchronized Arch image started SSH before cloud-final. Its two
    # systemd completion records arrived before the logger's NoCloud line.
    CONFIG = b"[  OK  ] Finished Cloud-init: Config Stage.\r\r\n"
    STARTING = b"         Starting OpenSSH Daemon...\r\r\n"
    ACCESS = b"[  OK  ] Reached target SSH Access Available.\r\r\n"
    FINAL = b"         Starting Cloud-init: Final Stage...\r\r\n"
    EARLY = CONFIG + STARTING + SSH + ACCESS + FINAL + START
    SOCKET = b"[   57.436795] sh[831]: Completed socket interaction for boot stage final\r"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Records(Path(temp.name).resolve())
        deployment, role = fresh(), "tuit09direct"
        boots = root.path / ".rag_index" / "linux-tui-boots"
        boots.mkdir(mode=0o700, parents=True)
        self.records = Records(boots).folder(deployment, create=True)
        directory = ".runtime/linux-kvm-" + deployment[:8] + "/" + role
        path = root.path / directory
        for folder in (path.parent.parent, path.parent, path):
            folder.mkdir(mode=0o700)
        self.serial = path / "serial.log"
        self.serial.touch(mode=0o600)
        fields = dict(deploymentId=deployment, role=role, directory=directory, distribution="arch")
        plan = dict(manifest=dict(fields, repo=str(root.path)))
        self.plan = sha(encode(plan))
        self.records.put("plan.json", encode(plan))
        self.records.put("foreground.json", encode(dict(pid=os.getpid(), plan=self.plan)))
        child = subprocess.Popen([sys.executable, "-IBS", "-c", "import sys; sys.stdin.buffer.read()"],
                                 stdin=subprocess.PIPE)
        self.addCleanup(child.wait, timeout=10)
        self.addCleanup(child.stdin.close)
        proc = Path("/proc", str(child.pid), "stat").read_bytes()
        ticks = int(proc.rsplit(b") ", 1)[1].split()[19])
        self.member = dict(fields, phase="running", qemuPid=child.pid, startTicks=ticks)

    def verify(self, log):
        self.serial.write_bytes(log)
        with self.records.lock("foreground.json"):
            link._owned(self.records, self.plan, self.member)
        self.assertEqual(self.records.inventory(), {"plan.json", "foreground.json"})

    def test_member_and_login_prompt_do_not_mean_the_guest_is_ready(self):
        early = b"vpn-install-x86 login: " + self.START
        with self.assertRaisesRegex(ValueError, "Arch guest initialization"):
            self.verify(early)
        self.verify(early + self.SSH + self.END)

    def test_restarted_daemon_and_completed_nocloud_boot_must_agree(self):
        full = self.START + self.SSH + self.END
        for corrupted in (self.START + self.END, full[:-8], full + full,
                          full.replace(b"DataSourceNoCloud", b"DataSourceOther"),
                          full.replace(b"412", b"413", 1), full + b"Stopped OpenSSH Daemon.\n"):
            with self.subTest(log=corrupted), self.assertRaises(ValueError):
                self.verify(corrupted)
        self.verify(full)
        with self.assertRaises(ValueError):
            self.verify(b"")

    def test_ssh_already_available_when_the_final_stage_begins(self):
        self.verify(self.EARLY + self.END)
        self.verify(self.STARTING + self.SSH + self.CONFIG + self.ACCESS + self.FINAL + self.START + self.END)
        restart = b"[  OK  ] Stopped OpenSSH Daemon.\r\r\n" + self.STARTING + self.SSH
        self.verify(self.EARLY + restart + self.END)

    def test_logger_and_systemd_can_finish_in_either_order(self):
        record, finished, target, _ = self.END.split(b"\n")
        for boot in (self.START + self.SSH, self.EARLY):
            for lines in ((finished, target, record), (finished, record, target)):
                with self.subTest(early=boot == self.EARLY, order=lines):
                    self.verify(boot + b"\n".join(lines) + b"\n")

    def test_final_socket_acknowledgement_can_interleave_with_completion_records(self):
        record, finished, target, _ = self.END.split(b"\n")
        for boot in (self.EARLY, self.START + self.SSH):
            for order in ((record, finished, target), (finished, record, target), (finished, target, record)):
                for position in range(4):
                    with self.subTest(early=boot == self.EARLY, order=order, position=position):
                        lines = (*order[:position], self.SOCKET, *order[position:])
                        self.verify(boot + b"\n".join(lines) + b"\n")

    def test_socket_acknowledgement_cannot_replace_completion_or_hide_a_failure(self):
        record, finished, target, _ = self.END.split(b"\n")
        ack = self.SOCKET
        for lines in ((ack, finished, target), (record, ack, target), (record, finished, ack),
                      (record, ack, target, finished), (record, ack, ack, finished, target),
                      (record, ack.replace(b"final", b"config"), finished, target),
                      (record, ack.replace(b"831", b"0"), finished, target),
                      (record, ack.replace(b"Completed", b"Failed"), finished, target),
                      (record, ack + b" extra", finished, target),
                      (record, ack, b"[FAILED] Failed to start a unit.", finished, target),
                      (record, ack, finished, target, b"Stopped OpenSSH Daemon.")):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                self.verify(self.EARLY + b"\n".join(lines) + b"\n")

    def test_early_ssh_requires_the_same_boot_and_an_uninterrupted_ready_service(self):
        for missing in (self.CONFIG, self.STARTING, self.SSH, self.ACCESS, self.FINAL):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                self.verify(self.EARLY.replace(missing, b"") + self.END)
        for changed in (self.START + self.EARLY, self.EARLY + b"         Stopping OpenSSH Daemon...\r\n",
                        self.EARLY + b"[FAILED] Failed to start OpenSSH Daemon.\r\n",
                        self.SSH + self.START, self.EARLY.replace(self.CONFIG, b"") + self.CONFIG):
            with self.subTest(boot=changed), self.assertRaises(ValueError):
                self.verify(changed + self.END)

    def test_all_three_completion_records_are_required_once_in_a_clean_tail(self):
        record, finished, target, _ = self.END.split(b"\n")
        for lines in ((finished, target), (finished, record), (target, record),
                      (target, finished, record), (finished, target, record, record),
                      (finished, finished, target, record), (target, finished, target, record),
                      (finished, target, record, b"Stopped OpenSSH Daemon."),
                      (finished, b"[FAILED] Failed to start a unit.", target, record),
                      (finished, target, record.replace(b"412", b"413")),
                      (finished, target, record.replace(b"/dev/sr0", b"/dev/sr1"))):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                self.verify(self.EARLY + b"\n".join(lines) + b"\n")

    def test_serial_read_allows_access_time_changes_but_refuses_a_link(self):
        full = self.START + self.SSH + self.END
        self.serial.write_bytes(full)
        os.utime(self.serial, ns=(1, self.serial.stat().st_mtime_ns))
        with self.records.lock("foreground.json"):
            link._owned(self.records, self.plan, self.member)
            link._owned(self.records, self.plan, self.member)
            other = self.serial.with_name("copy.log")
            self.serial.rename(other)
            self.serial.symlink_to(other)
            with self.assertRaisesRegex(ValueError, "Unsafe deployment input"):
                link._owned(self.records, self.plan, self.member)
        self.assertEqual(self.records.inventory(), {"plan.json", "foreground.json"})

    def test_pending_decision_cannot_bind_twice(self):
        self.records.put("ask-bind.json", encode({"issued": 10}))
        with self.records.lock("foreground.json"), self.assertRaisesRegex(ValueError, "already requested"):
            link._owned(self.records, self.plan, self.member)


class ChannelTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Records(Path(tmp.name).resolve())
        self.scope = Scope("a"*40, "fixture", "T01", "direct", fresh(), fresh(), fresh(), "2"*64, "3"*64)
        self.journal = self.root.folder(self.scope.deployment, create=True)
        self.journal.put("channel.json", b"private")
        self.records = self.root.folder("session", create=True)
        self.step = self.root.folder("test", create=True)
        self.original = ["/example", "-T"]
        self.boot = link.Boot("c"*64, "disposable", "ubuntu", "live-ssh", "d"*64, 15, "e"*64, "f"*64, b"bytes")
        for who, what, result in ((link.Operator, "check", self.original),
                                  (link, "checked_boot", ({}, {}, {}, {})), (link, "guard", "GUARD")):
            item = patch.object(who, what, return_value=result)
            item.start()
            self.addCleanup(item.stop)
        self.operator = link.Operator(self.root.path, self.root, self.journal, self.scope, self.boot, self.fail)
        self.ticket = fresh()

    def admit(self, phase, digest):
        link.approve(self.journal, phase, digest, self.ticket)
        link.Operator.approve(self.operator, phase, digest)

    def simulate(self, prefix, command, folder, sender):
        self.assertEqual(prefix, self.original)
        self.assertTrue(command.startswith("GUARD && "))
        self.assertIsNone(sender)
        self.assertTrue(self.operator.jobs == [])
        self.assertTrue(any(x.startswith("work-") for x in self.journal.inventory()))
        self.assertFalse(any(x.startswith("done-") for x in self.journal.inventory()))
        folder.put("out", b"synthetic response")
        folder.put("err", b"")
        folder.put("exit", b"0")

    def test_strict_operation_and_receipt_chain(self):
        session = Transcript(self.records, self.scope, "GUARD", operator=self.operator)
        with patch.object(self.operator, "approve", self.admit), patch.object(link, "_run", self.simulate):
            session.approve("install", {"cases": 1})
            step = session.step(name="case-install-pty", command="body", check=lambda raw:
                                self.assertEqual(raw, b"synthetic response"))
        result = session.finish({"cases": 1})
        self.assertEqual(self.operator.jobs[0]["receipt"], step.receipt)
        self.assertEqual(result["jobs"], session.jobs)
        original = link.chain(self.journal, self.scope.binding, session.jobs)
        self.assertEqual(original[0]["receipt"], step.receipt)
        for changes in ({"index": 1}, {"operation": fresh()}, {"intent":"a"*64}, {"receipt":"4"*64}):
            with self.subTest(changed=changes), self.assertRaises((ValueError, FileNotFoundError)):
                link.chain(self.journal, self.scope.binding, [dict(session.jobs[0], **changes)])
        with self.assertRaises(ValueError), self.operator.issue(1, fresh(), "3"*64):
            self.fail()
        self.assertEqual(original, link.chain(self.journal,self.scope.binding,self.operator.jobs))
        self.journal.put("work-" + fresh() + ".json", b"pending")
        with self.assertRaises(ValueError):
            link.chain(self.journal,self.scope.binding,session.jobs)

    def test_uncertain_operation_keeps_claim_and_never_completes(self):
        session = Transcript(self.records, self.scope, "GUARD", operator=self.operator)
        with patch.object(self.operator, "approve", self.admit), patch.object(link, "_run", side_effect=OSError) as fake:
            session.approve("install", {"cases": 1})
            with self.assertRaises(OSError):
                session.step("case-install-pty", "body", check=self.fail)
            with self.assertRaises((FileExistsError,ValueError)):
                session.step("case-install-pty", "body", check=self.fail)
        self.assertEqual(fake.call_count,1)
        self.assertEqual(len([s for s in self.journal.inventory() if s.startswith("work-")]),1)
        self.assertFalse(any(s.startswith("done-") for s in self.journal.inventory()))
        self.assertFalse(self.records.contains("result.json"))
        with self.assertRaises(ValueError):
            link.chain(self.journal,self.scope.binding,[])

    def test_changed_decision_before_first_effect_fails(self):
        session = Transcript(self.records, self.scope, "GUARD", operator=self.operator)
        with patch.object(self.operator, "approve", self.admit):
            session.approve("install", {"cases": 1})
        decision = self.records.folder("phase-000-install").path / "decision.json"
        decision.write_bytes(encode({"operation":self.ticket}))
        with patch.object(link, "_run") as call, self.assertRaises(ValueError):
            session.step("case-install-pty", "body", check=self.fail)
        call.assert_not_called()
        self.assertEqual(self.journal.inventory(), {"channel.json"})

    def test_only_one_bound_operator_per_decision(self):
        request = encode(dict(scope=self.scope.anchor(), phase="install", index=0))
        self.step.put("request.json",request)
        with self.assertRaises(ValueError):
            link.approve(self.journal,self.step,"3"*64,self.ticket)
        with self.step.lock("request.json"), self.assertRaises(BlockingIOError):
            link.approve(self.journal,self.step,sha(request),self.ticket)
        link.approve(self.journal,self.step,sha(request),self.ticket)
        with self.assertRaises(ValueError):
            link.approve(self.journal,self.step,sha(request),fresh())
        with self.assertRaises(FileExistsError):
            link._claim(self.journal,self.ticket,"work",self.scope.binding,publish=True)

    def test_guest_observations_are_exact_and_private(self):
        for distro, release in (("ubuntu","24.04"), ("fedora","44"), ("arch",None)):
            manifest = dict(hostBootId=fresh(), distribution=distro)
            expected = dict(guestBootId=self.scope.boot, user="vpnfixture", uid=1000, gid=1000, euid=1000,
                            egid=1000, home="/home/vpnfixture", variant="cloud" if distro == "fedora" else None,
                            hostname="vpn-install-x86", architecture="x86_64", virtualization="kvm",
                            distribution=distro, release=release, pciVendor="0x1234", pciDevice="0x1111")
            link._validate_guest(manifest,expected,self.scope.boot)
            guest = dict(guestBootId=self.scope.boot, cloudInit="done")
            link._cloud(expected,guest)
            warning = dict(guest,hostnameWarning="fedora44-nocloud",cloudStatusSha256="a"*64)
            if distro=="fedora":
                link._cloud(expected,warning)
            else:
                with self.assertRaises(ValueError):
                    link._cloud(expected,warning)
            for key, wrong in (("uid",0),("user","other"),("hostname","other"),("release",""),("virtualization","other")):
                with self.subTest(distribution=distro,field=key),self.assertRaises(ValueError):
                    link._validate_guest(manifest,dict(expected,**{key:wrong}),self.scope.boot)
            prefix=link._prefix(self.root.path,1234)
            self.assertIn("IdentityAgent=none",prefix)
            self.assertIn("StrictHostKeyChecking=yes",prefix)
            self.assertIn("ForwardAgent=no",prefix)
            self.assertEqual(prefix[-1],"vpnfixture@127.0.0.1")
