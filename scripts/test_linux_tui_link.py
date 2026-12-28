"""The fixed terminal worker cannot synthesize an approval or replay an uncertainty."""
from pathlib import Path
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
