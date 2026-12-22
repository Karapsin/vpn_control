"""Host-only transport contracts. Never use an SSH key or contact a guest."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

from agent_tools import linux_acceptance_transport as transport
from scripts.integration import linux_acceptance_rpm_fixture as fixture


def nonce():
    return str(uuid.uuid4())


class AcceptanceTransport(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.identity = dict(deploymentId=nonce())
        self.link = transport.Transport(self.root, self.identity, self.root)
        self.request = dict(correlationId=nonce(), caseId="I10")
        self.handoff = dict(jobId=nonce(), operationId=nonce(), state="WAITING_FOR_EXIT")

    def test_lost_observer_uses_complete_record_without_line_termination(self):
        path = self.root / "handoff.json"
        fixture.save(path, self.handoff)
        code = ("import os,sys,time; raw=open(sys.argv[1],'rb').read(); "
                "os.write(1,raw[:25]);time.sleep(.02);os.write(1,raw[25:]);time.sleep(10)")
        child = subprocess.Popen([sys.executable, "-IB", "-c", code, str(path)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        status, raw = self.link._finish(child, self.root, 2, 4096, disconnect=True)
        self.assertNotEqual(status, 0)
        self.assertEqual(raw.read_bytes(), path.read_bytes())
        self.assertEqual(json.loads(raw.read_bytes()), self.handoff)
        self.assertIsNotNone(child.poll())

    def test_privilege_is_specific_to_stage_and_retirement(self):
        key = self.request["correlationId"]
        for action in ("stage", "retire", "status", "collect"):
            privileged = action in ("stage", "retire")
            argument = "c" * 64 if privileged else "run"
            args = transport.transport_arguments(action, key, argument)
            self.assertEqual(args[:len(transport.SUDO)] == transport.SUDO, privileged)
            self.assertEqual(args[-4:], [transport.HELPER, action, key, argument])
            for bad in ("", "*", "../other", "a" * 63, "a;echo"):
                with self.assertRaises(ValueError):
                    transport.transport_arguments(action, key, bad)
        with self.assertRaises(ValueError):
            transport.transport_arguments("exec", key, "run")
        with self.assertRaises(ValueError):
            transport.transport_arguments("stage", key.upper(), "c" * 64)

    def test_lost_observer_only_notifies_an_identical_live_handoff(self):
        evidence = self.root / "handed"
        evidence.write_text(json.dumps(self.handoff))
        changed = dict(self.handoff, operationId=nonce())
        with patch.object(self.link, "_open", return_value=(None, None)), \
                patch.object(self.link, "_finish", return_value=(-15, evidence)), \
                patch.object(self.link, "_text", side_effect=(json.dumps(changed), json.dumps(self.handoff))), \
                patch.object(self.link, "_command") as marker:
            with self.assertRaises(ValueError):
                self.link._observe_loss(self.request)
            marker.assert_not_called()
            self.link._observe_loss(self.request)
            marker.assert_called_once_with("observed", ["/usr/bin/mkdir", "-m", "0700",
                "/home/vpnfixture/acceptance/" + self.request["correlationId"] + "/observer-reconnected"])
        self.assertEqual(json.loads((self.root / "handoff.json").read_bytes()), self.handoff)

    def test_collect_even_on_driver_failure_and_refuse_conflicting_status(self):
        request = dict(self.request, caseId="I05")
        with patch.object(transport.cases.Driver, "argv", return_value=["fixed"]), \
                patch.object(self.link, "_open", return_value=(None, None)), \
                patch.object(self.link, "_text", return_value='{"status":"ready"}'), \
                patch.object(self.link, "_finish", side_effect=[(1, None), (0, None)] * 2), \
                patch.object(transport.evidence, "capture", side_effect=[dict(status="failed"),
                                                                        dict(status="passed")]) as read:
            self.assertEqual(self.link.execute(request, "run"), dict(status="failed"))
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                self.link.execute(request, "run")
            self.assertEqual(read.call_count, 2)

    def test_reboot_must_change_boot_but_preserve_disk_and_deployment(self):
        old = dict(bootId=nonce(), disk="abc", deploymentId=nonce())
        new = dict(old, bootId=nonce())
        boot = self.root / "boot"
        boot.write_text(new["bootId"])
        with patch.object(self.link, "_command", side_effect=[(255, None), (0, boot)]), \
                patch.object(self.link, "observe", side_effect=[old, new]), \
                patch.object(transport.time, "sleep"):
            self.assertEqual(self.link.reboot(old), new)
        with patch.object(self.link, "_command") as run, patch.object(self.link, "observe", return_value=old):
            with self.assertRaises(FileExistsError):
                self.link.reboot(old)
            run.assert_not_called()

    def test_reboot_device_substitution_stops_before_continuation(self):
        old = dict(bootId=nonce(), disk="abc", deploymentId=nonce())
        new = dict(old, bootId=nonce(), disk="xyz")
        boot = self.root / "boot"
        boot.write_text(new["bootId"])
        with patch.object(self.link, "_command", side_effect=[(0, None), (0, boot)]), \
                patch.object(self.link, "observe", side_effect=[old, new]), \
                patch.object(transport.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "continuity"):
                self.link.reboot(old)
        self.assertTrue((self.root / "reboot-intent.json").exists())
        self.assertFalse((self.root / "reboot-receipt.json").exists())
