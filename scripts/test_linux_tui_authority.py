"""Inert evidence for the single, independently promoted guest."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal exercise requires Linux")

from scripts.integration import linux_tui_authority as authority
from scripts.integration.linux_tui_records import Records, encode
from scripts.integration.linux_tui_recipe import sha, canonical


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.deployment = str(uuid.uuid4())
        self.lease = dict(reservationId="env-" + "7"*32, token="L"*32, hostAlias=authority.guest.ALIAS,
                          environment="linux-tui-" + self.deployment, operator=authority.guest.OPERATOR)
        event = dict(kind="active-job", source=self.lease["hostAlias"], observedAtUnixMs=5000, outcome="active",
                     reservationId=self.lease["reservationId"], reservationToken=self.lease["token"])
        self.last = authority.native._receipt_status(dict(observations=[event], nowUnixMs=5001))
        self.row = dict(self.lease, createdAtUnixMs=4910, allocationState="running", activeJob="active",
                        observationMaximumAgeMs=60000, requestedMemoryBytes=authority.guest.MEMORY,
                        activeJobEvidence=self.last["activeJobReceipt"], lastObservation=self.last)
        self.row["id"] = self.row.pop("reservationId")

    def test_exact_public_projection(self):
        stamp = authority._lease_stamp(self.row, self.deployment)
        self.assertEqual(stamp, dict(createdAtUnixMs=4910, activeJobEvidence=dict(observedAtUnixMs=5000),
                                     identity=dict(reservationId=self.lease["reservationId"],
                                                   fingerprint=sha(canonical(self.lease)))))
        self.assertNotIn(self.lease["token"], str(stamp))

    def test_no_other_host_job_operator_or_incomplete_promotion(self):
        for key, value in dict(environment="other", operator="other", hostAlias="other", id="invalid", token=False,
                               requestedMemoryBytes=True, allocationState="pending", activeJob="absent",
                               createdAtUnixMs=5001, observationMaximumAgeMs=60001).items():
            with self.subTest(key=key), self.assertRaises((ValueError,TypeError)):
                authority._lease_stamp(dict(self.row, **{key:value}), self.deployment)
        for key, value in dict(outcome="complete", unknown=True, stale=True, source="other",
                               observedAtUnixMs=5002).items():
            row = deepcopy(self.row)
            row["activeJobEvidence"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                authority._lease_stamp(row, self.deployment)

    def test_local_snapshot_checks_competing_leases(self):
        with tempfile.TemporaryDirectory() as work:
            for n in range(3):
                root = Records(Path(work).resolve()).folder(str(n), create=True)
                payload = encode(dict(version=1, reservations=[self.row]*n))
                root.put("reservations.json", payload)
                if n == 1:
                    self.assertEqual(authority.lease_snapshot(root, self.deployment)[1], sha(payload))
                else:
                    with self.assertRaises(ValueError):
                        authority.lease_snapshot(root, self.deployment)

    def test_owner_requires_complete_command_equality(self):
        with patch.object(authority.processes, "actors") as actors:
            digest = sha(b"qemu\0argument\0")
            for observations, good in (([dict(commandSha256=digest)], True), ([],False),
                                       ([dict(commandSha256=digest)]*2,False),
                                       ([dict(commandSha256="a"*64)],False)):
                actors.return_value = observations
                if good:
                    authority._confirm_owner(None, {}, ["qemu","argument"], self.fail)
                else:
                    with self.assertRaises(ValueError):
                        authority._confirm_owner(None, {}, ["qemu","argument"], self.fail)
