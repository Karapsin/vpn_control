"""Inert evidence for the single, independently promoted guest."""
from contextlib import contextmanager, nullcontext
from copy import deepcopy
import errno
import os
from pathlib import Path, PurePosixPath
import select
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal exercise requires Linux")

from scripts.integration import linux_tui_authority as authority
from scripts.integration import linux_tui_capacity_window as policy
from scripts.integration import linux_tui_link as link
from scripts import fixture_storage_host as disks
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


class Service:
    """Only the in-memory service and, when running, its unrelated admitted guest exist."""
    command = [str(authority.guest.QEMU), "-m", "6144", "-accel", "kvm", "-machine", "q35"]
    birth = dict(qemuPid=32, startTicks=500)

    def __init__(self, *, live=True, name="systemd"):
        self.live, self.name = live, name
        self.events = {}
        self.counts = {}
        self.present = True
        self.scans = 0
        self.now = 0.0
        target = self

        class File(PurePosixPath):
            def iterdir(self):
                target.scans += 1
                return iter(([self/"35"] if target.present else []) + ([self/"32"] if target.live else []))

            def read_bytes(self):
                if self.parent.name == "32":
                    if self.name == "stat":
                        return target.row(32, "qemu-system-x86", ticks=500)
                    if self.name == "comm":
                        return b"qemu-system-x86\n"
                    if self.name == "cmdline":
                        return b"\0".join(os.fsencode(x) for x in target.command) + b"\0"
                    raise AssertionError(self.name)
                assert self.parent.name == "35"
                if self.name == "stat":
                    return target.row(35, target.name, **target.next("stat"))
                if self.name == "comm":
                    return (target.next("comm").get("name", target.name) + "\n").encode()
                assert self.name == "status"
                values = dict(Name=target.name, State="S", Kthread=0, Threads=2, Uid="1000 1000 1000 1000",
                              Pid=35, Tgid=35, NSpid=35, VmPeak="8192 kB", VmSize="4096 kB")
                values.update(target.next("status"))
                return "".join(f"{key}:\t{value}\n" for key, value in values.items()).encode()

            def lstat(self):
                if self.name == "35" and not target.present:
                    raise FileNotFoundError(errno.ENOENT, "gone", str(self))
                if self.name == "qmp.sock":
                    return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o700, st_uid=1000, st_nlink=1)
                mode, inode = {"35": (0o40555, 11), "exe": (0o120777, 12), "cmdline": (0o100444, 13)}[self.name]
                owner = 1000 if self.name == "35" or target.name == "systemd" else 0
                fields = dict(st_uid=owner, st_gid=0, st_mode=mode, st_dev=42, st_ino=inode, st_size=0, st_nlink=1)
                fields.update(target.next(self.name))
                return SimpleNamespace(**fields)

            def stat(self):
                uid = target.next("owner").get("uid", 1000) if self.name == "35" else 1000
                return SimpleNamespace(st_uid=uid, st_dev=42)

            def samefile(self, other):
                return self == target.proc/"32/exe" and other == authority.guest.QEMU

            def exists(self):
                return self.name != "uefi-vars.fd"

        self.proc, self.tree = File("/proc"), File("/fixture/role")

    @staticmethod
    def row(pid, name, *, state="S", ticks=700, session=None, flags=0, threads=2, size=4194304):
        fields = [state, 1, pid, session or pid, 0, 0, flags, *([0]*10), threads, 0, ticks, size]
        return (f"{pid} ({name}) " + " ".join(map(str, fields))).encode()

    def next(self, field):
        self.counts[field] = number = self.counts.get(field, 0) + 1
        return self.events.get((field, number), {})

    def readlink(self, path):
        if path == self.proc/"32/exe":
            return self.command[0]
        assert path == self.proc/"35/exe"
        event = self.next("readlink")
        if "bare" in event:
            raise PermissionError
        if event:
            return "/unexpected"
        raise PermissionError(errno.EACCES, "fixture", str(path))

    def sleep(self, seconds):
        self.now += seconds

    def monotonic(self):
        return self.now

    @contextmanager
    def observed(self):
        p = authority.processes
        env = SimpleNamespace(getuid=lambda: 1000, readlink=self.readlink, fsencode=os.fsencode, path=os.path)
        with (patch.object(p, "PROC", self.proc), patch.object(p.actors, "__defaults__", (None, self.proc)),
              patch.object(p, "visible", side_effect=lambda proc: p.need(proc is self.proc, "wrong fixture")),
              patch.object(p, "time", self, create=True), patch.object(p, "os", env),
              patch.object(authority, "os", env),
              patch.object(disks, "qemu_actors", return_value={32: (500,)} if self.live else {}),
              patch.object(disks, "writable_disks", return_value=[str(self.tree/"task.qcow2")])):
            yield p


class MonitorTests(unittest.TestCase):
    @contextmanager
    def monitor(self, service):
        with (service.observed() as p, patch("select.poll") as factory):
            p.os.pidfd_open = Mock(return_value=71)
            p.os.close = Mock()
            poll = factory.return_value

            def exit_monitor(timeout):
                self.assertGreater(timeout, 0)
                service.present = False
                return [(71, select.POLLIN | select.POLLHUP)]

            poll.poll.side_effect = exit_monitor
            yield poll, p.os

    def test_denied_monitor_requires_exit_then_a_fresh_full_owner_scan(self):
        f = Service(name="btop")
        current = Mock()
        with self.monitor(f) as (poll, system):
            authority._confirm_owner(f.tree, f.birth, f.command, current)
            system.pidfd_open.assert_called_once_with(35)
            system.close.assert_called_once_with(71)
            poll.poll.assert_called_once()
            self.assertGreaterEqual(current.call_count, 2)
            self.assertEqual(f.scans, 2)

    def test_monitor_between_commands_only_allows_the_unsubmitted_operation_once(self):
        f = Service(name="btop")
        records = {}
        journal = Mock(lock=lambda _: nullcontext())
        journal.put, journal.read = records.__setitem__, records.__getitem__
        op = object.__new__(link.Operator)
        op.scope, op.journal, op.guard = SimpleNamespace(binding="binding"), journal, "guard"
        op.jobs, op.remaining, op.pending = [dict(intent=str(i)) for i in range(2)], 1, None

        def owner():
            authority._confirm_owner(f.tree, f.birth, f.command, Mock())
            return ["fixture"]

        op.check = owner
        with (self.monitor(f) as (poll, _), patch.object(link, "chain"),
              patch.object(link, "_claim") as claim, patch.object(link, "_run") as send):
            exit_monitor = poll.poll.side_effect

            def exit_before_claim(timeout):
                claim.assert_not_called()
                send.assert_not_called()
                self.assertFalse(records)
                return exit_monitor(timeout)

            poll.poll.side_effect = exit_before_claim
            with op.issue(2, "drivers", "c"*64) as channel:
                self.assertEqual(f.scans, 2)
                channel.invoke(None, "guard && synthetic", None)
                channel.complete("d"*64)
            claim.assert_called_once()
            send.assert_called_once()
            self.assertEqual(f.scans, 3)
            self.assertEqual(set(records), {"work-drivers.json", "done-drivers.json"})
            self.assertEqual(len(op.jobs), 3)

    def test_monitor_never_exempts_a_live_process_or_an_unverified_guest(self):
        for reason in ("still-present", "no-exit", "other-event", "generation", "missing-guest", "owner"):
            f = Service(name="btop")
            current = Mock()
            with self.subTest(reason=reason), self.monitor(f) as (poll, system):
                if reason == "still-present":
                    poll.poll.side_effect = lambda _: [(71, select.POLLIN)]
                if reason == "no-exit":
                    poll.poll.side_effect = lambda _: []
                if reason == "other-event":
                    poll.poll.side_effect = lambda _: [(71, select.POLLERR)]
                if reason == "generation":
                    f.events["stat", 2] = dict(ticks=701)
                if reason == "missing-guest":
                    f.live = False
                if reason == "owner":
                    current.side_effect = [None, InterruptedError]
                with self.assertRaises((ValueError, TimeoutError, InterruptedError)):
                    authority._confirm_owner(f.tree, f.birth, f.command, current)
                self.assertLessEqual(poll.poll.call_count, 90)
                self.assertEqual(system.pidfd_open.call_count, system.close.call_count)
                self.assertEqual(f.scans, 2 if reason == "missing-guest" else 1)

    def test_other_denials_and_non_worker_scans_still_refuse_immediately(self):
        for name in ("btop-extra", "qemu-system-x86", "unknown", "btop"):
            f = Service(name=name)
            if name == "btop":
                f.events["readlink", 1] = dict(bare=True)
            with self.subTest(name=name), self.monitor(f) as (poll, system):
                with self.assertRaisesRegex(ValueError, "unreadable_owned_executable"):
                    authority._confirm_owner(f.tree, f.birth, f.command, self.fail)
                with self.assertRaisesRegex(ValueError, "unreadable_owned_executable"):
                    authority.processes.actors(f.tree, f.birth)
                system.pidfd_open.assert_not_called()
                poll.poll.assert_not_called()


class ProtectedTests(unittest.TestCase):
    def test_normal_double_denial_needs_no_retry_or_identity_callback(self):
        for name in sorted(authority.processes.PROTECTED):
            f = Service(name=name)
            f.events["readlink", 1] = f.events["readlink", 2] = dict(bare=True)
            with self.subTest(service=name), f.observed():
                authority._confirm_owner(f.tree, f.birth, f.command, self.fail)
            self.assertEqual((f.counts["readlink"], f.counts["stat"], f.now), (2, 4, 0))

    def test_worker_rechecks_denied_generation_before_one_operation(self):
        f = Service()
        guest = Mock(PROC=f.proc, QEMU=authority.guest.QEMU, ALIAS="host")
        manifest = dict(protocol=authority.SCOPE, directory="role", repo="/fixture", sourceSha="b"*40,
                        distribution="ubuntu", imageSha256="a"*64, sshPort=2201, deploymentId="id",
                        hostBootId="host", authority="/registry", authorityPin=[1])
        registry = SimpleNamespace(path="/registry")
        owner = dict(distribution="ubuntu", sshPort=2201, sha256="a"*64)
        files = dict(birth=f.birth, reservation=dict(identity=dict(reservationId="lease")))
        journal = Mock(lock=lambda _: nullcontext())
        records = {}
        journal.put, journal.read = records.__setitem__, records.__getitem__
        guest.prepared.side_effect = lambda *_: (f.command, owner, {"task.qcow2": [5, 6]})
        guest.host_boot.return_value = "host"
        guest.private_dir.return_value = guest._pin.return_value = [1]
        guest._inspect.return_value = b"32\n"
        guest._listeners.return_value = [2, 3]
        guest.installer.image_spec.return_value = dict(image="fixture")
        with (f.observed(), patch.object(authority, "guest", guest),
              patch.object(authority, "admitted_files", return_value=files),
              patch.object(authority, "lease_snapshot", return_value=(files["reservation"], "original")),
              patch.object(authority.admission, "validate", return_value=(32, 500)),
              patch.object(link, "_prefix", return_value=["fixture"]), patch.object(link, "_owned"),
              patch.object(link, "guard", return_value="guard"), patch.object(link, "chain"),
              patch.object(link, "_claim") as claim, patch.object(link, "_run") as action):
            member = authority.observe(f.tree.parent, manifest, registry)
            with patch.object(link, "checked_boot", return_value=(manifest, member, {}, {})):
                op = link.Operator(f.tree.parent, registry, journal, SimpleNamespace(binding="binding"),
                                   SimpleNamespace(plan="plan"), Mock())
                op.jobs, op.remaining = [dict(intent=str(i)) for i in range(19)], 1
                f.counts.clear()
                guest._recheck.reset_mock()
                f.events["stat", 2] = dict(state="R")
                with op.issue(19, "unit", "c"*64) as channel:
                    channel.invoke(None, "guard && synthetic", None)
                    channel.complete("d"*64)
                self.assertEqual(len(op.jobs), 20)
                self.assertEqual(set(records), {"work-unit.json", "done-unit.json"})
                claim.assert_called_once()
                action.assert_called_once()
                self.assertGreaterEqual(guest._recheck.call_count, 3)

                # A changed generation in the next check must precede the claim.
                f.counts.clear()
                f.events["stat", 2] = dict(state="R", ticks=701)
                op.remaining = 1
                with self.assertRaises(ValueError), op.issue(20, "different", "e"*64):
                    self.fail("An uncertain check admitted another command")
                self.assertEqual(set(records), {"work-unit.json", "done-unit.json"})
                claim.assert_called_once()
                action.assert_called_once()

    def test_only_a_fully_reobserved_stable_generation_can_pass(self):
        for field, index in (("stat", 1), ("stat", 2), ("status", 1), ("stat", 3), ("status", 2), ("stat", 4)):
            for live in (True, False):
                f = Service(live=live, name="sing-box")
                f.events[field, index] = {"state" if field == "stat" else "State": "R"}
                services = {}
                with self.subTest(field=field, index=index, live=live), f.observed() as p:
                    result = p.actors(f.tree, f.birth if live else None, services=services)
                    self.assertEqual(len(result), int(live))
                    self.assertEqual(services[35][1][0], b"S")
                    self.assertEqual([f.counts[k] for k in ("stat", "status", "readlink")], [8, 4, 4])

    def test_settled_state_remains_visible_to_the_between_scan_census(self):
        from scripts.test_linux_tui_capacity_window import Scheduler

        f = Service(live=False)
        pair = Scheduler.Observer()
        pair.before, pair.after = {}, {}
        with f.observed() as p:
            p.actors(f.tree, services=pair.before)
            # S to R in a snapshot, then a complete R observation.
            f.events.update({("stat", i): dict(state="R") for i in range(6, 13)})
            f.events.update({("status", i): dict(State="R") for i in range(3, 7)})
            p.actors(f.tree, services=pair.after)
        self.assertEqual([s[35][1][0] for s in (pair.before, pair.after)], [b"S", b"R"])
        self.assertIs(pair.inspect("exited"), pair.original)
        self.assertEqual((pair.scans, pair.completed), (4, 1))
        self.assertEqual(pair.events["reading-exited-00"]["reason"], "census_changed")

    def test_other_changes_hold_even_when_state_also_changed(self):
        for change in (("comm", 2, dict(name="other")), ("stat", 2, dict(ticks=701, state="R")),
                       ("stat", 3, dict(flags=1)), ("stat", 4, dict(threads=3)), ("stat", 4, dict(size=4096)),
                       ("stat", 4, dict(session=7)), ("stat", 5, dict(ticks=900)), ("stat", 5, dict(state="D")),
                       ("status", 1, dict(State="Z")), ("status", 2, dict(Threads=4)), ("status", 2, dict(Pid=36)),
                       ("status", 3, dict(VmPeak="8193 kB")), ("status", 3, dict(VmSize="4095 kB")),
                       ("owner", 2, dict(uid=1001)), ("owner", 3, dict(uid=1001)), ("owner", 4, dict(uid=1001)),
                       ("exe", 2, dict(st_uid=1)), ("35", 3, dict(st_ino=14)), ("cmdline", 4, dict(st_mode=0o100666)),
                       ("readlink", 2, dict(readable=True)), ("readlink", 3, dict(readable=True))):
            f = Service()
            f.events["stat", 2] = dict(state="R")
            field, index, values = change
            f.events[field, index] = values
            with self.subTest(change=change), f.observed(), self.assertRaises(ValueError):
                authority._confirm_owner(f.tree, f.birth, f.command, Mock())

    def test_diagnostics_distinguish_fields_without_exposing_process_data(self):
        sites = set()
        for field in (dict(ticks=701), dict(threads=3), dict(size=4096), dict(session=7), dict(flags=1)):
            f = Service()
            f.events["stat", 2] = field
            with f.observed():
                try:
                    authority._confirm_owner(f.tree, f.birth, f.command, self.fail)
                except ValueError as error:
                    site = policy.refusal_site(error)
                    self.assertRegex(site, r"^linux_tui_processes\.py@[0-9]+$")
                    sites.add(site)
                else:
                    self.fail("An identity change passed")
        self.assertEqual(len(sites), 5)

    def test_replacement_stable_on_both_later_reads_is_still_a_change(self):
        for field, update in (("exe", dict(st_ino=90)), ("status", dict(VmPeak="8200 kB"))):
            f = Service()
            f.events["stat", 2] = dict(state="R")
            f.events[field, 3] = f.events[field, 4] = update
            with self.subTest(field=field), f.observed(), self.assertRaises(ValueError):
                authority._confirm_owner(f.tree, f.birth, f.command, Mock())

    def test_persistent_movement_or_lost_owner_never_qualifies(self):
        f = Service()
        f.events = {("status", i): dict(State="R") for i in range(1, 100)}
        with f.observed(), self.assertRaises(ValueError):
            authority._confirm_owner(f.tree, f.birth, f.command, Mock())
        self.assertEqual(f.counts["readlink"], 8)
        f = Service()
        f.events["stat", 2] = dict(state="R")
        with f.observed(), self.assertRaises(InterruptedError):
            authority._confirm_owner(f.tree, f.birth, f.command, Mock(side_effect=InterruptedError))
        self.assertEqual(f.counts["readlink"], 2)

        f.counts.clear()
        with f.observed(), self.assertRaisesRegex(ValueError, "protected_expired"):
            authority._confirm_owner(f.tree, f.birth, f.command, lambda: f.sleep(2))
        self.assertEqual(f.counts["readlink"], 2)
