"""Synthetic, already completed direct-guest records. No guest or supervisor is invoked."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shlex
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

if sys.platform != "linux":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The direct supervisor runs on Linux")

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.integration import linux_tui_closure as closure

SCOPE = "direct-linux-tui-v1"
START = 1_700_000_000.0
GIB = 1 << 30
HOST, DEPLOYMENT, GUEST, IDLE, TERMINAL, JOB = (str(UUID(int=n, version=4)) for n in range(1, 7))
MARKER = b"idle, shutting down disposable guest\n"


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def observation(first, last):
    rows = [dict(observedAtUnixMs=int(clock * 1000), physical=32 * GIB, availableMemoryBytes=29 * GIB,
                 swapTotal=4 * GIB, swapFree=4 * GIB, psi="normal", psiSomeAvg10=0.0, psiFullAvg10=0.0,
                 vmstat=dict(pswpin=1, pswpout=2, oomKill=0)) for clock in (first, last)]
    samples = [{k: v for k, v in row.items() if k not in ("physical", "swapTotal", "swapFree")} for row in rows]
    measured = dict(platform="linux", physicalMemoryBytes=32 * GIB, availableMemoryBytes=29 * GIB,
                    runningConfiguredMemoryBytes=0, swapUsedBytes=0, pressure="normal", samples=samples)
    return dict(phase="exited", scope=SCOPE, hostBootId=HOST, samples=rows, measurement=measured, vms=[], storage=None,
                inventoryScope="visible-comm-and-owned-executable-fds-bounded-services-v2")


class Retired:
    """Independent producer. A mutation precedes hashing so later references retain valid digests."""

    def put(self, name, row):
        row = deepcopy(row)
        if name in self.changes:
            self.changes[name](row)
        if name.startswith("tree/"):
            raw = json.dumps(row, sort_keys=True, allow_nan=False).encode()
        else:
            raw = compact(row) + b"\n"
        self.records[name + ".json"] = raw
        return digest(raw)

    def __init__(self, profile="fresh", distribution="ubuntu", *, code=0, err=b"", out=MARKER, warning=False,
                 changes=None, clocks=None, idle_op=IDLE, terminal_op=TERMINAL, report=None):
        self.changes = changes or {}
        self.records = {}
        self.profile = profile
        offsets = dict(live=1, requestIdle=4, idleIntent=5, idle=7, requestTerminal=10, terminalIntent=11,
                       ended=12, first=13, last=14, complete=15, release=16)
        offsets.update(clocks or {})
        self.at = {key: START + value for key, value in offsets.items()}
        self.manifest = dict(protocol=SCOPE, hostBootId=HOST, deploymentId=DEPLOYMENT, distribution=distribution,
                             sourceSha="b" * 40, packageSha256="c" * 64, packageBytes=321, role="exercise",
                             imageSha256="e" * 64, directory="synthetic/exercise", sshPort=24189)
        self.manifest_pin = digest(compact(self.manifest) + b"\n")
        self.records["guest_check.py"] = f"# Synthetic '{profile}' observer for {distribution}\n".encode()
        self.plan = self.put("plan", dict(wrapper="d" * 64, guestCheck=digest(self.records["guest_check.py"]),
                                          manifest=self.manifest, profile=profile,
                                          generation=[1, 19, 1000, 1000, 16832]))
        self.claim = dict(reservationId="env-" + "7" * 32, fingerprint="f" * 64)
        self.birth = dict(qemuPid=712, startTicks=9841, diskDevice=17, diskInode=81)
        self.bind(distribution, warning)
        self.reviewed()
        self.idle(idle_op, report or {})
        self.shutdown(terminal_op, code, err, out)
        self.released()

    def bind(self, distro, warning):
        self.put("tree/birth", self.birth)
        self.put("tree/live", dict(self.birth, observed=self.at["live"]))
        self.put("tree/running", dict(ok=True, state="reserved", idempotent=True, identity=self.claim,
                                     reservation=dict(memoryBytes=6 * GIB, allocationState="running"),
                                     nativeActionAllowed=False))
        deployment = dict(schemaVersion=1, protocol=SCOPE, phase="running", hostAlias="archlinux", role="exercise",
                          distribution=distro, sourceSha="b" * 40, deploymentId=DEPLOYMENT,
                          directory="synthetic/exercise", sshPort=24189, hostBootId=HOST,
                          reservationId=self.claim["reservationId"], imageSha256="e" * 64,
                          sshSocketInode=51, qmpSocketInode=52, files={"task.qcow2": [17, 81]}, **self.birth)
        self.member = self.put("member", dict(manifest=self.manifest_pin, deployment=deployment))
        self.observed = dict(guestBootId=GUEST, uid=1000, euid=1000, gid=1000, egid=1000, user="vpnfixture",
                             home="/home/vpnfixture", hostname="vpn-install-x86", architecture="x86_64",
                             virtualization="kvm", pciVendor="0x1234", pciDevice="0x1111", distribution=distro,
                             variant="cloud" if distro == "fedora" else None,
                             release={"ubuntu": "24.04", "arch": None, "fedora": "44"}[distro])
        self.registration = self.put("registration", dict(manifest=self.manifest_pin, member=self.member,
                                                          observed=self.observed))
        cloud = dict(guestBootId=GUEST, cloudInit="done")
        if warning:
            cloud.update(hostnameWarning="fedora44-nocloud", cloudStatusSha256="4" * 64)
        self.binding = self.put("binding", dict(plan=self.plan, member=self.member, registration=self.registration,
                                                 cloud=cloud, boot=GUEST))

    def reviewed(self):
        profile = self.profile
        count = {"boot": 0, "fresh": 11, "upgrade": 11, "live": 29, "live-ssh": 41}.get(profile, 13)
        self.operations = [dict(intent=digest(f"work-{n}".encode()), completion=digest(f"done-{n}".encode()),
                                receipt=digest(f"receipt-{n}".encode())) for n in range(count)]
        fixture = {}
        proofs = {profile: self.binding if profile == "boot" else digest(profile.encode())}
        if profile in ("live", "live-ssh"):
            fixture = dict(boot=GUEST, pid=912, ticks=1117, readySha256="5" * 64,
                           stopReceiptSha256=self.operations[24]["receipt"], liveArchiveSha256="6" * 64)
            proofs = {k: digest(k.encode()) for k in ("fresh", "autostart", "live-inputs", "live")}
            if profile == "live-ssh":
                proofs["ssh-pair"] = "9" * 64
        elif profile.startswith("update-"):
            fixture = dict(boot=GUEST, jobId=JOB, pid=912, ticks=1117, readySha256="5" * 64, fingerprint="8" * 64,
                           settleSha256=self.operations[8]["receipt"])
        self.review = self.put("review", dict(binding=self.binding, boot=GUEST, source="b" * 40, target="c" * 64,
                                               bytes=321, profile=profile, operations=self.operations, proofs=proofs,
                                               fixture=fixture, verified=True, reconciled=True))
        self.fixture = dict(fixture)
        if profile == "live-ssh":
            self.fixture["ssh"] = [{"seal": "a" * 64}, {"seal": "b" * 64}]

    def command(self, mode, **extra):
        data = dict(expected=self.observed, fixture=self.fixture, **extra)
        pieces = ["/usr/bin/python3", "-IBS", "-c", self.records["guest_check.py"].decode(),
                  mode, compact(data).decode()]
        return digest(" ".join(shlex.quote(x) for x in pieces).encode())

    def idle(self, operation, report):
        request = self.put("ask-idle", dict(plan=self.plan, phase="idle", anchor=self.binding, review=self.review,
                                             operationId=operation, decision="--verified-evidence-and-reconciled",
                                             issued=self.at["requestIdle"]))
        self.put("intent-idle", dict(plan=self.plan, when=self.at["idleIntent"],
                                     approval=request, evidence=self.review))
        self.put("idle-result", dict(exit=0, command=self.command("idle")))
        self.report = dict(guestBootId=GUEST, idle=True,
                           statusSha256="8" * 64 if self.profile.startswith("update-") else None,
                           stopSha256="9" * 64 if self.profile.startswith("live") else None)
        self.report.update(report)
        self.records["idle.out"] = compact(self.report) + b"\n"
        self.records["idle.err"] = b""
        self.idle_pin = self.put("idle", dict(binding=self.binding, evidence=self.review, observed=self.at["idle"],
                                              report=self.report))

    def shutdown(self, operation, code, err, out):
        request = self.put("ask-terminal", dict(plan=self.plan, phase="terminal", anchor=self.idle_pin,
                                                 review=self.review, operationId=operation,
                                                 decision="--reviewed-idle-poweroff-and-release",
                                                 issued=self.at["requestTerminal"]))
        self.put("intent-terminal", dict(plan=self.plan, when=self.at["terminalIntent"], approval=request,
                                         evidence=self.review, idle=self.idle_pin))
        self.records.update({"terminal.out": out, "terminal.err": err})
        result = self.put("terminal-result", dict(exit=code, command=self.command("terminal", idle=self.report)))
        self.put("shutdown-transport", dict(exit=code, out=digest(out), err=digest(err), result=result))
        self.closure = self.put("closure", dict(protocol=SCOPE, operationId=operation, manifest=self.manifest_pin,
                                                 member=self.member, guestBootId=GUEST, evidenceSha256=self.review,
                                                 issuedAt=self.at["terminalIntent"], shutdownOutSha256=digest(out),
                                                 shutdownExit=code))

    def released(self):
        self.put("tree/exit", dict(self.birth, ended=self.at["ended"], exitCode=0))
        self.put("exited-observation", observation(self.at["first"], self.at["last"]))
        self.ticket = self.put("ticket", dict(manifest=self.manifest_pin, closure=self.closure, member=self.member,
                                               guest=self.registration, claim=self.claim,
                                               observed=int(self.at["last"] * 1000)))
        for phase in ("complete", "release"):
            self.put("intent-" + phase, dict(plan=self.plan, ticket=self.ticket, when=self.at[phase]))
        self.release = self.put("released", dict(protocol=SCOPE, manifest=self.manifest_pin, release=self.ticket,
                                                 reservationId=self.claim["reservationId"], state="released"))

    def verify(self, **changes):
        args = dict(plan=self.plan, binding=self.binding, review=self.review, fixture=self.fixture, foreground_exit=0)
        return closure.validate(self.manifest, self.records, **(args | changes))


class Retirement(unittest.TestCase):
    def setUp(self):
        clock = patch.object(closure, "time", SimpleNamespace(time=lambda: START + 10_000))
        clock.start()
        self.addCleanup(clock.stop)

    def test_completed_profiles_on_original_boot(self):
        for profile, distro in (("boot", "ubuntu"), ("fresh", "ubuntu"), ("upgrade", "arch"), ("live", "ubuntu"),
                                ("live-ssh", "ubuntu"), ("update-keyboard", "ubuntu"), ("update-mixed", "arch"),
                                ("update-mouse", "fedora")):
            with self.subTest(profile=profile, distro=distro):
                history = Retired(profile, distro, warning=distro == "fedora")
                originals = deepcopy(history.records)
                self.assertEqual(originals.keys(), closure.REQUIRED)
                result = history.verify()
                self.assertEqual(history.records, originals)
                self.assertEqual(result["operations"], len(history.operations))
                self.assertEqual(result["foregroundExit"], 0)
                self.assertEqual(result["releasedSha256"], history.release)
                self.assertEqual(result["ticketSha256"], history.ticket)
                self.assertEqual(result["idleSha256"], history.idle_pin)
                self.assertEqual(result["closureSha256"], history.closure)
                self.assertTrue(all(type(v) is int or (type(v) is str and len(v) == 64) for v in result.values()))

    def test_exact_record_set_and_canonical_forms(self):
        for name in sorted(closure.REQUIRED):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                history = Retired()
                del history.records[name]
                history.verify()
            if name.endswith(".json"):
                with self.subTest(noncanonical=name), self.assertRaises(ValueError):
                    history = Retired()
                    if name.startswith("tree/"):
                        history.records[name] += b"\n"
                    else:
                        history.records[name] = history.records[name].rstrip(b"\n")
                    history.verify()
        for name, raw in (("hold.json", b"{}\n"), ("idle.out", b"{}\n"), ("idle.err", b"warning"),
                          ("idle.json", b'{"a":1,"a":2}\n'), ("idle.json", b'{"observed":NaN}\n'),
                          ("terminal.out", b"." * 65537), ("guest_check.py", b"s" * (2**20 + 1)),
                          ("review.json", bytearray(b"{}\n"))):
            with self.subTest(name=name), self.assertRaises(ValueError):
                history = Retired()
                history.records[name] = raw
                history.verify()

    def test_exact_vm_role_bytes_are_distinct_from_journal_bytes(self):
        for name in ("tree/birth.json", "tree/live.json", "tree/running.json", "tree/exit.json"):
            for suffix in (b"", b"\n"):
                history = Retired()
                history.records[name] = compact(json.loads(history.records[name])) + suffix
                with self.subTest(name=name, suffix=suffix), self.assertRaises(ValueError):
                    history.verify()
        history = Retired()
        history.records["released.json"] = json.dumps(json.loads(history.records["released.json"]),
                                                     sort_keys=True).encode()
        with self.assertRaises(ValueError):
            history.verify()

    def test_rehashed_idle_report_still_requires_the_profile_observation(self):
        cases = (
            ("fresh", dict(guestBootId=HOST)), ("upgrade", dict(idle=1)), ("boot", dict(extra=0)),
            ("fresh", dict(statusSha256="a" * 64)), ("fresh", dict(stopSha256="a" * 64)),
            ("live", dict(stopSha256=None)), ("live-ssh", dict(stopSha256="x" * 64)),
            ("live-ssh", dict(statusSha256="a" * 64)), ("update-mixed", dict(statusSha256=None)),
            ("update-keyboard", dict(stopSha256="a" * 64)), ("update-mouse", dict(statusSha256="a" * 63)),
        )
        for profile, change in cases:
            with self.subTest(profile=profile, field=tuple(change)):
                # Both the raw report and terminal command receipt include the altered data.
                history = Retired(profile, report=change)
                with self.assertRaises(ValueError):
                    history.verify()

    def test_foreground_and_external_pins_are_independent(self):
        history = Retired("update-mixed")
        for changed in (dict(foreground_exit=False), dict(foreground_exit=255), dict(foreground_exit=None),
                        dict(foreground_exit=0.0), dict(plan="f" * 64), dict(binding="f" * 64), dict(review="f" * 64),
                        dict(fixture={}), dict(fixture=dict(history.fixture, jobId=GUEST))):
            with self.subTest(change=tuple(changed)), self.assertRaises(ValueError):
                history.verify(**changed)
        history.records["guest_check.py"] += b"\n"
        with self.assertRaises(ValueError):
            history.verify()

    def test_only_exact_marker_and_documented_connection_endings(self):
        endings = (b"", b"Connection to 127.0.0.1 closed.\n",
                   b"Connection to 127.0.0.1 closed by remote host.\r\n")
        for err in endings:
            with self.subTest(err=err):
                self.assertEqual(Retired(code=255, err=err).verify()["terminalExit"], 255)
        for override in (dict(code=1), dict(code=False), dict(code=255.0), dict(code=0, err=endings[1]),
                         dict(code=255, err=endings[2] * 2), dict(code=255, err=b"timed out\n"),
                         dict(code=255, out=b""), dict(out=MARKER * 2), dict(out=MARKER.rstrip()),
                         dict(out=b"unreviewed\n" + MARKER)):
            with self.subTest(change=tuple(override)), self.assertRaises(ValueError):
                Retired(**override).verify()

    def test_rehashed_record_is_still_checked_against_prior_identity(self):
        wrong = "1" * 64
        changes = (
            ("plan", dict(guestCheck=wrong)), ("member", dict(manifest=wrong)),
            ("registration", dict(member=wrong)), ("binding", dict(boot=HOST)),
            ("binding", dict(cloud=dict(guestBootId=GUEST, cloudInit="pending"))),
            ("binding", dict(plan=wrong)), ("binding", dict(registration=wrong)),
            ("review", dict(binding=wrong)), ("review", dict(source="0" * 40)),
            ("review", dict(reconciled=False)), ("review", dict(verified=1)), ("review", dict(proofs={})),
            ("review", dict(operations=[])), ("review", dict(profile="boot")), ("review", dict(bytes=322)),
            ("ask-idle", dict(plan=wrong)), ("ask-idle", dict(anchor=wrong)), ("ask-idle", dict(review=wrong)),
            ("ask-idle", dict(decision="yes")), ("intent-idle", dict(approval=wrong)),
            ("intent-idle", dict(evidence=wrong)), ("idle-result", dict(command=wrong)),
            ("idle-result", dict(exit=False)), ("idle", dict(binding=wrong)), ("idle", dict(evidence=wrong)),
            ("ask-terminal", dict(phase="idle")), ("ask-terminal", dict(anchor=wrong)),
            ("ask-terminal", dict(review=wrong)), ("ask-terminal", dict(decision="yes")),
            ("intent-terminal", dict(approval=wrong)), ("intent-terminal", dict(idle=wrong)),
            ("terminal-result", dict(command=wrong)), ("shutdown-transport", dict(result=wrong)),
            ("shutdown-transport", dict(out=wrong)), ("shutdown-transport", dict(err=wrong)),
            ("closure", dict(operationId=IDLE)), ("closure", dict(evidenceSha256=wrong)),
            ("closure", dict(guestBootId=HOST)), ("closure", dict(shutdownExit=255)),
            ("closure", dict(issuedAt=START + 11.1)), ("closure", dict(member=wrong)),
            ("tree/birth", dict(startTicks=1)), ("tree/live", dict(diskDevice=99)),
            ("tree/running", dict(idempotent=False)), ("tree/exit", dict(diskInode=18)),
            ("tree/exit", dict(qemuPid=713)), ("tree/exit", dict(exitCode=False)), ("tree/exit", dict(exitCode=1)),
            ("ticket", dict(guest=wrong)), ("ticket", dict(manifest=wrong)), ("ticket", dict(closure=wrong)),
            ("ticket", dict(observed=0)), ("ticket", dict(claim={})), ("intent-complete", dict(ticket=wrong)),
            ("intent-release", dict(plan=wrong)), ("released", dict(release=wrong)),
            ("released", dict(reservationId="env-" + "0" * 32)), ("released", dict(state="reserved")),
        )
        for name, delta in changes:
            with self.subTest(name=name, fields=tuple(delta)):
                history = Retired(changes={name: lambda row: row.update(delta)})
                with self.assertRaises(ValueError):
                    history.verify()

    def test_no_reused_operation_or_substituted_guest_generation(self):
        for options in (dict(idle_op=GUEST), dict(terminal_op=IDLE), dict(terminal_op=DEPLOYMENT),
                        dict(idle_op=HOST), dict(terminal_op="unallocated")):
            with self.subTest(operator=options), self.assertRaises(ValueError):
                Retired(**options).verify()
        for name, mutate in (
            ("registration", lambda row: row["observed"].update(guestBootId=HOST)),
            ("registration", lambda row: row["observed"].update(virtualization="other")),
            ("member", lambda row: row["deployment"].update(phase="pending")),
            ("member", lambda row: row["deployment"].update(startTicks=9840)),
            ("member", lambda row: row["deployment"]["files"]["task.qcow2"].reverse()),
            ("member", lambda row: row["deployment"].update(reservationId="env-" + "9" * 32)),
            ("tree/running", lambda row: row["identity"].update(fingerprint="a" * 64)),
            ("tree/running", lambda row: row["reservation"].update(memoryBytes=3 * GIB)),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                Retired(changes={name: mutate}).verify()

    def test_prior_traffic_and_installer_work_require_distinct_witnesses(self):
        for profile in ("live", "live-ssh", "update-keyboard"):
            for action in ("replace", "duplicate"):
                def change(row):
                    witness = row["fixture"].get("settleSha256") or row["fixture"]["stopReceiptSha256"]
                    if action == "duplicate":
                        row["operations"][0]["receipt"] = witness
                    else:
                        row["operations"] = [step for step in row["operations"] if step["receipt"] != witness]

                with self.subTest(profile=profile, action=action), self.assertRaises(ValueError):
                    Retired(profile, changes={"review": change}).verify()
        ssh = Retired("live-ssh")
        for seals in ([], [{}], list(reversed(ssh.fixture["ssh"]))):
            with self.subTest(seal_count=len(seals)), self.assertRaises(ValueError):
                ssh.verify(fixture=dict(ssh.fixture, ssh=seals))
        with self.assertRaises(ValueError):
            Retired("live-ssh", changes={"review": lambda row: row["proofs"].pop("ssh-pair")}).verify()
        with self.assertRaises(ValueError):
            Retired("live", "arch").verify()
        with self.assertRaises(ValueError):
            Retired("fresh", "arch", warning=True).verify()

    def test_actual_recorded_windows(self):
        exact = dict(idleIntent=304, idle=305, requestTerminal=905, terminalIntent=1205,
                     ended=1206, first=1207, last=1208, complete=1209, release=1268)
        self.assertEqual(Retired(clocks=exact).verify()["terminalExit"], 0)
        for name, value in (("requestIdle", 0), ("idleIntent", 304.01), ("idle", 303), ("requestTerminal", 904),
                            ("terminalIntent", 1205.01), ("ended", 1204), ("first", 1205),
                            ("last", 1207.99), ("complete", 1207.9), ("release", 1208.9), ("release", 1268.01)):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                Retired(clocks=exact | {name: value}).verify()
        with patch.object(closure, "time", SimpleNamespace(time=lambda: START + 15.9)), self.assertRaises(ValueError):
            Retired().verify()

    def test_exited_census_must_be_original_complete_stable_and_empty(self):
        for change in (dict(scope="other"), dict(phase="running"), dict(hostBootId=GUEST), dict(vms=[{}]),
                       dict(storage={}), dict(inventoryScope="other"), dict(measurement={}), dict(extra=0)):
            with self.subTest(field=tuple(change)), self.assertRaises(ValueError):
                Retired(changes={"exited-observation": lambda row: row.update(change)}).verify()

        def pressure(row):
            for target in (row, row["measurement"]):
                target["samples"][1]["vmstat"]["oomKill"] = 1

        with self.assertRaises(ValueError):
            Retired(changes={"exited-observation": pressure}).verify()


if __name__ == "__main__":
    unittest.main()
