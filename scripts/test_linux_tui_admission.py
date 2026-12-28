"""Independent, synthetic records for the running Linux TUI admission reader."""
from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.integration import linux_tui_admission as admission

GIB = 1 << 30
START = 1_700_000_000_000
NOW = START / 1000 + 100
IDENTITY = dict(reservationId="env-" + "7" * 32, fingerprint="c" * 64)


def sample(offset, available):
    return dict(observedAtUnixMs=START + offset, physical=32 * GIB, availableMemoryBytes=available,
                swapTotal=4 * GIB, swapFree=3 * GIB, psi="normal", psiSomeAvg10=0, psiFullAvg10=0.0,
                vmstat=dict(pswpin=1, pswpout=2, oomKill=0))


def publish(record):
    """Independently reissue a measurement after changing its sample data."""
    last = record["samples"][-1]
    names = ("observedAtUnixMs", "availableMemoryBytes", "psi", "psiSomeAvg10", "psiFullAvg10", "vmstat")
    record["measurement"] = dict(
        platform="linux", physicalMemoryBytes=last["physical"], availableMemoryBytes=last["availableMemoryBytes"],
        runningConfiguredMemoryBytes=sum(vm["configuredMemoryBytes"] for vm in record["vms"]),
        swapUsedBytes=last["swapTotal"] - last["swapFree"], pressure="normal",
        samples=[{name: deepcopy(row[name]) for name in names} for row in record["samples"]])


def records(distro="ubuntu"):
    manifest = dict(protocol="direct-linux-tui-v1", sourceSha="b" * 40, distribution=distro, role="exercise",
                    deploymentId="00000001-0000-4000-8000-000000000001", imageSha256="a" * 64,
                    hostBootId="00000002-0000-4000-8000-000000000002", uid=1000, sshPort=24987,
                    repo="/synthetic/review", directory=".runtime/linux-kvm-00000001/exercise")
    argv = ["synthetic-emulator", "-name", "TUI 東京", "-m", "6144"]
    disk = [17, 81]
    lease = dict(createdAtUnixMs=START + 2100, activeJobEvidence=dict(observedAtUnixMs=START + 5499),
                 identity=IDENTITY.copy())
    order = dict(role="exercise", source="b" * 40, deploymentId=manifest["deploymentId"], sshPort=24987,
                 distribution=distro, image="a" * 64, hostBootId=manifest["hostBootId"], requestedAt=START / 1000 + 3,
                 pidOwner=1000, qemu=argv.copy(), allocation="reserved-before-start")
    birth = dict(qemuPid=712, startTicks=9841, diskDevice=17, diskInode=81)
    live = dict(birth, observed=START / 1000 + 4)
    pending = dict(ok=True, authorization="none", state="planned", platform="linux", sampleCount=2,
                   measurementSource="caller-supplied", observationSource="caller-receipt",
                   physicalMemoryBytes=32 * GIB, runningConfiguredMemoryBytes=0, reservedMemoryBytes=0,
                   requestedMemoryBytes=6 * GIB, headroomBytes=11 * GIB, requiredMemoryBytes=17 * GIB,
                   availableMemoryBytes=15 * GIB, observedAvailableMemoryBytes=18 * GIB, swapUsedBytes=GIB,
                   reservation=dict(memoryBytes=6 * GIB, persisted=False), nativeActionAllowed=False)
    files = dict(deployment=order, birth=birth, live=live)
    for state, name in (("pending", "reservation"), ("running", "running")):
        files[name] = dict(ok=True, state="reserved", idempotent=state == "running", identity=IDENTITY.copy(),
                           reservation=dict(memoryBytes=6 * GIB, allocationState=state), nativeActionAllowed=False)
    files["reservation"]["plan"] = pending
    for name, phase, start, end in (("bootstrap", "bootstrap", -29000, 1000), ("admission", "start", 1000, 2000),
                                    ("running-observation", "running", 3999, 5499)):
        running = phase == "running"
        row = dict(scope=manifest["protocol"], phase=phase, hostBootId=manifest["hostBootId"],
                   inventoryScope="visible-comm-and-owned-executable-fds-bounded-services-v2",
                   samples=[sample(start, (5 if running else 17) * GIB), sample(end, (6 if running else 18) * GIB)],
                   vms=[], storage=None)
        if running:
            names = ["task.qcow2"] if distro == "ubuntu" else ["task.qcow2", "uefi-vars.fd"]
            writable = ["/synthetic/review/.runtime/linux-kvm-00000001/exercise/" + n for n in names]
            command = ("\0".join(argv) + "\0").encode()
            row["vms"].append(dict(pid=712, startTicks=9841, configuredMemoryBytes=6 * GIB,
                                   commandSha256=hashlib.sha256(command).hexdigest(), writable=writable))
        else:
            required = (20 if phase == "bootstrap" else 6) * GIB
            stats = dict(platform="linux", phase=phase, requiredBytes=required, headroomBytes=2 * GIB,
                         freeBytes=required + 5 * GIB)
            row["storage"] = dict(check=stats, device=17, observedFree=required + 4 * GIB, otherClaims=4 * GIB,
                                  providers=[dict(digest="d" * 64, other=3 * GIB), None,
                                             dict(digest="e" * 64, other=GIB)])
        publish(row)
        files[name] = row
    return manifest, argv, files, lease, disk


class RunningAdmission(unittest.TestCase):
    def setUp(self):
        wall = patch.object(admission, "time", SimpleNamespace(time=lambda: NOW))
        wall.start()
        self.addCleanup(wall.stop)

    def rejected(self, *args):
        with self.assertRaises(ValueError):
            admission.validate(*args)

    def test_exact_bootstrap_start_and_running_without_input_changes(self):
        for distro in ("ubuntu", "fedora", "arch"):
            with self.subTest(distro=distro):
                args = records(distro)
                original = deepcopy(args)
                self.assertEqual(admission.validate(*args), (712, 9841))
                self.assertEqual(original, args)

    def test_memory_and_time_boundaries(self):
        args = records()
        _, _, files, stamp, _ = args
        bootstrap = files["bootstrap"]
        for row in bootstrap["samples"]:
            row.update(swapTotal=0, swapFree=0)
        publish(bootstrap)
        running = files["running-observation"]
        running["samples"][0]["availableMemoryBytes"] = 0
        running["samples"][1]["vmstat"]["pswpin"] += 1
        running["samples"][1]["swapFree"] += 1
        # Both endpoints of the request window and a one millisecond clock rounding difference.
        for delay in (0, 60000):
            launch_ms = START + 2000 + delay
            stamp["createdAtUnixMs"] = launch_ms
            files["deployment"]["requestedAt"] = files["live"]["observed"] = launch_ms / 1000
            running["samples"][0]["observedAtUnixMs"] = launch_ms - 1
            running["samples"][1]["observedAtUnixMs"] = launch_ms + 999
            stamp["activeJobEvidence"]["observedAtUnixMs"] = launch_ms + 999
            publish(running)
            self.assertEqual(admission.validate(*args), (712, 9841))

    def test_bad_samples_even_when_public_measurements_match(self):
        for change in (dict(availableMemoryBytes=17 * GIB - 1), dict(availableMemoryBytes=33 * GIB),
                       dict(availableMemoryBytes=True), dict(physical=2**63), dict(swapFree=0),
                       dict(swapFree=5 * GIB), dict(swapTotal=False), dict(psi="busy"),
                       dict(psiSomeAvg10=False), dict(psiFullAvg10=0.01), dict(extra=0),
                       dict(observedAtUnixMs=START - 29001), dict(observedAtUnixMs=START + 2),
                       dict(vmstat=dict(pswpin=-1, pswpout=2, oomKill=0)),
                       dict(vmstat=dict(pswpin=1, pswpout=True, oomKill=0))):
            with self.subTest(change=change):
                args = records()
                facts = args[2]["bootstrap"]
                facts["samples"][0].update(change)
                publish(facts)
                self.rejected(*args)
        for key in ("physical", "swapTotal", "swapFree", "pswpin", "pswpout", "oomKill"):
            with self.subTest(key=key):
                args = records()
                facts = args[2]["bootstrap"]
                first = facts["samples"][0]
                (first if key in first else first["vmstat"])[key] += 1
                publish(facts)
                self.rejected(*args)

    def test_no_peer_before_launch_and_one_exact_running_allocation(self):
        for test in ("peer", "none", "two", "wrong-memory", "launch-storage", "wrong-command", "reordered",
                     "wrong-disk", "wrong-pid", "wrong-ticks"):
            with self.subTest(test=test):
                args = records("arch")
                files = args[2]
                running = files["running-observation"]
                vm, = running["vms"]
                if test == "peer":
                    files["admission"]["vms"] = [vm]
                    publish(files["admission"])
                elif test == "none":
                    running["vms"].clear()
                elif test == "two":
                    running["vms"].append(vm)
                elif test == "wrong-memory":
                    vm["configuredMemoryBytes"] = 6.0 * GIB
                elif test == "launch-storage":
                    running["storage"] = files["bootstrap"]["storage"]
                elif test == "wrong-command":
                    vm["commandSha256"] = hashlib.sha256("\0".join(args[1]).encode()).hexdigest()
                elif test == "reordered":
                    vm["writable"].reverse()
                elif test == "wrong-disk":
                    vm["writable"].pop()
                elif test == "wrong-pid":
                    vm["pid"] += 1
                else:
                    vm["startTicks"] += 1
                publish(running)
                self.rejected(*args)

    def test_storage_and_all_competing_growth(self):
        for test in ("device", "headroom", "free", "minimum", "other", "missing", "digest", "overflow",
                     "replaced", "unknown", "negative"):
            with self.subTest(test=test):
                args = records()
                info = args[2]["admission"]["storage"]
                providers = info["providers"]
                if test == "device":
                    info["device"] += 1
                elif test == "headroom":
                    info["check"]["headroomBytes"] += 1
                elif test == "free":
                    info["observedFree"] = info["check"]["freeBytes"] + 1
                elif test == "minimum":
                    info["observedFree"] -= 1
                elif test == "other":
                    info["otherClaims"] -= 1
                elif test == "missing":
                    providers.pop(1)
                elif test == "digest":
                    providers[0]["digest"] = "D" * 64
                elif test == "overflow":
                    info["check"]["freeBytes"] = 2**63
                elif test == "replaced":
                    info["check"]["requiredBytes"] = 5 * GIB
                elif test == "unknown":
                    providers[0]["extra"] = 0
                else:
                    providers[0]["other"] = -1
                self.rejected(*args)

    def test_records_are_exactly_scoped_and_original(self):
        for key in records()[2]:
            with self.subTest(missing=key):
                args = records()
                del args[2][key]
                self.rejected(*args)
        for name in ("bootstrap", "admission", "running-observation"):
            for key in ("scope", "phase", "inventoryScope", "hostBootId", "measurement", "extra"):
                with self.subTest(name=name, key=key):
                    args = records()
                    row = args[2][name]
                    if key == "measurement":
                        row[key]["samples"][-1]["availableMemoryBytes"] += 1
                    else:
                        row[key] = "changed"
                    self.rejected(*args)
        for change in (dict(protocol="unrelated"), dict(distribution="other"), dict(role="new"),
                       dict(uid=999), dict(imageSha256="d" * 64), dict(sourceSha="a" * 40), dict(sshPort=24989),
                       dict(deploymentId="unrelated"), dict(directory="other"), dict(repo="/other")):
            with self.subTest(field=tuple(change)):
                args = records()
                args[0].update(change)
                self.rejected(*args)

    def test_exact_lease_stamp_and_pending_plan(self):
        for label in ("identity", "fingerprint", "binding", "extra", "observed", "early", "old", "typed",
                      "plan", "running", "pending", "authorization", "permission"):
            with self.subTest(label=label):
                args = records()
                _, _, files, lease, _ = args
                if label == "identity":
                    lease["identity"]["reservationId"] = "env-" + "e" * 32
                elif label == "fingerprint":
                    files["running"]["identity"]["fingerprint"] = "a" * 64
                elif label == "binding":
                    for record in (lease, files["running"], files["reservation"]):
                        record["identity"]["fingerprint"] = "bad"
                elif label == "extra":
                    lease["extra"] = None
                elif label == "observed":
                    lease["activeJobEvidence"]["extra"] = 1
                elif label == "early":
                    lease["createdAtUnixMs"] = START + 1999
                elif label == "old":
                    lease["activeJobEvidence"]["observedAtUnixMs"] -= 1
                elif label == "typed":
                    lease["createdAtUnixMs"] = float(lease["createdAtUnixMs"])
                elif label == "plan":
                    files["reservation"]["plan"]["availableMemoryBytes"] = 18 * GIB
                elif label == "running":
                    files["running"]["idempotent"] = 1
                elif label == "pending":
                    files["reservation"]["reservation"]["allocationState"] = "running"
                elif label == "authorization":
                    files["reservation"]["plan"]["authorization"] = "other"
                else:
                    files["running"]["nativeActionAllowed"] = True
                self.rejected(*args)

    def test_running_only_and_no_unrequested_lease_fields(self):
        manifest, argv, files, stamp, disk = records()
        self.rejected(manifest, argv, dict(files, unrelated={}), stamp, disk)
        self.rejected(manifest, argv, files, [stamp], disk)
        self.rejected(manifest, argv, files, dict(stamp, identity=dict(stamp["identity"], extra=1)), disk)
        self.rejected(manifest, [], files, stamp, disk)
        self.rejected(manifest, argv, files, dict(stamp, activeJobEvidence={}), disk)
        for key in ("running", "running-observation"):
            files.pop(key)
        self.rejected(manifest, argv, files, stamp, disk)

    def test_late_start_fails_even_with_consistent_subsequent_observations(self):
        args = records()
        _, _, files, stamp, _ = args
        files["deployment"]["requestedAt"] = files["live"]["observed"] = START / 1000 + 62.001
        running = files["running-observation"]
        running["samples"][0]["observedAtUnixMs"] = START + 62001
        running["samples"][1]["observedAtUnixMs"] = START + 63501
        stamp["activeJobEvidence"]["observedAtUnixMs"] = START + 63501
        publish(running)
        self.rejected(*args)

    def test_exact_launch_chronology_and_generation(self):
        for change in (dict(requestedAt=START // 1000 + 3), dict(requestedAt=START / 1000 + 2),
                       dict(requestedAt=START / 1000 + 62.001), dict(requestedAt=float("nan")),
                       dict(requestedAt=NOW + 1), dict(qemu=["other"]), dict(allocation="late")):
            with self.subTest(launch=change):
                args = records()
                args[2]["deployment"].update(change)
                self.rejected(*args)
        for change in (dict(observed=START / 1000 + 2), dict(observed=START / 1000 + 4.001),
                       dict(observed=float("inf")), dict(observed=START // 1000 + 4),
                       dict(qemuPid=True), dict(startTicks=0), dict(diskDevice=18), dict(diskInode=80)):
            with self.subTest(live=change):
                args = records()
                args[2]["live"].update(change)
                self.rejected(*args)
        for disk in ([True, 81], [17, 81.0], [17, 0], [17, 82], [17], [17, 81, 0]):
            with self.subTest(disk=disk):
                self.rejected(*records()[:4], disk)
        args = records()
        args[2]["bootstrap"]["samples"][-1]["observedAtUnixMs"] += 1
        args[2]["bootstrap"]["samples"][0]["observedAtUnixMs"] += 1
        publish(args[2]["bootstrap"])
        self.rejected(*args)
        with patch.object(admission, "time", SimpleNamespace(time=lambda: START / 1000 + 3.9)):
            self.rejected(*records())


if __name__ == "__main__":
    unittest.main()
