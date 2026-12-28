"""Verify the stored capacity, launch and promotion of one running Linux TUI guest.

The independent caller authenticates the manifest, original command, eight
records, disk generation and central lease. This module accepts only the
public lease stamp and cannot grant capacity or permission to launch.
"""
from __future__ import annotations

import math
import os
import re
import time
from pathlib import PurePosixPath

from scripts.integration.linux_tui_recipe import need, same, sha

_SCOPE = "direct-linux-tui-v1"
_VIEW = "visible-comm-and-owned-executable-fds-bounded-services-v2"
_GIB = 1 << 30
_MEMORY = 6 * _GIB
_HEADROOM = 11 * _GIB
_RECORDS = {"bootstrap", "admission", "deployment", "reservation", "birth", "live", "running-observation", "running"}
_FACTS = {"scope", "phase", "hostBootId", "inventoryScope", "samples", "measurement", "vms", "storage"}
_SAMPLE = {"observedAtUnixMs", "physical", "availableMemoryBytes", "swapTotal", "swapFree",
           "psi", "psiSomeAvg10", "psiFullAvg10", "vmstat"}


def _number(value, minimum=0):
    return type(value) is int and minimum <= value < 2**63


def _digest(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value)


def _measurement(samples, vms, starting):
    need(type(samples) is list and len(samples) == 2 and type(vms) is list and len(vms) <= 1,
         "Wrong capacity sample or guest count")
    for row in samples:
        need(row.keys() == _SAMPLE and row["psi"] == "normal"
             and all(type(row[k]) in (int, float) and row[k] == 0 for k in ("psiSomeAvg10", "psiFullAvg10"))
             and _number(row["physical"], 1) and _number(row["observedAtUnixMs"], 1)
             and _number(row["availableMemoryBytes"]) and row["availableMemoryBytes"] <= row["physical"]
             and _number(row["swapTotal"]) and _number(row["swapFree"]) and row["swapFree"] <= row["swapTotal"]
             and (row["swapTotal"] == 0 or row["swapFree"] > 0)
             and row["vmstat"].keys() == {"pswpin", "pswpout", "oomKill"}
             and all(_number(v) for v in row["vmstat"].values()), "Invalid capacity sample")
    first, last = samples
    need(first["physical"] == last["physical"] and first["swapTotal"] == last["swapTotal"]
         and first["swapFree"] <= last["swapFree"] and first["vmstat"]["pswpin"] <= last["vmstat"]["pswpin"]
         and all(first["vmstat"][k] == last["vmstat"][k] for k in ("pswpout", "oomKill"))
         and 1000 <= last["observedAtUnixMs"] - first["observedAtUnixMs"] <= 30000,
         "Unstable capacity observations")
    if starting:
        need(not vms and min(row["availableMemoryBytes"] for row in samples) >= _MEMORY + _HEADROOM,
             "Insufficient single guest launch budget")
    need(all(same(vm["configuredMemoryBytes"], _MEMORY) for vm in vms), "Wrong guest allocation")
    public = [{k: v for k, v in row.items() if k not in ("physical", "swapTotal", "swapFree")} for row in samples]
    return dict(platform="linux", physicalMemoryBytes=last["physical"], availableMemoryBytes=last["availableMemoryBytes"],
                runningConfiguredMemoryBytes=sum(vm["configuredMemoryBytes"] for vm in vms),
                swapUsedBytes=last["swapTotal"] - last["swapFree"], pressure="normal", samples=public)


def _storage(info, phase, device):
    baseline = (20 if phase == "bootstrap" else 6) * _GIB
    stats, providers = info["check"], info["providers"]
    need(same(stats, dict(platform="linux", phase=phase, requiredBytes=baseline, headroomBytes=2 * _GIB,
                          freeBytes=stats["freeBytes"])) and _number(stats["freeBytes"], baseline)
         and _number(info["device"]) and info["device"] == device and _number(info["otherClaims"])
         and type(providers) is list and len(providers) == 3
         and all(p is None or (p.keys() == {"digest", "other"} and _digest(p["digest"]) and _number(p["other"]))
                 for p in providers)
         and info["otherClaims"] == sum(p["other"] for p in providers if p is not None)
         and _number(info["observedFree"], baseline + info["otherClaims"])
         and info["observedFree"] <= stats["freeBytes"], "Invalid storage admission")


def _facts(manifest, facts, phase, device, running=None):
    need(facts.keys() == _FACTS and facts["scope"] == _SCOPE and facts["phase"] == phase
         and facts["hostBootId"] == manifest["hostBootId"] and facts["inventoryScope"] == _VIEW,
         "Wrong capacity scope, boot or phase")
    starting = phase in ("bootstrap", "start")
    measured = _measurement(facts["samples"], facts["vms"], starting)
    need(same(facts["measurement"], measured), "Capacity receipt differs from samples")
    if starting:
        _storage(facts["storage"], phase, device)
    else:
        need(phase == "running" and facts["storage"] is None and same(facts["vms"], [running]),
             "Wrong running guest mapping")
    return measured


def _launch(m, argv, requested):
    return dict(role=m["role"], source=m["sourceSha"], deploymentId=m["deploymentId"], sshPort=m["sshPort"],
                distribution=m["distribution"], image=m["imageSha256"], hostBootId=m["hostBootId"],
                requestedAt=requested, pidOwner=m["uid"], qemu=argv, allocation="reserved-before-start")


def _planned(measured):
    physical, required = measured["physicalMemoryBytes"], _MEMORY + _HEADROOM
    return dict(ok=True, state="planned", authorization="none", measurementSource="caller-supplied",
                observationSource="caller-receipt", platform="linux", physicalMemoryBytes=physical,
                runningConfiguredMemoryBytes=0, reservedMemoryBytes=0, requestedMemoryBytes=_MEMORY,
                headroomBytes=_HEADROOM, requiredMemoryBytes=required, availableMemoryBytes=physical - required,
                observedAvailableMemoryBytes=measured["availableMemoryBytes"], swapUsedBytes=measured["swapUsedBytes"],
                sampleCount=2, reservation=dict(memoryBytes=_MEMORY, persisted=False), nativeActionAllowed=False)


def _stamp(lease):
    need(type(lease) is dict and lease.keys() == {"createdAtUnixMs", "activeJobEvidence", "identity"},
         "Expected one public running lease stamp")
    event, identity = lease["activeJobEvidence"], lease["identity"]
    need(type(event) is dict and event.keys() == {"observedAtUnixMs"}
         and _number(lease["createdAtUnixMs"], 1) and _number(event["observedAtUnixMs"], lease["createdAtUnixMs"])
         and type(identity) is dict and identity.keys() == {"reservationId", "fingerprint"}
         and re.fullmatch("env-[a-f0-9]{32}", identity["reservationId"]) and _digest(identity["fingerprint"]),
         "Invalid public running lease stamp")
    return identity


def _birth(files, disk, now):
    birth, live = files["birth"], files["live"]
    pid, ticks = birth["qemuPid"], birth["startTicks"]
    observed = live["observed"]
    need(_number(pid, 2) and _number(ticks, 1)
         and same(birth, dict(qemuPid=pid, startTicks=ticks, diskDevice=disk[0], diskInode=disk[1]))
         and same(live, dict(birth, observed=observed)) and type(observed) is float and math.isfinite(observed)
         and files["deployment"]["requestedAt"] <= observed <= now, "Changed process or disk generation")
    return pid, ticks


def _validate_at(m, argv, files, lease, disk, now):
    need(type(m) is dict and m["protocol"] == _SCOPE and m["distribution"] in ("ubuntu", "arch", "fedora")
         and type(argv) is list and argv and all(type(x) is str and "\0" not in x for x in argv)
         and type(files) is dict and files.keys() == _RECORDS and type(disk) is list and len(disk) == 2
         and _number(disk[0]) and type(disk[1]) is int and disk[1] > 0, "Invalid running admission inputs")
    identity = _stamp(lease)
    first = _facts(m, files["bootstrap"], "bootstrap", disk[0])
    measured = _facts(m, files["admission"], "start", disk[0])
    last = measured["samples"][-1]["observedAtUnixMs"]
    order = files["deployment"]
    requested = order["requestedAt"]
    need(type(requested) is float and math.isfinite(requested) and 0 < requested <= now
         and same(order, _launch(m, argv, requested))
         and first["samples"][-1]["observedAtUnixMs"] <= measured["samples"][0]["observedAtUnixMs"]
         and last <= lease["createdAtUnixMs"] <= requested * 1000 <= last + 60000,
         "Wrong launch or admission chronology")
    pending = dict(ok=True, state="reserved", idempotent=False, identity=identity, nativeActionAllowed=False,
                   reservation=dict(memoryBytes=_MEMORY, allocationState="pending"), plan=_planned(measured))
    need(same(files["reservation"], pending), "Original capacity reservation differs")
    pid, ticks = _birth(files, disk, now)
    tree = PurePosixPath(m["repo"]) / m["directory"]
    disks = [str(tree / "task.qcow2")]
    if m["distribution"] != "ubuntu":
        disks.append(str(tree / "uefi-vars.fd"))
    vm = dict(pid=pid, startTicks=ticks, configuredMemoryBytes=_MEMORY,
              commandSha256=sha(b"".join(os.fsencode(x) + b"\0" for x in argv)), writable=sorted(disks))
    running = _facts(m, files["running-observation"], "running", disk[0], vm)
    promoted = dict(ok=True, state="reserved", idempotent=True, identity=identity, nativeActionAllowed=False,
                    reservation=dict(memoryBytes=_MEMORY, allocationState="running"))
    need(same(files["running"], promoted)
         and files["live"]["observed"] * 1000 - 1 <= running["samples"][0]["observedAtUnixMs"]
         and running["samples"][-1]["observedAtUnixMs"] == lease["activeJobEvidence"]["observedAtUnixMs"],
         "Wrong running promotion or observation chronology")
    return pid, ticks


def validate(manifest: dict, argv: list, files: dict, lease_stamp: dict, disk: list) -> tuple[int, int]:
    """Return the original PID and start ticks after checking a running admission.

    Pass the authenticated original eight records, public lease identity and
    timestamps, and [device, inode]. The wall clock only rejects future records.
    """
    try:
        return _validate_at(manifest, argv, files, lease_stamp, disk, time.time())
    except (AttributeError, LookupError, TypeError, OverflowError, UnicodeError, RecursionError):
        raise ValueError("Malformed running admission") from None
