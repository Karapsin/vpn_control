"""Verify the stored retirement of an independently certified Linux TUI exercise.

The caller supplies the authentic plan, binding, review and post-exercise
fixture, checks all original claims and observes the foreground exit. This
reader uses only the supplied bytes. The guest program is hashed as data.
"""
from __future__ import annotations

import json
import math
import re
import shlex
import time

from scripts.integration import linux_tui_admission as admission
from scripts.integration.linux_tui_recipe import canonical, document, need, same, sha
from scripts.integration.linux_tui_records import DIGEST, MAX, encode, identity

_SCOPE = "direct-linux-tui-v1"
_UPDATES = {"update-keyboard", "update-mixed", "update-mouse"}
_LIVE = {"live", "live-ssh"}
_MARKER = b"idle, shutting down disposable guest\n"
_DECISIONS = {"idle": "--verified-evidence-and-reconciled", "terminal": "--reviewed-idle-poweroff-and-release"}
_STREAMS = {"idle.out", "idle.err", "terminal.out", "terminal.err"}
_JSON = (
    "plan", "member", "registration", "binding", "review", "ask-idle", "intent-idle", "idle-result", "idle",
    "ask-terminal", "intent-terminal", "terminal-result", "shutdown-transport", "closure",
    "tree/birth", "tree/live", "tree/running", "tree/exit", "exited-observation", "ticket",
    "intent-complete", "intent-release", "released",
)
REQUIRED = frozenset({name + ".json" for name in _JSON} | _STREAMS | {"guest_check.py"})


def _digest(value):
    return type(value) is str and DIGEST(value)


def _timestamp(value):
    need(type(value) is float and math.isfinite(value) and value > 0, "Invalid supervisor timestamp")
    return value


def _decode(raw):
    need(type(raw) is dict and raw.keys() == REQUIRED, "Unexpected retirement record set")
    need(all(type(v) is bytes and len(v) <= (65536 if k in _STREAMS else MAX) for k, v in raw.items()),
         "Invalid retirement record size")
    docs = {}
    for key in _JSON:
        data = raw[key + ".json"]
        docs[key] = document(data)
        # The VM-role writer uses sorted JSON with default separators and no
        # trailing newline. The supervisor journal uses compact JSON plus LF.
        expected = (json.dumps(docs[key], allow_nan=False, sort_keys=True).encode()
                    if key.startswith("tree/") else encode(docs[key]))
        need(expected == data, "Unexpected original retirement encoding")
    return docs, {key: sha(raw[key + ".json"]) for key in _JSON}


def _chain(m, docs, pins, raw):
    plan, member, reg, bound = (docs[name] for name in ("plan", "member", "registration", "binding"))
    profile = plan["profile"]
    distro = m["distribution"]
    need(m["protocol"] == _SCOPE and distro in ("ubuntu", "arch", "fedora")
         and profile in {"boot", "fresh", "upgrade", *_LIVE, *_UPDATES}
         and (profile not in _LIVE or distro == "ubuntu"), "Unexpected supervisor profile")
    need(_digest(plan["wrapper"]) and raw["guest_check.py"] and plan["guestCheck"] == sha(raw["guest_check.py"])
         and same(plan, dict(wrapper=plan["wrapper"], guestCheck=plan["guestCheck"], manifest=m,
                             profile=profile, generation=plan["generation"])), "Supervisor or guest checker changed")
    manifest = sha(encode(m))
    need(member.keys() == {"manifest", "deployment"} and member["manifest"] == manifest
         and same(reg, dict(manifest=manifest, member=pins["member"], observed=reg["observed"])),
         "Wrong retired member or guest registration")
    boot = identity(bound["boot"])
    need(len({boot, identity(m["deploymentId"]), identity(m["hostBootId"])}) == 3, "Reused guest identity")
    observed = dict(guestBootId=boot, user="vpnfixture", uid=1000, gid=1000, euid=1000, egid=1000,
                    home="/home/vpnfixture", hostname="vpn-install-x86", architecture="x86_64", virtualization="kvm",
                    distribution=distro, release={"ubuntu": "24.04", "fedora": "44", "arch": None}[distro],
                    variant="cloud" if distro == "fedora" else None, pciVendor="0x1234", pciDevice="0x1111")
    cloud = dict(guestBootId=boot, cloudInit="done")
    if distro == "fedora" and "hostnameWarning" in bound["cloud"]:
        digest = bound["cloud"]["cloudStatusSha256"]
        need(_digest(digest), "Invalid Fedora readiness digest")
        cloud.update(hostnameWarning="fedora44-nocloud", cloudStatusSha256=digest)
    need(same(reg["observed"], observed)
         and same(bound, dict(plan=pins["plan"], member=pins["member"], registration=pins["registration"],
                              boot=boot, cloud=cloud)), "Retirement guest differs from the original binding")
    return profile, boot, observed


def _generation(m, docs):
    dep = docs["member"]["deployment"]
    disk = dep["files"]["task.qcow2"]
    birth = docs["tree/birth"]
    pid, ticks = birth["qemuPid"], birth["startTicks"]
    need(type(disk) is list and admission._number(disk[0]) and type(disk[1]) is int and disk[1] > 0
         and admission._number(pid, 2) and admission._number(ticks, 1)
         and same(birth, dict(qemuPid=pid, startTicks=ticks, diskDevice=disk[0], diskInode=disk[1])),
         "Retired process or disk generation differs")
    claim = docs["tree/running"]["identity"]
    need(claim.keys() == {"reservationId", "fingerprint"} and re.fullmatch("env-[a-f0-9]{32}", claim["reservationId"])
         and _digest(claim["fingerprint"]) and same(docs["tree/running"],
             dict(ok=True, state="reserved", idempotent=True, identity=claim, nativeActionAllowed=False,
                  reservation=dict(memoryBytes=6 << 30, allocationState="running"))), "Wrong running reservation")
    expected = dict(schemaVersion=1, protocol=_SCOPE, phase="running", hostAlias="archlinux", role=m["role"],
                    distribution=m["distribution"], sourceSha=m["sourceSha"], deploymentId=m["deploymentId"],
                    directory=m["directory"], sshPort=m["sshPort"], hostBootId=m["hostBootId"],
                    reservationId=claim["reservationId"], imageSha256=m["imageSha256"],
                    sshSocketInode=dep["sshSocketInode"], qmpSocketInode=dep["qmpSocketInode"],
                    files=dep["files"], **birth)
    need(same(dep, expected), "Stale retired member")
    observed = _timestamp(docs["tree/live"]["observed"])
    need(same(docs["tree/live"], dict(birth, observed=observed)), "Stale process observation")
    return observed


def _review(m, docs, pins, profile, boot, fixture):
    row = docs["review"]
    proofs, operations = row["proofs"], row["operations"]
    expected = {profile}
    base = fixture
    if profile in _LIVE:
        expected = {"fresh", "autostart", "live-inputs", "live"}
        if profile == "live-ssh":
            # The stored review contains the live fixture. Terminal review adds
            # the two independently certified seals to the guest command only.
            expected.add("ssh-pair")
            base = fixture.copy()
            seals = base.pop("ssh")
            need(type(seals) is list and len(seals) == 2, "Missing SSH retirement pair")
    need(same(row, dict(binding=pins["binding"], boot=boot, source=m["sourceSha"], target=m["packageSha256"],
                        bytes=m["packageBytes"], profile=profile, operations=operations, proofs=proofs,
                        fixture=base, verified=True, reconciled=True))
         and proofs.keys() == expected and all(_digest(value) for value in proofs.values()),
         "Unverified or unrelated terminal review")
    need(type(operations) is list and len(operations) <= 1024 and (profile == "boot") == (not operations)
         and all(entry.keys() == {"intent", "completion", "receipt"} and all(_digest(v) for v in entry.values())
                 for entry in operations), "Invalid reviewed work references")
    if profile == "boot":
        need(proofs["boot"] == pins["binding"], "Wrong boot proof")
    if profile in _LIVE:
        need(base.keys() == {"boot", "pid", "ticks", "readySha256", "stopReceiptSha256", "liveArchiveSha256"}
             and _digest(base["liveArchiveSha256"]), "Missing traffic retirement proof")
        receipt = base["stopReceiptSha256"]
    elif profile in _UPDATES:
        need(base.keys() == {"boot", "jobId", "pid", "ticks", "readySha256", "fingerprint", "settleSha256"}
             and identity(base["jobId"]) != boot and _digest(base["fingerprint"]), "Missing update settlement")
        receipt = base["settleSha256"]
    else:
        need(not base, "Unexpected fixture for this profile")
        return len(operations)
    need(base["boot"] == boot and admission._number(base["pid"], 2) and admission._number(base["ticks"], 1)
         and _digest(base["readySha256"]) and _digest(receipt)
         and sum(entry["receipt"] == receipt for entry in operations) == 1, "Unbound fixture retirement")
    return len(operations)


def _decision(docs, pins, mode, earliest):
    phase = "ask-" + mode
    ask = docs[phase]
    operation = identity(ask["operationId"])
    issued = _timestamp(ask["issued"])
    anchor = pins["binding" if mode == "idle" else "idle"]
    need(same(ask, dict(plan=pins["plan"], phase=mode, anchor=anchor, review=pins["review"],
                        operationId=operation, decision=_DECISIONS[mode], issued=issued)), "Wrong supervisor approval")
    intent = docs["intent-" + mode]
    when = _timestamp(intent["when"])
    required = dict(plan=pins["plan"], when=when, approval=pins[phase], evidence=pins["review"])
    if mode == "terminal":
        required["idle"] = anchor
    need(same(intent, required) and earliest <= issued <= when <= issued + 300,
         "Stale approval or changed intent")
    return operation, when


def _command_digest(program, mode, data):
    # Reconstruct the original argument bytes as data. Never load the guest program.
    text = shlex.join(("/usr/bin/python3", "-IBS", "-c", program, mode, canonical(data).decode()))
    return sha(text.encode())


def _idle(raw, docs, pins, boot, profile, program, data, live):
    operation, when = _decision(docs, pins, "idle", live)
    expected = dict(exit=0, command=_command_digest(program, "idle", data))
    need(same(docs["idle-result"], expected) and not raw["idle.err"], "Unsuccessful idle observation")
    idle = docs["idle"]
    observed = _timestamp(idle["observed"])
    report = idle["report"]
    status, stopped = report["statusSha256"], report["stopSha256"]
    need(when <= observed and raw["idle.out"] == encode(report)
         and same(idle, dict(binding=pins["binding"], evidence=pins["review"], observed=observed, report=report))
         and same(report, dict(guestBootId=boot, idle=True, statusSha256=status, stopSha256=stopped))
         and (_digest(status) if profile in _UPDATES else status is None)
         and (_digest(stopped) if profile in _LIVE else stopped is None), "Incomplete idle evidence")
    return operation, observed


def _shutdown(m, raw, docs, pins, boot, program, data, idle_op, observed):
    operation, when = _decision(docs, pins, "terminal", observed)
    need(len({operation, idle_op, boot, m["deploymentId"], m["hostBootId"]}) == 5 and when - observed <= 900,
         "Reused operation or expired idle observation")
    out, err = raw["terminal.out"], raw["terminal.err"]
    code = docs["terminal-result"]["exit"]
    expected = _command_digest(program, "terminal", dict(data, idle=docs["idle"]["report"]))
    need(type(code) is int and code in (0, 255)
         and same(docs["terminal-result"], dict(exit=code, command=expected))
         and out == _MARKER and (not err or (code == 255 and re.fullmatch(
             rb"Connection to 127\.0\.0\.1 closed(?: by remote host)?[.]\r?\n", err))),
         "Invalid terminal marker, connection outcome or command")
    need(same(docs["shutdown-transport"], dict(exit=code, out=sha(out), err=sha(err), result=pins["terminal-result"]))
         and same(docs["closure"], dict(protocol=_SCOPE, operationId=operation, manifest=sha(encode(m)),
             member=pins["member"], guestBootId=boot, evidenceSha256=pins["review"], issuedAt=when,
             shutdownOutSha256=sha(out), shutdownExit=code)), "Unbound shutdown receipt")
    return when


def _release(m, docs, pins, when):
    ended = _timestamp(docs["tree/exit"]["ended"])
    need(when <= ended and same(docs["tree/exit"], dict(docs["tree/birth"], ended=ended, exitCode=0)),
         "Unproven foreground guest exit")
    facts = docs["exited-observation"]
    need(facts.keys() == admission._FACTS and facts["scope"] == _SCOPE and facts["phase"] == "exited"
         and facts["hostBootId"] == m["hostBootId"] and facts["inventoryScope"] == admission._VIEW
         and facts["storage"] is None and facts["vms"] == [], "Guest allocation still present")
    measured = admission._measurement(facts["samples"], facts["vms"], False)
    first, last = (sample["observedAtUnixMs"] for sample in measured["samples"])
    need(same(facts["measurement"], measured) and ended * 1000 - 1 <= first, "Invalid post-exit measurement")
    claim = docs["tree/running"]["identity"]
    manifest = sha(encode(m))
    need(same(docs["ticket"], dict(manifest=manifest, closure=pins["closure"], member=pins["member"],
                                    guest=pins["registration"], claim=claim, observed=last)),
         "Wrong lease or release ticket")
    previous = ended
    for action in ("complete", "release"):
        intent = docs["intent-" + action]
        stamp = _timestamp(intent["when"])
        need(same(intent, dict(plan=pins["plan"], when=stamp, ticket=pins["ticket"]))
             and previous <= stamp and 0 <= int(stamp * 1000) - last <= 60000,
             "Out-of-order or stale release intent")
        previous = stamp
    need(previous <= time.time() and same(docs["released"], dict(protocol=_SCOPE, manifest=manifest,
         release=pins["ticket"], reservationId=claim["reservationId"], state="released")),
         "Missing or unrelated release receipt")


def validate(manifest: dict, records: dict[str, bytes], *, plan: str, binding: str, review: str,
             fixture: dict, foreground_exit: int) -> dict:
    """Verify one completed retirement and return a small summary of its original commitments."""
    try:
        need(type(foreground_exit) is int and foreground_exit == 0 and type(fixture) is dict,
             "Missing successful foreground exit or certified fixture")
        docs, pins = _decode(records)
        need((plan, binding, review) == (pins["plan"], pins["binding"], pins["review"]),
             "Wrong external plan, binding or review commitment")
        profile, boot, observed = _chain(manifest, docs, pins, records)
        live = _generation(manifest, docs)
        operations = _review(manifest, docs, pins, profile, boot, fixture)
        program = records["guest_check.py"].decode("utf-8")
        data = dict(expected=observed, fixture=fixture)
        idle_op, at = _idle(records, docs, pins, boot, profile, program, data, live)
        issued = _shutdown(manifest, records, docs, pins, boot, program, data, idle_op, at)
        _release(manifest, docs, pins, issued)
        digest = sha(canonical({key: sha(value) for key, value in records.items()}))
        return dict(operations=operations, terminalExit=docs["terminal-result"]["exit"], foregroundExit=0,
                    idleSha256=pins["idle"], closureSha256=pins["closure"], ticketSha256=pins["ticket"],
                    releasedSha256=pins["released"], recordsSha256=digest)
    except (AttributeError, LookupError, TypeError, OverflowError, UnicodeError, RecursionError):
        raise ValueError("Malformed Linux retirement evidence") from None
