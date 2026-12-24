"""Prove a disposable parity guest is idle before clearing its own app data."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re

from scripts.android_parity import Device, PACKAGE, require, write_once
from scripts.android_parity_installer_session import checked, sessions, validated_receipt


def _idle(status: dict, history: dict, update: dict) -> dict:
    owner = status.get("controllerId")
    revision = status.get("configurationRevision")
    require(owner and type(revision) is int and revision >= 0, "Missing application identity")
    for reply in (status, history, update):
        require(reply.get("code") == "OK" and reply.get("final") is True and reply.get("controllerId") == owner
                and reply.get("configurationRevision") == revision, "Owner or revision changed during idle proof")

    runtime = status["data"]
    require(runtime.get("runtimeObservation") == "stopped" and runtime.get("runtimeRunning") is False
            and runtime["runtimeId"] is None and runtime["activeLocationId"] is None
            and runtime["activeMode"] is None and runtime["runtimeStartedAt"] is None
            and runtime.get("restartRequired") is False, "Runtime has not conclusively stopped")
    require(update["data"].get("phase") in {"idle", "failed", "up_to_date", "unsupported", "ready"}
            and update["data"].get("installRecoveryUnavailable") is False
            and update["data"].get("legacyInstallerPins") == 0, "Updater is active or otherwise unresolved")

    operations = history["data"]["operations"]
    require(isinstance(operations, list), "No owner operation inventory")
    handles = set()
    for row in operations:
        handle = row["id"]
        code = row.get("code")
        require(handle and handle not in handles and row.get("controllerId") == owner and row.get("requestId")
                and row.get("final") is True and row.get("phase") in {"succeeded", "cancelled", "failed"}
                and code and code not in {"OUTCOME_UNKNOWN", "ACCEPTED", "TIMEOUT"}
                and (code == "OK") == (row["phase"] == "succeeded")
                and (code == "CANCELLED") == (row["phase"] == "cancelled"),
                "An owner operation is incomplete, unknown or contradictory")
        handles.add(handle)
    return dict(controllerId=owner, configurationRevision=revision, operations=sorted(handles))


def os_idle(links: str, services: str) -> None:
    """An OFF receipt can precede Android releasing the tunnel or service binding."""
    require(re.search(r"(?m)^1: lo: <[^>\n]*\bLOOPBACK\b[^>\n]*> mtu \d+", links)
            and re.search(r"(?m)^\s+link/loopback ", links)
            and not re.search(r"(?m)^\d+: tun\d+(?:@[^:]+)?: ", links),
            "The OS tunnel inventory is incomplete or a VPN interface remains")
    require(services.startswith("ACTIVITY MANAGER SERVICES (dumpsys activity services)\n")
            and len(services.splitlines()) > 1 and ".vpn.AndroidVpnService" not in services,
            "The OS service inventory is incomplete or the VPN service remains")


def quiescent(d: Device, *, apk: Path | None = None) -> dict:
    """Bind both ends of the inspection to the expected signed build and one inactive owner."""
    identity = d.verify_identity()
    installed = d.verify_apk(d.apk if apk is None else apk)
    require(d.shell("am", "get-current-user") == "0", "Unexpected active Android user")
    require(not d.shell("pm", "list", "packages", "org.vpncontrol.parity."),
            "Remove owned probe packages before retiring this case")
    status = checked(d, "status")
    require(status["data"].get("runtimeObservation") == "stopped" and status["data"].get("runtimeRunning") is False,
            "Application is not stopped")
    # The complete PackageManager inventory can span several MiB. Keep this
    # transfer separate from the parallel public control streams.
    require(not sessions(d), "An active PackageInstaller session remains")
    # Q can leave simultaneous AppFuse descriptor opens waiting before the
    # provider receives a request. These inspection reads need no overlap.
    workers = 1 if d.api == 29 else 2
    with ThreadPoolExecutor(max_workers=workers) as readers:
        operations = readers.submit(checked, d, "operations", "list")
        updates = readers.submit(checked, d, "updates", "status")
    history, update = operations.result(), updates.result()
    receipt = validated_receipt(update["data"])
    observed = _idle(status, history, update)
    with ThreadPoolExecutor(max_workers=workers) as readers:
        final_status = readers.submit(checked, d, "status")
        final_operations = readers.submit(checked, d, "operations", "list")
    require(_idle(final_status.result(), final_operations.result(), update) == observed
            and d.verify_identity() == identity, "Application or guest identity changed")
    os_idle(d.shell("ip", "link"), d.shell("dumpsys", "activity", "services", PACKAGE))
    return dict(**observed, deployment=identity, installed=installed, receipt=receipt)


def reset(d: Device, *, previous: dict) -> dict:
    """Record the previous case and one irreversible intent. An unconfirmed clear cannot be replayed."""
    require(isinstance(previous, dict) and previous, "The previous case result is required")
    write_once(d.root / "before-reset.json", previous)
    before = quiescent(d)
    command = ("pm", "clear", "--user", "0", PACKAGE)
    write_once(d.root / "reset-intent.json", dict(before=before, command=command))
    require(d.shell(*command) == "Success", "Application data reset outcome is unknown")
    d.wait(lambda: not d.shell("pidof", PACKAGE, expect=(0, 1)))
    require(d.verify_identity() == before["deployment"] and d.verify_apk(d.apk) == before["installed"],
            "Target changed after application reset")
    after = checked(d, "source", "show")
    require(after["controllerId"] != before["controllerId"] and after["configurationRevision"] == 0
            and after["data"] == {"mode": "subscription", "subscriptionId": ""},
            "A clean configuration epoch was not observed after application reset")
    result = dict(before=before["controllerId"], controllerId=after["controllerId"], configurationRevision=0)
    write_once(d.root / "reset-complete.json", result)
    return result
