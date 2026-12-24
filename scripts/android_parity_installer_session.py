"""Native PackageInstaller observations and public-shell actions.

A handoff is never an installed result. Match a terminal receipt to the
original pair of receipt and OS session IDs, compare the entire installed APK
and re-read committed settings from the replacement owner.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import TYPE_CHECKING
import uuid

from scripts.android_fixture_preflight import require_terminal_operation_history
from scripts.android_installer_lifecycle import handoff_identity, reconciled_terminal
from scripts.android_parity import PACKAGE, digest, require
from scripts.android_parity_installer_fixture import Artifact

if TYPE_CHECKING:
    from scripts.android_parity import Device

_INSTALLERS = {"com.android.packageinstaller", "com.google.android.packageinstaller",
               "com.android.permissioncontroller", "com.google.android.permissioncontroller"}


def confirmation_task(raw: str, receipt_id: str) -> dict | None:
    """Inspect every ActivityRecord, including the original task hidden under a retry."""
    require(raw.startswith("ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)") and
            "mLockTaskModeState=" in raw, "Incomplete installer activity inventory")
    activity = None
    matches = []
    for line in raw.splitlines():
        if re.match(r"\s*\* Hist\s+#", line):
            activity = re.search(r"ActivityRecord\{([0-9a-f]+) u0 ([^/ ]+)/\S+ t(\d+)[ }]", line)
        if "act=android.content.pm.action.CONFIRM_INSTALL " not in line:
            continue
        require(activity and activity[2] in _INSTALLERS and f" id={receipt_id} " in line,
                "Unidentified OS confirmation")
        matches.append({"task": int(activity[3]), "record": activity[1], "package": activity[2]})
    require(len(matches) <= 1, "Duplicate confirmations for the same installation")
    return matches[0] if matches else None


TRIM_EVENTS = ("set -o pipefail; logcat -b events -d -v brief -s am_create_activity:I am_finish_activity:I "
               "am_destroy_activity:I wm_create_activity:I wm_finish_activity:I wm_destroy_activity:I "
               r"| grep -E '(/\.AndroidControlInteractionActivity,|/com\.android\.packageinstaller\.PackageInstallerActivity,)'")


def verify_trim(events: str, old: dict, new: dict):
    """HOME can cause Android to trim the old task as the next interaction starts."""
    require(old["package"] == new["package"] and old["task"] != new["task"] and
            old["record"] != new["record"], "Installer task changed without a replacement")
    component = old["package"] + "/com.android.packageinstaller.PackageInstallerActivity"
    previous = f'{int(old["record"], 16)},{old["task"]},{component},'
    replacement = f'{int(new["record"], 16)},{new["task"]},{component},'
    sequence, sources = [], set()
    for line in events.splitlines():
        match = re.match(r"I/(am|wm)_(create|finish|destroy)_activity\(\s*(\d+)\): \[0,(.+)\]$", line)
        if not match:
            continue
        manager, kind, pid, row = match.groups()
        if kind == "create" and row.split(",", 3)[1:3] == [str(new["task"]), PACKAGE + "/.AndroidControlInteractionActivity"]:
            sequence.append("authorized")
        elif kind == "finish" and row == previous + "recent-task-trimmed":
            sequence.append("trim")
        elif kind == "destroy" and row.startswith(previous):
            # API 35 reports an immediate trim as a single WM destruction.
            if manager == "wm" and row == previous + "finish-imm:recent-task-trimmed":
                sequence.append("trim")
            sequence.append("destroy")
        elif kind == "create" and row.startswith(replacement + "android.content.pm.action.CONFIRM_INSTALL,"):
            sequence.append("show")
        else:
            continue
        sources.add((manager, pid))
    require(len(sources) == 1 and sequence == ["authorized", "trim", "destroy", "show"],
            "No ordered OS evidence of trimming the previous installer before opening its replacement")


def callback_query(receipt_id: str):
    """Count our OS capabilities without copying callback nonces off the device."""
    require(str(uuid.UUID(receipt_id)) == receipt_id, "Invalid installer receipt")
    script = """set -o pipefail; dumpsys activity intents "$1" | awk -v rid="$2" '
/^ACTIVITY MANAGER PENDING INTENTS/ {header++}
/AndroidInstallSessionReceiver/ {callbacks++; if (index($0,rid)) owned++}
/android[.]content[.]pm[.]action[.]CONFIRM_INSTALL/ {dialogs++; if (index($0,rid)) matched++}
END {print header+0, callbacks+0, owned+0, dialogs+0, matched+0}
'"""
    return "sh", "-c", script, "verify-issuer", PACKAGE, receipt_id


def verify_callbacks(counts: str, *, pending: bool):
    require(counts == ("1 1 1 1 1" if pending else "1 0 0 0 0"),
            "Missing, foreign or retained OS installer capability")


def _active_lines(raw: str, api: int) -> list[str]:
    """Only the active section counts. Historical/Finalized rows cannot prove a live session."""
    headers = ["Active install sessions:", "Historical install sessions:"]
    if api == 35:
        headers.insert(1, "Finalized install sessions:")
    else:
        require(api == 29, "Unsupported installer fixture API")
    lines = raw.splitlines()
    require(all(lines.count(header) == 1 for header in headers), "Ambiguous OS session inventory")
    indices = [lines.index(header) for header in headers]
    require(indices == sorted(indices), "Misordered OS session inventory")
    return lines[indices[0] + 1:indices[1]]


def session_ids(raw: str, api: int) -> set[int]:
    active = _active_lines(raw, api)
    if "\n".join(active).strip() in {"", "None", "(none)"}:
        return set()
    label = "Active Session" if api == 35 else "Session"
    rows = []
    for line in active:
        if not line.strip() or line.startswith("    "):
            continue
        match = re.fullmatch(rf"  {label} ([0-9]+):", line)
        require(match, "Unrecognized active session header")
        rows.append(int(match[1]))
    require(rows and len(rows) == len(set(rows)), "Malformed active install session")
    # No other installation can overlap this disposable fixture.
    return set(rows)


def session_inventory(job: dict) -> str | None:
    """Reopen a captured session inventory, including the original direct shell format."""
    tail = job["argv"][3:]
    if tail[:2] == ["shell", "-T"] and " ".join(tail[2:]) in ("dumpsys package", "dumpsys package installs"):
        require(job["returncode"] == 0 and not job["stderr"] and job["stdout"].endswith(b"\n"),
                "Incomplete OS session dump")
        return job["stdout"].decode()
    if not (len(tail) == 3 and tail[0] == "pull" and tail[1].startswith("/data/local/tmp/vpn-sessions-")):
        return None
    name = Path(tail[2]).name
    match = re.fullmatch(r"sessions-([0-9a-f]{32})-([0-9a-f]{64})(?:-([0-9a-f]{64})\.dump\.gz|\.dump)", name)
    path = Path(job["path"]).parent / name
    require(job["returncode"] == 0 and match and
            tail[1] == f"/data/local/tmp/vpn-sessions-{match[1]}/report" + (".gz" if match[3] else "") and
            path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1 and
            digest(path) == (match[3] or match[2]),
            "Unverified PackageManager report")
    raw = gzip.decompress(path.read_bytes()) if match[3] else path.read_bytes()
    require(raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest() == match[2], "Changed PackageManager report")
    return raw.decode()


def _package_dump(d: Device) -> str:
    # PackageManager's unscoped shell stream can lose the transport before
    # reaching any session rows. Pull the OS's complete install report and
    # compare both ends before disposing of the private shell copy.
    token = uuid.uuid4().hex
    folder = "/data/local/tmp/vpn-sessions-" + token
    remote = folder + "/report"
    d.verify_identity()
    d.shell("mkdir", "-m", "0700", folder)
    stat = ("stat", "-c", "%d:%i:%u:%a", folder)
    owner = d.shell(*stat)
    require(re.fullmatch(r"[0-9]+:[0-9]+:2000:700", owner), "Unexpected session report owner")
    # Even the scoped report grows past a reliable ADB transfer as historical
    # sessions accumulate. Keep every row and verify both encodings.
    d.shell("sh", "-c", 'umask 077; set -C; dumpsys package installs > "$0" && gzip -1 -c "$0" > "$0.gz"',
            remote, timeout=45)
    sha, path = d.shell("sha256sum", remote).split()
    compressed, archive = d.shell("sha256sum", remote + ".gz").split()
    require(path == remote and re.fullmatch(r"[0-9a-f]{64}", sha), "Missing PackageManager digest")
    require(archive == remote + ".gz" and re.fullmatch(r"[0-9a-f]{64}", compressed), "Missing archive digest")
    local = d.root / f"sessions-{token}-{sha}-{compressed}.dump.gz"
    require(not local.exists() and not local.is_symlink(), "Session evidence already exists")
    d.adb_run("pull", archive, str(local), timeout=45)
    require(local.is_file() and not local.is_symlink() and digest(local) == compressed, "Archive changed in transit")
    raw = gzip.decompress(local.read_bytes())
    require(raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest() == sha, "Changed PackageManager report")
    d.verify_identity()
    require(d.shell(*stat) == owner and d.shell("sha256sum", remote).split() == [sha, path] and
            d.shell("sha256sum", archive).split() == [compressed, archive],
            "Session report ownership changed")
    d.shell("rm", remote, archive)
    d.shell("rmdir", folder)
    d.shell("test", "!", "-e", folder)
    return raw.decode()


def sessions(d: Device) -> set[int]:
    return session_ids(_package_dump(d), d.api)


def handoff_matches(raw, api, identity, size):
    """Independently bind the receipt URI, size, target, owner and commit to the live session."""
    if session_ids(raw, api) != {identity["sessionId"]}:
        return False
    fields = " ".join(_active_lines(raw, api)).split()
    installer = "mInstallerPackageName" if api == 29 else "mOriginalInstallerPackageName"
    expected = ["userId=0", "mCommitted=true", "mSealed=true", "mDestroyed=false", "mode=1",
                f"{installer}={PACKAGE}", f"appPackageName={PACKAGE}", f"sizeBytes={size}",
                "originatingUri=vpn-control-install-source://" + identity["receiptId"]]
    return all(fields.count(item) == 1 for item in expected)


def verify_handoff(d, identity, target):
    require(handoff_matches(_package_dump(d), d.api, identity, target.path.stat().st_size),
            "Original OS session metadata changed")


def record(d: Device, stage: str, **values):
    name = d.root / "installer.jsonl"
    data = {"stage": stage, "timeNs": time.time_ns(), **values}
    with os.fdopen(os.open(name, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "a") as f:
        f.write(json.dumps(data, sort_keys=True, allow_nan=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return data


def checked(d: Device, *args, code="OK", expect=0):
    value = d.json(*args, expect=expect)
    require(value.get("schemaVersion") == 1 and value.get("code") == code and
            value.get("ok") is (code in ("OK", "ACCEPTED")) and value.get("final") is (code != "ACCEPTED") and
            value.get("controllerId") and value.get("requestId"), f"Unexpected result for {' '.join(args)}")
    return value


def _available(state: dict):
    require(type(state.get("legacyInstallerPins")) is int and state["legacyInstallerPins"] == 0 and
            state.get("installRecoveryUnavailable") is False, "An unresolved installer record blocks further work")
    return state


def current(d: Device) -> dict:
    return _available(checked(d, "updates", "status")["data"])


def receipt_key(receipt: dict) -> tuple[str, int]:
    rid, sid = receipt["installReceiptId"], receipt["installSessionId"]
    require(type(sid) is int and sid >= 0 and isinstance(rid, str) and str(uuid.UUID(rid)) == rid,
            "Invalid installer identity")
    return rid, sid


def validated_receipt(state: dict) -> dict | None:
    receipt = _available(state)["installReceipt"]
    if receipt is not None:
        receipt_key(receipt)
        require(receipt.get("installPhase") in ("installed", "cancelled", "failed") and
                receipt.get("installed") is (receipt["installPhase"] == "installed"),
                "Cannot reset a nonterminal installation")
    return receipt


def settled(d: Device, *, pristine: bool = False):
    # Q's AppFuse bridge can strand several simultaneous content writes.
    # These independent status documents need no concurrency on that image.
    with ThreadPoolExecutor(max_workers=1 if d.api == 29 else 3) as reads:
        check = reads.submit(checked, d, "status")
        operations = reads.submit(checked, d, "operations", "list")
        updates = reads.submit(checked, d, "updates", "status")
    status, history, state = check.result(), operations.result(), updates.result()
    require(status["controllerId"] == history["controllerId"] == state["controllerId"] and
            status["data"].get("runtimeObservation") == "stopped" and
            status["data"].get("runtimeRunning") is False, "Cannot reset an active or unknown runtime")
    require_terminal_operation_history(history, status["controllerId"])
    receipt = validated_receipt(state["data"])
    if pristine:
        require(all(reply["configurationRevision"] == 0 for reply in (status, history, state)) and
                history["data"]["operations"] == [] and receipt is None and
                state["data"]["phase"] == "idle" and state["data"]["checked"] is False and not can_install(d),
                "Expected a fresh, unprivileged installer deployment")
    require(not sessions(d), "An OS install session remains active")
    return receipt


def installed_sha(d: Device) -> str:
    path = d.shell("pm", "path", PACKAGE)
    require(re.fullmatch(r"package:/data/app/[A-Za-z0-9=._~/+-]+/base\.apk", path),
            "Expected a single installed APK")
    fields = d.shell("sha256sum", path.removeprefix("package:")).split()
    require(len(fields) == 2 and fields[1] == path.removeprefix("package:"), "Installed path changed")
    return fields[0]


def verify_deployment(d: Device, source: Artifact):
    """Only provision() may replace a package between cases, with a validated previous result."""
    d.verify_identity()
    require(d.verify_apk(source.path)["installedSha256"] == source.digest, "Unexpected installer APK")
    settled(d, pristine=True)
    record(d, "deployed", identity=source.identity())


def _button(d: Device, *, accept: bool):
    """Identify the exact OS-owned surface, not app text behind it."""
    def button():
        nodes = [node for node in d.screen().iter("node") if node.get("package") in _INSTALLERS]
        labels = [node.get("text", "") for node in nodes]
        if not any("VPN Control" in label for label in labels):
            return None
        expected = {"install", "update"} if accept else {"cancel"}
        candidates = [node for node in nodes if node.get("text", "").casefold() in expected and
                      node.get("enabled") == "true" and node.get("clickable") == "true"]
        require(len(candidates) <= 1, "Ambiguous confirmation button")
        return candidates[0].get("text") if candidates else None
    return d.wait(button, timeout=45)


def _permission(d: Device, *, grant: bool):
    def switch():
        nodes = [node for node in d.screen().iter("node") if node.get("package") == "com.android.settings"]
        labels = [node.get("text", "") for node in nodes]
        if "VPN Control" not in labels or not any("Allow from this source" in text for text in labels):
            return None
        switches = [node for node in nodes if node.get("checkable") == "true" and node.get("enabled") == "true"]
        require(len(switches) <= 1, "Ambiguous unknown-source permission surface")
        return switches or None

    state = d.wait(switch, timeout=30)
    require(state[0].get("checked") == "false", "Expected an initially denied unknown-source permission")
    d.screenshot()
    if grant:
        d.tap("Allow from this source")
        d.wait(lambda: (switch() or [{}])[0].get("checked") == "true")
        d.screenshot()
    d.shell("input", "keyevent", "KEYCODE_BACK")
    require(can_install(d) is grant, "Unknown-source permission did not match the OS setting")
    record(d, "permission", granted=grant)


def can_install(d: Device) -> bool:
    result = d.shell("cmd", "appops", "get", PACKAGE, "REQUEST_INSTALL_PACKAGES")
    if result == "No operations.\nDefault mode: default":
        return False
    mode = re.fullmatch(r"REQUEST_INSTALL_PACKAGES: (allow|default|deny|ignore)(?:; [^\n]+)?", result)
    require(mode, "No single OS unknown-source permission observation")
    return mode[1] == "allow"


def _op(d, operation, code="OK", expect=0):
    response = checked(d, "operations", "status", operation, code=code, expect=expect)
    require(response["operationId"] == operation, "Original operation identity changed")
    return response


def start(d: Device) -> str:
    record(d, "launch-intent", origin="cli")
    accepted = checked(d, "--interactive", "--async", "updates", "install", code="ACCEPTED")
    operation = accepted["operationId"]
    record(d, "accepted", operation=operation, controller=accepted["controllerId"])
    return operation


def gui_start(d: Device) -> str:
    previous = {row["id"] for row in checked(d, "operations", "list")["data"]["operations"]}
    d.launch()
    d.tap("Additional settings")
    d.tap("Update")
    d.wait(lambda: current(d)["phase"] == "ready", timeout=90)
    d.screenshot()
    record(d, "launch-intent", origin="gui")
    d.tap("Install update")
    def installed_operation():
        rows = [item["id"] for item in checked(d, "operations", "list")["data"]["operations"]
                if item["operation"] == "updates.install" and item["id"] not in previous]
        require(len(rows) <= 1, "A GUI click admitted duplicate installer operations")
        return rows[0] if rows else None
    operation = d.wait(installed_operation, timeout=45)
    record(d, "accepted", operation=operation, origin="gui")
    return operation


def handoff(d: Device, operation: str, target: Artifact) -> dict:
    _button(d, accept=True)
    d.screenshot()
    status = _op(d, operation)
    require("INSTALLER_STARTED_NOT_INSTALLED" in status["warnings"], "Installer dispatch implied success")
    identity = handoff_identity({"exit": 0, "response": status}, operation, target.version, target.digest)
    public = current(d)["installReceipt"]
    require(receipt_key(public) == (identity["receiptId"], identity["sessionId"]) and
            public["installPhase"] == "handed_off" and public["installed"] is None,
            "OS and public installation identities differ")
    verify_handoff(d, identity, target)
    record(d, "handoff", **identity)
    return identity


def confirm(d: Device, identity: dict, *, accept: bool, expected: Artifact):
    """Check the original OS receipt, installed bytes, signer and controller after interaction."""
    old = checked(d, "status")
    old_pid = d.shell("pidof", PACKAGE)
    require(old["controllerId"] == identity["controllerId"] and old_pid.isdecimal(),
            "Product owner changed before installation")
    settings = checked(d, "settings", "show")["data"]
    label = _button(d, accept=accept)
    record(d, "confirmation-intent", action=label, oldPid=old_pid, **identity)
    d.tap(label)
    expected_outcome = "installed" if accept else "cancelled"

    def terminal():
        # Owner transport can disappear while PackageInstaller replaces the package.
        # Observe only status. Never resubmit a mutation on transport loss.
        status = d.json("updates", "status", expect=(0, 1, 2))
        if status["code"] in ("UNAVAILABLE", "OUTCOME_UNKNOWN", "TIMEOUT"):
            return None
        require(status["code"] == "OK", "Status unavailable after OS confirmation")
        receipt = status.get("data", {}).get("installReceipt")
        if receipt is not None:
            require(receipt_key(receipt) == (identity["receiptId"], identity["sessionId"]),
                    "Recovered receipt belongs to another installation")
            require(receipt["installPhase"] not in ("unknown", "failed"), "Installer receipt is unresolved")
        if reconciled_terminal({"exit": 0, "response": status}, identity, expected_outcome):
            return status
        return None

    settled_result = d.wait(terminal, timeout=140, interval=1)
    d.verify_apk(expected.path)
    new_pid = d.shell("pidof", PACKAGE)
    require(installed_sha(d) == expected.digest and (not accept or
            (settled_result["controllerId"] != old["controllerId"] and new_pid.isdecimal() and new_pid != old_pid)),
            "Owner or installed bytes do not prove the expected replacement")
    require(checked(d, "settings", "show")["data"] == settings, "Committed settings changed during update")
    require(not sessions(d), "OS session still active after terminal receipt")
    public = current(d)["installReceipt"]
    require(public == settled_result["data"]["installReceipt"], "Terminal receipt did not persist")
    checked(d, "status")
    return record(d, "confirmed", identity=identity, terminal=public, installed=expected.identity(),
                  newController=settled_result["controllerId"], newPid=new_pid)


def lose_owner(d: Device, phase: str):
    """Destroy only our positively identified inactive fixture owner at a known boundary."""
    receipt = current(d)["installReceipt"]
    before = checked(d, "status")
    rid, sid = receipt_key(receipt)
    require(receipt["installPhase"] == phase and receipt["installed"] is None and
            sessions(d) == {sid} and before["data"]["runtimeRunning"] is False,
            "Refuse process loss outside the intended PackageInstaller boundary")
    original_pid = d.shell("pidof", PACKAGE)
    require(original_pid.isdecimal(), "Expected a single app owner")
    record(d, "owner-loss-intent", receipt=receipt, pid=original_pid, controller=before["controllerId"])
    d.stop_app()
    after = checked(d, "status")
    recovered = current(d)["installReceipt"]
    require(before["controllerId"] != after["controllerId"] and original_pid != d.shell("pidof", PACKAGE) and
            receipt_key(recovered) == (rid, sid) and recovered["installPhase"] == phase and sessions(d) == {sid},
            "The new owner did not recover the original session")
    record(d, "recovered", receipt=recovered, controller=after["controllerId"])
    return rid, sid


def lost_client(d: Device):
    """Lose only the CLI client after the exact pending permission session exists."""
    prior = {row["id"] for row in checked(d, "operations", "list")["data"]["operations"]}
    argv = [str(d.cli), "--android", "--serial", d.serial, "--json", "--timeout-seconds", "180",
            "--interactive", "updates", "install"]
    record(d, "launch-intent", origin="disconnect", argv=argv)
    with (d.root / "client.stdout").open("xb") as out, (d.root / "client.stderr").open("xb") as err:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=d.env)
        record(d, "client-started", pid=child.pid)
        try:
            def waiting():
                rows = [item for item in checked(d, "operations", "list")["data"]["operations"]
                        if item["operation"] == "updates.install" and item["id"] not in prior]
                require(len(rows) <= 1, "Two installer operations for a single caller")
                return rows[0] if rows and rows[0]["cancellable"] and not rows[0]["final"] else None
            operation = d.wait(waiting, timeout=40)["id"]
            receipt = current(d)["installReceipt"]
            require(receipt["installPhase"] == "staged" and child.poll() is None,
                    "Client did not reach the permission boundary")
            record(d, "client-loss-intent", operation=operation, receipt=receipt)
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=15)
            record(d, "client-closed", exit=child.returncode)
        require(child.returncode < 0 or child.returncode == 143, "The client exited normally before interruption")
    require(current(d)["installReceipt"] == receipt, "Losing the client discarded the staged session")
    return operation, receipt_key(receipt)


def keyguard(d, *, showing):
    """Check the OS policy, including actual keyguard presentation, not only power state."""
    policy = {line.strip() for line in d.shell("dumpsys", "window", "policy").splitlines()}
    state = "true" if showing else "false"
    return {"KeyguardServiceDelegate", "secure=false", "deviceHasKeyguard=true",
            f"showing={state}", f"mIsShowing={state}"} <= policy


@contextmanager
def locked(d: Device):
    """Temporarily enable the credential-free swipe lock on a disposable emulator."""
    d.verify_identity()
    disabled = d.shell("locksettings", "get-disabled")
    require(disabled in {"true", "false"} and keyguard(d, showing=False),
            "Expected the unlocked, credential-free test emulator")
    record(d, "keyguard-intent", originallyDisabled=disabled)
    if disabled == "true":
        d.shell("locksettings", "set-disabled", "false")
    try:
        require(d.shell("locksettings", "get-disabled") == "false", "Swipe lock unavailable")
        d.shell("input", "keyevent", "KEYCODE_SLEEP")
        d.wait(lambda: keyguard(d, showing=True), timeout=20)
        # Leave the keyguard visible and interactive to distinguish it from sleep.
        d.shell("input", "keyevent", "KEYCODE_WAKEUP")
        d.wait(lambda: keyguard(d, showing=True) and "mWakefulness=Awake" in d.shell("dumpsys", "power"))
        d.screenshot()
        record(d, "keyguard-showing")
        yield
        require(keyguard(d, showing=True), "OS interaction dismissed the lock screen")
    finally:
        d.verify_identity()
        d.shell("wm", "dismiss-keyguard")
        d.wait(lambda: keyguard(d, showing=False))
        if disabled == "true":
            require(d.shell("locksettings", "get-disabled") == "false", "Lock policy changed during the case")
            d.shell("locksettings", "set-disabled", "true")
        require(d.shell("locksettings", "get-disabled") == disabled, "Swipe lock was not restored")
        record(d, "keyguard-restored", disabled=disabled)


@contextmanager
def landscape(d: Device, identity: dict):
    """Rotate an active native surface and restore the original portrait policy."""
    def policy():
        return {key: d.shell("settings", "get", "system", key)
                for key in ("accelerometer_rotation", "user_rotation")}

    before = policy()
    require(before["accelerometer_rotation"] in ("0", "1") and before["user_rotation"] == "0" and
            d.screen().get("rotation") == "0", "Expected portrait orientation")
    record(d, "rotation-intent", original=before, identity=identity)
    if before["accelerometer_rotation"] == "1":
        d.shell("settings", "put", "system", "accelerometer_rotation", "0")
    fixed = {**before, "accelerometer_rotation": "0"}
    try:
        require(policy() == fixed, "Unable to lock portrait orientation")
        d.shell("settings", "put", "system", "user_rotation", "1")
        d.wait(lambda: d.screen().get("rotation") == "1", timeout=25)
        yield
    finally:
        require(policy() == {**fixed, "user_rotation": "1"}, "Rotation policy changed")
        d.shell("settings", "put", "system", "user_rotation", "0")
        d.wait(lambda: d.screen().get("rotation") == "0", timeout=25)
        if before["accelerometer_rotation"] == "1":
            require(policy() == fixed, "Changed policy cannot be restored")
            d.shell("settings", "put", "system", "accelerometer_rotation", "1")
        require(policy() == before, "Rotation policy was not restored")
        record(d, "rotation-restored", policy=before)


def activity_identity(text, packages: set[str]):
    """Read the OS task, app process and live Activity object independently."""
    active = []
    for task in re.split(r"(?m)^\s*ACTIVITY ", text)[1:]:
        app = re.match(r"([^/]+)/\S+ ([0-9a-f]+) pid=([0-9]+)", task)
        if not app or app[1] not in packages or "mResumed=true mStopped=false mFinished=false" not in task:
            continue
        local = re.search(r"Local Activity ([0-9a-f]+) State:", task)
        config = re.search(r"mCurrentConfig=.+?\b(port|land)\b", task)
        if local and config:
            active.append(dict(package=app[1], record=app[2], pid=app[3], activity=local[1], orientation=config[1]))
    require(len(active) <= 1, "Ambiguous foreground activity")
    return active[0] if active else None


def recreate_confirmation(d, identity):
    """NOSENSOR ignores user rotation. Change the disposable display's configuration."""
    def activity(orientation):
        saved = activity_identity(d.shell("dumpsys", "activity", "top"), _INSTALLERS)
        return saved if saved and saved["orientation"] == orientation else None

    def check(previous, orientation):
        _button(d, accept=True)
        d.screenshot()
        state = d.wait(lambda: activity(orientation))
        require(all(state[k] == previous[k] for k in ("record", "package", "pid")) and
                state["activity"] != previous["activity"], "The OS did not recreate the original activity")
        receipt = current(d)["installReceipt"]
        require(receipt_key(receipt) == (identity["receiptId"], identity["sessionId"]) and
                receipt["installPhase"] == "handed_off" and sessions(d) == {identity["sessionId"]},
                "Activity recreation lost or changed the original session")
        return state

    d.verify_identity()
    old = d.shell("wm", "size")
    physical = re.fullmatch(r"Physical size: ([0-9]+)x([0-9]+)", old)
    require(physical and int(physical[2]) > int(physical[1]) >= 720, "Expected an unmodified portrait display")
    width, height = int(physical[1]), int(physical[2])
    # Android 10 silently clamps the override at twice the physical width.
    target = f"{min(2 * width, height)}x{width}"
    override = f"{old}\nOverride size: {target}"
    original = d.wait(lambda: activity("port"))
    record(d, "resize-intent", original=old, target=target, activity=original, identity=identity)
    try:
        d.shell("wm", "size", target)
        d.wait(lambda: d.shell("wm", "size") == override)
        rotated = check(original, "land")
        record(d, "resized", activity=rotated, size=override)
    finally:
        d.verify_identity()
        require(d.shell("wm", "size") == override, "Display override changed")
        d.shell("wm", "size", "reset")
        d.wait(lambda: d.shell("wm", "size") == old)
    restored = check(rotated, "port")
    record(d, "size-restored", original=old, activity=restored)
