"""Exercise APK updates using only real OS sessions, public CLI and visible UI."""
from __future__ import annotations

from pathlib import Path
import re
import tempfile
import uuid
import zipfile

from scripts.android_installer_lifecycle import focused_dialog_state
from scripts.android_parity import Device, PACKAGE, require, write_once
from scripts.android_parity_installer_fixture import apk, negative_package, qualify, serve
from scripts.android_parity_installer_session import (
    _button, _op, _permission, callback_query, can_install, checked, confirm, confirmation_task, current,
    gui_start, handoff, installed_sha, locked, lose_owner, lost_client, receipt_key, record, recreate_confirmation,
    sessions, settled, start,
    TRIM_EVENTS, verify_callbacks, verify_deployment, verify_handoff, verify_trim,
)
from scripts.android_parity_installer_tls import trusted

CASES = {
    "I01": "Check, cancel and resume a download, refuse noninteractive installation and dismiss",
    "I02": "Deny unknown sources, grant permission and cancel the OS confirmation",
    "I03": "Protect a locked or unfocused installation through activity recreation and cancellation",
    "I04": "Recover the original staged session after process loss before commit",
    "I05": "Lose the requesting client and retry a pending confirmation without a duplicate session",
    "I06": "Recover the original handoff after owner loss and verify installed bytes",
    "I07": "Install from the GUI with saved settings and an explicit OFF intent",
    "I08": "Replace a connected app and verify active VPN traffic recovery",
    "I09": "Upgrade twice across the terminal receipt retention limit",
    "I10": "Reject wrong APK signer and package identity",
    "I11": "Reject non-increasing and mismatched build versions",
    "I12": "Reject unreadable APK metadata and mismatched file checksum",
}


DEPLOYMENTS = {
    case: ("prior" if case == "I09" else "base", "target" if case in {"I06", "I07", "I08", "I09"} else "base")
    for case in CASES
}


def idle_guest(d: Device):
    """Independently check an assigned guest before replacing its package or retiring it."""
    from scripts.android_parity_installer_proxy import rows
    from scripts.android_parity_reset import os_idle

    d.verify_identity()
    require(d.shell("am", "get-current-user") == "0" and not rows(d), "User or global proxy changed")
    require(not d.adb_run("reverse", "--list").stdout.strip() and
            not d.adb_run("forward", "--list").stdout.strip(), "Pending transport aliases")
    require(not d.shell("pm", "list", "packages", "org.vpncontrol.parity.") and
            not d.shell("pm", "list", "instrumentation", PACKAGE), "Unretired test APK")
    require(not sessions(d), "Pending OS installation")
    os_idle(d.shell("ip", "link"), d.shell("dumpsys", "activity", "services", PACKAGE))
    # Any confirmation on this disposable guest, including hidden ones, blocks reset.
    none = str(uuid.UUID(int=0))
    require(confirmation_task(d.shell("dumpsys", "activity", "activities"), none) is None,
            "An installer activity remains")
    verify_callbacks(d.shell(*callback_query(none)), pending=False)


def provision(case: str, d: Device, *, previous: dict | None) -> dict:
    """Provision a clean installer case in a separate evidence directory, after prior validation."""
    from scripts.android_parity_reset import quiescent

    require(case in DEPLOYMENTS, "Unknown installer case")
    identity = d.verify_identity()
    family = {k: apk(d, path) for k, path in (("prior", d.prior_apk), ("base", d.base_apk), ("target", d.apk))}
    qualify(family["prior"], family["base"])
    qualify(family["base"], family["target"])
    source = family[DEPLOYMENTS[case][0]]
    idle_guest(d)
    if previous is not None:
        require(previous["stage"] == "complete" and previous["case"] in DEPLOYMENTS and
                identity == previous["device"], "Unconfirmed previous deployment")
        expected = family[DEPLOYMENTS[previous["case"]][1]]
        before = quiescent(d, apk=expected.path)
        require(before["installed"] == previous["installed"] and before["deployment"] == identity and
                before["controllerId"] == previous["controller"] and before["receipt"] == previous["terminal"],
                "Previous installer owner or receipt changed")
        marker = checked(d, "settings", "show")
        require(marker["controllerId"] == before["controllerId"] and
                marker["configurationRevision"] == before["configurationRevision"] and
                marker["data"]["validation.retry-count"] == 3 and d.verify_identity() == identity and
                installed_sha(d) == expected.digest, "Previous application or committed setting changed")
        write_once(d.root / "uninstall-intent.json", dict(before=before, case=case))
        require(d.adb_run("uninstall", PACKAGE).stdout.strip() == b"Success", "Unknown uninstall outcome")
    require(d.verify_identity() == identity and not d.shell("pm", "list", "packages", PACKAGE),
            "Installer package is not absent")
    write_once(d.root / "install-intent.json", dict(case=case, source=source.identity(), device=identity))
    require(d.adb_run("install", str(source.path)).stdout.strip().endswith(b"Success"), "Unknown install outcome")
    installed = d.verify_apk(source.path)
    status = checked(d, "status")
    require(status["configurationRevision"] == 0 and status["data"]["runtimeObservation"] == "stopped" and
            status["data"]["runtimeRunning"] is False and
            (previous is None or status["controllerId"] != previous["controller"]) and
            not can_install(d) and settled(d) is None and d.verify_identity() == identity,
            "New installer owner not clean")
    write_once(d.root / "installed.json", installed)
    return installed


def _check(d, peer):
    result = checked(d, "updates", "check")
    status = result["data"]
    require(status.get("checked") is True and status.get("available") is True and
            status.get("compatible") is True and status.get("availableVersion") == peer.target.version and
            peer.served("manifest") == 1, "The intended signed release was not selected")
    record(d, "checked", controller=result["controllerId"], operation=result["operationId"],
           version=peer.target.version)


def _ready(d, peer, operation=None):
    result = checked(d, "updates", "download") if operation is None else checked(d, "operations", "wait", operation)
    require(operation is None or result["operationId"] == operation, "Download operation changed")
    status = result["data"]
    require(status.get("phase") == "ready" and status.get("availableVersion") == peer.target.version and
            status.get("downloadedBytes") == status.get("totalBytes") == peer.target.path.stat().st_size and
            peer.served("apk") == 1, "The complete selected APK was not verified")
    readback = current(d)
    require(all(readback[key] == value for key, value in status.items()), "Download status was not retained")
    record(d, "downloaded", operation=result["operationId"], bytes=status["downloadedBytes"])


def _dismiss(d):
    checked(d, "updates", "dismiss")
    state = current(d)
    require(state["phase"] == "idle" and state["checked"] is False and state["availableVersion"] is None,
            "Dismissal retained a prepared update")


def _noninteractive(d, peer):
    with peer.hold_download():
        download = checked(d, "--async", "updates", "download", code="ACCEPTED")
        pending = current(d)
        require(pending["phase"] == "downloading" and pending["totalBytes"] == peer.target.path.stat().st_size,
                "Expected a cancellable download")
        checked(d, "updates", "cancel")
        _op(d, download["operationId"], "CANCELLED", 130)
    _ready(d, peer)
    before = focused_dialog_state(d)
    checked(d, "updates", "install", code="INTERACTION_REQUIRED", expect=1)
    after = focused_dialog_state(d)
    require(before == after and not sessions(d) and current(d)["installReceipt"] is None,
            "Noninteractive installation created a dialog or a session")
    _dismiss(d)
    return record(d, "refused", cancelled=download["operationId"], foreground=after)


def _reject(d, certs, source, target, reason, payload=None, corrupt=False):
    with serve(d, certs, source, target, payload=payload, corrupt=corrupt) as peer:
        _check(d, peer)
        failure = checked(d, "updates", "download", code="RUNTIME_FAILED", expect=1)
        status = failure["data"]
        require(peer.served("apk") == 1 and status.get("phase") == "failed" and
                status.get("verificationFailure") == reason, "APK verification reason did not match")
        persisted = current(d)
        require(persisted.get("verificationFailure") == reason and persisted["installReceipt"] is None and
                not sessions(d) and installed_sha(d) == source.digest, "A rejected APK changed installation state")
        _dismiss(d)
    return record(d, "rejected", operation=failure["operationId"], reason=reason)


def _negatives(case, d, certs, source, target):
    results = []
    if case == "I10":
        for wrong_package in (False, True):
            with tempfile.TemporaryDirectory(prefix="android-identity-") as scratch:
                bad = negative_package(d, target, Path(scratch), wrong_package=wrong_package)
                reason = "PACKAGE_ID_MISMATCH" if wrong_package else "SIGNER_MISMATCH"
                results.append(_reject(d, certs, source, target, reason, payload=bad.path))
    elif case == "I11":
        with serve(d, certs, source, source) as peer:
            check = checked(d, "updates", "check")
            require(check["data"]["available"] is False and check["data"]["phase"] == "up_to_date" and
                    peer.served("manifest") == 1, "Current build advertised an update")
            checked(d, "updates", "download", code="NOT_FOUND", expect=1)
            require(peer.served("apk") == 0 and not sessions(d), "Current APK was downloaded for installation")
            _dismiss(d)
            results.append(record(d, "not-newer", operation=check["operationId"]))
        results.append(_reject(d, certs, source, target, "MANIFEST_VERSION_MISMATCH", payload=source.path))
    else:
        with tempfile.TemporaryDirectory(prefix="android-damaged-") as scratch:
            damaged = Path(scratch) / "no-manifest.apk"
            with zipfile.ZipFile(damaged, "x") as archive:
                archive.writestr("lib/x86_64/libfixture.so", b"no AndroidManifest.xml")
            results.append(_reject(d, certs, source, target, "ARCHIVE_METADATA_UNAVAILABLE", payload=damaged))
        results.append(_reject(d, certs, source, target, "CHECKSUM_MISMATCH", corrupt=True))
    return results


def _request(d, operation, target, *, preexisting=None):
    if not can_install(d):
        _permission(d, grant=True)
    identity = handoff(d, operation, target)
    if preexisting is not None:
        require((identity["receiptId"], identity["sessionId"]) == preexisting, "A retry created another session")
    return identity


def _at_home(d):
    # A hidden permission task remains in WindowManager's list until it is
    # finished. Require positive launcher focus and its visible UI instead.
    home = d.shell("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN",
                   "-c", "android.intent.category.HOME").splitlines()[-1].partition("/")[0]
    require(re.fullmatch(r"[a-zA-Z0-9_.]+", home), "No HOME activity")
    focus = [line.strip() for line in d.shell("dumpsys", "window").splitlines()
             if line.strip().startswith("mCurrentFocus=")]
    if len(focus) != 1 or f" u0 {home}/" not in focus[0]:
        return False
    visible = {node.get("package") for node in d.screen().iter("node")}
    return home in visible and visible <= {home, "com.android.systemui"}


def _lifecycle(d, source, target):
    with locked(d):
        operation = start(d)
        receipt = current(d)["installReceipt"]
        pair = receipt_key(receipt)
        require(receipt["installPhase"] == "staged" and sessions(d) == {pair[1]} and not can_install(d),
                "Locked installer crossed the permission boundary")
        d.screenshot()
    d.wait(lambda: any(node.get("package") == "com.android.settings" and
                       node.get("text") == "Allow from this source" for node in d.screen().iter("node")))
    d.shell("input", "keyevent", "KEYCODE_HOME")
    d.wait(lambda: _at_home(d))
    d.screenshot()
    require(current(d)["installReceipt"] == receipt and
            sessions(d) == {pair[1]}, "Backgrounded installation changed its session")
    record(d, "unfocused", operation=operation, receipt=receipt)
    checked(d, "operations", "cancel", operation)
    _op(d, operation, "CANCELLED", 130)
    require(current(d)["installReceipt"] is None and not sessions(d), "Cancelled staging survived")
    identity = _request(d, start(d), target)
    recreate_confirmation(d, identity)
    return confirm(d, identity, accept=False, expected=source)


def _recover(d, case, source, target):
    if case == "I02":
        require(not can_install(d), "Permission must initially be denied")
        denied = start(d)
        _permission(d, grant=False)
        _op(d, denied, "PERMISSION_DENIED", 1)
        require(current(d)["installReceipt"] is None and not sessions(d), "Denied session survived")
        record(d, "denied", operation=denied)
        identity = _request(d, start(d), target)
    elif case == "I03":
        return _lifecycle(d, source, target)
    elif case == "I04":
        operation = start(d)
        d.wait(lambda: current(d)["installReceipt"]["installPhase"] == "staged")
        d.screenshot()
        pair = lose_owner(d, "staged")
        record(d, "independently-resuming", original=operation)
        identity = _request(d, start(d), target, preexisting=pair)
    else:
        if case == "I05":
            operation, pair = lost_client(d)
            pending = _request(d, operation, target, preexisting=pair)
        else:
            pending = _request(d, start(d), target)

        def task():
            return confirmation_task(d.shell("dumpsys", "activity", "activities"), pending["receiptId"])

        original = task()
        require(original, "Missing original confirmation")
        if case == "I05":
            d.shell("input", "keyevent", "KEYCODE_HOME")
        else:
            pair = lose_owner(d, "handed_off")
        retained = task()
        require(retained is None or retained == original, "Original confirmation was replaced")
        record(d, "independently-resuming", original=pending, task=original, retained=retained)
        identity = _request(d, start(d), target, preexisting=pair)
        resumed = task()
        require(resumed, "No confirmation after retry")
        if retained and retained != resumed:
            verify_trim(d.shell("sh", "-c", TRIM_EVENTS), retained, resumed)
        result = confirm(d, identity, accept=case == "I06", expected=target if case == "I06" else source)
        require(task() is None, "A stale OS confirmation survived the terminal installer receipt")
        return result
    return confirm(d, identity, accept=False, expected=source)


def _obtain(d, certs, source, target):
    with serve(d, certs, source, target) as peer:
        _check(d, peer)
        _ready(d, peer)


def _cancelled_upgrade(d, source, target, number, receipts, identifiers):
    from scripts.android_installer_lifecycle import handoff_identity, reconciled_terminal

    record(d, "retention-intent", ordinal=number)
    dispatch = checked(d, "--interactive", "updates", "install")
    identity = handoff_identity({"exit": 0, "response": dispatch}, dispatch["operationId"],
                                target.version, target.digest)
    require(identity["sessionId"] not in identifiers and identity["receiptId"] not in receipts,
            "An installation reused an old identity")
    verify_handoff(d, identity, target)
    identifiers.add(identity["sessionId"])
    receipts.add(identity["receiptId"])
    label = _button(d, accept=False)
    d.screenshot()
    record(d, "retention-handoff", ordinal=number, identity=identity)
    query = callback_query(identity["receiptId"])
    verify_callbacks(d.shell(*query), pending=True)
    d.tap(label)

    def terminal():
        status = checked(d, "updates", "status")
        receipt = status["data"]["installReceipt"]
        require(receipt_key(receipt) == (identity["receiptId"], identity["sessionId"]) and
                receipt["installPhase"] in ("handed_off", "cancelled"),
                "Cancellation outcome unavailable for the active session")
        if reconciled_terminal({"exit": 0, "response": status}, identity, "cancelled"):
            return receipt
        return None

    receipt = d.wait(terminal, timeout=60, interval=1)
    require(not sessions(d) and installed_sha(d) == source.digest,
            "Cancelled update retained an active session or replaced the app")
    record(d, "retention-cancelled", ordinal=number, terminal=receipt)
    verify_callbacks(d.shell(*query), pending=False)
    return receipt


def _retention(d, source, target):
    """Cross both the 32 cleaned-terminal and the 40 total-receipt limits on device."""
    cycles = []
    receipts, identifiers = set(), set()
    for number in range(1, 42):
        cycles.append(_cancelled_upgrade(d, source, target, number, receipts, identifiers))
    return cycles


def _upgrade_twice(d, certs, prior, base, target):
    def upgrade(artifact):
        identity = _request(d, start(d), artifact)
        query = callback_query(identity["receiptId"])
        verify_callbacks(d.shell(*query), pending=True)
        outcome = confirm(d, identity, accept=True, expected=artifact)
        verify_callbacks(d.shell(*query), pending=False)
        return outcome

    _obtain(d, certs, prior, base)
    first = upgrade(base)
    require(settled(d) == first["terminal"], "First upgrade did not settle")
    _obtain(d, certs, base, target)
    cycles = _retention(d, base, target)
    second = upgrade(target)
    require(receipt_key(second["terminal"]) != receipt_key(first["terminal"]), "A replacement reused a receipt")
    return {"first": first, "cycles": cycles, "second": second}


def _active(d, certs, source, target):
    from scripts.android_parity_runtime import connected

    with connected(d) as probe:
        samples = [probe()]
        with serve(d, certs, source, target) as peer:
            _check(d, peer)
            samples.append(probe())
            with peer.hold_download():
                request = checked(d, "--async", "updates", "download", code="ACCEPTED")
                require(current(d)["phase"] == "downloading", "Active download did not start")
                samples.append(probe())
            _ready(d, peer, operation=request["operationId"])
        samples.append(probe())
        identity = _request(d, start(d), target)
        samples.append(probe())
        require(all(len({sample[field] for sample in samples}) == 1
                    for field in ("controllerId", "runtimeId", "activeLocationId")),
                "Update preparation interrupted the active VPN")
        record(d, "connected-before-confirmation", samples=samples)
        outcome = confirm(d, identity, accept=True, expected=target)
        after = probe()
        # Location selectors are owner-scoped. Identify the actual path by
        # independent, fresh probe nonces and their authenticated SOCKS peer.
        require(samples[0]["controllerId"] != after["controllerId"] and
                samples[0]["runtimeId"] != after["runtimeId"] and
                all(item["sample"]["body"].startswith("A ") for item in [*samples, after]),
                "The replacement did not restore the active location")
    return {"beforeAndDuring": samples, "after": after, "installation": outcome}


def _off(d, certs, source, target):
    """Retain the configured profile through an explicit disconnect and a GUI upgrade."""
    from scripts.android_parity_runtime import Runtime
    from scripts.android_parity_runtime_peers import Peers
    from scripts.android_parity_runtime_probe import installed

    with installed(d) as observe, Peers(d.root) as peers:
        runtime = Runtime(d, observe, peers)
        runtime.prepare()
        runtime.seed(names=("A",))
        runtime.start("vpn")
        active = runtime.traffic("vpn", "A")
        runtime.off()
        disconnected = runtime.samples[-1]
        with serve(d, certs, source, target) as peer:
            operation = gui_start(d)
            require(peer.served("manifest") == peer.served("apk") == 1, "GUI bypassed the update fixture")
        outcome = confirm(d, _request(d, operation, target), accept=True, expected=target)
        require(runtime.status()["selectedLocationId"], "Update discarded the disconnected selection")
        direct = runtime.traffic(None, "direct")
        d.launch()
        d.tap("Additional settings")
        runtime.ui("Update", "Current version: " + target.version)
        d.shell("input", "keyevent", "KEYCODE_BACK")
        runtime.call("locations", "delete", runtime.saved("A"))
        require(not runtime.call("locations", "list")["data"]["locations"], "Installer profile remains")
        write_once(d.root / "off-runtime.json", runtime.finish())
    return dict(installation=outcome, active=active, off=disconnected, after=direct)


def _exercise(case, d, certs, prior, base, target):
    if case == "I09":
        return _upgrade_twice(d, certs, prior, base, target)
    if case in ("I10", "I11", "I12"):
        return _negatives(case, d, certs, base, target)
    if case == "I01":
        with serve(d, certs, base, target) as peer:
            _check(d, peer)
            return _noninteractive(d, peer)
    if case == "I07":
        return _off(d, certs, base, target)
    if case == "I08":
        return _active(d, certs, base, target)
    _obtain(d, certs, base, target)
    return _recover(d, case, base, target)


def run(case: str, d: Device) -> dict:
    """Operate the enrolled installer emulator serially. Each deployment starts stopped."""
    require(case in CASES, "Unknown installer case")
    prior, base, target = (apk(d, path) for path in (d.prior_apk, d.base_apk, d.apk))
    qualify(prior, base)
    qualify(base, target)
    artifacts = {"prior": prior, "base": base, "target": target}
    source, expected = (artifacts[name] for name in DEPLOYMENTS[case])
    verify_deployment(d, source)
    with trusted(d, update=True) as certs:
        checked(d, "settings", "set", "validation.retry-count", "3")
        result = _exercise(case, d, certs, prior, base, target)
        terminal = settled(d)
    d.stop_app()
    cold = checked(d, "settings", "show")
    require(cold["data"]["validation.retry-count"] == 3, "Saved setting was lost on cold reopening")
    require(settled(d) == terminal, "Cold owner did not retain the final installer receipt")
    installed = d.verify_apk(expected.path)
    return record(d, "complete", case=case, source=source.identity(), installed=installed,
                  terminal=terminal, observations=result, controller=cold["controllerId"], device=d.verify_identity())


def validate(case: str, measurements: dict, *, api: int, artifacts: dict, evidence: Path, frozen=None) -> None:
    from scripts.android_parity_installer_evidence import validate as validate_evidence
    validate_evidence(case, measurements, api=api, artifacts=artifacts, evidence=evidence, frozen=frozen)
