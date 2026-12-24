"""Check raw installer observations independently of the driver's reported outcome."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex
import xml.etree.ElementTree as ET

from scripts.android_fixture_preflight import require_terminal_operation_history
from scripts.android_installer_lifecycle import handoff_identity, reconciled_terminal
from scripts.android_parity import PACKAGE, raw_commands, require
from scripts.android_parity_installer_proxy import _binder, _expected
from scripts.android_parity_installer_tls import verified_adbd
from scripts.android_parity_installer_session import (
    _INSTALLERS, activity_identity, callback_query, confirmation_task, handoff_matches, receipt_key, session_ids,
    session_inventory, TRIM_EVENTS, validated_receipt, verify_callbacks, verify_trim,
)


def _read(path):
    require(path.is_file() and not path.is_symlink(), "Missing or linked installer evidence")
    return json.loads(path.read_bytes())


@dataclass
class Command:
    directory: Path
    argv: list[str]
    code: int
    started: int
    ended: int

    @property
    def raw(self):
        return (self.directory / "stdout").read_bytes()

    @property
    def response(self):
        return json.loads(self.raw)

    def inventory(self):
        if self.argv[3] not in ("pull", "shell"):
            return None
        return session_inventory(dict(path=self.directory, argv=self.argv, returncode=self.code,
                                      stdout=self.raw, stderr=(self.directory / "stderr").read_bytes()))


def _commands(evidence):
    for job in verified_adbd(raw_commands(evidence), lease=_read(evidence / "deployment.json")["lease"]):
        yield Command(job["path"], job["argv"], job["returncode"], job["startedNs"], job["endedNs"])


def _raw(evidence, device):
    public, adb, offline = [], [], []
    privileged = False
    for item in _commands(evidence):
        name = Path(item.argv[0]).name
        if name == "vpn-control":
            require(not privileged and item.argv[1:5] == ["--android", "--serial", device["serial"], "--json"],
                    "Installer CLI endpoint changed")
            result = item.response
            code = result.get("code")
            require(result.get("schemaVersion") == 1 and result.get("requestId") and
                    result.get("ok") is (code in ("OK", "ACCEPTED")), "Invalid installer response")
            if code in ("UNAVAILABLE", "OUTCOME_UNKNOWN", "TIMEOUT"):
                require(item.argv[5:] == ["updates", "status"] and not result.get("operationId"),
                        "Unreconciled installer command")
            else:
                require(result.get("controllerId") and result.get("final") is (code != "ACCEPTED") and
                        item.code == (0 if result["ok"] else 130 if code == "CANCELLED" else 1),
                        "Installer exit and result disagree")
            public.append((item, result))
        elif name == "adb":
            require(item.argv[1:3] == ["-s", device["serial"]], "Installer used another ADB target")
            args = item.argv[3:]
            if args == ["root"]:
                require(not privileged, "Unexpected privileged shell entry")
                privileged = True
            elif args == ["unroot"]:
                require(privileged, "Unexpected privileged shell exit")
                privileged = False
            elif privileged:
                require(args[0] in ("shell", "push", "wait-for-device") and
                        PACKAGE not in " ".join(args), "Privileged operation outside fixture setup")
            elif args in (["shell", "-T", "id -u"], ["shell", "id", "-u"]):
                require(item.raw.strip() == b"2000", "Unexpected shell UID outside fixture setup")
            adb.append(item)
        else:
            offline.append(item)
    require(public and adb and not privileged, "Incomplete installer command history")
    return public, adb, offline


def _fixtures(case, device, artifacts, evidence, adb):
    tls, = evidence.glob("tls-*")
    opening = _read(tls / "setup-intent.json")
    for phase in ("mount-intent", "public-shell", "unmount-intent", "trust-removed"):
        step = _read(tls / f"{phase}.json")
        require(all(step[key] == value for key, value in opening.items()), "Installer CA changed")
    require(opening["api"] == device["api"] and opening["boot"] == device["bootId"] and
            opening["serial"] == device["serial"] and step["uid"] == 2000 and
            not (tls / "retained-unknown.json").exists(), "Installer CA was not removed")
    require(sum(cmd.argv[3:] == ["root"] for cmd in adb) == 2 and
            any(cmd.argv[-1] == f"rm -r {opening['staging']}" and cmd.code == 0 for cmd in adb),
            "Missing isolated CA cleanup")
    folders = list(evidence.glob("https-*"))
    require(len(folders) == (2 if case in ("I09", "I10", "I11", "I12") else 1),
            "Unexpected update server count")
    manifests, sizes = [], {}
    observed = [cmd for cmd in adb if " app_process /system/bin ProxyProbe " in cmd.argv[-1]]
    require(len(observed) == 5 * len(folders), "Proxy readback count changed")
    for folder in folders:
        intent = _read(folder / "proxy-intent.json")
        port = intent["hostPort"]
        require(intent["devicePort"] == port and intent["serial"] == device["serial"] and
                intent["bootId"] == device["bootId"] and intent["baseline"] == {},
                "Wrong installer reverse binding")
        for phase, field, value in (("owned", "owned", _expected(port)),
                                    ("restore-intent", "owned", _expected(port)), ("removed", "restored", {})):
            saved = _read(folder / f"proxy-{phase}.json")
            require(saved[field] == value and all(saved[key] == intent[key] for key in intent if key != "baseline"),
                    "Unreconciled proxy settings")
        require(any(cmd.argv[3:] == ["reverse", "--no-rebind", f"tcp:{port}", f"tcp:{port}"] and cmd.code == 0
                    for cmd in adb) and any(cmd.argv[3:] == ["reverse", "--remove", f"tcp:{port}"] and cmd.code == 0
                                           for cmd in adb), "Missing paired reverse actions")
        push, = [cmd for cmd in adb if cmd.argv[3:5] == ["push", str(folder / "probe/classes.dex")]]
        binder = [cmd for cmd in observed if f"CLASSPATH={push.argv[-1]} " in cmd.argv[-1]]
        for cmd, expected in zip(binder, (0, port, port, 0, 0), strict=True):
            _binder(cmd.response, cmd.argv[-1].split()[-1], expected, device["api"])
        require(any(cmd.argv[-1] == f"rm {push.argv[-1]}" and cmd.code == 0 for cmd in adb),
                "Proxy probe cleanup was not verified")
        server = _read(folder / "listening.json")
        closed = _read(folder / "closed.json")
        prepared = _read(folder / "ready.json")
        launch = _read(folder / "launch.json")
        require(server["port"] == launch["port"] == prepared["port"] == port and
                launch["pid"] == closed["pid"] == server["pid"] and type(closed["exit"]) is int,
                "Update peer not accounted for")
        manifest = prepared["manifest"]
        asset, = manifest["assets"]
        rows = [json.loads(line) for line in (folder / "requests.log").read_text().splitlines()]
        req = [row.get("served") for row in rows]
        require(req.count("manifest") == 1 and req.count("apk") ==
                (0 if case == "I11" and manifest["buildNumber"] == artifacts["base"]["versionCode"] else 1),
                "Update transfer was not served")
        require(asset["platform"] == "android" and asset["architecture"] == "x86_64" and
                asset["sha256"] == server["manifestSha256"], "Update manifest changed")
        if "apk" in req:
            require(rows[req.index("apk")]["bytes"] == asset["sizeBytes"] > 0, "Incomplete payload")
            sizes[asset["sha256"]] = asset["sizeBytes"]
        manifests.append((manifest["buildNumber"], asset["sha256"], server["payloadSha256"]))
    return manifests, sizes


def _signed_apk(filename, artifact, offline):
    """Bind aapt and signer observations to the same path, including ephemeral negative APKs."""
    header = (f"package: name='{artifact['package']}' versionCode='{artifact['versionCode']}' "
              f"versionName='{artifact['version']}'")
    paths = set()
    for cmd in offline:
        if (Path(cmd.argv[0]).name == "aapt" and cmd.argv[1:3] == ["dump", "badging"] and
                Path(cmd.argv[-1]).name == filename and cmd.code == 0):
            data = cmd.raw.decode()
            if data.startswith(header):
                require("application-debuggable" not in data and
                        re.findall(r"(?m)^native-code: (.*)$", data) == ["'x86_64'"], "Unexpected APK build")
                paths.add(cmd.argv[-1])
    require(len(paths) == 1, "Missing or ambiguous package identity")
    certs = [cmd for cmd in offline if Path(cmd.argv[0]).name == "apksigner" and
             cmd.argv[1:] == ["verify", "--print-certs", next(iter(paths))]]
    require(certs and all(cmd.code == 0 and re.findall(
        r"(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$", cmd.raw.decode()) ==
        [artifact["signerSha256"]] for cmd in certs), "Missing or inconsistent APK signature verification")


def _installation(artifacts, installed, adb):
    actual = {key: installed[key] for key in artifacts}
    require(actual == artifacts and installed["installedSha256"] == artifacts["sha256"] and
            artifacts["package"] == PACKAGE, "Reported installed APK changed")
    path = installed["path"]
    require(any(cmd.argv[-1] == f"pm path {PACKAGE}" and cmd.raw.decode().strip() == "package:" + path
                for cmd in adb), "Missing PackageManager path")
    require(any(cmd.argv[-1].startswith("sha256sum ") and
                cmd.raw.decode().split() == [artifacts["sha256"], path] for cmd in adb),
            "Missing independent installed APK digest")
    package = [cmd.raw.decode() for cmd in adb if cmd.argv[-1] == f"dumpsys package {PACKAGE}"][-1]
    require(f"versionCode={artifacts['versionCode']} " in package and
            f"versionName={artifacts['version']}\n" in package and
            "primaryCpuAbi=x86_64" in package and "DEBUGGABLE" not in package, "Installed identity unproven")


def _replacement(action, terminal, public, adb):
    """An intermediate upgrade needs its own process, controller and installed-byte proof."""
    start, end = action["timeNs"], terminal["timeNs"]
    pids = [(c, c.raw.decode().strip()) for c in adb
            if c.code == 0 and c.argv[-1] == f"pidof {PACKAGE}" and c.ended < end]
    require(len(pids) >= 2 and pids[-2][0].ended < start < pids[-1][0].started and
            pids[-2][1] == action["oldPid"] != terminal["newPid"] == pids[-1][1] and
            all(pid.isdecimal() for _, pid in pids[-2:]), "Missing replacement PID observations")
    old, new = pids[-2][0], pids[-1][0]
    settings = [(c, r) for c, r in public if c.argv[5:] == ["settings", "show"] and
                old.ended < c.started < c.ended < end and r["code"] == "OK"]
    require(len(settings) == 2 and settings[0][0].ended < start and new.ended < settings[1][0].started and
            settings[0][1]["controllerId"] == action["controllerId"] != terminal["newController"] ==
            settings[1][1]["controllerId"] and settings[0][1]["data"]["validation.retry-count"] == 3 and
            settings[0][1]["data"] == settings[1][1]["data"], "Missing or changed settings across replacement")
    receipts = [c for c, r in public if c.argv[5:] == ["updates", "status"] and r["code"] == "OK" and
                r["controllerId"] == terminal["newController"] and r["data"]["installReceipt"] == terminal["terminal"]]
    require(any(start < c.started < c.ended < new.started for c in receipts) and
            any(settings[1][0].ended < c.started < c.ended < end for c in receipts),
            "Missing original or repeated receipt read from the replacement owner")
    paths = [c.raw.decode().strip().removeprefix("package:") for c in adb
             if c.argv[-1] == f"pm path {PACKAGE}" and c.code == 0 and start < c.started < c.ended < end]
    require(paths and len(set(paths)) == 1 and paths[0].startswith("/data/app/") and any(
        c.argv[-1] == shlex.join(["sha256sum", paths[0]]) and c.code == 0 and start < c.started < c.ended < end and
        c.raw.decode().split() == [terminal["installed"]["sha256"], paths[0]] for c in adb),
        "No independent installed-byte check during replacement")


def _receipts(events, public, adb, api, artifacts, sizes):
    active = {}
    for cmd in adb:
        inventory = cmd.inventory()
        if inventory is None:
            continue
        live = session_ids(inventory, api)
        require(len(live) <= 1, "More than one installer session")
        if live:
            active.setdefault(next(iter(live)), []).append((cmd, inventory))
    dispatches = [row for row in events if row["stage"] in ("handoff", "retention-handoff")]
    identities = [row if row["stage"] == "handoff" else row["identity"] for row in dispatches]
    terminals = {}
    for row in events:
        if row["stage"] in ("confirmed", "retention-cancelled"):
            receipt = row["terminal"]
            key = receipt_key(receipt)
            require(key not in terminals, "Multiple terminal receipts for a single installation")
            terminals[key] = row
    latest = {(item["receiptId"], item["sessionId"]): item for item in identities}
    require(set(latest) == set(terminals), "Unreconciled installer handoff")
    operations = set()
    for item, dispatch in zip(identities, dispatches, strict=True):
        rid, sid = item["receiptId"], item["sessionId"]
        op = item["operationId"]
        target, = [v for v in artifacts.values() if v["sha256"] == item["targetSha256"]]
        require(op not in operations and target["version"] == item["version"], "Reused installer operation")
        operations.add(op)
        matching = [(cmd, result) for cmd, result in public if result.get("operationId") == op and
                    (result.get("data") or {}).get("installerStarted") is True]
        require(matching, "Missing historical installer handoff")
        for cmd, result in matching:
            handoff = handoff_identity({"exit": cmd.code, "response": result}, op, target["version"],
                                       target["sha256"], item["controllerId"])
            require(all(item[key] == value for key, value in handoff.items()) and
                    "INSTALLER_STARTED_NOT_INSTALLED" in result["warnings"], "Installer handoff changed")
        require(any(matching[0][0].ended < cmd.started and cmd.ended < dispatch["timeNs"] and
                    handoff_matches(raw, api, item, sizes[target["sha256"]])
                    for cmd, raw in active.get(sid, [])), "No OS corroboration of this handoff")
        terminal = terminals[rid, sid]
        outcome = terminal["terminal"]["installPhase"]
        require(outcome in {"cancelled", "installed"} and any(
            cmd.argv[5:] == ["updates", "status"] and cmd.ended > matching[0][0].ended and
            reconciled_terminal({"exit": cmd.code, "response": result}, item, outcome)
            for cmd, result in public), "Missing independent terminal readback")
        if outcome == "installed" and latest[rid, sid] is item:
            action, = [x for x in events if x["stage"] == "confirmation-intent" and
                       x["receiptId"] == rid and x["sessionId"] == sid]
            require(terminal["installed"] == target and terminal["identity"] == handoff and
                    all(action[key] == value for key, value in handoff.items()),
                    "Replacement action differs from the original dispatch")
            _replacement(action, terminal, public, adb)
    return identities, terminals


def _recovery(case, events, public, adb, evidence):
    def stage(label):
        row, = [event for event in events if event["stage"] == label]
        return row

    if case == "I05":
        launch, = [x for x in events if x["stage"] == "launch-intent" and x["origin"] == "disconnect"]
        child, loss, closed = map(stage, ("client-started", "client-loss-intent", "client-closed"))
        argv = public[0][0].argv[:5] + ["--timeout-seconds", "180", "--interactive", "updates", "install"]
        require(launch["argv"] == argv and child["pid"] > 1 and closed["exit"] in (-15, 143) and
                launch["timeNs"] < child["timeNs"] < loss["timeNs"] < closed["timeNs"] and
                all(p.is_file() and not p.is_symlink() and p.stat().st_nlink == 1
                    for p in (evidence / "client.stdout", evidence / "client.stderr")) and
                not (evidence / "client.stdout").read_bytes().strip(), "Incomplete lost-client streams")
        owner = next(x["controllerId"] for x in events if x["stage"] == "handoff")
        require(any(row["id"] == loss["operation"] and row["operation"] == "updates.install" and
                    row["controllerId"] == owner and row["requestId"] and row["cancellable"] is True and
                    row["final"] is False for c, r in public if c.argv[5:] == ["operations", "list"] and
                    child["timeNs"] < c.started < c.ended < loss["timeNs"] and r["controllerId"] == owner
                    for row in r["data"]["operations"]), "Missing live operation before client loss")
        reads = [c for c, r in public if c.argv[5:] == ["updates", "status"] and r["controllerId"] == owner and
                 r["data"]["installReceipt"] == loss["receipt"]]
        require(loss["receipt"]["installPhase"] == "staged" and
                any(child["timeNs"] < c.started < c.ended < loss["timeNs"] for c in reads) and
                any(c.started > closed["timeNs"] for c in reads), "Missing staging proof across client loss")
    elif case in ("I04", "I06"):
        loss, restored = stage("owner-loss-intent"), stage("recovered")
        start, end = loss["timeNs"], restored["timeNs"]
        stops = [c for c in adb if c.argv[-1] == f"am force-stop {PACKAGE}" and c.code == 0 and
                 start < c.started < c.ended < end]
        pids = [c for c in adb if c.argv[-1] == f"pidof {PACKAGE}" and c.ended < end]
        require(len(stops) == 1 and len(pids) >= 3 and pids[-3].ended < start and
                pids[-3].raw.decode().strip() == loss["pid"] and stops[0].ended < pids[-2].started and
                pids[-2].code == 1 and not pids[-2].raw.strip() and pids[-1].code == 0 and
                pids[-1].raw.strip().isdigit() and pids[-1].raw.decode().strip() != loss["pid"],
                "No process loss and recovery at the claimed boundary")
        require(any(c.argv[5:] == ["updates", "status"] and pids[-2].ended < c.started < c.ended < end and
                    r["controllerId"] == restored["controller"] and r["data"]["installReceipt"] == loss["receipt"]
                    for c, r in public), "No original session under the recovered owner")


class _ProbeTrace:
    """Read the same ordinary-UID receipts as runtime cases across two APK generations."""
    def __init__(self, case, root, api, adb, offline):
        self.case, self.root, self.api = case, root, api
        self.commands, self.shell, self.screens = [], [], []
        for c in [*adb, *offline]:
            argv = c.argv
            if Path(argv[0]).name not in {"adb", "apksigner"}:
                continue
            row = dict(argv=argv, stdout=c.raw, returncode=c.code, startedNs=c.started, endedNs=c.ended)
            self.commands.append(row)
            if argv[3:5] == ["shell", "-T"]:
                words = shlex.split(argv[5]) if len(argv) == 6 else argv[5:]
                self.shell.append((words, row["stdout"].decode().strip(), row))
            if argv[3:] == ["exec-out", "screencap", "-p"]:
                self.screens.append(row)

    def texts(self, *action):
        return [text for words, text, _ in self.shell if words == list(action)]


def _connected_sequence(public, commands, original, restored):
    """Each probe must straddle the claimed update step on its original owner."""
    def calls(action, owner, code="OK"):
        return [(c, r) for c, r in public if c.argv[5:] == action and
                r.get("controllerId") == owner and r["code"] == code]

    before, checked, active, ready, visible, recovered, direct, cleanup = commands
    check, = calls(["updates", "check"], original)
    download, = calls(["--async", "updates", "download"], original, "ACCEPTED")
    wait, = calls(["operations", "wait", download[1]["operationId"]], original)
    install, = calls(["--interactive", "--async", "updates", "install"], original, "ACCEPTED")
    handoff, = calls(["operations", "status", install[1]["operationId"]], original)
    off, = calls(["off"], restored)
    require(before.ended < check[0].started < check[0].ended < checked.started and
            checked.ended < download[0].started < download[0].ended < active.started and
            any(download[0].ended < cmd.started < cmd.ended < active.started and
                value["data"]["phase"] == "downloading" for cmd, value in calls(["updates", "status"], original)) and
            active.ended < wait[0].started < wait[0].ended < ready.started and wait[1]["data"]["phase"] == "ready",
            "Missing traffic before, during or after the paused update download")
    require(ready.ended < install[0].started < install[0].ended < handoff[0].started and
            handoff[0].ended < visible.started < visible.ended < recovered.started and
            recovered.ended < off[0].started < off[0].ended < direct.started and
            any(direct.ended < c.started < c.ended < cleanup.started and not r["data"]["locations"]
                for c, r in calls(["locations", "list"], restored)),
            "Missing traffic at handoff, replacement, disconnect or cleanup")


def _network(case, evidence, api, target, observations, public, adb, offline, events, frozen):
    from scripts import android_parity_runtime_evidence as runtime

    trace = _ProbeTrace(case, evidence, api, adb, offline)
    report = _read(evidence / ("connected-runtime.json" if case == "I08" else "off-runtime.json"))
    observed = runtime._probes(trace, target, frozen)
    runtime._traffic(trace, report, observed)
    installation, = [row for row in events if row["stage"] == "confirmed"]
    require(observations["installation"] == installation, "Replacement or owner identity changed")
    original, restored = installation["identity"]["controllerId"], installation["newController"]
    connected = case == "I08"
    routes = ["vpn"] * 6 + ["direct"] * 2 if connected else ["vpn"] + ["direct"] * 3
    require([x["check"] for x in report["probes"]] == ["direct", "direct", *routes] and
            all(role == "included" for role, _, _ in observed[2:]), "Missing installer route measurement")
    by_start = {c.started: c for c in adb}
    commands = [by_start[row["startedNs"]] for _, _, row in observed[2:]]
    if connected:
        _connected_sequence(public, commands, original, restored)
        before, after = observations["beforeAndDuring"], observations["after"]
        require(len(before) == 5 and all(len({x[key] for x in before}) == 1
                for key in ("controllerId", "activeLocationId", "runtimeId")) and
                before[0]["controllerId"] == original and after["controllerId"] == restored and
                before[0]["runtimeId"] != after["runtimeId"] and commands[4].ended < installation["timeNs"] <
                commands[5].started, "No proof of connection continuity or replacement")
        samples = [*before, after]
    else:
        off, = [c for c, r in public if c.argv[5:] == ["off"] and r["code"] == "OK" and
                r["controllerId"] == original]
        require(commands[0].ended < off.started < off.ended < commands[1].started and
                commands[1].ended < installation["timeNs"] < commands[2].started,
                "Missing disconnect or replacement boundary")
        samples = [observations[key] for key in ("active", "off", "after")]

    for index, cmd in enumerate(commands):
        status = [r for c, r in public if c.argv[5:] == ["status"] and c.ended < cmd.started][-1]
        data = status["data"]
        active = routes[index] == "vpn"
        owner = original if cmd.started < installation["timeNs"] else restored
        require(status["controllerId"] == owner and data["runtimeRunning"] is active and
                data["runtimeObservation"] == ("running" if active else "stopped") and
                data["activeMode"] == ("vpn" if active else None), "Wrong owner or transport at probe time")
        if index >= len(samples):
            continue
        sample = samples[index]
        claimed = sample["sample"] if connected else sample
        require(data["selectedLocationId"] and claimed in (observed[index + 2][1], report["probes"][index + 2]),
                "Changed installer sample or missing saved selection")
        if connected:
            require(data["restartRequired"] is False and data["activeLocationId"] == data["selectedLocationId"] and
                    all(data[key] == sample[key] for key in ("activeLocationId", "runtimeId")),
                    "No matching runtime observation for authenticated traffic")


def _transfers(case, evidence, manifests, artifacts, public):
    reasons = {"I10": {"SIGNER_MISMATCH", "PACKAGE_ID_MISMATCH"}, "I11": {"MANIFEST_VERSION_MISMATCH"},
               "I12": {"ARCHIVE_METADATA_UNAVAILABLE", "CHECKSUM_MISMATCH"}}
    target, base = artifacts["target"], artifacts["base"]
    expected = [(target["versionCode"], target["sha256"], target["sha256"])]
    if case == "I09":
        expected.append((base["versionCode"], base["sha256"], base["sha256"]))
    elif case == "I10":
        payloads = [_read(evidence / (name + ".json")) for name in ("wrong-signer", "wrong-package")]
        require(payloads[0]["package"] == PACKAGE and payloads[1]["package"] != PACKAGE and
                all(p["signerSha256"] != target["signerSha256"] and p["versionCode"] == target["versionCode"]
                    for p in payloads), "Negative APK did not challenge identity verification")
        expected = [(target["versionCode"], p["sha256"], p["sha256"]) for p in payloads]
    elif case == "I11":
        expected = [(item["versionCode"], base["sha256"], base["sha256"]) for item in (base, target)]
        require(any(result["code"] == "NOT_FOUND" and cmd.argv[5:] == ["updates", "download"]
                    for cmd, result in public), "Current-build download was not refused")
    elif case == "I12":
        damaged, = [m for m in manifests if m[1] != target["sha256"]]
        changed, = [m for m in manifests if m[1] == target["sha256"]]
        require(changed[1] != changed[2] and damaged[1] == damaged[2], "Damage controls are not independent")
        expected = [(target["versionCode"], damaged[1], damaged[1]),
                    (target["versionCode"], target["sha256"], changed[2])]
    require(sorted(manifests) == sorted(expected), "Update payload identity changed")
    actual = {result["data"].get("verificationFailure") for cmd, result in public
              if cmd.argv[5:] == ["updates", "download"] and result["code"] == "RUNTIME_FAILED"}
    require(actual == reasons.get(case, set()), "Verification failures missing or different")


def _native(case, adb, terminals, identities):
    if not terminals:
        return
    root, screenshots = None, 0
    actions, grants, product = [], [], set()
    activities = []
    for cmd in adb:
        args = cmd.argv[3:]
        if args == ["exec-out", "screencap", "-p"]:
            require(cmd.code == 0 and cmd.raw.startswith(b"\x89PNG\r\n\x1a\n"), "Missing OS capture")
            screenshots += 1
        if args == ["exec-out", "uiautomator", "dump", "/dev/tty"]:
            xml = cmd.raw
            start, end = xml.find(b"<?xml"), xml.rfind(b"</hierarchy>")
            require(cmd.code == 0 and 0 <= start < end, "Missing native hierarchy")
            root = ET.fromstring(xml[start:end + len(b"</hierarchy>")])
        if args[-1] == "dumpsys activity top":
            active = activity_identity(cmd.raw.decode(), _INSTALLERS)
            if active and (not activities or active != activities[-1]):
                activities.append(active)
        if not args[-1].startswith("input tap "):
            continue
        require(cmd.code == 0 and root is not None, "Missing UI for native action")
        expected = tuple(map(int, args[-1].split()[2:]))
        labels = set()
        for node in root.iter("node"):
            bounds = re.findall(r"-?\d+", node.get("bounds", ""))
            if len(bounds) != 4 or node.get("enabled") != "true":
                continue
            left, top, right, bottom = map(int, bounds)
            if ((left + right) // 2, (top + bottom) // 2) == expected:
                labels.update((node.get("package"), node.get(key)) for key in ("text", "content-desc")
                              if node.get(key))
        product.update(name for package, name in labels if package == PACKAGE)
        if ("com.android.settings", "Allow from this source") in labels:
            grants.append(cmd.started)
        buttons = [name.casefold() for package, name in labels if package in _INSTALLERS]
        if buttons:
            require(len(buttons) == 1 and buttons[0] in {"install", "update", "cancel"} and
                    any(n.get("package") in _INSTALLERS and "VPN Control" in n.get("text", "")
                        for n in root.iter("node")), "Unrelated OS confirmation")
            actions.append((buttons[0] != "cancel", cmd))
    require([accepted for accepted, _ in actions] == [x["terminal"]["installed"] for x in terminals.values()] and
            screenshots >= len(actions) and len(grants) == 1, "OS gestures do not match installer outcomes")
    if case == "I09":
        for ((rid, _), terminal), (_, tap) in zip(terminals.items(), actions, strict=True):
            query = shlex.join(callback_query(rid))
            before, after = [cmd for cmd in adb if cmd.argv[-1] == query]
            require(before.code == after.code == 0 and before.ended < tap.started and
                    tap.ended < terminal["timeNs"] < after.started, "Missing live installer callback evidence")
            verify_callbacks(before.raw.decode().strip(), pending=True)
            verify_callbacks(after.raw.decode().strip(), pending=False)
    if case in {"I05", "I06"}:
        checks = [cmd for cmd in adb if cmd.argv[-1] == "dumpsys activity activities"]
        require(len(checks) == 4 and identities[0]["timeNs"] < checks[0].started and
                checks[1].ended < identities[1]["timeNs"] < checks[2].started and
                checks[2].ended < next(iter(terminals.values()))["timeNs"] < checks[3].started,
                "Installer task inventory does not span the authenticated retry")
        original, retained, resumed, stale = (
            confirmation_task(cmd.raw.decode(), identities[0]["receiptId"]) for cmd in checks)
        require(original and resumed and not stale and (not retained or original == retained),
                "Missing, duplicated or stale OS confirmation")
        if retained and retained != resumed:
            trace, = [cmd for cmd in adb if cmd.argv[-1] == shlex.join(["sh", "-c", TRIM_EVENTS])]
            require(trace.code == 0 and checks[2].ended < trace.started < checks[3].started,
                    "No recorded installer task replacement")
            verify_trim(trace.raw.decode(), retained, resumed)
    if case == "I03":
        require([x["orientation"] for x in activities] == ["port", "land", "port"] and
                len({(x["package"], x["record"], x["pid"]) for x in activities}) == 1 and
                len({x["activity"] for x in activities}) == 3 and
                any(cmd.argv[-1] == "input keyevent KEYCODE_HOME" for cmd in adb) and
                any(cmd.argv[-1] == "dumpsys window policy" and b"mIsShowing=true" in cmd.raw for cmd in adb),
                "Missing recreation, HOME or OS lock evidence")
    if case == "I07":
        require({"Additional settings", "Update", "Install update"} <= product, "Missing GUI tap evidence")


def _cold_check(measurements, public, adb, api):
    owner = measurements["controller"]
    cold = [result for cmd, result in public if cmd.argv[5:] == ["settings", "show"]][-1]
    require(cold["controllerId"] == owner and cold["data"]["validation.retry-count"] == 3 and
            any(cmd.argv[5:] == ["settings", "set", "validation.retry-count", "3"] and result["ok"]
                for cmd, result in public), "Missing cold settings check")
    stops = [cmd for cmd in adb if cmd.argv[-1] == f"am force-stop {PACKAGE}"]
    require(stops and stops[-1].code == 0 and
            any(cmd.argv[-1] == f"pidof {PACKAGE}" and not cmd.raw.strip() and cmd.started > stops[-1].ended
                for cmd in adb), "No independent owner termination evidence")
    reads = {}
    for cmd, result in public:
        if cmd.started > stops[-1].ended:
            require(result["controllerId"] == owner and result["code"] == "OK", "Cold owner changed")
            reads[tuple(cmd.argv[5:])] = result
    require(reads["settings", "show"] == cold and
            reads["status",]["data"]["runtimeObservation"] == "stopped" and
            reads["status",]["data"]["runtimeRunning"] is False, "Cold status is not stopped")
    require_terminal_operation_history(reads["operations", "list"], owner)
    receipt = validated_receipt(reads["updates", "status"]["data"])
    require(receipt == measurements["terminal"] and any(
        cmd.started > stops[-1].ended and (raw := cmd.inventory()) is not None and
        not session_ids(raw, api) for cmd in adb), "Unreconciled OS session or receipt")


def _accepted(case, public, events, terminals):
    """Every accepted request must have a terminal result or a proven owner change at staging."""
    requests = set()
    for cmd, result in public:
        request = result["requestId"]
        require(request not in requests, "Repeated CLI request")
        requests.add(request)
        if result["code"] in {"UNAVAILABLE", "OUTCOME_UNKNOWN", "TIMEOUT"}:
            require(cmd.code == 2 and cmd.argv[5:] == ["updates", "status"] and not result.get("operationId") and any(
                event["stage"] == "confirmation-intent" and
                (row := terminals.get((event["receiptId"], event["sessionId"]))) and
                result.get("controllerId") in (None, event.get("controllerId"), row.get("newController")) and
                row["terminal"]["installed"] is True and event["timeNs"] < cmd.started < cmd.ended < row["timeNs"]
                for event in events), "Unresolved read outside an observed replacement")
        if result["code"] != "ACCEPTED":
            continue
        op, owner = result["operationId"], result["controllerId"]
        require(op and owner, "Missing accepted operation identity")
        if any(read.argv[5:] in (["operations", "status", op], ["operations", "wait", op]) and
               read.started >= cmd.ended and value["controllerId"] == owner and value["operationId"] == op and
               value["final"] is True and value["code"] in {"OK", "PERMISSION_DENIED", "CANCELLED"}
               for read, value in public):
            continue
        require(case == "I04" and any(e["stage"] == "independently-resuming" and e["original"] == op
                                      for e in events), "Unresolved operation")
        lost, = [e for e in events if e["stage"] == "owner-loss-intent"]
        require(lost["controller"] == owner and receipt_key(lost["receipt"]) in terminals and
                any(cmd.ended <= read.started < lost["timeNs"] and read.argv[5:] == ["updates", "status"] and
                    value["controllerId"] == owner and value["data"]["installReceipt"] == lost["receipt"]
                    for read, value in public), "Unproven pre-commit owner recovery")


def _operations(case, public, events, terminals):
    from scripts.android_parity_installer_history import verify
    _accepted(case, public, events, terminals)
    verify(case, public, events)


def _lifecycle(case, events, identities, terminals, public):
    def stages(name):
        return [x for x in events if x["stage"] == name]

    def observed(command, code):
        return [r for c, r in public if c.argv[5:] == command and r["code"] == code]

    cancelled, installed = [], []
    for pair, row in terminals.items():
        (installed if row["terminal"]["installed"] else cancelled).append(pair)
    expected = (0, 0)
    if case in {"I02", "I03", "I04", "I05"}:
        expected = (1, 0)
    if case in {"I06", "I07", "I08"}:
        expected = (0, 1)
    if case == "I09":
        expected = (41, 2)
    require((len(cancelled), len(installed)) == expected and
            len(identities) == sum(expected) + int(case in {"I05", "I06"}) and
            all(len(set(field)) == len(terminals) for field in zip(*terminals)),
            "Unexpected number or reuse of installer identities")
    if identities:
        require(events[-1]["terminal"] == list(terminals.values())[-1]["terminal"], "Final receipt changed")
    else:
        require(events[-1]["terminal"] is None, "Unexpected installer receipt")
    for row in stages("checked"):
        require(any(r["operationId"] == row["operation"] and r["controllerId"] == row["controller"] and
                    r["data"]["availableVersion"] == row["version"] and r["data"]["compatible"] is True
                    for r in observed(["updates", "check"], "OK")), "Missing manifest operation")
    if case == "I01":
        refused, = stages("refused")
        operation = refused["cancelled"]
        require(observed(["updates", "install"], "INTERACTION_REQUIRED") and
                observed(["updates", "cancel"], "OK") and observed(["updates", "dismiss"], "OK") and
                observed(["operations", "status", operation], "CANCELLED") and
                any(r["operationId"] == operation for r in observed(["--async", "updates", "download"], "ACCEPTED"))
                and any(r["data"]["phase"] == "ready" for r in observed(["updates", "download"], "OK")),
                "Missing cancellation, recovery or noninteractive refusal")
    if case == "I02":
        denied, = stages("denied")
        require([x["granted"] for x in stages("permission")] == [False, True] and
                observed(["operations", "status", denied["operation"]], "PERMISSION_DENIED"),
                "Missing unknown-source refusal and later grant")
    if case == "I03":
        require(stages("keyguard-showing") and stages("keyguard-intent")[0]["originallyDisabled"] ==
                stages("keyguard-restored")[0]["disabled"] and
                stages("resize-intent")[0]["original"] == stages("size-restored")[0]["original"] and
                stages("unfocused")[0]["operation"] == stages("accepted")[0]["operation"] and
                observed(["operations", "status", stages("accepted")[0]["operation"]], "CANCELLED"),
                "Missing device lifecycle evidence")
    if case in {"I04", "I06"}:
        before, = stages("owner-loss-intent")
        after, = stages("recovered")
        phase = "staged" if case == "I04" else "handed_off"
        require(before["receipt"] == after["receipt"] and before["receipt"]["installPhase"] == phase and
                before["controller"] != after["controller"] == identities[-1]["controllerId"] and
                receipt_key(after["receipt"]) in terminals, "Original session was not recovered by a new owner")
    if case == "I05":
        lost, = stages("client-loss-intent")
        closed, = stages("client-closed")
        require((closed["exit"] < 0 or closed["exit"] == 143) and
                lost["operation"] == identities[0]["operationId"] and receipt_key(lost["receipt"]) in terminals,
                "Client disconnect is not bound to its eventual receipt")
    if case == "I07":
        require(stages("accepted")[0].get("origin") == "gui" and observed(["off"], "OK"),
                "No GUI update or explicit OFF evidence")
    if case == "I09":
        require(all([item["ordinal"] for item in stages(stage)] == list(range(1, 42))
                    for stage in ("retention-intent", "retention-handoff", "retention-cancelled")) and
                list(terminals) == [installed[0], *cancelled, installed[1]], "Unexpected upgrade sequence")


def validate(case: str, measurements: dict, *, api: int, artifacts: dict, evidence: Path, frozen=None) -> None:
    """Bind reported installer observations to raw HTTPS, OS, CLI and peer evidence."""
    from scripts.android_parity_installer import DEPLOYMENTS

    source, expected = (artifacts[key] for key in DEPLOYMENTS[case])
    events = [json.loads(line) for line in (evidence / "installer.jsonl").read_bytes().splitlines()]
    require(measurements == events[-1] and measurements["stage"] == "complete" and
            measurements["case"] == case and measurements["source"] == source and
            [x["identity"] for x in events if x["stage"] == "deployed"] == [source] and
            all(x["timeNs"] < y["timeNs"] for x, y in zip(events, events[1:])),
            "Incomplete or changed installer observations")
    lease = _read(evidence / "deployment.json")["lease"]
    device = measurements["device"]
    require(device["api"] == api and device["uid"] == "2000" and device["abi"] == "x86_64" and
            (api != 29 or device["heapGrowthLimit"].lower() == "48m") and device["bootId"] == lease["bootId"] and
            all(device[key] == lease["binding"][key] for key in ("api", "avd", "serial")),
            "Wrong installer device")
    public, adb, offline = _raw(evidence, device)
    manifests, sizes = _fixtures(case, device, artifacts, evidence, adb)
    _transfers(case, evidence, manifests, artifacts, public)
    for key in ("prior", "base", "target"):
        _signed_apk(key + ".apk", artifacts[key], offline)
    if case == "I10":
        for name in ("wrong-signer", "wrong-package"):
            _signed_apk("negative.apk", _read(evidence / (name + ".json")), offline)
    _installation(expected, measurements["installed"], adb)
    identities, terminals = _receipts(events, public, adb, api, artifacts, sizes)
    _recovery(case, events, public, adb, evidence)
    _operations(case, public, events, terminals)
    _lifecycle(case, events, identities, terminals, public)
    _native(case, adb, terminals, identities)
    if case in {"I07", "I08"}:
        _network(case, evidence, api, expected, measurements["observations"], public, adb, offline, events, frozen)
    _cold_check(measurements, public, adb, api)
