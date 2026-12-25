"""Reconstruct Android product observations from the packaged client and native UI streams."""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import shlex
import xml.etree.ElementTree as ET

from scripts.android_parity import PACKAGE, raw_commands, require
from scripts.android_parity_installer_session import session_ids, session_inventory
from scripts.android_parity_installer_tls import verified_adbd
from scripts.android_parity_product import ALL, ONE, TWO, SOCKS, OTHER, SECRET, labels, operation, unique, visible
from scripts.android_parity_reset import _idle, os_idle

PICKERS = {"com.android.documentsui", "com.google.android.documentsui"}


def gui(command, code="OK"):
    return "gui", command, code


def cli(command, code="OK"):
    return "cli", command, code


# A nested list identifies each owner epoch. A cold reopen resets the revision
# and closes every preceding handle before the next mutation may be admitted.
EXPECTED = {
    "P01": [[gui("source.set"), gui("source.set"), cli("subscriptions.add"), cli("subscriptions.add"),
             gui("source.set"), gui("source.set"), cli("source.set"), cli("source.set"), cli("source.set"),
             gui("source.set")], [gui("source.set")]],
    "P02": [[gui("subscriptions.add"), gui("subscriptions.update"), cli("subscriptions.update"),
             gui("subscriptions.add"), gui("subscriptions.delete"), cli("subscriptions.add"),
             cli("subscriptions.delete")]],
    "P03": [[cli("settings.set"), gui("subscriptions.add", "CONFLICT"), gui("subscriptions.add")]],
    "P04": [[cli("source.set"), gui("locations.add"), gui("locations.add", "INVALID_ARGUMENT"),
             cli("locations.add", "INVALID_ARGUMENT"), gui("locations.select"), gui("locations.update"),
             cli("locations.update"), gui("locations.delete"), cli("subscriptions.add"), cli("subscriptions.refresh"),
             gui("locations.update", "READ_ONLY_SOURCE"), gui("locations.delete", "READ_ONLY_SOURCE"),
             cli("locations.delete", "READ_ONLY_SOURCE"), cli("locations.update", "READ_ONLY_SOURCE")]],
    "P05": [[cli("source.set"), gui("locations.import"), cli("locations.update"), gui("locations.add")], []],
    "P06": [[gui("settings.apply"), cli("settings.set"), cli("settings.set"), gui("settings.apply"),
             cli("settings.apply"), gui("settings.apply"), cli("settings.set")], []],
    "P07": [[cli("settings.set"), gui("settings.apply", "CONFLICT"), gui("settings.apply"),
             gui("settings.set"), cli("settings.set")], [gui("settings.apply")]],
    "P08": [[gui("routing.set"), cli("routing.set"), gui("routing.import"), gui("routing.import"),
             gui("routing.import"), gui("routing.import"), cli("routing.apps.add"), gui("routing.import"),
             gui("routing.import"), cli("routing.apps.select-all"), cli("routing.apps.clear"),
             cli("routing.apps.remove"), cli("routing.apps.set")], []],
    "P09": [[cli("subscriptions.add"), cli("subscriptions.update"), gui("subscriptions.update", "CONFLICT"),
             gui("subscriptions.refresh")], []],
    "P10": [[cli("subscriptions.add"), gui("diagnostics.export"), cli("diagnostics.export")]],
}


def record(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "Missing or aliased product record")
    return json.loads(path.read_bytes())


def checked_result(job):
    reply = json.loads(job["stdout"])
    success = reply["code"] == "OK"
    require(reply["schemaVersion"] == 1 and reply["final"] is True and reply["ok"] is success
            and reply["controllerId"] and reply["requestId"] and type(reply["configurationRevision"]) is int
            and not job["stderr"] and job["returncode"] == (0 if success else 1)
            and reply["code"] not in {"OUTCOME_UNKNOWN", "ACCEPTED", "TIMEOUT"}, "Invalid public CLI response")
    return reply


def inspection(args):
    """Only the public reads used by these cases may bypass write correlation."""
    if args in {
        ("status",), ("stats",), ("logs", "--limit", "10"), ("operations", "list"), ("source", "show"),
        ("subscriptions", "list"), ("locations", "list"), ("updates", "status"), ("routing", "show"),
        ("settings", "show"), ("settings", "languages"), ("routing", "apps", "list"),
    }:
        return True
    if len(args) == 3:
        return ((args[0] == "--controller-id" and args[1] and args[2] == "status")
                or args[:2] in {("subscriptions", "show"), ("locations", "show"), ("settings", "show"),
                                ("operations", "status"), ("operations", "wait")})
    if len(args) == 4:
        return args[:3] in {("locations", "export", "--output"), ("routing", "export", "--output")}
    return len(args) == 5 and (args[:4] == ("routing", "apps", "list", "--search")
                               or (args[:2] == ("operations", "wait") and args[3] == "--output"))


def ledger_history(trace, owner, history):
    """Each read retains all completed rows and at most one in-progress GUI action."""
    size = completed = 0
    for start, reply in trace.reads["operations", "list"]:
        if reply["controllerId"] != owner:
            continue
        rows = reply["data"]["operations"]
        require(reply["code"] == "OK" and size <= len(rows) <= len(history),
                "Owner history shrank, failed or gained an unknown action")
        size = len(rows)
        for index, (row, final) in enumerate(zip(rows, history)):
            if row == final:
                completed = max(completed, index + 1)
                continue
            require(index >= completed and index == size - 1 and row["final"] is False
                    and row["phase"] in {"queued", "running", "awaiting-user"}
                    and row["code"] is None and row["configurationRevision"] is None
                    and all(row[key] == final[key] for key in ("controllerId", "id", "operation", "requestId")),
                    "Owner history changed a completed action or an in-progress request")
        observed = {op["id"] for op in rows[:completed]}
        require(all(result["operationId"] in observed for _, result, job in trace.writes.values()
                    if result["controllerId"] == owner and result.get("operationId") and job["endedNs"] < start),
                "Owner inventory omitted an already completed CLI action")
    require(completed == len(history), "Missing completed operation history")


def guest_proof(trace, installed, target, device):
    """Match the signed target and emulator before launch and across each cold reopen."""
    count = len(trace.owners) + 1
    require(len(trace.avds) >= count and set(trace.avds) == {device["avd"]}, "Guest AVD mismatch")
    first = min(when for when, _ in trace.reads["source", "show"])

    def observed(*command):
        readings = [(when, out) for when, args, out in trace.shell if args == list(command)]
        require(len(readings) >= count and min(t for t, _ in readings) < first < max(t for t, _ in readings),
                "Missing pre/post guest evidence")
        return sorted(readings)

    apk = installed["path"]
    require(re.fullmatch(r"/data/app/[A-Za-z0-9._~=/+-]+/base\.apk", apk), "Unexpected installed code path")
    for command, expected in (
        (("getprop", "ro.build.version.sdk"), str(device["api"])),
        (("getprop", "ro.product.cpu.abi"), device["abi"]),
        (("getprop", "dalvik.vm.heapgrowthlimit"), device["heapGrowthLimit"]),
        (("cat", "/proc/sys/kernel/random/boot_id"), device["bootId"]),
        (("pm", "path", PACKAGE), "package:" + apk),
        (("am", "get-current-user"), "0"),
        (("pm", "list", "packages", "org.vpncontrol.parity."), ""),
    ):
        require(all(output == expected for _, output in observed(*command)), "Guest identity or admission changed")
    require(all(output.split() == [target["sha256"], apk] for _, output in observed("sha256sum", apk)),
            "Installed digest changed")
    require(all("DEBUGGABLE" not in output and "primaryCpuAbi=x86_64" in output
                and f"versionName={target['version']}\n" in output and f"versionCode={target['versionCode']} " in output
                for _, output in observed("dumpsys", "package", PACKAGE)), "Package manager identity mismatch")

    links = observed("ip", "link")
    services = observed("dumpsys", "activity", "services", PACKAGE)
    require(len(links) == len(services), "Unpaired OS idle observations")
    for (start, interfaces), (end, bindings) in zip(links, services):
        require(start < end, "OS idle observations out of sequence")
        os_idle(interfaces, bindings)
    for index, owner in enumerate(trace.owners):
        last = max(t for t, row in trace.reads["operations", "list"] if row["controllerId"] == owner)
        limit = min((t for t, row in trace.reads["source", "show"]
                     if row["controllerId"] in trace.owners[index + 1:]), default=float("inf"))
        require(any(last < start < end < limit for (start, _), (end, _) in zip(links, services)),
                "No OS idle proof at the end of the application epoch")


class Trace:
    def __init__(self, root, serial, owners, api, *, lease=None):
        self.root = root
        self.owners = owners
        self.reads = defaultdict(list)
        self.writes = {}
        self.intervals = {}
        self.controls = []
        self.targets = []
        self.views = []
        self.shell = []
        self.avds = []
        self.dumps = []
        self.downloaded = {}
        self.transitions = []
        self.preflight = []
        package_inventories = 0
        shell_uid = None
        for job in verified_adbd(raw_commands(root), lease=lease):
            argv = job["argv"]
            if Path(argv[0]).name == "vpn-control":
                require(shell_uid == "2000" and argv[1:5] == ["--android", "--serial", serial, "--json"],
                        "Unexpected caller identity or client selectors")
                args = tuple(argv[5:])
                reply = checked_result(job)
                if reply["controllerId"] not in owners:
                    # The disposable CA fixture checks the old owner before
                    # stopping the process. No other owner may appear later.
                    expected = (("status",), ("operations", "list"))
                    require(not self.intervals and len(self.preflight) < 2
                            and args == expected[len(self.preflight)] and reply["code"] == "OK"
                            and reply["configurationRevision"] == 0, "Unexpected product controller")
                    self.preflight.append((job["endedNs"], reply))
                    continue
                start = job["startedNs"]
                if self.preflight and not self.intervals:
                    require(len(self.preflight) == 2 and args == ("source", "show")
                            and reply["controllerId"] == owners[0], "Missing clean product opening")
                    (_, status), (last, history) = self.preflight
                    require(status["controllerId"] == history["controllerId"] and history["data"]["operations"] == []
                            and status["data"]["runtimeObservation"] == "stopped"
                            and status["data"]["runtimeRunning"] is False, "Unsettled TLS preflight")
                    stopped = unique([t for t, command, _ in self.shell if last < t < start
                                      and command == ["am", "force-stop", PACKAGE]], "Missing TLS application stop")
                    require(any(stopped < t < start and command == ["pidof", PACKAGE] and not output
                                for t, command, output in self.shell), "Original TLS owner did not exit")
                require(reply["requestId"] not in self.intervals, "Repeated public client request")
                self.intervals[reply["requestId"]] = start, job["endedNs"]
                if "--if-revision" in args or args[2:4] == ("diagnostics", "export"):
                    request = reply["requestId"]
                    require(request not in self.writes, "Repeated mutation")
                    self.writes[request] = (args, reply, job)
                else:
                    require(inspection(args), "Uncorrelated public command in product evidence")
                    self.reads[args].append((start, reply))
                continue
            if Path(argv[0]).name != "adb":
                continue
            require(argv[1:3] == ["-s", serial], "ADB observation belongs to a different guest")
            inventory = session_inventory(job)
            if inventory is not None:
                require(shell_uid == "2000" and not session_ids(inventory, api), "Unresolved OS installer session")
                package_inventories += 1
                continue
            tail = argv[3:]
            if tail == ["emu", "avd", "name"]:
                names = job["stdout"].decode().splitlines()
                require(job["returncode"] == 0 and len(names) == 2 and names[1] == "OK", "Unverified guest name")
                self.avds.append(names[0])
            if tail in (["root"], ["unroot"]):
                require(shell_uid == ("2000" if tail == ["root"] else "0"),
                        "Unverified guest fixture transition")
                self.transitions.append(tail[0])
                shell_uid = None
            if tail[:2] == ["shell", "-T"]:
                command = shlex.split(tail[2]) if len(tail) == 3 else tail[2:]
                if command == ["id", "-u"]:
                    shell_uid = job["stdout"].decode().strip()
                    require(shell_uid == ("0" if len(self.transitions) % 2 else "2000")
                            and job["returncode"] == 0, "Unexpected guest shell identity")
                require(not {"run-as", "su", "content"}.intersection(command),
                        "Product cases only use the UI and the public packaged client")
                if command == ["pidof", PACKAGE]:
                    output = job["stdout"].strip()
                    require(shell_uid == "2000" and not job["stderr"]
                            and ((job["returncode"] == 1 and not output)
                                 or (job["returncode"] == 0 and output.isdigit())),
                            "Unverified process observation")
                elif command[0] in ("am", "input", "ip", "pm") or PACKAGE in command:
                    require(shell_uid == "2000" and job["returncode"] == 0, "Unverified native action")
                elif command[0] in ("getprop", "cat", "sha256sum"):
                    require(job["returncode"] == 0, "Failed guest identity observation")
                self.shell.append((job["startedNs"], command, job["stdout"].decode().strip()))
                if command[:2] == ["input", "tap"] or command == ["input", "keyevent", "KEYCODE_ENTER"]:
                    require(job["returncode"] == 0 and self.views, "Incomplete native action")
                    self.controls.append(job["startedNs"])
                    if command[:2] == ["input", "tap"]:
                        target = tuple(map(int, command[2:]))
                        controls = []
                        for node in self.views[-1][1].iter("node"):
                            coords = re.findall(r"-?\d+", node.get("bounds", ""))
                            if len(coords) == 4 and node.get("enabled") == "true":
                                x1, y1, x2, y2 = map(int, coords)
                                if ((x1 + x2) // 2, (y1 + y2) // 2) == target:
                                    controls.append(node)
                        require(controls, "Gesture did not target a visible enabled element")
                        self.targets.extend(controls)
            if tail == ["exec-out", "uiautomator", "dump", "/dev/tty"]:
                raw = job["stdout"]
                start, end = raw.find(b"<?xml"), raw.rfind(b"</hierarchy>")
                require(shell_uid == "2000" and 0 <= start < end and job["returncode"] == 0,
                        "Incomplete or privileged UI observation")
                tree = ET.fromstring(raw[start:end + len(b"</hierarchy>")])
                self.views.append((job["startedNs"], tree))
            if tail[:2] == ["exec-out", "cat"]:
                require(job["returncode"] == 0, "Failed system document readback")
                self.downloaded[tail[2]] = job["stdout"]
            if tail == ["exec-out", "screencap", "-p"]:
                require(job["stdout"].startswith(b"\x89PNG\r\n\x1a\n"), "Invalid system screenshot")
                self.dumps.append(job["startedNs"])
        require(self.views and self.controls and package_inventories >= len(owners), "Missing native observations")

    def data(self, *args):
        rows = self.reads[args]
        require(rows and all(reply["code"] == "OK" for _, reply in rows), "Missing or failed independent read")
        return [reply["data"] for _, reply in rows]

    def visible(self, *texts):
        seen = {value for _, tree in self.views for n in tree.iter("node")
                if n.get("package") == PACKAGE for value in labels(n)}
        require(set(texts) <= seen, "Native product hierarchies do not establish the expected UI state")

    def tapped(self, *texts):
        seen = {value for n in self.targets if n.get("package") == PACKAGE for value in labels(n)}
        require(set(texts) <= seen, "Native gestures did not invoke the required product controls")

    def cold_transition(self, previous, current):
        last = max(when for when, row in self.reads["status",] if row["controllerId"] == previous)
        first = min(when for when, row in self.reads["source", "show"]
                    if row["controllerId"] == current and row["configurationRevision"] == 0)
        stopped = unique([when for when, args, _ in self.shell
                          if last < when < first and args == ["am", "force-stop", PACKAGE]],
                         "Missing controlled application stop after idle inspection")
        require(any(stopped < when < first and args == ["pidof", PACKAGE] and not output
                    for when, args, output in self.shell), "Application process exit was not observed")
        require(any(when > first and args == ["am", "start", "-W", "-n", PACKAGE + "/.MainActivity"]
                    and "Status: ok" in output for when, args, output in self.shell),
                "Application did not reopen through its public Activity")

    def terminal(self, proof, api, target, owner, revision, handles):
        installed = proof["installed"]
        device = proof["deployment"]
        require(all(installed[key] == value for key, value in target.items())
                and installed["installedSha256"] == target["sha256"] and installed["package"] == PACKAGE
                and device["api"] == api and device["uid"] == "2000" and device["abi"] == "x86_64"
                and (api != 29 or device["heapGrowthLimit"].lower() == "48m")
                and proof["receipt"] is None, "Unverified terminal identity or installer activity")
        guest_proof(self, installed, target, device)

        def final(*command):
            return [row for _, row in self.reads[command]
                    if row["controllerId"] == owner and row["configurationRevision"] == revision]

        statuses, inventories, updates = final("status"), final("operations", "list"), final("updates", "status")
        expected = dict(controllerId=owner, configurationRevision=revision, operations=sorted(handles))
        require(len(statuses) >= 2 and len(inventories) >= 2 and updates and not updates[-1]["data"].get("installReceipt")
                and all(proof[key] == value for key, value in expected.items()), "Missing terminal owner evidence")
        for index in (-1, -2):
            require(_idle(statuses[index], inventories[index], updates[-1]) == expected,
                    "Application epoch did not finish in an identical idle state")
        return inventories[-1]["data"]["operations"]

    def actions(self, case, measurements, api, target):
        sequences = EXPECTED[case]
        require(len(set(self.owners)) == len(self.owners) == len(sequences), "Owner sequence differs")
        rows = measurements["actions"]
        require(len(rows) == sum(map(len, sequences)), "Missing or unexpected product action")
        timestamp = position = 0
        requests = set()
        handles = set()
        for epoch, expected in enumerate(sequences):
            owner = self.owners[epoch]
            current = rows[position:position + len(expected)]
            position += len(expected)
            proof = (record(self.root / "cold-reopen.json") if epoch < len(sequences) - 1
                     else measurements["terminal"])
            if epoch < len(sequences) - 1:
                require(proof["deployment"] == measurements["terminal"]["deployment"]
                        and proof["installed"] == measurements["terminal"]["installed"],
                        "Device or installed package changed during cold reopening")
                self.cold_transition(owner, self.owners[epoch + 1])
            revision = sum(code == "OK" and name != "diagnostics.export" for _, name, code in expected)
            history = self.terminal(proof, api, target, owner, revision, [a["operation"] for a in current])
            require([op["id"] for op in history] == [a["operation"] for a in current],
                    "Recorded operation order differs from the owner ledger")
            ledger_history(self, owner, history)
            before = 0
            for row, (frontend, command, code) in zip(current, expected):
                request, handle = row["request"], row["operation"]
                after = before + int(code == "OK" and command != "diagnostics.export")
                require(request and handle and request not in requests and handle not in handles
                        and row == dict(frontend=frontend, command=command, code=code, request=request,
                                        operation=handle, revision=after), "Uncorrelated action summary")
                requests.add(request)
                handles.add(handle)
                retained = operation([op for op in history if op["id"] == handle],
                                     owner=owner, name=command, code=code, revision=after)
                require(retained["requestId"] == request, "Operation request differs")
                if frontend == "cli":
                    require(request in self.writes, "Missing packaged CLI mutation")
                    args, reply, job = self.writes[request]
                    parts = command.split(".")
                    guard = ("--controller-id", owner)
                    if command != "diagnostics.export":
                        guard += ("--if-revision", str(before))
                    require(args[:len(guard) + len(parts)] == (*guard, *parts) and reply["operationId"] == handle
                            and reply["controllerId"] == owner and reply["configurationRevision"] == after
                            and reply["code"] == code and job["startedNs"] > timestamp, "CLI mutation mismatch")
                    timestamp = job["endedNs"]
                else:
                    seen = [start for start, reply in self.reads["operations", "list"]
                            if reply["controllerId"] == owner and retained in reply["data"]["operations"]]
                    require(seen and any(timestamp < when < min(seen) for when in self.controls),
                            "No native gesture preceded the GUI operation")
                    timestamp = min(seen)
                before = after
        require(measurements["revision"] == revision, "Final revision differs")
        require({a["request"] for a in rows if a["frontend"] == "cli"} |
                ({measurements["observations"]["blocked"]} if case == "P09" else set()) == set(self.writes),
                "An unexpected CLI mutation was attempted")


def sources(trace):
    first, second = [reply["data"]["id"] for args, reply, _ in trace.writes.values()
                     if args[4:6] == ("subscriptions", "add")]
    require(first != second and first and second, "Expected distinct subscription identities")
    expected = ["", None, "", second, first, ALL, None, ALL, None, None, first]
    require(trace.data("source", "show") == [
        {"mode": "current-locations" if ident is None else "subscription", "subscriptionId": ident} for ident in expected
    ], "Explicit or remembered source differs")
    trace.tapped("Profile", "First • Locations: 0", "All • Merged locations: 0")
    trace.visible("Profile Source", "Saved Locations", "Subscription", "Selected profile: First")
    require([n.get("checked") for n in trace.targets if n.get("checkable") == "true"] ==
            ["true", "false", "true", "false"], "Missing source mode transitions")
    return dict(remembered=True, empty=True, all=True)


def subscriptions(trace):
    rows = [read["subscriptions"] for read in trace.data("subscriptions", "list")]
    require(list(map(len, rows)) == [0, 1, 1, 0], "Subscription cardinality differs")
    ident = rows[1][0]["id"]
    readbacks = trace.data("subscriptions", "show", ident)
    require([(item["id"], item["source"], item["name"]) for item in readbacks] ==
            [(ident, ONE, "First"), (ident, TWO, "Changed"), (ident, ONE, "Merged")],
            "Unexpected subscription update or duplicate admission")
    require(rows[2][0]["id"] == ident and [r["subscriptionId"] for r in trace.data("source", "show")] ==
            ["", ident, ""], "Duplicate or removal changed the source unexpectedly")
    trace.tapped("Profile", "Add new subscription", "Save Remote Source", "Rename subscription",
                 "Save", "Cancel", "Delete subscription")
    trace.visible("CliName", "Removable • Locations: 0", "Merged • Locations: 0")
    require(not any("Removable" in text for node in trace.views[-1][1].iter("node") for text in labels(node)),
            "Deleted subscription is still visible")
    return dict(stableId=ident, deduplicated=True, deleted=2)


def documents(trace, count):
    intents = sorted(trace.root.glob("vpn-*.intent.json"))
    require(len(intents) == count == len(list(trace.root.glob("vpn-*.removed.json"))), "Missing document cleanup")
    contents = {}
    for intent in intents:
        entry = record(intent)
        remote = entry["path"]
        require(re.fullmatch(r"/sdcard/Download/vpn-[0-9a-f]{12}\.(json|txt)", remote), "Unexpected picker path")
        name = remote.rsplit("/", 1)[1]
        require(intent.name == name + ".intent.json", "Marker belongs to another file")
        if "sha256" in entry:
            data = (trace.root / name).read_bytes()
            require(any(n.get("package") in PICKERS and name in labels(n) for n in trace.targets)
                    and hashlib.sha256(data).hexdigest() == entry["sha256"], "Input picker selection differs")
            contents["input"] = data
        else:
            data = trace.downloaded[remote]
            require(entry["action"] == "create-document"
                    and any(n.get("package") in PICKERS and n.get("text", "").casefold() == "save"
                            for n in trace.targets)
                    and any(tree.get("rotation") == "1" and any(n.get("package") in PICKERS
                            and n.get("class") == "android.widget.EditText" and n.get("text") == name
                            for n in tree.iter("node")) for _, tree in trace.views),
                    "Missing rotated system picker destination or confirmation")
            contents["output"] = data
        sha = hashlib.sha256(data).hexdigest()
        commands = [(args, output) for _, args, output in trace.shell if args and args[-1] == remote]
        require(record(trace.root / (name + ".removed.json")) == dict(path=remote, sha256=sha)
                and commands[0][0] == ["test", "!", "-e", remote] and commands[-1][0] == commands[0][0]
                and commands[-2][0] == ["rm", remote] and commands[-3][0] == ["sha256sum", remote]
                and commands[-3][1].split() == [sha, remote], "Unproven document ownership or cleanup")
    return contents


def picker_cancelled(trace, expected):
    """Back must dismiss DocumentsUI and return to the unchanged editor."""
    for when, command, _ in trace.shell:
        if command != ["input", "keyevent", "KEYCODE_BACK"]:
            continue
        previous = next((tree for ts, tree in reversed(trace.views) if ts < when), None)
        following = next((tree for ts, tree in trace.views if ts > when), None)
        if previous is None or following is None:
            continue
        if (any(n.get("package") in PICKERS for n in previous.iter("node"))
                and any(n.get("package") == PACKAGE and n.get("class") == "android.widget.EditText"
                        and n.get("text") == expected for n in following.iter("node"))):
            return True
    return False


def subscriptions_import(trace):
    trace.tapped("Import", "File", "Clipboard", "QR", "OK", "Clear remote source",
                 "Save Remote Source", "Close subscription editor")
    trace.visible(ONE, "Imported", TWO, "Barcode Scanner")
    require(any(n.get("package") in {"com.android.permissioncontroller", "com.google.android.permissioncontroller"}
                and n.get("resource-id", "").endswith(":id/permission_deny_button") for n in trace.targets),
            "Missing OS camera denial")
    copy = unique([when for when, args, _ in trace.shell if args == ["input", "keyevent", "KEYCODE_COPY"]],
                  "Missing native clipboard copy")
    fields = [node.get("text", "") for when, tree in trace.views if when > copy
              for node in [next((n for n in tree.iter("node") if n.get("package") == PACKAGE
                                 and n.get("class") == "android.widget.EditText"), None)] if node is not None]
    require("" in fields and ONE in fields[fields.index("") + 1:] and TWO in fields and fields[-1] == TWO,
            "Missing cleared, pasted and file-replaced drafts")
    require(documents(trace, 1) == {"input": TWO.encode()}, "Unexpected subscription document")
    lists = [r["subscriptions"] for r in trace.data("subscriptions", "list")]
    require(list(map(len, lists)) == [0, 0, 0, 1], "Unconfirmed or stale subscription was committed")
    ident = lists[-1][0]["id"]
    row = unique(trace.data("subscriptions", "show", ident), "Missing file import readback")
    require(row["id"] == ident and row["source"] == TWO and row["name"] == "", "Unexpected imported subscription")
    require(any(args[-3:] == [ONE, "-n", PACKAGE + "/.MainActivity"] and "android.intent.action.SEND" in args
                and "Status: ok" in output for _, args, output in trace.shell), "Missing Android share launch")
    require(picker_cancelled(trace, ONE), "Missing picker cancellation or changed clipboard draft")
    return dict(share=True, cancellation=True, file=True, stale=True, clipboard=True, cameraDenied=True)


def endpoint(trace, api, rows):
    tls = unique(list(trace.root.glob("tls-*")), "Missing owned TLS fixture")
    public = record(tls / "public-shell.json")
    require(public == record(tls / "trust-removed.json") and public["uid"] == 2000 and public["api"] == api
            and not (tls / "retained-unknown.json").exists(), "TLS trust was not removed")
    events = [json.loads(line) for line in (trace.root / "endpoints.jsonl").read_bytes().splitlines()]
    ports = events[0]["ports"]
    require(events[0]["kind"] == "ready" and events[-1]["kind"] == "stopped" and events[-1]["ports"] == ports
            and all(event["kind"] != "fixture-error" for event in events), "Incomplete fixture lifecycle")
    body = "".join(f"socks://10.0.2.2:{ports[role]}#{role}\n" for role in rows).encode()
    require(any(event["kind"] == "subscription" and event["via"] == "direct" and event["name"] == "primary"
                and event["status"] == 200 and event["sha256"] == hashlib.sha256(body).hexdigest() for event in events),
            "The requested private HTTPS body was not served")
    return f"https://10.0.2.2:{ports['https']}/sub/", [event for event in events if event["kind"] == "subscription"]


def locations(trace, api):
    base, _ = endpoint(trace, api, "A")
    require(any(args[4:8] == ("subscriptions", "add", "--source", base + "primary")
                for args, _, _ in trace.writes.values()), "Subscription did not use the owned HTTPS fixture")
    trace.tapped("Locations", "Add Location", "Select this location", "Edit location", "Delete location", "Save")
    trace.visible("Location already saved: #1", "Read-only location", "Saved location: Alpine", "Subscription: A")
    duplicate = unique([reply for _, reply, _ in trace.writes.values() if reply["code"] == "INVALID_ARGUMENT"],
                       "Missing CLI duplicate rejection")
    require(duplicate["messageKey"] == "LOCATION_ALREADY_SAVED" and duplicate["messageArgs"] == ["#1"]
            and "Alpine" not in json.dumps(duplicate), "Duplicate location did not have a private ordinal")
    ids = [read["selectedLocationId"] for read in trace.data("status")]
    require(ids[0] and ids[1] and ids[0] != ids[1] and ids[2] == ids[0] and all(v is None for v in ids[3:]),
            "Missing selected identity transition")
    lists = [r["locations"] for r in trace.data("locations", "list")]
    require(lists == [[], [{"name": "Saved location: Alpine", "index": 1}], [],
                      [{"name": "Subscription: A", "index": 1}], [{"name": "Subscription: A", "index": 1}]],
            "Saved or read-only rows changed")
    row = unique(trace.data("locations", "show", "Saved location: Birch"), "No location edit readback")
    require(json.loads(row["configuration"])["raw_link"] == OTHER, "Unexpected edited configuration")
    return dict(duplicateOrdinal=1, selectedIdentityRestored=True, readOnlyRows=1)


def private_document(trace, name, *args):
    path = trace.root / name
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1 and path.stat().st_mode & 0o077 == 0,
            "Private export is unavailable or not private")
    candidates = [(key, row) for key, rows in trace.reads.items() for _, row in rows]
    candidates += [(key[2:] if key[2:4] == ("diagnostics", "export") else key[4:], row)
                   for key, row, _ in trace.writes.values()]
    reply = unique([row for key, row in candidates if key[:-1] == (*args, "--output") and Path(key[-1]).name == name],
                   "Missing private export command")
    require(reply["code"] == "OK" and "content" not in reply["data"], "CLI disclosed export content")
    return path.read_bytes()


def location_transfer(trace):
    from scripts.android_parity_documents import socks_document
    from scripts.android_parity_installer_session import activity_identity
    from scripts.android_parity_product import recreated
    trace.tapped("Locations", "Import", "File", "Export", "Save")
    files = documents(trace, 2)
    expected = socks_document(2, prefix="Shore")
    require(json.loads(files["input"]) == expected, "Unexpected picker input")
    exported = private_document(trace, "locations-private.json", "locations", "export")
    for raw in [files["output"], exported]:
        doc = json.loads(raw)
        require(doc.pop("exported_at") and doc == expected, "Recreation changed the pinned document")
    log = [json.loads(line) for line in (trace.root / "installer.jsonl").read_bytes().splitlines()]
    rotations = [event for event in log if event["stage"].startswith("rotation-")]
    require([row["stage"] for row in rotations] == ["rotation-intent", "rotation-restored"] * 2,
            "Missing rotation receipt")
    activities = [(when, activity_identity(text, {PACKAGE})) for when, args, text in trace.shell
                  if args == ["dumpsys", "activity", "top"]]
    for action, intent, restore in zip(["locations.import", "locations.export"], rotations[::2], rotations[1::2]):
        proof = record(trace.root / (action + ".recreated.json"))
        require(intent["identity"]["opened"] == action and recreated(**proof)
                and any(when < intent["timeNs"] and row == proof["original"] for when, row in activities)
                and any(intent["timeNs"] < when < restore["timeNs"] and row == proof["rotated"]
                        for when, row in activities)
                and any(when > restore["timeNs"] and row == proof["restored"] for when, row in activities),
                "Application Activity recreation not established by Android")
        require(intent["identity"]["case"] == "P05" and intent["identity"]["owner"] == trace.owners[0]
                and intent["original"] == restore["policy"]
                and any(intent["timeNs"] < when < restore["timeNs"] and tree.get("rotation") == "1"
                        and any(n.get("package", "").endswith(".documentsui") for n in tree.iter("node"))
                        for when, tree in trace.views), "System picker did not rotate and restore")
    rows = [r["locations"] for r in trace.data("locations", "list")]
    names = {"Saved location: Alpine", "Saved location: Birch", "Saved location: Shore00001"}
    require(list(map(len, rows)) == [0, 2, 3, 3] and rows[2] == rows[3] and {r["name"] for r in rows[2]} == names,
            "Cold location inventory differs")
    return dict(imported=2, afterShare=3, pinnedExport=True, activityRecreations=2)


def settings(trace):
    trace.tapped("Language", "en", "Location Test Settings", "Subscription Auto-Refresh", "Every hour", "Save")
    trace.visible("Ajustes adicionales", "Perfil", "4", "5", "2")
    languages = trace.data("settings", "languages")[0]["languages"]
    require({"en", "es", "system"} <= {item["code"] for item in languages}
            and trace.data("settings", "show", "language") == [{"language": "en"}], "Language mismatch")
    saved, final = trace.data("settings", "show")
    require(saved["validation.batch-size"] == 1 and saved["validation.subscription-refresh-concurrency"] == 8
            and final["language"] == "en" and final["validation.batch-size"] == 4
            and final["validation.subscription-refresh-concurrency"] == 5 and final["validation.retry-count"] == 2
            and final["refresh.policy"] == "off"
            and trace.data("settings", "show", "refresh.policy") == [{"refresh.policy": "every-hour"}],
            "Normalization, language or refresh policy did not persist")
    return dict(languageChoices=len(languages), normalized=True, refreshDisabled=True)


def dns(trace):
    endpoint = "https://resolver.example.test/dns-query"
    trace.tapped("Custom DNS", "Custom DNS over HTTPS (DoH)", "Save", "Cancel", "VPN / Proxy Mode",
                 "Automatic secure DNS")
    trace.visible(endpoint, "Proxy-only mode", "VPN mode")
    require(trace.data("settings", "show", "dns.mode") == [{"dns.mode": "automatic"}] * 2,
            "Stale or reset DNS mode differs")
    saved = unique(trace.data("settings", "show"), "Expected one full DNS readback")
    status = trace.data("status")[0]
    require(saved["dns.mode"] == "custom-doh" and saved["dns.endpoint"] == endpoint
            and status["configuredMode"] == "proxy-only" and status["restartRequired"] is False
            and status["runtimeRunning"] is False, "DNS or mode transition differs")
    return dict(stale=True, persisted=True, stoppedRestartRequired=False)


def routing(trace):
    trace.tapped("Use Rules", "Rules", "+", "Export", "Import", "Clipboard", "x", "Select All", "Clear All")
    require(any(n.get("package") == PACKAGE and n.get("class") == "android.widget.EditText"
                and n.get("focused") == "true" and "Direct Domains" in labels(n) for n in trace.targets),
            "No center tap on the focused domain input")
    trace.visible("Rules are active.", "Rules are off.", "Force TCP fallback", "1 shown", "2 selected")
    rules = [r["routing"]["rules"] for r in trace.data("routing", "show")]
    exported = json.loads(private_document(trace, "routing-private.json", "routing", "export"))
    require(exported.pop("exported_at") and exported ==
            dict(type="vpn_control_routing_rules", version=7, rules=rules[1]),
            "Private routing export differs from the displayed or committed rules")
    catalog = trace.data("routing", "apps", "list")[0]["apps"]
    full = {row["package"] for row in catalog}
    chosen = unique(list(set(rules[5]["proxy_packages"]) - set(rules[6]["proxy_packages"])),
                    "Filtered assignment did not affect exactly one app")
    outside = unique(rules[6]["proxy_packages"], "Hidden assignment missing")
    domain = "direct.example.test"
    entered = unique([t for t, cmd, _ in trace.shell if cmd == ["input", "keyevent", "KEYCODE_ENTER"]],
                     "Expected one domain commit by Enter")
    next_tap = min(t for t in trace.controls if t > entered)
    require(any(entered < t < next_tap and visible(tree, domain) for t, tree in trace.views),
            "The saved domain was not visible after Enter and before the next gesture")
    require({chosen, outside} <= full and rules[0]["ignore_rules"] is True and rules[1]["ignore_rules"] is False
            and [r["direct_domain_suffixes"] for r in rules[1:4]] == [[domain], [], [domain]]
            and rules[4]["block_quic_udp_443"] is True and set(rules[5]["proxy_packages"]) == {chosen, outside}
            and rules[7]["proxy_packages"] == [chosen] and rules[-1]["proxy_packages"] == [outside]
            and rules[-1]["direct_domain_suffixes"] == [domain] and rules[-1]["ignore_rules"] is False
            and rules[-1]["block_quic_udp_443"] is True, "Routing or assignment state differs")
    filtered = unique(trace.data("routing", "apps", "list", "--search", chosen)[0]["apps"], "Filter was ambiguous")
    require(filtered["package"] == chosen and filtered["selected"] is True, "Unexpected filtered catalog")
    return dict(assigned=outside, filtered=chosen, direct=domain, clipboard=True)


def refresh_target(trace, api):
    base, fetches = endpoint(trace, api, "AB")
    original, current = base + "secondary", base + "primary"
    trace.tapped("Profile", "Rename subscription", "Save", "Cancel", "Refresh Active")
    add, reply, _ = unique([item for item in trace.writes.values() if item[0][4:6] == ("subscriptions", "add")],
                           "Missing original subscription")
    source = reply["data"]["id"]
    edit, updated, job = unique([item for item in trace.writes.values() if item[0][4:6] == ("subscriptions", "update")],
                                "Missing same-ID source change")
    require(source and add[6:] == ("--source", original, "--name", "Prior")
            and edit[6:] == (source, "--source", current, "--name", "Remote") and updated["data"]["id"] == source
            and len(fetches) == 1 and fetches[0]["name"] == "primary", "Refresh used an unexpected URL or identity")
    shown, = trace.data("subscriptions", "show", source)
    require(shown["id"] == source and shown["name"] == "Remote" and shown["source"] == current,
            "The stale subscription save changed the selected target")
    drafts = [when for when, tree in trace.views if any(
        n.get("package") == PACKAGE and n.get("class") == "android.widget.EditText" and n.get("text") == original
        for n in tree.iter("node"))]
    rejection = min(when for when, result in trace.reads["operations", "list"] if any(
        op["operation"] == "subscriptions.update" and op["code"] == "CONFLICT"
        for op in result["data"]["operations"]))
    require(drafts and min(drafts) < job["startedNs"] < job["endedNs"] < rejection < max(drafts),
            "Original draft was not retained across a stale save")
    return source


def operations(trace, api):
    source = refresh_target(trace, api)
    candidates = [entry for data in trace.data("operations", "list") for entry in data["operations"]
                  if entry["final"] is False]
    active = unique(candidates, "Missing unambiguous in-progress operation")
    handle = active["id"]
    require(active["operation"] == "subscriptions.refresh" and active["phase"] == "running"
            and active["totalUnits"] == 1 and active["completedUnits"] == 0 and active["cancellable"] is True,
            "Refresh progress unavailable")
    brief = unique(trace.data("operations", "wait", handle), "Missing terminal wait")
    status, missing = [reply for _, reply in trace.reads["operations", "status", handle]]
    require(status["controllerId"] == trace.owners[0] and status["operationId"] == handle
            and status["data"] == brief and brief["committed"] is True and brief["refreshedCount"] == 1
            and brief["failedCount"] == 0 and brief["subscriptions"][0]["locationCount"] == 2
            and brief["subscriptions"][0]["id"] == source
            and missing["controllerId"] == trace.owners[1] and missing["code"] == "NOT_FOUND",
            "Retained or replaced operation identity differs")
    args, rejected, _ = unique([row for row in trace.writes.values() if row[1]["code"] == "BUSY"],
                               "Missing busy guard rejection")
    require(args == ("--controller-id", trace.owners[0], "--if-revision", "2", "settings", "set",
                     "validation.retry-count", "2") and rejected["controllerId"] == active["controllerId"]
            == trace.owners[0], "The rejected write did not address the in-progress operation's owner")
    live = unique([row for _, row in trace.reads["operations", "list"] if active in row["data"]["operations"]],
                  "No live operation observation")
    wait = unique(trace.reads["operations", "wait", handle], "Missing operation wait")[1]
    for first, second in ((live, rejected), (status, wait)):
        a, b = trace.intervals[first["requestId"]], trace.intervals[second["requestId"]]
        require(max(a[0], b[0]) < min(a[1], b[1]), "The independent client requests did not overlap")
    stale = unique(trace.reads["--controller-id", trace.owners[0], "status"], "Missing stale owner inspection")[1]
    require(rejected["operationId"] is None and rejected["configurationRevision"] == 2
            and stale["controllerId"] == trace.owners[1] and stale["code"] == "CONFLICT"
            and len(trace.data("locations", "list")[-1]["locations"]) == 2
            and trace.data("settings", "show", "validation.retry-count") == [{"validation.retry-count": 1}],
            "Concurrent or stale guard was not enforced")
    return dict(blocked=rejected["requestId"], completed=handle, previousRejected=stale["requestId"])


def diagnostics(trace, api, target, row):
    trace.tapped("Stats", "Main", "Export Diagnostics")
    trace.visible("Session", "Stopped", "Connection Log")
    stats, logs = trace.data("stats")[0], trace.data("logs", "--limit", "10")[0]
    require(stats["running"] is False and stats["successfulStarts"] == stats["successfulStops"] == 0
            and len(logs["entries"]) <= 10 and SECRET not in json.dumps(logs), "Log or statistics evidence differs")
    require(any(ONE + "?token=" + SECRET in key for key, _, _ in trace.writes.values()),
            "No sensitive source in redaction fixture")
    handle = row["operation"]
    require("content" not in trace.data("operations", "status", handle)[0], "Status returned report content")
    packages = {"android", "com.android.intentresolver", "com.google.android.intentresolver"}
    chooser = [when for when, tree in trace.views if any(
        n.get("package") in packages and any("diagnostics" in text.casefold() for text in labels(n))
        for n in tree.iter("node")
    )]
    status = unique(trace.reads["operations", "status", handle], "Missing diagnostics status")[0]
    require(chooser and max(chooser) < status, "Missing system share chooser")
    gestures = [(when, args) for when, args, _ in trace.shell if min(chooser) < when < status and args[0] == "input"]
    back, key = unique(gestures, "Unexpected action while sharing diagnostics")
    require(key == ["input", "keyevent", "KEYCODE_BACK"] and any(max(chooser) < t < back for t in trace.dumps)
            and any(back < t < status and any(n.get("package") == PACKAGE and "Export Diagnostics" in labels(n)
                                              for n in tree.iter("node")) for t, tree in trace.views),
            "Missing share chooser cancellation or return to the application")
    first, second = [private_document(trace, f"retained-{i}.txt", "operations", "wait", handle) for i in (1, 2)]
    require(first == second, "Retained GUI diagnostics differ")
    reports = [first, private_document(trace, "cli-report.txt", "diagnostics", "export")]
    for raw in reports:
        text = raw.decode()
        required = {"package=" + PACKAGE, "version_name=" + target["version"],
                    "version_code=" + str(target["versionCode"]), "debug=false", "subscriptions_count=1",
                    f"android_sdk={api}"}
        require(text.startswith("VPN Control diagnostics\n") and SECRET not in text and required <= set(text.splitlines()),
                "Invalid diagnostic identity or secret disclosure")
    return dict(chooserCancelled=True, reports=[hashlib.sha256(data).hexdigest() for data in reports])


def validate_product(case: str, measurements: dict, *, api: int, artifacts: dict, evidence: Path) -> None:
    require(case in EXPECTED and measurements["case"] == case and api in (29, 35), "Unsupported product scenario")
    terminal = measurements["terminal"]
    deployment = terminal["deployment"]
    lease = record(evidence / "deployment.json")["lease"]
    require(lease["bootId"] == deployment["bootId"] and lease["binding"]["api"] == api
            and all(lease["binding"][key] == deployment[key] for key in ("avd", "serial")), "Unbound guest identity")
    trace = Trace(evidence, deployment["serial"], measurements["epochs"], api, lease=lease)
    requires_tls = case in {"P04", "P09"}
    require(trace.transitions == (["root", "unroot"] * 2 if requires_tls else [])
            and len(trace.preflight) == (2 if requires_tls else 0),
            "Unexpected private certificate fixture lifecycle")
    trace.actions(case, measurements, api, artifacts["target"])
    require(trace.data("source", "show")[0] == {"mode": "subscription", "subscriptionId": ""}
            and trace.data("subscriptions", "list")[0]["subscriptions"] == []
            and trace.data("locations", "list")[0]["locations"] == []
            and trace.data("operations", "list")[0]["operations"] == [], "Unexpected application baseline")
    procedures = {"P01": sources, "P02": subscriptions, "P03": subscriptions_import,
                  "P04": lambda t: locations(t, api), "P05": location_transfer, "P06": settings,
                  "P07": dns, "P08": routing, "P09": lambda t: operations(t, api),
                  "P10": lambda t: diagnostics(t, api, artifacts["target"], measurements["actions"][1])}
    require(procedures[case](trace) == measurements["observations"], "Product summary differs from raw results")
