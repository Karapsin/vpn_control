"""Reconstruct native runtime evidence from captured commands, not a driver's verdict."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shlex

from scripts.android_parity import PACKAGE, _record, digest, raw_commands, require
from scripts.android_parity_installer_tls import verified_adbd
from scripts.android_parity_runtime_observers import _status_reader, stream_checks
from scripts.android_parity_runtime_peers import TARGET, confirm_traffic
from scripts.android_parity_runtime_probe import PACKAGES, SOURCE, frozen_inputs, parse_observation

_EXITS = {"OK": 0, "ACCEPTED": 0, "INVALID_ARGUMENT": 1, "INTERACTION_REQUIRED": 1, "PERMISSION_DENIED": 1,
          "PERSISTENCE_FAILED": 1,
          "RUNTIME_FAILED": 1, "NOT_FOUND": 1, "CONFLICT": 1, "CANCELLED": 130, "TIMEOUT": 2, "OUTCOME_UNKNOWN": 2}
_TLS = {"R05", "R06", "R08", "R09", "R10", "R11", "R12", "R14", "R16"}


def _object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate observation key")
    return result


def _lines(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "Missing raw event journal")
    raw = path.read_bytes()
    require(raw.endswith(b"\n"), "Partial event journal")
    return [json.loads(line, object_pairs_hook=_object) for line in raw.splitlines()]


def _body(blob):
    return json.loads(blob, object_pairs_hook=_object)


def _valid_history(entries):
    ids = set()
    for item in entries:
        require(item["id"] and item["id"] not in ids and item["requestId"] and item["controllerId"]
                and item["final"] is True and item["code"] in _EXITS and
                item["code"] not in {"TIMEOUT", "OUTCOME_UNKNOWN", "ACCEPTED"} and item["phase"] ==
                ("succeeded" if item["code"] == "OK" else "cancelled" if item["code"] == "CANCELLED" else "failed"),
                "Incomplete, repeated or contradictory owner operation")
        ids.add(item["id"])


class Trace:
    def __init__(self, case, evidence, api, target):
        self.root, self.case, self.api = evidence, case, api
        deploy = _record(evidence / "deployment.json")["lease"]
        binding = deploy["binding"]
        self.serial = binding["serial"]
        before = _record(evidence / "runtime-before.json")
        require(case == before["case"] and before == _record(evidence / "runtime-after.json"),
                "Application, emulator or generation changed")
        device, installed = before["device"], before["artifact"]
        require(api == binding["api"] == device["api"] and api in (29, 35)
                and device["bootId"] == deploy["bootId"] and self.serial == device["serial"]
                and binding["avd"] == device["avd"] and device["uid"] == "2000"
                and installed["installedSha256"] == target["sha256"] and target["package"] == PACKAGE
                and all(installed[k] == v for k, v in target.items()), "Unexpected device or artifact binding")
        self.commands = list(verified_adbd(raw_commands(evidence), lease=deploy))
        self.shell, self.public, self.watches, self.screens = [], [], {}, []
        self.ui = []
        uid = None
        for command in self.commands:
            args, out = command["argv"], command["stdout"]
            binary = Path(args[0]).name
            if binary == "adb":
                require(args[1:3] == ["-s", self.serial], "ADB command targeted another deployment")
                if args[3:5] == ["shell", "-T"]:
                    words = shlex.split(args[5]) if len(args) == 6 else args[5:]
                    text = out.decode().strip()
                    self.shell.append((words, text, command))
                    if words == ["id", "-u"]:
                        uid = text
                    if words[:2] == ["am", "broadcast"]:
                        require(uid == "2000", "Probe executed outside the public shell")
                if args[3:] == ["exec-out", "screencap", "-p"]:
                    self.screens.append(command)
                if args[3:6] == ["exec-out", "uiautomator", "dump"]:
                    self.ui.append(out.decode())
            if binary != "vpn-control":
                continue
            require(uid == "2000" and args[1:4] == ["--android", "--serial", self.serial],
                    "CLI command not bound to the public Android shell")
            if args[4:] == ["diagnostics", "export", "--output", "-"]:
                require(case in ("R13", "R14") and command["returncode"] == 0 and out, "Invalid diagnostic export")
                continue
            require(args[4] == "--json", "Expected structured runtime evidence")
            action = args[5:]
            if "--watch" in action or "--follow" in action:
                require(case == "R15" and command["returncode"] == 130 and action[0] not in self.watches
                        and (command["path"] / "detach.json").is_file(), "Missing stream detachment")
                self.watches[action[0]] = _lines(command["path"] / "stdout")
                continue
            row = _body(out)
            require(row["schemaVersion"] == 1 and row["requestId"] and row["code"] in _EXITS and
                    _EXITS[row["code"]] == command["returncode"] and row["ok"] is (row["code"] in {"OK", "ACCEPTED"}),
                    "Inconsistent CLI envelope or exit")
            if row["code"] in {"OUTCOME_UNKNOWN", "TIMEOUT"}:
                require(case == "R16" and row["operationId"] and row["final"] is False, "Unresolved CLI outcome")
            else:
                require(row["controllerId"] and row["final"] is (row["code"] != "ACCEPTED") and
                        type(row["configurationRevision"]) is int, "Missing controller, revision or completion")
            self.public.append((action, row, command))
        require(uid == "2000" and self.texts("cat", "/proc/sys/kernel/random/boot_id").count(device["bootId"]) >= 2
                and self.texts("sha256sum", installed["path"]).count(target["sha256"] + "  " + installed["path"]) >= 2,
                "Missing independent pre/post identity checks")
        self.status = self.rows("status")
        require(len(self.status) >= 2 and all(x["code"] == "OK" and x["data"]["runtimeRunning"] is False and
                x["data"]["runtimeObservation"] == "stopped" and x["data"]["runtimeId"] is None
                for x in (self.status[0], self.status[-1])), "Missing disconnected entry or exit status")
        if case in _TLS:
            trust, = evidence.glob("tls-*")
            setup, cleanup = _record(trust / "public-shell.json"), _record(trust / "trust-removed.json")
            require(setup["uid"] == cleanup["uid"] == 2000 and setup["boot"] == cleanup["boot"] == device["bootId"]
                    and setup["serial"] == self.serial and setup["sha256"] == cleanup["sha256"],
                    "Guest TLS setup and removal are not paired")

    def rows(self, *action):
        return [row for args, row, _ in self.public if args == list(action)]

    def texts(self, *action):
        return [text for words, text, _ in self.shell if words == list(action)]

    def operation(self, identity, code):
        rows = [row for _, row, _ in self.public if row.get("operationId") == identity and row["code"] == code]
        require(identity and rows, "Missing original operation")
        return rows[-1]

    def gui(self, identity, action, label):
        """Independently bind the new receipt to a tap between two native history reads."""
        matches = [i for i, (args, row, _) in enumerate(self.public) if args == ["operations", "list"]
                   and any(item["id"] == identity for item in row["data"]["operations"])]
        require(matches and matches[0] > 0, "Missing owner observation before the native action")
        i = matches[0]
        earlier, pre, start = self.public[i - 1]
        _, later, end = self.public[i]
        require(earlier == ["operations", "list"] and pre["controllerId"] == later["controllerId"],
                "Competing command or owner change during native input")
        previous = {item["id"] for item in pre["data"]["operations"]}
        item, = [row for row in later["data"]["operations"] if row["id"] not in previous]
        require(item["id"] == identity and item["operation"] == action and item["requestId"]
                and item["controllerId"] == later["controllerId"] and
                self.rows("operations", "wait", identity)[0]["code"] == "OK", "Native result was replaced")
        packages = {"com.android.documentsui", "com.google.android.documentsui"} if action == "ssh.key.import" else {PACKAGE}
        self.tap(start, end, packages, label)

    def tap(self, start, end, packages, label):
        from xml.etree import ElementTree
        from scripts.android_parity_product import bounds, visible
        from scripts.android_parity_runtime import consent_button
        candidates = []
        for raw in self.commands:
            if not (start["endedNs"] < raw["startedNs"] <= raw["endedNs"] < end["startedNs"]):
                continue
            args = raw["argv"]
            if args[3:6] == ["exec-out", "uiautomator", "dump"] and b"</hierarchy>" in raw["stdout"]:
                xml = raw["stdout"][raw["stdout"].index(b"<?xml"):].split(b"</hierarchy>", 1)[0] + b"</hierarchy>"
                tree = ElementTree.fromstring(xml)
                if label is None:
                    nodes = [n for n in tree.iter("node") if n.get("package") in packages]
                    candidates = [bounds(consent_button(nodes, True))] if nodes else []
                else:
                    candidates = [bounds(node) for node in visible(tree, label, package=None)
                                  if node.get("enabled") == "true" and node.get("package") in packages]
            if args[3:5] == ["shell", "-T"]:
                words = shlex.split(args[5])
                if words[:2] == ["input", "tap"] and raw["returncode"] == 0:
                    x, y = map(int, words[2:])
                    if any(left <= x < right and top <= y < bottom for left, top, right, bottom in candidates):
                        return
        raise AssertionError("No native tap on the claimed visible control")

    def stale(self, identity, label):
        """Only the independent CLI revision may commit across a stale consent result."""
        i, = [i for i, (args, row, _) in enumerate(self.public)
              if args == ["settings", "set", "mode", "proxy-only"] and row["operationId"] == identity]
        window = self.public[i - 2:i + 4]
        require(len(window) == 6 and all(window[n][0] == ["operations", "list"] for n in (0, 1, 3, 4))
                and window[5][0] == ["status"], "Missing owner history around the permission result")
        prior, presented, change, staged, returned, status = [row for _, row, _ in window]
        revision = prior["configurationRevision"]
        require(len({row["controllerId"] for _, row, _ in window}) == 1 and
                [row["configurationRevision"] for _, row, _ in window] == [revision] * 2 + [revision + 1] * 4 and
                prior["data"] == presented["data"] and staged["data"] == returned["data"] and
                status["data"]["configuredMode"] == "proxy-only" and not status["data"]["runtimeRunning"],
                "Stale consent changed the original operation set, owner or runtime")
        old, new = prior["data"]["operations"], staged["data"]["operations"]
        _valid_history(new)
        require(new and new[:-1] == old and new[-1]["id"] == identity and
                new[-1]["requestId"] == change["requestId"] and new[-1]["code"] == change["code"] == "OK",
                "Unproven configuration change or additional activation")
        self.tap(window[0][2], window[1][2], {PACKAGE}, label)
        self.tap(window[3][2], window[4][2], {"com.android.vpndialogs"}, None)

    def verify_results(self, result):
        readings = [dict(controllerId=row["controllerId"], revision=row["configurationRevision"], **row["data"])
                    for row in self.status]
        # There can also be setup, teardown and observer reads. Match each
        # reported generation to a distinct raw foreground read in order.
        for state in result["states"]:
            require(state in readings, "Runtime state not backed by an independent status read")
            readings = readings[readings.index(state) + 1:]
        require(result["states"] and result["states"][-1]["runtimeObservation"] == "stopped",
                "Runtime was not observed stopped at completion")
        history = self.rows("operations", "list")
        require(history and history[-1]["data"]["operations"] == result["operations"], "Missing owner readback")
        _valid_history(result["operations"])
        for _, row, _ in self.public:
            if row["code"] not in {"ACCEPTED", "OUTCOME_UNKNOWN", "TIMEOUT"}:
                continue
            terminal = [item for listing in history for item in listing["data"]["operations"]
                        if row["operationId"] == item["id"] and item["final"]]
            require(terminal and len({item["controllerId"] for item in terminal}) == 1,
                    "No matching terminal owner operation")
            _valid_history([terminal[-1]])
            if row["code"] == "ACCEPTED":
                require(terminal[-1]["requestId"] == row["requestId"] and
                        terminal[-1]["controllerId"] == row["controllerId"], "Accepted request was replaced")

    def verify_runtime(self, result):
        requests = [row["requestId"] for _, row, _ in self.public]
        require(len(set(requests)) == len(requests), "A public request was replayed")
        if self.case == "R01":
            require([args for args, _, _ in self.public] == [["status"], ["capabilities"], ["status"]]
                    and all(row["operationId"] is None for _, row, _ in self.public),
                    "Unexpected operation during authorization checks")
            return
        self.verify_results(result)
        history, snapshots = _history(self.public)
        submitted, waited, refused = {}, {}, []
        for index, (args, row, raw) in enumerate(self.public):
            action = _action(args)
            op = row["operationId"]
            if op is None:
                if action in _READS:
                    require(row["code"] == "OK", "An owner read failed")
                else:
                    # A pre-admission refusal has no ledger entry. Preserve the
                    # request identity from the CLI child's original exit receipt.
                    refused.append((args, row["code"]))
                    _refusal(self.case, result, refused[-1], row, raw)
                continue
            item = history.get(op)
            require(item is not None, "No final owner history for this operation")
            if action in ("operations.wait", "operations.status"):
                require(args[-1] == op, "Operation readback targeted a different handle")
                if row["code"] in ("OUTCOME_UNKNOWN", "TIMEOUT"):
                    require(self.case == "R16" and item["controllerId"] == result["owner"]
                            and op == result["operationId"], "Unresolved observer for another operation")
                    continue
                if action == "operations.wait":
                    waited.setdefault(op, []).append(index)
                else:
                    # The scheduled worker's handle must be discovered before
                    # polling. A later list after a policy edit cannot supply it.
                    previous, listing, _ = self.public[index - 1]
                    require(self.case == "R12" and index > 0 and previous == ["operations", "list"]
                            and item in listing["data"]["operations"], "Unobserved worker operation")
            else:
                require(op not in submitted and action == item["operation"] and row["requestId"] == item["requestId"]
                        and row["controllerId"] == item["controllerId"], "Repeated or unmatched CLI submission")
                submitted[op] = (index, row["code"])
                if row["code"] == "ACCEPTED":
                    continue
            require(all(row[key] == item[key] for key in
                        ("controllerId", "configurationRevision", "restartRequired", "final", "code")),
                    "Terminal CLI result disagrees with the owner")
        require(len(refused) == {"R02": 4, "R16": 2}.get(self.case, 0), "Unexpected refusal count")
        for op, (start, code) in submitted.items():
            if code == "ACCEPTED":
                require(len(waited.get(op, [])) == 1 and waited[op][0] > start,
                        "Accepted action lacks an independent terminal wait")
        for index, owner, ids in snapshots:
            earlier = [op for op, (start, _) in submitted.items()
                       if start < index and history[op]["controllerId"] == owner]
            require([op for op in ids if op in submitted] == earlier,
                    "Owner history omitted or reordered submitted actions")
        _other_actions(self, result, [item for op, item in history.items() if op not in submitted])


_READS = {"status", "logs", "locations.list", "operations.list", "routing.apps.list", "settings.show",
          "ssh.key.status", "subscriptions.list", "subscriptions.show"}


def _action(args):
    while args and args[0].startswith("--"):
        option = args[0]
        require(option in {"--async", "--interactive", "--controller-id", "--timeout-seconds"},
                "Unknown leading CLI option")
        args = args[2:] if option in {"--controller-id", "--timeout-seconds"} else args[1:]
    parts = 3 if args[0] in ("routing", "ssh") else 1 if args[0] in ("logs", "find-best") else 2
    return ".".join(args[:parts])


def _refusal(case, result, attempt, row, raw):
    allowed = (case == "R02" and attempt == (["on"], "INTERACTION_REQUIRED")) or (
        case == "R16" and row["controllerId"] == result["successor"] and attempt in (
            (["--controller-id", result["owner"], "settings", "set", "mode", "vpn"], "CONFLICT"),
            (["operations", "status", result["operationId"]], "NOT_FOUND")))
    require(allowed and hashlib.sha256(raw["stdout"]).hexdigest() == _record(raw["path"] / "exit.json")["stdout"],
            "Unexpected or unbound pre-admission refusal")


def _history(public):
    """These short cases stay within owner retention. Each epoch must close its own ledger."""
    latest, prior, snapshots = {}, {}, []
    for index, (args, row, _) in enumerate(public):
        if args != ["operations", "list"]:
            continue
        owner, items = row["controllerId"], row["data"]["operations"]
        ids = [item["id"] for item in items]
        seen = prior.get(owner, [])
        require(len(set(ids)) == len(ids) and ids[:len(seen)] == seen, "Missing or repeated owner entries")
        snapshots.append((index, owner, ids))
        prior[owner] = ids
        for item in items:
            old = latest.get(item["id"])
            require(item["controllerId"] == owner and (old is None or old == item or
                    (not old["final"] and all(item[key] == old[key] for key in
                                             ("controllerId", "operation", "requestId")))),
                    "Operation changed identity or terminal result")
            latest[item["id"]] = item
    _valid_history(latest.values())
    require(len({item["requestId"] for item in latest.values()}) == len(latest),
            "Owner admitted a repeated request")
    return latest, snapshots


def _other_actions(trace, result, items):
    """Account for native taps, WorkManager and non-JSON diagnostic exports exactly once."""
    case, expected = trace.case, []
    if case == "R02":
        expected = [("off", result["stopProxy"])]
    if case == "R03":
        start, stop = items
        expected = [("on", start["id"]), ("off", stop["id"])]
        states = [(row["data"]["runtimeRunning"], raw) for args, row, raw in trace.public if args == ["status"]]
        begin, end = [(a, b) for (old, a), (new, b) in zip(states, states[1:]) if old != new]
        trace.tap(*begin, {PACKAGE}, "Start Proxy")
        trace.tap(*end, {PACKAGE}, "Stop Proxy")
    if case == "R08":
        row = result["searches"]["disconnected"]
        expected = [("operations.cancel", row["guiCancel"]), ("find-best", row["succeeded"])]
    if case == "R10":
        expected = [("locations.benchmark", result["recovered"])]
    if case == "R12":
        expected = [("subscriptions.refresh", result[mode]["operation"]) for mode in ("connected", "cold")]
    if case == "R13":
        expected = [("ssh.key.import", result["replacement"]), ("restart", result["restart"])]
    if case in ("R13", "R14"):
        exports = [raw for raw in trace.commands if raw["argv"][4:] == ["diagnostics", "export", "--output", "-"]]
        require(len(items) == len(expected) + len(exports) and
                (len(exports) == 1 if case == "R13" else len(exports) >= 2), "Unmatched diagnostic export")
        expected += [("diagnostics.export", item["id"]) for item in items[-len(exports):]]
    require([(item["operation"], item["id"]) for item in items] == expected
            and all(item["code"] == "OK" for item in items), "Unaccounted or missing non-CLI owner action")


def verify_frozen_probes(evidence, frozen, commands):
    """Bind the measured pair to the sealed APKs independently of the app's product signature."""
    tools = frozen["tooling"]
    root = Path(tools["family"]) / "probes"
    sdk = Path(tools["sdk"])
    build = sdk / "build-tools/35.0.0"
    files = tools["files"]["probes"]
    proof = evidence / "probe-manifest.json"
    manifest = _record(proof)
    pair = manifest["packages"]
    require(digest(proof) == files["probes.json"]["sha256"] and manifest["inputs"] == frozen_inputs(frozen)
            and pair.keys() == PACKAGES.keys() and len({p["signer"] for p in pair.values()}) == 1,
            "Probe manifest or source differs from the frozen pair")
    serial = _record(evidence / "deployment.json")["lease"]["binding"]["serial"]
    adb = [str(sdk / "platform-tools/adb"), "-s", serial]
    paths = {name: str(root / (name + ".apk")) for name in PACKAGES}
    expected = []
    for name, package in PACKAGES.items():
        require(pair[name]["package"] == package and pair[name]["signer"] != frozen["packages"]["target"]["signerSha256"]
                and pair[name]["sha256"] == files[name + ".apk"]["sha256"], "Unregistered ordinary APK")
        expected.append([str(build / "apksigner"), "verify", "--print-certs", paths[name]])
        expected.append([str(build / "aapt"), "dump", "badging", paths[name]])
    expected.extend([*adb, "install", "--no-streaming", path] for path in paths.values())
    expected.extend([*adb, "uninstall", package] for package in PACKAGES.values())
    actual = []
    for job in commands:
        argv = job["argv"]
        name = Path(argv[0]).name
        if name == "adb" and argv[3:4] in (["install"], ["uninstall"]):
            require(job["stdout"].strip().splitlines()[-1:] == [b"Success"], "Unacknowledged probe operation")
        elif name in {"apksigner", "aapt"} and Path(argv[-1]).stem in PACKAGES:
            role = Path(argv[-1]).stem
            output = job["stdout"].decode()
            if name == "apksigner":
                require(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", output) == [pair[role]["signer"]],
                        "Probe signature mismatch")
            else:
                require(f"package: name='{PACKAGES[role]}'" in output and "application-debuggable" not in output
                        and set(re.findall(r"uses-permission: name='([^']+)'", output)) ==
                        {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"},
                        "Unexpected ordinary application permissions")
        else:
            continue
        require(job["returncode"] == 0 and job["input"] is None, "Failed probe verification")
        actual.append(argv)
    require(actual == expected, "Missing or replaced probe installation, signature or removal")


def _frozen_ssh(evidence, tools, commands):
    pins = tools["sshTools"]
    server = pins["sshd"]["path"]
    intent = _record(evidence / "ssh-intent.json")
    actor = _record(evidence / "ssh-actor.json")
    start = _record(evidence / "ssh-startup.json")
    end = _record(evidence / "ssh-exit.json")
    require(intent["server"] == pins["sshd"]["sha256"] and intent["keygen"] == pins["ssh-keygen"]["sha256"]
            and actor["exe"] == server and start["readiness"] == "ready"
            and start["logPath"] == str(evidence / "ssh.log")
            and start["pid"] == actor["pid"] == end["pid"] and end["returncode"] == 0,
            "OpenSSH peer differs from the qualified executable")
    require(type(end.get("reapedSessions")) is int and end["reapedSessions"] >= 0
            and end.get("logSha256") == digest(evidence / "ssh.log"),
            "SSH session cleanup is missing or its log changed after shutdown")
    jobs = [j for j in commands if Path(j["argv"][0]).name in {"ssh-keygen", "sshd"}]
    require(len(jobs) == 5 and all(j["returncode"] == 0 and j["input"] is None for j in jobs),
            "Missing or repeated SSH key generation or configuration check")
    root = Path(jobs[0]["argv"][-1]).parent
    expected = [[pins["ssh-keygen"]["path"], "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f",
                 str(root / name)] for name in ("host", "old", "new", "other")]
    expected.append([server, "-t", "-f", str(root / "sshd_config")])
    require(root.parent == evidence and root.name.startswith("private-ssh-")
            and [j["argv"] for j in jobs] == expected, "Unenrolled SSH tool or unrelated private material")


def verify_frozen(case, evidence, frozen):
    commands = list(raw_commands(evidence))
    verify_frozen_probes(evidence, frozen, commands)
    tools = frozen["tooling"]
    if case in {"R13", "R14"}:
        _frozen_ssh(evidence, tools, commands)
    if case == "R06":
        peer = evidence / "protocol-peer"
        binary = str(Path(tools["family"]) / "sing-box")
        intent, actor, ready, end = [_record(peer / (name + ".json")) for name in ("intent", "actor", "ready", "exit")]
        require(intent["argv"] == [binary, "run", "-c", "stdin"] and intent["sha256"] == tools["peerSha256"]
                and actor["exe"] == binary and actor["pid"] > 0 and actor["start"] > 0
                and intent["ports"] == ready["ports"] and len(set(ready["ports"])) == 4
                and intent["startNs"] < ready["readyNs"] < end["endNs"] and end["returncode"] == 0
                and all(digest(peer / key) == end[key] for key in ("stdout", "stderr")),
                "Protocol peer did not run the enrolled sing-box executable")


def _probes(trace, target, frozen=None):
    roles = _lines(trace.root / "probe-ownership.jsonl")
    manifest = _record(trace.root / "probe-manifest.json")
    if frozen is None:
        require(manifest["inputs"] == {name: digest(SOURCE / name) for name in
                ("AndroidManifest.xml", "Probe.java", "Launcher.java")}, "Different ordinary app source")
    else:
        verify_frozen(trace.case, trace.root, frozen)
    uids = {}
    for role, package in PACKAGES.items():
        rows = [entry for entry in roles if entry["role"] == role]
        require([x["phase"] for x in rows] == ["install", "verified", "uninstall", "removed"],
                "Missing probe installation or cleanup")
        identity = manifest["packages"][role]
        uid = rows[1]["uid"]
        uids[role] = uid
        require(identity["package"] == package and identity["signer"] != target["signerSha256"]
                and all(all(row[key] == value for key, value in identity.items()) for row in rows)
                and rows[0]["uid"] is None and all(x["uid"] == uid for x in rows[1:]), "Unexpected probe owner")
        signatures = [c["stdout"].decode() for c in trace.commands if Path(c["argv"][0]).name == "apksigner"
                      and Path(c["argv"][-1]).name == role + ".apk" and c["returncode"] == 0]
        require(len(signatures) == 1 and f"certificate SHA-256 digest: {identity['signer']}" in signatures[0],
                "Probe signature missing")
        paths = trace.texts("pm", "path", package)
        require(len(paths) == 2 and paths[0] == paths[1] and paths[0].startswith("package:/data/app/"),
                "Probe path changed during the run")
        path = paths[0].removeprefix("package:")
        require(trace.texts("sha256sum", path) == [identity["sha256"] + "  " + path] * 2 and
                trace.texts("pm", "list", "packages", "-U", package) == [f"package:{package} uid:{uid}"] * 2
                and trace.texts("pm", "list", "packages", package) == ["", ""], "Unverified probe bytes or cleanup")
    require(len(roles) == 8 and len(set(uids.values())) == 2, "Ordinary apps are not isolated")
    work = []
    ready = {}
    used = set()
    for command, text, raw in trace.shell:
        if command[:2] != ["am", "broadcast"]:
            continue
        if command[:5] == ["am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE", "-d"]:
            require(trace.case == "R13" and len(command) == 6 and raw["returncode"] == 0 and
                    re.fullmatch(r"file:///sdcard/Download/vpn-[a-f0-9]{12}\.txt", command[5]),
                    "Unexpected media scanner operation")
            continue
        role, = [name for name, package in PACKAGES.items() if package + "/org.vpncontrol.parity.Probe" in command]
        check = command[command.index("check") + 1]
        nonce = command[command.index("nonce") + 1]
        require(nonce not in used and raw["returncode"] == 0, "Repeated probe or failed transport")
        used.add(nonce)
        try:
            observation = parse_observation(text, role, uids[role], nonce, check)
        except AssertionError as error:
            if check != "network" or not str(error).endswith(("MissingActiveNetwork", "MissingCapabilities",
                                                             "MissingLinkProperties")):
                raise
            ready.pop(role, None)
            continue
        if trace.api == 29:
            require(observation["memoryClassMiB"] == 48 and observation["maxMemoryBytes"] == 48 * 1024 ** 2,
                    "Constrained application heap not observed")
        if check == "network":
            ready[role] = observation
        else:
            if check != "denied":
                require(role in ready and ready.pop(role)["vpn"] == observation["vpn"],
                        "Traffic preceded ordinary app network readiness")
            work.append((role, observation, raw))
    require(not ready, "Unconsumed network observation")
    return work


def _traffic(trace, result, observed):
    events = _lines(trace.root / "endpoints.jsonl")
    require(events[0]["kind"] == "ready" and sum(x["kind"] == "stopped" for x in events) == 1
            and not any(x["kind"] == "fixture-error" for x in events), "Fixture lifetime incomplete")
    samples = result["probes"]
    require(len(samples) == len(observed) and len(samples) > 3, "Incomplete traffic inventory")
    arrivals = {e["nonce"] for e in events if e["kind"] == "traffic"}
    require(arrivals == {sample["nonce"] for sample in samples if "body" in sample},
            "Unattributed socket arrival or missing token")
    for sample, (role, actual, command) in zip(samples, observed):
        require(sample == {**actual, **{k: sample[k] for k in ("startedNs", "finishedNs", "via", "transport")
                                        if k in sample}}, "Probe measurements differ from the raw ordinary UID result")
        check, via = sample["check"], sample["via"]
        start, end = sample["startedNs"], sample["finishedNs"]
        require(type(start) is int and type(end) is int and start < end, "Invalid measurement interval")
        hits = [x for x in events if x.get("nonce") == actual["nonce"]]
        require(all(start <= x["timeNs"] <= end and command["startedNs"] <= x["wallNs"] <= command["endedNs"]
                    for x in hits), "Endpoint observation falls outside its ordinary socket lifetime")
        if check == "dns":
            require(trace.case == "R05" and actual["resolved"] == TARGET and via == "A" and
                    any(x["qtype"] == 1 for x in hits) and all(x["kind"] == "dns" and x["via"] == via and
                    x["transport"] == sample["transport"] for x in hits), "Unproven secure resolver exchange")
        elif check.startswith("blocked-"):
            require(trace.case in ("R13", "R14") and via is None and not hits and sample["blocked"],
                    "Unexpected fallback in failed SSH session")
        else:
            confirm_traffic(actual, events, via, start, end)
            require((check == "direct") == (via == "direct"), "Wrong network used for direct traffic")
            if via != "direct":
                require(any(x["kind"] == "connect" and x["via"] == via and x["request"] == "traffic"
                            and start <= x["timeNs"] <= end for x in events), "Missing selected SOCKS request")
                require(hits[0]["relayed"] == (trace.case in ("R13", "R14")), "Unproven SSH route")
    require([r for r, _, _ in observed[:2]] == list(PACKAGES) and
            all(samples[i]["check"] == "direct" for i in (0, 1, -1)), "Missing direct routing baseline or cleanup")
    for prompt in result["prompts"]:
        path = trace.root / prompt["screen"]
        require(path.parent == trace.root and path.is_file() and not path.is_symlink()
                and prompt["button"] == ("android:id/button1" if prompt["granted"] else "android:id/button2")
                and any(screen["stdout"] == path.read_bytes() for screen in trace.screens),
                "Missing OS consent screenshot")
    return events


def _state_transitions(case, states):
    active = [s for s in states if s["runtimeRunning"]]
    require(active and all(s["runtimeObservation"] == "running" and s["runtimeId"] and
            s["activeMode"] in ("proxy-only", "vpn") and s["activeLocationId"] for s in active),
            "Missing observed native activation")
    if case in {"R03", "R04", "R05", "R06", "R07", "R09", "R11", "R13", "R14", "R15"}:
        require(any(s["restartRequired"] for s in active), "No observed live pending configuration")
    if case in {"R03", "R04", "R05", "R06", "R07", "R09", "R13", "R14", "R15"}:
        require(len({s["runtimeId"] for s in active}) >= 2, "Missing intentional runtime replacement")
    if case in ("R03", "R15"):
        a, b = active[0], active[-1]
        require(not a["restartRequired"] and not b["restartRequired"] and
                any(s["restartRequired"] and s["runtimeId"] == a["runtimeId"] and
                    s["activeLocationId"] == a["activeLocationId"] != s["selectedLocationId"] == b["activeLocationId"]
                    for s in active), "No exact A to pending B to confirmed B transition")
    return active


def _recovery(trace, result, active):
    loss = _record(trace.root / "loss-intent.json")
    previous, successor = result["portrait"]["pid"], result["successorPid"]
    require(loss == dict(pid=previous, runtimeId=active[0]["runtimeId"]), "Process-loss target mismatch")
    crash, = [raw for args, _, raw in trace.shell if args == ["am", "crash", "--user", "0", PACKAGE]]
    first_status = next(raw for args, _, raw in trace.public if raw["startedNs"] > crash["endedNs"])
    require(first_status["argv"][5:] == ["status"], "An owner mutation bootstrapped service recovery")
    interval = [(args, out, raw) for args, out, raw in trace.shell
                if crash["endedNs"] < raw["startedNs"] < first_status["startedNs"]]
    require(crash["returncode"] == 0 and any(args == ["pidof", PACKAGE] and out == successor
            for args, out, _ in interval), "No independently identified replacement process")
    records = [out for args, out, _ in interval if args == ["dumpsys", "activity", "services", PACKAGE]]
    require(any(f" {successor}:{PACKAGE}/" in state and "isForeground=true" in state for state in records),
            "Foreground service does not belong to the new process")
    starts = [raw for args, _, raw in interval if args == ["am", "start", "-W", "-n", PACKAGE + "/.MainActivity"]]
    if result["recovery"] == "launcher":
        start, = starts
        require(_record(trace.root / "relaunch-intent.json") == dict(pid=previous)
                and start["startedNs"] - crash["endedNs"] >= 35_000_000_000
                and any("app=null" in state and "nextRestartTime=--" in state and "crashCount=1" in state
                        for state in records)
                and any(args == ["pidof", PACKAGE] and not out and raw["endedNs"] < start["startedNs"]
                        for args, out, raw in interval), "Launcher recovery did not follow a confirmed dead service")
    else:
        require(result["recovery"] == "sticky" and not starts and not (trace.root / "relaunch-intent.json").exists(),
                "Claimed a sticky restart after visiting the launcher")
    rotation = [event for event in _lines(trace.root / "installer.jsonl") if event["stage"].startswith("rotation-")]
    require([event["stage"] for event in rotation] == ["rotation-intent", "rotation-restored"]
            and rotation[0]["original"] == rotation[1]["policy"] and
            trace.texts("settings", "put", "system", "user_rotation", "1") and
            trace.texts("settings", "put", "system", "user_rotation", "0"),
            "Missing rotation setup or restoration")
    require(len(trace.texts("am", "force-stop", PACKAGE)) >= 2 and trace.rows("off")[-1]["code"] == "OK" and
            len({active[-1]["controllerId"], trace.rows("off")[-1]["controllerId"],
                 trace.status[-1]["controllerId"]}) == 3, "Missing cold OFF or independent next launch")


def _isolated_routing(trace, samples, events):
    from scripts.android_parity_runtime import verify_probe_assignment
    setup = [(args, row, cmd) for args, row, cmd in trace.public
             if _action(args).startswith("routing.apps.") or _action(args) == "on"]
    require([args for args, _, _ in setup] == [
        ["routing", "apps", "set", "--input", "-"],
        ["routing", "apps", "list", "--search", "org.vpncontrol.parity"],
        ["--interactive", "on"]], "Missing VPN package assignment or activation")
    (_, changed, change), (_, listed, read), (_, started, start) = setup
    verify_probe_assignment("included", changed, listed)
    payload = json.dumps([PACKAGES["included"]]).encode()
    require(change["input"] == dict(size=len(payload), sha256=hashlib.sha256(payload).hexdigest()) and
            change["endedNs"] < read["startedNs"] and read["endedNs"] < start["startedNs"] and
            started["code"] == "OK" and started["controllerId"] == listed["controllerId"] and
            started["configurationRevision"] == listed["configurationRevision"],
            "VPN started without the verified assignment")
    require(len(samples) >= 4, "Missing VPN route controls")
    inside, outside = samples[2:4]
    require(inside["package"] == PACKAGES["included"] and inside["check"] == "vpn" and inside["via"] == "A"
            and outside["package"] == PACKAGES["excluded"] and outside["check"] == outside["via"] == "direct"
            and inside["uid"] != outside["uid"] and inside["networkHandle"] != outside["networkHandle"],
            "Missing isolated ordinary app routes")
    hits = {event["nonce"]: event["wallNs"] for event in events if event["kind"] == "traffic"}
    begin = start["endedNs"]
    if trace.case == "R07":
        statuses = [(row, raw) for args, row, raw in trace.public if args == ["status"] and raw["startedNs"] > begin]
        require(statuses, "Missing lifecycle activation status")
        status, command = statuses[0]
        require(status["controllerId"] == started["controllerId"] and
                status["configurationRevision"] == started["configurationRevision"] and
                status["code"] == "OK" and status["data"]["runtimeRunning"] is True and
                status["data"]["activeMode"] == "vpn",
                "Lifecycle probes did not follow the assigned VPN activation")
        boundaries = [raw["startedNs"] for args, _, raw in trace.shell
                      if args == ["am", "start", "-W", "-n", PACKAGE + "/.MainActivity"] and raw["startedNs"] > begin]
        begin = command["endedNs"]
    else:
        boundaries = [raw["startedNs"] for args, _, raw in trace.public
                      if args == ["settings", "apply", "--input", "-"]]
    require(boundaries and inside["nonce"] in hits and outside["nonce"] in hits and
            begin < hits[inside["nonce"]] < hits[outside["nonce"]] < boundaries[0],
            "Missing isolated route controls before the scenario began")


def _worker(trace, mode, row, event):
    from scripts.android_parity_runtime_refresh import workmanager_jobs
    cold = mode == "cold"
    intent = _record(trace.root / f"schedule-{event['via']}.json")
    times = (event["timeNs"] - intent["since"]) / 1_000_000_000
    require(row["oldPid"] == intent["pid"] and row["job"] == intent["job"] != row["following"] and
            times == row["elapsedSeconds"] >= 298 and (row["oldPid"] != row["pid"]) == cold
            and intent["mode"] == (None if cold else "vpn"), "Missing real delay or worker process handoff")
    moment = event["wallNs"]
    applied, start = [(value, cmd) for args, value, cmd in trace.public
                      if args == ["settings", "apply", "--input", "-"] and cmd["endedNs"] < moment][-1]
    off = next(cmd for args, _, cmd in trace.public
               if args == ["settings", "set", "refresh.policy", "off"] and cmd["startedNs"] > moment)
    require(applied["data"] == {"refresh.policy": "custom", "refresh.custom-hours": 5 / 60,
                                "refresh.find-best-after-refresh": False}
            and moment - start["startedNs"] >= 298_000_000_000
            and (row["controllerId"] != applied["controllerId"]) == cold,
            "Worker timing or owner disagrees with the confirmed five-minute policy")
    probes = [(args, text, cmd) for args, text, cmd in trace.shell if
              start["endedNs"] < cmd["startedNs"] <= cmd["endedNs"] < off["startedNs"]]
    pids = [(text, cmd) for args, text, cmd in probes if args == ["pidof", PACKAGE]]
    begin, = [cmd for args, _, cmd in probes if args == ["input", "keyevent", "KEYCODE_HOME"]]
    if cold:
        kill, = [cmd for args, _, cmd in probes if args == ["am", "kill", "--user", "0", PACKAGE]]
        require(any(text == row["oldPid"] and begin["endedNs"] < cmd["startedNs"] < kill["startedNs"]
                    for text, cmd in pids), "Missing original worker process")
        begin = next(cmd for text, cmd in pids if not text and cmd["returncode"] == 1
                     and cmd["startedNs"] > kill["endedNs"])
    require(begin["endedNs"] < moment and not any(begin["endedNs"] < cmd["startedNs"] < moment
            for _, _, cmd in trace.public) and not any(args[:2] == ["cmd", "jobscheduler"]
            for args, _, _ in trace.shell), "The worker delivery was not independent of the CLI")
    current, = [text for text, cmd in pids if cmd["startedNs"] > moment and cmd["returncode"] == 0]
    jobs = [(workmanager_jobs(text), cmd) for args, text, cmd in probes
            if args == ["dumpsys", "jobscheduler", PACKAGE] and cmd["returncode"] == 0]
    require(current == row["pid"] and any(names == [row["job"]] and cmd["endedNs"] < moment and
            (not cold or cmd["startedNs"] > begin["endedNs"]) for names, cmd in jobs)
            and jobs[-1][0] == [row["following"]] and jobs[-1][1]["startedNs"] > moment,
            "The original or successor OS job is missing")
    receipt, = trace.rows("operations", "status", row["operation"])
    require(receipt["code"] == "OK" and receipt["controllerId"] == row["controllerId"] and
            receipt["operationId"] == row["operation"] and receipt["data"]["committed"]
            and receipt["data"]["refreshedCount"] == 1, "Worker receipt mismatch")


def _special(trace, result, events):
    case, samples = trace.case, result["probes"]
    active = _state_transitions(case, result["states"])
    tunneled = [x for x in samples if x["check"] == "vpn"]
    explicit = [x["via"] for x in samples if x["check"] == "proxy"]
    traffic = [x for x in samples if x["check"] in {"vpn", "proxy"}]
    if case in {"R02", "R04", "R05", "R07", "R09", "R11", "R12", "R14"}:
        require(tunneled, "Proxy traffic cannot establish VPN ingress")
    require(traffic, "Runtime not independently exercised")
    if case == "R02":
        from scripts.android_parity_reset import os_idle
        require([x["granted"] for x in result["prompts"]] == [False, True, True, True] and
                trace.operation(result["denied"], "PERMISSION_DENIED") and trace.operation(result["granted"], "OK")
                and sum(row["code"] == "INTERACTION_REQUIRED" for row in trace.rows("on")) >= 4,
                "Consent denial, grant, foreground refusal or revocation missing")
        require(trace.texts("wm", "dismiss-keyguard") and any("Forget VPN" in xml for xml in trace.ui)
                and any("com.android.vpndialogs" in xml for xml in trace.ui), "Missing system surface proof")
        revoked = next(s for s in samples if s["check"] == "direct" and s["startedNs"] > tunneled[0]["finishedNs"])
        active_probe, = [x for cmd, _, x in trace.shell if tunneled[0]["nonce"] in cmd]
        direct_probe, = [x for cmd, _, x in trace.shell if revoked["nonce"] in cmd]
        snapshots = [(cmd, text) for cmd, text, raw in trace.shell
                     if cmd in (["ip", "link"], ["dumpsys", "activity", "services", PACKAGE])
                     and raw["returncode"] == 0 and active_probe["endedNs"] < raw["startedNs"]
                     and raw["endedNs"] < direct_probe["startedNs"]]
        require(len(snapshots) >= 2 and snapshots[-2][0] == ["ip", "link"] and
                snapshots[-1][0] == ["dumpsys", "activity", "services", PACKAGE], "Missing OS revocation inventory")
        os_idle(snapshots[-2][1], snapshots[-1][1])
        require([r["code"] for r in trace.rows("off")] == ["OK"] and samples[-1]["check"] == "direct",
                "OFF after VPN permission revocation did not leave the ordinary app connected directly")
        connect, search = result["stale"]
        trace.stale(connect, "Connect")
        trace.stale(search, "Find Best Location")
        trace.gui(result["stopProxy"], "off", "Stop Proxy")
        require(connect != search and explicit == ["A", "A"] and active[-1]["restartRequired"]
                and active[-1]["configuredMode"] == "vpn" and active[-1]["activeMode"] == "proxy-only"
                and active[-2]["runtimeId"] == active[-1]["runtimeId"],
                "Missing live proxy stop with pending VPN")
    if case in {"R03", "R15"}:
        require(explicit == (["A", "A", "B"] if case == "R03" else ["A", "A", "B", "B"]),
                "Manual selection interrupted or failed to replace the proxy")
    if case == "R03":
        require(any("Active location: A" in x and "Restart the connection" in x for x in trace.ui)
                and active[1] == active[2] and result["states"][-1]["controllerId"] != active[0]["controllerId"],
                "Missing pending GUI observation, idempotent ON or cold OFF")
    if case == "R04":
        roles = ["included", "included", "excluded"]
        pairs = samples[2:8]
        for i, role in enumerate(roles):
            a, b = pairs[2*i:2*i+2]
            require(a["check"] == "vpn" and a["package"] == PACKAGES[role] and b["check"] == "direct"
                    and a["uid"] != b["uid"] and a["networkHandle"] != b["networkHandle"],
                    "Missing independently routed app pair")
        require([x["data"]["proxyPackages"] for x in trace.rows("routing", "apps", "set", "--input", "-")]
                == [[name] for name in PACKAGES.values()], "Missing reversed app assignment")
    if case == "R05":
        require([x["transport"] for x in samples if x["check"] == "dns"] ==
                ["automatic", "automatic", "custom-doh", "custom-doh", "custom-dot"] and
                [row["code"] for row in trace.rows("settings", "apply", "--input", "-")] ==
                ["INVALID_ARGUMENT", "OK", "INVALID_ARGUMENT", "OK"], "Missing DNS transport or endpoint refusal")
    if case == "R06":
        sequence = ["A", "vless", "shadowsocks", "vmess", "trojan", "custom"]
        require(result["protocols"] == ["socks", *sequence[1:]] and
                explicit == [x for x in sequence[:-1] for _ in range(2)] + ["custom"] and
                len({x["activeLocationId"] for x in active}) == len(sequence), "Protocol measurements incomplete")
        peer = trace.root / "protocol-peer"
        mapping, = [x for x in events if x["kind"] == "protocols"]
        require(sorted(mapping["inbound"].values()) == _record(peer / "ready.json")["ports"]
                and _record(peer / "exit.json")["returncode"] == 0, "Protocol peer ownership or cleanup missing")
    if case == "R07":
        _isolated_routing(trace, samples, events)
        _recovery(trace, result, active)
        portrait, landscape = result["portrait"], result["landscape"]
        require(portrait["pid"] == landscape["pid"] != result["successorPid"] and
                portrait["instance"] != landscape["instance"] and
                all(any("Local Activity " + x["instance"] + " State:" in dump
                        for dump in trace.texts("dumpsys", "activity", PACKAGE + "/.MainActivity"))
                    for x in (portrait, landscape)), "Missing activity recreation")
        require(trace.texts("am", "crash", "--user", "0", PACKAGE) and
                active[-1]["controllerId"] != active[0]["controllerId"] and active[-1]["restartRequired"] and
                active[-1]["activeMode"] == "vpn" and active[-1]["configuredMode"] == "proxy-only" and
                len(tunneled) == 5 and all(x["via"] == "A" and x["package"] == PACKAGES["included"]
                                           for x in tunneled),
                "Recovered the wrong activated configuration")
        require(sum("VPN running" in x for x in trace.texts("dumpsys", "notification", "--noredact")) >= 2,
                "Foreground indication not independently observed")
    if case in {"R08", "R09"}:
        expected = {"disconnected"} if case == "R08" else {"proxy-only", "vpn"}
        require(set(result["searches"]) == expected, "Missing search mode")
        for mode, ids in result["searches"].items():
            failed = trace.operation(ids["failed"], "RUNTIME_FAILED")
            require(not trace.operation(ids["cancelled"], "CANCELLED")["data"]["committed"]
                    and not failed["data"]["committed"] and
                    ("RUNTIME_NOT_CHANGED" if mode == "disconnected" else "RUNTIME_RESTORED") in failed["warnings"]
                    and trace.operation(ids["succeeded"], "OK")["data"]["committed"],
                    "Missing search cancellation, verified failure recovery or successful commit")
        require(sum(x["kind"] == "benchmark" and x["status"] == 503 for x in events) == 5 * len(expected),
                "Missing failed active verifications")
        if case == "R08":
            row = result["searches"]["disconnected"]
            trace.gui(row["succeeded"], "find-best", "Find Best Location")
            trace.gui(row["guiCancel"], "operations.cancel", "Cancel")
            target = trace.operation(row["guiCancel"], "OK")["data"]["operation"]
            original = trace.operation(row["cancelled"], "ACCEPTED")
            require(target["id"] == original["operationId"] != row["guiCancel"]
                    and target["requestId"] == original["requestId"] and target["controllerId"] == original["controllerId"],
                    "The GUI cancelled a different owner, operation or request")
    if case == "R10":
        measured = trace.operation(result["success"], "OK")["data"]
        recovered = trace.operation(result["recovered"], "OK")["data"]
        trace.gui(result["recovered"], "locations.benchmark", "Recheck this location")
        require(result["measuredMs"] == measured["secondaryTotalMs"] >= 350 and measured["secondaryStatus"] == "ok"
                and trace.operation(result["failed"], "RUNTIME_FAILED")["data"]["id"] == measured["id"]
                and recovered["secondaryTotalMs"] >= 350 and recovered["id"] == measured["id"]
                and len({s["runtimeId"] for s in active}) == 1
                and [x["via"] for x in events if x["kind"] == "benchmark"] == ["B", "B"], "Unmeasured benchmark")
    if case == "R11":
        partial = trace.operation(result["partial"], "RUNTIME_FAILED")
        require("PARTIAL_REFRESH" in partial["warnings"] and partial["data"]["refreshedCount"] == 1
                and partial["data"]["failedCount"] == 1 and "REFRESH_NOT_COMMITTED" in
                trace.operation(result["cancelled"], "CANCELLED")["warnings"] and
                trace.operation(result["repaired"], "OK")["data"]["refreshedCount"] == 2,
                "Incomplete partial or cancelled refresh")
        require([x["via"] for x in events if x["kind"] == "subscription"] == ["direct"] * 2 + ["A"] * 5 and
                len({s["runtimeId"] for s in active}) == 1, "Refresh interrupted or bypassed the live route")
    if case == "R12":
        _isolated_routing(trace, samples, events)
        deliveries = [x for x in events if x["kind"] == "subscription"]
        details, = trace.rows("subscriptions", "show", result["subscription"])
        require(details["data"]["id"] == result["subscription"] and details["data"]["name"] == "primary"
                and details["data"]["source"] == f"https://10.0.2.2:{events[0]['ports']['https']}/sub/primary",
                "Scheduled refresh source identity mismatch")
        require([x["via"] for x in deliveries] == ["direct", "A", "direct"] and
                trace.texts("am", "kill", "--user", "0", PACKAGE), "Incomplete scheduled refresh routes")
        for mode, event in zip(("connected", "cold"), deliveries[1:]):
            _worker(trace, mode, result[mode], event)
    if case in {"R13", "R14"}:
        require(trace.rows("ssh", "key", "status")[-1]["data"] == {"present": True},
                "No independent credential readback")
        intent = _record(trace.root / "ssh-intent.json")
        logs = (trace.root / "ssh.log").read_text().splitlines()
        auth = [line for line in logs if "Accepted publickey for " in line]
        require(_record(trace.root / "ssh-actor.json")["pid"] == _record(trace.root / "ssh-exit.json")["pid"]
                and _record(trace.root / "ssh-cleanup.json")["removed"] and not list(trace.root.glob("private-ssh-*"))
                and any(intent["keys"]["old"] in x for x in auth), "Unauthenticated or retained SSH fixture")
        if case == "R13":
            name = result["picker"]
            require(re.fullmatch(r"vpn-[a-f0-9]{12}\.txt", name), "Unexpected key fixture name")
            remote = "/sdcard/Download/" + name
            expected = _record(trace.root / (name + ".intent.json"))
            transfer, = [raw for action, _, raw in trace.shell
                         if action == ["sh", "-c", 'set -C; cat > "$1"', "sh", remote]]
            require(not (trace.root / name).exists() and expected["path"] == remote and
                    _record(trace.root / (name + ".removed.json")) == expected and
                    transfer["input"]["sha256"] == expected["sha256"] and transfer["returncode"] == 0 and
                    trace.texts("sha256sum", remote) == [expected["sha256"] + "  " + remote] * 2 and
                    trace.texts("test", "!", "-e", remote) == ["", ""] and trace.texts("rm", remote) == [""] and
                    len(trace.texts("am", "broadcast", "-a", "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
                                    "-d", "file://" + remote)) == 2, "Key transfer or cleanup was not proven")
            trace.gui(result["replacement"], "ssh.key.import", name)
            trace.gui(result["restart"], "restart", "Restart Now")
            require(any(intent["keys"]["new"] in x for x in auth) and
                    sum(x["check"] == "blocked-proxy" for x in samples) == 1 and
                    result["privateChecks"] > 0 and any("[preauth]" in x for x in logs),
                    "Missing key replacement, privacy or pin rejection")
            require(not any(b"PRIVATE KEY" in x["stdout"] or b"home-ssh-key-versions" in x["stdout"]
                            for x in trace.commands if Path(x["argv"][0]).name == "vpn-control"),
                    "Credential leaked through a public response")
        else:
            from scripts.android_parity_runtime_ssh import reject_relay_fallback
            from scripts.android_parity_runtime_underlay import validate_handoff
            validate_handoff(trace, result, active, intent["keys"]["old"])
            lost, = [x["timeNs"] for x in events if x["kind"] == "disconnect-relay"]
            resumed, = [x["timeNs"] for x in events if x["kind"] == "resume-relay"]
            reject_relay_fallback(events, lost, resumed)
            attempts = [x for x in events if x["kind"] == "benchmark"]
            require(len(attempts) == 4 and all(x["relayed"] and x["timeNs"] > resumed for x in attempts)
                    and all([x["status"] for x in attempts if x["via"] == name] == [200, 503] for name in ("A", "B"))
                    and [(x["via"], x["relayed"]) for x in events if x["kind"] == "subscription"]
                    == [("A", True), ("relay", True)]
                    and not any(x["kind"] == "denied-proxy" and x["country"] for x in events),
                    "Validation, country or refresh bypassed the SSH relay")
            require(sum(x["check"] == "blocked-vpn" for x in samples) == 2 and resumed > lost and
                    result["refusals"] == sum(x["kind"] == "relay-drop" for x in events) >= 2 and
                    trace.operation(result["interrupted"], "RUNTIME_FAILED")["data"]["failedCount"] == 1
                    and "RUNTIME_NOT_CHANGED" in trace.operation(result["refused"], "RUNTIME_FAILED")["warnings"]
                    and "RUNTIME_RESTORED" in trace.operation(result["restored"], "RUNTIME_FAILED")["warnings"],
                    "Missing SSH interruption, rollback or no-fallback proof")
    if case == "R15":
        require(set(trace.watches) == set(result["live"]) == {"status", "stats", "logs"} and
                {key: len(rows) for key, rows in trace.watches.items()} == result["live"]
                and len({x["runtimeId"] for x in active}) == 2, "Unverified or truncated live output")
        streamed = stream_checks(trace.watches, active[0]["controllerId"])
        history, = trace.rows("logs", "--limit", "100")
        require(len(streamed) == result["logEntries"] and
                set(streamed) <= {x["id"] for x in history["data"]["entries"]}, "Missing independent log readback")
        for name in ("status", "stats"):
            observations = [x["data"] for x in trace.watches[name]]
            ids = [x["runtimeId"] for x in observations if x["runtimeId"]]
            require(observations[0]["runtimeObservation"] == "stopped" and ids and
                    ids[0] == active[0]["runtimeId"] != active[-1]["runtimeId"] == ids[-1] and
                    all(x == ids[0] for x in ids[:ids.index(ids[-1])]) and
                    all(x == ids[-1] for x in ids[ids.index(ids[-1]):]), "Live read missed an activation")
        require(any(x["data"]["runtimeId"] == active[0]["runtimeId"] and x["data"]["restartRequired"]
                    and x["data"]["selectedLocationId"] == active[-1]["activeLocationId"]
                    for x in trace.watches["status"]), "Status did not observe active A and staged B")
    if case == "R16":
        op = result["operationId"]
        conflict, = trace.rows("--controller-id", result["owner"], "operations", "cancel", op)
        summary = conflict["data"]["operation"]
        require(conflict["code"] == "CONFLICT" and conflict["operationId"] == result["lateCancellation"] != op
                and summary["id"] == op and summary["final"] and summary["code"] == "OK"
                and summary["requestId"] == trace.operation(op, "ACCEPTED")["requestId"],
                "Post-completion cancellation was misattributed")
        require(trace.operation(op, "ACCEPTED")["controllerId"] == result["owner"] != result["successor"]
                and trace.operation(op, "TIMEOUT") and trace.operation(op, "OUTCOME_UNKNOWN")
                and trace.operation(op, "OK")["data"]["committed"] and
                trace.rows("operations", "status", op)[-1]["code"] == "NOT_FOUND",
                "Disconnected observer lost or replayed the original operation")
        killed, = [x for x in trace.commands if (x["path"] / "disconnected.json").exists()]
        proof = _record(killed["path"] / "disconnected.json")
        parent = _record(killed["path"] / "child.json")
        deployment = _record(trace.root / "deployment.json")
        server, actor = deployment["server"], deployment["lease"]["actor"]
        child = proof["child"]
        wait = ["--controller-id", result["owner"], "operations", "wait", op]
        require(child["pid"] == result["disconnectedPid"] and
                proof == _record(killed["path"] / f"disconnect-intent-{child['pid']}.json") and
                proof["parent"] == parent["pid"] and child["exe"] == server["exe"] and
                child["uid"] == parent["uid"] == server["uid"] == actor["uid"] and
                child["bootId"] == parent["bootId"] == server["bootId"] == actor["bootId"] and
                len({child["pid"], parent["pid"], server["pid"], actor["pid"]}) == 4 and
                killed["startedNs"] <= proof["interruptNs"] <= killed["endedNs"] and killed["argv"][5:] == wait and
                _status_reader(proof["argv"], trace.serial) and killed["returncode"] == 2,
                "Missing exact ADB client disconnection")
        expired, = trace.rows("--timeout-seconds", "1", *wait)
        stale, = trace.rows("--controller-id", result["owner"], "settings", "set", "mode", "vpn")
        before, after = trace.rows("settings", "show", "mode")
        require(expired["code"] == "TIMEOUT" and expired["operationId"] == op and stale["code"] == "CONFLICT"
                and before["data"] == after["data"] and before["controllerId"] == result["owner"]
                and after["controllerId"] == result["successor"] and
                [x["via"] for x in events if x["kind"] == "subscription"] == ["direct", "A"]
                and len([a for a, _, _ in trace.public if a[:3] == ["--async", "subscriptions", "refresh"]]) == 1,
                "Missing timeout, stale-owner refusal or exactly-once refresh")


def verify(case, measurements, *, api, artifacts, evidence, frozen=None):
    trace = Trace(case, evidence, api, artifacts["target"])
    observations = _probes(trace, artifacts["target"], frozen)
    trace.verify_runtime(measurements)
    if case == "R01":
        from scripts.android_parity_cli import capabilities
        before, after = trace.status
        authorized, = trace.rows("capabilities")
        require(capabilities(authorized, frozen) == measurements["capabilities"]
                and authorized["controllerId"] == before["controllerId"], "Missing authorized registry readback")
        uid = measurements["productUid"]
        require(trace.texts("pm", "list", "packages", "-U", PACKAGE) == [f"package:{PACKAGE} uid:{uid}"]
                and measurements["shellUid"] == 2000 and len(observations) == 2 and
                {role: data for role, data, _ in observations} == measurements["observations"]
                and all(data["uid"] != uid and data["check"] == "denied" for _, data, _ in observations),
                "Unproven authorization checks")
        require(before["requestId"] != after["requestId"] and measurements["revision"] == before["configurationRevision"]
                and all(before[key] == after[key] for key in ("controllerId", "configurationRevision", "data")),
                "Control state changed across denied operations")
        return
    events = _traffic(trace, measurements, observations)
    _special(trace, measurements, events)
