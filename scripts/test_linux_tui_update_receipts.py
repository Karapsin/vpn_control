"""Synthetic evidence only. No package, guest, credentials, or workstation files are needed."""
import gzip
import hashlib
import io
import json
import tarfile
import tempfile
import sys
import unittest
from dataclasses import replace
from itertools import product
from pathlib import Path
from uuid import UUID

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("Private receipt checks require POSIX ownership and no-follow descriptors")

if __package__:
    from .integration.linux_tui_update_receipts import UpdateEvidenceError, UpdatePins, inventory, verify_update
else:
    from integration.linux_tui_update_receipts import UpdateEvidenceError, UpdatePins, inventory, verify_update


KEYBOARD = "case-update-pty/pty-keyboard-update/"
MIXED = "case-update-xterm/xterm-mixed-update/"
MOUSE = "case-update-xterm/xterm-mouse-update/"
INSTALL = "case-install-pty/pty-keyboard-install/"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def journal(rows):
    return b"".join(encode(row) + b"\n" for row in rows)


def transfer(files, extra=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        if extra is not None:
            archive.addfile(extra)
    return gzip.compress(raw.getvalue(), compresslevel=1, mtime=0)


class Fixture:
    """Independent deterministic producer of the seven journals and their out-of-band pins."""

    def __init__(self, install_method="keyboard", distribution="ubuntu"):
        self.serial = 0
        self.time = 10**18
        self.boot, self.correlation = self.fresh(), self.fresh()
        self.source = digest(b"fixture")
        kind = {"ubuntu": "deb", "fedora": "rpm", "arch": "arch-bundle"}[distribution]
        self.target = digest(("target" + kind).encode())
        receipt, verification = self.package_pair()
        request, intent = self.admission(distribution, kind, receipt)
        launcher = "/opt/vpn-control/bin/vpn-control"
        root = "/opt/tui-drivers-a/scripts"
        inputs = {f"{root}/linux_tui_{k}.py": digest(k.encode())
                  for k in ("acceptance", "guest", "input", "install", "scenarios", "terminal", "xterm")}
        inputs.update({launcher: digest(b"launcher"), "/opt/vpn-control/lib/app/desktopApp-base.jar": digest(b"base")})
        self.files = {}
        commands = self.cases(distribution, install_method, launcher, root, inputs)
        self.pins = UpdatePins(
            boot=self.boot, request=request, intent=intent, intent_sha256=digest(intent),
            verified_boot=self.boot, commands=commands, exits={key: 0 for key in ["prepare", "collect", *commands]},
            inputs=inputs, fixture_receipt=receipt, fixture_verification=verification,
            verification_sha256=digest(verification), target_version="2.4.0",
            install_method=install_method, archive_sha256="",
        )

    def package_pair(self):
        builds = []
        check = {"testOnly": True, "schemaVersion": 1, "sourceHead": "a" * 40,
                 "correlationId": self.fresh(), "codeFingerprint": digest(b"code"),
                 "sourceFingerprint": self.source}
        for index, (label, version) in enumerate((("base", "2.3.19"), ("target", "2.4.0")), 1):
            assets = [{"platform": "linux", "packageType": package, "architecture": "x86_64",
                       "fileName": label + "." + package, "sha256": digest((label + package).encode()),
                       "sizeBytes": 1024, "displayVersion": version}
                      for package in ("deb", "rpm", "arch-bundle")]
            builds.append({"label": label, "version": version, "buildNumber": index,
                           "sourceFingerprint": self.source, "codeFingerprint": check["codeFingerprint"],
                           "mainJar": f"lib/app/desktopApp-{label}.jar",
                           "mainJarSha256": digest(label.encode()), "assets": assets})
            check[label + "RpmSha256"] = assets[1]["sha256"]
            check[label + "Version"] = version
        verification = encode(check)
        receipt = encode({"testOnly": True, "productionTrustChanged": False, "schemaVersion": 1,
                          "architecture": "x86_64", "sourceFingerprint": self.source, "builds": builds,
                          "manifest": {"assets": builds[1]["assets"], "buildNumber": 2, "schemaVersion": 1}})
        return receipt, verification

    def admission(self, distribution, kind, receipt):
        request = {
            "profile": "package-update", "distribution": distribution, "guestRole": distribution + "-update",
            "guestPort": {"ubuntu": 2331, "arch": 2332, "fedora": 29119}[distribution],
            "correlationId": self.correlation, "sourceSha": "a" * 40,
            "artifactIds": {key: "sha256-" + digest(value) for key, value in (
                ("basePackage", ("base" + kind).encode()), ("targetPackage", ("target" + kind).encode()),
                ("fixtureReceipt", receipt), ("bundleManifest", b"manifest"))},
        }
        admission = {"identity": request, "boot": self.boot, "admitted": self.time, "observer": 2,
                     "length": 123, "command": digest(b"setup"), "transfer": digest(b"upload")}
        if distribution == "fedora":
            admission.update(replayAllowed=False, admissionSha256=digest(b"admission"),
                             qemu={"pid": 42, "startTicks": 7})
        return request, encode(admission)

    def cases(self, distribution, install_method, launcher, root, inputs):
        commands = {}
        for folder in ("case-update-pty", "case-update-xterm", "case-install-pty"):
            _, task, terminal = folder.split("-")
            install = task == "install"
            method = install_method if install else "all"
            commands[folder] = (
                f"/usr/bin/python3 -EBs {root}/linux_tui_acceptance.py --tier guest --launcher {launcher} "
                f"--guest-boot-id {self.boot} --method {method} --terminal {terminal} --guest-case {task} "
                f"--evidence /home/vpnfixture/{folder} "
                f"--update-stage /var/lib/vpn-control-parity/{distribution}-update "
                f"--target-version 2.4.0 --target-sha256 {self.target}" + (" --allow-install" if install else ""))
            self.files[folder + "/inputs.json"] = encode(inputs)
            for mode in ([install_method] if install else ["keyboard", "mixed", "mouse"]):
                case = f"{folder}/{terminal}-{mode}-{task}/"
                self.files[case + "events.jsonl"] = self.events(mode, task)
                tty = case + "tty-1/"
                self.files[tty + "before"] = self.files[tty + "after"] = b"1:" * 35 + b"0\n"
                self.files[tty + "size"] = b"38 120\n"
                if terminal == "xterm":
                    self.files[case + "Xvfb.log"] = b"server"
                    self.files[tty + "xterm.log"] = b""
                    self.files[tty + "output.ansi"] = (
                        b"\x1b[?1049h\x1b[?1006hCheck for updates 2.4.0 Download update Cancel "
                        b"Check for updates Download update Install update Confirm Dismiss update "
                        b"\x1b[?1006l\x1b[?1049lSHELL_READY=0\n")
        return commands

    def fresh(self):
        self.serial += 1
        return str(UUID(int=self.serial, version=4))

    def events(self, method, task):
        rows = []
        counts = {}
        actions = 0
        owner = self.fresh()

        def add(event, **fields):
            self.time += 1
            rows.append(dict(event=event, time=self.time, **fields))

        def cli(*args, operation=None, cancelled=False):
            add("cli", command=["--json", "--controller-id", owner, *args], status=130 if cancelled else 0,
                stderrSha256=digest(b""), stdoutSha256=digest(encode(args)))
            add("reply", controllerId=owner, requestId=self.fresh(), operationId=operation,
                configurationRevision=3, final=True, code="CANCELLED" if cancelled else "OK")

        def act(label, shortcut=None):
            nonlocal actions
            add("action", target=label)
            actions += 1
            if method == "mouse" or method == "mixed" and actions % 2 == 0:
                add("mouse", button=1, repeat=1, point=[10, 5])
                counts["mouse"] = counts.get("mouse", 0) + 1
            else:
                # Exercise actions both with and without a focus traversal.
                keys = [shortcut] if shortcut else ["Tab"] * (actions % 3) + ["Return"]
                for key in keys:
                    add("key", key=key)
                counts["keys"] = counts.get("keys", 0) + len(keys)

        add("guest", boot=self.boot, case=task)
        add("update-fixture", source=self.source, correlation=self.correlation, target="2.4.0", digest=self.target)
        add("open", client="tty-1", pid=42)
        add("attached", client="tty-1", controller=owner)
        cli("status")
        act("Update")
        for attempt in range(2 if task == "update" else 1):
            act("Check for updates")
            cli("updates", "status")
            act("Download update")
            cli("updates", "status")
            if task == "update" and attempt == 0:
                cli("operations", "list")
                act("Cancel")
                op = self.fresh()
                cli("operations", "wait", op, operation=op, cancelled=True)
                cli("updates", "status")
        act("Install update")
        if task == "update":
            act("Cancel", "Escape")
            cli("updates", "status")
            act("Dismiss update")
            cli("updates", "status")
            cli("operations", "list")
            act("Close", "Escape")
            act("Exit", "q")
        else:
            act("Confirm")
            cli("updates", "status")
            op, job = self.fresh(), self.fresh()
            add("install-binding", version=1, controllerId=owner, requestId=self.fresh(),
                jobId=job, operationId=op, workspaceKey=digest(b"workspace"))
            add("native-authorized-input", identitySelected=method == "mixed")
            add("protected", job=job, phase="SUCCEEDED", code="OK")
            owner = self.fresh()
            cli("operations", "status", op, operation=op)
            add("replacement", job=job, controller=owner, operation=op)
            cli("status")
        add("input-counts", **counts)
        add("restored", client="tty-1")
        cli("status")
        add("retiring", controller=owner, pid=44, startTicks=30)
        cli("--if-revision", "3", "quit", operation=self.fresh())
        add("closed", controller=owner)
        add("passed")
        return journal(rows)


class PublicUpdateReceiptTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.archive = Path(directory.name) / "transfer.tar.gz"
        self.fix = Fixture()

    def check(self, files=None, pins=None, raw=None):
        data = transfer(self.fix.files if files is None else files) if raw is None else raw
        self.archive.write_bytes(data)
        # Re-pin mutations so the semantic checks must catch them independently.
        return verify_update(self.archive, replace(pins or self.fix.pins, archive_sha256=digest(data)))

    def change(self, root, mutate):
        path = root + "events.jsonl"
        events = [json.loads(line) for line in self.fix.files[path].splitlines()]
        mutate(events)
        with self.assertRaises(UpdateEvidenceError):
            self.check(self.fix.files | {path: journal(events)})

    def test_complete_guest_methods_and_no_private_payloads_in_result(self):
        for method, distro in product(("keyboard", "mixed", "mouse"), ("ubuntu", "fedora", "arch")):
            with self.subTest(method=method, distro=distro):
                self.fix = Fixture(method, distro)
                result = self.check()
                self.assertEqual(self.fix.boot, result["boot"])
                self.assertEqual(self.fix.correlation, result["correlation"])
                self.assertEqual(self.fix.pins.request["sourceSha"], result["source"])
                self.assertEqual(self.fix.pins.request["artifactIds"], result["artifacts"])
                self.assertEqual(self.fix.pins.intent_sha256, result["intentSha256"])
                self.assertEqual(distro, result["distribution"])
                self.assertEqual(set(self.fix.files), set(inventory(method)))
                self.assertEqual({k: digest(v) for k, v in self.fix.files.items()}, result["members"])
                self.assertEqual(40, len(result["members"]))
                cases = result["cases"]
                self.assertEqual(7, len(cases))
                owners = {case["controller"] for case in cases.values()}
                installation = cases["pty-" + method + "-install"]
                self.assertEqual(7, len(owners))
                self.assertNotIn(installation["replacement"], owners)
                self.assertEqual({"phase": "SUCCEEDED", "code": "OK"}, installation["protected"])
                self.assertEqual(86, sum(row["queries"] for row in cases.values()))
                cancellations = {row["cancelledOperation"] for row in cases.values() if "cancelledOperation" in row}
                self.assertEqual(6, len(cancellations))
                self.assertTrue(cancellations.isdisjoint(owners | {installation["job"], installation["operation"]}))
                for name, row in cases.items():
                    self.assertEqual(5 if name.endswith("-install") else 11, row["actions"])
                    self.assertTrue(row["restored"])
                    self.assertEqual("-mouse-" in name, row["keys"] == 0)
                    self.assertEqual("-keyboard-" in name, row["mouse"] == 0)
                for text in ("workspaceKey", "/home/", "/opt/", "identitySelected", "Return"):
                    self.assertNotIn(text, json.dumps(result))

    def test_each_of_the_seven_journals_is_mandatory(self):
        names = [name for name in self.fix.files if name.endswith("/events.jsonl")]
        self.assertEqual(len(names), 7)
        for missing in names:
            with self.subTest(missing=missing), self.assertRaisesRegex(UpdateEvidenceError, "Incomplete transfer"):
                self.check({name: data for name, data in self.fix.files.items() if name != missing})

    def test_order_and_operation_identity_survive_independent_repacking(self):
        def swap_actions(rows):
            # Leave timestamps and input counts intact.
            actions = [row for row in rows if row["event"] == "action"]
            actions[1]["target"], actions[2]["target"] = actions[2]["target"], actions[1]["target"]

        self.change(KEYBOARD, swap_actions)
        previous = json.loads(self.fix.files[KEYBOARD + "events.jsonl"].splitlines()[-1])
        self.change("case-update-pty/pty-mixed-update/", lambda rows: rows[0].update(time=previous["time"]))
        path = KEYBOARD + "events.jsonl"
        events = [json.loads(line) for line in self.fix.files[path].splitlines()]
        cancelled = next(row["operationId"] for row in events if row.get("code") == "CANCELLED")
        for root, event in ((MIXED, "reply"), (INSTALL, "install-binding")):
            name = root + "events.jsonl"
            journal_bytes = self.fix.files[name]
            records = [json.loads(line) for line in journal_bytes.splitlines()]
            op = next(row["operationId"] for row in records if row["event"] == event and row["operationId"])
            # Reuse a previous operation everywhere, including the query, reply and replacement.
            with self.subTest(case=root), self.assertRaisesRegex(UpdateEvidenceError, "identity"):
                self.check(self.fix.files | {name: journal_bytes.replace(op.encode(), cancelled.encode())})

    def test_cancelled_download_requires_an_exact_wait_and_final_reply(self):
        def alter_wait(rows):
            wait = next(row for row in rows if row.get("status") == 130)
            wait["command"][-2] = "status"

        def alter_reply(rows):
            next(row for row in rows if row.get("code") == "CANCELLED").update(bad)

        self.change(KEYBOARD, alter_wait)
        for bad in ({"final": False}, {"operationId": None}, {"code": "OK"}, {"configurationRevision": 4}):
            with self.subTest(change=tuple(bad)):
                self.change(MIXED, alter_reply)
        self.change(MOUSE, lambda rows: next(row for row in rows if row.get("status") == 130).update(status=0))

    def test_keyboard_navigation_is_bound_to_each_action(self):
        def replace_key(rows, label, occurrence, key_index, key):
            actions = [i for i, row in enumerate(rows) if row.get("target") == label]
            event = rows[actions[occurrence] + 1 + key_index]
            self.assertEqual("key", event["event"])
            self.assertNotEqual(key, event["key"])
            event["key"] = key

        for root, label, occurrence, index, key in (
            (KEYBOARD, "Update", 0, 0, "q"),
            (KEYBOARD, "Update", 0, 1, "Tab"),
            (KEYBOARD, "Check for updates", 0, 1, "Return"),
            (KEYBOARD, "Cancel", 0, 1, "Escape"),
            (KEYBOARD, "Cancel", 1, 0, "Return"),
            (KEYBOARD, "Close", 0, 0, "q"),
            (MIXED, "Exit", 0, 0, "Return"),
            (INSTALL, "Confirm", 0, 2, "Escape"),
        ):
            with self.subTest(root=root, action=label, key=key, position=index):
                self.change(root, lambda rows: replace_key(rows, label, occurrence, index, key))

    def test_keyboard_navigation_respects_the_focus_search_limit(self):
        path = INSTALL + "events.jsonl"

        def with_tabs(count):
            rows = [json.loads(line) for line in self.fix.files[path].splitlines()]
            # The installer runs last, so its causal timestamps can be extended in isolation.
            first = next(i for i, row in enumerate(rows) if row["event"] == "key")
            self.assertEqual(["Tab", "Return"], [rows[first]["key"], rows[first + 1]["key"]])
            rows[first:first] = [dict(event="key", key="Tab") for _ in range(count - 1)]
            for index, row in enumerate(rows):
                row["time"] = rows[0]["time"] + index
                if row["event"] == "input-counts":
                    row["keys"] += count - 1
            self.assertLessEqual(len(rows), 256)
            return self.fix.files | {path: journal(rows)}

        self.assertEqual(7, len(self.check(with_tabs(149))["cases"]))
        with self.assertRaisesRegex(UpdateEvidenceError, "navigation"):
            self.check(with_tabs(150))

    def test_each_method_requires_its_own_input_device_sequence(self):
        def replace_input(rows, marker, replacement):
            index = next(i for i, row in enumerate(rows) if row["event"] == marker)
            rows[index] = dict(replacement, time=rows[index]["time"])

        for root in (MOUSE, MIXED):
            self.change(root, lambda rows: replace_input(rows, "mouse", dict(event="key", key="Return")))
        click = dict(event="mouse", point=[10, 5], button=1, repeat=1)
        for root in (KEYBOARD, MIXED):
            self.change(root, lambda rows: replace_input(rows, "key", click))

    def test_authorized_input_records_a_boolean_choice(self):
        def change_observation(rows):
            event = next(row for row in rows if row["event"] == "native-authorized-input")
            event["identitySelected"] = value

        for value in (None, 0, 1, "true", {"selected": True}):
            with self.subTest(choice=value):
                self.change(INSTALL, change_observation)

    def test_fedora_one_shot_identity_and_exit_inventory(self):
        self.fix = Fixture("mouse", "fedora")
        original = self.fix.pins
        for changes in ({"replayAllowed": True}, {"qemu": {"pid": True, "startTicks": 1}},
                        {"qemu": {"pid": 7, "startTicks": 0}}, {"admissionSha256": "bad"}):
            intent = encode(json.loads(original.intent) | changes)
            with self.subTest(changed=tuple(changes)), self.assertRaisesRegex(UpdateEvidenceError, "one-shot"):
                self.check(pins=replace(original, intent=intent, intent_sha256=digest(intent)))
        for key in original.exits:
            exits = {name: code for name, code in original.exits.items() if name != key}
            with self.subTest(missing=key), self.assertRaisesRegex(UpdateEvidenceError, "exit"):
                self.check(pins=replace(original, exits=exits))

    def test_external_pins_and_failed_commands(self):
        original = self.fix.pins
        self.archive.write_bytes(transfer(self.fix.files))
        with self.assertRaises(UpdateEvidenceError):
            verify_update(self.archive, replace(original, archive_sha256=digest(b"different")))
        for key in original.exits:
            with self.subTest(exit=key), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, exits=original.exits | {key: 1}))
        for changes in ({"boot": self.fix.fresh()}, {"verified_boot": self.fix.fresh()},
                        {"intent_sha256": digest(b"unadmitted")}, {"target_version": "2.4.1"},
                        {"install_method": "mixed"}, {"verification_sha256": "0" * 64},
                        {"fixture_receipt": b"{}"}, {"request": original.request | {"sourceSha": "b" * 40}},
                        {"inputs": {name: "1" * 64 for name in original.inputs}}):
            with self.subTest(fields=tuple(changes)), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, **changes))
        for field in ({"replayAllowed": True}, {"boot": self.fix.fresh()}, {"identity": {}}, {"length": 0}):
            intent = encode(json.loads(original.intent) | field)
            with self.subTest(intent=tuple(field)), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, intent=intent, intent_sha256=digest(intent)))
        for key, command in original.commands.items():
            broken = (command.replace("--allow-install", "") if key.startswith("case-install")
                      else command + " --allow-install")
            with self.subTest(command=key), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, commands=original.commands | {key: broken}))

    def test_paired_package_provenance(self):
        original = self.fix.pins
        for changes in ({"sourceFingerprint": "0" * 64}, {"sourceHead": "0" * 40},
                        {"baseVersion": "1.1.1"}, {"codeFingerprint": "1" * 64},
                        {"targetRpmSha256": digest(b"other rpm")}, {"testOnly": False}):
            verification = encode(json.loads(original.fixture_verification) | changes)
            with self.subTest(fields=tuple(changes)), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, fixture_verification=verification,
                                        verification_sha256=digest(verification)))

        def swapped_target(receipt):
            # Keep the manifest in agreement with the substituted asset.
            receipt["builds"][1]["assets"][0]["sha256"] = digest(b"other target")
            receipt["manifest"]["assets"] = receipt["builds"][1]["assets"]

        for mutation, mutate in (
            ("trust", lambda r: r.update(productionTrustChanged=True)),
            ("base", lambda r: r["builds"][0]["assets"][0].update(sha256=digest(b"different base"))),
            ("target", swapped_target),
            ("source", lambda r: r["builds"][1].update(sourceFingerprint=digest(b"other source"))),
            ("manifest", lambda r: r["manifest"].update(assets=[])),
            ("jar", lambda r: r["builds"][0].update(mainJarSha256=digest(b"other base jar"))),
        ):
            data = json.loads(original.fixture_receipt)
            mutate(data)
            receipt = encode(data)
            request = json.loads(encode(original.request))
            request["artifactIds"]["fixtureReceipt"] = "sha256-" + digest(receipt)
            intent = encode(json.loads(original.intent) | {"identity": request})
            with self.subTest(mutation=mutation), self.assertRaises(UpdateEvidenceError):
                self.check(pins=replace(original, fixture_receipt=receipt, request=request,
                                        intent=intent, intent_sha256=digest(intent)))

    def test_incomplete_corrupt_unsafe_or_unrelated_transfer(self):
        files = self.fix.files
        for key in (MOUSE + "events.jsonl", MIXED + "tty-1/output.ansi", "case-update-pty/inputs.json"):
            with self.subTest(missing=key), self.assertRaises(UpdateEvidenceError):
                self.check({k: v for k, v in files.items() if k != key})
        for key in ("../unexpected", INSTALL + "tty-1/output.ansi", KEYBOARD + "failure.txt", "workspace.json"):
            with self.subTest(extra=key), self.assertRaises(UpdateEvidenceError) as err:
                self.check(files | {key: b"PRIVATE_PAYLOAD"})
            self.assertNotIn("PRIVATE_PAYLOAD", str(err.exception))
        duplicate = tarfile.TarInfo(INSTALL + "events.jsonl")
        link = tarfile.TarInfo("case-install-pty/inputs.json")
        link.type = tarfile.SYMTYPE
        link.linkname = "file"
        data = transfer(files)
        for raw in (data[:-32], data + data, transfer(files, duplicate),
                    transfer({k: v for k, v in files.items() if k != link.name}, link),
                    gzip.compress(gzip.decompress(data) + b"x", mtime=0)):
            with self.assertRaises(UpdateEvidenceError):
                self.check(raw=raw)
        events = files[INSTALL + "events.jsonl"]
        with self.assertRaises(UpdateEvidenceError):
            self.check(files | {INSTALL + "events.jsonl": events.replace(b'{"event":', b'{"event":"bad","event":', 1)})

    def test_compressed_and_uncompressed_limits_and_no_symlink_following(self):
        compressed = gzip.compress(b"x" * (16 * 1024 * 1024 + 1), compresslevel=1, mtime=0)
        with self.assertRaisesRegex(UpdateEvidenceError, "compressed transfer"):
            self.check(raw=compressed)
        with self.archive.open("wb") as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(UpdateEvidenceError, "archive file"):
            verify_update(self.archive, self.fix.pins)
        self.check()
        link = self.archive.with_name("link")
        link.symlink_to(self.archive)
        with self.assertRaises(UpdateEvidenceError):
            verify_update(link, replace(self.fix.pins, archive_sha256=digest(self.archive.read_bytes())))

    def test_inputs_stty_terminal_and_ordering(self):
        files = self.fix.files
        for key, wrong in (("case-install-pty/inputs.json", b"{}"), (KEYBOARD + "tty-1/after", b"changed"),
                           (MIXED + "tty-1/size", b"0 0\n"), (MOUSE + "tty-1/output.ansi", b"SHELL_READY=0")):
            with self.subTest(key=key), self.assertRaises(UpdateEvidenceError):
                self.check(files | {key: wrong})
        self.change(MOUSE, lambda rows: rows.append(dict(event="failed", time=10**19)))
        self.change(MOUSE, lambda rows: rows[-1].update(time=rows[0]["time"]))
        self.change(MIXED, lambda rows: rows.pop(next(i for i, row in enumerate(rows) if row["event"] == "key")))
        self.change(KEYBOARD, lambda rows: rows[4].update(command=["--json", "status"]))
        name = MOUSE + "tty-1/output.ansi"
        polluted = files[name].replace(b"SHELL_READY=0", b"^[[<0;1;1mSHELL_READY=0")
        with self.assertRaisesRegex(UpdateEvidenceError, "restored shell"):
            self.check(files | {name: polluted})

    def test_a_consistently_relabelled_old_controller_cannot_be_a_successor(self):
        path = INSTALL + "events.jsonl"
        contents = self.fix.files[path]
        rows = [json.loads(line) for line in contents.splitlines()]
        old, new = (next(r["controller"] for r in rows if r["event"] == event)
                    for event in ("attached", "replacement"))
        with self.assertRaisesRegex(UpdateEvidenceError, "identity"):
            self.check(self.fix.files | {path: contents.replace(new.encode(), old.encode())})

    def test_wrong_owners_actions_cancellation_and_installer(self):
        bad_id = self.fix.fresh()
        earlier = json.loads(self.fix.files[KEYBOARD + "events.jsonl"].splitlines()[3])["controller"]
        for root, event, fields in (
            (MOUSE, "guest", {"boot": bad_id}), (MOUSE, "attached", {"controller": earlier}),
            (MOUSE, "update-fixture", {"correlation": bad_id}), (KEYBOARD, "update-fixture", {"digest": "0" * 64}),
            (MOUSE, "update-fixture", {"source": "0" * 64}), (MIXED, "action", {"target": "Cancel"}),
            (MIXED, "input-counts", {"mouse": 50}), (MOUSE, "mouse", {"point": [121, 1]}),
            (MOUSE, "reply", {"final": False}), (MOUSE, "cli", {"status": 1}),
            (KEYBOARD, "cli", {"stderrSha256": digest(b"error")}), (MIXED, "restored", {"client": "tty-2"}),
            (INSTALL, "install-binding", {"operationId": bad_id}), (INSTALL, "protected", {"phase": "FAILED"}),
            (INSTALL, "protected", {"code": "OUTCOME_UNKNOWN"}), (INSTALL, "protected", {"job": bad_id}),
            (INSTALL, "replacement", {"controller": earlier}), (INSTALL, "replacement", {"operation": bad_id}),
            (INSTALL, "retiring", {"controller": earlier}), (INSTALL, "closed", {"controller": earlier}),
        ):
            with self.subTest(event=event, fields=tuple(fields)):
                self.change(root, lambda rows: next(r for r in rows if r["event"] == event).update(fields))
        for fields in ({"operationId": bad_id}, {"code": "OK"}, {"controllerId": bad_id}):
            self.change(MOUSE, lambda rows: next(r for r in rows if r.get("code") == "CANCELLED").update(fields))
        for event in ("install-binding", "protected", "native-authorized-input", "replacement", "passed"):
            self.change(INSTALL, lambda rows: rows.pop(next(i for i, row in enumerate(rows) if row["event"] == event)))


if __name__ == "__main__":
    unittest.main()
