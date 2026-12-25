"""Fast, device-free checks of Android acceptance decisions."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import android_parity_reset as reset


class ResetTest(unittest.TestCase):
    @staticmethod
    def inspection(links="", services=""):
        def read(*args):
            if args == ("am", "get-current-user"):
                return "0"
            if args == ("pm", "list", "packages", "org.vpncontrol.parity."):
                return ""
            if args == ("ip", "link"):
                return links
            if args == ("dumpsys", "activity", "services", reset.PACKAGE):
                return services
            raise RuntimeError("Unexpected destructive request " + str(args))

        return SimpleNamespace(api=35, apk="target", verify_identity=lambda: {}, verify_apk=lambda path: {}, shell=read)

    idle_links = ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n"
                  "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                  "5: tunl0@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default qlen 1000\n"
                  "    link/ipip 0.0.0.0 brd 0.0.0.0")
    service_header = "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n"
    idle_services = service_header + "  (nothing)"

    def inventory(self):
        def reply(**data):
            return dict(code="OK", final=True, controllerId="owner", configurationRevision=2, data=data)
        status = reply(runtimeObservation="stopped", runtimeRunning=False, runtimeId=None, activeLocationId=None,
                       activeMode=None, runtimeStartedAt=None, restartRequired=False)
        history = reply(operations=[dict(id="handle", controllerId="owner", requestId="original",
                                         phase="succeeded", final=True, code="OK")])
        update = reply(phase="idle", installRecoveryUnavailable=False, legacyInstallerPins=0, installReceipt=None)
        return status, history, update

    def test_idle_requires_settled_owner_consensus(self):
        ready = self.inventory()
        self.assertEqual(reset._idle(*ready), dict(controllerId="owner", configurationRevision=2, operations=["handle"]))
        for field, value in (("runtimeRunning", True), ("runtimeObservation", "unknown"),
                             ("runtimeId", "active"), ("activeMode", "proxy-only"), ("restartRequired", None)):
            status, history, update = deepcopy(ready)
            status["data"][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                reset._idle(status, history, update)
        for field, value in (("controllerId", "other"), ("configurationRevision", 3), ("final", False)):
            status, history, update = deepcopy(ready)
            history[field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                reset._idle(status, history, update)

    def test_unknown_operations_and_installation_are_never_clearable(self):
        for field, value in (("code", "OUTCOME_UNKNOWN"), ("code", "TIMEOUT"), ("phase", "running"),
                             ("phase", "awaiting-user"), ("final", False), ("controllerId", "foreign")):
            status, history, update = self.inventory()
            history["data"]["operations"][0][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                reset._idle(status, history, update)
        for field, value in (("phase", "installing"), ("phase", "checking"),
                             ("legacyInstallerPins", 1), ("installRecoveryUnavailable", True)):
            status, history, update = self.inventory()
            update["data"][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                reset._idle(status, history, update)

    def test_large_package_inventory_never_overlaps_parallel_owner_inspection(self):
        from concurrent.futures import Future

        class AdbBatch:
            def __init__(self, max_workers):
                self.calls = []

            def submit(self, function, *args):
                result = Future()
                self.calls.append((function, args, result))
                return result

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                crowded = len(self.calls) > 1 and any(f is reset.sessions for f, _, _ in self.calls)
                for function, args, result in self.calls:
                    if crowded:
                        result.set_exception(ConnectionError("device offline during package dump"))
                    else:
                        result.set_result(function(*args))

        status, history, update = self.inventory()
        device = self.inspection(self.idle_links, self.idle_services)
        commands = {"status": status, "operations": history, "updates": update}
        with patch.object(reset, "ThreadPoolExecutor", AdbBatch), patch.object(
            reset, "checked", side_effect=lambda _, command, *args: commands[command]
        ), patch.object(reset, "sessions", return_value=set()) as sessions:
            self.assertEqual(reset.quiescent(device)["operations"], ["handle"])
            sessions.assert_called_once_with(device)

    def test_stopped_receipt_cannot_retire_a_surviving_tunnel_or_vpn_service(self):
        status, history, update = self.inventory()
        commands = {"status": status, "operations": history, "updates": update}
        with patch.object(reset, "checked", side_effect=lambda _, command, *args: commands[command]), patch.object(
            reset, "sessions", return_value=set()
        ):
            for links, services in (
                (self.idle_links + "\n27: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1500", self.idle_services),
                (self.idle_links + "\n32: tun8: <POINTOPOINT,NOARP> mtu 1500", self.idle_services),
                (self.idle_links, self.service_header + "  * ServiceRecord{dead u0 " +
                 reset.PACKAGE + "/.vpn.AndroidVpnService}"),
                ("Permission denied", self.idle_services),
                (self.idle_links, ""),
            ):
                with self.subTest(links=links[-48:], services=services[-32:]), self.assertRaises(AssertionError):
                    reset.quiescent(self.inspection(links, services))

    def test_installation_retirement_verifies_the_expected_generation(self):
        device = self.inspection(self.idle_links, self.idle_services)
        device.verify_apk = lambda path: {"verified": path}
        status, history, update = self.inventory()
        commands = {"status": status, "operations": history, "updates": update}
        with patch.object(reset, "checked", side_effect=lambda _, command, *args: commands[command]), patch.object(
            reset, "sessions", return_value=set()
        ):
            previous = Path("previous.apk")
            self.assertEqual(reset.quiescent(device, apk=previous)["installed"], {"verified": previous})
            self.assertEqual(reset.quiescent(device)["installed"], {"verified": "target"})

    def test_android_q_inspections_serialize_incidental_descriptor_opens(self):
        from concurrent.futures import Future
        from scripts import android_parity_product as product

        class QUploads:
            """A concurrent descriptor open hangs before the binder transfer is sealed."""
            def __init__(self, max_workers):
                self.workers = max_workers
                self.pending = []

            def __enter__(self):
                return self

            def submit(self, reader, *args):
                item = Future()
                self.pending.append((item, reader, args))
                return item

            def __exit__(self, *_):
                for index, (item, reader, args) in enumerate(self.pending):
                    if index and self.workers > 1:
                        item.set_exception(TimeoutError("AppFuse upload timed out before submission"))
                    else:
                        item.set_result(reader(*args))

        device = self.inspection(self.idle_links, self.idle_services)
        device.api = 29
        device.launch = lambda: None
        status, history, update = self.inventory()
        inspections = {"status": status, "operations": history, "updates": update}
        with self.subTest(stage="before reset"), patch.object(reset, "ThreadPoolExecutor", QUploads), patch.object(
            reset, "checked", side_effect=lambda _, command, *args: inspections[command]
        ), patch.object(reset, "sessions", return_value=set()):
            self.assertEqual(reset.quiescent(device)["operations"], ["handle"])

        def read(_, command, *_args):
            data = {"mode": "subscription", "subscriptionId": ""} if command == "source" else {command: []}
            return dict(data=data, controllerId="fresh", configurationRevision=0)

        with self.subTest(stage="clean baseline"), patch.object(product, "ThreadPoolExecutor", QUploads), patch.object(
            product, "checked", read
        ):
            self.assertEqual(product.Product(device).owner, "fresh")

    def test_unknown_clear_is_never_retried(self):
        with TemporaryDirectory() as path, patch.object(reset, "quiescent", return_value={"controllerId": "owner"}):
            commands = []

            def pending(*args):
                commands.append(args)
                raise TimeoutError()

            device = SimpleNamespace(root=Path(path), shell=pending)
            with self.assertRaises(TimeoutError):
                reset.reset(device, previous={"case": "P01"})
            with self.assertRaises(FileExistsError):
                reset.reset(device, previous={"case": "P01"})
            self.assertEqual(commands, [("pm", "clear", "--user", "0", reset.PACKAGE)])
            self.assertTrue((device.root / "reset-intent.json").is_file())
            self.assertFalse((device.root / "reset-complete.json").exists())


class ProfileWindow:
    """Native profile geometry with the first saved row initially below the viewport."""
    def __init__(self):
        self.checked = True
        self.scrolled = False
        self.tapped = []

    def screen(self):
        import xml.etree.ElementTree as ET
        tree = ET.Element("hierarchy")

        def node(box, **attrs):
            return ET.SubElement(tree, "node", {"package": reset.PACKAGE, "enabled": "true", "bounds": box, **attrs})

        node("[293,2242][356,2305]", **{"content-desc": "Profile"})
        node("[53,191][1027,2211]", scrollable="true")
        if not self.scrolled:
            node("[100,888][521,961]", text="Profile Source")
            node("[806,1271][943,1397]", checkable="true", checked=str(self.checked).lower())
            node("[137,1234][418,1297]", text="Subscription" if self.checked else "Saved Locations")
            node("[100,615][500,678]", text="Selected profile: Second")
            node("[100,694][485,757]", text="Current selection: Second")
            node("[273,1613][767,1676]", text="All • Merged locations: 0")
            node("[137,2037][529,2163]", text="Second • Locations: 0")
        else:
            node("[137,1134][529,1260]", text="First • Locations: 0")
        return tree

    def shell(self, *args, **kwargs):
        if args[:2] == ("input", "swipe"):
            self.scrolled = int(args[3]) > int(args[5])
            return
        if args[:2] == ("input", "tap"):
            self.tapped.append(tuple(map(int, args[2:])))
            if self.tapped[-1] == (874, 1334):
                self.checked = not self.checked
            return
        raise AssertionError(args)

    def wait(self, predicate, **kwargs):
        observed = predicate()
        if not observed:
            raise TimeoutError("The target is not visible")
        return observed


class NativeProductTest(unittest.TestCase):
    def test_focused_editor_owns_its_passive_compose_description_only(self):
        from xml.etree.ElementTree import Element, SubElement
        from scripts.android_parity_product import PACKAGE, labels

        # Both Android versions expose the description on a noninteractive child of the editor.
        field = Element("node", {"class": "android.widget.EditText", "package": PACKAGE, "focused": "true",
                                 "text": "", "content-desc": "", "bounds": "[90,1373][269,1499]"})
        caption = SubElement(field, "node", {"class": "android.view.View", "package": PACKAGE, "clickable": "false",
                                             "focusable": "false", "bounds": field.get("bounds"),
                                             "content-desc": "Direct Domains"})
        SubElement(field, "node", {"text": "domain", "package": PACKAGE, "class": "android.widget.TextView"})
        self.assertEqual(labels(field), ["Direct Domains"])
        for key, value in (("package", "other.app"), ("clickable", "true"), ("focusable", "true"),
                           ("bounds", "[269,1373][395,1499]")):
            original = caption.get(key)
            caption.set(key, value)
            self.assertEqual(labels(field), [], key)
            caption.set(key, original)
        field.set("content-desc", "Current field")
        self.assertEqual(labels(field), ["Current field"])

    def test_product_refuses_surviving_tunnel_before_opening_a_client(self):
        from scripts import android_parity_product as product
        device = ResetTest.inspection(ResetTest.idle_links + "\n17: tun0: <UP>", ResetTest.idle_services)
        with patch.object(product, "Product", side_effect=RuntimeError("unexpected launch")) as started:
            with self.assertRaisesRegex(AssertionError, "tunnel"):
                product.run("P01", device)
            started.assert_not_called()

    def test_replacement_waits_for_exact_empty_input_and_rejects_extra_suffixes(self):
        from scripts.android_parity_product import Ui, ONE, TWO
        from xml.etree.ElementTree import Element

        class Editor:
            def __init__(self, residuals, suffix=""):
                self.text, self.suffix, self.residuals = ONE, suffix, iter(residuals)
                self.typed = []

            def wait(self, read, **kwargs):
                if not (result := read()):
                    raise TimeoutError(self.text)
                return result

            def screen(self):
                return Element("node", package=reset.PACKAGE, text=self.text, enabled="true", focused="true",
                               attrib={"class": "android.widget.EditText"}, bounds="[150,525][780,770]")

            def shell(self, *args):
                if "KEYCODE_DEL" in args:
                    self.text = next(self.residuals, self.text)
                if args[:2] == ("input", "text"):
                    self.typed.append(args[-1])
                    self.text = args[-1] + self.text + self.suffix
                return ""

        editor = Editor(["le.test/sub", "l", ""])
        Ui(editor).edit(TWO, prior=ONE)
        self.assertEqual(editor.text, TWO)
        self.assertEqual(editor.typed, [TWO])
        stuck = Editor([])
        with self.assertRaises(AssertionError):
            Ui(stuck).edit(TWO, prior=ONE)
        self.assertFalse(stuck.typed)
        with self.assertRaises(AssertionError):
            Ui(Editor([""], "suffix")).edit(TWO, prior=ONE)

        class LeadingCursor(Editor):
            def shell(self, *args):
                if "KEYCODE_FORWARD_DEL" in args:
                    self.text = ""
                    return ""
                return super().shell(*args)

        # On Q a delayed cursor move may leave the insertion point before the residual suffix.
        at_start = LeadingCursor(["le.test/su"])
        Ui(at_start).edit(TWO, prior=ONE)
        self.assertEqual(at_start.text, TWO)

    def test_package_search_waits_for_native_editor_focus_before_typing(self):
        from scripts.android_parity_product import Ui
        from xml.etree.ElementTree import Element

        class Search:
            def __init__(self):
                self.text = ""
                self.focus = "false"
                self.activating = False

            def wait(self, read, **kwargs):
                for _ in range(3):
                    if found := read():
                        return found
                raise TimeoutError(self.text)

            def screen(self):
                if self.activating:
                    self.focus = "true"
                return Element("node", package=reset.PACKAGE, text=self.text,
                               attrib={"class": "android.widget.EditText"}, enabled="true",
                               focused=self.focus, bounds="[200,500][720,640]")

            def shell(self, *args):
                if args[:2] == ("input", "tap"):
                    self.activating = True
                if args[:2] == ("input", "text"):
                    text = args[-1]
                    self.text = text if self.focus == "true" else text[1] + text[0] + text[2:]
                return ""

        search = Search()
        Ui(search).edit("com.android.camera2")
        self.assertEqual(search.text, "com.android.camera2")

    def test_diagnostics_export_is_owner_bound_without_a_mutation_revision_guard(self):
        from scripts.android_parity_product import Product
        ledger = []

        def client(*args, **options):
            ledger.append(args)
            return dict(ok=True, final=True, schemaVersion=1, code="OK", controllerId="owner",
                        requestId="request", operationId="export", configurationRevision=4)

        subject = SimpleNamespace(d=SimpleNamespace(json=client), owner="owner", revision=4, handles=set(), actions=[])
        Product.command(subject, "diagnostics", "export", "--output", "report.txt", change=False)
        self.assertEqual(ledger, [("--controller-id", "owner", "diagnostics", "export", "--output", "report.txt")])
        self.assertEqual(subject.handles, {"export"})
        self.assertEqual(subject.revision, 4)

    def test_locations_export_sets_private_filename_after_picker_recreation(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        from xml.etree.ElementTree import Element, SubElement

        from scripts import android_parity_product as product
        from scripts import android_parity_documents as files

        tree = Element("hierarchy", rotation="0")
        package = "com.google.android.documentsui"
        title = SubElement(tree, "node", package=package, text="vpn-control-locations-original.json", focused="true",
                           attrib={"class": "android.widget.EditText"})
        save = SubElement(tree, "node", package=package, text="SAVE", enabled="true")
        initial = files.socks_document(2, prefix="Shore")
        rows = [{"index": i, "name": "Saved location: " + entry["remarks"]}
                for i, entry in enumerate(initial["locations"], 1)]
        device = Mock(screen=lambda: tree, root=Path("."), wait=lambda find, **kwargs: find())
        runner = Mock(d=device, read=lambda *_: {"locations": rows})

        def shell(*args):
            if "KEYCODE_DEL" in args:
                title.set("text", "")
            if args[:2] == ("input", "text"):
                title.set("text", args[2])
            return ""

        def rotate(p, opening, action, deliver):
            if action == "locations.export":
                # The system restores its original suggested name on Activity recreation.
                tree.set("rotation", "1")
                title.set("text", "vpn-control-locations-original.json")
                deliver()

        class Accepted(Exception):
            pass

        def tap(node):
            if node is save:
                self.assertRegex(title.get("text"), r"^vpn-[a-f0-9]{12}\.json$")
                raise Accepted

        device.shell = shell
        runner.ui.touch = tap
        with patch.object(product, "resumed"), patch.object(product, "write_once"), patch.object(
            product, "downloads_input", return_value=nullcontext("fixture.json")
        ), patch.object(product, "deliver_after_rotation", rotate), patch.object(
            files, "private_export", return_value=files.encode_document(initial)
        ), self.assertRaises(Accepted):
            product.location_transfer(runner)

    def test_source_selection_scrolls_to_the_exact_hidden_subscription_card(self):
        from scripts.android_parity_product import Ui, sources
        window = ProfileWindow()

        class Selected(Exception):
            pass

        def gui(operation, click):
            click()
            if window.scrolled:
                raise Selected

        product = SimpleNamespace(ui=Ui(window), gui=gui, source=lambda *args: None, subscribe=lambda *args: "id")
        with self.assertRaises(Selected):
            sources(product)
        self.assertEqual(window.tapped[-1], (333, 1197))


class DocumentActionProofTest(unittest.TestCase):
    """Exercise the document verifier with only the external peer and OS boundaries substituted."""

    def setUp(self):
        from scripts import android_parity_document_evidence as docs

        self.docs = docs
        self.trace = docs.Trace.__new__(docs.Trace)
        self.trace.cli = []
        self.trace.root = Path("evidence")
        self.trace.api = 29
        self.trace.target = {}
        self.history = []
        self.ports = {"A": 10001, "B": 10002, "https": 10003}

    def command(self, when, args, revision, operation=None, *, data=None, code="OK", raw=None):
        request = f"00000000-0000-4000-8000-{when:012d}"
        handle = "op" + str(when) if operation else None
        reply = dict(schemaVersion=1, requestId=request, operationId=handle, configurationRevision=revision,
                     controllerId="owner", code=code, final=code != "ACCEPTED", ok=code in {"OK", "ACCEPTED"},
                     data=data or {})
        record = SimpleNamespace(startedNs=when * 10, endedNs=when * 10 + 1, args=["--json", *args.split()],
                                 input=self.docs.fingerprint(raw) if raw is not None else None,
                                 returncode=130 if code == "CANCELLED" else 0, reply=reply)
        if operation:
            result = "CANCELLED" if code == "ACCEPTED" else code
            phase = {"OK": "succeeded", "CANCELLED": "cancelled", "PERSISTENCE_FAILED": "failed"}[result]
            self.history.append(dict(id=handle, requestId=request, operation=operation, code=result, final=True,
                                     configurationRevision=revision, controllerId="owner", phase=phase))
        self.trace.cli.append(record)
        return record

    def test_rollback_binds_both_proxy_inputs_selections_and_activation_receipts(self):
        from scripts import android_parity_runtime_evidence as runtime
        from scripts.android_parity_storage_pressure import replacement

        t, docs, cmd = self.trace, self.docs, self.command
        stopped = dict(runtimeRunning=False, runtimeObservation="stopped", configuredMode="proxy-only",
                       activeLocationId=None, selectedLocationId=None, runtimeId=None, activeMode=None, restartRequired=False)
        first = dict(stopped, runtimeRunning=True, runtimeObservation="running", activeMode="proxy-only",
                     activeLocationId="A", selectedLocationId="A", runtimeId="original")
        pending = dict(first, selectedLocationId="B", restartRequired=True)
        both = [{"index": i + 1, "name": "Saved location: " + name} for i, name in enumerate("AB")]
        remaining = [{"index": 1, "name": "Saved location: B"}]
        imported = [dict(index=i + 1, name=f"Saved location: Replacement-{i:05d}") for i in range(2600)]
        cmd(1, "status", 0, data=dict(stopped, configuredMode="vpn"))
        cmd(2, "locations list", 0, data=dict(locations=[]))
        cmd(3, "subscriptions list", 0, data=dict(subscriptions=[]))
        cmd(6, "source set current-locations", 1, "source.set", data=dict(mode="current-locations", subscriptionId=None))
        for i, role in enumerate("AB"):
            cmd(7 + i, "locations add --input -", 2 + i, "locations.add", data=dict(id=role),
                raw=f"socks://10.0.2.2:{self.ports[role]}#{role}".encode())
        cmd(9, "locations list", 3, data=dict(locations=both))
        select = cmd(10, "locations select 1", 4, "locations.select", data=dict(id="A"))
        cmd(11, "settings set mode proxy-only", 5, "settings.set", data=dict(mode="proxy-only"))
        cmd(12, "status", 5, data=dict(stopped, selectedLocationId="A"))
        cmd(13, "on", 5, "on")
        cmd(14, "status", 5, data=first)
        cmd(16, "locations list", 5, data=dict(locations=both))
        cmd(17, "locations select 2", 6, "locations.select", data=dict(id="B"))
        cmd(18, "status", 6, data=pending)
        cmd(19, "locations list", 6, data=dict(locations=both))
        failed = cmd(22, "import", 6, "locations.import", code="PERSISTENCE_FAILED")
        t.cli.remove(failed)
        failed.reply["warnings"] = ["RUNTIME_RESTORED"]
        cmd(24, "status", 6, data=dict(pending, runtimeId="restored"))
        cmd(25, "locations list", 6, data=dict(locations=both))
        cmd(27, "locations list", 6, data=dict(locations=both))
        cmd(28, "locations delete 1", 7, "locations.delete", data=dict(id="A"))
        cmd(29, "status", 7, data=dict(stopped, selectedLocationId="B"))
        cmd(31, "locations list", 7, data=dict(locations=remaining))
        cmd(32, "locations list", 7, data=dict(locations=remaining))
        cmd(33, "locations select 1", 7, "locations.select", data=dict(id="B"))
        restart = cmd(34, "on", 7, "on")
        cmd(35, "status", 7, data=dict(first, runtimeId="next", activeLocationId="B", selectedLocationId="B"))
        cmd(37, "locations import --input -", 8, "locations.import", data=dict(importedLocations=2600),
            raw=replacement().encode())
        cmd(38, "status", 8, data=stopped)
        cmd(40, "locations list", 8, data=dict(locations=imported))
        cmd(41, "status", 8, data=stopped)
        cmd(43, "operations list", 8, data=dict(operations=self.history))
        t.shell = [SimpleNamespace(path=i, startedNs=i * 10, endedNs=i * 10 + 1) for i in (4, 5, 15, 20, 26, 30, 36, 39, 42)]
        t.exchange = lambda *args: failed.reply
        request = failed.reply["requestId"]
        command = docs.payload("owner", 6, "locations.import", {"input": replacement()}, request=request)
        intent = dict(transfer="transfer", request=request, revision=6, owner="owner", sha256=docs.fingerprint(command)["sha256"])
        summary = dict(controllerId="owner", operations=deepcopy(self.history), states=[], prompts=[],
                       probes=[dict(via=v) for v in "direct direct A A A direct B direct direct".split()])
        allocation = ({}, SimpleNamespace(startedNs=210, endedNs=211), SimpleNamespace(startedNs=230, endedNs=231), "transfer")
        with (patch.object(runtime, "Trace"),
              patch.object(runtime, "_probes", return_value=[(None, None, {"path": s.path}) for s in t.shell]),
              patch.object(runtime, "_traffic", return_value=[dict(kind="ready", ports=self.ports)]),
              patch.object(docs, "_allocation", return_value=allocation),
              patch.object(docs, "record", side_effect=lambda path: intent if path.name == "commit-intent.json" else failed.reply)):
            self.assertEqual("op37", docs._rollback(t, summary)["replaced"])
            for target, key, value in [(select.reply["data"], "id", "B"), (restart.reply, "controllerId", "other"),
                                       (self.history[8], "requestId", "wrong"), (imported[2222], "name", "changed"),
                                       (t.rows("locations", "add")[1].input, "sha256", "0" * 64)]:
                with self.subTest(key=key), patch.dict(target, {key: value}), self.assertRaises(AssertionError):
                    docs._rollback(t, summary)

    def test_transfer_binds_first_fetch_cancellation_and_all_six_original_owner_receipts(self):
        from scripts import android_parity_runtime_evidence as runtime

        t, docs, cmd = self.trace, self.docs, self.command
        t.lease = dict(bootId="boot")
        t.serial = "guest"
        t.handle = lambda name: dict(id="upload", controllerId="owner", chunkBytes=8)
        t.result = lambda method, handle: {"state": "uploading"} if method == "status" else {}
        routing = dict(type="vpn_control_routing_rules", version=7, rules=dict(
            ignore_rules=False, block_quic_udp_443=False, direct_domain_suffixes=[], proxy_packages=[]))
        status = dict(runtimeRunning=False, runtimeObservation="stopped", runtimeId=None)
        old = cmd(1, "status", 0, data=status)
        initial = cmd(2, "operations list", 0, data=dict(operations=[]))
        old.reply["controllerId"] = initial.reply["controllerId"] = "before"
        setting = "refresh.find-best-after-refresh"
        cmd(3, "settings set " + setting + " false", 1, "settings.set", data={setting: False})
        add = cmd(4, "subscriptions add --name primary --input -", 2, "subscriptions.add", data=dict(id="sub"),
                  raw=b"https://10.0.2.2:10003/sub/primary")
        cmd(5, "source set subscription sub", 2, "source.set", data=dict(mode="subscription", subscriptionId="sub"))
        seed = cmd(6, "subscriptions refresh all", 3, "subscriptions.refresh",
                   data=dict(committed=True, refreshedCount=1, failedCount=0, cancelledCount=0,
                             subscriptions=[dict(id="sub", code="OK", committed=True, locationCount=2)]))
        rows = dict(subscriptions=[dict(id="sub", name="primary", cachedLocations=2, refreshStatus="OK", failureReason=None)])
        cmd(7, "subscriptions list", 3, data=rows)
        cmd(8, "subscriptions list", 3, data=rows)
        cmd(9, "status", 3, data=status)
        cmd(10, "routing show", 3, data=dict(routing=routing))
        cmd(12, "--async subscriptions refresh sub", 3, "subscriptions.refresh", code="ACCEPTED")
        cmd(13, "status", 3, data=status)
        cancel = cmd(15, "--controller-id owner operations cancel op12", 3, "operations.cancel",
                     data=dict(operation=deepcopy(self.history[-1])))
        wait = cmd(17, "operations wait op12", 3, code="CANCELLED",
                   data=dict(committed=False, refreshedCount=0, failedCount=0, cancelledCount=1,
                             subscriptions=[dict(id="sub", code="CANCELLED", committed=False, locationCount=None)]))
        wait.reply.update(operationId="op12", warnings=["REFRESH_NOT_COMMITTED"])
        cmd(18, "operations list", 3, data=dict(operations=self.history))
        cmd(20, "status", 3, data=status)
        cmd(21, "subscriptions list", 3, data=rows)
        cmd(22, "routing show", 3, data=dict(routing=routing))
        body = docs.payload("owner", 3, "routing.import", {"input": "{}"}, request="r")
        t.writes = [SimpleNamespace(startedNs=at, endedNs=at + 1, args=[f"{docs.URI}/document-uploads/upload/{offset}"],
                                    returncode=0, stderr=b"", stdout=b"", input=docs.fingerprint(body[offset:offset+8]))
                    for at, offset in zip((110, 140, 160, 190), range(0, 32, 8))]
        trust = dict(uid=2000, boot="boot", serial="guest", sha256="sha")
        metadata = {"status-timing.json": dict(start=125, observed=170), "inflight-request.json": dict(request="r")}
        fetch = dict(kind="subscription", via="direct", name="primary", status=200, relayed=False)
        a, b = b"socks://10.0.2.2:10001#A\n", b"socks://10.0.2.2:10002#B\n"
        events = [dict(kind="ready", ports=self.ports), dict(fetch, wallNs=60, sha256=docs.fingerprint(a+b)["sha256"]),
                  dict(fetch, wallNs=123, sha256=docs.fingerprint(b)["sha256"]), dict(kind="stopped")]
        with (patch.object(docs, "routing_fixture", return_value=b"{}"), patch.object(docs, "_refusals"),
              patch.object(Path, "glob", return_value=[Path("tls")]),
              patch.object(docs, "record", side_effect=lambda path: metadata.get(path.name, trust)),
              patch.object(runtime, "_lines", return_value=events)):
            self.assertEqual("op12", docs._response_during_transfer(t)["operation"])
            for target, key, value in [(events[1], "via", "relay"), (add.input, "sha256", "0" * 64),
                                       (seed.reply, "configurationRevision", 4), (self.history[0], "operation", "on"),
                                       (cancel.reply["data"]["operation"], "requestId", "different"),
                                       (wait.reply, "requestId", "other"),
                                       (wait.reply["data"]["subscriptions"][0], "id", "replacement")]:
                with self.subTest(key=key), patch.dict(target, {key: value}), self.assertRaises(AssertionError):
                    docs._response_during_transfer(t)


class EvidenceTest(unittest.TestCase):
    def test_unguarded_mutations_cannot_be_counted_as_independent_reads(self):
        import json
        from scripts import android_parity_product_validation as evidence

        def command(when, args, data):
            return dict(startedNs=when, argv=["adb", "-s", "guest", *args], returncode=0, stdout=data, stderr=b"")

        records = [
            command(1, ["shell", "-T", "id -u"], b"2000\n"),
            command(2, ["shell", "-T", "dumpsys", "package"],
                    b"Active install sessions:\n  None\nFinalized install sessions:\nHistorical install sessions:\n"),
            command(3, ["exec-out", "uiautomator", "dump", "/dev/tty"],
                    b'<?xml version="1.0"?><hierarchy><node enabled="true" bounds="[0,0][20,20]"/></hierarchy>'),
            command(4, ["shell", "-T", "input tap 10 10"], b""),
        ]
        reply = dict(schemaVersion=1, requestId="r", controllerId="owner", configurationRevision=0, operationId=None,
                     ok=False, final=True, code="CONFLICT", data={})

        def inspect(*args):
            job = dict(startedNs=5, endedNs=6, returncode=1, stderr=b"", stdout=json.dumps(reply).encode(),
                       argv=["vpn-control", "--android", "--serial", "guest", "--json", *args])
            with patch.object(evidence, "raw_commands", return_value=records + [job]):
                return evidence.Trace(None, "guest", ["owner"], 35)

        self.assertTrue(inspect("--controller-id", "old", "status").reads)
        for args in (("source", "set", "current-locations"), ("--controller-id", "owner", "subscriptions", "delete", "x"),
                     ("operations", "cancel", "other"), ("routing", "apps", "clear")):
            with self.subTest(argv=args), self.assertRaises(AssertionError):
                inspect(*args)

    def test_every_operation_snapshot_retains_the_same_ordered_terminal_prefix(self):
        from scripts.android_parity_product_validation import Trace

        actions, history = [], []
        for index, (frontend, name, code, revision) in enumerate((
            ("cli", "settings.set", "OK", 1), ("gui", "subscriptions.add", "CONFLICT", 1),
            ("gui", "subscriptions.add", "OK", 2),
        ), 1):
            actions.append(dict(command=name, frontend=frontend, code=code, request=f"r{index}",
                                operation=f"op{index}", revision=revision))
            history.append(dict(controllerId="owner", requestId=f"r{index}", id=f"op{index}", operation=name,
                                configurationRevision=revision, code=code, final=True,
                                phase="succeeded" if code == "OK" else "failed"))
        committed = dict(controllerId="owner", operationId="op1", configurationRevision=1, code="OK")
        write = (("--controller-id", "owner", "--if-revision", "0", "settings", "set"), committed,
                 dict(startedNs=1, endedNs=2))

        def verify(*snapshots):
            entries = [(when, dict(controllerId="owner", code="OK", data=dict(operations=ops)))
                       for when, ops in snapshots]
            trace = SimpleNamespace(owners=["owner"], reads={("operations", "list"): entries},
                                    controls=[3, 5], writes={"r1": write}, terminal=lambda *args: history)
            Trace.actions(trace, "P03", dict(actions=actions, terminal={}, revision=2), 35, {})

        first, second, last = history
        verify((4, history[:2]), (6, history), (7, history))
        for index, changed in enumerate((
            [second], [second, first], [first, first, second], [dict(first, requestId="other"), second],
            [dict(first, configurationRevision=0), second], [dict(first, code="CONFLICT"), second],
        )):
            with self.subTest(index=index), self.assertRaises(AssertionError):
                verify((4, changed), (6, history), (7, history))
        with self.subTest(omission="terminal"), self.assertRaises(AssertionError):
            verify((4, history[:2]), (6, history), (7, history[:2]), (8, history))
        pending = dict(last, phase="running", final=False, code=None, configurationRevision=None)
        with self.subTest(omission="regressed"), self.assertRaises(AssertionError):
            verify((4, history[:2]), (6, history), (7, [first, second, pending]), (8, history))
        with self.subTest(omission="completed"), self.assertRaises(AssertionError):
            verify((3, []), (4, history[:2]), (6, history), (7, history))

    def test_tls_preflight_uses_the_original_stopped_owner_before_the_product_epoch(self):
        import json
        from scripts import android_parity_product_validation as validation

        def device(when, args, data=b"", code=0):
            return dict(startedNs=when, argv=["adb", "-s", "guest", *args], returncode=code, stdout=data, stderr=b"")

        def public(when, args, owner, **data):
            reply = dict(schemaVersion=1, controllerId=owner, requestId=str(when), configurationRevision=0,
                         ok=True, final=True, code="OK", data=data)
            return dict(startedNs=when, endedNs=when + 1, returncode=0, stdout=json.dumps(reply).encode(), stderr=b"",
                        argv=["vpn-control", "--android", "--serial", "guest", "--json", *args])

        initial = [device(0, ["shell", "-T", "id -u"], b"2000\n"),
                   public(1, ["status"], "before", runtimeObservation="stopped", runtimeRunning=False),
                   public(3, ["operations", "list"], "before", operations=[]),
                   device(5, ["shell", "-T", "am force-stop " + reset.PACKAGE]),
                   device(6, ["shell", "-T", "pidof " + reset.PACKAGE], code=1)]
        active = [public(7, ["source", "show"], "active", mode="subscription", subscriptionId=""),
                  device(9, ["shell", "-T", "dumpsys", "package"],
                         b"Active install sessions:\n  None\nFinalized install sessions:\nHistorical install sessions:\n"),
                  device(10, ["exec-out", "uiautomator", "dump", "/dev/tty"],
                         b'<?xml version="1.0"?><hierarchy><node enabled="true" bounds="[0,0][20,20]"/></hierarchy>'),
                  device(11, ["shell", "-T", "input tap 10 10"])]

        def inspect(records):
            with patch.object(validation, "raw_commands", return_value=records):
                validation.Trace(None, "guest", ["active"], 35)

        inspect(initial + active)
        for index, item in ((1, public(1, ["status"], "before", runtimeObservation="running", runtimeRunning=True)),
                            (2, public(3, ["operations", "list"], "other", operations=[])),
                            (2, public(3, ["operations", "list"], "before", operations=[{"final": False}])),
                            (3, device(5, ["shell", "-T", "am force-stop other"])),
                            (4, device(6, ["shell", "-T", "pidof " + reset.PACKAGE], b"123"))):
            changed = list(initial)
            changed[index] = item
            with self.subTest(index=index), self.assertRaises(AssertionError):
                inspect(changed + active)
        with self.assertRaises(AssertionError):
            inspect(initial + active + [public(12, ["status"], "before")])

    def test_manual_refresh_proves_changed_url_conflict_retained_draft_and_only_current_fetch(self):
        from scripts import android_parity_product_validation as evidence
        from xml.etree.ElementTree import fromstring
        base = "https://fixture.invalid/sub/"
        original, current = base + "secondary", base + "primary"
        before = ("guard",) * 4
        add = before + ("subscriptions", "add", "--source", original, "--name", "Prior")
        edit = before + ("subscriptions", "update", "same", "--source", current, "--name", "Remote")
        seen = {"data": {"id": "same"}}
        writes = dict(add=(add, seen, {}), edit=(edit, seen, {"startedNs": 2, "endedNs": 3}))
        view = fromstring(f'<hierarchy><node package="{evidence.PACKAGE}" class="android.widget.EditText" '
                          f'text="{original}"/></hierarchy>')
        rejected = dict(operation="subscriptions.update", code="CONFLICT")
        reads = {("operations", "list"): [(4, {"data": {"operations": [rejected]}})]}
        shown = dict(id="same", name="Remote", source=current)
        trace = SimpleNamespace(writes=writes, views=[(1, view), (5, view)], reads=reads,
                                tapped=lambda *args: None, data=lambda *args: [shown])
        fetch = dict(name="primary")
        with patch.object(evidence, "endpoint", return_value=(base, [fetch])):
            self.assertEqual("same", evidence.refresh_target(trace, 29))
            for entry, field, value in [(shown, "source", original), (shown, "id", "replacement"),
                                        (fetch, "name", "secondary"), (seen["data"], "id", "new"),
                                        (writes["edit"][2], "endedNs", 5)]:
                with self.subTest(field=field), patch.dict(entry, {field: value}), self.assertRaises(AssertionError):
                    evidence.refresh_target(trace, 29)
            trace.views.pop()
            with self.assertRaises(AssertionError):
                evidence.refresh_target(trace, 29)

    def test_busy_rejection_and_terminal_operation_reads_require_overlapping_public_clients(self):
        from scripts import android_parity_product_validation as evidence
        active = dict(controllerId="old", operation="subscriptions.refresh", phase="running",
                      id="refresh", requestId="tap", final=False, totalUnits=1, completedUnits=0, cancellable=True)
        result = dict(committed=True, refreshedCount=1, failedCount=0, subscriptions=[dict(id="same", locationCount=2)])
        status = dict(controllerId="old", operationId="refresh", data=result, requestId="status")
        rejection = dict(controllerId="old", operationId=None, code="BUSY", configurationRevision=2, requestId="edit")
        busy = ("--controller-id", "old", "--if-revision", "2", "settings", "set", "validation.retry-count", "2")
        inspect = dict(requestId="list", data=dict(operations=[active]))
        rows = {
            ("operations", "list"): [(1, inspect)],
            ("operations", "wait", "refresh"): [(5, dict(status, requestId="wait"))],
            ("operations", "status", "refresh"): [(6, status), (9, dict(controllerId="new", code="NOT_FOUND"))],
            ("--controller-id", "old", "status"): [(10, dict(controllerId="new", code="CONFLICT", requestId="stale"))],
            ("locations", "list"): [(11, dict(data=dict(locations=[1, 2])))],
            ("settings", "show", "validation.retry-count"): [(12, dict(data={"validation.retry-count": 1}))],
        }
        trace = SimpleNamespace(reads=rows, owners=["old", "new"], writes={"edit": (busy, rejection, {})},
                                data=lambda *args: [r["data"] for _, r in rows[args]], tapped=lambda *args: None,
                                intervals={"list": (1, 3), "edit": (2, 4), "wait": (5, 7), "status": (6, 8)})
        with patch.object(evidence, "refresh_target", return_value="same"):
            self.assertEqual(evidence.operations(trace, 29)["completed"], "refresh")
            for name, replacement in (("edit", (3, 4)), ("list", (4, 5)), ("status", (7, 8)), ("wait", (8, 10))):
                old = trace.intervals[name]
                trace.intervals[name] = replacement
                with self.subTest(name=name), self.assertRaises(AssertionError):
                    evidence.operations(trace, 29)
                trace.intervals[name] = old
            trace.writes["edit"] = ((*busy[:-1], "1"), rejection, {})
            with self.assertRaises(AssertionError):
                evidence.operations(trace, 29)

    def test_native_share_requires_dismissal_without_dispatch_before_report_readback(self):
        from scripts import android_parity_product_validation as evidence
        from xml.etree.ElementTree import fromstring
        share = fromstring('<hierarchy><node package="com.android.intentresolver" '
                           'text="vpn-control-diagnostics-test.txt"/></hierarchy>')
        returned = fromstring(f'<hierarchy><node package="{reset.PACKAGE}" text="Export Diagnostics"/></hierarchy>')
        report = (f"VPN Control diagnostics\npackage={reset.PACKAGE}\nversion_name=1\nversion_code=10\n"
                  "debug=false\nsubscriptions_count=1\nandroid_sdk=35\n").encode()
        data = {
            ("stats",): [dict(running=False, successfulStarts=0, successfulStops=0)],
            ("logs", "--limit", "10"): [dict(entries=[])],
            ("operations", "status", "op"): [{}],
        }
        trace = SimpleNamespace(
            tapped=lambda *texts: None, visible=lambda *texts: None, data=lambda *key: data[key],
            reads={("operations", "status", "op"): [(6, {})]},
            writes={"new": ((evidence.ONE + "?token=" + evidence.SECRET,), {}, None)},
            views=[(1, share), (5, returned)], dumps=[2], shell=[(4, ["input", "keyevent", "KEYCODE_BACK"], "")],
        )

        def validate():
            return evidence.diagnostics(trace, 35, dict(version="1", versionCode=10), dict(operation="op"))

        with patch.object(evidence, "private_document", return_value=report):
            self.assertTrue(validate()["chooserCancelled"])
            for name, replacement in (
                ("views", [(1, share)]), ("views", [(1, share), (9, returned)]),
                ("dumps", [7]), ("shell", []),
                ("shell", [(3, ["input", "tap", "1", "2"], ""), *trace.shell]),
            ):
                original = getattr(trace, name)
                setattr(trace, name, replacement)
                with self.subTest(field=name), self.assertRaises(AssertionError):
                    validate()
                setattr(trace, name, original)

    def test_product_terminal_matches_guest_and_installed_bytes_throughout_each_epoch(self):
        from scripts.android_parity_product_validation import Trace
        apk = "/data/app/vpn/base.apk"
        target = dict(sha256="1" * 64, package=reset.PACKAGE, version="2.3.14", versionCode=234)
        device = dict(api=29, avd="fixture", bootId="original", uid="2000", abi="x86_64", heapGrowthLimit="48m")
        proof = dict(installed=dict(target, installedSha256=target["sha256"], path=apk), deployment=device,
                     receipt=None, controllerId="owner", configurationRevision=2, operations=["handle"])
        status, history, update = ResetTest().inventory()
        trace = SimpleNamespace(owners=["owner"], avds=["fixture", "fixture"], reads={
            ("source", "show"): [(8, status)],
            ("status",): [(18, status), (21, status)],
            ("operations", "list"): [(19, history), (22, history)],
            ("updates", "status"): [(20, update)],
        })
        capture = [
            (["id", "-u"], "2000"),
            (["getprop", "ro.build.version.sdk"], "29"),
            (["getprop", "ro.product.cpu.abi"], "x86_64"),
            (["getprop", "dalvik.vm.heapgrowthlimit"], "48m"),
            (["cat", "/proc/sys/kernel/random/boot_id"], "original"),
            (["pm", "path", reset.PACKAGE], "package:" + apk),
            (["sha256sum", apk], target["sha256"] + "  " + apk),
            (["dumpsys", "package", reset.PACKAGE], "primaryCpuAbi=x86_64\nversionName=2.3.14\nversionCode=234 "),
        ]
        trace.shell = [(i, args, out) for i, (args, out) in enumerate(capture * 2)] + [
            (16, ["am", "get-current-user"], "0"),
            (17, ["pm", "list", "packages", "org.vpncontrol.parity."], ""),
            (23, ["ip", "link"], ResetTest.idle_links),
            (24, ["dumpsys", "activity", "services", reset.PACKAGE], ResetTest.idle_services),
            (3, ["am", "get-current-user"], "0"),
            (4, ["pm", "list", "packages", "org.vpncontrol.parity."], ""),
            (5, ["ip", "link"], ResetTest.idle_links),
            (6, ["dumpsys", "activity", "services", reset.PACKAGE], ResetTest.idle_services),
        ]

        def terminal():
            return Trace.terminal(trace, proof, 29, target, "owner", 2, ["handle"])

        self.assertEqual(terminal(), history["data"]["operations"])
        for i, changed in [(1, "35"), (2, "arm64-v8a"), (3, "192m"), (4, "foreign"), (5, "package:/other"),
                           (6, "other  " + apk), (7, "DEBUGGABLE"), (16, "1"), (17, "package:org.vpncontrol.parity.a"),
                           (18, ResetTest.idle_links + "\n13: tun0: <UP>"),
                           (19, ResetTest.idle_services + "\n.vpn.AndroidVpnService"),
                           (22, ""), (23, ResetTest.idle_services + "\n.vpn.AndroidVpnService")]:
            old = trace.shell[i]
            trace.shell[i] = old[0], old[1], changed
            with self.subTest(index=i), self.assertRaises(AssertionError):
                terminal()
            trace.shell[i] = old
        trace.avds[-1] = "other"
        with self.assertRaises(AssertionError):
            terminal()

    def test_cold_reopening_requires_process_exit_after_idle_proof_and_before_new_owner(self):
        from scripts.android_parity_product_validation import Trace
        trace = SimpleNamespace(reads={
            ("status",): [(1, dict(controllerId="old"))],
            ("source", "show"): [(4, dict(controllerId="fresh", configurationRevision=0))],
        }, shell=[
            (2, ["am", "force-stop", reset.PACKAGE], ""),
            (3, ["pidof", reset.PACKAGE], ""),
            (5, ["am", "start", "-W", "-n", reset.PACKAGE + "/.MainActivity"], "Status: ok"),
        ])
        Trace.cold_transition(trace, "old", "fresh")
        for index, when, output in [(0, 0, ""), (1, 4, ""), (1, 3, "123"), (2, 5, "Failed")]:
            old = trace.shell[index]
            trace.shell[index] = (when, old[1], output)
            with self.subTest(index=index, when=when), self.assertRaises(AssertionError):
                Trace.cold_transition(trace, "old", "fresh")
            trace.shell[index] = old

    def test_selector_requires_matching_enabled_native_hierarchy(self):
        from scripts import android_parity_product_validation as validation
        package = reset.PACKAGE
        serial = "emulator-5620"

        def command(when, argv, data=b""):
            return dict(startedNs=when, argv=["adb", "-s", serial, *argv], returncode=0, stdout=data, stderr=b"")

        records = [
            command(0, ["shell", "-T", "id -u"], b"2000\n"),
            command(1, ["shell", "-T", "dumpsys", "package"],
                    b"Active install sessions:\n  None\nFinalized install sessions:\nHistorical install sessions:\n"),
            command(2, ["exec-out", "uiautomator", "dump", "/dev/tty"],
                    f'<?xml version="1.0"?><hierarchy><node package="{package}" enabled="true" '
                    'text="Save" bounds="[200,150][300,250]"/></hierarchy>'.encode()),
            command(3, ["shell", "-T", "input tap 250 200"]),
        ]
        with patch.object(validation, "raw_commands", return_value=records):
            validation.Trace(None, serial, ["owner"], 35).tapped("Save")
            # Android pidof reports absence as a clean empty result with exit code one.
            stopped = command(4, ["shell", "-T", "pidof " + package])
            stopped["returncode"] = 1
            records.append(stopped)
            validation.Trace(None, serial, ["owner"], 35).tapped("Save")
            for key, wrong in (("returncode", 255), ("stdout", b"321\n"), ("stderr", b"device offline")):
                saved = stopped[key]
                stopped[key] = wrong
                with self.subTest(field=key), self.assertRaises(AssertionError):
                    validation.Trace(None, serial, ["owner"], 35)
                stopped[key] = saved
            records.pop()
            for key, wrong in (("argv", ["adb", "-s", serial, "shell", "-T", "input tap 300 250"]),
                               ("argv", ["adb", "-s", "emulator-6000", "shell", "-T", "input tap 250 200"]),
                               ("returncode", 1)):
                old = records[3][key]
                records[3][key] = wrong
                with self.subTest(value=wrong), self.assertRaises(AssertionError):
                    validation.Trace(None, serial, ["owner"], 35)
                records[3][key] = old
            records[2]["stdout"] = records[2]["stdout"].replace(b'true', b'false')
            with self.assertRaises(AssertionError):
                validation.Trace(None, serial, ["owner"], 35)

    def test_cli_and_owner_ledger_must_agree_on_handle_request_code_and_revision(self):
        from scripts.android_parity_product import operation
        from scripts.android_parity_product_validation import checked_result
        import json

        row = dict(controllerId="owner", requestId="request", id="op", operation="locations.update",
                   code="READ_ONLY_SOURCE", configurationRevision=4, final=True, phase="failed")
        expected = dict(owner="owner", name="locations.update", code="READ_ONLY_SOURCE", revision=4)
        self.assertEqual(operation([row], **expected), row)
        for key, value in [("controllerId", "old"), ("requestId", None), ("id", None), ("phase", "succeeded"),
                           ("operation", "locations.delete"), ("configurationRevision", 5), ("final", False)]:
            with self.subTest(field=key), self.assertRaises(AssertionError):
                operation([{**row, key: value}], **expected)
        with self.assertRaises(AssertionError):
            operation([row, row], **expected)
        result = dict(row, schemaVersion=1, ok=False)
        self.assertEqual(checked_result(dict(stdout=json.dumps(result).encode(), stderr=b"", returncode=1)), result)
        for key, value in [("controllerId", None), ("schemaVersion", 2), ("final", False),
                           ("code", "OUTCOME_UNKNOWN"), ("ok", True), ("configurationRevision", True)]:
            with self.subTest(field=key), self.assertRaises(AssertionError):
                checked_result(dict(stdout=json.dumps({**result, key: value}).encode(), stderr=b"", returncode=1))

    def test_cli_source_mode_must_read_back_remembered_explicit_selection_after_reopening(self):
        from scripts.android_parity_product_validation import sources, ALL
        from xml.etree.ElementTree import Element

        writes = {name: (("", "", "", "", "subscriptions", "add"), {"data": {"id": name}}, None)
                  for name in ["first", "second"]}
        rows = [dict(mode="subscription" if item is not None else "current-locations", subscriptionId=item)
                for item in ["", None, "", "second", "first", ALL, None, ALL, None, None, "first"]]
        trace = SimpleNamespace(data=lambda *args: rows, writes=writes, tapped=lambda *args: None,
                                visible=lambda *args: None, targets=[
                                    Element("node", checkable="true", checked=value)
                                    for value in ["true", "false", "true", "false"]])
        self.assertTrue(sources(trace)["remembered"])
        for index, wrong in ((2, "invalid"), (4, "second"), (7, "first"), (10, "")):
            old = rows[index]["subscriptionId"]
            rows[index]["subscriptionId"] = wrong
            with self.subTest(index=index), self.assertRaises(AssertionError):
                sources(trace)
            rows[index]["subscriptionId"] = old


class SubscriptionImportTest(unittest.TestCase):
    def test_hiding_keyboard_is_not_evidence_of_cancelling_a_picker(self):
        from scripts.android_parity_product_validation import picker_cancelled, ONE
        from xml.etree.ElementTree import Element
        picker = Element("node", package="com.google.android.documentsui")
        draft = Element("node", package=reset.PACKAGE, text=ONE, attrib={"class": "android.widget.EditText"})
        trace = SimpleNamespace(views=[(1, draft), (3, draft), (4, picker), (6, draft)],
                                shell=[(2, ["input", "keyevent", "KEYCODE_BACK"], "")])
        self.assertFalse(picker_cancelled(trace, ONE))
        trace.shell.append((5, ["input", "keyevent", "KEYCODE_BACK"], ""))
        self.assertTrue(picker_cancelled(trace, ONE))
        draft.set("text", "")
        self.assertFalse(picker_cancelled(trace, ONE))

    def test_real_copy_gesture_precedes_empty_destination_and_clipboard_paste(self):
        from scripts.android_parity_product import clipboard_import, ONE
        from xml.etree.ElementTree import Element

        class Editor:
            def __init__(self, copy):
                self.copy = copy
                self.d = self
                self.input = ONE
                self.clipboard = ""
                self.events = []

            def field(self):
                return Element("node", focused="true", text=self.input, bounds="[100,1503][980,1776]")

            def fields(self):
                return [self.field()]

            def wait(self, predicate):
                return predicate()

            def touch(self, node):
                self.events.append("focus")

            def shell(self, *args):
                self.events.append(args[1])
                if args == ("input", "keyevent", "KEYCODE_COPY") and self.copy:
                    self.clipboard = self.input
                return ""

            def tap(self, label, **kwargs):
                self.events.append(label)
                if label == "Clear remote source":
                    self.input = ""
                if label == "Clipboard":
                    self.input = self.clipboard

            def screen(self):
                return None

            def screenshot(self):
                return None

        editor = Editor(True)
        clipboard_import(editor)
        self.assertEqual(editor.events, ["focus", "draganddrop", "keyevent", "input_method",
                                         "Clear remote source", "Import", "Clipboard"])
        with self.assertRaisesRegex(AssertionError, "clipboard import"):
            clipboard_import(Editor(False))


class RecreatedEditorTest(unittest.TestCase):
    def test_picker_delivery_requires_a_new_activity_in_the_original_task_and_owner(self):
        from scripts.android_parity_product import recreated
        first = dict(package=reset.PACKAGE, record="a", pid="20", activity="start", orientation="port")
        rotated = dict(first, activity="second", orientation="land")
        restored = dict(first, activity="third")
        self.assertTrue(recreated(first, rotated, restored))
        for field, wrong in [("package", "android"), ("pid", "21"), ("record", "b"),
                             ("orientation", "port"), ("activity", "start"), ("activity", "third")]:
            with self.subTest(field=field):
                self.assertFalse(recreated(first, {**rotated, field: wrong}, restored))
        self.assertFalse(recreated(first, rotated, first))

    def test_download_cleanup_refuses_foreign_or_replaced_documents(self):
        from scripts.android_parity_product import remove_download
        shell = []
        d = SimpleNamespace(shell=lambda *args: shell.append(args) or "changed  /sdcard/Download/vpn-0123456789ab.json")
        for name in ["vpn-0123456789ab.json", "other.json", "../vpn-0123456789ab.json"]:
            with self.subTest(name=name), self.assertRaises(AssertionError):
                remove_download(d, "/sdcard/Download/" + name, "original")
        self.assertEqual(shell, [("sha256sum", "/sdcard/Download/vpn-0123456789ab.json")])
