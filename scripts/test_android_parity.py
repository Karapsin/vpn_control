"""Deterministic regressions for the assigned Android acceptance cases."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import android_parity_documents as docs
from scripts import android_parity_cli as cli


class InterruptedResponseTest(unittest.TestCase):
    def client(self, *, changed=False, partial=False, lost=b""):
        from scripts.android_parity import Device
        from unittest.mock import Mock
        from subprocess import CompletedProcess

        class Recorded:
            shell = Device.shell
            boot = "original-boot"
            serial = "emulator-5620"
            api = 35

            def adb_run(self, *args, expect=0, **kwargs):
                if args == ("wait-for-device",):
                    return CompletedProcess([], 0, b"", b"")
                self.events.append(args)
                code = 255 if len(self.events) == 1 else 0
                if code and 255 not in ((expect,) if isinstance(expect, int) else expect):
                    raise AssertionError("adb returned 255")
                return CompletedProcess([], code, (b"truncated" if partial else lost) if code else
                                        b"Result: Bundle[{offset=196608, data=YQ==}]", b"")

        d = Recorded()
        d.events = []
        d.verify_identity = Mock(return_value={"bootId": "different" if changed else d.boot,
                                               "api": d.api, "serial": d.serial, "uid": "2000"})
        return d

    def test_transport_loss_while_reading_immutable_chunk_revalidates_guest(self):
        d = self.client()
        self.assertEqual(docs.call(d, "document-read", "id:196608:1"), {"offset": "196608", "data": "YQ=="})
        d.verify_identity.assert_called_once()
        self.assertEqual(len(d.events), 2)
        self.assertEqual(*d.events)

    def test_interrupted_frame_is_discarded_before_the_same_read(self):
        d = self.client(lost=b"Result: Bundle[{offset=196608, data=Yg==}]\n")
        self.assertEqual(docs.call(d, "document-read", "id:196608:1")["data"], "YQ==")
        d.verify_identity.assert_called_once()
        self.assertEqual(len(d.events), 2)
        self.assertEqual(*d.events)

    def test_offline_witness_discards_even_a_complete_but_unacknowledged_frame(self):
        from scripts.android_parity_control_evidence import Trace
        from types import SimpleNamespace

        trace = Trace.__new__(Trace)
        trace.lease = {"bootId": "same", "binding": {"avd": "assigned"}}
        trace.api, trace.serial = 29, "emulator-5620"

        def row(index, args, output, code=0):
            return SimpleNamespace(startedNs=index * 2, endedNs=index * 2 + 1, args=args,
                                   stdout=output, stderr=b"", returncode=code)

        arg = "id:196608:1"
        lost = row(0, [], b"Result: Bundle[{offset=196608, data=Yg==}]", 255)
        good = row(8, [], b"Result: Bundle[{offset=196608, data=YQ==}]")
        for call in (lost, good):
            call.method, call.arg = "document-read", arg
        trace.calls = [lost, good]
        trace.shell = [row(3, ["cat", "/proc/sys/kernel/random/boot_id"], b"same"),
                       row(4, ["id", "-u"], b"2000"), row(5, ["getprop", "ro.build.version.sdk"], b"29"),
                       row(6, ["getprop", "ro.product.cpu.abi"], b"x86_64"),
                       row(7, ["getprop", "dalvik.vm.heapgrowthlimit"], b"48m")]
        trace.adb = [lost, row(1, ["-s", trace.serial, "wait-for-device"], b""),
                     row(2, ["-s", trace.serial, "emu", "avd", "name"], b"assigned\r\nOK\r\n"),
                     *trace.shell, good]
        self.assertEqual(trace.result("read", arg), {"offset": "196608", "data": "YQ=="})
        for item, key, value in ((lost, "stderr", b"error"), (lost, "stdout", b"unrelated"),
                                 (good, "returncode", 255), (trace.shell[0], "stdout", b"changed"),
                                 (trace.shell[-1], "stdout", b"192m"), (trace.adb[1], "returncode", 1),
                                 (trace.adb[2], "stdout", b"other\nOK\n")):
            with self.subTest(field=key), patch.object(item, key, value), self.assertRaises(AssertionError):
                trace.result("read", arg)

    def test_mutations_and_unknown_streams_are_never_replayed(self):
        for method in ("document-submit", "document-seal", "document-discard", "document-begin"):
            d = self.client()
            with self.assertRaises(AssertionError):
                docs.call(d, method, "id")
            self.assertEqual(len(d.events), 1)
        for condition in ({"changed": True}, {"partial": True}):
            d = self.client(**condition)
            with self.assertRaises(AssertionError):
                docs.call(d, "document-read", "id:196608:1")
            self.assertEqual(len(d.events), 1)


class ControlHistoryTest(unittest.TestCase):
    """Change the command transcript after its initial capture, leaving summary fields intact."""
    def inspect(self, case, actions, *, histories=0, submissions=0):
        import json
        from scripts import android_parity_control_evidence as proof

        serial = "emulator-5666"
        shell = ["adb", "-s", serial, "shell", "-T"]
        client = ["vpn-control", "--android", "--serial", serial, "--json"]
        lease = dict(binding=dict(serial=serial, api=29))
        commands = [dict(argv=shell + ["id", "-u"], stdout=b"2000", returncode=0)]
        for args in actions + ["operations list"] * histories:
            payload = dict(data=dict(operations=[]), requestId=str(len(commands)), code="OK", ok=True, final=True)
            commands.append(dict(argv=client + args.split(), stdout=json.dumps(payload).encode() + b"\n",
                                 stderr=b"", returncode=0))
        for index in range(submissions):
            call = ["content", "call", "--uri", docs.URI, "--method", "document-submit", "--arg", str(index)]
            commands.append(dict(argv=shell + call, stdout=b"", stderr=b"", returncode=0))
        with patch.object(proof, "record", return_value=dict(lease=lease)), \
                patch.object(proof, "raw_commands", return_value=commands), \
                patch.object(proof, "verified_adbd", side_effect=lambda rows, **_: rows), \
                patch.object(proof.Trace, "device_proof"):
            return proof.Trace(case, Path("recorded"), 29, dict(target={}))

    def test_missing_or_duplicated_writes_and_unguarded_attempts_are_rejected(self):
        valid = ["source set current-locations", "locations import --input file",
                 "locations export --output first", "locations export --output second"]
        self.inspect("D07", valid)
        for changed in (valid[1:], [valid[0], *valid], [*valid, "source set all"]):
            with self.subTest(commands=changed), self.assertRaises(AssertionError):
                self.inspect("D07", changed)

    def test_missing_owner_history_and_missing_or_extra_document_submits_are_rejected(self):
        self.inspect("D08", [], histories=2, submissions=4)
        for count, submits in ((1, 4), (2, 3), (2, 5)):
            with self.subTest(count=count, submits=submits), self.assertRaises(AssertionError):
                self.inspect("D08", [], histories=count, submissions=submits)


class PublicRegistryTest(unittest.TestCase):
    def test_frozen_capabilities_bind_both_original_kotlin_sources(self):
        import hashlib
        with tempfile.TemporaryDirectory() as scratch:
            family = Path(scratch).resolve()
            frozen = dict(tooling=dict(family=str(family)), inputs={})
            for path in (cli.MODEL, cli.REGISTRY):
                target = family / "source" / path
                target.parent.mkdir(parents=True)
                data = (Path(__file__).resolve().parents[1] / path).read_bytes()
                target.write_bytes(data)
                frozen["inputs"][path.as_posix()] = dict(sha256=hashlib.sha256(data).hexdigest())
            self.assertEqual(cli.registry(), cli.registry(frozen))
            for path in (cli.MODEL, cli.REGISTRY):
                target = family / "source" / path
                original = target.read_bytes()
                target.write_bytes(original + b"\n")
                with self.assertRaisesRegex(AssertionError, "source changed"):
                    cli.registry(frozen)
                target.write_bytes(original)

    def test_capability_order_is_declared_by_descriptors(self):
        ids = cli.registry()
        self.assertEqual(len(ids), 57)
        self.assertEqual(ids[ids.index("updates.status") + 1], "updates.transport-probe")
        self.assertEqual(ids[-1], "capabilities")
        self.assertEqual(len(cli.DESKTOP_ONLY), 5)


class RetainedDiagnosticsTest(unittest.TestCase):
    def observe(self, *, offline=False, immediate=False, admission=None, exit_code=0,
                expose=False, change=False, revision=0):
        from types import SimpleNamespace
        from scripts import android_parity_document_evidence as evidence

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            report = "report Ω\n"
            raw = report.encode()
            result = dict(controllerId="epoch", requestId="wait", final=True, ok=True, code="OK",
                          configurationRevision=0, operationId="export", restartRequired=False,
                          warnings=["METADATA_OBSERVED_AFTER_REPORT"], data={"content": report})
            start = dict(result, requestId="request")
            if not immediate:
                start.update(final=False, code="ACCEPTED", warnings=[], data={"phase": "running"})
            start.update(admission or {})
            prefix = ["--controller-id", "epoch", "operations"]
            wait = [*prefix, "wait", "export"]
            path = root / "診断 🌍.txt"
            stream = SimpleNamespace(args=[*wait, "--output", "-"], stdout=raw, stderr=b"", returncode=0)

            def row(args, reply, code=0):
                return SimpleNamespace(args=["--json", *args], reply=reply, returncode=code)

            rows = [
                row(["status"], dict(result, operationId=None,
                                     data=dict(runtimeObservation="stopped", runtimeRunning=False))),
                row(["--async", "diagnostics", "export"], start, exit_code),
                row(wait, result),
                row(["routing", "set", "direct-domains", '["example.test"]'],
                    dict(result, operationId="change", data={}, configurationRevision=1)),
                row([*prefix, "status", "export"], dict(result, data=result["data"] if expose else {},
                                                       configurationRevision=revision)),
                row(wait, dict(result, data={"content": "new" if change else report})),
            ]
            if offline:
                trace = evidence.Trace.__new__(evidence.Trace)
                trace.root = root
                exported = dict(result, data={"format": "text", "bytes": len(raw)})
                trace.cli = [*rows, row([*wait, "--output", str(path)], exported), stream]
                with patch.object(evidence, "_private", return_value=raw):
                    return evidence._retained(trace)

            def command(*args, expect=0):
                current = rows.pop(0)
                self.assertEqual(current.args, ["--json", *args])
                if expect is not None:
                    self.assertEqual(current.returncode, expect)
                return current.reply

            def public(*args):
                self.assertEqual(list(args), stream.args)
                return stream

            device = SimpleNamespace(root=root, json=command, public=public)
            with patch.object(docs, "private_export", return_value=raw) as delivery:
                summary = docs.retained_export(device)
            delivery.assert_called_once_with(device, path, *wait, owner="epoch")
            self.assertFalse(rows)
            self.assertNotIn("content", evidence.record(root / "export-admission.json")["data"])
            return summary

    def test_driver_verifies_an_immediately_completed_async_export(self):
        self.assertEqual(self.observe(immediate=True), self.observe())

    def test_reader_verifies_an_immediately_completed_async_export(self):
        self.assertEqual(self.observe(offline=True, immediate=True), self.observe(offline=True))

    def test_status_is_metadata_only_and_wait_retains_the_report(self):
        driver = self.observe()
        self.assertEqual(driver["savedRevision"], 0)
        self.assertEqual(driver, self.observe(offline=True))

    def test_status_must_never_expose_the_report(self):
        for offline in (False, True):
            for immediate in (False, True):
                with self.subTest(offline=offline, immediate=immediate), self.assertRaises(AssertionError):
                    self.observe(offline=offline, immediate=immediate, expose=True)

    def test_revision_drift_and_recomputed_reports_are_rejected(self):
        for offline in (False, True):
            for option in (dict(revision=1), dict(change=True)):
                with self.subTest(offline=offline, option=option), self.assertRaises(AssertionError):
                    self.observe(offline=offline, **option)

    def test_invalid_export_receipts_are_rejected_for_both_timings(self):
        for offline in (False, True):
            for immediate in (False, True):
                invalid = [dict(controllerId="other"), dict(operationId=""), dict(operationId="other"), dict(requestId=""),
                           dict(configurationRevision=7), dict(ok=False), dict(code="TIMEOUT"), dict(final=not immediate),
                           dict(code="ACCEPTED" if immediate else "OK")]
                if immediate:
                    invalid.extend([dict(data={}), dict(data={"content": "other"}), dict(warnings=[]),
                                    dict(restartRequired=True)])
                else:
                    invalid.append(dict(data={"content": "early"}))
                for fields in invalid:
                    with self.subTest(offline=offline, immediate=immediate, fields=fields), self.assertRaises(AssertionError):
                        self.observe(offline=offline, immediate=immediate, admission=fields)
                with self.subTest(offline=offline, immediate=immediate, exit_code=2), self.assertRaises(AssertionError):
                    self.observe(offline=offline, immediate=immediate, exit_code=2)


class StoragePressureTest(unittest.TestCase):
    def test_capacity_readings_alone_cannot_prove_the_guest_allocation(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        from scripts import android_parity_document_evidence as evidence
        from scripts import android_parity_runtime_evidence as runtime
        from scripts.android_parity_storage_pressure import replacement

        trace = MagicMock()
        trace.shell = []
        trace.observed.return_value = ["4096:1520536:1173975:1209528:ext3/4", "4096:1520536:334:35887:ext3/4",
                                       "4096:1520536:1174013:1209566:ext3/4"]
        trace.exchange.return_value = dict(final=True, code="PERSISTENCE_FAILED", operationId="failed",
                                           configurationRevision=6, warnings=["RUNTIME_RESTORED"])
        active = dict(runtimeRunning=True, restartRequired=True, activeLocationId="A", selectedLocationId="B",
                      activeMode="proxy-only", configuredMode="proxy-only")
        states = [dict(configurationRevision=6, data=dict(active, runtimeId=k)) for k in ("old", "restored")]
        trace.ok.side_effect = [states, [dict(operationId="removed")], [dict(data=dict(locations=[{}] * 2600))]]
        reply = dict(ok=True, final=True, controllerId="owner", code="OK", operationId="replaced",
                     data=dict(importedLocations=2600))
        trace.rows.return_value = [SimpleNamespace(input=evidence.fingerprint(replacement().encode()),
                                                   returncode=0, reply=reply)]
        path = "direct direct A A A direct B direct direct".split()
        summary = dict(controllerId="owner", probes=[dict(via=name) for name in path],
                       operations=[], states=states, prompts=[])
        with patch.object(runtime, "Trace"), patch.object(runtime, "_probes"), patch.object(runtime, "_traffic"), \
                patch.object(evidence, "record", return_value=dict(revision=6, request="request")), \
                self.assertRaisesRegex(AssertionError, "allocation"):
            evidence._rollback(trace, summary)

    def test_toybox_ext34_name_preserves_exact_bounded_partition_checks(self):
        from scripts.android_parity_storage_pressure import partition

        def read(value):
            class Guest:
                def shell(_, *args):
                    self.assertEqual(args, ("stat", "-f", "-c", "%S:%b:%a:%f:%T", "/data/local/tmp"))
                    return value

            return partition(Guest())

        self.assertEqual(read("4096:1520536:1173996:1209549:ext3/4"),
                         dict(block=4096, total=1520536 * 4096, available=1173996 * 4096,
                              reserved=(1209549 - 1173996) * 4096))
        for invalid in ("4096:1520536:1173996:1209549:ext3/4/5", "4096:1520536:1173996:1209549:tmpfs",
                        "1024:1520536:1173996:1209549:ext3/4", "4096:3145729:1173996:1209549:ext3/4",
                        "4096:1520536:1209550:1209549:ext3/4", "4096:1520536:1173996:1520537:ext3/4"):
            with self.subTest(value=invalid), self.assertRaises(AssertionError):
                read(invalid)


class LegacyCompatibilityTest(unittest.TestCase):
    def exercise(self, stale=False):
        from scripts import android_parity_storage_fixture as storage
        class Guest:
            revision = 0
            owner = "old"
            reads = 0

            def json(self, *args, **kwargs):
                data = {}
                if args[0] == "status":
                    data = dict(runtimeObservation="stopped", runtimeRunning=False)
                elif args[0] == "settings":
                    data = dict(mode="proxy-only")
                elif args[0] == "routing":
                    domains = list(storage.DOMAINS)
                    if self.revision == 1 and not stale:
                        domains[0] = "third.example"
                    self.reads += 1
                    data = dict(routing=dict(type="vpn_control_routing_rules", version=7,
                                             exported_at=str(self.reads), rules=dict(direct_domain_suffixes=domains)))
                elif "import" in args:
                    self.revision += 1
                return dict(ok=True, final=True, code="OK", controllerId=self.owner,
                            configurationRevision=self.revision, data=data)

            def shell(self, *args):
                return "1" if self.owner == "old" else "2"

            def stop_app(self):
                self.owner = "new"

        with patch.object(storage, "seed", return_value="hash"), \
                patch.object(storage, "retire_legacy_uid", create=True, return_value=(10156, 10159)) as retire:
            result = storage.legacy_settings(Guest())
            retire.assert_called_once()
            self.assertEqual(tuple(result["uids"]), (10156, 10159))
            return result

    def test_legacy_uid_summary_is_identical_before_and_after_evidence_serialization(self):
        import json
        result = self.exercise()
        self.assertEqual(result, json.loads(json.dumps(result)))
        self.assertEqual(result["uids"], [10156, 10159])

    def test_export_time_is_volatile_but_equal_length_changes_are_material(self):
        self.assertEqual(self.exercise()["newOwner"], "new")
        with self.assertRaises(AssertionError):
            self.exercise(stale=True)


class ProcedureInventoryTest(unittest.TestCase):
    def test_every_descriptor_and_requirement_has_an_executable_owner(self):
        import importlib
        import json
        from scripts import android_parity_inventory as spec

        manifest = Path(__file__).resolve().parents[1] / "agent_tools/native_acceptance_requirements.json"
        requirements = {r["requirementId"]: set(r["requiredScenarios"])
                        for r in json.loads(manifest.read_bytes())["requirements"]}
        self.assertEqual(len(spec.CASES), 55)
        self.assertEqual(set(cli.registry()), {key for row in spec.OPERATIONS.values() for key in row})
        for group, module in spec.GROUPS.items():
            self.assertEqual([case for case in spec.CASES if case.startswith(group)],
                             list(importlib.import_module("scripts.android_parity_" + module).CASES))
        for api in spec.APIS:
            cases = set()
            for req, clauses in spec.coverage(api).items():
                omitted = {"android-48m-heap"} if api == 35 and req == spec.DOCUMENTS else set()
                self.assertEqual(set(clauses), requirements[req] - omitted)
                for assigned in clauses.values():
                    self.assertTrue(assigned)
                    cases.update(assigned)
            self.assertEqual(set(spec.CASES), cases)


class DocumentInspectionTest(unittest.TestCase):
    def test_read_only_transfer_has_no_revision_precondition(self):
        import json
        from unittest.mock import Mock
        class Observed(Exception):
            pass

        def observe(data):
            request = json.loads(data)
            self.assertEqual(request["command"]["operation"], "routing.show")
            self.assertEqual(request["controllerId"], "owner")
            self.assertIsNone(request.get("ifRevision"))
            raise Observed()

        transfer = Mock(id="one")
        transfer.upload.side_effect = observe
        with patch.object(docs, "stopped", return_value=dict(controllerId="owner", configurationRevision=4)), \
                patch.object(docs.Upload, "begin", side_effect=[transfer, transfer, Mock(id="two")]), \
                self.assertRaises(Observed):
            docs.transfer_bindings(None)


class DeviceSelectionTest(unittest.TestCase):
    def test_transport_absence_is_exit_two(self):
        import subprocess
        reply = b'{"ok":false,"code":"UNAVAILABLE","final":true,"operationId":null,"data":{}}\n'
        self.assertEqual(cli.reject(subprocess.CompletedProcess([], 2, reply, b""), "UNAVAILABLE"), "UNAVAILABLE")
        with self.assertRaises(AssertionError):
            cli.reject(subprocess.CompletedProcess([], 1, reply, b""), "UNAVAILABLE")


class AppImageTest(unittest.TestCase):
    # Reproduce the two-page Linux pipe even when the test host has a different page size.
    @patch("scripts.android_parity_build.os.sysconf", create=True, return_value=4096)
    def test_expanded_jpackage_config_fits_in_native_launcher_handoff(self, page_size):
        from scripts.android_parity_build import check_launcher
        config = "app.mainclass=com.kardinal.vpncontrol.desktop.MainKt\n" + "".join(
            "app.classpath=$APPDIR/" + f"library-{index:02d}-" + "x"*46 + ".jar\n" for index in range(57))
        check_launcher(Path("/home/test/.v123456"), config, 8192)
        page_size.assert_called_once_with("SC_PAGE_SIZE")
        with self.assertRaises(AssertionError):
            check_launcher(Path("/home/test/projects/my-project/.runtime/extracted/acceptance/package/opt/vpn-control"),
                           config, 8192)
        with self.assertRaises(AssertionError):
            check_launcher(Path("/home/test/.v123456"), config, 4096)


class ConcurrentAdmissionTest(unittest.TestCase):
    def exercise(self, loser, handle):
        import json
        import uuid

        def reply(code, rev, op, **data):
            return dict(controllerId="owner", configurationRevision=rev, operationId=op,
                        requestId=str(uuid.uuid4()), code=code, ok=code == "OK", final=True, data=data)

        class Assigned:
            reads = 0
            stale = False

            def json(self, *args, **kwargs):
                if args == ("status",):
                    self.reads += 1
                    return reply("OK", 0 if self.reads == 1 else 2, None, configuredMode="vpn",
                                 runtimeRunning=False, runtimeObservation="stopped")
                if args == ("operations", "list"):
                    return reply("OK", 2, None, operations=[dict(id="first", requestId=self.request)])
                if "routing" in args:
                    self.stale = True
                    return reply("CONFLICT", 2, "stale")
                return reply("OK", 2, "winner") if args[-1] == "vpn" else reply(loser, 1, handle)

        def exchange(d, label, raw):
            d.request = json.loads(raw)["requestId"]
            if label == "different":
                return reply("CONFLICT", 1, None)
            return reply("OK", 1, "first")

        guest = Assigned()
        with patch.object(cli, "exchange", side_effect=exchange):
            result = cli.guarded(guest)
        self.assertEqual(result["revision"], 2)
        self.assertTrue(guest.stale, "Stale revision must also be proved outside the admission race")

    def test_busy_is_terminal_before_admission(self):
        self.exercise("BUSY", None)

    def test_conflict_can_follow_the_winner(self):
        self.exercise("CONFLICT", "loser")

    def test_reject_busy_operation_and_other_errors(self):
        for row in (("BUSY", "operation"), ("TIMEOUT", None), ("OK", "operation")):
            with self.subTest(row), self.assertRaises(AssertionError):
                self.exercise(*row)


class ActiveActionContrastTest(unittest.TestCase):
    def test_disconnect_small_caption_has_normal_text_contrast(self):
        import re
        root = Path(__file__).resolve().parents[1]
        shared = root / "shared/ui/src/commonMain/kotlin/com/kardinal/vpncontrol/shared/ui"
        theme = (shared / "VpnControlTheme.kt").read_text()
        button = (shared / "CommonCards.kt").read_text().split("fun activeVpnButtonColors()", 1)[1].split("disabled", 1)[0]

        def luminance(value):
            if value.startswith("VpnControlColors."):
                value = theme.split("val " + value.split(".")[1] + " = ", 1)[1].splitlines()[0]
            rgb = "ffffff" if value == "Color.White" else re.fullmatch(r"Color[(]0xFF([a-fA-F0-9]{6})[)]", value)[1]
            def linear(v):
                c = v / 255
                return c / 12.92 if c < 0.04045 else ((c+0.055) / 1.055)**2.4
            return sum(w * linear(v) for w, v in zip((0.2126, 0.7152, 0.0722), bytes.fromhex(rgb)))

        colors = [luminance(button.split(k + " = ", 1)[1].split(",")[0]) for k in ("containerColor", "contentColor")]
        self.assertGreaterEqual((max(colors) + 0.05) / (min(colors) + 0.05), 4.5)

    def test_captioned_android_action_does_not_use_the_large_heading_exception(self):
        fixture = (Path(__file__).resolve().parents[1] / "app/src/androidTest/java/com/kardinal/vpncontrol/ui"
                   / "VisualCaptureInstrumentedTest.kt").read_text()
        self.assertNotIn('put("large_text", true)', fixture)


class InstrumentationDisplayTest(unittest.TestCase):
    """Replay the API 35 focus handoff at the actual ordinary-suite submission boundary."""

    class Display:
        api = 35
        home = "com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity"
        name = "76e8d13 " + home
        entry = f"displayId=0, name='{name}'"
        # WindowManager named HOME both before and after waking the display.
        window = "mCurrentFocus=Window{76e8d13 u0 " + home + "}"
        dispatcher = "DispatchEnabled: true\nDispatchFrozen: false\nFocusedDisplayId: 0\n"
        invisible = dispatcher + f"FocusedWindows: <none>\nFocusRequests:\n  {entry} result='NOT_VISIBLE'"
        visible = dispatcher + f"FocusedWindows:\n  {entry}\nFocusRequests:\n  {entry} result='OK'"
        policy = "KeyguardServiceDelegate\nsecure=false\ndeviceHasKeyguard=true\nshowing=false\nmIsShowing=false"
        unlocked = "true"
        power = "Awake"
        after_wake = visible

        def __init__(self, root):
            self.root = root
            self.frames = [self.invisible]
            self.keys = []
            self.submissions = []

        def verify_identity(self):
            return {"api": self.api, "bootId": "initial"}

        def wait(self, predicate, **kwargs):
            for _ in range(8):
                if predicate():
                    return
            raise TimeoutError()

        def shell(self, *args, **kwargs):
            if args[:2] == ("am", "instrument"):
                self.submissions.append(self.frames[0])
                identity = "INSTRUMENTATION_STATUS: class=Editor\nINSTRUMENTATION_STATUS: test=literal\n"
                return "".join(identity + f"INSTRUMENTATION_STATUS_CODE: {code}\n" for code in (1, 0)) + \
                    "INSTRUMENTATION_CODE: -1"
            if args == ("dumpsys", "input"):
                return self.frames.pop(0) if len(self.frames) > 1 else self.frames[0]
            if args[:2] == ("input", "keyevent"):
                self.keys.append(args[2])
                if args[2] == "KEYCODE_SLEEP":
                    self.power = "Asleep"
                elif args[2] == "KEYCODE_WAKEUP":
                    self.power = "Awake"
                    self.frames = [self.after_wake]
                else:
                    raise AssertionError(args)
                return ""
            return {
                ("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN",
                 "-c", "android.intent.category.HOME"): self.home,
                ("dumpsys", "window"): self.window,
                ("dumpsys", "window", "policy"): self.policy,
                ("am", "get-current-user"): "0",
                ("dumpsys", "power"): f"mWakefulness={self.power}",
                ("locksettings", "get-disabled"): self.unlocked,
            }[args]

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.display = self.Display(Path(folder.name))

    def submit(self):
        from scripts.android_parity_instrumentation import suite
        suite(self.display, "ordinary", ["Editor#literal"])

    def test_invisible_launcher_must_recover_input_before_any_ordinary_test(self):
        d = self.display
        self.submit()
        self.assertEqual([d.visible], d.submissions)
        self.assertEqual(["KEYCODE_SLEEP", "KEYCODE_WAKEUP"], d.keys)
        self.assertTrue((d.root / "display-recovery-complete.json").is_file())

    def test_invisible_launcher_after_wake_blocks_submission_without_a_second_cycle(self):
        d = self.display
        d.after_wake = d.invisible
        with self.assertRaisesRegex(TimeoutError, "no input focus"):
            self.submit()
        self.assertEqual(["KEYCODE_SLEEP", "KEYCODE_WAKEUP"], d.keys)
        self.assertFalse(d.submissions)
        self.assertFalse((d.root / "ordinary-intent.json").exists())
        self.assertFalse((d.root / "display-recovery-complete.json").exists())

    def test_locked_or_unrelated_window_never_receives_display_actions(self):
        d = self.display
        d.unlocked = "false"
        with self.assertRaisesRegex(AssertionError, "Unsafe to cycle"):
            self.submit()
        d.unlocked = "true"
        for frame in (d.invisible.replace("76e8d13", "another"), d.visible.replace("DisplayId: 0", "DisplayId: 1"),
                      d.invisible.replace("NOT_VISIBLE", "NO_WINDOW"), d.invisible.replace("Frozen: false", "Frozen: true")):
            d.frames = [frame]
            with self.subTest(frame=frame), self.assertRaisesRegex(TimeoutError, "did not settle"):
                self.submit()
        self.assertFalse(d.keys)
        self.assertFalse(d.submissions)

    def test_transient_launcher_transition_settles_without_display_actions(self):
        d = self.display
        d.frames = [d.invisible, d.invisible, d.visible]
        self.submit()
        self.assertEqual([d.visible], d.submissions)
        self.assertFalse(d.keys)

    def test_api_29_keeps_its_existing_instrumentation_path(self):
        d = self.display
        d.api = 29
        d.frames = ["Android 10 input format"]
        self.submit()
        self.assertEqual(["Android 10 input format"], d.submissions)
        self.assertFalse(d.keys)


class SignedInstrumentationTest(unittest.TestCase):
    def test_frozen_suite_must_cover_each_selector_on_the_same_guest_and_signed_pair(self):
        from scripts import android_parity_instrumentation as checks
        groups = checks.selectors(Path(__file__).resolve().parents[1])
        guest = {"bootId": "initial"}
        frozen = {"artifacts": {key: {"sha256": key} for key in ("debug", "test")}}
        results = {k: list(reversed(v)) for k, v in groups.items() if k != "visual"}
        value = dict(signed={checks.PACKAGE: "debug", checks.TEST: "test"}, identity=guest, skipped=[],
                     passed=results, visual=[checks.VISUAL])
        checks.check_result(value, guest, frozen, groups)
        for key, bad in (("identity", {}), ("signed", {}), ("skipped", ["vpn"]), ("visual", []),
                         ("passed", dict(results, protocol=results["protocol"][:-1])),
                         ("passed", dict(results, cold=results["cold"] * 2)),
                         ("passed", {k: v for k, v in results.items() if k != "vpn"})):
            with self.subTest(key=key), self.assertRaises(AssertionError):
                checks.check_result({**value, key: bad}, guest, frozen, groups)

    def test_inventory_reserves_cold_launch_real_networks_and_only_the_visual_capture(self):
        from scripts import android_parity_instrumentation as checks
        groups = checks.selectors(Path(__file__).resolve().parents[1])
        self.assertEqual(groups["visual"], [checks.VISUAL])
        self.assertEqual(1, len(groups["cold"]))
        self.assertEqual(1, len(groups["vpn"]))
        self.assertEqual(4, len(groups["protocol"]))
        self.assertGreaterEqual(len(groups["ordinary"]), 49)
        self.assertTrue(any("VisualCaptureInstrumentedTest#invalidDns" in item for item in groups["ordinary"]))
        self.assertEqual(sum(map(len, groups.values())), len(set().union(*groups.values())))

    def test_instrumentation_status_pairs_cannot_be_missing_ignored_duplicated_or_relabelled(self):
        from scripts.android_parity_instrumentation import completed
        header = "INSTRUMENTATION_STATUS: class=C\nINSTRUMENTATION_STATUS: test=T\n"
        start = header + "INSTRUMENTATION_STATUS_CODE: 1\n"
        end = header + "INSTRUMENTATION_STATUS_CODE: 0\n"
        final = "INSTRUMENTATION_CODE: -1\n"
        self.assertEqual(["C#T"], completed(start + end + final, ["C#T"]))
        for bad in (start, start + end, end, start + end + start + end, start + end.replace("test=T", "test=U"),
                    start + end.replace("CODE: 0", "CODE: -3"), start + end.replace("CODE: 0", "CODE: -2")):
            with self.subTest(body=bad), self.assertRaises(AssertionError):
                completed(bad + ("" if bad == start + end else final), ["C#T"])

    def test_each_local_protocol_has_its_own_closed_egress(self):
        from scripts.android_parity_instrumentation import PORTS, peer_config
        targets = {name: port + 10 for name, port in PORTS.items()}
        config = peer_config(targets, ("cert", "key"))
        self.assertTrue(all(item["listen"] == "127.0.0.1" for item in config["inbounds"]))
        self.assertEqual(PORTS, {item["type"]: item["listen_port"] for item in config["inbounds"]})
        self.assertEqual({("test-" + name, "127.0.0.1", port) for name, port in targets.items()},
                         {(item["tag"], item["server"], item["server_port"]) for item in config["outbounds"]})
        self.assertEqual({(name, "test-" + name) for name in PORTS},
                         {(item["inbound"][0], item["outbound"]) for item in config["route"]["rules"]})


if __name__ == "__main__":
    unittest.main()
