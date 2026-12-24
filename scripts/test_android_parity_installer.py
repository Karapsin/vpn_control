"""Deterministic installer controls exercised against observed platform behavior."""
from contextlib import nullcontext
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import shlex
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import android_parity_installer as driver
from scripts import android_parity_installer_evidence as evidence
from scripts import android_parity_installer_fixture as fixture
from scripts import android_parity_installer_proxy as proxy
from scripts.android_parity_installer_session import session_ids
from scripts import android_parity_installer_session as session
from scripts import android_parity_installer_tls as tls


class _Device:
    """Fresh API 35 proxy transaction, including Android's generated companion rows."""

    serial = "emulator-5620"
    avd = "vc35_disposable"
    boot = "11111111-1111-1111-1111-111111111111"
    api = 35
    cli = "vpn-control"
    adb = "adb"

    def __init__(self):
        self.rows = {}
        self.route = ""
        self.allowlist = {}
        self.live = 0
        self.actions = []

    def verify_identity(self):
        return {"uid": "2000"}

    def wait(self, predicate, **kwargs):
        observation = predicate()
        assert observation
        return observation

    def read(self, port):
        assert port == self.live

    def adb_run(self, *args):
        return SimpleNamespace(stdout=self._command(*args).encode())

    def _command(self, *args):
        if args == ("reverse", "--list"):
            return self.route
        if args[:2] == ("reverse", "--no-rebind"):
            # AOSP atransport::UpdateReverseConfig retains the literal key.
            # adbd itself reports a *resolved* guest port in --list.
            requested, target = args[2:]
            self.allowlist.setdefault(requested, target)
            port = requested.split(":")[1]
            if port == "0":
                port = str(int(target.split(":")[1]) + 3856)
            self.route = f"host-22 tcp:{port} {target}"
            return port if requested == "tcp:0" else ""
        if args[:2] == ("reverse", "--remove"):
            self.allowlist.pop(args[2], None)
            self.route = ""
            return ""
        if args == ("shell", "id", "-u"):
            return "2000"
        if args == ("shell", "settings", "list", "global"):
            return "\n".join(f"{key}={value}" for key, value in self.rows.items())
        if args[:4] == ("shell", "settings", "get", "global"):
            return self.rows.get(args[4], "null")
        if args[0] == "shell" and len(args) == 2:
            return self._command("shell", *shlex.split(args[1]))
        if args[:5] == ("shell", "settings", "put", "global", "http_proxy"):
            host, port = args[5].split(":")
            self.live = int(port)
            self.rows.update(http_proxy=args[5], global_http_proxy_host=host, global_http_proxy_port=port,
                             global_proxy_pac_url="", global_http_proxy_exclusion_list="")
            self.actions.append(("set", args[5]))
            return ""
        if args[:4] == ("shell", "settings", "delete", "global"):
            del self.rows[args[4]]
            self.actions.append(("delete", args[4]))
            return ""
        raise AssertionError(args)


class ProxyTest(unittest.TestCase):
    def setUp(self):
        if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
            return
        # Exercise the same Android row and route transitions on hosts without
        # POSIX directory descriptors. Never open a real fence on those hosts.
        records = {}

        def publish(path, value):
            if path in records:
                raise FileExistsError(path)
            records[path] = json.dumps(value, sort_keys=True)
            return records[path]

        def guard(path, pin):
            if records[path] != pin:
                raise RuntimeError("Proxy fence changed")

        self.enterContext(mock.patch.multiple(proxy.tls, private_proxy_record=publish, guard_proxy_record=guard))

    def test_os_generated_companions_are_cleared_before_deleting_exact_rows(self):
        device = _Device()
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(
                proxy, "proxy_probe", return_value=nullcontext(device.read)):
            with fixture._transport(device, Path(folder), 38845, SimpleNamespace(digest="a" * 64)):
                port = device.live
                self.assertGreater(port, 1024)
                self.assertEqual("", device.rows["global_proxy_pac_url"])
        self.assertEqual([("set", f"127.0.0.1:{port}"), ("set", ":0")], device.actions[:2])
        self.assertEqual(({}, "", 0), (device.rows, device.route, device.live))

    def test_two_successive_norebind_routes_are_authorized_by_host_and_device(self):
        device = _Device()
        for host in (54367, 43159):
            with tempfile.TemporaryDirectory() as folder, mock.patch.object(
                    proxy, "proxy_probe", return_value=nullcontext(device.read)):
                with fixture._transport(device, Path(folder), host, SimpleNamespace(digest="a" * 64)):
                    self.assertTrue(device.route.endswith(f"tcp:{device.live} tcp:{host}"))
                    self.assertIn(f"tcp:{host}", device.allowlist.values())
        self.assertFalse(device.allowlist)

    def test_empty_binder_exclusions_and_exact_both_getters(self):
        observed = {"host": "127.0.0.1", "port": 42701, "exclusionList": [], "pacUrl": ""}
        result = {"state": "observed", "schema": 1, "uid": 2000, "correlationId": "read",
                  "reads": [{"global": dict(observed), "defaultForShell": dict(observed)} for _ in range(2)]}
        proxy._binder(result, "read", 42701)
        for key, mutation in [("port", 43127), ("host", "localhost"), ("exclusionList", ["x"]), ("pacUrl", "a")]:
            result["reads"][1]["defaultForShell"] = {**observed, key: mutation}
            with self.assertRaises(AssertionError):
                proxy._binder(result, "read", 42701)

    def test_stale_route_or_companions_prevent_cleanup(self):
        for key, value in [("global_proxy_pac_url", "https://example.invalid/"),
                           ("global_http_proxy_exclusion_list", "elsewhere"),
                           ("global_http_proxy_pac", ""), ("http_proxy", "127.0.0.1:41234")]:
            device = _Device()
            with tempfile.TemporaryDirectory() as folder, mock.patch.object(
                    proxy, "proxy_probe", return_value=nullcontext(device.read)), self.assertRaises(AssertionError):
                with fixture._transport(device, Path(folder), 38845, SimpleNamespace(digest="a" * 64)):
                    device.rows[key] = value
            self.assertEqual([("set", f"127.0.0.1:{device.live}")], device.actions)
            self.assertEqual(value, device.rows[key])


class ProvisionTest(unittest.TestCase):
    def setUp(self):
        from scripts import android_parity_reset as reset

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        d = self.d = mock.Mock(root=Path(temporary.name), api=29)
        family = {}
        for offset, name in enumerate(("prior", "base", "target")):
            path = d.root / (name + ".apk")
            family[path] = fixture.Artifact(path, driver.PACKAGE, f"2.3.{12 + offset}", (872 + offset) * 20,
                                            str(offset) * 64, "a" * 64)
        d.prior_apk, d.base_apk, d.apk = family
        self.family = family
        self.enterContext(mock.patch.object(driver, "apk", side_effect=lambda _, path: family[path]))
        d.verify_identity.return_value = {"bootId": "this-guest", "api": 29}
        d.verify_apk.side_effect = lambda path: {**family[path].identity(), "installedSha256": family[path].digest}
        d.adb_run.return_value = SimpleNamespace(stdout=b"Success\n")
        d.shell.return_value = ""
        self.terminal = dict(installReceiptId="28f75bd6-1a07-4c1f-9c41-87e6b5e8d5b6", installSessionId=9,
                             installPhase="installed", installed=True)
        self.previous = dict(stage="complete", case="I09", device=d.verify_identity(),
                             installed=d.verify_apk(d.apk), controller="old", terminal=self.terminal)
        before = dict(controllerId="old", configurationRevision=1, installed=self.previous["installed"],
                      receipt=self.terminal, deployment=d.verify_identity())
        self.before = self.enterContext(mock.patch.object(reset, "quiescent", return_value=before))
        self.idle = self.enterContext(mock.patch.object(driver, "idle_guest"))
        self.enterContext(mock.patch.object(driver, "settled", return_value=None))
        self.enterContext(mock.patch.object(driver, "can_install", return_value=False))
        self.enterContext(mock.patch.object(driver, "installed_sha", return_value=family[d.apk].digest))
        self.marker = dict(controllerId="old", configurationRevision=1, data={"validation.retry-count": 3})
        self.clean = dict(controllerId="new", configurationRevision=0,
                          data=dict(runtimeObservation="stopped", runtimeRunning=False))
        self.enterContext(mock.patch.object(driver, "checked",
                          side_effect=lambda _, *args: self.marker if args == ("settings", "show") else self.clean))

    def test_first_retention_case_starts_with_prior_and_does_not_remove_any_package(self):
        result = driver.provision("I09", self.d, previous=None)
        self.assertEqual(self.family[self.d.prior_apk].digest, result["installedSha256"])
        self.idle.assert_called_once_with(self.d)
        self.before.assert_not_called()
        self.d.adb_run.assert_called_once_with("install", str(self.d.prior_apk))

    def test_switch_from_an_upgrade_after_rechecking_the_target_and_cold_owner(self):
        driver.provision("I02", self.d, previous=self.previous)
        self.before.assert_called_once_with(self.d, apk=self.d.apk)
        self.assertEqual([mock.call("uninstall", driver.PACKAGE), mock.call("install", str(self.d.base_apk))],
                         self.d.adb_run.call_args_list)
        self.assertEqual(json.loads((self.d.root / "uninstall-intent.json").read_text())["before"],
                         self.before.return_value)

    def test_stale_condition_cannot_authorize_an_uninstall(self):
        for change in ({"stage": "pending"}, {"controller": "other"}, {"terminal": None},
                       {"installed": self.d.verify_apk(self.d.prior_apk)}, {"device": {"bootId": "other"}}):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                driver.provision("I02", self.d, previous={**self.previous, **change})
        self.d.adb_run.assert_not_called()

    def test_owner_cannot_change_between_quiescence_and_last_settings_read(self):
        self.marker.update(controllerId="replacement")
        with self.assertRaises(AssertionError):
            driver.provision("I02", self.d, previous=self.previous)
        self.d.adb_run.assert_not_called()

    def test_unconfirmed_uninstall_does_not_install_or_retry(self):
        self.d.adb_run.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            driver.provision("I02", self.d, previous=self.previous)
        with self.assertRaises(FileExistsError):
            driver.provision("I02", self.d, previous=self.previous)
        self.d.adb_run.assert_called_once_with("uninstall", driver.PACKAGE)

    def test_run_cannot_silently_replace_a_previous_installation(self):
        d = self.d
        owner = dict(schemaVersion=1, controllerId="old", configurationRevision=1, requestId="read",
                     code="OK", ok=True, final=True)
        states = {("status",): self.clean["data"],
                  ("operations", "list"): {"scope": "android-provider-operations", "operations": []},
                  ("updates", "status"): dict(legacyInstallerPins=0, installRecoveryUnavailable=False,
                                               installReceipt=self.terminal, phase="idle", checked=True)}
        d.json.side_effect = lambda *args, expect: dict(**owner, data=states[args])
        with mock.patch.object(session, "installed_sha", return_value=self.family[d.base_apk].digest), \
                mock.patch.object(session, "sessions", return_value=set()), self.assertRaises(AssertionError):
            driver.run("I02", d)
        d.adb_run.assert_not_called()


class SessionTest(unittest.TestCase):
    # API 35 dumpsys package uses explicit Active / Finalized labels in rows.
    INVENTORY = """Active install sessions:
  Active Session 455980300:
    userId=0 installerPackageName=com.kardinal.vpncontrol
    appPackageName=com.kardinal.vpncontrol
Finalized install sessions:
  Finalized Session 777:
Historical install sessions:
  Session 888:
Legacy install sessions:
"""

    def test_only_active_session_is_live(self):
        self.assertEqual({455980300}, session_ids(self.INVENTORY, 35))

    def test_incomplete_or_foreign_permission_query_is_not_proof_of_denial(self):
        d = mock.Mock()
        for answer in ("", "No operations.", "UNKNOWN: allow", "REQUEST_INSTALL_PACKAGES: other",
                       "REQUEST_INSTALL_PACKAGES: default\nREQUEST_INSTALL_PACKAGES: allow"):
            with self.subTest(answer=answer), self.assertRaises(AssertionError):
                d.shell.return_value = answer
                session.can_install(d)
        for answer, allowed in (("No operations.\nDefault mode: default", False),
                                ("REQUEST_INSTALL_PACKAGES: deny", False),
                                ("REQUEST_INSTALL_PACKAGES: allow; time=+10s6ms ago", True)):
            d.shell.return_value = answer
            self.assertIs(allowed, session.can_install(d))

    def test_api29_preflight_does_not_overlap_appfuse_descriptor_opens(self):
        descriptor = threading.Lock()
        competing = threading.Event()
        observed = []
        states = {("status",): {"runtimeRunning": False, "runtimeObservation": "stopped"},
                  ("operations", "list"): {"scope": "android-provider-operations", "operations": []},
                  ("updates", "status"): {"legacyInstallerPins": 0, "installRecoveryUnavailable": False,
                                          "installReceipt": None}}

        def query(*args, expect):
            if not descriptor.acquire(blocking=False):
                competing.set()
                raise TimeoutError("AppFuse mount point unavailable during concurrent open")
            try:
                if not observed:
                    competing.wait(.15)
                observed.append(args)
                return dict(schemaVersion=1, controllerId="owner", ok=True, code="OK", final=True,
                            requestId=str(len(observed)), data=states[args])
            finally:
                descriptor.release()

        with mock.patch.object(session, "sessions", return_value=set()):
            self.assertIsNone(session.settled(SimpleNamespace(api=29, json=query)))
        self.assertEqual(list(states), observed)

    def test_sensitive_inventory_uses_complete_validated_file_when_full_shell_disconnects(self):
        with tempfile.TemporaryDirectory() as scratch:
            d = _Device()
            d.root = Path(scratch)
            content = self.INVENTORY.encode() + b"    old session details\n" * 8000
            sha = hashlib.sha256(content).hexdigest()
            staged = {}
            transfers = []

            def shell(*args, **kwargs):
                if args[0] == "stat":
                    return "64800:65683:2000:700"
                if args[0] == "sha256sum":
                    return f"{hashlib.sha256(staged[args[-1]]).hexdigest()}  {args[-1]}"
                if args[0] == "sh":
                    self.assertIn("dumpsys package installs", args[2])
                    staged[args[-1]] = content
                    if "gzip -1 -c" in args[2]:
                        staged[args[-1] + ".gz"] = gzip.compress(content)
                else:
                    self.assertIn(args[0], ("mkdir", "rm", "rmdir", "test"))
                return ""

            def adb(*args, **kwargs):
                if args[:4] == ("shell", "-T", "dumpsys", "package"):
                    # Actual transport dropped during an unrelated package's
                    # activity list, before any install sessions were printed.
                    raise AssertionError("adb returned 255 after 106266 bytes")
                self.assertEqual(args[0], "pull")
                transfers.append(args)
                body = staged[args[1]]
                if len(body) > 65536:
                    raise AssertionError("adb pull returned 1 while flushing the full 109987-byte report")
                Path(args[2]).write_bytes(body)
                return SimpleNamespace(stdout=b"", stderr=b"", returncode=0)

            d.shell = shell
            d.adb_run = adb
            self.assertEqual(session.sessions(d), {455980300})
            (transfer,) = transfers
            job = dict(path=d.root / "cmd", argv=["adb", "-s", d.serial, *map(str, transfer)],
                       returncode=0, stderr=b"", stdout=b"")
            self.assertEqual(session.session_inventory(job), content.decode())
            self.assertIn(sha, transfer[2])
            Path(transfer[2]).write_bytes(content[:-1])
            with self.assertRaises(AssertionError):
                session.session_inventory(job)

    def test_receipt_must_belong_to_a_live_complete_and_sealed_install(self):
        rid = "b450ddce-2d62-4288-a49e-61a1596611f2"
        uri = "originatingUri=vpn-control-install-source://" + rid
        identity = {"receiptId": rid, "sessionId": 455980300}
        details = (f"    mCommitted=true mSealed=true mDestroyed=false mode=1 sizeBytes=45250800 {uri}\n"
                   "    mOriginalInstallerPackageName=com.kardinal.vpncontrol\n")
        inventory = self.INVENTORY.replace("Finalized install sessions:", details + "Finalized install sessions:")
        self.assertTrue(session.handoff_matches(inventory, 35, identity, 45250800))
        for item, substitute in [(uri, ""), ("mSealed=true", "mSealed=false"), ("sizeBytes=45250800", ""),
                                 ("mCommitted=true", "mCommitted=false"), ("mode=1", "mode=1 mode=1")]:
            # A finalized row containing the expected detail is not an active match.
            raw = inventory.replace(item, substitute) + details
            self.assertFalse(session.handoff_matches(raw, 35, identity, 45250800))

    def test_unsettled_or_legacy_receipts_block_a_new_deployment(self):
        receipt = {"installReceiptId": "28f75bd6-1a07-4c1f-9c41-87e6b5e8d5b6", "installSessionId": 1502034744,
                   "installPhase": "installed", "installed": True}
        status = {"legacyInstallerPins": 0, "installRecoveryUnavailable": False, "installReceipt": receipt}
        self.assertEqual(session.validated_receipt(status), receipt)
        for override in [{"installRecoveryUnavailable": True}, {"legacyInstallerPins": 1},
                         {"installReceipt": {**receipt, "installSessionId": True}},
                         {"installReceipt": {**receipt, "installPhase": "unknown", "installed": None}},
                         {"installReceipt": {**receipt, "installPhase": "handed_off", "installed": None}},
                         {"installReceipt": {**receipt, "installed": False}}]:
            with self.subTest(override=override), self.assertRaises(AssertionError):
                session.validated_receipt({**status, **override})

    def test_retention_requires_unique_receipts_and_unique_session_ids(self):
        terminals = {("prior", 1): {"terminal": {"installed": True}}}
        terminals.update({(f"cancelled-{i}", i): {"terminal": {"installed": False}} for i in range(2, 43)})
        terminals["second", 43] = {"terminal": {"installed": True}}
        rows = [dict(stage=stage, ordinal=i) for i in range(1, 42)
                for stage in ("retention-intent", "retention-handoff", "retention-cancelled")]
        rows.append(dict(stage="complete", terminal=terminals["second", 43]["terminal"]))
        evidence._lifecycle("I09", rows, [None] * 43, terminals, [])
        for bad in (("prior", 43), ("second", 2)):
            replaced = dict(terminals)
            replaced[bad] = replaced.pop(("second", 43))
            with self.assertRaises(AssertionError):
                evidence._lifecycle("I09", rows, [None] * 43, replaced, [])

    def test_retention_requires_bound_pending_intents_then_zero_after_each_decision(self):
        session.verify_callbacks("1 1 1 1 1", pending=True)
        session.verify_callbacks("1 0 0 0 0", pending=False)
        for invalid in ("0 0 0 0 0", "1 1 0 1 1", "1 2 1 1 1", "1 1 1 0 0", "1 0 0 1 1"):
            for pending in (True, False):
                with self.assertRaises(AssertionError):
                    session.verify_callbacks(invalid, pending=pending)

    def test_foreign_headers_and_ambiguous_sessions_fail_closed(self):
        for malformed in ("  Active Session 455980300:", "  Active Session not-a-number:", "  Session 22:"):
            with self.assertRaises(AssertionError):
                session_ids(self.INVENTORY.replace("Finalized install sessions:", malformed + "\nFinalized install sessions:"), 35)


class EvidenceTest(unittest.TestCase):
    cli = ["vpn-control", "--android", "--serial", "emulator-5618", "--json"]
    rid = "b450ddce-2d62-4288-a49e-61a1596611f2"
    receipt = dict(installReceiptId=rid, installSessionId=455980300, installPhase="staged", installed=None)

    def command(self, stamp, action, raw=b"", code=0):
        argv = self.cli + action if isinstance(action, list) else ["adb", "-s", self.cli[3], "shell", "-T", action]
        return SimpleNamespace(argv=argv, started=stamp, ended=stamp + 1, raw=raw, code=code)

    def installation_history(self):
        public, events, operations = [], [], []

        def send(action, owner, code="OK", *, data=None, mutation=False):
            stamp = 10 + 4 * len(public)
            request = "request-" + str(stamp)
            operation = "operation-" + str(stamp) if mutation else None
            cmd = self.command(stamp, action.split(), code=int(code != "OK"))
            response = dict(code=code, controllerId=owner, requestId=request, operationId=operation, final=True,
                            configurationRevision=int(owner == "live"), ok=code == "OK", data=data or {})
            if mutation:
                operations.append(dict(controllerId=owner, requestId=request, id=operation,
                                       operation=".".join(action.split()[:2]), code=code, final=True,
                                       phase="succeeded" if code == "OK" else "failed", cancellable=False,
                                       restartRequired=False, configurationRevision=1))
            public.append((cmd, response))
            return dict(timeNs=stamp+2, operation=operation)

        def idle(owner, *, updates=True):
            send("status", owner, data=dict(runtimeRunning=False, runtimeObservation="stopped"))
            if updates:
                send("updates status", owner, data=dict(checked=False, phase="idle", installReceipt=None,
                                                        legacyInstallerPins=0, installRecoveryUnavailable=False))
            send("operations list", owner, data=dict(scope="android-provider-operations",
                                                      operations=operations[:] if owner == "live" else []))

        idle("opening")
        events.append(dict(stage="deployed", timeNs=20))
        idle("opening", updates=False)
        send("settings set validation.retry-count 3", "live", mutation=True)
        for _ in range(2):
            check = send("updates check", "live", mutation=True)
            events.append(dict(stage="checked", controller="live", **check))
            failed = send("updates download", "live", "RUNTIME_FAILED", mutation=True)
            send("updates status", "live", data={"phase": "failed"})
            send("updates dismiss", "live", mutation=True)
            result = send("updates status", "live", data={"phase": "idle", "checked": False})
            events.append(dict(stage="rejected", timeNs=result["timeNs"], operation=failed["operation"]))
        idle("live")
        send("settings show", "cold")
        idle("cold")
        events.append(dict(stage="complete", timeNs=150, controller="cold", terminal=None))
        evidence._operations("I10", public, events, {})
        return public, events

    def test_every_installer_write_and_failure_requires_the_enrolled_command_sequence(self):
        public, events = self.installation_history()
        for i in (5, 6, 7, 9, 11, 12, 14):
            with self.subTest(missing=public[i][0].argv[5:]), self.assertRaises(AssertionError):
                evidence._operations("I10", public[:i] + public[i+1:], events, {})
        extra = (self.command(13, ["source", "set", "current-locations"], code=1),
                 dict(public[0][1], code="CONFLICT", requestId="new-request", operationId=None, ok=False))
        with self.assertRaises(AssertionError):
            evidence._operations("I10", [public[0], extra, *public[1:]], events, {})
        with self.assertRaises(AssertionError):
            evidence._operations("I10", public, [*events[:2], dict(events[2], operation="unrelated"), *events[3:]], {})

    def test_each_installer_boundary_requires_an_independent_operation_inventory(self):
        public, events = self.installation_history()
        histories = [i for i, (cmd, _) in enumerate(public) if cmd.argv[5:] == ["operations", "list"]]
        self.assertEqual(4, len(histories))
        for i in histories:
            with self.subTest(index=i), self.assertRaises(AssertionError):
                evidence._operations("I10", public[:i] + public[i+1:], events, {})

    def test_installer_inventory_must_match_the_actual_writes_in_order_on_the_correct_owner(self):
        public, events = self.installation_history()
        _, history = public[-5]
        rows = history["data"]["operations"]
        for key in ("controllerId", "operation", "id", "requestId", "code"):
            with self.subTest(key=key), self.assertRaises((ValueError, AssertionError)):
                history["data"]["operations"] = [dict(rows[0], **{key: "another"}), *rows[1:]]
                evidence._operations("I10", public, events, {})
        history["data"]["operations"] = rows[::-1]
        with self.assertRaises(AssertionError):
            evidence._operations("I10", public, events, {})

    def test_prior_and_wrong_signer_apks_need_their_own_badging_and_signature(self):
        identity = dict(package=driver.PACKAGE, versionCode=17440, version="2.3.12", signerSha256="a" * 64)
        metadata = (f"package: name='{driver.PACKAGE}' versionCode='17440' versionName='2.3.12'\n"
                    "native-code: 'x86_64'\n").encode()
        certificate = ("Signer #1 certificate SHA-256 digest: " + "a" * 64 + "\n").encode()
        for name in ("prior.apk", "negative.apk"):
            path = "/private/" + name
            badge = SimpleNamespace(argv=["aapt", "dump", "badging", path], raw=metadata, code=0)

            def signer(filename, raw=certificate):
                return SimpleNamespace(argv=["apksigner", "verify", "--print-certs", filename], raw=raw, code=0)

            evidence._signed_apk(name, identity, [badge, signer(path)])
            for commands in ([badge], [signer(path)], [badge, signer("/elsewhere/" + name)],
                             [badge, signer(path, certificate * 2)], [badge, signer(path, b"")]):
                with self.assertRaises(AssertionError):
                    evidence._signed_apk(name, identity, commands)

    def test_update_traffic_requires_its_download_window_handoff_and_direct_cleanup(self):
        def row(stamp, *args, owner="old", operation=None, phase=None):
            code = "ACCEPTED" if "--async" in args else "OK"
            return self.command(stamp, list(args)), dict(controllerId=owner, code=code, operationId=operation,
                                                         data=dict(phase=phase, locations=[]))

        calls = [row(4, "updates", "check"), row(9, "--async", "updates", "download", operation="d"),
                 row(11, "updates", "status", phase="downloading"),
                 row(15, "operations", "wait", "d", phase="ready"),
                 row(20, "--interactive", "--async", "updates", "install", operation="i"),
                 row(22, "operations", "status", "i"), row(30, "off", owner="restored"),
                 row(35, "locations", "list", owner="restored")]
        samples = [self.command(stamp, "probe") for stamp in (2, 7, 13, 17, 24, 27, 32, 37)]
        evidence._connected_sequence(calls, samples, "old", "restored")
        for missing in (2, 7):
            with self.assertRaises(AssertionError):
                evidence._connected_sequence(calls[:missing] + calls[missing + 1:], samples, "old", "restored")
        for i, changed in ((2, 11), (4, 20), (5, 31), (6, 30), (7, 34)):
            shifted = list(samples)
            shifted[i] = self.command(changed, "probe")
            with self.assertRaises(AssertionError):
                evidence._connected_sequence(calls, shifted, "old", "restored")

    def test_closed_root_evidence_requires_one_exact_transition_and_fresh_same_guest_uid(self):
        lease = dict(bootId="boot", binding=dict(serial=self.cli[3], avd="owned", api=35))

        def job(*args, stdout=b"", code=0, stderr=b""):
            return dict(argv=["adb", "-s", self.cli[3], *args], stdout=stdout, stderr=stderr, returncode=code)

        jobs = [job("root", code=1, stderr=b"adb: unable to connect for root: closed\n"),
                job("wait-for-device"), job("shell", "-T", "id -u", stdout=b"0\n"),
                job("shell", "-T", "getprop ro.kernel.qemu.avd_name", stdout=b"\n"),
                job("shell", "-T", "getprop ro.boot.qemu.avd_name", stdout=b"owned\n"),
                job("shell", "-T", "getprop ro.build.version.sdk", stdout=b"35\n"),
                job("shell", "-T", "cat /proc/sys/kernel/random/boot_id", stdout=b"boot\n")]
        self.assertEqual(jobs, list(tls.verified_adbd(jobs, lease=lease)))
        for idx, wrong in [(0, {"stderr": b"adb: device offline\n"}), (0, {"stdout": b"unknown"}),
                           (1, jobs[0]), (2, {"stdout": b"2000\n"}), (3, {"stdout": b"other\n"}),
                           (4, {"stdout": b"\n"}), (5, {"stdout": b"29\n"}), (6, {"stdout": b"reboot\n"})]:
            changed = list(jobs)
            changed[idx] = {**jobs[idx], **wrong}
            with self.subTest(index=idx, wrong=wrong), self.assertRaises(AssertionError):
                list(tls.verified_adbd(changed, lease=lease))
        with self.assertRaises(AssertionError):
            list(tls.verified_adbd(jobs[:-1], lease=lease))

    def test_claimed_owner_loss_requires_os_stop_and_new_pid(self):
        events = [dict(stage="owner-loss-intent", pid="6439", timeNs=10, receipt=self.receipt),
                  dict(stage="recovered", controller="second", timeNs=30)]
        pid = "pidof " + driver.PACKAGE
        adb = [self.command(6, pid, b"6439"), self.command(11, "am force-stop " + driver.PACKAGE),
               self.command(13, pid, code=1), self.command(25, pid, b"7985")]
        reads = [(self.command(18, ["updates", "status"]),
                  dict(controllerId="second", data=dict(installReceipt=self.receipt)))]
        evidence._recovery("I04", events, reads, adb, None)
        for missing in range(len(adb)):
            with self.assertRaises(AssertionError):
                evidence._recovery("I04", events, reads, adb[:missing] + adb[missing + 1:], None)

    def test_claimed_client_loss_requires_a_live_operation_and_staged_receipt_on_both_sides(self):
        argv = self.cli + ["--timeout-seconds", "180", "--interactive", "updates", "install"]
        events = [dict(stage="launch-intent", origin="disconnect", timeNs=1, argv=argv),
                  dict(stage="client-started", pid=6147, timeNs=2),
                  dict(stage="client-loss-intent", operation="install", receipt=self.receipt, timeNs=10),
                  dict(stage="client-closed", exit=143, timeNs=11), dict(stage="handoff", controllerId="owner")]
        row = dict(id="install", controllerId="owner", requestId="request", operation="updates.install",
                   final=False, cancellable=True)
        history = dict(controllerId="owner", data=dict(operations=[row]))
        receipt = dict(controllerId="owner", data=dict(installReceipt=self.receipt))
        calls = [(self.command(3, ["operations", "list"]), history),
                 (self.command(7, ["updates", "status"]), receipt),
                 (self.command(12, ["updates", "status"]), receipt)]
        with tempfile.TemporaryDirectory() as data:
            root = Path(data)
            for name in ("client.stdout", "client.stderr"):
                (root / name).touch()
            evidence._recovery("I05", events, calls, [], root)
            for missing in range(len(calls)):
                with self.assertRaises(AssertionError):
                    evidence._recovery("I05", events, calls[:missing] + calls[missing + 1:], [], root)
            (root / "client.stdout").write_text('{"final":true}')
            with self.assertRaises(AssertionError):
                evidence._recovery("I05", events, calls, [], root)

    def replacement(self):
        action = dict(timeNs=10, controllerId="old", oldPid="1100")
        end = dict(timeNs=42, terminal="installed", newController="new", newPid="2100", installed={"sha256": "a"})
        receipt = dict(controllerId="new", code="OK", data=dict(installReceipt=end["terminal"]))
        settings = dict(controllerId="old", code="OK", data={"validation.retry-count": 3, "mode": "vpn"})
        calls = [(self.command(7, ["settings", "show"]), settings),
                 (self.command(12, ["updates", "status"]), receipt),
                 (self.command(26, ["settings", "show"]), dict(settings, controllerId="new")),
                 (self.command(30, ["updates", "status"]), receipt)]
        path = "/data/app/app/base.apk"
        pid = "pidof " + driver.PACKAGE
        adb = [self.command(4, pid, b"1100"), self.command(16, "pm path " + driver.PACKAGE, b"package:" + path.encode()),
               self.command(20, "sha256sum " + path, b"a  " + path.encode()), self.command(24, pid, b"2100")]
        return action, end, calls, adb

    def test_each_replacement_needs_its_own_pid_and_installed_bytes(self):
        action, end, calls, adb = self.replacement()
        evidence._replacement(action, end, calls, adb)
        for missing in range(len(adb)):
            with self.assertRaises(AssertionError):
                evidence._replacement(action, end, calls, adb[:missing] + adb[missing + 1:])

    def test_each_upgrade_needs_the_complete_settings_and_receipt_on_both_owners(self):
        action, end, calls, adb = self.replacement()
        for missing in range(len(calls)):
            with self.subTest(missing=missing), self.assertRaises(AssertionError):
                evidence._replacement(action, end, calls[:missing] + calls[missing + 1:], adb)
        for change in (dict(controllerId="old"), dict(data={"validation.retry-count": 3, "mode": "proxy"})):
            changed = list(calls)
            cmd, result = calls[2]
            changed[2] = cmd, {**result, **change}
            with self.subTest(change=change), self.assertRaises(AssertionError):
                evidence._replacement(action, end, changed, adb)

    def test_unavailable_status_only_during_an_observed_replacement(self):
        request = self.command(11, ["updates", "status"], code=2)
        response = dict(requestId="read", code="OUTCOME_UNKNOWN")
        with self.assertRaises(AssertionError):
            evidence._accepted("I01", [(request, response)], [], {})
        intent = dict(stage="confirmation-intent", timeNs=10, receiptId=self.rid, sessionId=3)
        result = dict(timeNs=20, terminal={"installed": True})
        evidence._accepted("I07", [(request, response)], [intent], {(self.rid, 3): result})
        for stamp in (8, 22):
            late = self.command(stamp, ["updates", "status"], code=2)
            with self.assertRaises(AssertionError):
                evidence._accepted("I07", [(late, response)], [intent], {(self.rid, 3): result})

    def test_replacement_read_needs_transport_exit_and_a_known_controller(self):
        intent = dict(stage="confirmation-intent", timeNs=10, receiptId=self.rid, sessionId=3, controllerId="old")
        result = dict(timeNs=20, newController="new", terminal={"installed": True})
        for code, owner in ((0, "old"), (1, None), (2, "unrelated")):
            request = self.command(11, ["updates", "status"], code=code)
            response = dict(requestId="read", code="UNAVAILABLE", controllerId=owner)
            with self.subTest(code=code), self.assertRaises(AssertionError):
                evidence._accepted("I07", [(request, response)], [intent], {(self.rid, 3): result})

    def test_retry_cannot_borrow_the_first_os_session_dump(self):
        item = dict(controllerId="owner", receiptId=self.rid, sessionId=455980300, targetSha256="a", version="2.3.14")
        events = [dict(stage="handoff", timeNs=stamp, operationId=operation, **item)
                  for stamp, operation in ((10, "original"), (20, "retry"))]
        receipt = dict(self.receipt, installPhase="cancelled", installed=False)
        events.append(dict(stage="confirmed", timeNs=29, terminal=receipt))
        result = dict(ok=True, code="OK", final=True, controllerId="owner")
        data = dict(self.receipt, installPhase="handed_off", installerStarted=True, availableVersion="2.3.14")
        calls = [(self.command(stamp, ["operations", "status", op]),
                  dict(result, operationId=op, data=data, warnings=["INSTALLER_STARTED_NOT_INSTALLED"]))
                 for stamp, op in ((3, "original"), (13, "retry"))]
        calls.append((self.command(25, ["updates", "status"]), dict(result, data=dict(installReceipt=receipt))))
        details = (f"    mCommitted=true mSealed=true mDestroyed=false mode=1 sizeBytes=9000 "
                   f"originatingUri=vpn-control-install-source://{self.rid}\n"
                   f"    mOriginalInstallerPackageName={driver.PACKAGE}\n")
        raw = SessionTest.INVENTORY.replace("Finalized install sessions:", details + "Finalized install sessions:")
        dumps = [SimpleNamespace(started=t, ended=t + 1, inventory=lambda: raw) for t in (6, 16)]
        checks = (35, {"target": dict(version="2.3.14", sha256="a")}, {"a": 9000})
        evidence._receipts(events, calls, dumps, *checks)
        with self.assertRaises(AssertionError):
            evidence._receipts(events, calls, dumps[:1], *checks)


def _display_journal():
    # Keep the real append and fsync on POSIX. Both hosts verify the journal sequence.
    return mock.patch.object(session, "record", wraps=session.record if hasattr(os, "O_NOFOLLOW") else None)


class Android29Test(unittest.TestCase):
    def test_closed_adbd_response_is_resolved_once_by_independent_uid_and_boot(self):
        for elevated in (True, False):
            command = "root" if elevated else "unroot"
            original, expected = ("2000", "0") if elevated else ("0", "2000")
            calls = []

            def submit(action, expect=0, **kwargs):
                calls.append(action)
                result = SimpleNamespace(returncode=1, stdout=b"",
                    stderr=f"adb: unable to connect for {command}: closed\n".encode())
                if action == "wait-for-device":
                    return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
                if expect == 0:
                    raise AssertionError("adb returned 1 before its daemon restarted")
                return result

            d = mock.Mock(adb_run=submit)
            d.shell.side_effect = lambda *args: expected if "wait-for-device" in calls else original
            with mock.patch.object(tls, "_owned_guest", return_value="boot"):
                tls._adbd(d, "boot", elevated=elevated)
            self.assertEqual([command, "wait-for-device"], calls)
            self.assertEqual(mock.call("id", "-u"), d.shell.call_args)
            calls.clear()
            d.shell.side_effect = lambda *args: original
            with mock.patch.object(tls, "_owned_guest", return_value="boot"), self.assertRaises(RuntimeError):
                tls._adbd(d, "boot", elevated=elevated)
            self.assertEqual([command, "wait-for-device"], calls)

    def test_binder_returns_one_empty_exclusion_on_api29(self):
        device = _Device()
        device.api = 29

        def command(argv):
            if argv[0] == device.sdk / "build-tools" / "35.0.0" / "d8":
                (Path(argv[-2]) / "classes.dex").write_bytes(b"probe")

        def shell(*args):
            if args[0] == "id":
                return "2000"
            if args[0] == "stat":
                return "1:4:2000:700"
            if args[0] == "sha256sum":
                return hashlib.sha256(b"probe").hexdigest() + "  " + args[-1]
            if args[0] == "env":
                observed = dict(host="127.0.0.1", port=43931, exclusionList=[""], pacUrl="")
                return json.dumps({"state": "observed", "schema": 1, "uid": 2000, "correlationId": args[-1],
                                   "reads": [{"global": observed, "defaultForShell": observed}] * 2})
            return ""

        device.command, device.shell, device.adb_run = command, shell, mock.Mock()
        for device.sdk in (PurePosixPath("/sdk"), PureWindowsPath("D:/Android SDK")):
            with self.subTest(sdk=device.sdk), tempfile.TemporaryDirectory() as folder, \
                    proxy.proxy_probe(device, Path(folder)) as read:
                read(43931)
                with self.assertRaises(AssertionError):
                    read(43932)

    def test_shell_builtin_checks_unmounted_store_with_no_test_executable(self):
        device = _Device()
        device.api = 29
        device.stop_app = mock.Mock()
        device.json = lambda *args: {"controllerId": "owner", "code": "OK", "ok": True, "final": True,
                                     "data": {"scope": "android-provider-operations", "operations": [],
                                              "runtimeRunning": False, "runtimeObservation": "stopped"}}
        device.adb_run = mock.Mock()
        checked = []

        def shell(*args):
            if args[0] == "id":
                return "2000"
            if args[0] == "date":
                return "1798118617"
            if args[0] == "nsenter":
                command = args[args.index("--") + 1:]
                if command[0] == "test":
                    raise FileNotFoundError("nsenter: exec test: No such file or directory")
                if command[0] == "sh" and command[1] == "-c":
                    checked.append(command)
            return ""

        device.shell = shell
        with tempfile.TemporaryDirectory() as folder:
            device.root = Path(folder)
            ca = device.root / "ca"
            ca.write_bytes(b"example")
            digest = hashlib.sha256(ca.read_bytes()).hexdigest()
            staged = []

            def staging(ca, parent, path):
                staged.append(path)
                return path

            with mock.patch.multiple(tls, _owned_guest=lambda _: device.boot, _adbd=mock.Mock(),
                                     _mint=lambda *_: (ca, ca, ca), _zygote=lambda _: ("15", "100"),
                                     _namespace_hash=lambda *_: digest), mock.patch.multiple(
                    tls.tls, device_label=lambda *_: "label", device_mode=lambda *_: 0o755,
                    relabel_staged_ca_store=lambda *_: staged), mock.patch.multiple(
                    tls.trust, require_device_time_within_certificates=mock.Mock(),
                    android_ca_store_filename=lambda _: "abc.0", require_android_ca_store_entry=staging,
                    require_android_certificate_store_layout=mock.Mock(), zygote_bind_mount_argv=lambda *_: ("mount",)):
                with tls.trusted(device, update=True):
                    pass
            self.assertEqual(len(checked), 1)
            self.assertEqual(checked[0][-1], "/system/etc/security/cacerts/abc.0")
            self.assertEqual(len(list(device.root.glob("tls-*/trust-removed.json"))), 1)

    def test_rotation_without_wm_user_rotation_restores_exact_settings(self):
        self._restore_rotation(29, "0")

    def test_portrait_with_auto_rotation_enabled_returns_to_auto(self):
        self._restore_rotation(35, "1")

    def _restore_rotation(self, api, accelerometer):
        device = _Device()
        device.api = api
        device.screenshot = mock.Mock()
        settings = {"user_rotation": "0", "accelerometer_rotation": accelerometer}
        original = dict(settings)

        def shell(*args):
            if args[:2] == ("wm", "user-rotation"):
                raise ValueError("Unknown command: user-rotation")
            if args[:3] == ("settings", "get", "system"):
                return settings[args[3]]
            if args[:3] == ("settings", "put", "system"):
                settings[args[3]] = args[4]
                return ""
            raise AssertionError(args)

        device.shell = shell
        device.screen = lambda: {"rotation": settings["user_rotation"]}
        identity = {"receiptId": "820a0923-c140-4f2e-b6a1-a2b9b83c7bfc", "sessionId": 331}
        with tempfile.TemporaryDirectory() as folder, _display_journal() as journal:
            device.root = Path(folder)
            with session.landscape(device, identity):
                self.assertEqual(settings, {"user_rotation": "1", "accelerometer_rotation": "0"})
        self.assertEqual([call.args[1] for call in journal.call_args_list], ["rotation-intent", "rotation-restored"])
        self.assertEqual(settings, original)


class InstallerFocusTest(unittest.TestCase):
    def test_api35_immediate_task_trim_names_the_reason_on_the_destroy_event(self):
        package = "com.google.android.packageinstaller"
        component = package + "/com.android.packageinstaller.PackageInstallerActivity"
        previous = {"task": 78, "record": "9c1f6c3", "package": package}
        resumed = {"task": 79, "record": "9ac5611", "package": package}
        log = ("I/wm_create_activity(  573): [0,190883495,79,com.kardinal.vpncontrol/.AndroidControlInteractionActivity,NULL,NULL,NULL,411566080]\n"
               f"I/wm_destroy_activity(  573): [0,163706563,78,{component},finish-imm:recent-task-trimmed]\n"
               f"I/wm_create_activity(  573): [0,162289169,79,{component},android.content.pm.action.CONFIRM_INSTALL,NULL,NULL,33619969]")
        session.verify_trim(log, previous, resumed)
        for malformed in (log.replace("finish-imm:recent-task-trimmed", "finish-imm:idle"),
                          log.replace("163706563", "163706564"), log.replace("wm_destroy", "am_destroy")):
            with self.assertRaises(AssertionError):
                session.verify_trim(malformed, previous, resumed)

    def test_retry_after_home_requires_exact_os_trim_before_replacing_the_dialog(self):
        device = _Device()
        receipt = "b8b91c2f-d911-42f2-9e18-eaf9a71c403d"
        identity = {"sessionId": 1760732658, "receiptId": receipt}
        component = "com.google.android.packageinstaller/com.android.packageinstaller.PackageInstallerActivity"
        header = "ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)\n"
        marker = "    mLockTaskModeState=NONE"
        active = (header + f"    * Hist #0: ActivityRecord{{c3143ef u0 {component} t8}}\n"
                  f"      Intent {{ act=android.content.pm.action.CONFIRM_INSTALL id={receipt} }}\n" + marker)
        resumed = active.replace("c3143ef", "cb2091b").replace("t8}", "t9}")
        log = ("I/am_create_activity( 3941): [0,135377010,9,com.kardinal.vpncontrol/.AndroidControlInteractionActivity,NULL,NULL,NULL,411566080]\n"
               f"I/am_finish_activity( 3941): [0,204555247,8,{component},recent-task-trimmed]\n"
               f"I/am_destroy_activity( 3941): [0,204555247,8,{component},finish-imm:finishActivityLocked]\n"
               f"I/am_create_activity( 3941): [0,212994331,9,{component},android.content.pm.action.CONFIRM_INSTALL,NULL,NULL,33554432]")

        def check(events):
            screens = iter((active, active, resumed, header + marker))
            device.shell = lambda *args: next(screens) if args == ("dumpsys", "activity", "activities") else events
            with mock.patch.multiple(driver, _request=mock.Mock(return_value=identity),
                    start=mock.Mock(return_value="retry"), lost_client=mock.Mock(return_value=("install", (receipt, 1760732658))),
                    record=mock.Mock(), confirm=mock.Mock(return_value="cancelled")):
                return driver._recover(device, "I05", "base", "target")

        self.assertEqual("cancelled", check(log))
        for missing in ("", log.replace("recent-task-trimmed", "app-request"), log.replace("212994331", "12"),
                        log.replace("am_destroy_activity", "other"), "\n".join(reversed(log.splitlines()))):
            with self.assertRaises(AssertionError):
                check(missing)

    def test_terminal_receipt_cannot_hide_a_duplicate_os_confirmation(self):
        receipt = "405de2f6-d913-4dec-8876-c6f963208587"
        active = ("ACTIVITY MANAGER ACTIVITIES (dumpsys activity activities)\n"
                  "    * Hist #0: ActivityRecord{dddc78e u0 com.google.android.packageinstaller/"
                  "com.android.packageinstaller.PackageInstallerActivity t76}\n"
                  f"      Intent {{ act=android.content.pm.action.CONFIRM_INSTALL id={receipt} "
                  "flg=0x2000000 pkg=com.google.android.packageinstaller }\n"
                  "    mLockTaskModeState=NONE")
        # Same OS session, same digest, stale first dialog after accepting the retry.
        device = _Device()
        device.shell = mock.Mock(return_value=active)
        identity = {"sessionId": 1705891402, "receiptId": receipt}
        with mock.patch.multiple(driver, _request=mock.Mock(return_value=identity),
                start=mock.Mock(return_value="install"), lose_owner=mock.Mock(return_value=(receipt, 1705891402)),
                record=mock.Mock(), confirm=mock.Mock(return_value={"installed": True})):
            with self.assertRaisesRegex(AssertionError, "survived"):
                driver._recover(device, "I06", "base", "target")
        for malformed in (active.replace(receipt, "another"), active.replace("mLockTaskModeState", "truncated"),
                          active.replace("com.google.android.packageinstaller", "another.owner"),
                          active + "\n" + active.replace("t76", "t77")):
            with self.assertRaises(AssertionError):
                session.confirmation_task(malformed, receipt)

    def test_nosensor_activity_recreated_on_same_task_with_original_size_restored(self):
        device = _Device()
        device.api = 29
        device.screenshot = mock.Mock()
        device.screen = lambda: {"rotation": "0"}
        identifier, size = "ad08124", "Physical size: 1080x2400"
        changes = []

        def shell(*args):
            nonlocal identifier, size
            if args[:3] == ("settings", "get", "system"):
                return "0"
            if args[:3] == ("settings", "put", "system"):
                # SCREEN_ORIENTATION_NOSENSOR. UIAutomator sees 0 even
                # after changing user_rotation. The policy reverts to 0.
                return ""
            if args == ("wm", "size"):
                return size
            if args[:2] == ("wm", "size"):
                changes.append(args[2])
                if args[2] == "reset":
                    identifier, size = "b38591", "Physical size: 1080x2400"
                else:
                    width, height = map(int, args[2].split("x"))
                    # API 29 silently clamps the requested width.
                    size += f"\nOverride size: {min(width, 2160)}x{height}"
                    identifier = "37e59ac"
                return ""
            if args == ("dumpsys", "activity", "top"):
                orientation = "land" if "Override" in size else "port"
                return ("ACTIVITY com.google.android.packageinstaller/"
                        "com.android.packageinstaller.PackageInstallerActivity f41892e pid=14577\n"
                        f"  Local Activity {identifier} State:\n  mResumed=true mStopped=false mFinished=false\n"
                        f"  mCurrentConfig={{1.0 nrml long {orientation} finger}}")
            raise AssertionError(args)

        device.shell = shell
        identity = {"receiptId": "18602d87-d300-49a4-9617-b863953195d0", "sessionId": 1615518998}
        receipt = {"installReceiptId": identity["receiptId"], "installSessionId": identity["sessionId"],
                   "installPhase": "handed_off"}
        with tempfile.TemporaryDirectory() as folder, _display_journal() as journal, mock.patch.multiple(
                session, _button=mock.Mock(), current=lambda _: {"installReceipt": receipt},
                sessions=lambda _: {identity["sessionId"]}):
            device.root = Path(folder)
            session.recreate_confirmation(device, identity)
        self.assertEqual([call.args[1] for call in journal.call_args_list], ["resize-intent", "resized", "size-restored"])
        self.assertEqual(len(changes), 2)
        self.assertEqual(identifier, "b38591")
        self.assertEqual(size, "Physical size: 1080x2400")

    def test_hidden_installer_task_does_not_count_as_focused_after_home(self):
        device = _Device()
        device.screenshot = mock.Mock()
        device.home = False
        launcher = "com.google.android.apps.nexuslauncher"
        receipt = {"installReceiptId": "cb907f9d-a1f9-4d7c-ba19-a7f7c407350c", "installSessionId": 122061732,
                   "installPhase": "staged", "installed": None}

        def shell(*args):
            if args == ("input", "keyevent", "KEYCODE_HOME"):
                device.home = True
                return ""
            if args[:2] == ("dumpsys", "window"):
                return (f"mCurrentFocus=Window{{5e37a24 u0 {launcher}/{launcher}.NexusLauncherActivity}}\n"
                        "Window #7 Window{568f3f4 u0 com.kardinal.vpncontrol/.AndroidControlInteractionActivity}")
            if args[:3] == ("cmd", "package", "resolve-activity"):
                return launcher + "/.NexusLauncherActivity"
            raise AssertionError(args)

        device.shell = shell
        device.screen = lambda: SimpleNamespace(iter=lambda name: iter([
            {"package": launcher if device.home else "com.android.settings", "text": "Allow from this source"}
        ]))
        cancelled = mock.Mock()
        with mock.patch.multiple(driver, locked=lambda _: nullcontext(), start=lambda _: "install",
                current=lambda _: {"installReceipt": None if cancelled.called else receipt},
                sessions=lambda _: set() if cancelled.called else {receipt["installSessionId"]},
                can_install=lambda _: False, checked=cancelled, _op=mock.Mock(), _request=mock.Mock(),
                recreate_confirmation=mock.Mock(), confirm=mock.Mock(), record=mock.Mock()):
            driver._lifecycle(device, object(), object())
        cancelled.assert_called_once_with(device, "operations", "cancel", "install")


if __name__ == "__main__":
    unittest.main()
