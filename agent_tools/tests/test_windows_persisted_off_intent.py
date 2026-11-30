"""Genuine reader/control flow with declared native IO peers, not native proof."""
from pathlib import Path
import argparse
import copy
import importlib.util
from importlib.machinery import SourceFileLoader
import json
import hashlib
import os
import subprocess
import sys
import types
import unittest
from unittest import mock

from agent_tools.tests.workspace_reader_peer import WorkspaceReaderPeer, entry, BASE_TICKS
from agent_tools import windows_postboot_action as reader

HERE = Path(__file__).resolve().parent / 'fixtures/windows_persisted_off_intent'
_METADATA=json.loads((HERE/'provenance.json').read_text())
for _relative,_record in _METADATA['sources'].items():
    _raw=(HERE/_relative).read_bytes()
    if len(_raw)!=_record['sizeBytes'] or hashlib.sha256(_raw).hexdigest()!=_record['sha256']:
        raise AssertionError('complete preserved reader bytes differ')
WORKSPACE = r"C:\OwnedFixture\workspace"
SID = "S-1-5-21-1-2-3-1000"
USE_BEFORE = False
_before_path = HERE / "before/windows_postboot_action.before.source"
spec = importlib.util.spec_from_file_location("actual_before_postboot", _before_path, loader=SourceFileLoader("actual_before_postboot", str(_before_path)))
before = importlib.util.module_from_spec(spec)
spec.loader.exec_module(before)


def workspace_raw(resume=False, **extra):
    return json.dumps({"format": 1, "persisted_state": {"is_vpn_running": False},
                       "resume_connection_on_launch": resume, "locations": [], **extra}, separators=(",", ":")).encode()


class Parked(RuntimeError):
    pass


def owner_for(peer):
    events, commands = [], []
    def park(reason):
        raise Parked(reason)
    return types.SimpleNamespace(request={"workspace": WORKSPACE, "context": {"ordinarySid": SID}},
        native=peer, events=events, commands=commands, guard=lambda: None,
        event=lambda kind, payload: events.append((kind, copy.deepcopy(payload))), park=park)


def observe(peer, owner=None, *, actual_before=False):
    owner = owner or owner_for(peer)
    if actual_before:
        state = {"code": "OK", "final": True, "controllerId": "owned-controller", "restartRequired": False,
                 "data": {"runtimeRunning": False, "runtimeId": None, "runtimeStartedAt": None,
                          "activeLocationId": None, "activeMode": None}}
        def public(*args, **kwargs):
            owner.commands.append(args[-1])
            return copy.deepcopy(state), None
        # Only the public IO peer is replaced. The actual preserved durable_off's
        # native held reader, intent predicate, event and cleanup execute unchanged.
        with mock.patch.object(before, "public", side_effect=public):
            return before.durable_off(owner, WORKSPACE, "owned-controller", "observed-off")
    with mock.patch.object(reader, "_off_last_error", peer.get_last_error):
        return reader.observe_off_intent(owner, WORKSPACE, "observed-off")


class CausalBeforeRed(unittest.TestCase):
    def test_newer_recovery_true_must_not_be_hidden_by_primary_false(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False), index=10),
            "recovery": entry(workspace_raw(True), ticks=BASE_TICKS + 10000, index=11)})
        with self.assertRaisesRegex(ValueError, "off-intent-selected-not-explicit-false"):
            observe(peer, actual_before=USE_BEFORE)
        self.assertFalse(peer.handles)

    def test_replaced_primary_name_must_not_be_proven_by_old_held_bytes(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False), index=10)})
        def replace_name(world, role, handle):
            if role == "primary" and world.handles[handle][1]["fileIndex"] == 10:
                world.files["primary"] = entry(workspace_raw(False), index=99)
        peer.on_read = replace_name
        with self.assertRaisesRegex(ValueError, "off-intent-candidate-name-changed"):
            observe(peer, actual_before=USE_BEFORE)
        self.assertFalse(peer.handles)


class ConditionalShapeCausal(unittest.TestCase):
    def refused_latest(self, **extra):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(workspace_raw(True, **extra), ticks=BASE_TICKS + 10000, index=11)})
        with self.assertRaisesRegex(ValueError, "off-intent-decoder-ambiguity"):
            observe(peer)
        self.assertFalse(peer.handles)

    def test_unaccessed_secondary_url_container_cannot_create_false_fallback(self):
        self.refused_latest(persisted_state={"validation_settings": {"test_url": "https://fixture.test", "secondary_url": []}})

    def test_unaccessed_custom_dns_container_cannot_create_false_fallback(self):
        self.refused_latest(persisted_state={"dns_mode": "AUTOMATIC", "custom_dns": []})

    def test_unaccessed_is_valid_container_cannot_create_false_fallback(self):
        self.refused_latest(locations=[{"auto_selectable": True, "is_valid": []}])


class NestedStatsShapeCausal(unittest.TestCase):
    def refused_false_candidate(self, key, fields):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True)),
            "recovery": entry(workspace_raw(False, persisted_state={key: json.dumps([fields])}),
                              ticks=BASE_TICKS + 10000, index=11)})
        with self.assertRaisesRegex(ValueError, "off-intent-decoder-ambiguity"):
            observe(peer)
        self.assertFalse(peer.handles)

    def test_profile_totals_nested_container_cannot_mask_older_true(self):
        self.refused_false_candidate("profile_traffic_totals_json", {"profile_key": []})

    def test_latency_history_nested_container_cannot_mask_older_true(self):
        self.refused_false_candidate("latency_history_json", {"detail": []})

    def test_connection_log_nested_container_cannot_mask_older_true(self):
        self.refused_false_candidate("connection_log_json", {"message": []})


class EffectiveRunningCausal(unittest.TestCase):
    def refused_persisted(self, value, reason):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(workspace_raw(False, persisted_state={"is_vpn_running": value}),
                              ticks=BASE_TICKS + 10000, index=11)})
        with self.assertRaisesRegex(ValueError, reason):
            observe(peer)
        self.assertFalse(peer.handles)

    def test_saved_resume_false_does_not_hide_persisted_running_true(self):
        self.refused_persisted(True, "off-intent-persisted-running-not-false")

    def test_kotlin_true_string_does_not_hide_persisted_running_true(self):
        self.refused_persisted("true", "off-intent-persisted-running-not-false")

    def test_present_null_running_flag_is_uncertainty_not_false(self):
        self.refused_persisted(None, "off-intent-decoder-ambiguity")

    def test_present_numeric_running_flag_is_uncertainty_not_false(self):
        self.refused_persisted(0, "off-intent-decoder-ambiguity")

    def test_unrecognized_running_string_is_uncertainty_not_false(self):
        self.refused_persisted("not-a-boolean", "off-intent-decoder-ambiguity")


class ReaderControls(unittest.TestCase):
    def accepted(self, peer, selected):
        owner = owner_for(peer)
        result = observe(peer, owner)
        self.assertEqual(2, result["schemaVersion"])
        self.assertEqual(selected, result["selectedCandidate"]["name"])
        self.assertIs(result["resumeConnectionOnLaunch"], False)
        self.assertIs(result["persistedIsVpnRunning"], False)
        self.assertIs(result["selectedCandidate"]["resumeConnectionOnLaunch"], False)
        self.assertIs(result["selectedCandidate"]["persistedIsVpnRunning"], False)
        self.assertIn(result["selectedCandidate"]["persistedIsVpnRunningSource"], {"boolean", "boolean-string", "missing-default"})
        self.assertEqual(WORKSPACE, result["workspace"])
        self.assertEqual([("observed-off", result)], owner.events)
        self.assertEqual([], owner.commands, "reader must never issue another OFF")
        self.assertFalse(peer.handles)
        self.assertEqual([], owner.postboot_workspace_handles)
        encoded = json.dumps(result)
        self.assertNotIn("persisted_state", encoded)
        self.assertNotIn("resume_connection_on_launch", encoded)
        self.assertNotIn("PRIVATE", encoded)
        return result

    def refused(self, peer, reason):
        owner = owner_for(peer)
        with self.assertRaisesRegex(ValueError, reason):
            observe(peer, owner)
        self.assertEqual(1, len(owner.events))
        kind, evidence = owner.events[0]
        self.assertEqual("observed-off-observation-refused", kind)
        self.assertIs(evidence["offIntentClaimed"], False)
        self.assertIs(evidence["cleanupPending"], True)
        self.assertNotIn("resumeConnectionOnLaunch", evidence)
        self.assertFalse(peer.handles)
        self.assertEqual([], owner.postboot_workspace_handles)

    def test_primary_false_and_recovery_authenticated_absent(self):
        result = self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))}), "primary")
        self.assertEqual({"name": "recovery", "state": "absent", "nativeAbsence": {"openError": 2, "reobserved": True}}, result["candidates"][1])

    def test_error_three_absence_is_reobserved_under_same_directory(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))}, absent_error=3), "primary")

    def test_newer_recovery_false_wins_older_primary_true(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True)),
            "recovery": entry(workspace_raw(False), ticks=BASE_TICKS + 10000, index=11)}), "recovery")

    def test_newer_primary_false_wins_older_recovery_true(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False), ticks=BASE_TICKS + 10000),
            "recovery": entry(workspace_raw(True), index=11)}), "primary")

    def test_missing_persisted_running_uses_documented_false_default_with_source(self):
        for raw in (workspace_raw(False, persisted_state={}), b'{"format":1,"resume_connection_on_launch":false,"locations":[]}'):
            result = self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(raw)}), "primary")
            self.assertEqual("missing-default", result["selectedCandidate"]["persistedIsVpnRunningSource"])

    def test_known_boolean_string_false_is_interpreted_and_labelled(self):
        result = self.accepted(WorkspaceReaderPeer(WORKSPACE, SID,
            {"primary": entry(workspace_raw(False, persisted_state={"is_vpn_running": "false"}))}), "primary")
        self.assertEqual("boolean-string", result["selectedCandidate"]["persistedIsVpnRunningSource"])

    def test_older_persisted_running_true_does_not_override_new_readable_false(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID,
            {"primary": entry(workspace_raw(True, persisted_state={"is_vpn_running": True})),
             "recovery": entry(workspace_raw(False), ticks=BASE_TICKS + 10000, index=11)}), "recovery")

    def test_newer_primary_true_is_not_hidden_by_old_recovery_false(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True), ticks=BASE_TICKS + 10000),
            "recovery": entry(workspace_raw(False), index=11)}), "off-intent-selected-not-explicit-false")

    def test_normal_encoded_stats_records_are_admitted(self):
        for key, fields in (("profile_traffic_totals_json", {"profile_key": "owned", "profile_name": "Owned Reboot", "rx_bytes": 4}),
                            ("latency_history_json", {"detail": "owned", "primary_total_ms": 1.25}),
                            ("connection_log_json", {"message": "owned", "created_at_epoch_millis": 3})):
            with self.subTest(key=key):
                self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True)),
                    "recovery": entry(workspace_raw(False, persisted_state={key: json.dumps([fields])}),
                                      ticks=BASE_TICKS + 10000, index=11)}), "recovery")

    def test_millisecond_tie_keeps_primary_first(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False), ticks=BASE_TICKS + 1),
            "recovery": entry(workspace_raw(True), ticks=BASE_TICKS + 9, index=11)}), "primary")

    def test_unreadable_newest_recovery_falls_back_to_readable_primary(self):
        for raw, reason in ((b"\xff", "invalid-utf8"), (b"null", "workspace-root-not-object"),
                            (workspace_raw(True, format=2), "unsupported-format")):
            with self.subTest(reason=reason):
                result = self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
                    "recovery": entry(raw, ticks=BASE_TICKS + 10000, index=11)}), "primary")
                self.assertEqual(("unreadable", reason), (result["candidates"][1]["state"], result["candidates"][1]["readabilityReason"]))

    def test_unreadable_newest_primary_uses_readable_recovery(self):
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(b"null", ticks=BASE_TICKS + 10000),
            "recovery": entry(workspace_raw(False), index=11)}), "recovery")

    def test_syntax_or_container_uncertainty_never_infers_fallback(self):
        for raw in (b"not-json", b"{bad", workspace_raw(True, persisted_state=[])):
            with self.subTest(raw_kind="malformed-synthetic-input"):
                self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
                    "recovery": entry(raw, ticks=BASE_TICKS + 10000, index=11)}), "off-intent-decoder-ambiguity")

    def test_malformed_inner_stats_string_conservatively_refuses(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True)),
            "recovery": entry(workspace_raw(False, persisted_state={"connection_log_json": "not-json"}),
                              ticks=BASE_TICKS + 10000, index=11)}), "off-intent-decoder-ambiguity")

    def test_supported_extreme_primitive_values_do_not_invent_unreadability(self):
        persisted = {"home_ssh_route": {"port": -2147483648, "relay_port": 65536, "credential_version": 9223372036854775807},
            "validation_settings": {"batch_size": -2147483648, "subscription_refresh_concurrency": 2147483647,
                                    "retry_count": -1, "active_verification_window_size": 0, "test_url": "bad-url"},
            "subscription_refresh_custom_hours": -1}
        self.accepted(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(True)),
            "recovery": entry(workspace_raw(False, persisted_state=persisted), ticks=BASE_TICKS + 10000, index=11)}), "recovery")

    def test_ambiguous_duplicate_keys_do_not_infer_an_older_fallback(self):
        duplicate = b'{"format":1,"resume_connection_on_launch":false,"resume_connection_on_launch":true}'
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(duplicate, ticks=BASE_TICKS + 10000, index=11)}), "off-intent-decoder-ambiguity")

    def test_ambiguous_bom_does_not_infer_an_older_fallback(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(b"\xef\xbb\xbf" + workspace_raw(False), ticks=BASE_TICKS + 10000, index=11)}), "off-intent-decoder-ambiguity")

    def test_numeric_decoder_limit_is_ambiguity_not_fallback(self):
        raw = b'{"format":1,"ignored":' + b"1" * 5000 + b',"resume_connection_on_launch":true}'
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(raw, ticks=BASE_TICKS + 10000, index=11)}), "off-intent-decoder-ambiguity")

    def test_reported_native_size_over_bound_refuses_before_read(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        original = peer.identity
        def oversized(handle, directory=False):
            value = original(handle, directory=directory)
            if not directory:
                value["sizeBytes"] = 64 * 1024 * 1024 + 1
            return value
        peer.identity = oversized
        self.refused(peer, "off-intent-workspace-bound")
        self.assertFalse(any(row[0] == "read" for row in peer.history))

    def test_missing_native_modified_time_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        original = peer.identity
        def missing_time(handle, directory=False):
            value = original(handle, directory=directory)
            if not directory:
                value.pop("lastWriteFileTime")
            return value
        peer.identity = missing_time
        self.refused(peer, "off-intent-native-modified-time")

    def test_access_denied_and_sharing_violation_are_not_absence(self):
        for error in (5, 32, 123):
            with self.subTest(error=error):
                peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
                peer.open_errors["recovery"] = error
                self.refused(peer, "off-intent-native-open-unavailable")

    def test_no_candidate_cannot_claim_a_default_false(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID), "off-intent-no-readable-candidate")

    def test_no_readable_candidate_cannot_claim_false(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(b"null"),
            "recovery": entry(workspace_raw(False, format=2), index=11)}), "off-intent-no-readable-candidate")

    def test_new_recovery_after_initial_absence_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        def publish(world, role, count):
            if role == "recovery" and count == 2:
                world.files["recovery"] = entry(workspace_raw(True), ticks=BASE_TICKS + 10000, index=12)
        peer.on_open = publish
        self.refused(peer, "off-intent-candidate-name-changed")

    def test_disappeared_candidate_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        peer.on_open = lambda world, role, count: world.files.update(primary=None) if role == "primary" and count == 2 else None
        self.refused(peer, "off-intent-candidate-name-changed")

    def test_held_file_mtime_changed_during_read_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        peer.on_read = lambda world, role, handle: world.handles[handle][1].update(lastWriteFileTime=str(BASE_TICKS + 1))
        self.refused(peer, "off-intent-held-file-changed")

    def test_content_change_with_same_metadata_is_caught_by_second_hash(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        def change(world, role, count):
            if role == "primary" and count == 2:
                raw = world.files["primary"]["raw"]
                world.files["primary"]["raw"] = raw.replace(b'"format":1', b'"format":2')
        peer.on_open = change
        self.refused(peer, "off-intent-candidate-name-changed")

    def test_workspace_directory_name_replaced_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        peer.on_open = lambda world, role, count: setattr(world, "directory_identity", {"volumeSerial": 1, "fileIndex": 999, "attributes": 16}) if role == "directory" and count == 2 else None
        self.refused(peer, "off-intent-workspace-name-changed")

    def test_foreign_directory_owner_refuses(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID + "1", {"primary": entry(workspace_raw(False))})
        self.refused(peer, "off-intent-workspace-owner")

    def test_string_false_is_not_an_explicit_boolean_off_record(self):
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw("false"))}), "off-intent-selected-not-explicit-false")

    def test_legacy_missing_resume_does_not_claim_an_explicit_boolean_record(self):
        raw = b'{"format":1,"persisted_state":{"is_vpn_running":false},"locations":[]}'
        self.refused(WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(raw)}), "off-intent-selected-not-explicit-false")

    def test_native_read_failure_never_falls_back(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False)),
            "recovery": entry(workspace_raw(False), ticks=BASE_TICKS + 10000, index=11)})
        def failed_read(world, role, handle):
            if role == "recovery":
                raise ValueError("held-file-read")
        peer.on_read = failed_read
        self.refused(peer, "held-file-read")

    def test_close_unknown_parks_and_retains_original_handle(self):
        peer = WorkspaceReaderPeer(WORKSPACE, SID, {"primary": entry(workspace_raw(False))})
        peer.on_open = lambda world, role, count: world.fail_close.add(world.next_handle + 1) if role == "primary" and count == 1 else None
        owner = owner_for(peer)
        with self.assertRaisesRegex(Parked, "off-intent-observer-close-unknown-no-replay"):
            observe(peer, owner)
        self.assertEqual([], owner.events)
        self.assertEqual(set(peer.handles), set(owner.postboot_workspace_handles))
        self.assertEqual(1, len(peer.handles))


class CausalReaderBeforeimageProofTests(unittest.TestCase):
    def test_each_actual_original_reader_is_red_on_its_same_oracle(self):
        root=Path(__file__).resolve().parents[2]
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=str(root))
        for mode,count in [('before',2),('shape-before',3),('stats-before',3),('flag-before',5)]:
            with self.subTest(mode=mode):
                result=subprocess.run([sys.executable,'-B',str(Path(__file__)),'--implementation',mode],
                    cwd=root,env=env,capture_output=True,text=True,timeout=30)
                self.assertEqual(1,result.returncode,result.stdout+result.stderr)
                self.assertIn('Ran '+str(count)+' tests',result.stderr)
                self.assertIn('FAILED (failures='+str(count)+')',result.stderr)
                self.assertNotIn('ERROR:',result.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--implementation", choices=("before", "shape-before", "stats-before", "flag-before", "fixed"), default="fixed")
    parser.add_argument("--module-file", type=Path, help="Actual inlined postboot runtime for fixed GREEN; no decision functions replaced")
    args = parser.parse_args()
    USE_BEFORE = args.implementation == "before"
    if args.module_file is not None:
        if args.implementation != "fixed":
            parser.error("--module-file is only valid for fixed GREEN")
        spec = importlib.util.spec_from_file_location("actual_inlined_postboot", args.module_file)
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
    if args.implementation in {"shape-before", "stats-before", "flag-before"}:
        leaf = {"shape-before": "reader-shape.before.source", "stats-before": "stats-shape.before.source",
                "flag-before": "effective-off.before.source"}[args.implementation]
        path = HERE / "before" / leaf
        spec = importlib.util.spec_from_file_location("actual_projection_before", path, loader=SourceFileLoader("actual_projection_before", str(path)))
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        selected_tests = {"shape-before": ConditionalShapeCausal, "stats-before": NestedStatsShapeCausal,
                          "flag-before": EffectiveRunningCausal}[args.implementation]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(selected_tests)
    else:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CausalBeforeRed)
    if args.implementation == "fixed":
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(ConditionalShapeCausal))
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(NestedStatsShapeCausal))
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(EffectiveRunningCausal))
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(ReaderControls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
