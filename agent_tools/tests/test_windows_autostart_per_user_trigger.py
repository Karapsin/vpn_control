"""Static coverage correction: execute the actual pure autostart consumer.

Synthetic schema-v4 snapshots model the actual collector's SID/account records.
No native APIs, scheduler, SourceSession, source guard, transport or power calls.
The complete preserved consumer proves the same counterexample for causal RED.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest import mock
from agent_tools import windows_autostart_reboot as auto

SID = "S-1-5-21-1-2-3-1000"
OTHER = "S-1-5-21-1-2-3-1001"
ACCOUNT = "FIXTURE\\ordinary"
GUI = r"C:\owned\vpn-control.exe"
WORKSPACE = r"C:\owned\workspace"
DACL = "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + SID + ")"
BEFORE = Path(__file__).parent / "fixtures/windows_autostart_per_user_trigger/reboot.before.source"
BEFORE_SHA256 = "05437bfb640a047bf31d26934d0217af2f52185fea7d438221b64876bde470eb"


def task(run_level="LeastPrivilege", trigger=SID, principal=SID, accounts=None):
    level = "" if run_level is None else "<RunLevel>" + run_level + "</RunLevel>"
    user = "" if trigger == "" else "<UserId>" + trigger + "</UserId>"
    # The actual collector accepts an omitted Enabled as the schema default true.
    xml = ('<Task xmlns="' + auto.NS + '"><Principals><Principal id="Author"><UserId>' + principal +
           '</UserId><LogonType>InteractiveToken</LogonType>' + level + '</Principal></Principals>' +
           '<Triggers><LogonTrigger>' + user + '</LogonTrigger></Triggers><Actions Context="Author"><Exec>' +
           '<Command>' + GUI + '</Command><Arguments>--autostart --state-dir "' + WORKSPACE +
           '"</Arguments></Exec></Actions></Task>')
    return {"state": "present", "path": "\\VPN Control", "xml": xml, "sddl": DACL,
            "enabled": True, "grantedAccess": 0x1F01FF, "accounts": [] if accounts is None else accounts,
            "lastRunFileTimeUtc": "134368653065000000", "lastTaskResult": 0,
            "schedulerState": 3, "runningInstances": []}


def snapshot(value):
    # Fields match exact-autostart-read-only-v4; all identities are synthetic.
    return {"schemaVersion": 4, "collector": "exact-autostart-read-only-v4", "sid": SID, "elevated": 0,
            "sessionId": 2, "pid": 100, "creationFileTime": "134368653065000001", "inJob": True,
            "bootIdentifier": "11111111-2222-4333-8444-555555555555",
            "machineGuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "task": value,
            "run": {"state": "absent", "keyState": "absent"}}


class PerUserTriggerTests(unittest.TestCase):
    def owned(self, value):
        return auto.ownership(snapshot(value), GUI, WORKSPACE, SID)

    def test_limited_any_user_trigger_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "limited-task-requires-per-user-logon-trigger"):
            self.owned(task(trigger=""))

    def test_omitted_limited_run_level_still_requires_this_users_trigger(self):
        with self.assertRaisesRegex(AssertionError, "limited-task-requires-per-user-logon-trigger"):
            self.owned(task(run_level=None, trigger=""))

    def test_migration_must_narrow_the_legacy_any_user_trigger(self):
        with self.assertRaisesRegex(AssertionError, "migration-preserves-action-trigger-principal"):
            auto.require_migration_preserves(task("HighestAvailable", ""), task(trigger=""))

    def test_preserved_actual_consumer_accepts_the_counterexample(self):
        raw = BEFORE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), BEFORE_SHA256)
        spec = importlib.util.spec_from_loader("preserved_per_user_autostart", loader=None)
        old = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(BEFORE), "exec"), old.__dict__)
        self.assertEqual(old.ownership(snapshot(task(trigger="")), GUI, WORKSPACE, SID), "limited")
        self.assertIsNone(old.require_migration_preserves(task("HighestAvailable", ""), task(trigger="")))

    def test_legacy_highest_any_user_pre_fixture_remains_owned(self):
        self.assertEqual(self.owned(task("HighestAvailable", "")), "highest")

    def test_limited_and_omitted_default_accept_exact_ordinary_sid(self):
        for level in ("LeastPrivilege", None, ""):
            with self.subTest(level=level):
                self.assertEqual(self.owned(task(level)), "limited")

    def test_actual_collector_resolved_account_aliases_are_normalized(self):
        for principal, trigger in ((SID, ACCOUNT), (ACCOUNT, SID), (ACCOUNT, ACCOUNT)):
            with self.subTest(principal=principal, trigger=trigger):
                after = task(trigger=trigger, principal=principal, accounts=[{"name": ACCOUNT, "sid": SID}])
                self.assertEqual(self.owned(after), "limited")
                self.assertIsNone(auto.require_migration_preserves(task("HighestAvailable", ""), after))

    def test_unknown_foreign_missing_extra_and_malformed_alias_records_refuse(self):
        controls = ([{"name": ACCOUNT, "sid": None}], [{"name": ACCOUNT, "sid": OTHER}], [],
                    [{"name": ACCOUNT.lower(), "sid": SID}], [{"name": ACCOUNT, "sid": "not-a-sid"}],
                    [{"name": ACCOUNT, "sid": SID, "extra": True}],
                    [{"name": ACCOUNT, "sid": SID}, {"name": "EXTRA\\user", "sid": SID}],
                    [{"name": ACCOUNT, "sid": SID}, {"name": ACCOUNT, "sid": SID}])
        for accounts in controls:
            with self.subTest(accounts=accounts), self.assertRaises(AssertionError):
                self.owned(task(trigger=ACCOUNT, accounts=accounts))

    def test_migration_preserves_exact_action_principal_and_context(self):
        before = task("HighestAvailable", "")
        self.assertIsNone(auto.require_migration_preserves(before, task()))
        mutations = {"command": (GUI, r"C:\other\vpn-control.exe"),
                     "arguments": ('--autostart --state-dir "' + WORKSPACE + '"', '--autostart'),
                     "principal": ('<UserId>' + SID + '</UserId>', '<UserId>' + OTHER + '</UserId>'),
                     "logonType": ('InteractiveToken', 'Password'),
                     "context": ('Context="Author"', 'Context="Other"')}
        for label, (old, new) in mutations.items():
            with self.subTest(label=label), self.assertRaises(AssertionError):
                after = task(); after["xml"] = after["xml"].replace(old, new, 1)
                auto.require_migration_preserves(before, after)

    def test_foreign_trigger_is_refused_for_limited_and_legacy(self):
        for level in ("HighestAvailable", "LeastPrivilege", None):
            with self.subTest(level=level), self.assertRaises(AssertionError):
                self.owned(task(level, OTHER))

    def test_duplicate_disabled_or_non_logon_trigger_is_refused(self):
        base = task()
        for xml in (base["xml"].replace('</Triggers>', '<LogonTrigger /></Triggers>'),
                    base["xml"].replace('<LogonTrigger>', '<LogonTrigger><Enabled>false</Enabled>'),
                    base["xml"].replace('LogonTrigger', 'BootTrigger')):
            with self.subTest(xml=xml), self.assertRaises(AssertionError):
                value = copy.deepcopy(base); value["xml"] = xml; self.owned(value)

    def test_actual_toggle_preserves_entire_task_dacl(self):
        before = snapshot(task("HighestAvailable", "")); before["qualifiedOwnership"] = "highest"
        for changed in (False, True):
            after = snapshot(task()); after["qualifiedOwnership"] = "limited"
            if changed: after["task"]["sddl"] += '(A;;FR;;;WD)'
            owner = mock.Mock()
            with self.subTest(changed=changed), mock.patch.object(auto, "collect", side_effect=[before, after]), \
                    mock.patch.object(auto, "public", return_value={"configurationRevision": 1}):
                if changed:
                    with self.assertRaisesRegex(AssertionError, "migration-preserves-entire-task-dacl"):
                        auto.toggle(owner, {}, {}, True)
                else:
                    self.assertEqual(auto.toggle(owner, {}, {}, True), after)


if __name__ == "__main__":
    unittest.main()
