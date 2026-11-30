"""Finite Windows autostart stages; no import-time/native effects.

Uses an already admitted ordinary Owner. Nothing here reboots: readiness-reboot is
the only reboot submitter, between a preboot and a postboot operation. No
fabricated observation closes a case.
"""
from __future__ import annotations

import hashlib
import json
import ntpath
from pathlib import Path
import re
import uuid
import xml.etree.ElementTree as ET

NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
TASK = "\\VPN Control"
SCENARIOS = {"reconnect", "explicit-off", "autostart-migration"}


def require(value, reason):
    if not value:
        raise AssertionError(reason)


def wire(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def uuid_value(value):
    require(type(value) is str and str(uuid.UUID(value)) == value, "canonical-uuid")
    return value


def path_value(value):
    require(type(value) is str and ntpath.isabs(value) and not value.startswith("\\\\")
            and not any(c in value for c in '\x00\r\n"'), "local-exact-windows-path")
    return value


def command(gui, workspace):
    return f'"{path_value(gui)}" --autostart --state-dir "{path_value(workspace)}"'


def task_fields(xml):
    require(type(xml) is str and 0 < len(xml.encode()) <= 131072
            and "<!DOCTYPE" not in xml.upper() and "<!ENTITY" not in xml.upper(), "bounded-task-xml")
    root = ET.fromstring(xml)
    require(root.tag == "{" + NS + "}Task", "task-namespace")
    def children(name):
        return root.findall("t:" + name + "/*", {"t": NS})
    principals, actions, triggers = (children(name) for name in ("Principals", "Actions", "Triggers"))
    require(len(principals) == len(actions) == len(triggers) == 1
            and principals[0].tag == "{" + NS + "}Principal"
            and actions[0].tag == "{" + NS + "}Exec"
            and triggers[0].tag == "{" + NS + "}LogonTrigger", "one-exact-task-action-trigger")
    def text(node, field):
        elements = node.findall("t:" + field, {"t": NS})
        require(len(elements) <= 1, "duplicate-task-field")
        return "" if not elements else (elements[0].text or "")
    def enabled(node):
        # Task Scheduler omits Enabled when it is true, the schema default (native df48b890: a bare <LogonTrigger />),
        # so an absent element reads as "true"; a present one keeps its own text.
        elements = node.findall("t:Enabled", {"t": NS})
        require(len(elements) <= 1, "duplicate-task-field")
        return "true" if not elements else (elements[0].text or "")
    principal, action, trigger = principals[0], actions[0], triggers[0]
    return {"principalUser": text(principal, "UserId"), "logonType": text(principal, "LogonType"),
        "runLevel": text(principal, "RunLevel"), "command": text(action, "Command"),
        "arguments": text(action, "Arguments"), "workingDirectory": text(action, "WorkingDirectory"),
        "triggerUser": text(trigger, "UserId"), "triggerEnabled": enabled(trigger),
        "actionsContext": root.find("t:Actions", {"t": NS}).get("Context", ""),
        "principalId": principal.get("id", "")}


# A UserId in SID form, as the snapshot's Get-TaskAccounts tells it from an account name (case-sensitive both).
# FILE_GENERIC_READ | FILE_GENERIC_WRITE in the file mapping Task Scheduler applies to a task's descriptor: what the
# product's own schtasks /Query /XML and its /Create /XML /F re-registration need of the task, as the ordinary token.
CHANGE_ACCESS = 0x12019F
SID_FORM = re.compile(r"S-1-[0-9]+(?:-[0-9]+)+\Z")
USER_FIELDS = ("principalUser", "triggerUser")


def identity_fields(task):
    """task_fields with each user as the SID it names on the guest.

    Task Scheduler keeps a principal's SID but stored a logon trigger registered with that SID as an account name
    (native 7ca6638a: DESKTOP-4MOOMEI\\fixtureuser). The snapshot looked up each such name on the guest, as the ordinary
    user, and recorded it with its SID. A name counts only as that SID; one the guest left unmapped, or a recorded set
    other than exactly the task's names, refuses. An empty trigger user (any user) stays empty.
    """
    fields = task_fields(task["xml"])
    rows = task["accounts"]
    require(type(rows) is list and len(rows) <= 8 and all(
        type(row) is dict and set(row) == {"name", "sid"} and type(row["name"]) is str and 0 < len(row["name"]) <= 512
        and (row["sid"] is None or (type(row["sid"]) is str and SID_FORM.match(row["sid"]))) for row in rows)
        and len({row["name"] for row in rows}) == len(rows), "bounded-task-account-resolution")
    resolved = {row["name"]: row["sid"] for row in rows}
    names = {fields[key] for key in USER_FIELDS if fields[key] and not SID_FORM.match(fields[key])}
    require(set(resolved) == names, "task-accounts-not-the-task-names")
    require(all(resolved[name] is not None for name in names), "task-account-unresolved-on-guest")
    for key in USER_FIELDS:
        fields[key] = resolved.get(fields[key], fields[key])
    return fields


def require_migration_preserves(before_task, after_task):
    """The product's migration changes RunLevel, and may narrow an any-user logon trigger to the run-as user's own SID.

    DESKTOP-003: the product's task is per-user. An unelevated token may not register a logon trigger for any user, so
    the product re-registers the legacy task with its trigger for the principal's own SID, which Task Scheduler may
    write back as the account name. Exactly that narrowing is accepted; a trigger for anyone else, a widened trigger,
    and every other difference in action, trigger or principal still refuse.
    """
    # A user written as a name on one side and a SID on the other is the same user.
    before_fields, after_fields = identity_fields(before_task), identity_fields(after_task)
    require(SID_FORM.match(after_fields["principalUser"])
            and after_fields["triggerUser"] == after_fields["principalUser"],
            "migration-preserves-action-trigger-principal")
    before_fields["runLevel"] = after_fields["runLevel"]
    run_as = before_fields["principalUser"]
    if before_fields["triggerUser"] == "" and SID_FORM.match(run_as) and after_fields["triggerUser"] == run_as:
        before_fields["triggerUser"] = run_as
    require(before_fields == after_fields, "migration-preserves-action-trigger-principal")


def ownership(snapshot, gui, workspace, sid):
    require(snapshot["schemaVersion"] == 4 and snapshot["collector"] == "exact-autostart-read-only-v4"
            and snapshot["sid"] == sid and snapshot["elevated"] == 0, "ordinary-native-snapshot")
    task, run = snapshot["task"], snapshot["run"]
    require(run["state"] in {"present", "absent"}, "legacy-run-known-state")
    if run["state"] == "present":
        require(run["kind"] == "String" and run["value"].casefold() == command(gui, workspace).casefold(),
                "foreign-run-value-refused")
    require(task["state"] in {"present", "absent"}, "task-known-state")
    if task["state"] == "absent":
        return "absent"
    require(task["path"] == TASK and task["enabled"] is True and type(task["sddl"]) is str
            and 0 < len(task["sddl"]) <= 32768 and type(task["grantedAccess"]) is int
            and 0 <= task["grantedAccess"] <= 0xFFFFFFFF, "enabled-exact-task-security")
    fields = identity_fields(task)
    require(fields["principalUser"] == sid and fields["logonType"] == "InteractiveToken"
            and ntpath.normcase(fields["command"]) == ntpath.normcase(path_value(gui))
            and fields["arguments"] == f'--autostart --state-dir "{path_value(workspace)}"'
            and fields["workingDirectory"] == "" and fields["triggerUser"] in {"", sid}
            and fields["triggerEnabled"] == "true"
            and fields["actionsContext"] == fields["principalId"] != "", "exact-owned-startup-task")
    # Exported XML omits RunLevel for the limited default; only HighestAvailable elevates.
    require(fields["runLevel"] in {"", "LeastPrivilege", "HighestAvailable"}, "task-run-level")
    require(fields["runLevel"] == "HighestAvailable" or fields["triggerUser"] == sid,
            "limited-task-requires-per-user-logon-trigger")
    return "highest" if fields["runLevel"] == "HighestAvailable" else "limited"


def public(owner, state, *arguments):
    owner.guard()
    output = owner.invoke(state["workspace"], "--json", "--controller-id", state["identity"], *arguments)
    require(output.returncode == 0 and output.stderr == "" and len(output.stdout.encode()) <= 1024 * 1024,
            "public-original-terminal-envelope-bound")
    value = json.loads(output.stdout)
    require(type(value) is dict and value["schemaVersion"] == 1 and value["code"] == "OK"
            and value["final"] is True and value["controllerId"] == state["identity"], "public-final-same-controller")
    owner.guard()
    return value


def held_path(owner, path):
    require(type(path) is str and str(Path(path)).casefold() in owner.by_path, "required-held-source-path")
    owner.by_path[str(Path(path)).casefold()].current()
    return path


def collect(owner, inputs):
    require(type(inputs) is dict and set(inputs) == {"schemaVersion", "snapshotScriptPath", "powerShellPath",
        "migrationScriptPath", "startScriptPath", "guiPath", "workspace"} and inputs["schemaVersion"] == 1
        and all(value is not None for value in inputs.values()), "autostart-inputs-unbound")
    require(inputs["workspace"] == owner.request["workspace"], "same-admitted-workspace")
    for key in ("snapshotScriptPath", "powerShellPath", "migrationScriptPath", "startScriptPath", "guiPath"):
        held_path(owner, inputs[key])
    owner.guard()
    child = owner.child("autostart-read-only", [inputs["powerShellPath"], "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-File", inputs["snapshotScriptPath"]])
    output = child.completed()
    require(output.returncode == 0 and output.stderr == "" and len(output.stdout.encode()) <= 262144,
            "snapshot-original-terminal-full-eof")
    value = json.loads(output.stdout)
    context = owner.request["context"]
    require(value["machineGuid"].casefold() == context["machineGuid"].casefold()
            and value["bootIdentifier"] == owner.native.boot_identifier() == context["bootIdentifier"]
            and value["sessionId"] == context["ordinarySessionId"]
            and value["pid"] == child.pid and str(value["creationFileTime"]) == str(child.birth),
            "snapshot-current-native-child-boot-token")
    value["qualifiedOwnership"] = ownership(value, inputs["guiPath"], inputs["workspace"], context["ordinarySid"])
    owner.guard()
    owner.event("autostart-native-snapshot", {"child": child.ordinal, "stdoutSha256": sha(output.stdout.encode()),
        "snapshot": value, "readOnly": True})
    return value


def toggle(owner, state, inputs, enabled):
    require(type(enabled) is bool, "finite-autostart-toggle")
    before = collect(owner, inputs)
    initial = public(owner, state, "status")
    owner.event("autostart-public-toggle-intent", {"enabled": enabled, "before": before, "replayAllowed": False})
    public(owner, state, "--if-revision", str(initial["configurationRevision"]), "settings", "set", "autostart",
           str(enabled).lower())
    after = collect(owner, inputs)
    require(after["qualifiedOwnership"] == ("limited" if enabled else "absent") and after["run"]["state"] == "absent"
            and before["machineGuid"] == after["machineGuid"] and before["bootIdentifier"] == after["bootIdentifier"],
            "actual-public-toggle-registration")
    if enabled and before["qualifiedOwnership"] == "highest":
        # SDDL names every trustee by SID, so the DACL compares as text.
        require(after["task"]["sddl"] == before["task"]["sddl"], "migration-preserves-entire-task-dacl")
        require_migration_preserves(before["task"], after["task"])
    owner.event("autostart-public-toggle-observed", {"before": before, "after": after})
    return after


def migration(owner, state, inputs):
    """The product's ordinary migration of the owned legacy HighestAvailable task.

    The pre-migration product registered that task from an elevated process, which an unelevated ordinary token may
    not do (native 5594b6f5, E_ACCESSDENIED). The SYSTEM run planted it for this ordinary user before this owner
    started, so the first observation must already be that task, and nothing public ran before it: a planting that
    fails ends the row before any autostart change of the product's.
    """
    before = collect(owner, inputs)
    require(before["qualifiedOwnership"] == "highest" and before["run"]["state"] == "absent",
            "legacy-highest-fixture-planted-before-owner")
    # The planted task is schtasks /SC ONLOGON's: a trigger for any user, enabled. Task Scheduler writes an enabled
    # trigger without Enabled (df48b890), which task_fields reads as true. A named user (7ca6638a) or an explicit
    # Enabled other than true ends the row here, before any autostart change of the product's.
    legacy = task_fields(before["task"]["xml"])
    require(legacy["triggerUser"] == "" and legacy["triggerEnabled"] == "true", "legacy-fixture-any-user-enabled-logon-trigger")
    # A creator-owned legacy task grants its creator full access. The guest's AccessCheck for the ordinary token must
    # show it may read and change the task, or the product's public migration would be denied after the toggle intent,
    # which holds the clone (7ca6638a's SYSTEM-authored default gave the ordinary user FR only).
    require(before["task"]["grantedAccess"] & CHANGE_ACCESS == CHANGE_ACCESS, "legacy-fixture-ordinary-cannot-change-task")
    owner.event("autostart-legacy-fixture-observed", {"before": before})
    # A read must leave the actual high task unchanged before explicit mutation.
    public(owner, state, "settings", "show")
    unchanged = collect(owner, inputs)
    require(unchanged["task"] == before["task"] and unchanged["run"] == before["run"],
            "ordinary-query-must-not-migrate-startup-task")
    after = toggle(owner, state, inputs, True)
    return {"before": before, "after": after, "acceptanceComplete": False}


def enable_from_absent(owner, state, inputs):
    """The plain public enable: no task before, an exact LeastPrivilege task after."""
    before = collect(owner, inputs)
    require(before["qualifiedOwnership"] == "absent" and before["run"]["state"] == "absent",
            "plain-enable-requires-exact-absence")
    return toggle(owner, state, inputs, True)


def closing_off(owner, state, inputs):
    """Public disable as the last autostart step: the task names this workspace and
    must not outlive it, or the next reboot scenario on this clone meets it first."""
    after = toggle(owner, state, inputs, False)
    owner.event("autostart-closing-off-observed", {"after": after})
    return after


def location_name(owner, state, status):
    """Location IDs are salted per owner, so a reboot compares the active name."""
    active = status["data"].get("activeLocationId")
    if active is None:
        return None
    listed = public(owner, state, "locations", "list")
    names = [row.get("name") for row in listed["data"]["locations"] if row.get("id") == active]
    require(len(names) == 1 and type(names[0]) is str and names[0], "one-named-active-location")
    return names[0]


def selected_configuration(owner, state, status):
    """One public controller/revision; compare uniquely matched names across boots."""
    identity, revision = state['identity'], status.get('configurationRevision')
    require(status.get('code') == 'OK' and status.get('final') is True
            and status.get('controllerId') == identity and type(revision) is int and revision >= 0,
            'off-selected-status-envelope')
    data, selected = status['data'], status['data'].get('selectedLocationId')
    require(type(selected) is str and 0 < len(selected) <= 512
            and data.get('configuredMode') in {'vpn', 'proxy-only'}, 'off-selected-configuration-present')
    listed, closing = public(owner, state, 'locations', 'list'), public(owner, state, 'status')
    require(all(value.get('controllerId') == identity and value.get('configurationRevision') == revision
                and type(value.get('configurationRevision')) is int for value in (listed, closing))
            and closing['data'].get('selectedLocationId') == selected
            and closing['data'].get('configuredMode') == data['configuredMode']
            and closing['data'].get('runtimeRunning') is False
            and closing.get('restartRequired') is False
            and all(key in closing['data'] and closing['data'][key] is None for key in
                    ('runtimeId', 'runtimeStartedAt', 'activeLocationId', 'activeMode')),
            'off-selected-same-controller-revision')
    rows = listed['data'].get('locations')
    require(type(rows) is list and len(rows) <= 4096 and all(type(row) is dict for row in rows), 'off-selected-list-shape')
    matched = [row for row in rows if row.get('id') == selected]
    require(len(matched) == 1 and type(matched[0].get('name')) is str
            and 0 < len(matched[0]['name']) <= 512, 'off-selected-unique-id-name')
    return {'schemaVersion': 1, 'controllerId': identity, 'configurationRevision': revision,
            'selectedLocationId': selected, 'selectedLocationName': matched[0]['name'], 'configuredMode': data['configuredMode']}


def require_off_configuration(value, status, workspace):
    require(type(value) is dict and set(value) == {'schemaVersion', 'controllerId', 'configurationRevision',
            'selectedLocationId', 'selectedLocationName', 'configuredMode', 'resumeConnectionOnLaunch', 'persistedIntent'}
            and type(value['schemaVersion']) is int and value['schemaVersion'] == 1, 'explicit-off-configuration-schema')
    intent = value['persistedIntent']
    require(value['controllerId'] == status['controllerId'] and type(value['configurationRevision']) is int
            and type(status.get('configurationRevision')) is int
            and value['configurationRevision'] == status.get('configurationRevision')
            and type(value['selectedLocationId']) is str and value['selectedLocationId']
            and value['selectedLocationId'] == status['data'].get('selectedLocationId')
            and type(value['selectedLocationName']) is str and 0 < len(value['selectedLocationName']) <= 512
            and value['configuredMode'] == status['data'].get('configuredMode') == 'proxy-only'
            and value['resumeConnectionOnLaunch'] is False and type(intent) is dict
            and type(intent.get('schemaVersion')) is int and intent['schemaVersion'] == 2 and intent.get('workspace') == str(workspace)
            and intent.get('resumeConnectionOnLaunch') is False
            and intent.get('persistedIsVpnRunning') is False, 'explicit-off-selected-mode-and-persisted-intent')
    selected = intent.get('selectedCandidate')
    require(type(selected) is dict and selected.get('name') in {'primary', 'recovery'}
            and selected.get('resumeConnectionOnLaunch') is False
            and selected.get('persistedIsVpnRunning') is False
            and selected.get('persistedIsVpnRunningSource') in {'boolean', 'boolean-string', 'missing-default'}
            and type(selected.get('nativeIdentity')) is dict and selected['nativeIdentity']
            and type(selected.get('sha256')) is str and re.fullmatch('[0-9a-f]{64}', selected['sha256']) is not None
            and type(selected.get('sizeBytes')) is int and 0 <= selected['sizeBytes'] <= 64 * 1024 * 1024,
            'explicit-off-selected-persisted-source')
    require(status['data']['runtimeRunning'] is False and status.get('restartRequired') is False
            and all(key in status['data'] and status['data'][key] is None for key in ('runtimeId', 'runtimeStartedAt', 'activeLocationId', 'activeMode')),
            'explicit-off-no-active-runtime')
    return value


def product_rows(actors):
    """The declared product generations a reboot may find running: exact facts only.

    A GUI or controller launcher that did not relaunch is its own JVM, so only a relaunched one adds its
    guiLauncher or controllerLauncher row. Always gui and controller, runtime only for reconnect: 2 to 5 rows,
    reconnect 3 to 5, explicit-off and autostart-migration 2 to 4.
    """
    rows = []
    for role in ("guiLauncher", "gui", "controllerLauncher", "controller", "runtime"):
        actor = actors.get(role)
        if actor is None:
            continue
        rows.append({"role": role, "pid": actor["pid"], "parentPid": actor["parentPid"],
                     "creationFileTime": str(actor["creationFileTime"]), "image": actor["image"],
                     "sha256": actor["sha256"], "sid": actor["sid"], "sessionId": actor["sessionId"]})
    require(len({row["pid"] for row in rows}) == len(rows) and {"gui", "controller"} <= {row["role"] for row in rows}
            and 2 <= len(rows) <= 5, "declared-product-tree-shape")
    return rows


def prepare_reboot_checkpoint(owner, inputs, scenario, status, actors, location, off_configuration=None):
    """After the product's own autostart start: what the new boot is compared with.

    The running app is no child of this owner; its exact generations are declared so
    the reviewed idle allowance can let readiness-reboot through with it running.
    """
    require(scenario in SCENARIOS, "finite-reboot-scenario")
    require(not hasattr(owner, "autostart_reboot_checkpoint"), "one-original-reboot-checkpoint")
    owner.autostart_reboot_checkpoint = None
    snapshot = collect(owner, inputs)
    require(snapshot["qualifiedOwnership"] == "limited" and snapshot["run"]["state"] == "absent",
            "limited-ordinary-autostart-before-reboot")
    running = scenario == "reconnect"
    require(status["code"] == "OK" and status["final"] is True and status["data"]["runtimeRunning"] is running,
            "actual-preboot-runtime-state")
    require((location is not None) is running, "named-active-location-only-when-connected")
    context = owner.request["context"]
    checkpoint = {"schemaVersion": 3, "kind": "owned-reboot-checkpoint", "operationId": owner.operation,
        "scenario": scenario, "machineGuid": snapshot["machineGuid"], "oldBootIdentifier": context["bootIdentifier"],
        "oldBootFileTimeUtc": context["bootFileTimeUtc"], "ordinarySid": context["ordinarySid"],
        "oldSessionId": context["ordinarySessionId"], "deploymentId": context["deploymentId"],
        "workspace": inputs["workspace"], "guiPath": inputs["guiPath"], "oldControllerId": status["controllerId"],
        "activeLocationName": location, "activeMode": status["data"].get("activeMode"), "task": snapshot["task"],
        "status": status, "declaredProduct": product_rows(actors), "replayAllowed": False}
    if scenario == "explicit-off":
        require_off_configuration(off_configuration, status, inputs["workspace"])
        require(off_configuration["selectedLocationName"] == "Owned Reboot", "preboot-owned-off-selection")
        checkpoint.update(schemaVersion=4, offConfiguration=off_configuration)
    else:
        require(off_configuration is None, "off-configuration-only-for-explicit-off")
    owner.autostart_reboot_checkpoint = checkpoint
    owner.event("reboot-checkpoint", checkpoint)
    return checkpoint


def qualify_new_boot(checkpoint, new_snapshot, new_owner, new_status, gui_actor, new_location, new_off_configuration=None):
    """Pure finite join; actual native owners/actors are collected outside this join.

    This returns an observation join, never complete native acceptance. It cannot
    certify input receipts or substitute for the retained post-boot owner guard.
    The kernel boot identifier names the boot entry and is the same on every boot of
    a clone, so only a later boot time proves a new boot.
    """
    context = new_owner["context"]
    require(checkpoint["kind"] == "owned-reboot-checkpoint" and new_snapshot["machineGuid"].casefold()
            == checkpoint["machineGuid"].casefold() == context["machineGuid"].casefold()
            and context["deploymentId"] == checkpoint["deploymentId"]
            and new_snapshot["bootIdentifier"] == context["bootIdentifier"]
            and int(context["bootFileTimeUtc"]) > int(checkpoint["oldBootFileTimeUtc"])
            and new_snapshot["sid"] == context["ordinarySid"] == checkpoint["ordinarySid"]
            and new_snapshot["sessionId"] == context["ordinarySessionId"]
            and new_owner["workspace"] == checkpoint["workspace"], "new-native-boot-context-changed-or-pending")
    require(new_snapshot["qualifiedOwnership"] == "limited" and new_snapshot["run"]["state"] == "absent"
            and new_snapshot["task"]["sddl"] == checkpoint["task"]["sddl"]
            and identity_fields(new_snapshot["task"]) == identity_fields(checkpoint["task"]),
            "same-ordinary-autostart-registration-after-reboot")
    require(new_status["code"] == "OK" and new_status["final"] is True
            and new_status["controllerId"] != checkpoint["oldControllerId"], "fresh-controller-after-real-boot")
    running = checkpoint["scenario"] == "reconnect"
    require(checkpoint["scenario"] in SCENARIOS and new_status["data"]["runtimeRunning"] is running,
            "reconnect-or-explicit-off-preserved")
    if checkpoint["scenario"] == "explicit-off":
        require(checkpoint.get("schemaVersion") == 4, "explicit-off-checkpoint-schema")
        prior = require_off_configuration(checkpoint.get("offConfiguration"), checkpoint["status"], checkpoint["workspace"])
        current = require_off_configuration(new_off_configuration, new_status, checkpoint["workspace"])
        require(current["selectedLocationName"] == prior["selectedLocationName"]
                and current["configuredMode"] == prior["configuredMode"], "explicit-off-selected-configuration-preserved")
    else:
        require(new_off_configuration is None, "off-configuration-only-for-explicit-off")
    if running:
        require(new_location == checkpoint["activeLocationName"] and type(new_location) is str
                and new_status["data"]["activeMode"] == checkpoint["activeMode"],
                "remembered-actual-active-selection-after-reboot")
    require(gui_actor["sid"] == checkpoint["ordinarySid"] and gui_actor["sessionId"] == new_snapshot["sessionId"]
            and gui_actor["elevated"] == 0 and gui_actor["creationFileTime"] > int(context["bootFileTimeUtc"])
            and ntpath.normcase(gui_actor["image"]) == ntpath.normcase(checkpoint["guiPath"]),
            "ordinary-new-boot-gui-actor")
    return {"schemaVersion": 4 if checkpoint["scenario"] == "explicit-off" else 3, "kind": "new-boot-autostart-observation-join", "scenario": checkpoint["scenario"],
        "checkpointOperationId": checkpoint["operationId"], "newBootFileTimeUtc": context["bootFileTimeUtc"],
        "newControllerId": new_status["controllerId"], "acceptanceComplete": False,
        "requiredNativeRemainder": ["actual-tray-before-hidden-or-visible-fallback", "direct-then-matching-mcp"]}
