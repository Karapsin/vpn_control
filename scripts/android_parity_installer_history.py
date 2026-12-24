"""Read back the exact installer mutations and their controller-scoped operation inventories."""
from __future__ import annotations

from scripts.android_fixture_preflight import require_terminal_operation_history
from scripts.android_parity import require
from scripts.android_parity_installer_session import validated_receipt


_READS = {("status",), ("settings", "show"), ("updates", "status"), ("operations", "list"),
          ("locations", "list"), ("subscriptions", "list")}


def _expected(case, events):
    """The permitted writes are fixed independently of the claimed operation receipts."""
    marker = ("settings set validation.retry-count 3", "OK")
    check = ("updates check", "OK")
    download = ("updates download", "OK")
    background = ("--async updates download", "ACCEPTED")
    install = ("--interactive --async updates install", "ACCEPTED")
    dismiss = ("updates dismiss", "OK")
    seed = [(cmd, "OK") for cmd in ("source set current-locations", "locations add --input -", "locations select 1",
                                    "settings set mode vpn", "--interactive on")]
    if case == "I01":
        return [marker, check, background, ("updates cancel", "OK"), download,
                ("updates install", "INTERACTION_REQUIRED"), dismiss]
    if case in {"I02", "I04", "I06"}:
        return [marker, check, download, install, install]
    if case == "I03":
        operation, = [e["operation"] for e in events if e["stage"] == "unfocused"]
        return [marker, check, download, install, ("operations cancel " + operation, "OK"), install]
    if case == "I05":
        # The first invocation is a separately witnessed disconnected CLI child.
        return [marker, check, download, install]
    if case in {"I07", "I08"}:
        # I07 exercises all three update actions from the GUI after OFF.
        updates = [] if case == "I07" else [check, background, install]
        return [marker, *seed, *updates, ("off", "OK"), ("locations delete 1", "OK")]
    if case == "I09":
        return [marker, check, download, install, check, download,
                *([("--interactive updates install", "OK")] * 41), install]
    require(case in {"I10", "I11", "I12"}, "Unknown installer procedure")
    failed = ("updates download", "RUNTIME_FAILED")
    return [marker, check, ("updates download", "NOT_FOUND") if case == "I11" else failed,
            dismiss, check, failed, dismiss]


def _direct(case, body, events):
    writes = []
    results = {}
    for cmd, result in body:
        args = tuple(cmd.argv[5:])
        if args in _READS:
            continue
        if len(args) == 3 and args[:2] in {("operations", "status"), ("operations", "wait")}:
            operation = args[2]
            require(result["operationId"] == operation and operation not in results, "Unrelated operation read")
            results[operation] = result
        else:
            writes.append((cmd, result))
    require([(c.argv[5:], r["code"]) for c, r in writes] ==
            [(command.split(), code) for command, code in _expected(case, events)],
            "Missing, repeated or unplanned installer write")
    require(all(a[0].ended <= b[0].started for a, b in zip(writes, writes[1:])), "Overlapping installer writes")
    initial = writes[0][1]["controllerId"]
    changes = []
    for event in events:
        if event["stage"] == "recovered":
            changes.append((event["timeNs"], event["controller"]))
        elif event["stage"] == "confirmed" and event["terminal"]["installed"]:
            changes.append((event["timeNs"], event["newController"]))
    epochs = [(writes[0][0].started, initial), *changes]
    require(len({c for _, c in epochs}) == len(epochs), "Reused application controller after process replacement")
    by_owner = {c: [] for _, c in epochs}
    handles = set()
    for cmd, reply in writes:
        owner = next(c for stamp, c in reversed(epochs) if stamp <= cmd.started)
        require(reply["controllerId"] == owner, "Installer command used the wrong owner")
        operation, code = reply["operationId"], reply["code"]
        if code == "INTERACTION_REQUIRED":
            require(operation is None, "Refused install was admitted")
            continue
        require(operation and operation not in handles, "Missing or reused installer operation")
        handles.add(operation)
        if code == "ACCEPTED":
            if operation not in results:
                # Only I04 loses the owner before the accepted operation can complete.
                require(case == "I04" and owner == initial, "Unverified asynchronous installer request")
                continue
            code = results[operation]["code"]
        action = ".".join([a for a in cmd.argv[5:] if not a.startswith("--")][:2])
        by_owner[owner].append((operation, reply["requestId"], action, code))
    stages = {("check", "OK"): "checked", ("download", "OK"): "downloaded",
              ("download", "RUNTIME_FAILED"): "rejected", ("install", "ACCEPTED"): "accepted"}
    if case == "I08":
        stages["download", "ACCEPTED"] = "downloaded"
    actual = [(stage, r["operationId"]) for c, r in writes if c.argv[-2] == "updates"
              and (stage := stages.get((c.argv[-1], r["code"])))]
    announced = [("checked" if e["stage"] == "not-newer" else e["stage"], e["operation"])
                 for e in events if e["stage"] in {*stages.values(), "not-newer"} and e.get("origin") != "gui"]
    require(actual == announced, "Installer operation differs from its receipt")
    return initial, epochs[-1][1], by_owner


def _key(row):
    return row["id"], row["requestId"], row["operation"], row["code"]


def _terminal(reply, owner, expected):
    rows = require_terminal_operation_history(reply, owner)
    require([_key(row) for row in rows] == expected, "Unreported or missing operation in installer inventory")
    return rows


def _idle(calls, receipt):
    replies = {tuple(cmd.argv[5:]): r for cmd, r in calls}
    require(len(calls) == 3 and replies.keys() == {("status",), ("operations", "list"), ("updates", "status")},
            "Missing independent installer idle inventory")
    status, update = replies["status",], replies["updates", "status"]
    owner = status["controllerId"]
    require(all(r["controllerId"] == owner and r["configurationRevision"] == status["configurationRevision"]
                and r["code"] == "OK" for r in replies.values())
            and status["data"]["runtimeRunning"] is False and status["data"]["runtimeObservation"] == "stopped"
            and validated_receipt(update["data"]) == receipt, "Installer, owner or runtime not settled")
    return owner, replies["operations", "list"], update


def _indirect(case, calls, owner, before, events):
    """GUI and detached CLI admissions have a pending operation in the original owner's inventory."""
    require(len(calls) >= 2, "Missing installer admission history")
    prefix = _terminal(calls[0][1], owner, before)
    detached = case == "I05"
    start = "client-started" if detached else "launch-intent"
    end = "client-loss-intent" if detached else "accepted"
    opened = next(e["timeNs"] for e in events if e["stage"] == start)
    observed = next(e for e in events if e["stage"] == end)
    require(calls[0][0].ended < opened, "Missing history before installer admission")
    expected = ["updates.install"] if detached else ["updates.check", "updates.download", "updates.install"]
    for cmd, reply in calls[1:]:
        rows = reply["data"]["operations"]
        tail = rows[len(prefix):]
        require(opened < cmd.started <= cmd.ended < observed["timeNs"] and reply["controllerId"] == owner
                and rows[:len(prefix)] == prefix and [o["operation"] for o in tail] == expected[:len(tail)]
                and all(o["controllerId"] == owner and o["requestId"] and o["id"] for o in tail),
                "Unrelated or unexpected operation during installer admission")
    require(len(tail) == len(expected) and tail[-1]["id"] == observed["operation"] and not tail[-1]["final"]
            and all(o["code"] == "OK" and o["final"] for o in tail[:-1]), "Missing pending install operation")
    return tail[-1]["id"], tail[-1]["requestId"], "updates.install", "OK"


def verify(case, public, events):
    # The early engineering deployments also retained a previous owner in
    # this trace. Frozen deployments always perform that step in prepare/.
    if events[0]["stage"] == "reset-intent":
        previous, history, _ = _idle(public[:3], events[0]["terminal"])
        require_terminal_operation_history(history, previous)
        require(max(c.ended for c, _ in public[:3]) < events[0]["timeNs"] < public[3][0].started,
                "Missing admission before the original reset")
        public = public[3:]
    deployed, = [e["timeNs"] for e in events if e["stage"] == "deployed"]
    opened, first, update = _idle(public[:3], None)
    _terminal(first, opened, [])
    require(update["data"]["phase"] == "idle" and update["data"]["checked"] is False
            and max(c.ended for c, _ in public[:3]) < deployed < public[3][0].started
            and [c.argv[5:] for c, _ in public[3:5]] == [["status"], ["operations", "list"]]
            and all(r["controllerId"] == opened and r["configurationRevision"] == 0 for _, r in public[:5])
            and public[3][1]["data"]["runtimeRunning"] is False
            and public[3][1]["data"]["runtimeObservation"] == "stopped", "Unverified installer preflight")
    _terminal(public[4][1], opened, [])
    body = public[5:-7]
    initial, final, writes = _direct(case, body, events)
    active, history, _ = _idle(public[-7:-4], events[-1]["terminal"])
    cold, last, _ = _idle(public[-3:], events[-1]["terminal"])
    require(active == final and cold == events[-1]["controller"] and opened not in writes and cold not in writes
            and public[-4][0].argv[5:] == ["settings", "show"] and public[-4][1]["controllerId"] == cold,
            "Owner changed between installer actions and terminal history")
    _terminal(last, cold, [])
    during = [(cmd, r) for cmd, r in body if cmd.argv[5:] == ["operations", "list"]]
    if case in {"I07", "I08"}:
        require(during, "No independent profile cleanup inventory")
        _terminal(during.pop()[1], final, writes[final])
    if case == "I09":
        confirmed = [e for e in events if e["stage"] == "confirmed"]
        checks = [c for c, _ in body if c.argv[5:] == ["updates", "check"]]
        require(len(during) == 1 and confirmed[0]["timeNs"] < during[0][0].started < during[0][0].ended
                < checks[1].started, "No independent history after the first replacement")
        _terminal(during[0][1], confirmed[0]["newController"], [])
    elif case == "I05":
        lost = _indirect(case, during, initial, writes[initial][:-1], events)
        writes[initial].insert(-1, lost)
    elif case == "I07":
        _indirect(case, during, initial, writes[initial], events)
    else:
        require(not during, "Unexpected installer operation inventory")
    _terminal(history, active, writes[active])
