"""Installed-client runner with separately authorized phases and a cold evidence reader.

The caller supplies the verified frozen inventory and one already claimed request.
No user-defined command, path, connection or retry is part of the request. The
independent foreground owner is responsible for admission, review and retirement.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import time
import uuid

from agent_tools import committed_source, native_environment
from agent_tools import linux_acceptance_guest as guest
from scripts.integration import linux_tui_build as build
from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_recipe import Guest, need, same, sha
from scripts.integration.linux_tui_records import Records, encode, identity as uid
from scripts.integration.linux_tui_session import Scope


def authority(repo: Path):
    path = committed_source._git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir")
    common = Path(os.fsdecode(path.strip()))
    need(common.name == ".git" and common.resolve(strict=True) == common and common.is_dir())
    return Records(common.parent / ".rag_index/native-environments")


def _released(directory, deployment, reservation):
    ledger = guest._decode(directory.read("reservations.json", 16 << 20))
    need(ledger.keys() == {"version", "reservations"} and same(ledger["version"], 1)
         and type(ledger["reservations"]) is list)
    for row in ledger["reservations"]:
        lease = native_environment._identity(row)
        need(lease["reservationId"] != reservation and lease["environment"] != "linux-tui-" + deployment,
             "Original Linux guest still holds its reservation")


def journal(repo: Path, deployment: str):
    return Records(repo / ".rag_index/linux-tui-boots").folder(uid(deployment))


def _digest(records, name):
    return sha(encode(records.get(name)))


def _mapping(frozen, intent, boot, plan, binding):
    case = profiles.CASES[intent["caseId"]]
    need(frozen["profile"] == "linux-installed-tui" and same(frozen["schemaVersion"], 1)
         and same(frozen["cases"], profiles.definition())
         and same(frozen["build"], dict(correlationId=intent["buildId"], sourceSha=intent["sourceSha"])))
    scope = Scope(intent["sourceSha"], uid(intent["buildId"]), case.case_id, intent["route"],
                  uid(intent["deploymentId"]), uid(boot), uid(intent["correlationId"]), binding, sha(encode(frozen)))
    need(scope.build not in (scope.deployment, scope.boot, scope.correlation))
    return dict(schemaVersion=1, scope=vars(scope), anchor=scope.anchor(), role=intent["role"], plan=plan)


@dataclass(frozen=True)
class Session:
    scope: Scope
    boot: link.Boot
    records: Records
    member: dict
    expected: dict
    cloud: dict

    @property
    def case(self):
        return profiles.CASES[self.scope.case]

    def deployment(self):
        return dict(self.member, plan=self.boot.plan, binding=self.scope.binding,
                    guestBootId=self.scope.boot, anchor=self.scope.anchor(), handoff=_digest(self.records, "handoff"))


def _session(repo, frozen, intent) -> Session:
    records = journal(repo, intent["deploymentId"])
    if records.contains("hold.json"):
        if records.get("hold").get("phase") == "probe":
            raise ValueError("Guest readiness probe is held. Inspect the original boot and reservation without retrying.")
        raise ValueError("The original guest is held. Inspect its journal without retrying.")
    handoff = records.get("handoff")
    plan = _digest(records, "plan")
    request = _mapping(frozen, intent, records.get("binding")["boot"], plan, _digest(records, "binding"))
    need(same(handoff, request), "The one-use boot handoff differs")
    scope = Scope(**request["scope"])
    case = profiles.CASES[scope.case]
    target = build.admission(frozen, case)
    directory = build.job(repo, scope.build).folder("supervisor")
    supervisor, raw = build.observer(directory, case)
    need(same(supervisor, frozen["supervisors"][build.supervisor(case)]))
    boot = link.Boot(plan=plan, role=request["role"], distribution=case.distribution, profile=case.profile,
                     target=target["sha256"], size=target["bytes"], observer=raw, **supervisor)
    _, member, observed, cloud = link.checked_boot(records, repo, scope, boot)
    return Session(scope, boot, records, member, observed, cloud)


def _check(repo, frozen, intent, session, deployment):
    build.published(repo, session.scope.source, frozen["tools"])
    expected = session.deployment()
    need(same(expected, deployment) and same(_session(repo, frozen, intent).deployment(), deployment))


def identity(repo, frozen, intent):
    """Observe a single pre-admitted handoff. This grants no permission to issue a command."""
    session = _session(repo, frozen, intent)
    deployment = session.deployment()
    _check(repo, frozen, intent, session, deployment)
    link.Operator(repo, authority(repo), session.records, session.scope, session.boot,
                  lambda: _check(repo, frozen, intent, session, deployment))
    need(not {"exercise", "start.json", "exercised.json"} & session.records.inventory())
    return deployment


def _start(session, *, live):
    records, scope = session.records, session.scope
    if live:
        fresh = {name: str(uuid.uuid4()) for name in session.case.tokens}
        records.put("start.json", encode(dict(scope=scope.anchor(), observer=os.getpid(),
                                               admitted=time.time_ns(), tokens=fresh)))
    row = records.get("start")
    observer, admitted, tokens = row["observer"], row["admitted"], row["tokens"]
    need(type(observer) is int and observer > 1 and (not live or observer == os.getpid())
         and type(admitted) is int and 0 < admitted <= time.time_ns()
         and set(session.case.tokens) == tokens.keys()
         and same(row, dict(scope=scope.anchor(), observer=observer, admitted=admitted, tokens=tokens)))
    reserved = (scope.boot, scope.deployment, scope.correlation, scope.build, *tokens.values())
    need(len({uid(x) for x in reserved}) == len(reserved))
    return row


def _run(repo, frozen, session, start, operator=None):
    case, scope = session.case, session.scope
    drivers, collector = build.drivers(repo, frozen["tools"])
    guest_input = Guest(scope.source, case.distribution, case.family, scope.deployment, scope.boot,
                        session.member["sshPort"], session.cloud, scope.correlation, session.boot.target,
                        start["tokens"], drivers, collector)
    home = build.job(repo, scope.build)
    assets = None
    if case.update:
        inputs = build.updater_inputs(home.folder("updates").path, frozen["updates"], scope, guest_input,
                                      session.member, start)
    else:
        from scripts.integration import linux_tui_assets
        inventory = frozen["packages"]
        inputs = linux_tui_assets.package_inputs(repo, home.folder("packages").path, scope.source,
                                                 inventory, case, drivers)
        if case.profile == "live-ssh":
            assets = linux_tui_assets.continuation(repo, inventory)
    folder = session.records.folder("exercise", create=operator is not None)
    return profiles.run(folder, scope, link.guard(session.expected), guest_input, inputs, assets=assets, operator=operator)


def _review(session, start, transcript, data):
    from scripts.integration import linux_tui_journal
    review = linux_tui_journal.review(session.records, session.scope, session.boot, transcript, data)
    fields = dict(scope=session.scope.anchor(), start=sha(encode(start)), transcript=sha(encode(transcript)),
                  result=sha(encode(data)), review=sha(encode(review)))
    return fields, review


def _verified(session, start, transcript, data):
    records = session.records
    summary, review = _review(session, start, transcript, data)
    need(same(summary, records.get("exercised")))
    first = records.folder("exercise").folder(transcript["approvals"][0]["path"]).get("request")
    need(start["admitted"] <= first["proposed"])
    return summary, review


def _closed(session, summary, transcript, data):
    from scripts.integration import linux_tui_journal
    records, scope = session.records, session.scope
    proof = linux_tui_journal.closed(records, scope, session.boot, transcript, data,
                                     run_exit=records.read("run.exit", 2))
    return dict(summary=summary, closure=proof, boot=scope.boot, cases=list(session.case.expected),
                decisions=len(transcript["approvals"]), operations=len(transcript["jobs"]))


def observe(repo, frozen, intent, deployment):
    """Reconcile the original submission locally. Certification still requires full closed replay."""
    session = _session(repo, frozen, intent)
    need(same(session.deployment(), deployment))
    start = _start(session, live=False)
    records = session.records.folder("exercise")
    transcript, data = records.get("transcript"), records.get("result")
    summary, _ = _verified(session, start, transcript, data)
    result = _closed(session, summary, transcript, data)
    need(same(_session(repo, frozen, intent).deployment(), deployment))
    return result


def replay(repo, frozen, intent, deployment, *, closed=False):
    """Rebuild the transfer, command chain, results and independent review from original bytes."""
    session = _session(repo, frozen, intent)
    _check(repo, frozen, intent, session, deployment)
    start = _start(session, live=False)
    transcript, data = _run(repo, frozen, session, start)
    summary, review = _verified(session, start, transcript, data)
    if not closed:
        return review, data
    result = _closed(session, summary, transcript, data)
    _released(authority(repo), session.scope.deployment, session.member["reservationId"])
    _check(repo, frozen, intent, session, deployment)
    return result


def execute(repo, frozen, intent, deployment):
    """Issue a single, pre-claimed exercise. Interrupted effects stay bound to the original records."""
    session = _session(repo, frozen, intent)
    records = session.records
    operator = link.Operator(repo, authority(repo), records, session.scope, session.boot,
                             lambda: _check(repo, frozen, intent, session, deployment))
    start = _start(session, live=True)
    transcript, data = _run(repo, frozen, session, start, operator)
    need(not operator.remaining and not operator.pending and len(operator.jobs) == len(transcript["jobs"]))
    operator.check()
    summary, _ = _review(session, start, transcript, data)
    records.put("exercised.json", encode(summary))
    deadline = time.monotonic() + 1800
    while "run.exit" not in records.inventory():
        need(not records.contains("hold.json") and time.monotonic() < deadline,
             "Missing independent owner review or confirmed shutdown")
        time.sleep(0.5)
    return replay(repo, frozen, intent, deployment, closed=True)
