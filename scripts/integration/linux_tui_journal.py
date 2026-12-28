"""Join one cold, published-recipe replay to its original supervised guest journal.

The caller authenticates the boot, checkout, scope and foreground wait independently.
Both entry points require the unmodified pair returned by profiles.run without an
operator. Neither issues decisions, invokes a guest, nor changes a record.
"""
from __future__ import annotations

from functools import wraps
from pathlib import Path
import time

from scripts.integration import linux_tui_closure as closure
from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_session as session
from scripts.integration.linux_tui_link import Boot
from scripts.integration.linux_tui_profiles import CASES
from scripts.integration.linux_tui_recipe import need, same, sha
from scripts.integration.linux_tui_records import Records, encode, identity, name
from scripts.integration.linux_tui_session import Scope
from scripts.integration.linux_tui_ssh_pair import POLL_LIMIT


def _phases(case, approvals):
    if case.update:
        return ["prepare", "cancel", "install", "seal", "collect"]
    order = ["package-exercise", "package-collect"]
    if case.profile == "live-ssh":
        order.extend(("autostart-exercise", "autostart-collect", "live-exercise", "live-collect"))
        for task in ("ssh", "ssh-drop"):
            order.extend(task + "-" + part for part in ("upload", "preflight", "start"))
            for poll in range(1, POLL_LIMIT + 1):
                key = f"{task}-status-{poll:03d}"
                if len(order) >= len(approvals) or approvals[len(order)]["phase"] != key:
                    need(poll > 1, "Missing SSH completion observation")
                    break
                order.append(key)
            order.extend(task + "-" + part for part in ("seal", "collect", "cleanup"))
    return order


def _approval(journal, phase, row, anchor, index, prior, earliest):
    need(phase.inventory() == session._HEADER)
    request, decision, accepted = (phase.get(key) for key in ("request", "decision", "accepted"))
    start, issued, stamp = request["proposed"], decision["issued"], accepted["consumed"]
    need(all(type(v) is int for v in (start, issued, stamp)) and earliest <= start <= issued <= stamp <= time.time_ns()
         and stamp - issued <= session._AGE, "Stale or reordered exercise approval")
    session._approval(request["review"])
    need(same(request, dict(scope=anchor, phase=row["phase"], index=index, prior=prior,
                            review=request["review"], proposed=start)))
    digest = sha(encode(request))
    op = identity(decision["operation"])
    link._claim(journal, op, "approve", digest)
    need(same(decision, dict(operation=op, issued=issued, request=digest, approve=row["phase"]))
         and same(accepted, dict(decision=sha(encode(decision)), consumed=stamp))
         and row["digest"] == sha(encode(accepted)), "Exercise approval changed")
    return op, stamp


def _step(folder, job, scope, guard, prior, approval):
    submission = folder.get("submission")
    need(sha(encode(submission)) == job["intent"], "Unrelated original work")
    meta = submission["metadata"]
    # Session metadata contains up to 12 extra records and four fixed fields.
    need(type(meta) is dict and 1 <= len(meta) <= 16 and folder.inventory() == session._RECORD | set(meta)
         and not set(meta).intersection(session._RECORD))
    values = {key: folder.read(name(key)) for key in meta}
    need({key: sha(raw) for key, raw in values.items()} == meta)
    body = values.get("execution", values["command"]).decode()
    remote = session.guarded(guard, scope.boot, values.get("before", b"").decode(), body)
    expected = dict(scope=scope.anchor(), prior=prior, task=job["name"], index=job["index"], approval=approval,
                    operation=job["operation"], guarded=sha(remote.encode()), metadata=meta,
                    transfer=submission["transfer"], archive=submission["archive"])
    need(same(submission, expected) and folder.read("operation") == job["operation"].encode())
    raw = folder.read("out", 65536 if submission["archive"] is None else 8 << 20)
    receipt = encode(dict(intent=job["intent"], exit=0, bytes=len(raw), out=sha(raw), err=sha(b"")))
    need(folder.read("exit") == b"0" and not folder.read("err", 0)
         and folder.read("receipt.json") == receipt and sha(receipt) == job["receipt"], "Original receipt changed")


def _exercise(journal, scope, case, guard, transcript, data):
    root = journal.folder("exercise")
    jobs, approvals = transcript["jobs"], transcript["approvals"]
    need(type(jobs) is list and type(approvals) is list and 0 < len(approvals) <= len(jobs) <= 512)
    anchor = prior = scope.anchor()
    need(root.read("scope.json") == encode(vars(scope)) and root.read("result.json") == encode(data)
         and root.read("transcript.json") == encode(transcript), "Different cold replay")
    operations = link.chain(journal, scope.binding, jobs)
    files = {"scope.json", "transcript.json", "result.json"}
    seen = {scope.boot, scope.deployment, scope.correlation, journal.get("ask-bind")["operationId"]}
    index = 0
    stamp = int(journal.get("intent-ready")["when"] * 10**9)
    for phase, row in zip(_phases(case, approvals), approvals, strict=True):
        path = f"phase-{index:03d}-{phase}"
        need(same(row, dict(phase=phase, path=path, digest=row["digest"])))
        files.add(path)
        op, stamp = _approval(journal, root.folder(path), row, anchor, index, prior, stamp)
        need(op not in seen)
        seen.add(op)
        prior = sha(encode(dict(prior=prior, approval=row["digest"])))
        for _ in range(session._PHASES.get(phase, 1)):
            need(index < len(jobs))
            job = jobs[index]
            need(job.keys() == {"name", "operation", "index", "intent", "receipt"} and same(job["index"], index)
                 and job["operation"] not in seen and (phase in session._PHASES or job["name"] == phase))
            seen.add(job["operation"])
            folder = f"{index:03d}-{name(job['name'])}"
            files.add(folder)
            _step(root.folder(folder), job, scope, guard, prior, row["digest"])
            prior = sha(encode(dict(prior=prior, record=job)))
            index += 1
    expected = dict(scope=anchor, jobs=jobs, approvals=approvals, chain=prior, result=sha(encode(data)))
    need(index == len(jobs) == len({job["name"] for job in jobs}) and root.inventory() == files
         and same(transcript, expected), "Incomplete exercise chain")
    return operations, seen, stamp


def _proofs(case, scope, boot, data, jobs):
    proofs, fixture, seals = data["proofs"], data["fixture"].copy(), data["seals"]
    need(data.keys() == {"proofs", "fixture", "seals", "cases"} and data["cases"] == list(case.expected)
         and type(proofs) is dict and type(fixture) is dict and type(seals) is list)
    receipts = {job["name"]: job["receipt"] for job in jobs}
    if case.update:
        proof = proofs[case.profile]
        rows = proof["cases"]
        install = rows["pty-" + case.profile.removeprefix("update-") + "-install"]
        need(not seals and rows.keys() == set(case.expected) and all(v["restored"] is True for v in rows.values())
             and install["protected"] == dict(phase="SUCCEEDED", code="OK") and install["job"] == fixture["jobId"]
             and proof["distribution"] == case.distribution and proof["boot"] == scope.boot
             and proof["correlation"] == scope.correlation and proof["fixtureSourceSha256"] == fixture["fingerprint"]
             and proof["artifacts"]["targetPackage"] == "sha256-" + boot.target
             and fixture["settleSha256"] == receipts["settle-fixture"], "Wrong installer proof")
    else:
        proof = proofs[case.mode]
        need(proof["targetSha256"] == boot.target and proof["family"] == case.family and proof["mode"] == case.mode
             and len(seals) == (5 if case.profile == "live-ssh" else 1)
             and seals[0]["archiveSha256"] == proof["archiveSha256"], "Wrong package proof")
        if case.profile == "live-ssh":
            pair = fixture.pop("ssh")
            need(same(pair, seals[3:]) and proofs["live-inputs"]["boot"] == scope.boot
                 and proofs["live-inputs"]["source"] == scope.source and proofs["autostart"]["pending"] == "live"
                 and proofs["autostart"]["verifiedTransfer"] == seals[1]["archive"]
                 and fixture["liveArchiveSha256"] == seals[2]["archive"]
                 and fixture["stopReceiptSha256"] == receipts["traffic-stop"], "Wrong live fixture")
            for key, seal in zip(("ssh", "ssh-drop"), pair, strict=True):
                need(seal["request"]["case"] == key and seal["request"]["boot"] == scope.boot)
    need(proof["source"] == scope.source)
    return {key: sha(encode(value)) for key, value in proofs.items()}, fixture


def _expected(journal, scope, boot, transcript, data):
    need(not journal.contains("hold.json"))
    scope.anchor()
    case = CASES[scope.case]
    need((case.distribution, case.profile) == (boot.distribution, boot.profile))
    plan = link._checked(journal, "plan", boot.plan)
    root = Path(plan["manifest"]["repo"])
    manifest, _, observed, _ = link.checked_boot(journal, root, scope, boot)
    owner = journal.get("foreground")
    need(type(owner["pid"]) is int and owner["pid"] > 1 and same(owner, dict(plan=boot.plan, pid=owner["pid"]))
         and same(journal.get("channel"), dict(plan=boot.plan)))
    operations, seen, stamp = _exercise(journal, scope, case, link.guard(observed), transcript, data)
    proofs, fixture = _proofs(case, scope, boot, data, transcript["jobs"])
    row = dict(binding=scope.binding, boot=scope.boot, source=scope.source, target=boot.target,
               bytes=boot.size, profile=case.profile, operations=operations, proofs=proofs,
               fixture=fixture, verified=True, reconciled=True)
    closure._review(manifest, {"review": row}, {"binding": scope.binding}, case.profile, scope.boot, data["fixture"])
    need(not journal.contains("hold.json"))
    return row, manifest, seen, stamp


def _checked(reader):
    @wraps(reader)
    def verify(*args, **kwargs):
        try:
            return reader(*args, **kwargs)
        except (AttributeError, LookupError, OSError, OverflowError, RecursionError, TypeError):
            raise ValueError("Incomplete or malformed Linux journal") from None
    return verify


@_checked
def review(journal: Records, scope: Scope, boot: Boot, transcript: dict, data: dict) -> dict:
    """Derive the expected legacy review for an independent reviewer. No publication or approval."""
    return _expected(journal, scope, boot, transcript, data)[0]


@_checked
def closed(journal: Records, scope: Scope, boot: Boot, transcript: dict, data: dict, *, run_exit: bytes) -> dict:
    """Check the independently authored review and complete supervisor retirement."""
    need(type(run_exit) is bytes and run_exit == b"0\n", "No successful foreground exit")
    if "run.exit" in journal.inventory():
        need(journal.read("run.exit", 2) == run_exit)
    row, manifest, seen, stamp = _expected(journal, scope, boot, transcript, data)
    proofs = {"proof-" + key + ".json": encode(value) for key, value in data["proofs"].items()}
    need({key for key in journal.inventory() if key.startswith("proof-")} == proofs.keys()
         and all(journal.read(key) == value for key, value in proofs.items()), "Different supervisor proof")
    tree = Records(Path(manifest["repo"]) / manifest["directory"])
    raw = {}
    for key in closure.REQUIRED:
        if key == "guest_check.py":
            raw[key] = boot.observer
        elif key.startswith("tree/"):
            raw[key] = tree.read(key.removeprefix("tree/"))
        else:
            raw[key] = journal.read(key)
    need(raw["review.json"] == encode(row), "Different independent review")
    for mode, anchor in (("idle", scope.binding), ("terminal", sha(raw["idle.json"]))):
        ask = journal.get("ask-" + mode)
        op = identity(ask["operationId"])
        need(encode(ask) == raw["ask-" + mode + ".json"] and op not in seen
             and stamp <= ask["issued"] * 10**9, "Conflicting retirement decision")
        link._claim(journal, op, mode, anchor)
        seen.add(op)
    result = closure.validate(manifest, raw, plan=boot.plan, binding=scope.binding, review=sha(encode(row)),
                              fixture=data["fixture"], foreground_exit=int(run_exit))
    need(not journal.contains("hold.json"))
    return result
