"""Two fixed, first-party SSH routing and attachment tests inside the admitted Ubuntu guest."""
from __future__ import annotations

import json
import re
import shlex
import uuid
from dataclasses import dataclass
from pathlib import Path

from scripts.integration import linux_tui_live_evidence as live
from scripts.integration import linux_tui_ssh as task
from scripts.integration import linux_tui_ssh_evidence as reader
from scripts.integration import linux_tui_ssh_pair as pair
from scripts.integration import linux_tui_ssh_retirement as retirement
from scripts.integration import linux_tui_upload as upload
from scripts.integration.linux_tui_recipe import DRIVERS, Guest, Session, canonical, document, need, same, sha

_SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Inputs:
    """The package and live proof come from the same verified 29-step prefix."""

    fresh: bytes
    live_inputs: bytes
    stage_sha256: str
    drivers_sha256: str
    runtime_sha256: str
    supervisor: bytes
    observer: bytes


def _plans(guest: Guest, inputs: Inputs) -> list[tuple[bytes, str]]:
    need(guest.distribution == "ubuntu" and guest.family == "deb")
    need(inputs.supervisor == task.SCRIPT.read_bytes() and inputs.observer == Path(retirement.__file__).read_bytes())
    fresh, pins = document(inputs.fresh), document(inputs.live_inputs)
    need(fresh["mode"] == "fresh" and fresh["family"] == "deb" and fresh["source"] == pins["source"] == guest.source
         and fresh["targetSha256"] == guest.target and pins["boot"] == guest.boot
         and pins["runtimeSha256"] == inputs.runtime_sha256)
    stage = {**fresh["stageSha256"], "manifest.json": fresh["manifestSha256"]}
    target, = (value for path, value in stage.items() if path.startswith("target/"))
    scripts = upload.hashes(guest.drivers)
    need(sha(canonical(stage)) == inputs.stage_sha256 and sha(canonical(scripts)) == inputs.drivers_sha256)
    need(target == guest.target and set(scripts) == task.DRIVERS and set(fresh["installedSha256"]) == {"target"})
    tree = fresh["installedSha256"]["target"]
    for path, digest in tree.items():
        need(pins["inputSha256"][path] == digest)
    for path in task.HARNESS:
        need(pins["inputSha256"][DRIVERS + "/" + path] == scripts[path])
    ids = [guest.deployment, guest.boot, guest.correlation, *guest.tokens.values()]
    need(len(ids) == len(set(ids)) and all(str(uuid.UUID(v, version=4)) == v for v in ids))
    return [
        reader.seal(case=case, token=guest.tokens[case], source=guest.source, boot=guest.boot,
                    tag="a", packages=stage, scripts=scripts, supervisor=sha(inputs.supervisor),
                    installed=["target"], tree=tree, runtime_sha256=inputs.runtime_sha256)
        for case in pair.CASES
    ]


def _submission(plan, pin, raw, previous):
    row = reader._json(raw)
    worker = row["worker"]
    pid, ticks = worker["pid"], worker["ticks"]
    need(live.number(pid, 2) and pid < 2**23 and live.number(ticks, 1)
         and same(row, dict(state="submitted", token=plan["token"], pin=pin, worker=dict(pid=pid, ticks=ticks))))
    if previous is not None:
        need(pid != previous["pid"] and ticks > previous["ticks"])
    return worker


def _poll(plan, pin, worker, polls, raw):
    row = reader._json(raw)
    names = [name for _, _, name in task.rows(plan)]
    completed = row["completed"]
    need(type(completed) is list and len(completed) <= len(names))
    if row["state"] == "running":
        prior = reader._json(polls[-1]) if polls else {"ready": False, "completed": []}
        current, ready, count = row["row"], row["ready"], len(completed)
        need(len(prior["completed"]) <= count and type(ready) is bool and (not prior["ready"] or ready)
             and (ready or not completed and current is None))
        if current is not None:
            need(names.index(current) in (count, count - 1))
        expected = sorted(name + ".proof.json" for name in names[:count])
        need(same(row, dict(state="running", token=plan["token"], worker=worker,
                            ready=ready, row=current, completed=expected)))
        return row
    pins = row["receipts"]
    expected = {key: plan[key] for key in ("case", "token", "source", "boot", "protocol", "driver")}
    need(len(completed) == len(names) == 6 and type(pins) is dict
         and same(row, dict(expected, pin=pin, state="passed", cleanup=True, completed=completed, receipts=pins))
         and raw == (json.dumps(row, sort_keys=True) + "\n").encode()
         and set(pins) == set(task.receipt_names(plan)) - {"result.json"}
         and all(_SHA.fullmatch(value) for value in pins.values())
         and pins["worker.json"] == sha((json.dumps(worker, sort_keys=True) + "\n").encode()))
    drop = plan["case"] == "ssh-drop"
    for name, result in zip(names, completed, strict=True):
        n = result["traffic"]
        need(live.number(n, 3 if drop else 1) and n <= 10000 and (drop or n == 1)
             and same(result, dict(case=name, traffic=n, proofSha256=pins[name + ".proof.json"])))
    return row


def _sealed(raw, request):
    info = reader._json(raw)
    work, spool = info["work"], info["spool"]
    need(type(work) is list and len(work) == 2 and type(spool) is list and len(spool) == 4
         and all(live.number(n, 1) for n in [*work, *spool]) and work[0] == spool[0] and work[1] != spool[1]
         and spool[3] <= retirement.SSH_LIMIT and _SHA.fullmatch(info["archiveSha256"]))
    need(raw == task.canonical(dict(request=request, work=work, spool=spool, bytes=spool[3],
                                   archiveSha256=info["archiveSha256"])))
    return info


def _observe(observer: bytes, action: str, data: dict) -> str:
    need(action in ("seal", "collect", "cleanup") and observer == Path(retirement.__file__).read_bytes())
    text = observer.decode() + "\nssh_record(json.loads(sys.argv[1]), sys.argv[2])"
    return shlex.join(("/usr/bin/python3", "-IBS", "-c", text, canonical(data).decode(), action))


def _one(session, guest, inputs, raw, pin, previous):
    plan = task.fixed_plan(raw, pin)
    case, token = plan["case"], plan["token"]
    ident = dict(case=case, token=token, source=guest.source, boot=guest.boot)
    payload = {"supervisor.py": inputs.supervisor, "plan.json": raw}
    digests = upload.hashes(payload)
    template = upload.collector_root(token)
    remote = "/opt/tui-ssh-" + token
    staging = upload.upload(template, digests).replace(template, remote)
    guard = upload.lock_command(template, digests).replace(template, remote) + "\n"
    last = pin

    def command(action):
        need(action in ("preflight", "start", "status", "collect"))
        return shlex.join(("/usr/bin/python3", "-IB", remote + "/supervisor.py", action, pin))

    def step(phase, body, **kwargs):
        nonlocal last
        name = f"{case}-{phase}"
        review = dict(plan=pin, previous=last, command=sha(body.encode()))
        if "archive" in kwargs:
            review.update(archive=kwargs["archive"]["archiveSha256"], bytes=kwargs["archive"]["bytes"])
        session.approve(name, review)
        result = session.step(name, body, **kwargs)
        last = result.receipt
        return result.out

    step("upload", staging, files=payload, metadata={"plan.json": raw})
    preflight = step("preflight", guard + command("preflight"),
                     check=lambda b: need(reader.check_preflight(raw, pin, **ident, preflight=b) == sha(b)))
    submission = step("start", guard + command("start"),
                      check=lambda b: _submission(plan, pin, b, previous))
    worker = _submission(plan, pin, submission, previous)
    statuses = []
    for number in range(1, pair.POLL_LIMIT + 1):
        output = step(f"status-{number:03d}", guard + command("status"),
                      check=lambda b: _poll(plan, pin, worker, statuses, b))
        row = _poll(plan, pin, worker, statuses, output)
        statuses.append(output)
        if row["state"] == "passed":
            break
    else:
        raise ValueError("Original SSH test worker is still pending")
    request = dict(case=case, token=token, boot=guest.boot, plan=pin, worker=worker,
                   ready=row["receipts"]["ready.json"], status=sha(output))
    seal = step("seal", guard + command("collect") + " | " + _observe(inputs.observer, "seal", {"request": request}),
                check=lambda b: _sealed(b, request))
    info = _sealed(seal, request)

    def verify(path):
        size = path.stat().st_size
        need(size == info["bytes"] <= retirement.SSH_LIMIT)
        data = path.read_bytes()
        digest = info["archiveSha256"]
        result = reader.verify(raw, pin, **ident, preflight=preflight, submission=submission,
                               status=output, archive=data, archive_sha256=digest)
        pair._counts(result, output, case == "ssh-drop")
        files = reader._unpack(plan, data, digest)
        need(files["result.json"] == output and sha(files["ready.json"]) == request["ready"])

    archive = step("collect", guard + _observe(inputs.observer, "collect", info), archive=info,
                   metadata={"sealed.json": seal}, check=verify)
    stopped = task.canonical(dict(stopped=True, seal=sha(seal)))
    cleanup = step("cleanup", guard + _observe(inputs.observer, "cleanup", info), check=lambda b: need(b == stopped))
    return dict(plan=raw, preflight=preflight, submission=submission, statuses=statuses,
                seal=seal, archive=archive, cleanup=cleanup), worker


def run(session: Session, guest: Guest, inputs: Inputs) -> dict:
    """Verify both the route and the independent disconnect before accepting either."""
    plans = _plans(guest, inputs)
    jobs, previous = [], None
    for raw, pin in plans:
        job, previous = _one(session, guest, inputs, raw, pin, previous)
        jobs.append(job)
    return pair.verify_pair(jobs, source=guest.source, boot=guest.boot, tokens=[guest.tokens[k] for k in pair.CASES],
                            plan_sha256=[pin for _, pin in plans], seal_sha256=[sha(job["seal"]) for job in jobs])
