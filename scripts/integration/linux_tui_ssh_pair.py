"""Offline cross-checks for two already admitted, successfully retired SSH tasks."""
import json

from . import linux_tui_live_evidence as live
from . import linux_tui_ssh as task
from . import linux_tui_ssh_evidence as reader

CASES = ("ssh", "ssh-drop")
POLL_LIMIT = 128
need, sha = live.need, live.digest


def _statuses(plan, worker, polls):
    need(type(polls) in (tuple, list) and 1 <= len(polls) <= POLL_LIMIT)
    names = [name for _, _, name in task.rows(plan)]
    ready, count = False, 0
    for raw in polls[:-1]:
        row = reader._json(raw)
        completed, current = row["completed"], row["row"]
        need(type(completed) is list and count <= len(completed) <= len(names))
        count = len(completed)
        need(type(row["ready"]) is bool and (not ready or row["ready"]))
        ready = row["ready"]
        need(ready or (not count and current is None))
        if current is not None:
            # Publication of the proof can race observation of the current row.
            need(names.index(current) in (count, count - 1))
        expected = sorted(name + ".proof.json" for name in names[:count])
        need(live.same(row, dict(state="running", token=plan["token"], worker=worker,
                                 completed=expected, row=current, ready=ready)))
    final = reader._json(polls[-1])
    need(final["state"] == "passed" and polls[-1] == (json.dumps(final, sort_keys=True) + "\n").encode())
    return polls[-1]


def _closure(job, request, pin):
    raw = job["seal"]
    record = reader._json(raw)
    need(sha(raw) == pin)
    work, spool = record["work"], record["spool"]
    need(type(work) is list and len(work) == 2 and type(spool) is list and len(spool) == 4
         and all(live.number(i, 1) for i in (*work, *spool))
         and work[0] == spool[0] and work[1] != spool[1] and spool[3] == len(job["archive"]))
    expected = dict(request=request, work=work, spool=spool, bytes=spool[3], archiveSha256=sha(job["archive"]))
    need(raw == task.canonical(expected))
    need(type(job["cleanup"]) is bytes and job["cleanup"] == task.canonical(dict(stopped=True, seal=pin)))
    return {tuple(work), tuple(spool[:2])}


def _counts(proof, final, drop):
    samples = [row["traffic"] for row in reader._json(final)["completed"]]
    need(all(3 <= n <= 10000 if drop else n == 1 for n in samples))
    expected = dict(cases=6, controllers=6, authentications=6, ptyCases=3, xtermCases=3,
                    keyboardCases=2, mixedCases=2, mouseCases=2, replies=36 if drop else 42,
                    terminals=12 if drop else 6, selfProbes=6 if drop else 0,
                    proxyProbes=sum(samples), disconnects=6 if drop else 0)
    need(all(live.same(proof["counts"].get(k, 0), v) for k, v in expected.items()))


def verify_pair(jobs, *, source, boot, tokens, plan_sha256, seal_sha256):
    """Require ordered, original successful observations with independent plan and retirement pins.

    The caller verifies the admitted operation chain, successful exits and the
    final quiet-state recheck. This function consumes bytes and issues no commands.
    """
    try:
        for values in (jobs, tokens, plan_sha256, seal_sha256):
            need(type(values) in (tuple, list) and len(values) == 2)
        need(tokens[0] != tokens[1] and all(live.DIGEST(v) for v in (*plan_sha256, *seal_sha256)))
        proofs, commitments = {}, []
        common, previous = None, None
        nodes, controllers, authorizations = set(), set(), set()
        for case, job, token, pin, seal in zip(CASES, jobs, tokens, plan_sha256, seal_sha256, strict=True):
            need(type(job) is dict and job.keys() == {"plan", "preflight", "submission", "statuses",
                                                     "seal", "archive", "cleanup"})
            plan = task.fixed_plan(job["plan"], pin)
            inputs = {k: v for k, v in plan.items() if k not in ("case", "token")}
            need(plan["installed"] == ["target"] and plan["tag"] == "a")
            need(common is None or live.same(inputs, common))
            common = inputs
            worker = reader._json(job["submission"])["worker"]
            need(live.number(worker["pid"], 2) and worker["pid"] < 2**23 and live.number(worker["ticks"], 1))
            need(previous is None or (worker["pid"] != previous["pid"] and worker["ticks"] > previous["ticks"]))
            previous = worker
            final = _statuses(plan, worker, job["statuses"])
            archive = job["archive"]
            need(type(archive) is bytes and 0 < len(archive) <= task.TOTAL_LIMIT + 65536)
            digest = sha(archive)
            proof = reader.verify(job["plan"], pin, source=source, boot=boot, token=token, case=case,
                                  preflight=job["preflight"], submission=job["submission"],
                                  status=final, archive=archive, archive_sha256=digest)
            _counts(proof, final, case == "ssh-drop")
            files = reader._unpack(plan, archive, digest)
            need(files["result.json"] == final)
            request = dict(case=case, token=token, boot=boot, plan=pin, worker=worker,
                           ready=sha(files["ready.json"]), status=sha(final))
            nodes.update(_closure(job, request, seal))
            for _, _, name in task.rows(plan):
                row = live.decode(files[name + ".proof.json"])
                controllers.add(row["controller"])
                authorizations.add(row["acceptedSha256"])
            proofs[case] = proof
            commitments.append([case, pin, proof["proofSha256"], [sha(raw) for raw in job["statuses"]],
                                seal, sha(job["cleanup"])])
        need(len(nodes) == 4 and len(controllers) == len(authorizations) == 12)
        return dict(cases=proofs, proofSha256=sha(task.canonical(commitments)))
    except Exception:
        raise ValueError("Invalid TUI SSH pair") from None
