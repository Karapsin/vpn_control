"""Synthetic original transfers and independently pinned SSH pair closures."""
from copy import deepcopy
import json
import sys
import unittest

if sys.platform == "win32":
    if __name__ == "__main__":
        sys.exit(0)
    raise unittest.SkipTest("The Linux guest helpers require POSIX accounts and file descriptors")

if __package__:
    from .integration import linux_tui_live_evidence as live
    from .integration import linux_tui_ssh as task
    from .integration import linux_tui_ssh_evidence as reader
    from .integration import linux_tui_ssh_pair as pair
    from .test_linux_tui_ssh_evidence import Bundle, data
else:
    from integration import linux_tui_live_evidence as live
    from integration import linux_tui_ssh as task
    from integration import linux_tui_ssh_evidence as reader
    from integration import linux_tui_ssh_pair as pair
    from test_linux_tui_ssh_evidence import Bundle, data


def close(job, record):
    job["seal"] = task.canonical(record)
    job["cleanup"] = task.canonical(dict(stopped=True, seal=live.digest(job["seal"])))


def transfer(bundle, *, packet=None):
    raw = bundle.packet() if packet is None else packet
    worker = bundle.sub["worker"]
    names = [name for _, _, name in task.rows(bundle.plan)]

    def poll(ready, current, n):
        completed = sorted(name + ".proof.json" for name in names[:n])
        return data(dict(state="running", token=raw["token"], worker=worker,
                         ready=ready, row=current, completed=completed))

    request = dict(case=raw["case"], token=raw["token"], boot=raw["boot"], plan=bundle.pin, worker=worker,
                   ready=live.digest(bundle.files["ready.json"]), status=live.digest(raw["status"]))
    statuses = [poll(False, None, 0), poll(True, names[0], 1), poll(True, names[2], 2), raw["status"]]
    job = dict(plan=bundle.plan_bytes, preflight=raw["preflight"], submission=raw["submission"],
               statuses=statuses, archive=raw["archive"])
    base = 100 if bundle.drop else 10
    size = len(raw["archive"])
    close(job, dict(request=request, work=[2, base], spool=[2, base + 1, 123, size],
                    bytes=size, archiveSha256=raw["archive_sha256"]))
    return job


class Pair(unittest.TestCase):
    def setUp(self):
        self.route = Bundle("ssh")
        self.boot = self.route.keys["boot"]
        self.drop = Bundle("ssh-drop", offset=5000, boot=self.boot)
        self.jobs = [transfer(self.route), transfer(self.drop)]
        self.pins = dict(source=self.route.keys["source"], boot=self.boot,
                         tokens=[self.route.keys["token"], self.drop.keys["token"]],
                         plan_sha256=[self.route.pin, self.drop.pin],
                         seal_sha256=[live.digest(job["seal"]) for job in self.jobs])

    def reject(self, jobs=None, **changes):
        with self.assertRaisesRegex(ValueError, "^Invalid TUI SSH pair$"):
            pair.verify_pair(self.jobs if jobs is None else jobs, **dict(self.pins, **changes))

    def reject_second(self, other):
        # Even with fresh outer commitments, the original inputs and inner receipts must all agree.
        self.reject([self.jobs[0], other], plan_sha256=[self.route.pin, live.digest(other["plan"])],
                    seal_sha256=[self.pins["seal_sha256"][0], live.digest(other["seal"])])

    def test_exact_both_tasks_and_commitments(self):
        result = pair.verify_pair(self.jobs, **self.pins)
        self.assertEqual(list(result["cases"]), ["ssh", "ssh-drop"])
        self.assertEqual(result["cases"]["ssh"], self.route.verify())
        self.assertEqual(result["cases"]["ssh-drop"], self.drop.verify())
        self.assertRegex(result["proofSha256"], "^[0-9a-f]{64}$")
        self.assertNotIn(self.boot, repr(result))
        self.assertNotIn(self.drop.keys["token"], repr(result))
        # A first poll can already be terminal. Different poll histories must change the proof.
        jobs = deepcopy(self.jobs)
        jobs[0]["statuses"] = jobs[0]["statuses"][-1:]
        other = pair.verify_pair(jobs, **self.pins)
        self.assertEqual(result["cases"], other["cases"])
        self.assertNotEqual(result["proofSha256"], other["proofSha256"])

    def test_unrelated_admission_or_source(self):
        for changed in (dict(boot=self.route.uid()), dict(source="7" * 40),
                        dict(tokens=[self.route.keys["token"]] * 2), dict(plan_sha256=[self.route.pin] * 2),
                        dict(seal_sha256=self.pins["seal_sha256"][::-1])):
            self.reject(**changed)
        self.reject(self.jobs[::-1], **{k: self.pins[k][::-1] for k in ("tokens", "plan_sha256", "seal_sha256")})
        self.reject(self.jobs[:1])
        self.reject(self.jobs * 2)
        for kwargs in (dict(boot=self.route.uid()), dict(boot=self.boot, runtime="different")):
            other = Bundle("ssh-drop", offset=5000, **kwargs)
            self.assertEqual(other.verify()["counts"]["cases"], 6)
            self.reject_second(transfer(other))

    def test_worker_and_per_row_reuse(self):
        for actor in (dict(pid=212, ticks=5020), dict(pid=5212, ticks=20)):
            other = deepcopy(self.drop)
            other.files["worker.json"] = data(actor)
            other.sub["worker"] = actor
            self.assertEqual(other.verify()["counts"]["cases"], 6)
            self.reject_second(transfer(other))
        route = json.loads(self.route.files["pty-keyboard-ssh.proof.json"])
        for field in ("controller", "acceptedSha256"):
            other = deepcopy(self.drop)
            old = json.loads(other.files["pty-keyboard-ssh-drop.proof.json"])[field]
            for name in other.files:
                other.files[name] = other.files[name].replace(old.encode(), route[field].encode())
            self.assertEqual(other.verify()["counts"]["cases"], 6)
            self.reject_second(transfer(other))

    def test_running_status_progression(self):
        polls = self.jobs[0]["statuses"]
        for invalid in ([], polls[:-1], polls[::-1], [polls[0]] * 128 + polls[-1:], polls + polls[-1:],
                        [polls[1], polls[0], polls[-1]], [polls[2], polls[1], polls[-1]]):
            self.reject([dict(self.jobs[0], statuses=invalid), self.jobs[1]])
        for mutation in (dict(row="xterm-mouse-ssh"), dict(ready=False), dict(state="unknown"),
                         dict(token=self.drop.keys["token"]), dict(worker=self.drop.sub["worker"]),
                         dict(completed=["pty-mixed-ssh.proof.json"])):
            changed = polls.copy()
            changed[1] = data(dict(json.loads(polls[1]), **mutation))
            self.reject([dict(self.jobs[0], statuses=changed), self.jobs[1]])

    def test_exact_original_ready_and_status(self):
        for change in (dict(ready="a" * 64), dict(status="b" * 64), dict(case="ssh"), dict(plan=self.route.pin)):
            other = deepcopy(self.jobs[1])
            record = json.loads(other["seal"])
            record["request"].update(change)
            close(other, record)
            self.reject_second(other)
        packet = self.drop.packet()
        self.drop.files["result.json"] = task.canonical(self.drop.result)
        self.assertNotEqual(self.drop.files["result.json"], packet["status"])
        packet = self.drop.packet(reseal=False)
        # Semantically equal JSON alone cannot prove this is the original job status.
        reader.verify(self.drop.plan_bytes, self.drop.pin, **packet)
        self.reject_second(transfer(self.drop, packet=packet))

    def test_spool_and_closure(self):
        first = json.loads(self.jobs[0]["seal"])
        for change in (dict(work=first["work"]), dict(work=[2, 101]), dict(spool=first["spool"]),
                       dict(work=[3, 100]), dict(bytes=True), dict(archiveSha256="a" * 64)):
            other = deepcopy(self.jobs[1])
            close(other, dict(json.loads(other["seal"]), **change))
            self.reject_second(other)
        for changed in (dict(cleanup=b""), dict(cleanup=self.jobs[0]["cleanup"]),
                        dict(archive=self.jobs[0]["archive"]), dict(archive=self.jobs[1]["archive"] + b"x")):
            self.reject_second(dict(self.jobs[1], **changed))
        for field in self.jobs[1]:
            self.reject([self.jobs[0], {k: v for k, v in self.jobs[1].items() if k != field}])


if __name__ == "__main__":
    unittest.main()
