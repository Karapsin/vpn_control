"""Replay both terminal guest jobs using only in-memory observations and synthetic files."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The terminal guest collector requires Linux")

from scripts.integration import linux_tui_ssh_recipe as recipe
from scripts.integration.linux_tui_recipe import DRIVERS, Guest, Result, canonical, document, sha
from scripts.test_linux_tui_ssh_evidence import Bundle, data
from scripts.test_linux_tui_ssh_pair import transfer


class Replay:
    def __init__(self, owner, jobs):
        self.owner = owner
        self.jobs = jobs
        self.steps = []
        self.pending = None
        self.overrides = {}

    def approve(self, phase, review):
        self.owner.assertIsNone(self.pending)
        self.owner.assertNotIn(phase, self.steps)
        self.pending = (phase, review)

    def step(self, name, command, *, files=None, metadata=None, check=None, archive=None):
        accepted, review = self.pending
        self.pending = None
        self.steps.append(name)
        test = self.owner
        test.assertEqual(name, accepted)
        test.assertEqual(review["command"], sha(command.encode()))
        case = "ssh-drop" if name.startswith("ssh-drop-") else "ssh"
        phase = name[len(case) + 1:]
        job = self.jobs[case]
        token = document(job["plan"])["token"]
        test.assertIn("/opt/tui-ssh-" + token, command)
        test.assertNotIn("/opt/tui-collect-", command)
        test.assertEqual(review["plan"], sha(job["plan"]))
        if phase == "upload":
            test.assertEqual(files["plan.json"], job["plan"])
            test.assertEqual(files["supervisor.py"], recipe.task.SCRIPT.read_bytes())
            test.assertEqual(metadata, {"plan.json": job["plan"]})
            return Result(b"", "4" * 64, Path("unused"))
        if phase.startswith("status-"):
            raw = job["statuses"][int(phase.split("-")[1]) - 1]
        else:
            field = {"start": "submission", "collect": "archive"}.get(phase, phase)
            raw = job[field]
        raw = self.overrides.get(name, raw)
        test.assertNotIn("ssh ", command[:32])
        test.assertIsNotNone(check)
        if archive is None:
            check(raw)
        else:
            test.assertEqual(archive, document(job["seal"]))
            test.assertEqual(metadata, {"sealed.json": job["seal"]})
            test.assertEqual(review["archive"], archive["archiveSha256"])
            test.assertEqual(review["bytes"], archive["bytes"])
            with tempfile.TemporaryDirectory() as work:
                path = Path(work) / "original"
                path.write_bytes(raw)
                check(path)
        return Result(raw, sha(raw), Path("unused"))


class SshRecipeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        a = Bundle("ssh")
        b = Bundle("ssh-drop", offset=5000, boot=a.keys["boot"])
        cls.jobs = {"ssh": transfer(a), "ssh-drop": transfer(b)}
        stage, drivers, tree = (a.arguments[k] for k in ("packages", "scripts", "tree"))
        target, = (value for path, value in stage.items() if path.startswith("target/"))
        source, boot = a.keys["source"], a.keys["boot"]
        tokens = {x.keys["case"]: x.keys["token"] for x in (a, b)}
        ids = [str(uuid.UUID(int=i, version=4)) for i in (98765, 98766)]
        cls.guest = Guest(source, "ubuntu", "deb", ids[0], boot, 2233, {}, ids[1], target, tokens,
                          {key: key.encode() for key in drivers}, b"")
        pins = dict(source=source, boot=boot, runtimeSha256=a.arguments["runtime_sha256"],
                    inputSha256={**tree, **{DRIVERS + "/" + key: drivers[key] for key in recipe.task.HARNESS}})
        fresh = dict(source=source, mode="fresh", family="deb", targetSha256=target, manifestSha256=stage["manifest.json"],
                     stageSha256={k: v for k, v in stage.items() if k != "manifest.json"}, installedSha256={"target": tree})
        cls.inputs = recipe.Inputs(canonical(fresh), canonical(pins), sha(canonical(stage)), sha(canonical(drivers)),
                                   pins["runtimeSha256"], recipe.task.SCRIPT.read_bytes(),
                                   Path(recipe.retirement.__file__).read_bytes())

    def test_exact_20_approved_observations(self):
        session = Replay(self, self.jobs)
        proof = recipe.run(session, self.guest, self.inputs)
        self.assertEqual(list(proof["cases"]), ["ssh", "ssh-drop"])
        self.assertEqual(len(session.steps), 20)
        self.assertEqual(session.steps.count("ssh-start"), 1)
        self.assertEqual(session.steps.count("ssh-drop-start"), 1)
        self.assertEqual(session.steps[-1], "ssh-drop-cleanup")
        self.assertIsNone(session.pending)

    def test_only_the_two_bound_immutable_programs_and_packages(self):
        for key in ("observer", "supervisor", "stage_sha256", "drivers_sha256", "runtime_sha256"):
            session = Replay(self, self.jobs)
            bad = getattr(self.inputs, key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                recipe.run(session, self.guest, replace(self.inputs, **{key: bad[:-1]}))
            self.assertEqual(session.steps, [])
        for bad in (replace(self.guest, target="0" * 64), replace(self.guest, family="rpm"),
                    replace(self.guest, tokens={k: self.guest.boot for k in self.guest.tokens})):
            session = Replay(self, self.jobs)
            with self.assertRaises(ValueError):
                recipe.run(session, bad, self.inputs)
            self.assertEqual(session.steps, [])

    def test_never_advance_past_a_lost_start_stale_status_or_wrong_seal(self):
        job = self.jobs["ssh"]
        replays = {
            "ssh-start": b"",
            "ssh-status-003": job["statuses"][0],
            "ssh-status-004": data(dict(document(job["statuses"][-1]), cleanup=False)),
            "ssh-seal": recipe.task.canonical({**document(job["seal"]), "bytes": True}),
            "ssh-collect": job["archive"][:-1],
            "ssh-cleanup": b"{}\n",
            "ssh-drop-start": job["submission"],
        }
        for name, response in replays.items():
            session = Replay(self, self.jobs)
            session.overrides[name] = response
            with self.subTest(step=name), self.assertRaises(ValueError):
                recipe.run(session, self.guest, self.inputs)
            self.assertEqual(session.steps[-1], name)
            self.assertEqual(session.steps.count(name), 1)
