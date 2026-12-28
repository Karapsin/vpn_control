"""Run each synthetic terminal recipe through the actual recorder and read-only verifier."""
from dataclasses import replace
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The terminal transcript requires private Linux records")

from scripts import test_linux_tui_live_recipe as live
from scripts import test_linux_tui_package_recipe as package
from scripts import test_linux_tui_package_stage as stage
from scripts import test_linux_tui_session as sessions
from scripts import test_linux_tui_ssh_recipe as ssh
from scripts import test_linux_tui_update_recipe as update
from scripts.integration.linux_tui_recipe import sha
from scripts.integration.linux_tui_records import Records, encode
from scripts.integration.linux_tui_session import Scope, Transcript
from scripts.integration.linux_tui_upload import hashes


class Operator(sessions.Fake):
    """Only acknowledge the fixture's next phase and step. All commands remain inert text."""

    def __init__(self, case, order, phases, reply, wire):
        super().__init__()
        self.test, self.order, self.phases = case, order, phases
        self.reply, self.wire = reply, wire
        self.approved = []

    def approve(self, phase, request):
        row = phase.get("request")
        point = (row["index"], row["phase"])
        self.test.assertEqual(point, self.phases[len(self.approved)])
        self.test.assertEqual(point[0], len(self.completed))
        super().approve(phase, request)
        self.approved.append(point)

    def invoke(self, folder, remote, send):
        index = len(self.completed)
        label = self.order[index]
        self.test.assertEqual(len(self.approved), sum(start <= index for start, _ in self.phases))
        row = folder.get("submission")
        self.test.assertEqual((row["index"], row["task"]), (index, label))
        self.test.assertEqual(self.opened[-1], (index, row["operation"], sha(encode(row))))
        self.test.assertTrue(remote.startswith("guard && "))
        self.test.assertEqual(sha(remote.encode()), row["guarded"])
        stream = io.BytesIO()
        if send:
            send(stream)
        data = stream.getvalue()
        self.test.assertEqual(row["transfer"], dict(bytes=len(data), sha256=sha(data)))
        files = None
        if label.startswith("upload-") or label in ("ssh-upload", "ssh-drop-upload"):
            expected = folder.get("expected")
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                self.test.assertEqual(archive.getnames(), sorted(expected))
                self.test.assertTrue(all(m.isfile() and m.mode == 0o444 for m in archive))
                files = {m.name: archive.extractfile(m).read() for m in archive}
            self.test.assertEqual(hashes(files), expected)
        elif label == "update-prepare":
            self.test.assertEqual(data, self.wire)
        else:
            self.test.assertIsNone(send)
        raw = self.reply(label, folder.read("command").decode(), files)
        self.effects.append(label)
        folder.put("out", raw)
        folder.put("err", b"")
        folder.put("exit", b"0")


def uploaded(files):
    return "".join(f"{sha(v)}  ./{k}\n" for k, v in sorted(files.items())).encode()


class RecipeTranscripts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def exercise(self, run, guest, inputs, order, phases, reply, *, case="T01", wire=None):
        path = self.root / "records"
        path.mkdir(mode=0o700)
        scope = Scope(guest.source, "synthetic", case, "direct", guest.deployment, guest.boot,
                      guest.correlation, sha(b"synthetic binding"), sha(b"synthetic input inventory"))

        def perform(operator=None):
            transcript = Transcript(Records(path), scope, "guard", operator=operator)
            result = run(transcript, guest, inputs)
            return transcript.finish(result)

        owner = Operator(self, order, phases, reply, wire)
        recorded = perform(owner)
        self.assertEqual(list(phases), owner.approved)
        self.assertEqual(list(order), owner.effects)
        self.assertEqual(list(order), [job["name"] for job in recorded["jobs"]])
        self.assertEqual(owner.completed, [job["receipt"] for job in recorded["jobs"]])
        # Fresh Records, no operator. Rebuild the whole chain from the original files.
        self.assertEqual(recorded, perform())

    def test_package(self):
        guest, _, arguments = stage.fixture()
        inputs = stage.build(**arguments)
        sample = package.SessionStub(self.root, guest, inputs)
        order = ["init", "upload-pack", "upload-drivers-a", "install", "deps", "preflight", "exercise",
                 package.UPLOAD, package.PREFIX + "seal", package.PREFIX + "status", package.PREFIX + "collect"]

        def reply(label, command, files):
            if files is None:
                return sample.response(label)
            if label == package.UPLOAD:
                sample.prepare(files)
            else:
                self.assertEqual(files, inputs.files if label == "upload-pack" else guest.drivers)
            return uploaded(files)

        phases = [(0, "package-exercise"), (10, "package-collect")]
        self.exercise(package.recipe.run, guest, inputs, order, phases, reply)

    def test_autostart_and_live(self):
        base = live.Fixture()
        sample = live.Stub(base, self.root)
        guest = replace(base.guest, correlation=str(uuid.UUID(int=9001, version=4)))

        def reply(label, command, files):
            return sample.upload(files) if files else sample.reply(label)

        phases = [(0, "autostart-exercise"), (5, "autostart-collect"), (6, "live-exercise"), (17, "live-collect")]
        self.exercise(live.recipe.run, guest, base.inputs, live.ORDER, phases, reply)

    def test_ssh_route_and_drop(self):
        class Sample(ssh.SshRecipeTest):
            """Keep the original fixture data local to this run."""

        Sample.setUpClass()
        steps = ("upload", "preflight", "start", "status-001", "status-002", "status-003", "status-004",
                 "seal", "collect", "cleanup")
        order = [f"{case}-{step}" for case in ("ssh", "ssh-drop") for step in steps]

        def reply(label, command, files):
            case = "ssh-drop" if label.startswith("ssh-drop-") else "ssh"
            job = Sample.jobs[case]
            key = label.removeprefix(case + "-")
            if key == "upload":
                self.assertEqual(files, {"supervisor.py": Sample.inputs.supervisor, "plan.json": job["plan"]})
                return uploaded(files)
            if key.startswith("status-"):
                return job["statuses"][int(key[-3:]) - 1]
            return job[{"start": "submission", "collect": "archive"}.get(key, key)]

        self.exercise(ssh.recipe.run, Sample.guest, Sample.inputs, order, list(enumerate(order)), reply)

    def test_updater(self):
        sample = update.Offline(self, self.root, "ubuntu", "keyboard")

        def reply(label, command, files):
            options = {"files": files} if files else {}
            sample.steps[label] = (command, options)
            sample.responses[label] = sample.response(label, command, options)
            return sample.responses[label]

        self.exercise(update.recipe.run, sample.guest, sample.inputs, update.ORDER, update.APPROVALS, reply,
                      case="T07", wire=sample.inputs.stage.wire)


if __name__ == "__main__":
    unittest.main()
