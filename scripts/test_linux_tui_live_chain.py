"""One offline T01 transcript with an xz DEB, synthetic replies and no transport."""
from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.platform != "linux":
    raise unittest.SkipTest("The terminal transcript requires private Linux records")

from scripts import test_linux_tui_live_inputs as deb
from scripts import test_linux_tui_live_recipe as live
from scripts import test_linux_tui_package_recipe as package
from scripts import test_linux_tui_package_stage as stage
from scripts import test_linux_tui_ssh_evidence as ssh
from scripts import test_linux_tui_ssh_pair as pair
from scripts import test_linux_tui_transcripts as transcripts
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration.linux_tui_recipe import DRIVERS, HOME, canonical, document, sha
from scripts.integration.linux_tui_records import Records
from scripts.integration.linux_tui_session import Scope
from scripts.integration.linux_tui_upload import hashes


FRESH = ["init", "upload-pack", "upload-drivers-a", "install", "deps", "preflight", "exercise",
         package.UPLOAD, package.PREFIX + "seal", package.PREFIX + "status", package.PREFIX + "collect"]
SSH = [f"{case}-{step}" for case in ("ssh", "ssh-drop") for step in
       ("upload", "preflight", "start", "status-001", "status-002", "status-003", "status-004",
        "seal", "collect", "cleanup")]
ORDER = FRESH + live.ORDER + SSH
PHASES = [(0, "package-exercise"), (10, "package-collect"), (11, "autostart-exercise"),
          (16, "autostart-collect"), (17, "live-exercise"), (28, "live-collect"), *enumerate(SSH, 29)]


class LiveChain(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        traffic = live.Fixture()
        boot = traffic.guest.boot
        guest, _, args = stage.fixture()
        # Use the JAR name and source revision of the synthetic SSH producer throughout.
        jar, app = "opt/vpn-control/lib/app/desktopApp-12de34.jar", deb.jar()
        artifact = deb.deb(deb.packed([(deb.BIN, deb.LAUNCHER), (jar, app)]))
        self.tree = {"/" + deb.BIN: sha(deb.LAUNCHER), "/" + jar: sha(app)}
        index = {name: sha(name.encode()) for name in package.TARGETS.values()}
        index[package.TARGETS["deb"]] = sha(artifact)
        index[package.RUNTIME] = sha(deb.PAYLOAD)
        args.update(source="3" * 40, target=artifact,
                    artifact_index="".join(f"{h}  {k}\n" for k, h in index.items()).encode())
        self.inputs = stage.build(**args)
        drivers = hashes(guest.drivers)
        pins = hashes(dict(self.inputs.files)) | drivers
        pins.update(launcher=sha(deb.LAUNCHER), app=sha(app), runtime=sha(deb.PAYLOAD))
        # Supply this inventory to the test producer before it creates either task.
        with patch.object(ssh, "digest", lambda key: pins.get(key, sha(key.encode()))):
            jobs = [ssh.Bundle(case, boot=boot, offset=start) for case, start in (("ssh", 500), ("ssh-drop", 5000))]
        self.jobs = {job.keys["case"]: pair.transfer(job) for job in jobs}
        tokens = live.TOKENS | guest.tokens | {job.keys["case"]: job.keys["token"] for job in jobs}
        self.guest = replace(guest, source=args["source"], boot=boot, cloud=dict(guestBootId=boot, cloudInit="done"),
                             target=sha(artifact), tokens=tokens)
        traffic.guest = self.guest
        self.assets = profiles.Continuation(
            len(deb.PAYLOAD), sha(deb.PAYLOAD), traffic.inputs.observer,
            ssh.task.SCRIPT.read_bytes(), Path(profiles.ssh.retirement.__file__).read_bytes(),
        )
        self.scope = Scope(args["source"], "synthetic", "T01", "direct", guest.deployment, boot, guest.correlation,
                           traffic.inputs.binding, self.inputs.manifest_sha256)
        self.fresh = package.SessionStub(self.root, self.guest, self.inputs)
        self.fresh.mutate_files = self.installed
        self.live = live.Stub(traffic, self.root)
        traffic.request["driver"] = drivers["scripts/integration/linux_acceptance_traffic.py"]
        manifest = self.tree | {f"{DRIVERS}/{key}": drivers[key] for key in ssh.task.HARNESS}
        for files in traffic.parts.values():
            for path in files:
                if path.endswith("/inputs.json"):
                    files[path] = canonical(manifest)

    def installed(self, files):
        """Generate the package and traffic identities before sealing the synthetic journal."""
        target, status = "tui/target/result.json", "tui/installed.json"
        report = dict(document(files[target]), tree=self.tree)
        files[target] = package.line(report)
        files[status] = package.line(dict(document(files[status]), installations={"target": report}))
        for term in ("pty", "xterm"):
            key = package.ROOT + term + "/inputs.json"
            stage_files = {k: v for k, v in document(files[key]).items() if k.startswith(package.PACK + "/")}
            files[key] = package.line(stage_files | self.tree)
        owner = self.live.base
        owner.request["installed"] = sha(files[status])
        owner.row["intent"] = sha(canonical(owner.request))
        generation = {k: v for k, v in owner.row.items() if k != "readySha256"}
        owner.stop["waited"]["generation"] = sha(canonical(generation))

    def reply(self, name, command, files):
        if name in FRESH:
            if name == "install":
                return package.line(dict(boot=self.guest.boot, evidence=HOME, installed=["target"],
                                         manifestSha256=self.inputs.manifest_sha256))
            if files is None:
                return self.fresh.response(name)
            if name == package.UPLOAD:
                self.fresh.prepare(files)
            else:
                self.assertEqual(files, self.inputs.files if name == "upload-pack" else self.guest.drivers)
            return transcripts.uploaded(files)
        if name in live.ORDER:
            return self.live.upload(files) if files else self.live.reply(name)
        case = "ssh-drop" if name.startswith("ssh-drop-") else "ssh"
        job, action = self.jobs[case], name.removeprefix(case + "-")
        if action == "upload":
            self.assertEqual(files, {"supervisor.py": self.assets.ssh_owner, "plan.json": job["plan"]})
            return transcripts.uploaded(files)
        if action.startswith("status-"):
            return job["statuses"][int(action[-3:]) - 1]
        return job[{"start": "submission", "collect": "archive"}.get(action, action)]

    def run_profile(self, operator=None):
        return profiles.run(Records(self.root), self.scope, "guard", self.guest, self.inputs,
                            assets=self.assets, operator=operator)

    def test_one_transcript_from_deb_to_both_ssh_closures(self):
        owner = transcripts.Operator(self, ORDER, PHASES, self.reply, None)
        # Only the reference digest changes. The reader still hashes the runtime inside this exact DEB.
        with patch.object(profiles.live, "_RUNTIME", self.assets.runtime_sha256):
            transcript, data = self.run_profile(owner)
            self.assertEqual(self.run_profile(), (transcript, data))
        self.assertEqual(owner.approved, PHASES)
        self.assertEqual(owner.effects, ORDER)
        self.assertEqual(owner.completed, [row["receipt"] for row in transcript["jobs"]])
        labels = [f"{term}-{method}-{case}" for term in ("pty", "xterm")
                  for method in package.samples.METHODS for case in package.samples.CASES]
        labels.extend(f"{term}-{method}-{case}" for part in ("autostart", "live")
                      for _, _, case, term, method in live.samples.layout(part))
        labels.extend(row["case"] for job in self.jobs.values() for row in document(job["statuses"][-1])["completed"])
        self.assertEqual(data["cases"], labels)
        self.assertEqual((len(transcript["jobs"]), len(transcript["approvals"]), len(set(labels))), (49, 26, 87))
        proofs = data["proofs"]
        self.assertEqual(proofs["fresh"]["installedSha256"]["target"], self.tree)
        self.assertEqual(proofs["fresh"]["receiptSha256"]["tui/installed.json"], self.live.base.request["installed"])
        self.assertEqual(proofs["live-inputs"]["boot"], self.guest.boot)
        self.assertEqual(set(proofs["ssh-pair"]["cases"]), {"ssh", "ssh-drop"})
        self.assertEqual(data["seals"][3:], data["fixture"]["ssh"])

    def test_original_runtime_pin_rejects_the_tiny_fixture_after_the_fresh_receipt(self):
        owner = transcripts.Operator(self, ORDER, PHASES, self.reply, None)
        with self.assertRaisesRegex(ValueError, "Invalid Ubuntu live identity or artifact binding"):
            self.run_profile(owner)
        self.assertEqual(owner.approved, PHASES[:2])
        self.assertEqual(owner.effects, FRESH)
        self.assertFalse(Records(self.root).contains("result.json"))


if __name__ == "__main__":
    unittest.main()
