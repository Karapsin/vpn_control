"""Join synthetic transcript and retirement records. All command text stays inert."""
from contextlib import contextmanager
from dataclasses import replace
import io
from pathlib import Path
import shlex
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

if sys.platform != "linux":
    raise unittest.SkipTest("The installed terminal supervisor requires Linux")

from scripts import test_linux_tui_closure as history
from scripts.integration import linux_tui_journal as reader
from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration import linux_tui_session as session
from scripts.integration.linux_tui_profiles import CASES
from scripts.integration.linux_tui_recipe import canonical, document, sha
from scripts.integration.linux_tui_records import Records, encode

NOW = int(history.START + 3) * 10**9
GUEST = history.GUEST
DEPLOYMENT = history.DEPLOYMENT


class Synthetic:
    """Supply predetermined decisions and responses to the real transcript recorder."""

    def approve(self, phase, request):
        row = phase.get("request")
        phase.put("decision.json", encode(dict(operation=str(uuid.uuid4()), request=request,
                                               approve=row["phase"], issued=NOW)))

    @contextmanager
    def issue(self, index, operation, intent):
        yield self

    def invoke(self, folder, remote, send):
        folder.put("out", b"fixture")
        folder.put("err", b"")
        folder.put("exit", b"0")

    def complete(self, digest):
        pass


def phases(case):
    if case.update:
        return [("prepare", 4), ("cancel", 3), ("install", 1), ("seal", 4), ("collect", 1)]
    pairs = [("package-exercise", 10), ("package-collect", 1)]
    if case.profile == "live-ssh":
        pairs += [("autostart-exercise", 5), ("autostart-collect", 1), ("live-exercise", 11), ("live-collect", 1)]
        for task in ("ssh", "ssh-drop"):
            for action in ("upload", "preflight", "start", "status-001", "status-002", "seal", "collect", "cleanup"):
                pairs.append((task + "-" + action, 1))
    return pairs


class Completed(history.Retired):
    def __init__(self, path, key, route):
        self.base = Records(path)
        self.journal = self.base.folder(DEPLOYMENT, create=True)
        self.exercise = self.journal.folder("exercise", create=True)
        self.case, self.route = CASES[key], route
        super().__init__(self.case.profile, self.case.distribution, warning=self.case.distribution == "fedora")
        self.add_claim(history.IDLE, "idle", self.binding)
        self.add_claim(history.TERMINAL, "terminal", self.idle_pin)
        self.tree = path / self.manifest["directory"]
        self.tree.mkdir(parents=True, mode=0o700)
        for key, raw in self.records.items():
            if key != "guest_check.py":
                target = self.tree / key[5:] if key.startswith("tree/") else self.journal.path / key
                target.write_bytes(raw)
                target.chmod(0o600)
        self.args = self.journal, self.scope, self.boot, self.transcript, self.data

    def put(self, name, row):
        if name == "member":
            row["deployment"].update({key: self.manifest[key] for key in ("directory", "sourceSha", "sshPort")})
        return super().put(name, row)

    def add_claim(self, op, kind, anchor):
        self.base.put("op-" + op + ".json", encode(dict(operationId=op, kind=kind,
                                                       deployment=DEPLOYMENT, anchor=anchor)))

    def bind(self, distro, warning):
        m = self.manifest
        m.update(repo=str(self.base.path), directory=".runtime/linux-kvm-" + DEPLOYMENT[:8] + "/exercise",
                 hostAlias="archlinux", operator="test", uid=1000, memoryBytes=6 << 30,
                 headroomBytes=11 << 30, bootstrapBytes=20 << 30)
        self.manifest_pin = sha(encode(m))
        self.plan = self.put("plan", dict(document(self.records["plan.json"]), manifest=m))
        super().bind(distro, warning)
        self.scope = session.Scope(m["sourceSha"], "example", self.case.case_id, self.route,
                                   DEPLOYMENT, GUEST, str(uuid.uuid4()), self.binding, "b" * 64)
        program = self.records["guest_check.py"]
        self.boot = link.Boot(self.plan, m["role"], distro, self.profile, m["packageSha256"], m["packageBytes"],
                              sha(program), "d" * 64, program)
        self.put("channel", dict(plan=self.plan))
        self.put("foreground", dict(plan=self.plan, pid=711))
        op = str(uuid.uuid4())
        self.add_claim(op, "bind", self.member)
        ask = self.put("ask-bind", dict(plan=self.plan, phase="bind", anchor=self.member, review=None,
                                        operationId=op, decision="--confirm-owned-readiness", issued=history.START + 2))
        self.put("intent-probe", dict(plan=self.plan, when=history.START + 2, approval=ask))
        self.put("intent-ready", dict(plan=self.plan, when=history.START + 2, guest=self.registration))
        cloud = document(self.records["binding.json"])["cloud"]
        for mode, value, args in (("probe", self.observed, {}), ("ready", cloud, dict(expected=self.observed))):
            self.records[mode + ".out"] = encode(value)
            self.records[mode + ".err"] = b""
            command = shlex.join(("/usr/bin/python3", "-IBS", "-c", program.decode(), mode, canonical(args).decode()))
            self.put(mode + "-result", dict(exit=0, command=sha(command.encode())))

    def result(self, jobs):
        case, m = self.case, self.manifest
        proofs, fixture, seals = {}, {}, []
        if case.update:
            rows = {name: dict(restored=True) for name in case.expected}
            rows[case.expected[-1]].update(job=history.JOB, protected=dict(phase="SUCCEEDED", code="OK"))
            proofs[self.profile] = dict(source=m["sourceSha"], cases=rows, boot=GUEST, distribution=case.distribution,
                                        correlation=self.scope.correlation, fixtureSourceSha256="8" * 64,
                                        artifacts=dict(targetPackage="sha256-" + self.boot.target))
            fixture = dict(boot=GUEST, jobId=history.JOB, pid=912, ticks=1117, readySha256="5" * 64,
                           fingerprint="8" * 64, settleSha256=jobs[8]["receipt"])
        else:
            proofs[case.mode] = dict(source=m["sourceSha"], family=case.family, mode=case.mode,
                                     targetSha256=self.boot.target, archiveSha256="1" * 64)
            seals.append(dict(archiveSha256="1" * 64))
            if case.profile == "live-ssh":
                proofs.update({"live-inputs": dict(boot=GUEST, source=m["sourceSha"]),
                               "autostart": dict(pending="live", verifiedTransfer="2" * 64),
                               "live": dict(proofSha256="3" * 64), "ssh-pair": dict(proofSha256="4" * 64)})
                pair = [dict(request=dict(case=key, boot=GUEST)) for key in ("ssh", "ssh-drop")]
                seals.extend([dict(archive="2" * 64), dict(archive="6" * 64), *pair])
                fixture = dict(boot=GUEST, pid=912, ticks=1117, readySha256="5" * 64,
                               stopReceiptSha256=jobs[24]["receipt"], liveArchiveSha256="6" * 64, ssh=pair)
        return dict(proofs=proofs, fixture=fixture, seals=seals, cases=list(case.expected))

    def record(self):
        recorder = session.Transcript(self.exercise, self.scope, link.guard(self.observed), operator=Synthetic())
        with patch.object(session, "time", SimpleNamespace(time_ns=lambda: NOW)):
            for phase, count in phases(self.case):
                recorder.approve(phase, dict(rows=count))
                for _ in range(count):
                    index = len(recorder.jobs)
                    names = {8: "settle-fixture"} if self.case.update else {24: "traffic-stop"}
                    key = phase if phase.startswith("ssh") else names.get(index, "step-" + str(index))
                    recorder.step(key, "inert", check=lambda raw: None)
        data = self.result(recorder.jobs)
        return recorder.finish(data), data

    def reviewed(self):
        self.transcript, self.data = self.record()
        for row in self.transcript["approvals"]:
            phase = self.exercise.folder(row["path"])
            op = phase.get("decision")["operation"]
            self.add_claim(op, "approve", sha(phase.read("request.json")))
        self.operations = []
        for job in self.transcript["jobs"]:
            op = job["operation"]
            self.add_claim(op, "work", self.binding)
            work = self.put("work-" + op, dict(operationId=op, binding=self.binding, index=job["index"],
                                               intent=job["intent"]))
            done = self.put("done-" + op, dict(request=work, exit=0, receipt=job["receipt"]))
            self.operations.append(dict(intent=work, completion=done, receipt=job["receipt"]))
        self.fixture = self.data["fixture"]
        base = {k: v for k, v in self.fixture.items() if k != "ssh"}
        proofs = {k: self.put("proof-" + k, v) for k, v in self.data["proofs"].items()}
        self.review = self.put("review", dict(binding=self.binding, boot=GUEST, source=self.scope.source,
                                               target=self.boot.target, bytes=self.boot.size, profile=self.profile,
                                               operations=self.operations, proofs=proofs, fixture=base,
                                               verified=True, reconciled=True))

    def closed(self, run_exit=b"0\n"):
        return reader.closed(*self.args, run_exit=run_exit)


class Installed(Completed):
    """Run the actual package procedure and independent cold reader on a synthetic Arch archive."""

    def bind(self, distro, warning):
        from scripts import test_linux_tui_package_recipe as sample
        self.guest, self.inputs = sample.fixture(self.case.family, self.case.mode)
        self.manifest.update(sourceSha=self.guest.source, packageSha256=self.guest.target,
                             packageBytes=self.inputs.target_bytes, sshPort=self.guest.port)
        super().bind(distro, warning)

    def record(self):
        from scripts import test_linux_tui_package_recipe as sample
        guest = replace(self.guest, boot=GUEST, tokens={self.case.mode: str(uuid.uuid4())},
                        correlation=self.scope.correlation, cloud=dict(guestBootId=GUEST, cloudInit="done"))
        stub = sample.SessionStub(self.base.path, guest, self.inputs)

        class Package(Synthetic):
            def invoke(self, folder, remote, send):
                intent = folder.get("submission")
                key = intent["task"]
                if send:
                    blob = io.BytesIO()
                    send(blob)
                    assert sha(blob.getvalue()) == intent["transfer"]["sha256"]
                    if key.startswith("upload-collect-"):
                        stub.prepare({sample.ARCHIVE: guest.collector, "plan.json": folder.read("plan.json")})
                    raw = b"".join(f"{h}  ./{k}\n".encode() for k, h in sorted(folder.get("expected").items()))
                else:
                    raw = stub.response(key)
                folder.put("out", raw)
                folder.put("err", b"")
                folder.put("exit", b"0")

        args = self.exercise, self.scope, link.guard(self.observed), guest, self.inputs
        with patch.object(session, "time", SimpleNamespace(time_ns=lambda: NOW)), patch.object(sample, "BOOT", GUEST):
            profiles.run(*args, operator=Package())
        return profiles.run(*args)


class JournalTest(unittest.TestCase):
    def setUp(self):
        fake = SimpleNamespace(ALIAS="archlinux", OPERATOR="test", MEMORY=6 << 30,
                               private_dir=lambda path: [1, 19, 1000, 1000, 16832],
                               installer=SimpleNamespace(image_spec=lambda distro: {"sha256": "e" * 64}))
        for field, value in (("guest", fake), ("os", SimpleNamespace(getuid=lambda: 1000, geteuid=lambda: 1000))):
            mock = patch.object(link, field, value)
            mock.start()
            self.addCleanup(mock.stop)

    def history(self, key="T02", route="direct", fixture=Completed):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        return fixture(Path(root.name).resolve(), key, route)

    def test_real_cold_package_result_and_both_foreground_exit_copies(self):
        item = self.history("T03", fixture=Installed)
        self.assertEqual(len(item.data["proofs"]["fresh"]["receiptSha256"]), 442)
        path = item.journal.path / "run.exit"
        path.write_bytes(b"0\n")
        path.chmod(0o600)
        self.assertEqual(item.closed()["releasedSha256"], item.release)
        path.write_bytes(b"1\n")
        with self.assertRaises(ValueError):
            item.closed()

    def test_rehashed_approvals_must_fit_the_original_guest_timeline(self):
        current = sys.modules[__name__]
        with patch.object(current, "NOW", NOW - 2 * 10**9):
            early = self.history()
        with self.assertRaises(ValueError):
            reader.review(*early.args)
        with patch.object(current, "NOW", NOW + 2 * 10**9):
            late = self.history()
        with self.assertRaises(ValueError):
            late.closed()

    def test_wrong_role_or_reordered_valid_phases(self):
        item = self.history()
        with self.assertRaises(ValueError):
            reader.review(item.journal, item.scope, replace(item.boot, role="other"), *item.args[3:])
        with patch.object(sys.modules[__name__], "phases", return_value=[("package-collect", 1),
                                                                        ("package-exercise", 10)]):
            reordered = self.history()
        with self.assertRaises(ValueError):
            reader.review(*reordered.args)

    def test_exact_review_and_retirement_for_each_kind(self):
        for key, route in (("T01", "direct"), ("T02", "direct"), ("T04", "mcp"), ("T08", "direct"),
                           ("T10", "mcp"), ("T15", "direct")):
            with self.subTest(key=key):
                item = self.history(key, route)
                original = {p: p.read_bytes() for p in item.base.path.rglob("*") if p.is_file()}
                expected = reader.review(*item.args)
                self.assertEqual(encode(expected), item.records["review.json"])
                self.assertEqual(expected["operations"], item.operations)
                self.assertNotIn("ssh", expected["fixture"])
                final = item.closed()
                self.assertEqual(final["releasedSha256"], item.release)
                self.assertEqual(final["operations"], len(item.operations))
                self.assertEqual(original, {p: p.read_bytes() for p in item.base.path.rglob("*") if p.is_file()})

    def test_draft_does_not_need_or_publish_supervisor_decisions(self):
        item = self.history()
        for key in ("review", "proof-fresh", "ask-idle", "ask-terminal", "released"):
            (item.journal.path / (key + ".json")).unlink()
        before = item.journal.inventory()
        self.assertEqual(sha(encode(reader.review(*item.args))), item.review)
        self.assertEqual(item.journal.inventory(), before)
        with self.assertRaises(ValueError):
            item.closed()

    def test_missing_approval_work_or_unrecorded_effect(self):
        item = self.history()
        phase = item.exercise.folder(item.transcript["approvals"][0]["path"])
        first = item.transcript["jobs"][0]
        paths = [phase.path / name for name in ("request.json", "decision.json", "accepted.json")]
        ops = phase.get("decision")["operation"], first["operation"], item.journal.get("ask-bind")["operationId"]
        paths.extend(item.base.path / ("op-" + op + ".json") for op in ops)
        paths.extend(item.journal.path / (kind + first["operation"] + ".json") for kind in ("work-", "done-"))
        paths.extend(item.exercise.path / "000-step-0" / key for key in
                     ("submission.json", "receipt.json", "command", "out", "exit", "err"))
        for path in paths:
            raw = path.read_bytes()
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                path.write_bytes(b"{}\n")
                reader.review(*item.args)
            path.write_bytes(raw)
        item.journal.put("work-" + str(uuid.uuid4()) + ".json", b"{}\n")
        with self.assertRaises(ValueError):
            reader.review(*item.args)

    def test_scope_and_commitments_cannot_be_substituted(self):
        item = self.history()
        for field, value in (("route", "mcp"), ("route", "other"), ("case", "T03"), ("inputs", "e" * 64)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                reader.review(item.journal, replace(item.scope, **{field: value}), *item.args[2:])
        with self.assertRaises(ValueError):
            reader.review(item.journal, item.scope, replace(item.boot, observer=b"changed"), *item.args[3:])
        with self.assertRaises(ValueError):
            reader.review(*item.args[:-1], dict(item.data, fixture={"changed": True}))
        item.journal.put("hold.json", encode({}))
        with self.assertRaises(ValueError):
            reader.review(*item.args)

    def test_closed_requires_original_review_tree_and_terminal_claims(self):
        item = self.history()
        for exit_code in (b"0", b"0\r\n", b"00\n", b"1\n", bytearray(b"0\n")):
            with self.subTest(exit=exit_code), self.assertRaises(ValueError):
                item.closed(exit_code)
        for path in (item.journal.path / "review.json", item.journal.path / "proof-fresh.json",
                     item.base.path / ("op-" + history.IDLE + ".json"),
                     item.base.path / ("op-" + history.TERMINAL + ".json"),
                     item.tree / "exit.json", item.journal.path / "terminal.out"):
            raw = path.read_bytes()
            with self.subTest(record=path.name), self.assertRaises(ValueError):
                path.write_bytes(raw + b"\n")
                item.closed()
            path.write_bytes(raw)
        self.assertEqual(item.closed()["foregroundExit"], 0)

    def test_rehashed_proof_cannot_change_package_install_or_ssh_binding(self):
        original = Completed.result

        def changed(item, jobs):
            data = original(item, jobs)
            if item.case.update:
                data["proofs"][item.profile]["artifacts"]["targetPackage"] = "sha256-" + "0" * 64
            elif item.profile == "live-ssh":
                data["fixture"]["ssh"].reverse()
            else:
                data["proofs"][item.profile]["targetSha256"] = "0" * 64
            return data

        with patch.object(Completed, "result", changed):
            for key in ("T01", "T04", "T07"):
                item = self.history(key)
                with self.subTest(case=key), self.assertRaises(ValueError):
                    reader.review(*item.args)


if __name__ == "__main__":
    unittest.main()
