"""No launch, path override, authority mutation or transport in a runner readback."""
from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

if sys.platform != "linux" or os.geteuid() == 0:
    raise unittest.SkipTest("The installed application proof requires unprivileged Linux")

from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration import linux_tui_runner as runner
from scripts.integration.linux_tui_recipe import document, sha
from scripts.integration.linux_tui_records import Records, encode
from scripts.integration.linux_tui_session import Scope


def unique():
    return str(uuid4())


class RunnerTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Records(Path(temporary.name).resolve())
        self.build = dict(correlationId=unique(),sourceSha="d"*40)
        self.frozen = dict(schemaVersion=1, build=self.build, profile="linux-installed-tui",
                           cases=profiles.definition())
        self.intent = dict(caseId="T01", deploymentId=unique(), correlationId=unique(), route="direct",
                           role="tuismoke", sourceSha=self.build["sourceSha"],buildId=self.build["correlationId"])
        self.guest = unique()

    def mapping(self, **fields):
        return runner._mapping(self.frozen, dict(self.intent,**fields), self.guest, "e"*64, "f"*64)

    def test_digest_uses_every_input_route_and_phase(self):
        row = self.mapping()
        self.assertEqual(self.mapping(), row)
        for arguments in (dict(route="mcp"), dict(caseId="T02"), dict(deploymentId=unique()),
                          dict(correlationId=unique())):
            self.assertNotEqual(row["anchor"],self.mapping(**arguments)["anchor"])
        for bad in (dict(route="direct2"),dict(correlationId=self.guest),dict(deploymentId=self.guest),
                    dict(deploymentId=self.build["correlationId"]),dict(buildId=unique()),dict(sourceSha="a"*40)):
            with self.assertRaises(ValueError):
                self.mapping(**bad)
        self.frozen["packages"] = {"x":1}
        self.assertNotEqual(row["anchor"],self.mapping()["anchor"])
        self.frozen["cases"][0]["outcomes"].pop()
        with self.assertRaises(ValueError):
            self.mapping()

    def session(self, key):
        data = self.mapping(caseId=key)
        scope = Scope(**data["scope"])
        case = profiles.CASES[key]
        boot = link.Boot(data["plan"],data["role"],case.distribution,case.profile,"8"*64,100,"a"*64,"9"*64,b"")
        return runner.Session(scope,boot,self.root.folder(key.lower(),create=True),{}, {}, {})

    def test_create_once_before_the_first_effect(self):
        for key in ("T01","T04","T13"):
            session = self.session(key)
            row = runner._start(session,live=True)
            self.assertEqual(row,runner._start(session,live=False))
            self.assertEqual(row["observer"],os.getpid())
            self.assertEqual(set(row["tokens"]),set(profiles.CASES[key].tokens))
            with self.assertRaises(FileExistsError):
                runner._start(session,live=True)
            other = replace(session,scope=replace(session.scope,route="mcp"))
            with self.assertRaises(ValueError):
                runner._start(other,live=False)

    def test_unknown_or_conflicting_start(self):
        for i, patch in enumerate((dict(tokens={"fresh":unique()}),dict(observer=True),
                                    dict(admitted=2**95), dict(override="shell"))):
            session = self.session(f"T{i+1:02d}")
            record = dict(tokens={key:unique() for key in session.case.tokens},
                          admitted=10, observer=123, scope=session.scope.anchor())
            session.records.put("start.json",encode(dict(record,**patch)))
            with self.assertRaises(ValueError):
                runner._start(session,live=False)

    def test_only_the_original_reservation_must_have_retired(self):
        current = dict(id="env-"+"a"*32,environment="linux-tui-"+self.intent["deploymentId"],
                       hostAlias="local", token="t"*32, operator="worker")
        def observe(rows, key):
            records = self.root.folder(key,create=True)
            records.put("reservations.json",encode(dict(version=1,reservations=rows)))
            runner._released(records,self.intent["deploymentId"],current["id"])
        observe([], "empty")
        distinct = dict(current,id="env-"+"b"*32,environment="linux-tui-"+unique())
        observe([distinct],"other")
        for index,row in enumerate((current,dict(current,environment=distinct["environment"]),
                                    dict(current,id=distinct["id"]))):
            with self.assertRaises(ValueError):
                observe([row],f"active-{index}")

    def test_original_probe_hold_is_reported_before_loading_an_absent_handoff(self):
        deployment = self.intent["deploymentId"]
        parent = self.root.path / ".rag_index" / "linux-tui-boots"
        parent.mkdir(mode=0o700, parents=True)
        journal = Records(parent).folder(deployment, create=True)
        journal.put("hold.json", encode(dict(phase="probe", plan="a" * 64, where="private", when=1)))
        before = journal.read("hold.json")
        with self.assertRaisesRegex(ValueError, "Guest readiness probe is held"):
            runner.identity(self.root.path, self.frozen, self.intent)
        self.assertEqual(journal.inventory(), {"hold.json"})
        self.assertEqual(before, journal.read("hold.json"))

    def test_fixed_journal_root_has_no_path_parameter(self):
        parent = self.root.path / ".rag_index/linux-tui-boots"
        parent.mkdir(mode=0o700,parents=True)
        for bad in ("..", "../outside", self.guest + "/child", "A"*32):
            with self.assertRaises(ValueError):
                runner.journal(self.root.path,bad)
        path = parent / self.guest
        path.mkdir(mode=0o700)
        self.assertEqual(runner.journal(self.root.path,self.guest).path,path)
        path.rmdir()
        path.symlink_to(self.root.path)
        with self.assertRaises(ValueError):
            runner.journal(self.root.path,self.guest)


class ObservationTest(unittest.TestCase):
    def test_original_review_without_current_build_authority_or_transport(self):
        from scripts import test_linux_tui_journal as history

        class Boot(history.Completed):
            def bind(self, distro, warning):
                plan = document(self.records["plan.json"])
                self.records["plan.json"] = encode(dict(plan, wrapper=sha(b"fixture")))
                super().bind(distro, warning)
                self.boot = replace(self.boot, wrapper=sha(b"fixture"))
                self.intent = dict(caseId=self.case.case_id, role=self.boot.role, buildId=unique(),
                                   deploymentId=self.scope.deployment, correlationId=self.scope.correlation,
                                   sourceSha=self.scope.source, route=self.route)
                supervisor = dict(wrapper=self.boot.wrapper, check=self.boot.check)
                target = dict(sha256=self.boot.target, bytes=self.boot.size)
                self.frozen = dict(schemaVersion=1, profile="linux-installed-tui", cases=profiles.definition(),
                                   build=dict(correlationId=self.intent["buildId"], sourceSha=self.scope.source),
                                   packages=dict(assets=dict(deb=target)), supervisors=dict(live=supervisor))
                self.scope = replace(self.scope, build=self.intent["buildId"], inputs=sha(encode(self.frozen)))

        fixture = history.JournalTest()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        item = fixture.history("T01", "mcp", fixture=Boot)
        root = item.base
        runtime = root.path / ".runtime"
        runtime.chmod(0o700)
        home = Records(runtime).folder("linux-tui-" + item.scope.build, create=True)
        suite = home.folder("supervisor", create=True).folder("live", create=True)
        suite.put("wrapper", b"fixture")
        checker = suite.path / "guest_check.py"
        checker.write_bytes(item.boot.observer)
        checker.chmod(0o600)
        boots = root.path / ".rag_index" / "linux-tui-boots"
        boots.mkdir(mode=0o700, parents=True)
        for path in [item.journal.path, *root.path.glob("op-*.json")]:
            path.rename(boots / path.name)
        records = runner.journal(root.path, item.scope.deployment)
        records.put("handoff.json", encode(runner._mapping(item.frozen, item.intent, item.scope.boot,
                                                          item.plan, item.binding)))
        start = dict(observer=732, admitted=history.NOW - 1, scope=item.scope.anchor(),
                     tokens={key: unique() for key in item.case.tokens})
        records.put("start.json", encode(start))
        args = root.path, item.frozen, item.intent
        session = runner._session(*args)
        summary, _ = runner._review(session, start, item.transcript, item.data)
        records.put("exercised.json", encode(summary))
        exit_file = records.path / "run.exit"
        exit_file.write_bytes(b"0\n")
        exit_file.chmod(0o600)
        args += (session.deployment(),)
        with patch.object(runner, "_check", side_effect=AssertionError), \
                patch.object(runner, "_run", side_effect=AssertionError), \
                patch.object(runner, "authority", side_effect=AssertionError):
            report = runner.observe(*args)
            self.assertEqual(report["closure"]["releasedSha256"], item.release)
            self.assertEqual(len(report["cases"]), 87)
            for path in (exit_file, records.path / "review.json", records.path / "proof-ssh-pair.json",
                         records.path / "exercise/000-step-0/out", records.path / "exercise/transcript.json"):
                with self.subTest(path=path):
                    old = path.read_bytes()
                    path.write_bytes(b"1\n")
                    with self.assertRaises(ValueError):
                        runner.observe(*args)
                    path.write_bytes(old)
