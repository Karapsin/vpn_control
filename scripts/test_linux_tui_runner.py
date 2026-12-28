"""No launch, path override, authority mutation or transport in a runner readback."""
from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

if sys.platform != "linux" or os.geteuid() == 0:
    raise unittest.SkipTest("The installed application proof requires unprivileged Linux")

from scripts.integration import linux_tui_link as link
from scripts.integration import linux_tui_profiles as profiles
from scripts.integration import linux_tui_runner as runner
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
