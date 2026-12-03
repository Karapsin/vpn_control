"""Extract the exact V3 start block and exercise stock settle over the inert console peer."""
from pathlib import Path
import base64
import hashlib
import io
import json
import os
import stat
import subprocess
import types
import unittest
import uuid
import zipfile
from unittest import mock

from agent_tools import native_review_source_closure as custody
from agent_tools import windows_desktop_settle as settle
from agent_tools.tests import test_windows_desktop_settle as stock

FIXTURES = Path(__file__).with_name("fixtures") / "windows_protected_preflight_s4"
FRAGMENT_SHA256 = {'before': 'cfea8eaed62378e79ffb88c8b6e69a5bb0cae42797959d9fd1c5fe2099b19e01', 'fixed': 'f0eeba53b7cc73ab5638d1b5243d586de31b78d4a6f40a2b16f7318bc08149cb'}


def controller_fragment(variant):
    raw = (FIXTURES / f"v3-start.{variant}.source").read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != FRAGMENT_SHA256[variant]:
        raise AssertionError("the exact reviewed action-boundary source changed")
    return compile(raw, f"exact-v3-{variant}-start-boundary", "exec")


with zipfile.ZipFile(io.BytesIO(base64.b64decode((FIXTURES / "native-evidence.b64").read_bytes()))) as original:
    native = original.read("event-000007-update-interactive-desktop-unsettled.json")
observed_event = json.loads(native)["value"]
assert observed_event["reason"] == "shell-surface" and observed_event["promptRequested"] is False
actual_search = {key: observed_event["foreground"][key] for key in ("pid", "className")}

@unittest.skipUnless(os.name == "posix", "the stock Windows VM host journals use POSIX file custody")
class ProtectedSequenceTests(unittest.TestCase):
    def setUp(self):
        self.transport = stock.LocalTests()
        self.transport.setUp()
        self.addCleanup(self.transport.doCleanups)
        self.flow = stock.FlowBase()
        self.flow.setUp()
        self.addCleanup(self.flow.doCleanups)
        self.holder = custody._Held()
        self.addCleanup(self.holder.close)
        self.case_root = self.transport.root / "caller"
        self.case_root.mkdir()
        self.case = "110710fe-fe5e-4663-9472-b1cc8961fb6d"
        self.settle_id = str(uuid.uuid5(uuid.UUID(self.case), "protected-stock-desktop-settle"))
        self.traces = []
        self.launches = []
        self.ready = True
        self.fenced = self.case_root / ("start-" + self.case + ".intent.json")
        self.settle_calls = 0

    def run_start(self, console, *, reply_lost=False, variant="fixed"):
        self.flow.console = console

        def send(root, host, operation, _source, secret, _deadline):
            self.assertEqual((self.transport.root, "fixture", self.settle_id, None), (root, host, operation, secret))
            self.assertFalse(os.path.lexists(self.fenced), "case fence must follow ordinary desktop settlement")
            self.settle_calls += 1
            self.traces.append("stock-settle")
            if reply_lost:
                raise subprocess.TimeoutExpired("controlled SSH peer", 1)
            with mock.patch.object(stock, "OPERATION", operation):
                value = self.flow.run_flow()
            return subprocess.CompletedProcess([], 0, json.dumps(value).encode(), b"")

        def launch(plan):
            self.assertEqual(self.case, plan["correlationId"])
            self.launches.append(plan["correlationId"])
            self.traces.append("stock-case-start")
            self.assertIsNone(console.holder(), "a mere ready display still has the authenticated unowned SearchHost")
            return {"state": "controlled-inert-start-boundary"}

        def save(name, value):
            (self.case_root / name).write_text(json.dumps(value))

        def need(ok, reason):
            if not ok:
                raise ValueError(reason)

        def load(name):
            self.assertEqual("windows_desktop_settle", name)
            return settle

        scope = {"os": os, "stat": stat, "root": self.transport.root, "base": self.case_root, "plan": types.SimpleNamespace(
            correlation_id=self.case, as_dict=lambda: {"correlationId": self.case}), "need": need,
            "windows": types.SimpleNamespace(admit_start=lambda *_: self.traces.append("pure-admit")),
            "proof": types.SimpleNamespace(guard=lambda: self.traces.append("reservation")),
            "guard": self.holder.finish, "resolver": object(), "mode": "--protected",
            "plan_data": {"correlationId": self.case}, "uuid": uuid, "machine": stock.MACHINE,
            "source": types.SimpleNamespace(load=load), "save": save, "hashlib": hashlib, "json": json,
            "held": lambda path, digest: self.holder.read(path, digest, max_bytes=1048576),
            "expected": "7e54eb45a4e8c01b60c52f84d4da03b91a84a18c", "caller_sha": FRAGMENT_SHA256[variant],
            "request_raw": b"local exact stage contract only", "original_stop": None, "typed": None,
            "executor": types.SimpleNamespace(start=launch)}
        self.assertTrue(self.ready)
        with mock.patch.object(settle.uac, "_send", side_effect=send), mock.patch.dict(
                stock.IMAGES, {actual_search["pid"]: observed_event["foreground"]["image"]}):
            exec(controller_fragment(variant), scope)

    def test_preserved_awake_only_sequence_reaches_start_with_actual_search_holder(self):
        console = stock.Console((actual_search, None))
        with self.assertRaisesRegex(AssertionError, "mere ready display"):
            self.run_start(console, variant="before")
        self.assertEqual((0, [self.case], []), (self.settle_calls, self.launches, console.keys))

    def test_settles_actual_unowned_search_before_a_case_fence_or_launch(self):
        console = stock.Console((actual_search, None))
        self.run_start(console)
        self.assertEqual(["stock-settle", "stock-case-start"], [row for row in self.traces if row.startswith("stock-")])
        self.assertEqual((1, [self.case], [(("esc",), 80)]), (self.settle_calls, self.launches, console.keys))
        outcome = json.loads((self.case_root / "protected-desktop-settle.reply.private.json").read_bytes())
        self.assertEqual(("desktop-settled", None), (outcome["state"], outcome["probes"][-1]["unsettled"]))
        self.assertTrue(self.fenced.is_file())

    def test_lost_settle_reply_prevents_case_and_original_reissue(self):
        console = stock.Console((actual_search, None))
        with self.assertRaisesRegex(ValueError, "protected_desktop_settle_not_proven"):
            self.run_start(console, reply_lost=True)
        with self.assertRaisesRegex(ValueError, "protected_desktop_settle_original_already_exists"):
            self.run_start(console)
        self.assertEqual((1, [], []), (self.settle_calls, self.launches, console.keys))
        self.assertFalse(self.fenced.exists())

    def test_foreign_console_prevents_case_without_key(self):
        console = stock.Console(({"pid": 4100, "className": "ConsoleWindowClass"},))
        with self.assertRaisesRegex(ValueError, "protected_desktop_settle_not_proven"):
            self.run_start(console)
        self.assertEqual((1, [], []), (self.settle_calls, self.launches, console.keys))
        self.assertFalse(self.fenced.exists())

    def test_persistent_unsettled_shell_prevents_case_at_stock_cap(self):
        console = stock.Console((actual_search,))
        console.dismissed_by_esc = False
        with self.assertRaisesRegex(ValueError, "protected_desktop_settle_not_proven"):
            self.run_start(console)
        self.assertEqual((1, [], [(("esc",), 80)] * 2), (self.settle_calls, self.launches, console.keys))
        self.assertFalse(self.fenced.exists())

if __name__ == "__main__":
    unittest.main()
