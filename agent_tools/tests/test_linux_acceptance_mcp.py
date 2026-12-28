"""Linux inputs, live MCP attribution and the published dispatch record."""
import asyncio
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from agent_tools import linux_acceptance_sweep as sweep
from agent_tools import mcp_server as server
from agent_tools import readiness_vm_dispatch as dispatch
from agent_tools import tool_action_policy as policy


PREFIX = "linux-acceptance-"
SHA = "9" * 40


def request(key):
    build = str(uuid4())
    return dict(schemaVersion=1, buildId=build, caseId=key, correlationId=str(uuid4()),
                role="host" if key == "S01" else "guest",
                deploymentId=build if key == "S01" else str(uuid4()))


class LinuxDispatch(unittest.TestCase):
    def test_all_cases_have_the_same_finite_schema_before_admission(self):
        for key in (*sweep.cases.ALL, *sweep.tui.CASES):
            good = request(key)
            with self.subTest(key=key):
                self.assertFalse(server._vm_invalid_before_recovery(PREFIX + "start", good))
                self.assertEqual(sweep.validate_request("start", good), good)
                for change in (dict(route="mcp"), dict(serverPid=34), dict(command="run"),
                               dict(caseId="S03"), dict(caseId="T00"), dict(caseId="T16"),
                               dict(schemaVersion=True), dict(role="../role"),
                               dict(buildId=good["correlationId"]), dict(correlationId="0" * 36),
                               dict(deploymentId=str(uuid4()) if key == "S01" else good["buildId"])):
                    bad = dict(good, **change)
                    with patch.object(server, "_agent_module") as loader:
                        self.assertTrue(server._vm_invalid_before_recovery(PREFIX + "start", bad))
                        self.assertFalse(server._vm_workflow_dispatch(PREFIX + "start", bad)["ok"])
                        loader.assert_not_called()
                    with self.assertRaises(ValueError):
                        sweep.validate_request("start", bad)

    def test_only_publication_and_launch_need_current_source(self):
        for verb in ("start", "sweep-eligibility", "status", "collect"):
            name = PREFIX + verb
            item = policy.action_policy("vm_workflow", name)
            self.assertFalse(item.requirements or item.permitted_recoveries)
            if verb in ("status", "collect"):
                self.assertEqual(item.classification, "local_observation")
                self.assertNotIn(name, dispatch.ROUTES)
            else:
                self.assertEqual(item.classification, "intentional_phase")
                self.assertEqual(dispatch.ROUTES[name]["modules"], ("linux_acceptance_sweep",))


@unittest.skipUnless(sys.platform == "linux", "Linux guest coordination")
class LinuxMcpClaims(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.repo = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.data = request("C01")
        self.frozen = dict(build=dict(correlationId=self.data["buildId"], sourceSha=SHA),
                           families={}, artifacts=dict(manifest=dict(sha256="2" * 64)))
        self.source = dict(reference=SHA, head=SHA, basis="origin-dev")
        self.identity = dict(role="guest", deploymentId=self.data["deploymentId"],
                             hostBootId=sweep.guest.host_boot())
        self.origin = dict(server=sweep._process(os.getpid()), requestId="24")
        stack.enter_context(patch.object(server, "REPO_ROOT", self.repo))
        stack.enter_context(patch.object(dispatch, "_require_committed", return_value=self.source))
        stack.enter_context(patch.object(sweep.freeze, "load", return_value=self.frozen))
        stack.enter_context(patch.object(sweep.matrix, "check_conflicts"))
        stack.enter_context(patch.object(sweep.runner, "identity", return_value=self.identity))
        self.direct = stack.enter_context(patch.object(sweep, "_direct_proof"))
        self.submit = stack.enter_context(patch.object(sweep, "_submit"))
        modules = dict(linux_acceptance_sweep=sweep, tool_action_policy=policy,
                       readiness_vm_dispatch=dispatch)
        stack.enter_context(patch.object(server, "_agent_module", side_effect=modules.__getitem__))

    def call(self, verb, data):
        return server.vm_workflow(PREFIX + verb, data)

    def test_real_callback_binds_dispatch_and_rejects_a_second_request_with_same_origin(self):
        with patch.object(sweep, "_mcp_origin", return_value=self.origin):
            reply = self.call("start", self.data)
            self.assertEqual((reply["state"], reply["route"]), ("submitted", "mcp"))
            _, folder, intent = self.submit.call_args.args
            self.assertEqual(intent["origin"], self.origin)
            self.assertEqual(sweep._record(folder / "dispatch.json"), sweep._dispatch_record(self.repo, intent))
            self.direct.assert_called_once()
            other = dict(self.data, caseId="C02", role="other", deploymentId=str(uuid4()),
                         correlationId=str(uuid4()))
            self.assertFalse(self.call("start", other)["ok"])
            self.submit.assert_called_once()
            for verb in ("status", "collect"):
                observed = self.call(verb, dict(correlationId=self.data["correlationId"]))
                self.assertEqual(observed["state"], "unknown")
                self.assertFalse(observed["replayAllowed"])
        (folder / "dispatch.json").unlink()
        sweep.journal(folder / "dispatch.json", dict(self.source, action="wrong"))
        with self.assertRaisesRegex(ValueError, "Changed MCP dispatch"):
            sweep._stored(self.repo, self.frozen, intent, folder)

    def test_unrelated_source_submission_refuses_before_worker(self):
        dispatch.record_submit(self.repo, "scenario-start", self.data, self.source)
        with patch.object(sweep, "_mcp_origin", return_value=self.origin):
            response = self.call("start", self.data)
        self.assertFalse(response["ok"] or response["replayAllowed"])
        self.submit.assert_not_called()

    @unittest.skipUnless(server.MCP_SERVER is not None, "Optional MCP SDK")
    def test_sdk_session_provides_request_identity_but_cli_cannot(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        async def exercise():
            async with create_connected_server_and_client_session(server.MCP_SERVER) as client:
                reply = await client.call_tool("vm_workflow", {"action": PREFIX + "start", "inputs": self.data})
                self.assertFalse(reply.isError)
                self.assertEqual(reply.structuredContent["state"], "submitted")

        with self.assertRaisesRegex(ValueError, "live MCP"):
            sweep._mcp_origin()
        asyncio.run(exercise())
        self.submit.assert_called_once()
        origin = self.submit.call_args.args[2]["origin"]
        self.assertEqual(origin["server"], self.origin["server"])
        self.assertTrue(origin["requestId"])
