"""Android requests must cross an admitted MCP session and preserve the original submission."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent_tools import android_acceptance_sweep as sweep
from agent_tools import mcp_server as server
from agent_tools import readiness_vm_dispatch as dispatch
from agent_tools import tool_action_policy as policy
from agent_tools.tests.test_android_acceptance import family, request, uid

PREFIX = "android-acceptance-"


class AndroidDispatchTest(unittest.TestCase):
    def test_all_case_requests_are_finite_and_refuse_untrusted_options_before_loading(self):
        for api in sweep.APIS:
            for case in sweep.CASES:
                data = dict(request(family(), api), caseId=case)
                self.assertFalse(server._vm_invalid_before_recovery(PREFIX + "start", data))
                sweep.validate_request("start", data)
                for change in (dict(route="mcp"), dict(bootId=uid()), dict(command="shell"),
                               dict(api=True), dict(api=35.0), dict(api=33), dict(schemaVersion=True),
                               dict(roleId="../adb"), dict(roleId=[uid()]), dict(deploymentId=data["buildId"]),
                               dict(caseId="I13"), dict(caseId="P11"), dict(caseId="R17"), dict(caseId="D14"),
                               dict(caseId="C05"), dict(correlationId="0"*36), dict(origin={})):
                    trial = dict(data, **change)
                    with self.subTest(case=case, api=api, change=change), patch.object(server, "_agent_module") as loader:
                        self.assertTrue(server._vm_invalid_before_recovery(PREFIX + "start", trial))
                        self.assertFalse(server._vm_workflow_dispatch(PREFIX + "start", trial)["ok"])
                        loader.assert_not_called()
                        with self.assertRaises(ValueError):
                            sweep.validate_request("start", trial)

    def test_only_eligibility_and_start_require_published_source(self):
        for verb in ("start", "sweep-eligibility", "status", "collect"):
            name = PREFIX + verb
            item = policy.action_policy("vm_workflow", name)
            self.assertFalse(item.requirements or item.permitted_recoveries)
            if verb in ("status", "collect"):
                self.assertEqual("local_observation", item.classification)
                self.assertNotIn(name, dispatch.ROUTES)
            else:
                self.assertEqual("intentional_phase", item.classification)
                self.assertEqual(("android_acceptance_sweep",), dispatch.ROUTES[name]["modules"])


@unittest.skipUnless(sys.platform == "linux", "Local Android emulators require Linux")
class AndroidMcpClaimsTest(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.frozen = family()
        sha = self.frozen["build"]["sourceSha"]
        self.source = dict(reference=sha, head=sha, basis="origin-dev")
        self.data = request(self.frozen)
        self.origin = dict(server=sweep._process(os.getpid()), requestId="24")
        self.enterContext(patch.object(server, "REPO_ROOT", self.repo))
        self.enterContext(patch.object(dispatch, "_require_committed", return_value=self.source))
        self.enterContext(patch.object(sweep.freeze, "load", return_value=self.frozen))
        self.enterContext(patch.object(sweep.matrix, "check_conflicts"))
        deployment = dict(main=dict(lease=dict(bootId=uid(), actor=dict(pid=48))))
        self.enterContext(patch.object(sweep.guest, "deployment", return_value=deployment))
        self.submit = self.enterContext(patch.object(sweep, "_submit"))
        modules = dict(android_acceptance_sweep=sweep, tool_action_policy=policy, readiness_vm_dispatch=dispatch)
        self.enterContext(patch.object(server, "_agent_module", side_effect=modules.__getitem__))

    @staticmethod
    def call(action, data):
        return server.vm_workflow(PREFIX + action, data)

    def test_no_direct_seal_or_cross_source_submission_blocks_mcp(self):
        with patch.object(sweep, "_mcp_origin", return_value=self.origin):
            response = self.call("start", self.data)
            self.assertFalse(response["ok"] or response["replayAllowed"])
            other = request(self.frozen)
            dispatch.record_submit(self.repo, PREFIX + "start", other, dict(self.source, head="0"*40))
            with patch.object(sweep, "_direct_proof"):
                self.assertFalse(self.call("start", other)["ok"])
        self.submit.assert_not_called()

    def test_original_dispatch_is_mandatory_and_an_origin_cannot_be_reused(self):
        with patch.object(sweep, "_mcp_origin", return_value=self.origin), patch.object(sweep, "_direct_proof"):
            reply = self.call("start", self.data)
            self.assertEqual(("submitted", "mcp"), (reply["state"], reply["route"]))
            _, folder, intent = self.submit.call_args.args
            self.assertEqual(intent["origin"], self.origin)
            self.assertEqual(sweep.stage._read(folder / "dispatch.json"), sweep._dispatch_record(self.repo, intent))
            other = dict(request(self.frozen), caseId="R12")
            self.assertFalse(self.call("start", other)["ok"])
            self.submit.assert_called_once()
            for verb in ("status", "collect"):
                result = self.call(verb, dict(correlationId=self.data["correlationId"]))
                self.assertEqual("unknown", result["state"])
                self.assertFalse(result["replayAllowed"])
        (folder / "dispatch.json").unlink()
        sweep.journal(folder / "dispatch.json", dict(self.source, action="wrong"))
        with self.assertRaisesRegex(ValueError, "Changed MCP dispatch"):
            sweep._lookup(self.repo, self.data["correlationId"], "mcp")

    @unittest.skipUnless(server.MCP_SERVER is not None, "Optional MCP SDK")
    def test_sdk_provides_the_request_identity_but_cli_cannot(self):
        from mcp.shared.memory import create_connected_server_and_client_session

        async def exercise():
            async with create_connected_server_and_client_session(server.MCP_SERVER) as client:
                reply = await client.call_tool("vm_workflow", {"action": PREFIX + "start", "inputs": self.data})
                self.assertFalse(reply.isError)
                self.assertEqual("submitted", reply.structuredContent["state"])

        with self.assertRaisesRegex(ValueError, "live MCP"):
            sweep.mcp_workflow(self.repo, "start", self.data)
        with patch.object(sweep, "_direct_proof"):
            asyncio.run(exercise())
        self.submit.assert_called_once()
        origin = self.submit.call_args.args[2]["origin"]
        self.assertEqual(self.origin["server"], origin["server"])
        self.assertTrue(origin["requestId"])
