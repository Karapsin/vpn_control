"""Inert closed-row admission and literal harness checks for exact scoped child stop."""
import ast
import unittest

from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_windows as windows
from agent_tools import windows_scenario_proxy as proxy
from agent_tools import windows_uac_decision as decision


class SiblingRouteTests(unittest.TestCase):
    NAME = "windows-scoped-tun.sibling-grant"

    def test_only_the_named_sibling_grant_is_admitted_on_the_existing_collector_route(self):
        self.assertTrue(self.NAME in windows.RECIPES, "only the named sibling grant must be registered")
        row = windows.RECIPES[self.NAME]
        roles = {role for _, role, _ in row["guestFiles"]}
        self.assertTrue({"branches", "listener", "traffic", "tun", "sampler", "collector", "receipts"} <= roles)
        self.assertEqual({"variant": "sibling-grant", "collectorStages": ("tun",), "finalStage": "tun"}, row["tun"])
        self.assertEqual({"trafficInput", "samplerInput"}, {role for role, _ in row["generated"]} - {"harness", "certificate", "privateKey", "trustStore"})
        self.assertIsNone(row["refusal"])
        self.assertEqual((False, True), (row["denyJoin"], row["approveJoin"]))
        answer = decision.ROWS[self.NAME]
        self.assertEqual(("vpn-broker", "approve", "variant", "sibling-grant", "expectedApprovingAdminSid"),
                         tuple(answer[key] for key in ("prompt", "decision", "field", "value", "sidField")))
        self.assertNotIn("windows-scoped-tun.sibling-deny", windows.RECIPES)
        self.assertNotIn("windows-scoped-tun.sibling-deny", decision.ROWS)

    def test_the_direct_plan_uses_the_existing_action_and_rejects_generic_sibling_names(self):
        request = {"scenarioId": self.NAME, "host": "fixture", "environment": "fixture", "bundleHash": "a" * 64,
                   "artifactIds": {"bundleManifest": "sha256-" + "b" * 64}, "correlationId": "sibling-proof"}
        plan = execution.ScenarioPlan.from_mapping(request)
        self.assertEqual(self.NAME, plan.scenario_id)
        self.assertEqual("windows-proxy-lifecycle", windows.RECIPES[plan.scenario_id]["workerAction"])
        for name in ("windows-scoped-tun.sibling", "windows-scoped-tun.sibling-deny", "windows-scoped-tun.sibling-grant-extra"):
            with self.subTest(name=name), self.assertRaisesRegex(execution.ScenarioExecutionError, "not allowlisted"):
                execution.ScenarioPlan.from_mapping({**request, "scenarioId": name})

    def test_the_literal_harness_carries_both_exact_branch_and_tun_inputs(self):
        roles = ("runtime", "observer", "fixture", "socks", "https", "certificate", "privateKey", "trustStore", "tun",
                 "branches", "listener", "traffic", "trafficInput", "runtimeTool", "sampler", "samplerInput")
        paths = {"productWorkspace": "C:/ws", "installed": "C:/app", "operationRoot": "C:/root",
                 **{"file:" + role: "C:/files/" + role for role in roles}}
        admissions = {"installed": "i", "material": "m", "context": "c", "fixture": "f", "source": "s"}
        tun = {"administratorSid": "S-1-5-21-1-2-3-500", "decisionId": "decision", "collectorSourceSha256": "c" * 64}
        hold = {"scope": "tun"}
        files = proxy.files("sibling-grant", operation="op", paths=paths, runtime_sha256="d" * 64, source_sha="e" * 40,
                            admissions=admissions, tls={"certificate": b"c", "privateKey": b"k", "trustStore": b"t"}, tun=tun, hold=hold)
        self.assertEqual(proxy.generated_roles("sibling-grant"), tuple(files))
        tree = ast.parse(files["harness"].decode("ascii"))
        self.assertEqual([ast.Expr, ast.Assign, ast.Assign], [type(node) for node in tree.body])
        constants = {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)}
        value = constants["LIFECYCLE_INPUTS"]
        self.assertEqual({"schemaVersion", "variant", "sourceSha", "modules", "runtime", "gui", "branch", "tun"}, set(value))
        self.assertEqual({"runtime", "observer", "branches", "tun"}, set(value["modules"]))
        self.assertEqual("Owned B", value["tun"]["pendingLocation"])
        self.assertEqual("sibling-grant", value["tun"]["variant"])
        self.assertEqual(paths["file:trafficInput"], value["branch"]["trafficInputPath"])
        self.assertEqual(paths["file:runtimeTool"], value["branch"]["fixtureRuntimeToolPath"])
        self.assertEqual(paths["file:samplerInput"], value["tun"]["samplerInputPath"])
        self.assertEqual(proxy.traffic_input("sibling-grant", "op"), files["trafficInput"])
        self.assertEqual(proxy.sampler_input("op"), files["samplerInput"])
        self.assertEqual(hold, constants["SYSTEM_COLLECTOR_CLOSE_HOLD"])



if __name__ == "__main__":
    unittest.main()
