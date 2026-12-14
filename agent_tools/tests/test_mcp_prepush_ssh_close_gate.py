"""Actual planner and runner: applicable SSH-close refusal precedes consumers.

Only existing command execution/output/receipt boundaries are modeled. No
subprocess, MCP server import, network, inventory, or native action is invoked.
"""
import ast
import hashlib
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest

from agent_tools import affected_agent_tests, agent_ci_evidence

SOURCE = Path(__file__).resolve().parents[1] / "mcp_server.py"
GATE = [sys.executable, "-m", "unittest", "agent_tools.tests.test_ssh_connection_session_close"]
SELECTED = [sys.executable, "-m", "unittest", "agent_tools.tests.test_ssh_transport"]
SELECTION = affected_agent_tests.Selection("0" * 40, ("agent_tools/ssh_transport.py",), (GATE[3], SELECTED[3]), 2)


def actual_planner_runner():
    tree = ast.parse(SOURCE.read_bytes(), filename=str(SOURCE))
    names = {"FOCUSED_COMMANDS", "PREPUSH_COMMANDS"}
    functions = {"_commands_for", "_managed_agent_groups", "_run_check_commands"}
    chosen = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets):
            chosen.append(node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id in names:
            chosen.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in functions:
            chosen.append(node)
    observed = {n.name for n in chosen if isinstance(n, ast.FunctionDef)}
    assert observed == functions and len(chosen) == 5
    ns = {"sys": sys, "AGENT_TEST_PYTHON": sys.executable, "Path": Path,
          "hashlib": hashlib, "time": time, "__file__": str(SOURCE),
          "Any": object, "REPO_ROOT": Path("/inert-unused-root"),
          "RECEIPT_PATH": Path("/inert-unused-root/receipt.json"), "affected_agent_tests": affected_agent_tests,
          "managed_agent_check": SimpleNamespace(is_private_command=lambda root, command: False),
          "_agent_test_selection": lambda: SELECTION}
    ns.update(agent_ci_evidence=agent_ci_evidence, _AGENT_TEST_DURATION_PATH=agent_ci_evidence.DURATIONS,
              _SELECTOR_IMPORT_BYTES={agent_ci_evidence.DURATIONS: agent_ci_evidence.DURATIONS.read_bytes()})
    futures = [node for node in tree.body if isinstance(node, ast.ImportFrom) and node.module == "__future__"]
    module = ast.Module(body=[*futures, *chosen], type_ignores=[])
    exec(compile(module, str(SOURCE), "exec", dont_inherit=True), ns)
    return ns


class PrepushSshCloseGateTests(unittest.TestCase):
    def runner(self, fail_gate=False):
        ns = actual_planner_runner()
        calls, writes = [], []
        def inert_run(command, **kwargs):
            calls.append(list(command))
            return {"ok": not (fail_gate and command == GATE),
                    "command": list(command), "returncode": int(fail_gate and command == GATE)}
        ns.update(_run=inert_run, _agent_test_runtime_command=lambda command, fingerprint: command, _snapshot_fingerprint=lambda: "a" * 64,
                  _check_runner_source_error=lambda **kwargs: None,
                  _display=lambda command: " ".join(command),
                  _command_blocker=lambda phase, result: {"phase": phase, "state": "failed"},
                  _error=lambda tool, summary, **kwargs: {"ok": False, "tool": tool, **kwargs},
                  _git_stdout=lambda argv: "b" * 40,
                  _write_json=lambda path, value: writes.append(value),
                  check_output_retention=SimpleNamespace(retain_completed_output=lambda *a, **k: None))
        return ns, calls, writes

    def test_applicable_gate_precedes_selected_consumers(self):
        ns = actual_planner_runner()
        plan = ns["_commands_for"]("agent_tools", "prepush")
        self.assertEqual(1, plan.count(GATE))
        self.assertLess(plan.index(GATE), plan.index(SELECTED))
        self.assertEqual([["git", "diff", "--check"], ["./scripts/check_release_hygiene.sh"],
                          ["./scripts/check_docs_hygiene.sh"], GATE], plan[:4])

    def test_failed_close_gate_never_dispatches_consumers_or_receipt(self):
        ns, calls, writes = self.runner(fail_gate=True)
        plan = ns["_commands_for"]("agent_tools", "prepush")
        result = ns["_run_check_commands"]("agent_tools", "prepush", plan)
        self.assertFalse(result["ok"])
        self.assertEqual(GATE, calls[-1])
        self.assertNotIn(SELECTED, calls)
        self.assertEqual([], writes)
        self.assertEqual(len(calls), len(result["command_results"]))

    def test_passed_gate_keeps_product_checks_and_complete_receipt(self):
        ns, calls, writes = self.runner()
        plan = ns["_commands_for"]("docs", "prepush")
        result = ns["_run_check_commands"]("docs", "prepush", plan)
        self.assertTrue(result["ok"])
        self.assertEqual(plan, calls)
        self.assertEqual(1, calls.count(SELECTED))
        # Required commands are an independent ordered contract, not a stale
        # count or the planner's own list used as its acceptance oracle.
        required = [
            ["git", "diff", "--check"],
            ["./scripts/check_release_hygiene.sh"],
            ["./scripts/check_docs_hygiene.sh"],
            GATE, SELECTED,
            [sys.executable, "scripts/check_ui_theme.py"],
            [sys.executable, "scripts/test_visual_regression.py"],
            [sys.executable, "scripts/test_visual_platform.py"],
            [sys.executable, "scripts/test_visual_review.py"],
            ["./scripts/check_localization.py"],
            ["./scripts/status_catalog_tool.py", "check"],
            ["./gradlew", "--continue", ":shared:model:desktopTest", ":shared:core:desktopTest",
             ":shared:ui:desktopTest", ":desktopApp:test", ":app:testDebugUnitTest",
             ":app:compileDebugKotlin", ":app:compileDebugAndroidTestKotlin",
             ":app:verifyDebugAndroidTestSignatures"],
            [sys.executable, "scripts/test_windows_protected_install_role_authority.py"],
            [sys.executable, "scripts/test_windows_tray_notification_oracle.py"],
            [sys.executable, "scripts/test_desktop_vpn_integration_broker.py"],
            [sys.executable, "scripts/test_desktop_sdk_independence.py"],
            [sys.executable, "scripts/test_windows_native_visual_gradle_configuration.py"],
            [sys.executable, "scripts/test_windows_packaging_graph.py"],
            [sys.executable, "scripts/test_android_instrumentation_signatures.py"],
            [sys.executable, "scripts/test_windows_install_admission_diagnostic.py"],
            [sys.executable, "scripts/test_windows_qga_powershell_size.py"],
        ]
        self.assertEqual(required, calls)
        self.assertEqual(required, [record["command"] for record in result["command_results"]])
        self.assertEqual(1, len(writes))
        self.assertEqual([" ".join(command) for command in plan], writes[0]["commands"])
        self.assertTrue(any(command[0] == "./gradlew" for command in calls))

    def test_missing_changed_reordered_or_duplicate_product_checks_refuse(self):
        native = [sys.executable, "scripts/test_windows_native_visual_gradle_configuration.py"]
        authority = [sys.executable, "scripts/test_windows_protected_install_role_authority.py"]
        tray = [sys.executable, "scripts/test_windows_tray_notification_oracle.py"]
        broker = [sys.executable, "scripts/test_desktop_vpn_integration_broker.py"]
        sdk = [sys.executable, "scripts/test_desktop_sdk_independence.py"]
        def remove(commands, selected):
            commands.remove(selected)
            return commands
        def changed_gradle(commands):
            next(command for command in commands if command[0] == "./gradlew").remove(":app:verifyDebugAndroidTestSignatures")
            return commands
        def reordered(commands):
            index = commands.index(sdk)
            commands.remove(native)
            commands.insert(index, native)
            return commands
        def authority_before_gradle(commands):
            commands.remove(authority)
            index = next(i for i, command in enumerate(commands) if command[0] == "./gradlew")
            commands.insert(index, authority)
            return commands
        def tray_before_authority(commands):
            commands.remove(tray)
            commands.insert(commands.index(authority), tray)
            return commands
        def disabled_tray(commands):
            commands[commands.index(tray)] = ["true"]
            return commands
        def broker_before_tray(commands):
            commands.remove(broker)
            commands.insert(commands.index(tray), broker)
            return commands
        def disabled_broker(commands):
            commands[commands.index(broker)] = ["true"]
            return commands
        mutations = (
            lambda commands: remove(commands, broker),
            broker_before_tray,
            disabled_broker,
            lambda commands: commands + [list(broker)],
            lambda commands: remove(commands, tray),
            tray_before_authority,
            disabled_tray,
            lambda commands: commands + [list(tray)],
            lambda commands: remove(commands, authority),
            authority_before_gradle,
            lambda commands: commands + [list(authority)],
            lambda commands: remove(commands, native),
            lambda commands: remove(commands, [sys.executable, "scripts/check_ui_theme.py"]),
            changed_gradle,
            reordered,
            lambda commands: commands + [list(native)],
            lambda commands: commands + [["unreviewed-extra-check"]],
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                case = PrepushSshCloseGateTests("test_passed_gate_keeps_product_checks_and_complete_receipt")
                original = case.runner
                def runner():
                    ns, calls, writes = original()
                    commands_for = ns["_commands_for"]
                    ns["_commands_for"] = lambda area, level: mutate(commands_for(area, level))
                    return ns, calls, writes
                case.runner = runner
                with self.assertRaises(AssertionError):
                    case.test_passed_gate_keeps_product_checks_and_complete_receipt()

    def test_product_only_omits_agent_checks_and_plans_are_independent(self):
        ns = actual_planner_runner()
        ns["_agent_test_selection"] = lambda: affected_agent_tests.Selection("0" * 40, ("Feature.kt",), (), 2)
        for area, commands in ns["FOCUSED_COMMANDS"].items():
            self.assertEqual(commands, ns["_commands_for"](area, "focused"))
        self.assertFalse(any("unittest" in c for c in ns["_commands_for"]("desktop", "prepush")))
        plan = ns["_commands_for"]("docs", "prepush")
        plan[0].append("caller-change")
        self.assertEqual(["git", "diff", "--check"], ns["_commands_for"]("docs", "prepush")[0])

    def test_changed_after_selection_never_runs_checks_or_publishes_receipt(self):
        ns, calls, writes = self.runner()
        result = ns["_run_check_commands"]("agent_tools", "prepush", [GATE], "c" * 64)
        self.assertFalse(result["ok"])
        self.assertEqual([], calls)
        self.assertEqual([], writes)


if __name__ == "__main__":
    unittest.main()
