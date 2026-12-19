"""Closed seed-collector request and lifecycle controls using inert native peers."""
import ast
import base64
import copy
import hashlib
import json
import shutil
import subprocess
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools.windows_system_collector import collector_contract as contract
from agent_tools.windows_system_collector import collector_wrapper as wrapper
from agent_tools.windows_system_collector import system_collector_worker as worker

ROOT = Path(__file__).resolve().parents[2]
FACTORY = ROOT / 'agent_tools/tests/fixtures/windows_system_collector/current_collector_body.py'


def seed_request():
    # Reuse the existing declared portable request factory without executing its
    # test/source loader. This extraction performs no native or transport calls.
    tree = ast.parse(FACTORY.read_text())
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in {'pin', 'inputs'}]
    env = dict(C=contract, W=wrapper, E=SimpleNamespace(POWERSHELL_PATH=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'),
               OP='12345678-1234-4234-8234-123456789abc', ORD='abcdef01-2345-4678-9234-56789abcdef0',
               SID='S-1-5-21-1-2-3-1001', TASK_DOCUMENTS={}, hashlib=hashlib, base64=base64, PureWindowsPath=PureWindowsPath)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(FACTORY), 'exec'), env)
    request, _, guest = env['inputs']('tun')
    old = request['collectorRequest']
    request['scope'] = 'tun-seed'
    caller = request.pop('closeHold')['callerSourcePin']['path']
    request['closeHold'] = None
    request['filePins'] = [row for row in request['filePins'] if row['path'] != caller]
    request['modules']['nativeCollector'] = request['modules']['collector']
    request['modules']['collector'] = {'path': r'C:\CollectorSources\seed.py', 'sha256': contract.COLLECTORS['tun-seed']}
    request['filePins'].append(env['pin'](r'C:\CollectorSources\seed.py', contract.COLLECTORS['tun-seed']))
    request['collectorRequest'] = {'schemaVersion': 1, 'ordinaryTaskOperationId': old['ordinaryTaskOperationId'],
        'sourceSha': old['sourceSha'], 'collectorSourceSha256': contract.COLLECTORS['tun-seed'],
        'context': copy.deepcopy(old['context']), 'nativeRequest': old}
    return request, guest


class ContractTests(unittest.TestCase):
    def validate(self, request, guest):
        return contract.validate(request, {'contract': wrapper.CONTRACT_SHA, 'worker': wrapper.WORKER_SHA}, guest)

    def test_seed_has_exact_old_native_producer_plus_distinct_wrapper_and_no_off_hold(self):
        request, guest = seed_request()
        self.assertIs(self.validate(request, guest), request)
        self.assertNotEqual(request['modules']['collector'], request['modules']['nativeCollector'])
        self.assertIsNone(request['closeHold'])

    def test_powershell_seed_role_count_matches_admitted_request(self):
        request, guest = seed_request()
        self.validate(request, guest)
        self.assertEqual(len(request['modules']), 11)
        before = FACTORY.parents[1] / 'windows_tun_terminal_audit_qualification/bootstrap.proposed.ps1'
        current = ROOT / 'agent_tools/windows_system_collector/system_bootstrap_template.ps1'
        self.assertEqual(hashlib.sha256(before.read_bytes()).hexdigest(),
                         'f79882b40f88e0ce2da70ba136b4b5e91264ebd276f9e2b57c20571ab95e67f1')
        shell = shutil.which('pwsh') or shutil.which('powershell.exe')
        if not shell:
            self.skipTest('PowerShell is required for the executable role-count regression')
        for path, expected in ((before, 'SC_FIXED_SOURCE_ROLE_COUNT'), (current, 'count-accepted')):
            lines = path.read_text().splitlines()
            guard = [line for line in lines if line.startswith(('$requiredRoleCount=', 'if(@($r.modules.PSObject.Properties).Count -ne '))]
            self.assertEqual(len(guard), 2)
            # Exercise only the count branch on inert input. Never execute a collector.
            data = json.dumps(dict(scope=request['scope'], modules=request['modules']))
            script = "\n".join(["$ErrorActionPreference='Stop'", "$r=ConvertFrom-Json '" + data + "'", "try {",
                                *guard, "'count-accepted'", "} catch { $_.Exception.Message }"])
            result = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-Command', script],
                                    capture_output=True, text=True, timeout=15, check=True)
            self.assertEqual(result.stdout.strip(), expected, path.name)

    def test_seed_cannot_cross_native_source_context_or_final_hold(self):
        mutations = [lambda r: r['modules']['nativeCollector'].update(sha256='f' * 64),
                     lambda r: r['collectorRequest']['nativeRequest'].update(sourceSha='e' * 40),
                     lambda r: r['collectorRequest']['nativeRequest']['context'].update(ordinarySessionId=9),
                     lambda r: r.update(closeHold={}),
                     lambda r: r.update(scope='tun')]
        for mutation in mutations:
            request, guest = seed_request()
            mutation(request)
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    self.validate(request, guest)


class WorkerTests(unittest.TestCase):
    def test_seed_keeps_original_handles_and_publishes_retirement_without_off(self):
        calls = []
        process = SimpleNamespace(times=lambda: {'creationFileTime': 77}, wait=lambda: 0)
        custody = SimpleNamespace(handles=[(role, {'creationFileTime': 77}, process)
                                            for role in ('helperActor', 'runtimeActor')])
        collector = SimpleNamespace(collect_ready=lambda *args: calls.append(('ready', args)) or custody,
                                    publish=lambda value, stage: calls.append(('publish', stage)) or {'stage': stage})
        owner = SimpleNamespace(request={'scope': 'tun-seed', 'operationId': 'collector', 'ordinaryTaskOperationId': 'ordinary',
                                         'collectorRequest': {}, 'modules': {'collector': {'sha256': 'a' * 64}}, 'closeHold': None},
                                guard=lambda: None, close_known=lambda: {'sourceClosing': True}, self_actor=lambda: {})
        native = object()
        result = worker.run_collection(owner, {'collector': collector, 'nativeCollector': native,
                                              'receipts': None, 'observer': None})
        self.assertIs(calls[0][1][-1], native)
        self.assertEqual([row for row in calls if row[0] == 'publish'],
                         [('publish', 'seed-ready'), ('publish', 'seed-retired')])
        self.assertIsNone(result['callerHold'])

    def test_unknown_seed_handle_cannot_publish_retirement_or_claim_off(self):
        calls = []
        process = SimpleNamespace(times=lambda: {'creationFileTime': 77}, wait=lambda: 0xffffffff)
        custody = SimpleNamespace(handles=[('helperActor', {'creationFileTime': 77}, process)])
        collector = SimpleNamespace(collect_ready=lambda *args: custody,
                                    publish=lambda value, stage: calls.append(stage))
        owner = SimpleNamespace(request={'scope': 'tun-seed', 'collectorRequest': {}}, guard=lambda: None)
        with self.assertRaisesRegex(ValueError, 'handle-unknown'):
            worker.run_collection(owner, {'collector': collector, 'nativeCollector': object(),
                                          'receipts': None, 'observer': None})
        self.assertEqual(calls, ['seed-ready'])

    def test_close_accepts_only_the_single_complete_retired_seed_and_keeps_old_off_guard(self):
        native = SimpleNamespace(Owner=object)
        cls = worker.make_owner_class(native, contract)
        owner = cls.__new__(cls)
        owner.request = {'scope': 'tun-seed'}
        owner.guard = lambda: None
        owner.pins = []
        original = SimpleNamespace(closed=True, off=None)
        seed = SimpleNamespace(original=original, closed=True, retired={'complete': True})
        owner.tun_seed_custodies = [seed]
        owner.tun_custodies = [original]
        self.assertTrue(owner.close_known()['sourceClosing'])
        for mutation in ('incomplete', 'foreign', 'off', 'wrong-scope'):
            with self.subTest(mutation=mutation):
                seed.retired = {'complete': mutation != 'incomplete'}
                owner.tun_custodies = [original] if mutation != 'foreign' else [SimpleNamespace(closed=True, off=None)]
                original.off = {} if mutation == 'off' else None
                owner.request['scope'] = 'tun' if mutation == 'wrong-scope' else 'tun-seed'
                with self.assertRaises(ValueError):
                    owner.close_known()


if __name__ == '__main__':
    unittest.main()
