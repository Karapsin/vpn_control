"""Actual retained caller -> real deployment status -> strict credential boundary.

Transport admission is controlled, and staging is denied before remote IO.
No Windows, SSH, QMP, QGA, product, or native VM acceptance is claimed.
"""
import ast
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

from agent_tools import private_credential_file as credential_module
from agent_tools import ssh_direct_nested_channel as direct
from agent_tools.tests.red_gate import red_required

COORDINATOR_CAPABLE = (direct.coordinator_capable() and hasattr(socket, 'AF_UNIX')
                       and Path('/dev/fd').is_dir() and shutil.which('ssh') is not None)
if COORDINATOR_CAPABLE:
    from agent_tools import windows_vm_deploy as deployment
    from agent_tools import windows_vm_deploy_remote as producer
    from agent_tools.native_vm_spec import FreshWindowsVmSpec
    from agent_tools.tests import test_native_vm_spec as spec_fixture
    from agent_tools.tests import test_ssh_direct_nested_channel as direct_fixture

FIXTURE = Path(__file__).with_name('fixtures') / 'windows_status_caller_credential'


class PortableCredentialBoundaryTests(unittest.TestCase):
    def test_unsupported_coordinator_refuses_before_path_or_file_access(self):
        # This exercises the portable refusal; it does not simulate Windows
        # metadata, ownership, nofollow, or file-descriptor acceptance.
        with mock.patch.object(credential_module, 'os', SimpleNamespace(name='nt')), \
                mock.patch.object(credential_module, 'Path', side_effect=AssertionError('path opened')):
            with self.assertRaisesRegex(ValueError, '^credential_coordinator_unsupported$'):
                credential_module.SecretFile('/never-opened-boundary-control')


class StagingFrontier(Exception):
    """Known test terminal before source staging or native invocation."""


@unittest.skipUnless(COORDINATOR_CAPABLE, 'POSIX protected SSH/credential coordinator required')
class WindowsStatusCallerCredentialTests(unittest.TestCase):
    def setUp(self):
        self.site = direct_fixture.DirectChannelTests('runTest')
        self.site.setUp()
        self.addCleanup(self.site.doCleanups)
        self.root = self.site.root
        (self.root / '.codex').mkdir(mode=0o700)
        self.credential = self.root / '.codex/arch-sudo.local'
        self.credential.write_bytes(b'PUBLIC_INERT_TEST_INPUT\n')
        self.credential.chmod(0o600)
        request = spec_fixture.request()
        request['host'] = 'archlinux'
        self.spec = FreshWindowsVmSpec.parse(request)
        self.machine = self.spec.deployment_id
        self.setup = {'administrator': 'fixtureadmin', 'user': 'fixtureuser',
                      'imageName': 'Windows 11 Enterprise Evaluation', 'locale': 'en-US'}
        self.context = {'hostBootId': '11111111-1111-4111-8111-111111111111', 'pending': []}
        self.original_corr = 'd' * 32
        # mkdir(parents=True) applies mode only to the leaf; under umask 022
        # it would leave the retained journal group at 0755. Production correctly
        # refuses that group before it reaches the credential boundary.
        runtime = self.root / '.runtime'
        runtime.mkdir(mode=0o700, exist_ok=True)
        group = runtime / 'windows-vm-deploy'
        group.mkdir(mode=0o700)
        original = group / self.original_corr
        original.mkdir(mode=0o700)
        source = producer.program(self.spec, 'start', setup=self.setup, context=self.context)
        self.original_source = original / 'caller.py'
        self.original_source.write_bytes(source)
        self.original_source.chmod(0o600)
        intents = self.root / '.rag_index/windows-vm-deploy-intents'
        intents.mkdir(mode=0o700, parents=True)
        self.intent = intents / (self.machine + '.intent.json')
        self.intent.write_text(json.dumps({'spec': self.spec.as_dict(), 'setup': self.setup,
            'context': self.context, 'correlationId': self.original_corr, 'mode': 'start',
            'callerSha256': hashlib.sha256(source).hexdigest()}))
        self.intent.chmod(0o600)
        self.before_intent = self.intent.read_bytes()
        self.before_source = self.original_source.read_bytes()

    def caller(self, version):
        provenance = json.loads((FIXTURE / 'provenance.json').read_bytes())
        row = provenance['sources'][version]
        raw = (FIXTURE / row['name']).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), row['sha256'])
        tree = ast.parse(raw)
        self.assertEqual(len(tree.body), 2)
        assignment, expression = tree.body
        self.assertIsInstance(assignment, ast.Assign)
        self.assertEqual(ast.dump(assignment.targets[0]), "Name(id='credential', ctx=Store())")
        self.assertIsInstance(expression, ast.Expr)
        self.assertEqual(ast.dump(expression.value.func),
                         "Attribute(value=Name(id='deploy', ctx=Load()), attr='status', ctx=Load())")
        namespace = {'root': self.root, 'machine': self.machine, 'Path': Path, 'deploy': deployment}
        exec(compile(ast.Module(body=[assignment], type_ignores=[]),
                     'actual-retained-caller:credential', 'exec'), namespace)
        return compile(ast.Expression(body=expression.value),
                       'actual-retained-caller:deploy.status', 'eval'), namespace

    def invoke(self, version, expected_error):
        expression, namespace = self.caller(version)
        revalidations = []

        @contextmanager
        def controlled_admission(root, host, operation, **options):
            self.assertEqual(root, self.root)
            self.assertEqual(host, self.spec.host)
            self.assertEqual(operation, self.machine)
            yield SimpleNamespace(revalidate=lambda: revalidations.append(True))

        def deny_stage(root, host, source, sha256, correlation):
            self.assertEqual(root, self.root)
            self.assertEqual(host, self.spec.host)
            emitted = Path(source).read_bytes()
            self.assertEqual(hashlib.sha256(emitted).hexdigest(), sha256)
            values = {n.targets[0].id: ast.literal_eval(n.value) for n in ast.parse(emitted).body
                if isinstance(n, ast.Assign) and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id in {'SPEC', 'MODE', 'SETUP', 'CONTEXT'}}
            self.assertEqual(values, {'SPEC': self.spec.as_dict(), 'MODE': 'status',
                                     'SETUP': self.setup, 'CONTEXT': self.context})
            raise StagingFrontier('known denied staging frontier; no native call')

        watched = {function.__code__: function.__name__ for function in
                   (deployment.status, deployment._original_operation, deployment._execute,
                    deployment._execute_admitted, credential_module.SecretFile.__init__)}
        calls = []
        previous_profile = sys.getprofile()

        def record(frame, event, arg):
            if event == 'call' and frame.f_code in watched:
                calls.append(watched[frame.f_code])

        try:
            with mock.patch.object(deployment.transport, 'admitted_transport', side_effect=controlled_admission), \
                    mock.patch.object(deployment.stage, 'publish', side_effect=deny_stage) as stage, \
                    mock.patch.object(deployment.stage, '_run', side_effect=AssertionError('native IO forbidden')):
                sys.setprofile(record)
                with self.assertRaisesRegex(expected_error, '^credential_path$' if expected_error is ValueError
                        else '^known denied staging frontier; no native call$'):
                    eval(expression, namespace)
                sys.setprofile(previous_profile)
                self.assertEqual(stage.call_count, 1 if expected_error is StagingFrontier else 0)
        finally:
            sys.setprofile(previous_profile)
        self.assertEqual(calls, ['status', '_original_operation', '_execute', '_execute_admitted', '__init__'])
        self.assertTrue(revalidations)
        self.assertEqual(self.intent.read_bytes(), self.before_intent)
        self.assertEqual(self.original_source.read_bytes(), self.before_source)
        self.assertFalse(list((self.root / '.runtime/windows-vm-deploy').glob('*/native-result.json')))

    def test_actual_caller_reaches_real_status_staging_frontier(self):
        version = 'before' if os.environ.get('WINDOWS_STATUS_CALLER_BEFORE') == '1' else 'fixed'
        self.invoke(version, StagingFrontier)

    def test_preserved_before_caller_refuses_real_status_before_staging(self):
        self.invoke('before', ValueError)

    def test_pathlike_credential_contract_stays_strict(self):
        with self.assertRaisesRegex(ValueError, '^credential_path$'):
            credential_module.SecretFile(self.credential)

    def test_runtime_group_rejects_group_and_other_permissions(self):
        group = self.root / '.runtime/windows-vm-deploy'
        self.assertEqual(stat.S_IMODE(group.stat().st_mode), 0o700)
        group.chmod(0o777)
        self.addCleanup(group.chmod, 0o700)
        with self.assertRaisesRegex(ValueError, '^deployment_journal_owner$'):
            deployment._runtime_group(self.root, 'windows-vm-deploy')
        self.assertEqual(stat.S_IMODE(group.stat().st_mode), 0o777)


@unittest.skipUnless(COORDINATOR_CAPABLE, 'POSIX protected SSH/credential coordinator required')
class WindowsStatusCallerFixturePermissionTests(unittest.TestCase):
    def test_preserved_fixture_red_and_current_green_under_umask022(self):
        # Isolate umask in real child processes; the production permission and
        # credential checks execute unchanged against owned temporary files.
        before = FIXTURE / 'fixture-permissions.before.source'
        provenance_path = FIXTURE / 'fixture-permissions.provenance.json'
        provenance = json.loads(provenance_path.read_bytes())
        self.assertEqual(hashlib.sha256(before.read_bytes()).hexdigest(), provenance['beforeSha256'])
        runner = """import os,sys,types,unittest
from pathlib import Path
os.umask(0o022)
module=types.ModuleType('_credential_permission_fixture')
module.__file__=sys.argv[1]
sys.modules[module.__name__]=module
exec(compile(Path(sys.argv[2]).read_bytes(),sys.argv[2],'exec'),vars(module))
suite=unittest.defaultTestLoader.loadTestsFromTestCase(module.WindowsStatusCallerCredentialTests)
result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not result.wasSuccessful())
"""
        results = {}
        sources = [('current', Path(__file__))]
        if red_required(self, before, provenance_path):
            sources.insert(0, ('before', before))
        for label, source in sources:
            results[label] = subprocess.run([sys.executable, '-B', '-c', runner,
                str(Path(__file__).resolve()), str(source.resolve())], capture_output=True, text=True, timeout=60)
        if 'before' in results:
            red = results['before']
            self.assertEqual(red.returncode, 1, red.stdout + red.stderr)
            self.assertIn('ValueError: deployment_journal_owner', red.stderr)
            self.assertIn('FAILED (failures=1, errors=1)', red.stderr)
        green = results['current']
        self.assertEqual(green.returncode, 0, green.stdout + green.stderr)
        self.assertIn('test_actual_caller_reaches_real_status_staging_frontier', green.stderr)
        self.assertIn('test_preserved_before_caller_refuses_real_status_before_staging', green.stderr)
        self.assertIn('test_runtime_group_rejects_group_and_other_permissions', green.stderr)
        self.assertNotIn('skipped', green.stderr)


if __name__ == '__main__':
    unittest.main()
