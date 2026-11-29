"""Actual registry/server resolver/executor with owned bytes and the existing fake SSH boundary.

No Windows or native MCP acceptance is claimed. Original resolver and plan bytes
are preserved; duplicate-location legacy behavior remains a refusal.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import types
import unittest
from unittest import mock

from agent_tools import native_artifact_registry as registry
from agent_tools import native_scenario_execution as execution
from agent_tools import native_scenario_ssh as ssh
from agent_tools import native_scenario_windows as windows

CAPABLE = os.name == 'posix' and registry.fcntl is not None
if CAPABLE:
    from agent_tools.tests import test_native_scenario_windows as fixture

BEFORE = Path(__file__).with_name('fixtures') / 'windows_bundle_location_before'


@unittest.skipUnless(CAPABLE, 'POSIX private registry and execution fixture')
class BundleLocationTests(unittest.TestCase):
    def setUp(self):
        self.f = fixture.DriverBase('runTest')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.root, self.bundle = self.f.root, self.f.bundle
        self.artifact = 'sha256-' + self.f.bundle_hash
        manifest = self.bundle / 'native-scenario-manifest.json'
        record = {'platform': 'windows', 'artifactKind': 'native-scenario-manifest',
                  'evidenceClass': 'local-verified', 'sha256': self.f.bundle_hash,
                  'size': manifest.stat().st_size, 'localPath': str(manifest)}
        registry.register_artifact(self.root, record)
        self.pin = registry._normalize_registration(record)[1]['locationId']
        self.other_pins = []
        for number in range(15):
            directory = self.f.work / ('manifest-copy-' + str(number))
            directory.mkdir()
            copied = directory / manifest.name
            shutil.copyfile(manifest, copied)
            other = {**record, 'localPath': str(copied)}
            registry.register_artifact(self.root, other)
            self.other_pins.append(registry._normalize_registration(other)[1]['locationId'])
        self.record = self.root / registry.INDEX_RELATIVE / (self.artifact + '.json')
        self.record_before = self.record.read_bytes()
        self.resolve, _ = windows._mcp_resolvers(self.root, ssh)

    def request(self, **changes):
        return self.f.request(bundleManifestLocationId=self.pin, **changes)

    def plan(self, **changes):
        return execution.ScenarioPlan.from_mapping(self.request(**changes))

    def driver(self):
        return windows.NativeScenarioWindowsDriver(self.root, self.resolve, route='mcp')

    def executor(self):
        return execution.ScenarioExecutor(self.f.journal, self.driver())

    def snapshot(self):
        return {str(p.relative_to(self.root)): (p.lstat().st_mode,
                    os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob('*')}

    def test_preserved_actual_plan_and_mcp_resolver_cause_same_sixteen_copy_refusal(self):
        provenance = json.loads((BEFORE / 'provenance.json').read_bytes())
        raw = (BEFORE / 'native_scenario_execution.py.before.source').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), provenance['wholeBeforeModuleSha256'])
        old = types.ModuleType('_bundle_location_original_execution')
        old.__file__ = str(BEFORE / 'native_scenario_execution.py.before.source')
        sys.modules[old.__name__] = old
        self.addCleanup(sys.modules.pop, old.__name__, None)
        exec(compile(raw, old.__file__, 'exec', dont_inherit=True), old.__dict__)
        with self.assertRaises(old.ScenarioExecutionError):
            old.ScenarioPlan.from_mapping(self.request())
        raw = (BEFORE / 'mcp_resolvers.before.source').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), provenance['resolverBeforeSha256'])
        namespace = {'adapter': ssh, 'registry': windows._ReadonlyRegistry,
                     'REPO_ROOT': self.root, 'Path': Path}
        exec(compile(raw, 'unchanged-original-server-resolvers', 'exec', dont_inherit=True), namespace)
        with self.assertRaisesRegex(ValueError, 'unique default local location'):
            namespace['resolve_bundle'](self.plan())
        self.assertEqual(old.ScenarioPlan.from_mapping(self.f.request()).as_dict(),
                         execution.ScenarioPlan.from_mapping(self.f.request()).as_dict())
        self.assertEqual(self.resolve(self.plan()), self.bundle)
        self.assertEqual(windows.verified_bundle(self.root, self.plan(), self.resolve)[0], self.bundle)
        self.assertEqual(self.record.read_bytes(), self.record_before)

    def test_actual_server_resolver_real_registry_has_no_housekeeping_side_effects(self):
        # Exact server function code with its actual production registry object,
        # rather than the dry-run _ReadonlyRegistry substitution.
        actual = types.FunctionType(self.resolve.__code__,
            {**self.resolve.__globals__, 'registry': registry}, self.resolve.__name__)
        self.assertIs(actual.__globals__['registry'], registry)
        (self.record.parent / '.lock').unlink()
        marker = self.record.parent / '.tmp-owned-readonly-control'
        marker.write_bytes(b'PUBLIC_OWNED_UNRELATED_STAGING_RECORD');marker.chmod(0o600)
        before = self.snapshot()
        self.assertEqual(actual(self.plan()), self.bundle)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.record.parent / '.lock').exists())
        self.assertTrue(marker.exists())

    def test_resolver_and_new_operation_dry_run_write_nothing(self):
        before = self.snapshot()
        self.assertEqual(self.resolve(self.plan()), self.bundle)
        windows.admit_start(self.root, self.request(), self.resolve)
        with self.assertRaisesRegex(ValueError, 'windows_matrix_journal_unavailable'):
            windows.mcp_admission(self.root, self.f.operation)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.f.journal.exists())

    def test_bound_plan_local_receipt_public_terminal_and_readonly_mcp_admission_roundtrip(self):
        started = self.executor().start(self.request())
        self.assertEqual(started['bundleManifestLocationId'], self.pin)
        plan = self.plan()
        directory = self.driver()._local(plan)
        self.assertEqual(json.loads((directory / 'bundle-location.json').read_bytes()), self.driver()._bundle_location(plan))
        self.assertEqual(json.loads((self.f.journal / (self.f.operation + '.json')).read_bytes())['plan'], self.request())
        before = self.snapshot()
        admission = windows.mcp_admission(self.root, self.f.operation)
        self.assertTrue(admission['admitted'], admission)
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(self.executor().start(self.request())['duplicate'])
        self.f.finished()
        terminal = self.executor().status(self.f.operation)
        self.assertEqual((terminal['state'], terminal['collectionState'], terminal['bundleManifestLocationId']),
                         ('terminal', 'complete', self.pin))
        record = json.loads((self.f.journal / (self.f.operation + '.json')).read_bytes())
        self.assertEqual(record['receipt']['bundleManifestLocationId'], self.pin)
        guest = json.loads(record['collection']['rawJson'])['actualReceiptRaw']
        self.assertNotIn('bundleManifestLocationId', json.loads(guest))

    def test_original_observation_and_collection_survive_local_bundle_and_registry_loss(self):
        self.executor().start(self.request())
        self.record.unlink()
        shutil.rmtree(self.bundle)
        self.f.finished()
        result = self.executor().resume(self.f.operation)
        self.assertEqual((result['state'], result['collectionState']), ('terminal', 'complete'))
        self.assertEqual(self.executor().collect(self.f.operation)['bundleManifestLocationId'], self.pin)

    def test_unknown_original_cannot_add_remove_or_change_pin_or_resubmit(self):
        self.f.ssh.lost = {"submit"}
        original = self.executor().start(self.request())
        self.assertEqual(original["reason"], "submit_response_unavailable")
        self.assertEqual(self.f.ssh.submits, 1)
        self.assertTrue(self.executor().start(self.request())["duplicate"])
        self.assertEqual(self.f.ssh.submits, 1)
        for request in (self.f.request(), {**self.request(), 'bundleManifestLocationId': self.other_pins[-1]}):
            with self.subTest(request=request), self.assertRaisesRegex(ValueError, 'different immutable scenario plan'):
                self.executor().start(request)
        other = self.f.request(correlationId='44444444-4444-4444-8444-444444444444')
        # A legacy original is retained without any pin. It cannot be retrofitted.
        legacy = execution.ScenarioExecutor(self.f.journal, self.f.driver())
        legacy.start(other)
        with self.assertRaisesRegex(ValueError, 'different immutable scenario plan'):
            legacy.start({**other, 'bundleManifestLocationId': self.pin})

    def test_failed_local_binding_write_is_known_unsent_not_unknown(self):
        create = windows._create_private
        def fail_binding(path, raw):
            if path.name == 'bundle-location.json':
                raise OSError('controlled local receipt refusal')
            return create(path, raw)
        with mock.patch.object(windows, '_create_private', side_effect=fail_binding), \
                mock.patch.object(windows.NativeScenarioWindowsDriver, '_send', side_effect=AssertionError('effect forbidden')):
            result = self.executor().start(self.request())
        self.assertEqual(result['state'], 'not_submitted')
        self.assertEqual(result['reason'], 'not_submitted:windows_scenario_bundle_location_unavailable')
        self.assertTrue(self.executor().start(self.request())['duplicate'])

    def test_local_binding_cannot_change_disappear_or_be_adopted_by_legacy_plan(self):
        self.executor().start(self.request())
        path = self.driver()._local(self.plan()) / 'bundle-location.json'
        original = path.read_bytes()
        for raw in (b'{}', None):
            if raw is None: path.unlink()
            else: path.write_bytes(raw)
            if raw is None:
                self.assertIsNone(self.driver()._status(self.plan()))
            else:
                with self.assertRaises(ValueError): self.driver()._retained(self.plan())
            path.write_bytes(original)
        with self.assertRaises(ValueError):
            self.driver()._retained(execution.ScenarioPlan.from_mapping(self.f.request()))

    def test_legacy_six_field_serialization_and_ambiguous_refusal_stay_unchanged(self):
        request = self.f.request()
        self.assertEqual(execution.ScenarioPlan.from_mapping(request).as_dict(), request)
        with self.assertRaisesRegex(ValueError, 'unique default local location'):
            self.resolve(execution.ScenarioPlan.from_mapping(request))
        with self.assertRaisesRegex(ValueError, 'unique default local location'):
            registry.verify_artifact_readonly(self.root, self.artifact)

    def test_public_scenario_dispatch_preserves_pin_and_rejects_observer_overrides(self):
        from agent_tools import mcp_server as server
        from agent_tools.tests.route_adapter import bind_cached_routes
        bind_cached_routes(self, server, 'native_scenario_execution', 'native_scenario_ssh', 'native_artifact_registry')
        with mock.patch.object(server, 'REPO_ROOT', self.root):
            result = server._vm_workflow_dispatch('scenario-start', self.request())
            self.assertEqual((result['state'], result['bundleManifestLocationId']), ('submitted', self.pin))
            self.assertTrue(server._vm_workflow_dispatch('scenario-start', self.request())['duplicate'])
            for action in ('scenario-status', 'scenario-resume', 'scenario-collect'):
                denied = server._vm_workflow_dispatch(action, {'correlationId': self.f.operation,
                                                               'bundleManifestLocationId': self.pin})
                self.assertFalse(denied['ok'])
            self.f.finished()
            result = server._vm_workflow_dispatch('scenario-status', {'correlationId': self.f.operation})
            self.assertEqual((result['state'], result['collectionState'], result['bundleManifestLocationId']),
                             ('terminal', 'complete', self.pin))
            self.assertEqual(self.f.ssh.submits, 1)

    def test_actual_registered_mcp_stdio_tool_roundtrips_bound_original(self):
        if importlib.util.find_spec('mcp') is None:
            self.skipTest('optional MCP SDK unavailable; native MCP qualification remains separate')
        import asyncio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        # The real registered production tool and dispatcher execute. Only its
        # admission/host boundary uses this existing controlled FakeSsh fixture;
        # this is protocol/component proof, never published native admission.
        server = self.f.work / 'controlled-mcp-server.py'
        server.write_text('''import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from agent_tools.tests.test_windows_bundle_location import BundleLocationTests
from agent_tools import mcp_server as route
from agent_tools.tests.route_adapter import bind_cached_routes
case=BundleLocationTests('runTest');case.setUp()
bind_cached_routes(case,route,'native_scenario_execution','native_scenario_ssh','native_artifact_registry')
route.REPO_ROOT=case.root
route._vm_workflow_impl=lambda action,inputs:route._vm_workflow_dispatch(action,inputs)
catalog=case.record.parent
(catalog/'.lock').unlink()
marker=catalog/'.tmp-owned-sdk-control';marker.write_bytes(b'PUBLIC_OWNED_SDK_RECORD');marker.chmod(0o600)
def catalog_snapshot():
    return {p.name:(p.lstat().st_mode,p.read_bytes() if p.is_file() else None) for p in catalog.iterdir()}
original_catalog=catalog_snapshot()
@route.MCP_SERVER.tool()
def fixture_request()->dict:
    return case.request()
@route.MCP_SERVER.tool()
def fixture_finish()->dict:
    case.f.finished()
    return {'submits':case.f.ssh.submits,'registryUnchanged':catalog_snapshot()==original_catalog}
try:route.MCP_SERVER.run(transport='stdio')
finally:case.doCleanups()
''')
        async def run():
            parameters = StdioServerParameters(command=sys.executable,
                args=['-I', '-B', str(server), str(fixture.ROOT)])
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write) as client:
                    await client.initialize()
                    self.assertIn('vm_workflow', {tool.name for tool in (await client.list_tools()).tools})
                    def value(result):
                        self.assertFalse(result.isError, result)
                        return result.structuredContent or json.loads(result.content[0].text)
                    request = value(await client.call_tool('fixture_request', {}))
                    started = value(await client.call_tool('vm_workflow', {'action': 'scenario-start', 'inputs': request}))
                    self.assertEqual((started['state'], started['bundleManifestLocationId']),
                                     ('submitted', request['bundleManifestLocationId']))
                    duplicate = value(await client.call_tool('vm_workflow', {'action': 'scenario-start', 'inputs': request}))
                    self.assertTrue(duplicate['duplicate'])
                    finished=value(await client.call_tool('fixture_finish', {}))
                    self.assertEqual(finished['submits'],1)
                    self.assertTrue(finished['registryUnchanged'])
                    identity = {'correlationId': request['correlationId']}
                    terminal = value(await client.call_tool('vm_workflow', {'action': 'scenario-status', 'inputs': identity}))
                    self.assertEqual((terminal['state'], terminal['collectionState'], terminal['bundleManifestLocationId']),
                                     ('terminal', 'complete', request['bundleManifestLocationId']))
                    collected = value(await client.call_tool('vm_workflow', {'action': 'scenario-collect', 'inputs': identity}))
                    self.assertEqual(collected['bundleManifestLocationId'], request['bundleManifestLocationId'])
                    self.assertTrue(value(await client.call_tool('fixture_finish', {}))['registryUnchanged'])
        asyncio.run(asyncio.wait_for(run(), timeout=120))

    def test_wrong_kind_platform_metadata_and_remote_location_refuse_before_start(self):
        original = json.loads(self.record_before)
        for key, value in (('artifactKind', 'desktop-package'), ('platform', 'linux')):
            self.record.write_text(json.dumps({**original, key: value}))
            with self.subTest(key=key), self.assertRaises(ValueError): self.resolve(self.plan())
            self.record.write_bytes(self.record_before)
        remote = {'platform': 'windows', 'artifactKind': 'native-scenario-manifest',
                  'evidenceClass': 'unverified-remote', 'hostAlias': 'fixture',
                  'remotePath': '/owned/native-scenario-manifest.json', 'receipt': 'public-inert',
                  'sha256': self.f.bundle_hash, 'size': (self.bundle/'native-scenario-manifest.json').stat().st_size}
        remote_root = self.f.work / 'remote-only-catalog'
        remote_root.mkdir(mode=0o700)
        registry.register_artifact(remote_root, remote)
        remote_pin = registry._normalize_registration(remote)[1]['locationId']
        remote_resolve, _ = windows._mcp_resolvers(remote_root, ssh)
        with self.assertRaises(ValueError):
            remote_resolve(execution.ScenarioPlan.from_mapping({**self.request(), 'bundleManifestLocationId': remote_pin}))
        remote['sha256'] = 'f' * 64
        registry.register_artifact(self.root, remote)
        with self.assertRaises(ValueError):
            self.resolve(execution.ScenarioPlan.from_mapping({**self.request(), 'bundleManifestLocationId': remote_pin}))
        self.assertFalse(self.f.journal.exists())

    def test_noncanonical_null_path_and_non_windows_bindings_refuse(self):
        for value in (None, '', True, 7, '/caller/path', 'location-' + 'A' * 64, 'location-' + '1' * 63):
            with self.subTest(value=value), self.assertRaises(execution.ScenarioExecutionError):
                execution.ScenarioPlan.from_mapping({**self.request(), 'bundleManifestLocationId': value})
        with self.assertRaises(execution.ScenarioExecutionError):
            execution.ScenarioPlan.from_mapping({**self.request(), 'scenarioId': 'linux-public-update-preflight'})
        with self.assertRaises(execution.ScenarioExecutionError):
            execution.ScenarioPlan.from_mapping({**self.request(), 'artifactIds': {'bundleManifest': 'sha256-' + 'f' * 64}})

    def test_unknown_foreign_location_and_missing_or_changed_selected_bytes_never_fallback(self):
        for pin in ('location-' + '0' * 64, 'location-' + 'f' * 64):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                self.resolve(execution.ScenarioPlan.from_mapping({**self.request(), 'bundleManifestLocationId': pin}))
        manifest = self.bundle / 'native-scenario-manifest.json'
        raw = manifest.read_bytes()
        for change in ('missing', 'bytes', 'symlink'):
            if manifest.exists() or manifest.is_symlink(): manifest.unlink()
            if change == 'bytes': manifest.write_bytes(raw + b' ')
            if change == 'symlink': manifest.symlink_to(self.f.work / 'manifest-copy-0/native-scenario-manifest.json')
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.resolve(self.plan())
            if manifest.exists() or manifest.is_symlink(): manifest.unlink()
            manifest.write_bytes(raw)
        self.assertEqual(self.record.read_bytes(), self.record_before)
        self.assertFalse(self.f.journal.exists())

    def test_explicit_direct_resolver_cannot_substitute_another_copy_payload_or_checkout(self):
        other = self.f.work / 'another-full-bundle'
        shutil.copytree(self.bundle, other)
        with self.assertRaises(ValueError):
            windows.verified_bundle(self.root, self.plan(), lambda _: other)
        payload = self.bundle / 'agent_tools/windows_scenario_qualification_child.ps1'
        raw = payload.read_bytes();payload.write_bytes(raw + b'changed')
        with self.assertRaises(ValueError): windows.verified_bundle(self.root, self.plan(), self.resolve)
        payload.write_bytes(raw)
        source = self.root / 'agent_tools/windows_scenario_qualification_child.ps1'
        source.write_bytes(raw + b'foreign checkout')
        with self.assertRaisesRegex(ValueError, 'differs_from_checkout'):
            windows.verified_bundle(self.root, self.plan(), self.resolve)


if __name__ == '__main__':
    unittest.main()
